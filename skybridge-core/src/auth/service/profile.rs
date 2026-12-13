//! Explicit account edits. Display fields never confer login or device authority.
use super::{
    AuthSession, AuthenticationService, NebulaId, SESSION_REFRESH_WINDOW, SupabaseConfig,
    SupabaseUser, read_bounded_auth_response,
};
use reqwest::{RequestBuilder, StatusCode};
use serde::Deserialize;
use std::time::Duration;
use uuid::Uuid;

#[cfg(test)]
mod tests;

/// A profile edit is scoped to one login and its displayed values. No bearer leaves the service.
#[derive(Clone, PartialEq, Eq)]
pub struct ProfileSnapshot {
    session: NebulaId,
    subject: String,
    origin: String,
    photo: Option<String>,
    name: String,
    email: String,
    phone: String,
}

impl ProfileSnapshot {
    fn matches_details(&self, other: &Self) -> bool {
        self.subject == other.subject
            && self.origin == other.origin
            && self.email == other.email
            && self.name == other.name
            && self.phone == other.phone
            && self.photo == other.photo
    }

    /// Current display name. An unset field is represented by an empty entry.
    pub fn name(&self) -> &str {
        &self.name
    }
    /// The current email. A pending address must not be displayed as confirmed.
    pub fn email(&self) -> &str {
        &self.email
    }
    /// The contact phone, separate from authentication factors.
    pub fn phone(&self) -> &str {
        &self.phone
    }
    /// The in-memory login this editor was opened for.
    pub fn session_id(&self) -> &NebulaId {
        &self.session
    }
}

/// Changes confirmed by the local user. Storage and metadata are separate transactions.
pub enum ProfileEdit {
    /// Values from the form. Only changed fields are submitted.
    Details {
        /// Visible nickname.
        name: String,
        /// New email, which can require confirmation.
        email: String,
        /// Contact phone in international format.
        phone: String,
    },
    /// Rendered JPEG, after an explicit public-photo confirmation.
    Photo(Vec<u8>),
}

/// A verified server outcome, published only after a local secure-store commit.
#[derive(Debug, PartialEq, Eq)]
pub enum ProfileSaved {
    /// All submitted fields were read back.
    Verified,
    /// The new email was accepted but has not been confirmed.
    ConfirmEmail,
    /// The canonical image is live but the Auth mirror did not update.
    AvatarProjected,
}

/// Publicly displayable categories, never including account identifiers or request bodies.
#[derive(Debug, PartialEq, Eq)]
pub enum ProfileError {
    /// Missing or unsuitable local input.
    Invalid,
    /// No fields differ from the displayed values.
    Unchanged,
    /// The draft no longer represents the current login.
    SessionChanged,
    /// A fresh account snapshot could not be obtained.
    Refresh,
    /// The authority rejected the write before it committed.
    Rejected,
    /// The outcome of a submitted write could not be verified.
    Unconfirmed,
    /// A rejected avatar could not be removed from storage.
    AvatarNotPublished,
    /// The cloud update was confirmed, but the local store rejected the update.
    LocalWriteFailed,
}

#[derive(Default)]
struct Changes {
    name: Option<String>,
    phone: Option<String>,
    email: Option<String>,
    photo: Option<Vec<u8>>,
}

impl Changes {
    fn prepare(original: &ProfileSnapshot, edit: ProfileEdit) -> Result<Self, ProfileError> {
        let mut changes = Self::default();
        match edit {
            ProfileEdit::Photo(data) => {
                if data.len() > 2 * 1024 * 1024
                    || !data.starts_with(&[0xff, 0xd8])
                    || !data.ends_with(&[0xff, 0xd9])
                {
                    return Err(ProfileError::Invalid);
                }
                changes.photo = Some(data);
            }
            ProfileEdit::Details { name, email, phone } => {
                let name = name.trim();
                let phone = phone.trim();
                let email = email.trim();
                if name != original.name {
                    if name.is_empty()
                        || name.chars().count() > 64
                        || name.chars().any(|c| {
                            c.is_control() || matches!(c, '\u{2028}' | '\u{2029}' | '\u{fffd}')
                        })
                    {
                        return Err(ProfileError::Invalid);
                    }
                    changes.name = Some(name.to_owned());
                }
                if phone != original.phone {
                    let digits = phone.strip_prefix('+').ok_or(ProfileError::Invalid)?;
                    if !(7..=15).contains(&digits.len())
                        || digits.starts_with('0')
                        || !digits.bytes().all(|b| b.is_ascii_digit())
                    {
                        return Err(ProfileError::Invalid);
                    }
                    changes.phone = Some(phone.to_owned());
                }
                if !email.eq_ignore_ascii_case(&original.email) {
                    let (left, host) = email.split_once('@').ok_or(ProfileError::Invalid)?;
                    if left.is_empty()
                        || email.len() > 254
                        || !host.contains('.')
                        || host.split('.').any(str::is_empty)
                        || host.contains('@')
                        || email.chars().any(|c| {
                            c.is_control()
                                || c.is_whitespace()
                                || matches!(c, '<' | '>' | ',' | ';')
                        })
                    {
                        return Err(ProfileError::Invalid);
                    }
                    changes.email = Some(email.to_owned());
                }
                if changes.name.is_none() && changes.phone.is_none() && changes.email.is_none() {
                    return Err(ProfileError::Unchanged);
                }
            }
        }
        Ok(changes)
    }

    fn apply(self, session: &mut AuthSession, status: &ProfileSaved, avatar: Option<String>) {
        if let Some(value) = self.name {
            session.user.display_name = Some(value);
        }
        if let Some(value) = self.phone {
            session.user.phone = Some(value);
        }
        if let Some(value) = self.email
            && *status != ProfileSaved::ConfirmEmail
        {
            session.user.email = Some(value);
        }
        if let Some(value) = avatar {
            session.user.avatar_url = Some(value);
        }
    }
}

struct AccountRequest<'a> {
    service: &'a AuthenticationService,
    config: &'a SupabaseConfig,
    session: &'a AuthSession,
}

#[derive(Deserialize)]
struct AvatarReceipt {
    auth_user_id: Uuid,
    universal_user_id: Uuid,
    avatar_id: Uuid,
    avatar_url: String,
    storage_path: String,
    is_active: bool,
    projection_status: String,
    auth_metadata_mirrored: bool,
}

fn rejected(status: StatusCode) -> bool {
    status.is_client_error() && status != StatusCode::REQUEST_TIMEOUT
}

impl AccountRequest<'_> {
    fn signed(&self, request: RequestBuilder) -> RequestBuilder {
        request
            .header("apikey", &self.config.anon_key)
            .bearer_auth(self.session.token.access_token())
    }

    async fn user(
        &self,
        request: RequestBuilder,
        write: bool,
    ) -> Result<SupabaseUser, ProfileError> {
        let response = self
            .signed(request)
            .send()
            .await
            .map_err(|_| ProfileError::Unconfirmed)?;
        if write && rejected(response.status()) {
            return Err(ProfileError::Rejected);
        }
        if response.status() != StatusCode::OK {
            return Err(ProfileError::Unconfirmed);
        }
        let bytes = read_bounded_auth_response(response)
            .await
            .map_err(|_| ProfileError::Unconfirmed)?;
        let user: SupabaseUser =
            serde_json::from_slice(&bytes.body).map_err(|_| ProfileError::Unconfirmed)?;
        if user.id != self.session.user.user_id {
            return Err(ProfileError::Unconfirmed);
        }
        Ok(user)
    }

    async fn details(&self, changes: &Changes) -> Result<ProfileSaved, ProfileError> {
        let endpoint = self.config.endpoint("auth/v1/user");
        let mut data = serde_json::Map::new();
        let mut fields = serde_json::Map::new();
        if let Some(name) = &changes.name {
            data.insert("display_name".into(), name.as_str().into());
        }
        if let Some(phone) = &changes.phone {
            data.insert("phone_number".into(), phone.as_str().into());
        }
        if !data.is_empty() {
            fields.insert("data".into(), data.into());
        }
        if let Some(email) = &changes.email {
            fields.insert("email".into(), email.as_str().into());
        }
        if fields.is_empty() {
            return Err(ProfileError::Unchanged);
        }
        let accepted = self
            .user(self.service.client.put(&endpoint).json(&fields), true)
            .await?;
        let user = self.user(self.service.client.get(&endpoint), false).await?;
        if let Some(name) = &changes.name
            && user
                .user_metadata
                .as_ref()
                .and_then(|m| m.display_name.as_ref())
                != Some(name)
        {
            return Err(ProfileError::Unconfirmed);
        }
        if let Some(phone) = &changes.phone
            && user
                .user_metadata
                .as_ref()
                .and_then(|m| m.phone_number.as_ref())
                != Some(phone)
        {
            return Err(ProfileError::Unconfirmed);
        }
        if let Some(email) = &changes.email
            && !user
                .email
                .is_some_and(|actual| actual.eq_ignore_ascii_case(email))
        {
            return if user
                .new_email
                .or(accepted.new_email)
                .is_some_and(|next| next.eq_ignore_ascii_case(email))
            {
                Ok(ProfileSaved::ConfirmEmail)
            } else {
                Err(ProfileError::Unconfirmed)
            };
        }
        Ok(ProfileSaved::Verified)
    }

    async fn photo(&self, jpeg: Vec<u8>) -> Result<(ProfileSaved, String), ProfileError> {
        let id = &self.session.user.user_id;
        let owner = Uuid::parse_str(id).map_err(|_| ProfileError::SessionChanged)?;
        if owner.is_nil() || owner.to_string() != *id {
            return Err(ProfileError::SessionChanged);
        }
        let path = format!("{owner}/{}.jpg", Uuid::new_v4());
        let object = self
            .config
            .endpoint(&format!("storage/v1/object/avatars/{path}"));
        let url = self
            .config
            .endpoint(&format!("storage/v1/object/public/avatars/{path}"));
        let size = jpeg.len();
        let client = &self.service.client;
        let upload = self
            .signed(client.post(&object))
            .header("Content-Type", "image/jpeg")
            .body(jpeg)
            .send()
            .await
            .map_err(|_| ProfileError::Unconfirmed)?;
        if !upload.status().is_success() {
            return Err(if rejected(upload.status()) {
                ProfileError::Rejected
            } else {
                ProfileError::Unconfirmed
            });
        }
        drop(upload);
        let finalize = self
            .signed(client.post(self.config.endpoint("functions/v1/avatar-finalize")))
            .json(
                &serde_json::json!({"storage_path":path,"mime_type":"image/jpeg","file_size":size}),
            )
            .send()
            .await
            .map_err(|_| ProfileError::Unconfirmed)?;
        if rejected(finalize.status()) {
            // Only a definite rejection may remove our fresh object. On an ambiguous
            // outcome the server may already have published it.
            let removal = self
                .signed(client.delete(object))
                .send()
                .await
                .map_err(|_| ProfileError::AvatarNotPublished)?;
            return Err(
                if removal.status().is_success() || removal.status() == StatusCode::NOT_FOUND {
                    ProfileError::Rejected
                } else {
                    ProfileError::AvatarNotPublished
                },
            );
        }
        if finalize.status() != StatusCode::OK {
            return Err(ProfileError::Unconfirmed);
        }
        let data = read_bounded_auth_response(finalize)
            .await
            .map_err(|_| ProfileError::Unconfirmed)?;
        let record: AvatarReceipt =
            serde_json::from_slice(&data.body).map_err(|_| ProfileError::Unconfirmed)?;
        if record.auth_user_id != owner
            || record.universal_user_id.is_nil()
            || record.avatar_id.is_nil()
            || !record.is_active
            || record.storage_path != path
            || record.avatar_url != url
        {
            return Err(ProfileError::Unconfirmed);
        }
        let status = match (
            record.auth_metadata_mirrored,
            record.projection_status.as_str(),
        ) {
            (true, "projected_and_mirrored") => ProfileSaved::Verified,
            (false, "projected_only") => ProfileSaved::AvatarProjected,
            _ => return Err(ProfileError::Unconfirmed),
        };
        let projected = self
            .service
            .supabase_fetch_profiles_row(id, self.session.token.access_token())
            .await
            .map_err(|_| ProfileError::Unconfirmed)?
            .and_then(|row| row.avatar_url);
        if projected.as_ref() != Some(&url) {
            return Err(ProfileError::Unconfirmed);
        }
        Ok((status, url))
    }

    async fn send(
        &self,
        changes: &mut Changes,
    ) -> Result<(ProfileSaved, Option<String>), ProfileError> {
        if let Some(jpeg) = changes.photo.take() {
            self.photo(jpeg)
                .await
                .map(|(saved, url)| (saved, Some(url)))
        } else {
            self.details(changes).await.map(|saved| (saved, None))
        }
    }
}

impl AuthenticationService {
    /// Read editable fields without copying credentials into GTK state.
    pub fn profile_snapshot(&self) -> Result<ProfileSnapshot, ProfileError> {
        let login = self.current_session().ok_or(ProfileError::SessionChanged)?;
        let config = self
            .require_supabase_config()
            .map_err(|_| ProfileError::SessionChanged)?;
        Ok(ProfileSnapshot {
            session: login.session_id.clone(),
            subject: login.user.user_id.clone(),
            origin: config
                .validated_origin()
                .map_err(|_| ProfileError::SessionChanged)?,
            name: login.user.display_name.clone().unwrap_or_default(),
            email: login.user.email.clone().unwrap_or_default(),
            phone: login.user.phone.clone().unwrap_or_default(),
            photo: login.user.avatar_url.clone(),
        })
    }

    /// Save while holding the same account lock used for login, refresh and sign-out.
    pub async fn save_profile(
        &mut self,
        initial: &ProfileSnapshot,
        edit: ProfileEdit,
    ) -> Result<ProfileSaved, ProfileError> {
        if &self.profile_snapshot()? != initial {
            return Err(ProfileError::SessionChanged);
        }
        let mut changes = Changes::prepare(initial, edit)?;
        let session = self.current_session().ok_or(ProfileError::SessionChanged)?;
        if session.token.expires_within(SESSION_REFRESH_WINDOW) {
            let refresh = session
                .token
                .refresh_token()
                .ok_or(ProfileError::Refresh)?
                .to_owned();
            self.supabase_refresh_token(&refresh)
                .await
                .map_err(|_| ProfileError::Refresh)?;
            if !self.profile_snapshot()?.matches_details(initial) {
                return Err(ProfileError::SessionChanged);
            }
        }
        let request = AccountRequest {
            config: self
                .require_supabase_config()
                .map_err(|_| ProfileError::SessionChanged)?,
            service: self,
            session: self
                .current_session()
                .filter(|s| s.is_valid())
                .ok_or(ProfileError::SessionChanged)?,
        };
        let (saved, url) =
            tokio::time::timeout(Duration::from_secs(30), request.send(&mut changes))
                .await
                .map_err(|_| ProfileError::Unconfirmed)??;
        let mut updated = request.session.clone();
        changes.apply(&mut updated, &saved, url);
        self.write_session(&updated)
            .map_err(|_| ProfileError::LocalWriteFailed)?;
        self.current_session = Some(updated);
        Ok(saved)
    }
}
