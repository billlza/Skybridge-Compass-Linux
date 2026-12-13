//! Authentication module
//!
//! Provides authentication services and NebulaID generation compatible
//! with macOS and Android implementations.

mod avatar;
mod credential_store;
mod nebula_id;
mod service;
mod session;

pub use avatar::{AvatarError, fetch_avatar_bytes};
pub use credential_store::credential_entry;
pub use nebula_id::{NebulaId, NebulaIdError, NebulaIdGenerator};
pub use service::{
    AuthEndpoint, AuthError, AuthenticationService, ProfileEdit, ProfileError, ProfileSaved,
    ProfileSnapshot, SupabaseConfig,
};
pub use session::{AuthSession, SessionToken, UserProfile};
