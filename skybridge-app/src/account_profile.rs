//! Modal profile editing, separate from authentication and connection settings.
use gtk4::{self as gtk, gdk, gio, glib, prelude::*};
use libadwaita as adw;
use skybridge_core::auth::{
    AuthenticationService, ProfileEdit, ProfileError, ProfileSaved, ProfileSnapshot,
};
use skybridge_ui::{pages::SettingsPage, utils::localized_text as tr};
use std::{
    cell::{Cell, RefCell},
    io::{Cursor, Read},
    path::Path,
    rc::{Rc, Weak},
    sync::Arc,
};
use tokio::{runtime::Runtime, sync::Mutex};

fn title() -> &'static str {
    tr("编辑资料", "Edit profile", "プロフィールを編集")
}

fn message(result: &Result<ProfileSaved, ProfileError>) -> &'static str {
    match result {
        Ok(ProfileSaved::Verified) => tr(
            "资料已保存，云端回读一致。",
            "Saved and verified with the server.",
            "保存し、サーバーで確認しました。",
        ),
        Ok(ProfileSaved::ConfirmEmail) => tr(
            "请查收确认邮件。确认前仍显示原邮箱。",
            "Check your email for confirmation. Your current address stays visible until confirmed.",
            "確認メールをご確認ください。確認が済むまで現在のアドレスが表示されます。",
        ),
        Ok(ProfileSaved::AvatarProjected) => tr(
            "云端资料已显示新头像，登录资料尚未同步。",
            "Photo saved to your profile. The sign-in record has not synced yet.",
            "写真を更新しました。サインイン情報への同期はまだ完了していません。",
        ),
        Err(ProfileError::Invalid) => tr(
            "请检查昵称、邮箱和电话。昵称最多 64 个字符，电话须以 + 和国际区号开头。已有内容不能直接清空。",
            "Use up to 64 characters for the name, a valid email and a phone number beginning with + and a country code. Existing fields cannot be cleared.",
            "表示名は 64 文字以内です。メールと、+ と国番号で始まる電話番号を確認してください。登録済みの項目は空欄にできません。",
        ),
        Err(ProfileError::Unchanged) => tr(
            "没有需要保存的更改。",
            "No changes to save.",
            "変更はありません。",
        ),
        Err(ProfileError::SessionChanged) => tr(
            "账号或资料已变化。请同步后重新编辑。",
            "The account or profile changed. Sync and reopen your profile.",
            "アカウントまたは登録内容が変わりました。同期後に開き直してください。",
        ),
        Err(ProfileError::Refresh) => tr(
            "未能刷新登录状态，请重新登录。",
            "Could not refresh this session. Sign in again.",
            "セッションを更新できません。再度サインインしてください。",
        ),
        Err(ProfileError::Rejected) => tr(
            "服务端拒绝了本次更新，请检查资料和权限。",
            "The server declined the change. Check your details and permissions.",
            "更新が拒否されました。入力内容と権限を確認してください。",
        ),
        Err(ProfileError::Unconfirmed) => tr(
            "无法确认本次更新。请先同步云端资料，避免重复提交。",
            "Unable to confirm the update. Sync your profile before trying again.",
            "更新を確認できませんでした。再試行の前に同期してください。",
        ),
        Err(ProfileError::AvatarNotPublished) => tr(
            "头像未发布，无法确认上传文件是否已清理。",
            "Photo not published. Removal of the upload could not be confirmed.",
            "写真は未公開です。ファイルの削除を確認できませんでした。",
        ),
        Err(ProfileError::LocalWriteFailed) => tr(
            "云端已更新，但本机保存失败。请检查安全存储并重新登录。",
            "The server updated your profile, but local storage failed. Check secure storage and sign in again.",
            "サーバーで更新されましたが端末への保存に失敗しました。ストレージを確認して再度サインインしてください。",
        ),
    }
}

const INPUT_LIMIT: u64 = 12 * 1024 * 1024;

fn photo(path: &Path) -> Result<Vec<u8>, String> {
    use image::{
        DynamicImage, ImageDecoder, ImageFormat, Limits,
        codecs::{
            jpeg::{JpegDecoder, JpegEncoder},
            png::PngDecoder,
        },
    };
    let invalid = || {
        tr(
            "请选择不超过 12 MiB 的本地静态 JPEG 或 PNG 图片。",
            "Choose a local still JPEG or PNG up to 12 MiB.",
            "12 MiB 以下のローカル静止画（JPEG または PNG）を選択してください。",
        )
        .to_owned()
    };
    let inaccessible = |_: std::io::Error| {
        tr(
            "无法读取所选文件。",
            "Cannot read the selected file.",
            "選択したファイルを読み取れません。",
        )
        .to_owned()
    };
    let metadata = std::fs::symlink_metadata(path).map_err(inaccessible)?;
    if !metadata.is_file() || metadata.len() == 0 || metadata.len() > INPUT_LIMIT {
        return Err(invalid());
    }
    let file = std::fs::File::open(path).map_err(inaccessible)?;
    if !file.metadata().map_err(inaccessible)?.is_file() {
        return Err(invalid());
    }
    let mut bytes = Vec::new();
    file.take(INPUT_LIMIT + 1)
        .read_to_end(&mut bytes)
        .map_err(inaccessible)?;
    if bytes.len() as u64 != metadata.len() {
        return Err(invalid());
    }
    let mut limits = Limits::default();
    limits.max_image_width = Some(16_384);
    limits.max_image_height = Some(16_384);
    limits.max_alloc = Some(128 * 1024 * 1024);
    let format = image::guess_format(&bytes).map_err(|_| invalid())?;
    let input = Cursor::new(bytes);
    let mut decoder: Box<dyn ImageDecoder> = match format {
        ImageFormat::Png => {
            let decoder = PngDecoder::with_limits(input, limits.clone()).map_err(|_| invalid())?;
            if decoder.is_apng().map_err(|_| invalid())? {
                return Err(invalid());
            }
            Box::new(decoder)
        }
        ImageFormat::Jpeg => Box::new(JpegDecoder::new(input).map_err(|_| invalid())?),
        _ => return Err(invalid()),
    };
    decoder.set_limits(limits).map_err(|_| invalid())?;
    let (w, h) = decoder.dimensions();
    if w == 0
        || h == 0
        || u64::from(w) * u64::from(h) > 32 * 1024 * 1024
        || decoder.total_bytes() > 128 * 1024 * 1024
    {
        return Err(invalid());
    }
    let orientation = decoder.orientation().map_err(|_| invalid())?;
    let mut image = DynamicImage::from_decoder(decoder).map_err(|_| invalid())?;
    image.apply_orientation(orientation);
    if w.max(h) > 768 {
        image = image.thumbnail(768, 768);
    }
    // Encoding a new pixel buffer discards the original filename and EXIF location fields.
    let mut result = Vec::new();
    JpegEncoder::new_with_quality(&mut result, 88)
        .encode_image(&image.to_rgb8())
        .map_err(|_| invalid())?;
    if result.len() > 2 * 1024 * 1024 {
        return Err(invalid());
    }
    Ok(result)
}

async fn choose(parent: &gtk::Window, runtime: Arc<Runtime>) -> Result<Option<Vec<u8>>, String> {
    let filter = gtk::FileFilter::new();
    filter.add_mime_type("image/jpeg");
    filter.add_mime_type("image/png");
    let filters = gio::ListStore::new::<gtk::FileFilter>();
    filters.append(&filter);
    let picker = gtk::FileDialog::builder()
        .title(tr("选择头像", "Choose profile photo", "写真を選択"))
        .modal(true)
        .filters(&filters)
        .build();
    let file = match picker.open_future(Some(parent)).await {
        Ok(file) => file,
        Err(e)
            if e.matches(gtk::DialogError::Dismissed) || e.matches(gio::IOErrorEnum::Cancelled) =>
        {
            return Ok(None);
        }
        Err(_) => {
            return Err(tr(
                "无法打开图片选择器。",
                "Could not open the image picker.",
                "ファイル選択画面を開けませんでした。",
            )
            .into());
        }
    };
    let path = file.path().filter(|_| file.is_native()).ok_or_else(|| {
        tr(
            "请选择本地文件。",
            "Choose a local file.",
            "ローカルファイルを選択してください。",
        )
        .to_owned()
    })?;
    runtime
        .spawn_blocking(move || photo(&path))
        .await
        .map_err(|_| {
            tr(
                "图片处理未完成。",
                "Image processing did not complete.",
                "画像処理を完了できませんでした。",
            )
            .to_owned()
        })?
        .map(Some)
}

struct Form {
    fields: gtk::Box,
    name: gtk::Entry,
    email: gtk::Entry,
    phone: gtk::Entry,
    image: gtk::Image,
    photo: RefCell<Option<Vec<u8>>>,
    choose: gtk::Button,
    save: gtk::Button,
    cancel: gtk::Button,
    status: gtk::Label,
    busy: Cell<bool>,
}

impl Form {
    fn new(parent: &gtk::Window, id: &str, values: [&str; 3]) -> (gtk::Window, Rc<Self>) {
        let window = gtk::Window::builder()
            .title(title())
            .modal(true)
            .transient_for(parent)
            .destroy_with_parent(true)
            .default_width(452)
            .build();
        let panel = gtk::Box::new(gtk::Orientation::Vertical, 14);
        for set in [
            gtk::Box::set_margin_top,
            gtk::Box::set_margin_bottom,
            gtk::Box::set_margin_start,
            gtk::Box::set_margin_end,
        ] {
            set(&panel, 22);
        }
        let identity = gtk::Label::builder()
            .label(id)
            .selectable(true)
            .wrap(true)
            .xalign(0.0)
            .build();
        identity.add_css_class("dim-label");
        panel.append(&identity);
        let fields = gtk::Box::new(gtk::Orientation::Vertical, 8);
        let entry = |title: &str, value: &str, limit: i32| {
            let label = gtk::Label::builder().label(title).xalign(0.0).build();
            let field = gtk::Entry::builder()
                .max_length(
                    limit.max(i32::try_from(value.chars().count()).expect("bounded account field")),
                )
                .text(value)
                .build();
            field.update_property(&[gtk::accessible::Property::Label(title)]);
            label.set_mnemonic_widget(Some(&field));
            fields.append(&label);
            fields.append(&field);
            field
        };
        let name = entry(tr("昵称", "Display name", "表示名"), values[0], 64);
        let email = entry(tr("邮箱", "Email", "メールアドレス"), values[1], 254);
        let phone = entry(
            tr(
                "联系电话（含国际区号）",
                "Phone including country code",
                "電話番号（国番号を含む）",
            ),
            values[2],
            16,
        );
        phone.set_placeholder_text(Some("+44…"));
        let help=gtk::Label::builder().wrap(true).xalign(0.0).label(tr("新邮箱可能需要确认。联系电话仅用于个人资料，不会改变登录方式。","A new email may need confirmation. Contact phone numbers do not change how you sign in.","メールの変更には確認が必要な場合があります。電話番号は連絡先用です。")).build();
        help.add_css_class("dim-label");
        fields.append(&help);
        panel.append(&fields);
        let image = gtk::Image::builder()
            .pixel_size(120)
            .halign(gtk::Align::Center)
            .visible(false)
            .build();
        panel.append(&image);
        let choose = gtk::Button::with_label(tr("更换头像", "Change photo", "写真を変更"));
        panel.append(&choose);
        let status = gtk::Label::builder()
            .visible(false)
            .wrap(true)
            .xalign(0.0)
            .selectable(true)
            .build();
        panel.append(&status);
        let save = gtk::Button::with_label(tr("保存", "Save", "保存"));
        save.add_css_class("suggested-action");
        let cancel = gtk::Button::with_label(tr("取消", "Cancel", "キャンセル"));
        let actions = gtk::Box::new(gtk::Orientation::Horizontal, 12);
        actions.set_homogeneous(true);
        actions.append(&cancel);
        actions.append(&save);
        panel.append(&actions);
        let scroll = gtk::ScrolledWindow::builder()
            .hscrollbar_policy(gtk::PolicyType::Never)
            .propagate_natural_height(true)
            .max_content_height(560)
            .child(&panel)
            .build();
        window.set_child(Some(&scroll));
        let this = Rc::new(Self {
            fields,
            name,
            email,
            phone,
            image,
            photo: RefCell::new(None),
            choose,
            save,
            cancel,
            status,
            busy: Cell::new(false),
        });
        let weak = window.downgrade();
        this.cancel.connect_clicked(move |_| {
            if let Some(win) = weak.upgrade() {
                win.close();
            }
        });
        let owner = this.clone();
        window.connect_close_request(move |_| {
            if owner.busy.get() {
                return glib::Propagation::Stop;
            }
            owner.photo.borrow_mut().take();
            owner.image.set_paintable(gdk::Paintable::NONE);
            for field in [&owner.name, &owner.email, &owner.phone] {
                field.set_text("");
            }
            glib::Propagation::Proceed
        });
        (window, this)
    }

    fn notice(&self, text: &str) {
        self.status.set_text(text);
        self.status.set_visible(true);
    }
    fn busy(&self, value: bool) {
        self.busy.set(value);
        self.fields.set_sensitive(!value);
        for control in [&self.choose, &self.save, &self.cancel] {
            control.set_sensitive(!value);
        }
    }
    fn show_photo(&self, bytes: Vec<u8>) -> Result<(), String> {
        let texture =
            gdk::Texture::from_bytes(&glib::Bytes::from_owned(bytes.clone())).map_err(|_| {
                tr(
                    "无法预览头像。",
                    "Cannot preview this photo.",
                    "写真をプレビューできません。",
                )
                .to_owned()
            })?;
        self.image.set_paintable(Some(&texture));
        self.image.set_visible(true);
        self.fields.set_visible(false);
        self.photo.replace(Some(bytes));
        self.notice(tr("保存后，这张照片将作为公开头像上传。图片已转为 JPEG，并移除了原始元数据。","Saving uploads this photo as your public avatar. The JPEG excludes the original metadata.","保存するとこの写真が公開プロフィール画像になります。元のメタデータは含まれません。"));
        Ok(())
    }
    fn edit(&self) -> ProfileEdit {
        if let Some(bytes) = self.photo.borrow().as_ref() {
            return ProfileEdit::Photo(bytes.clone());
        }
        ProfileEdit::Details {
            name: self.name.text().to_string(),
            email: self.email.text().to_string(),
            phone: self.phone.text().to_string(),
        }
    }
}

struct Account {
    auth: Arc<Mutex<AuthenticationService>>,
    runtime: Arc<Runtime>,
    settings: Weak<SettingsPage>,
    name: glib::WeakRef<gtk::Label>,
}

impl Account {
    async fn save(
        &self,
        start: ProfileSnapshot,
        edit: ProfileEdit,
    ) -> Result<ProfileSaved, ProfileError> {
        let auth = self.auth.clone();
        let (saved, committed) = self
            .runtime
            .spawn(async move {
                let mut service = auth.lock().await;
                let saved = service.save_profile(&start, edit).await?;
                let snapshot = service.profile_snapshot()?;
                Ok::<_, ProfileError>((saved, snapshot))
            })
            .await
            .map_err(|_| ProfileError::Unconfirmed)??;
        let session = {
            let service = self.auth.lock().await;
            if committed != service.profile_snapshot()? {
                return Err(ProfileError::SessionChanged);
            }
            service
                .current_session()
                .ok_or(ProfileError::SessionChanged)?
                .clone()
        };
        if let Some(name) = self.name.upgrade() {
            name.set_label(
                session
                    .user
                    .display_name
                    .as_deref()
                    .or(session.user.email.as_deref())
                    .unwrap_or(&session.user.user_id),
            );
        }
        if let Some(settings) = self.settings.upgrade() {
            settings.set_account_session(Some(session));
        }
        Ok(saved)
    }

    fn open(self: &Rc<Self>, parent: &gtk::Window, action: &gio::SimpleAction) {
        let Ok(service) = self.auth.try_lock() else {
            crate::sidebar_menu::message(
                parent,
                title(),
                tr(
                    "账号正在同步。请稍后重试。",
                    "Account sync in progress. Try again shortly.",
                    "同期中です。しばらくしてから再試行してください。",
                ),
            );
            return;
        };
        let (Ok(start), Some(session)) = (service.profile_snapshot(), service.current_session())
        else {
            crate::sidebar_menu::message(
                parent,
                title(),
                message(&Err(ProfileError::SessionChanged)),
            );
            return;
        };
        let id = session
            .user
            .nebula_id
            .as_ref()
            .map(ToString::to_string)
            .unwrap_or_else(|| session.user.user_id.clone());
        drop(service);
        action.set_enabled(false);
        let (window, form) = Form::new(parent, &id, [start.name(), start.email(), start.phone()]);
        let action = action.downgrade();
        let settings = self.settings.clone();
        window.connect_hide(move |_| {
            if let Some(a) = action.upgrade() {
                a.set_enabled(settings.upgrade().is_some_and(|p| p.has_account_session()));
            }
        });
        let active = Rc::downgrade(&form);
        let win = window.downgrade();
        let runtime = self.runtime.clone();
        let original = start.clone();
        form.choose.connect_clicked(move |_| {
            let (Some(f), Some(win)) = (active.upgrade(), win.upgrade()) else {
                return;
            };
            if f.busy.get() {
                return;
            }
            if f.name.text() != original.name()
                || f.email.text() != original.email()
                || f.phone.text() != original.phone()
            {
                f.notice(tr(
                    "请先保存或取消文字更改，再单独更换头像。",
                    "Save or cancel the text changes before changing the photo.",
                    "写真の変更前に入力内容を保存またはキャンセルしてください。",
                ));
                return;
            }
            f.busy(true);
            let runtime = runtime.clone();
            glib::spawn_future_local(async move {
                let chosen = choose(&win, runtime).await;
                f.busy(false);
                if !win.is_visible() {
                    return;
                }
                match chosen {
                    Ok(Some(bytes)) => {
                        if let Err(error) = f.show_photo(bytes) {
                            f.notice(&error);
                        }
                    }
                    Ok(None) => {}
                    Err(error) => f.notice(&error),
                }
            });
        });
        let active = Rc::downgrade(&form);
        let win = window.downgrade();
        let account = self.clone();
        form.save.connect_clicked(move |_| {
            let (Some(f), Some(win)) = (active.upgrade(), win.upgrade()) else {
                return;
            };
            if f.busy.get() {
                return;
            }
            f.busy(true);
            f.notice(tr(
                "正在保存并核对资料…",
                "Saving and checking your profile…",
                "保存内容を確認しています…",
            ));
            let edit = f.edit();
            let account = account.clone();
            let start = start.clone();
            glib::spawn_future_local(async move {
                let answer = account.save(start, edit).await;
                f.busy(false);
                if !win.is_visible() {
                    return;
                }
                let text = message(&answer);
                if matches!(
                    answer,
                    Err(ProfileError::Invalid | ProfileError::Unchanged | ProfileError::Rejected)
                ) {
                    f.notice(text);
                } else {
                    let parent = win.transient_for();
                    win.close();
                    if let Some(parent) = parent {
                        crate::sidebar_menu::message(&parent, title(), text);
                    }
                }
            });
        });
        window.present();
    }
}

pub(super) fn install(
    app: &adw::Application,
    parent: &gtk::Window,
    runtime: Arc<Runtime>,
    auth: Arc<Mutex<AuthenticationService>>,
    settings: &Rc<SettingsPage>,
    name: &gtk::Label,
) -> gio::SimpleAction {
    let action = gio::SimpleAction::new("edit-profile", None);
    action.set_enabled(false);
    let account = Rc::new(Account {
        runtime,
        auth,
        settings: Rc::downgrade(settings),
        name: name.downgrade(),
    });
    let window = parent.downgrade();
    action.connect_activate(move |action, _| {
        if let Some(parent) = window.upgrade() {
            account.open(&parent, action);
        }
    });
    app.add_action(&action);
    action
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reencodes_pixels_after_a_bounded_local_selection() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("local-photo.png");
        image::RgbImage::from_pixel(1536, 1024, image::Rgb([240, 12, 18]))
            .save(&src)
            .unwrap();
        let bytes = photo(&src).unwrap();
        assert_eq!(
            image::guess_format(&bytes).unwrap(),
            image::ImageFormat::Jpeg
        );
        let pixels = image::load_from_memory(&bytes).unwrap().to_rgb8();
        assert_eq!(pixels.dimensions(), (768, 512));
        assert!(pixels.get_pixel(720, 440)[0] > 220);
        std::fs::write(&src, b"not an image").unwrap();
        assert!(photo(&src).is_err());
        std::fs::File::create(&src)
            .unwrap()
            .set_len(INPUT_LIMIT + 1)
            .unwrap();
        assert!(photo(&src).is_err());
        assert!(photo(dir.path()).is_err());
    }

    #[cfg(feature = "webrtc")]
    #[test]
    fn profile_fields_and_photo_are_separate_and_cancel_discards_both() {
        const MARKER: &str = "Account editor preview and cancellation verified";
        let Some(root) = crate::private_gtk::session("SKYBRIDGE_PROFILE_TEST_ROOT", MARKER) else {
            return;
        };
        let app = gtk::Window::new();
        let (win, f) = Form::new(
            &app,
            "sample",
            ["Before", "local@example.org", "+4412345678"],
        );
        win.present();
        f.name.set_text("新昵称");
        let ProfileEdit::Details { name, email, phone } = f.edit() else {
            panic!("missing editor");
        };
        assert_eq!(
            (name.as_str(), email.as_str(), phone.as_str()),
            ("新昵称", "local@example.org", "+4412345678")
        );
        f.name.set_text("Before");
        f.busy(true);
        assert!(!f.save.is_sensitive() && !f.cancel.is_sensitive() && !f.fields.is_sensitive());
        f.busy(false);
        assert!(f.show_photo(vec![0; 4]).is_err());
        assert!(f.fields.is_visible());
        let src = root.join("photo.png");
        image::RgbImage::new(48, 32).save(&src).unwrap();
        let bytes = photo(&src).unwrap();
        f.show_photo(bytes.clone()).unwrap();
        assert!(f.image.is_visible() && !f.fields.is_visible() && f.status.is_visible());
        assert!(matches!(f.edit(),ProfileEdit::Photo(jpeg) if jpeg==bytes));
        f.cancel.emit_clicked();
        assert!(!win.is_visible() && f.name.text().is_empty() && f.photo.borrow().is_none());
        app.close();
        println!("{MARKER}");
    }
}
