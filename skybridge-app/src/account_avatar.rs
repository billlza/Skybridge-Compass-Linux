use gtk4::{glib, prelude::*};
use skybridge_core::auth::AuthSession;
use skybridge_ui::pages::SettingsPage;
use std::{
    cell::{Cell, RefCell},
    rc::Rc,
    sync::Arc,
};

/// The application owns image loading; a retired account can never publish its image.
pub(crate) struct Controller {
    runtime: Arc<tokio::runtime::Runtime>,
    picture: glib::WeakRef<gtk4::Picture>,
    monogram: glib::WeakRef<gtk4::Label>,
    generation: Cell<u64>,
    key: RefCell<Option<(String, Option<String>)>>,
    task: RefCell<Option<tokio::task::AbortHandle>>,
}

impl Controller {
    pub(crate) fn new(page: &SettingsPage, runtime: Arc<tokio::runtime::Runtime>) -> Rc<Self> {
        let (picture, monogram) = page.avatar_widgets();
        Rc::new(Self {
            runtime,
            picture: picture.downgrade(),
            monogram: monogram.downgrade(),
            generation: Cell::new(0),
            key: RefCell::new(None),
            task: RefCell::new(None),
        })
    }

    pub(crate) fn update(self: &Rc<Self>, session: Option<&AuthSession>) {
        let key = session.map(|s| (s.user.user_id.clone(), s.user.avatar_url.clone()));
        if *self.key.borrow() == key {
            return;
        }
        *self.key.borrow_mut() = key.clone();
        self.generation.set(self.generation.get().wrapping_add(1));
        if let Some(task) = self.task.borrow_mut().take() {
            task.abort();
        }
        if let Some(picture) = self.picture.upgrade() {
            picture.set_visible(false);
            picture.set_paintable(gtk4::gdk::Paintable::NONE);
        }
        if let Some(monogram) = self.monogram.upgrade() {
            monogram.set_visible(true);
            monogram.set_tooltip_text(None);
        }
        let Some((_, Some(url))) = key else {
            return;
        };
        let generation = self.generation.get();
        let job = self
            .runtime
            .spawn(async move { skybridge_core::auth::fetch_avatar_bytes(&url).await });
        *self.task.borrow_mut() = Some(job.abort_handle());
        let weak = Rc::downgrade(self);
        glib::MainContext::default().spawn_local(async move {
            let result = job.await;
            let Some(this) = weak.upgrade() else {
                return;
            };
            if this.generation.get() != generation {
                return;
            }
            this.task.borrow_mut().take();
            let texture = match result {
                Ok(Ok(bytes)) => gtk4::gdk::Texture::from_bytes(&glib::Bytes::from_owned(bytes))
                    .map_err(|_| "invalid_avatar_image")
                    .and_then(|texture| {
                        if texture.width() > 4096 || texture.height() > 4096 {
                            Err("avatar_dimensions_exceeded")
                        } else {
                            Ok(texture)
                        }
                    }),
                Ok(Err(error)) => {
                    tracing::warn!(error_class = %error, "Profile image load failed");
                    Err("avatar_request_failed")
                }
                Err(_) => Err("avatar_task_failed"),
            };
            match texture {
                Ok(texture) => {
                    if let Some(picture) = this.picture.upgrade() {
                        picture.set_paintable(Some(&texture));
                        picture.set_visible(true);
                    }
                    if let Some(monogram) = this.monogram.upgrade() {
                        monogram.set_visible(false);
                    }
                }
                Err(class) => {
                    tracing::warn!(error_class = class, "Profile image unavailable");
                    if let Some(monogram) = this.monogram.upgrade() {
                        monogram.set_tooltip_text(Some(skybridge_ui::utils::localized_text(
                            "头像加载失败",
                            "Profile image failed to load",
                            "プロフィール画像を読み込めませんでした",
                        )));
                    }
                }
            }
        });
    }
}

impl Drop for Controller {
    fn drop(&mut self) {
        if let Some(task) = self.task.get_mut().take() {
            task.abort();
        }
    }
}
