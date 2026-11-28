//! A single GTK transform keeps the desktop layout, hit testing and rendered geometry in the same coordinate space.
use gtk4::{self as gtk, glib, prelude::*};
use libadwaita::{self as adw, prelude::*};

mod imp {
    use super::*;
    use gtk::subclass::prelude::*;
    use std::cell::Cell;

    pub struct Viewport {
        pub(super) scale: Cell<f64>,
    }
    impl Default for Viewport {
        fn default() -> Self {
            Self {
                scale: Cell::new(1.),
            }
        }
    }
    #[glib::object_subclass]
    impl ObjectSubclass for Viewport {
        const NAME: &'static str = "SkyBridgeResponsiveViewport";
        type Type = super::Viewport;
        type ParentType = gtk::Widget;
    }
    impl ObjectImpl for Viewport {
        fn dispose(&self) {
            if let Some(child) = self.obj().first_child() {
                child.unparent();
            }
        }
    }
    impl WidgetImpl for Viewport {
        fn measure(&self, orientation: gtk::Orientation, _for_size: i32) -> (i32, i32, i32, i32) {
            let natural = if orientation == gtk::Orientation::Horizontal {
                super::super::REFERENCE_WIDTH
            } else {
                super::super::REFERENCE_HEIGHT
            };
            // The top-level window owns its minimum. Child requests are expressed in reference points.
            (0, natural, -1, -1)
        }
        fn size_allocate(&self, width: i32, height: i32, _baseline: i32) {
            let widget = self.obj();
            let Some(child) = widget.first_child() else {
                return;
            };
            let scale = widget
                .native()
                .and_then(|n| n.surface())
                .filter(|s| s.width() > 1 && s.height() > 1)
                .map_or_else(
                    || super::super::factor_for(width, height),
                    |s| super::super::factor_for(s.width(), s.height()),
                );
            self.scale.set(scale);
            let logical = |pixels: i32| (f64::from(pixels.max(0)) / scale).round() as i32;
            let transform = gtk::gsk::Transform::new().scale(scale as f32, scale as f32);
            child.allocate(logical(width), logical(height), -1, Some(transform));
        }
        fn snapshot(&self, snapshot: &gtk::Snapshot) {
            let widget = self.obj();
            if let Some(child) = widget.first_child() {
                widget.snapshot_child(&child, snapshot);
            }
        }
    }
}

glib::wrapper! {
    pub struct Viewport(ObjectSubclass<imp::Viewport>)
        @extends gtk::Widget, @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget;
}

impl Viewport {
    fn wrapping(child: &gtk::Widget) -> Self {
        let viewport: Self = glib::Object::new();
        viewport.set_overflow(gtk::Overflow::Hidden);
        child.set_parent(&viewport);
        viewport
    }
}

pub(super) fn track(window: &gtk::Window) {
    fn install_adw(window: &adw::ApplicationWindow) {
        if let Some(child) = window.content()
            && !child.is::<Viewport>()
        {
            window.set_content(gtk::Widget::NONE);
            window.set_content(Some(&Viewport::wrapping(&child)));
        }
    }
    fn install_adw_window(window: &adw::Window) {
        if let Some(child) = window.content()
            && !child.is::<Viewport>()
        {
            window.set_content(gtk::Widget::NONE);
            window.set_content(Some(&Viewport::wrapping(&child)));
        }
    }
    fn install_gtk(window: &gtk::Window) {
        if let Some(child) = window.child()
            && !child.is::<Viewport>()
        {
            window.set_child(gtk::Widget::NONE);
            window.set_child(Some(&Viewport::wrapping(&child)));
        }
    }
    if let Some(app) = window.downcast_ref::<adw::ApplicationWindow>() {
        install_adw(app);
        app.connect_content_notify(install_adw);
    } else if let Some(app) = window.downcast_ref::<adw::Window>() {
        install_adw_window(app);
        app.connect_content_notify(install_adw_window);
    } else {
        install_gtk(window);
        window.connect_child_notify(install_gtk);
    }
}

pub(super) fn scale(window: &gtk::Window) -> Option<f64> {
    use glib::subclass::types::ObjectSubclassIsExt;
    let root = if let Some(app) = window.downcast_ref::<adw::ApplicationWindow>() {
        app.content()
    } else if let Some(app) = window.downcast_ref::<adw::Window>() {
        app.content()
    } else {
        window.child()
    };
    root.and_then(|v| v.downcast::<Viewport>().ok())
        .map(|v| v.imp().scale.get())
}
