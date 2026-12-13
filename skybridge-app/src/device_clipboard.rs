//! Explicit P2P clipboard sharing, independent of granting control of a screen.
use crate::native_clipboard;
use gtk4::{gdk, glib, prelude::*};
use skybridge_core::p2p::device_text::{DeviceMessages, INLINE_CLIPBOARD_BYTES};
use std::{
    cell::{Cell, RefCell},
    rc::Rc,
    time::Duration,
};
use tokio::sync::broadcast::error::RecvError;

fn eligible(clipboard: &gdk::Clipboard) -> Vec<&'static str> {
    if clipboard.is_local() {
        // Also excludes our own connection codes and remote writes.
        return Vec::new();
    }
    let formats = clipboard.formats();
    if [
        "application/x-kde-passwordManagerHint",
        "x-kde-passwordManagerHint",
        "application/x-keepassxc-password",
        "text/uri-list",
        "x-special/gnome-copied-files",
    ]
    .iter()
    .any(|mime| formats.contain_mime_type(mime))
    {
        return Vec::new();
    }
    [
        "text/plain;charset=utf-8",
        "text/plain",
        "image/png",
        "image/jpeg",
        "image/tiff",
    ]
    .into_iter()
    .filter(|mime| formats.contain_mime_type(mime))
    .collect()
}

pub(super) fn install(
    app: &libadwaita::Application,
    messages: DeviceMessages,
    desktop_free: impl Fn() -> bool + 'static,
) -> Result<(), String> {
    let clipboard = gdk::Display::default()
        .ok_or("no GTK display for clipboard")?
        .clipboard();
    let desktop_free = Rc::new(desktop_free);
    let generation = Rc::new(Cell::new(0u64));
    let publishing = Rc::new(Cell::new(false));
    let pending = Rc::new(RefCell::new(None::<glib::JoinHandle<()>>));
    let mut inbox = messages.clipboard_events();
    let signal = clipboard.connect_changed({
        let pending = pending.clone();
        let generation = generation.clone();
        let desktop_free = desktop_free.clone();
        let publishing = publishing.clone();
        move |clipboard| {
            let changed = generation.get().wrapping_add(1);
            generation.set(changed);
            if let Some(task) = pending.borrow_mut().take() {
                task.abort();
            }
            if publishing.get() || clipboard.is_local() || !desktop_free() {
                return;
            }
            let Some(targets) = messages.clipboard_targets() else {
                return;
            };
            let accepted = eligible(clipboard);
            if accepted.is_empty() {
                return;
            }
            let generation = generation.clone();
            let clipboard = clipboard.clone();
            let desktop_free = desktop_free.clone();
            let task = glib::spawn_future_local(async move {
                glib::timeout_future(Duration::from_millis(100)).await;
                if generation.get() != changed
                    || !desktop_free()
                    || accepted != eligible(&clipboard)
                {
                    return;
                }
                let read = native_clipboard::read(&clipboard, &accepted, INLINE_CLIPBOARD_BYTES);
                let Ok(Ok((mime, bytes))) =
                    glib::future_with_timeout(Duration::from_secs(3), read).await
                else {
                    tracing::warn!("Could not read the current bounded clipboard selection");
                    return;
                };
                if generation.get() != changed
                    || !desktop_free()
                    || accepted != eligible(&clipboard)
                {
                    return;
                }
                if !accepted.contains(&mime.as_str())
                    || native_clipboard::validate_image(&mime, &bytes).is_err()
                {
                    tracing::warn!("Invalid image or unexpected clipboard format");
                    return;
                }
                // Only a busy recipient queue can be retried. Do not retain bytes
                // if a newer copy or a different destination takes ownership.
                for attempt in 0..3 {
                    use skybridge_core::p2p::device_text::Error;
                    if generation.get() != changed || !desktop_free() || clipboard.is_local() {
                        return;
                    }
                    match targets.send(&mime, &bytes) {
                        Ok(_) => return,
                        Err(Error::Full) if attempt < 2 => {
                            glib::timeout_future(Duration::from_millis(200 << attempt)).await
                        }
                        Err(error) => {
                            tracing::warn!(?error, "Direct clipboard update not submitted");
                            return;
                        }
                    }
                }
            });
            *pending.borrow_mut() = Some(task);
        }
    });
    let receiver = glib::spawn_future_local({
        let clipboard = clipboard.clone();
        async move {
            loop {
                let update = match inbox.recv().await {
                    Ok(item) => item,
                    Err(RecvError::Lagged(count)) => {
                        tracing::warn!(count, "Direct clipboard display queue overloaded");
                        continue;
                    }
                    Err(RecvError::Closed) => break,
                };
                if !desktop_free() {
                    continue;
                }
                let serial = generation.get();
                let Ok(content) = native_clipboard::provider(update.mime(), update.data()) else {
                    tracing::warn!("Direct clipboard format not displayable");
                    continue;
                };
                if serial != generation.get() || !desktop_free() {
                    continue;
                }
                publishing.set(true);
                let outcome = update.commit(|| clipboard.set_content(Some(&content)));
                publishing.set(false);
                match outcome {
                    Ok(Ok(())) => {}
                    Ok(Err(_)) => tracing::warn!("GTK rejected direct clipboard content"),
                    Err(_) => tracing::info!("Direct clipboard update expired before display"),
                }
            }
        }
    });
    let signal = RefCell::new(Some(signal));
    app.connect_shutdown(move |_| {
        if let Some(signal) = signal.take() {
            clipboard.disconnect(signal);
        }
        if let Some(task) = pending.borrow_mut().take() {
            task.abort();
        }
        receiver.abort();
    });
    Ok(())
}

#[cfg(all(test, feature = "webrtc"))]
mod tests {
    use super::*;

    #[test]
    fn two_private_x11_clients_copy_in_both_directions_without_reexporting_private_formats() {
        const MARKER: &str = "Direct clipboard verified on two isolated X11 clients";
        let Some(_home) = crate::private_gtk::session("SKYBRIDGE_DEVICE_CLIPBOARD_UI", MARKER)
        else {
            return;
        };
        let display = gdk::Display::default().unwrap();
        let local = display.clipboard();
        let separate = gdk::Display::open(Some(display.name().as_str())).unwrap();
        let peer = separate.clipboard();
        assert_ne!(display, separate);
        glib::MainContext::default().block_on(async {
            let visible = |mime: &'static str| {
                let local = local.clone();
                async move {
                    glib::future_with_timeout(Duration::from_secs(3), async {
                        while local.is_local() || !local.formats().contain_mime_type(mime) {
                            glib::timeout_future(Duration::from_millis(15)).await;
                        }
                    })
                    .await
                    .expect("X11 did not publish formats");
                }
            };
            let copy = "原生剪贴板 · 初回 📝";
            peer.set_text(copy);
            visible("text/plain;charset=utf-8").await;
            let accepted = eligible(&local);
            assert!(!accepted.is_empty());
            let (_, text) = native_clipboard::read(&local, &accepted, INLINE_CLIPBOARD_BYTES)
                .await
                .unwrap();
            assert_eq!(text, copy.as_bytes());
            assert!(native_clipboard::read(&local, &accepted, 4).await.is_err());

            let applied =
                native_clipboard::provider("text/plain", "Approved 回读".as_bytes()).unwrap();
            local.set_content(Some(&applied)).unwrap();
            assert!(eligible(&local).is_empty());
            glib::timeout_future(Duration::from_millis(100)).await;
            assert_eq!(
                peer.read_text_future().await.unwrap().as_deref(),
                Some("Approved 回读")
            );
            let mut raw = std::io::Cursor::new(Vec::new());
            image::DynamicImage::new_rgba8(2, 3)
                .write_to(&mut raw, image::ImageFormat::Png)
                .unwrap();
            let png = raw.into_inner();
            let picture = native_clipboard::provider("image/png", &png).unwrap();
            peer.set_content(Some(&picture)).unwrap();
            visible("image/png").await;
            let (_, roundtrip) =
                native_clipboard::read(&local, &["image/png"], INLINE_CLIPBOARD_BYTES)
                    .await
                    .unwrap();
            assert_eq!(roundtrip, png);
            assert!(native_clipboard::provider("image/png", b"damaged").is_err());
            for private in ["application/x-kde-passwordManagerHint", "text/uri-list"] {
                let content = gdk::ContentProvider::new_union(&[
                    gdk::ContentProvider::for_value(&"excluded".to_value()),
                    gdk::ContentProvider::for_bytes(
                        private,
                        &glib::Bytes::from_static(b"test-only"),
                    ),
                ]);
                peer.set_content(Some(&content)).unwrap();
                visible(private).await;
                assert!(eligible(&local).is_empty());
            }
        });
        separate.close();
        println!("{MARKER}");
    }
}
