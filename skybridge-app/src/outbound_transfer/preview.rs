//! Local preflight for a selected file. It never submits a transfer or consumes its receipt.
use gtk4::{self as gtk, gio, glib, prelude::*};
use skybridge_core::transfer::PreparedOutgoingFile;
use skybridge_ui::utils::localized_text as tr;
use std::{
    cell::RefCell,
    collections::HashMap,
    fs::File,
    path::{Path, PathBuf},
    rc::Rc,
    time::Duration,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Kind {
    Image,
    Video,
    Audio,
}

fn kind(path: &Path) -> Option<Kind> {
    // The picker and the Mac FilePreviewKind advertise the same 24 suffixes.
    match path.extension()?.to_str()?.to_ascii_lowercase().as_str() {
        "jpg" | "jpeg" | "png" | "gif" | "bmp" | "tiff" | "tif" | "heic" | "heif" | "webp" => {
            Some(Kind::Image)
        }
        "mp4" | "mov" | "avi" | "mkv" | "wmv" | "flv" | "m4v" => Some(Kind::Video),
        "mp3" | "wav" | "aac" | "flac" | "m4a" | "aiff" | "aif" => Some(Kind::Audio),
        _ => None,
    }
}

pub(super) fn show_size(path: &Path, row: &gtk::Box) {
    let label = gtk::Label::builder()
        .xalign(0.)
        .css_classes(["caption", "dim-label"])
        .build();
    row.append(&label);
    let label = label.downgrade();
    let file = gio::File::for_path(path);
    glib::spawn_future_local(async move {
        let info = glib::future_with_timeout(
            Duration::from_secs(10),
            file.query_info_future(
                "standard::size",
                gio::FileQueryInfoFlags::NONE,
                glib::Priority::DEFAULT,
            ),
        )
        .await;
        if let Some(label) = label.upgrade() {
            match info {
                Ok(Ok(info)) if info.has_attribute("standard::size") && info.size() >= 0 => {
                    label.set_text(&glib::format_size(info.size() as u64))
                }
                _ => label.set_text(tr(
                    "无法读取大小",
                    "Size unavailable",
                    "サイズを取得できません",
                )),
            }
        }
    });
}

#[derive(Default)]
pub(super) struct Windows(RefCell<HashMap<PathBuf, glib::WeakRef<gtk::Window>>>);

impl Windows {
    pub(super) fn retain(&self, files: &[PathBuf]) {
        self.0.borrow_mut().retain(|path, window| {
            let Some(window) = window.upgrade() else {
                return false;
            };
            if files.contains(path) {
                return true;
            }
            window.close();
            false
        });
    }

    pub(super) fn add_button(row: &gtk::Box, owner: &Rc<super::SendControls>, file: &Path) {
        let Some(kind) = kind(file) else { return };
        let button = gtk::Button::with_label(tr("预览", "Preview", "プレビュー"));
        let weak = Rc::downgrade(owner);
        let path = file.to_owned();
        button.connect_clicked(move |_| {
            let Some(owner) = weak.upgrade() else { return };
            if owner.stopped.get() || owner.busy.get() || !owner.draft.borrow().contains(&path) {
                return;
            }
            if let Some(parent) = owner.parent.upgrade() {
                owner.previews.show(&parent, &path, kind);
            }
        });
        row.append(&button);
    }

    fn show(&self, parent: &gtk::Window, path: &Path, kind: Kind) {
        if let Some(window) = self.0.borrow().get(path).and_then(glib::WeakRef::upgrade)
            && window.is_visible()
        {
            window.present();
            return;
        }
        let window = gtk::Window::builder()
            .transient_for(parent)
            .destroy_with_parent(true)
            .default_width(900)
            .default_height(if kind == Kind::Audio { 260 } else { 640 })
            .title(path.file_name().unwrap_or_default().to_string_lossy())
            .build();
        self.0
            .borrow_mut()
            .insert(path.to_owned(), window.downgrade());
        let frame = gtk::Box::new(gtk::Orientation::Vertical, 12);
        let spinner = gtk::Spinner::builder().spinning(true).vexpand(true).build();
        frame.append(&spinner);
        window.set_child(Some(&frame));
        window.present();

        let media = Rc::new(RefCell::new(None));
        let active = media.clone();
        let path = path.to_owned();
        let load = glib::spawn_future_local(async move {
            let result = glib::future_with_timeout(
                Duration::from_secs(20),
                load(&path, kind, &frame, &active),
            )
            .await;
            frame.remove(&spinner);
            if let Err(reason) = result.unwrap_or(Err(Problem::Timeout)) {
                stop(&active);
                failure(&frame, reason);
            }
        });
        window.connect_unrealize(move |_| {
            load.abort();
            stop(&media);
        });
    }
}

enum Problem {
    Read,
    Missing,
    Timeout,
    Image,
    Media,
}

fn failure(frame: &gtk::Box, reason: Problem) {
    while let Some(child) = frame.first_child() {
        frame.remove(&child);
    }
    let detail = match reason {
        Problem::Read => tr(
            "无法读取所选文件。请选择可读取的普通文件。",
            "Unable to read this selection. Choose a readable regular file.",
            "選択したファイルを読み取れません。読み取り可能な通常のファイルを選択してください。",
        ),
        Problem::Missing => tr(
            "找不到文件。请重新选择。",
            "File not found. Select it again.",
            "ファイルが見つかりません。選択し直してください。",
        ),
        Problem::Timeout => tr(
            "预览超时。请关闭窗口后重试。",
            "Preview timed out. Close this window and try again.",
            "プレビューがタイムアウトしました。ウィンドウを閉じて再試行してください。",
        ),
        Problem::Image => tr(
            "无法解码图片。请检查文件和图片格式。",
            "Unable to decode the image. Check the file and image format.",
            "画像をデコードできません。ファイルと画像形式をご確認ください。",
        ),
        Problem::Media => tr(
            "无法播放。请检查文件、GTK 的 GStreamer 组件和相应的解码器。",
            "Unable to play this file. Check the file, GTK GStreamer backend and installed codecs.",
            "再生できません。ファイル、GTK の GStreamer とコーデックをご確認ください。",
        ),
    };
    let message = gtk::Label::builder()
        .wrap(true)
        .vexpand(true)
        .margin_start(20)
        .margin_end(20)
        .label(detail)
        .build();
    frame.append(&message);
}

type Playing = RefCell<Option<(gtk::MediaFile, File)>>;

fn stop(active: &Playing) {
    if let Some((media, descriptor)) = active.take() {
        if media.is_playing() {
            media.pause();
        }
        // Pause and widget unmap enqueue work on the GTK main context.
        // Clearing inside unrealize can strand GStreamer's reader. Keep the
        // selected descriptor alive through that dispatch, then release both.
        glib::idle_add_local_once(move || {
            media.clear();
            drop(descriptor);
        });
    }
}

async fn load(
    path: &Path,
    kind: Kind,
    frame: &gtk::Box,
    active: &Rc<Playing>,
) -> Result<(), Problem> {
    let path = path.to_owned();
    let file = gio::spawn_blocking(move || PreparedOutgoingFile::open_for_preview(&path))
        .await
        .map_err(|_| Problem::Read)?
        .map_err(|error| match error.kind() {
            std::io::ErrorKind::NotFound => Problem::Missing,
            _ => Problem::Read,
        })?;
    if kind == Kind::Image {
        let stream = gio::ReadInputStream::new_seekable(file);
        let picture =
            gtk::gdk_pixbuf::Pixbuf::from_stream_at_scale_future(&stream, 2048, 2048, true)
                .await
                .map_err(|_| Problem::Image)?
                .apply_embedded_orientation()
                .ok_or(Problem::Image)?;
        let texture = gtk::gdk::Texture::for_pixbuf(&picture);
        let view = gtk::Picture::for_paintable(&texture);
        view.set_can_shrink(true);
        view.set_content_fit(gtk::ContentFit::Contain);
        view.set_vexpand(true);
        frame.append(&view);
        return Ok(());
    }

    // GTK 4.14's GStreamer backend requires a file. Keep the original descriptor
    // alive for seeking. Never interpret the selected name as a network URI.
    use std::os::fd::AsRawFd;
    let uri = gio::File::for_path(format!("/proc/self/fd/{}", file.as_raw_fd()));
    let media = gtk::MediaFile::for_file(&uri);
    let (sender, prepared) = futures::channel::oneshot::channel();
    let sender = Rc::new(RefCell::new(Some(sender)));
    let ready = sender.clone();
    let on_prepared = media.connect_prepared_notify(move |media| {
        if media.is_prepared()
            && let Some(signal) = ready.take()
        {
            // A closed receiver means the user cancelled the load.
            let _ = signal.send(());
        }
    });
    let on_failure = media.connect_error_notify(move |media| {
        if media.error().is_some() {
            sender.take();
        }
    });
    active.replace(Some((media.clone(), file)));
    if media.error().is_none() && !media.is_prepared() {
        prepared.await.map_err(|_| Problem::Media)?;
    }
    media.disconnect(on_prepared);
    media.disconnect(on_failure);
    if media.error().is_some() || !media.is_prepared() {
        return Err(Problem::Media);
    }
    let weak = frame.downgrade();
    let owner = Rc::downgrade(active);
    media.connect_error_notify(move |media| {
        if media.error().is_some() {
            let weak = weak.clone();
            let owner = owner.clone();
            glib::idle_add_local_once(move || {
                if let (Some(frame), Some(active)) = (weak.upgrade(), owner.upgrade()) {
                    stop(&active);
                    failure(&frame, Problem::Media);
                }
            });
        }
    });
    match kind {
        Kind::Audio if media.has_audio() => {
            let controls = gtk::MediaControls::new(Some(&media));
            controls.set_vexpand(true);
            controls.set_valign(gtk::Align::Center);
            frame.append(&controls);
        }
        Kind::Video if media.has_video() => {
            let video = gtk::Video::builder()
                .media_stream(&media)
                .autoplay(false)
                .vexpand(true)
                .build();
            frame.append(&video);
        }
        _ => return Err(Problem::Media),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn eligibility_matches_mac_by_final_extension() {
        for (group, expected) in [
            ("jpg jpeg png gif bmp tiff tif heic heif webp", Kind::Image),
            ("mp4 mov avi mkv wmv flv m4v", Kind::Video),
            ("mp3 wav aac flac m4a aiff aif", Kind::Audio),
        ] {
            for suffix in group.split(' ') {
                assert_eq!(
                    kind(Path::new(&format!("冬天.{}", suffix.to_ascii_uppercase()))),
                    Some(expected)
                );
            }
        }
        for name in [
            "file",
            ".jpg",
            "list.m3u8",
            "archive.zip",
            "image.png.sh",
            "video.mkv.txt",
        ] {
            assert_eq!(kind(Path::new(name)), None);
        }
    }

    #[test]
    fn selection_must_still_be_a_regular_file() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("image.png");
        assert!(PreparedOutgoingFile::open_for_preview(&path).is_err());
        assert!(PreparedOutgoingFile::open_for_preview(directory.path()).is_err());
        std::fs::write(&path, b"first").unwrap();
        let opened = PreparedOutgoingFile::open_for_preview(&path).unwrap();
        std::fs::rename(&path, directory.path().join("old")).unwrap();
        std::os::unix::fs::symlink(directory.path().join("old"), &path).unwrap();
        assert!(PreparedOutgoingFile::open_for_preview(&path).is_err());
        assert_eq!(opened.metadata().unwrap().len(), 5);
        let alias = directory.path().join("hardlink.png");
        std::fs::hard_link(directory.path().join("old"), &alias).unwrap();
        assert!(PreparedOutgoingFile::open_for_preview(&alias).is_err());
    }
}
