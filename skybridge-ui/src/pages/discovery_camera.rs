//! Capture from a user-selected Linux camera. Frames stay in memory.
use crate::utils::localized_text as tr;
use gtk4::{self as gtk, gio, glib, prelude::*};
use std::{
    cell::RefCell, ffi::OsStr, os::unix::fs::FileTypeExt, path::Path, rc::Rc, time::Duration,
};

const WIDTH: usize = 640;
const HEIGHT: usize = 480;

fn cameras() -> Result<Vec<String>, String> {
    let mut cameras = Vec::new();
    for result in std::fs::read_dir("/dev").map_err(|e| e.to_string())? {
        let entry = result.map_err(|e| e.to_string())?;
        let name = entry.file_name();
        let Some(index) = name.to_str().and_then(|s| s.strip_prefix("video")) else {
            continue;
        };
        if !index.is_empty()
            && index.bytes().all(|b| b.is_ascii_digit())
            && entry
                .file_type()
                .map_err(|e| e.to_string())?
                .is_char_device()
        {
            cameras.push(format!("/dev/video{index}"));
        }
    }
    cameras.sort_unstable();
    Ok(cameras)
}

fn launch(device: &str) -> Result<gio::Subprocess, String> {
    let ffmpeg = Path::new("/usr/bin/ffmpeg");
    if !ffmpeg.is_file() {
        return Err(tr(
            "摄像头扫描需要系统 FFmpeg，也可以打开二维码图片。",
            "Install FFmpeg for camera scanning or open a QR image.",
            "カメラにはFFmpegが必要です。QR画像も選択できます。",
        )
        .into());
    }
    let args = [
        "-nostdin",
        "-hide_banner",
        "-loglevel",
        "error",
        "-f",
        "v4l2",
        "-i",
        device,
        "-an",
        "-vf",
        "fps=5,scale=640:480:force_original_aspect_ratio=decrease,pad=640:480:(ow-iw)/2:(oh-ih)/2",
        "-pix_fmt",
        "gray",
        "-f",
        "rawvideo",
        "pipe:1",
    ];
    let argv: Vec<_> = std::iter::once(ffmpeg.as_os_str())
        .chain(args.iter().map(OsStr::new))
        .collect();
    gio::Subprocess::newv(
        &argv,
        gio::SubprocessFlags::STDOUT_PIPE | gio::SubprocessFlags::STDERR_SILENCE,
    )
    .map_err(|e| e.to_string())
}

async fn read_frames(
    stream: &gio::InputStream,
    mut preview: impl FnMut(Vec<u8>),
) -> Result<String, String> {
    loop {
        let (pixels, read, error) = stream
            .read_all_future(vec![0u8; WIDTH * HEIGHT], glib::Priority::DEFAULT)
            .await
            .map_err(|(_, e)| e.to_string())?;
        if let Some(e) = error {
            return Err(e.to_string());
        }
        if read != pixels.len() {
            return Err(tr(
                "无法读取此摄像头，请检查设备或访问权限。",
                "Could not read this camera. Check the device and camera permissions.",
                "カメラを読み取れません。機器と権限を確認してください。",
            )
            .into());
        }
        let (pixels, result) = gio::spawn_blocking(move || {
            let code = super::discovery_qr::decode_gray(&pixels, WIDTH, HEIGHT);
            (pixels, code)
        })
        .await
        .map_err(|_| "Camera image decoder stopped")?;
        if let Some(link) = result? {
            return Ok(link);
        }
        preview(pixels);
    }
}

pub(super) fn show(parent: &gtk::Window, opened: Rc<dyn Fn(String)>) -> Result<(), String> {
    let devices = cameras()?;
    if devices.is_empty() {
        return Err(tr(
            "未检测到摄像头，可以打开二维码图片。",
            "No camera was found. You can open a QR image.",
            "カメラがありません。QR画像を選択できます。",
        )
        .into());
    }
    let dialog = gtk::Window::builder()
        .transient_for(parent)
        .modal(true)
        .destroy_with_parent(true)
        .title(tr("扫描二维码", "Scan a QR code", "QRコードを読み取る"))
        .default_width(520)
        .default_height(440)
        .build();
    let content = gtk::Box::new(gtk::Orientation::Vertical, 12);
    content.set_margin_top(18);
    content.set_margin_bottom(18);
    content.set_margin_start(18);
    content.set_margin_end(18);
    let titles: Vec<_> = devices
        .iter()
        .map(|d| {
            let file = Path::new(d).file_name().expect("enumerated V4L device");
            match std::fs::read_to_string(
                Path::new("/sys/class/video4linux").join(file).join("name"),
            ) {
                Ok(name) if !name.trim().is_empty() => format!(
                    "{} ({d})",
                    name.trim()
                        .chars()
                        .filter(|c| !c.is_control())
                        .take(80)
                        .collect::<String>()
                ),
                _ => d.clone(),
            }
        })
        .collect();
    let picker =
        gtk::DropDown::from_strings(&titles.iter().map(String::as_str).collect::<Vec<_>>());
    picker.update_property(&[gtk::accessible::Property::Label(tr(
        "摄像头",
        "Camera",
        "カメラ",
    ))]);
    let status = gtk::Label::builder()
        .xalign(0.)
        .wrap(true)
        .label(tr(
            "选择摄像头并开始扫描。",
            "Choose a camera and start scanning.",
            "カメラを選びスキャンを開始してください。",
        ))
        .build();
    let preview = gtk::Picture::builder()
        .vexpand(true)
        .can_shrink(true)
        .build();
    let buttons = gtk::Box::new(gtk::Orientation::Horizontal, 8);
    let start = gtk::Button::with_label(tr("开始扫描", "Start scanning", "スキャン開始"));
    let close = gtk::Button::with_label(tr("关闭", "Close", "閉じる"));
    buttons.append(&start);
    buttons.append(&close);
    content.append(&picker);
    content.append(&preview);
    content.append(&status);
    content.append(&buttons);
    dialog.set_child(Some(&content));
    let active = Rc::new(RefCell::new(None::<gio::Subprocess>));
    let cancel = active.clone();
    dialog.connect_unmap(move |_| {
        if let Some(p) = cancel.take() {
            p.force_exit()
        }
    });
    let weak = dialog.downgrade();
    close.connect_clicked(move |_| {
        if let Some(w) = weak.upgrade() {
            w.close()
        }
    });
    let weak = dialog.downgrade();
    start.connect_clicked(move |button| {
        let Some(device) = devices.get(picker.selected() as usize) else {
            return;
        };
        if active.borrow().is_some() {
            return;
        }
        let proc = match launch(device) {
            Ok(p) => p,
            Err(e) => {
                status.set_text(&e);
                return;
            }
        };
        let stream = proc.stdout_pipe().expect("capture requested stdout");
        active.replace(Some(proc));
        picker.set_sensitive(false);
        button.set_sensitive(false);
        status.set_text(tr(
            "将对方的二维码放入画面。",
            "Point the camera at the other device’s QR code.",
            "相手のQRコードをカメラに映してください。",
        ));
        let (active, preview, button, picker, status, opened, window) = (
            active.clone(),
            preview.clone(),
            button.clone(),
            picker.clone(),
            status.clone(),
            opened.clone(),
            weak.clone(),
        );
        glib::MainContext::default().spawn_local(async move {
            let result = glib::future_with_timeout(
                Duration::from_secs(25),
                read_frames(&stream, |pixels| {
                    preview.set_paintable(Some(&gtk::gdk::MemoryTexture::new(
                        WIDTH as i32,
                        HEIGHT as i32,
                        gtk::gdk::MemoryFormat::G8,
                        &glib::Bytes::from_owned(pixels),
                        WIDTH,
                    )));
                }),
            )
            .await;
            let Some(process) = active.take() else { return };
            process.force_exit();
            preview.set_paintable(gtk::gdk::Paintable::NONE);
            button.set_sensitive(true);
            picker.set_sensitive(true);
            match result {
                Ok(Ok(link)) => {
                    if let Some(w) = window.upgrade() {
                        w.close();
                        opened(link)
                    }
                }
                Ok(Err(reason)) => status.set_text(&reason),
                Err(_) => status.set_text(tr(
                    "扫描已超时，可重新开始或打开二维码图片。",
                    "Scanning timed out. Start again or open a QR image.",
                    "時間切れです。再度スキャンするか画像を選択してください。",
                )),
            }
        });
    });
    dialog.present();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use qrcodegen::{QrCode, QrCodeEcc};

    #[test]
    fn camera_uses_whole_frames_and_the_same_invitation_validation_as_file_scan() {
        let context = glib::MainContext::new();
        context
            .with_thread_default(|| {
                let run = |bytes: Vec<u8>| {
                    let source =
                        gio::MemoryInputStream::from_bytes(&glib::Bytes::from_owned(bytes));
                    let mut previews = 0;
                    let result =
                        context.block_on(read_frames(source.upcast_ref(), |_| previews += 1));
                    (previews, result)
                };
                assert!(run(vec![255; WIDTH * HEIGHT - 1]).1.is_err());
                for (value, accepted) in [
                    ("skybridge://connect/camera-test", true),
                    ("https://example.org", false),
                ] {
                    let qr = QrCode::encode_text(value, QrCodeEcc::Medium).unwrap();
                    let mut frames = vec![255; WIDTH * HEIGHT * 2];
                    for y in 0..HEIGHT {
                        for x in 0..WIDTH {
                            let bit = qr.get_module(x as i32 / 8 - 20, y as i32 / 8 - 12);
                            if bit {
                                frames[WIDTH * HEIGHT + y * WIDTH + x] = 0
                            }
                        }
                    }
                    let (previews, result) = run(frames);
                    assert_eq!(previews, 1);
                    if accepted {
                        assert_eq!(result.unwrap(), value)
                    } else {
                        assert!(result.is_err())
                    }
                }
            })
            .unwrap();
    }
}
