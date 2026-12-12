//! A QR only supplies an invitation. The session owner still validates admission,
//! the authenticated key and both parties' six-digit comparison.
use crate::utils::localized_text as tr;
use gtk4::{self as gtk, gio, glib, prelude::*};
use qrcodegen::{QrCode, QrCodeEcc};
use std::{
    cell::RefCell,
    io::{Cursor, Read},
    path::Path,
    rc::Rc,
    time::Duration,
};

const MAX_IMAGE: usize = 8 * 1024 * 1024;
fn scan(path: &Path) -> Result<String, String> {
    let file = std::fs::File::open(path)
        .map_err(|_| tr("图片不可读", "Could not open image", "画像を開けません"))?;
    if !file
        .metadata()
        .map_err(|_| "Cannot read image metadata")?
        .is_file()
    {
        return Err("Choose a regular image file".into());
    }
    let mut data = Vec::new();
    file.take((MAX_IMAGE + 1) as u64)
        .read_to_end(&mut data)
        .map_err(|_| "Cannot read image")?;
    if data.len() > MAX_IMAGE {
        return Err(tr(
            "图片不能超过 8 MiB",
            "Choose an image under 8 MiB",
            "8 MiB以下の画像を選択",
        )
        .into());
    }
    let reader = || {
        image::ImageReader::new(Cursor::new(&data))
            .with_guessed_format()
            .map_err(|_| "Unknown image format")
    };
    let (w, h) = reader()?
        .into_dimensions()
        .map_err(|_| "Unsupported image")?;
    if w == 0 || h == 0 || u64::from(w) * u64::from(h) > 6_000_000 || w > 4096 || h > 4096 {
        return Err(tr(
            "图片分辨率过大",
            "Image resolution exceeds the limit",
            "画像の解像度が高すぎます",
        )
        .into());
    }
    let gray = reader()?
        .decode()
        .map_err(|_| "Could not decode image")?
        .into_luma8();
    decode_gray(&gray, w as usize, h as usize)?.ok_or_else(|| {
        tr(
            "未找到可读取的二维码",
            "No readable QR code found",
            "読み取り可能なQRコードがありません",
        )
        .into()
    })
}
pub(super) fn decode_gray(
    gray: &[u8],
    width: usize,
    height: usize,
) -> Result<Option<String>, String> {
    let mut detector = quircs::Quirc::default();
    let mut grids = detector.identify(width, height, gray);
    let Some(qr) = grids.next() else {
        return Ok(None);
    };
    if grids.next().is_some() {
        return Err(tr(
            "请只选择一个二维码",
            "Choose an image with one QR code",
            "QRコードが一つの画像を選択",
        )
        .into());
    }
    let Some(code) = qr.ok().and_then(|candidate| candidate.decode().ok()) else {
        return Ok(None);
    };
    let bytes = code.payload;
    let url = String::from_utf8(bytes).map_err(|_| "Invalid QR text")?;
    if url.len() > 2048 || !url.starts_with("skybridge://") {
        return Err(tr(
            "这不是 SkyBridge 连接邀请",
            "This is not a SkyBridge invitation",
            "SkyBridgeの接続招待ではありません",
        )
        .into());
    }
    Ok(Some(url))
}
fn qr_pixels(link: &str, limit: Option<i32>) -> Result<(i32, Vec<u8>), String> {
    let code = QrCode::encode_text(link, QrCodeEcc::Medium)
        .map_err(|_| "QR invitation exceeds capacity")?;
    // Use a four-module white border and an integral module scale.
    let block = match limit {
        None => 4,
        Some(max) => (max / (code.size() + 8)).min(6),
    };
    if block < 2 {
        return Err("QR code cannot be rendered legibly at this size".into());
    }
    let size = (code.size() + 8) * block;
    let mut pixels = Vec::with_capacity((size * size * 3) as usize);
    for y in 0..size {
        for x in 0..size {
            let v = if code.get_module(x / block - 4, y / block - 4) {
                0
            } else {
                255
            };
            pixels.extend_from_slice(&[v; 3]);
        }
    }
    Ok((size, pixels))
}

fn texture(link: &str) -> Result<gtk::gdk::MemoryTexture, String> {
    texture_for_size(link, None)
}

pub(super) fn texture_for_size(
    link: &str,
    limit: Option<i32>,
) -> Result<gtk::gdk::MemoryTexture, String> {
    let (size, pixels) = qr_pixels(link, limit)?;
    Ok(gtk::gdk::MemoryTexture::new(
        size,
        size,
        gtk::gdk::MemoryFormat::R8g8b8,
        &glib::Bytes::from_owned(pixels),
        size as usize * 3,
    ))
}

pub struct QrPage {
    pub widget: gtk::Box,
    pub generate: gtk::Button,
    pub select: gtk::Button,
    camera: gtk::Button,
    status: gtk::Label,
    scan_status: gtk::Label,
    scan_owner: RefCell<Option<String>>,
    image: gtk::Picture,
    owner: RefCell<Option<String>>,
    timer: RefCell<Option<glib::SourceId>>,
}
impl QrPage {
    pub(super) fn new() -> Rc<Self> {
        let widget = gtk::Box::new(gtk::Orientation::Vertical, 16);
        widget.add_css_class("discovery-card");
        let heading = gtk::Label::builder()
            .label(tr(
                "跨网络二维码",
                "Cross-network QR code",
                "ネットワーク間QRコード",
            ))
            .xalign(0.)
            .build();
        heading.add_css_class("title-3");
        widget.append(&heading);
        let status = gtk::Label::builder()
            .label(tr(
                "生成限时二维码，供另一台设备扫描。",
                "Create a temporary QR code or open the other device’s QR image.",
                "この端末のQRコードを作成するか、相手のQR画像を開きます。",
            ))
            .xalign(0.)
            .wrap(true)
            .build();
        let image = gtk::Picture::builder()
            .visible(false)
            .can_shrink(true)
            .halign(gtk::Align::Start)
            .build();
        crate::theme::register_scaled_size(&image, Some(280), Some(280));
        let columns = gtk::Box::new(gtk::Orientation::Horizontal, 16);
        columns.set_homogeneous(true);
        let host = gtk::Box::new(gtk::Orientation::Vertical, 10);
        let scan = gtk::Box::new(gtk::Orientation::Vertical, 10);
        let generate =
            gtk::Button::with_label(tr("生成二维码", "Create QR code", "QRコードを作成"));
        let camera =
            gtk::Button::with_label(tr("使用摄像头扫描", "Scan with camera", "カメラで読み取る"));
        camera.set_sensitive(false);
        let select =
            gtk::Button::with_label(tr("扫描二维码图片…", "Scan QR image…", "QR画像を読み取る…"));
        let scan_status = gtk::Label::builder()
            .label(tr(
                "选择对方分享的二维码图片。",
                "Choose a QR image shared by the other device.",
                "相手が共有したQR画像を選択してください。",
            ))
            .wrap(true)
            .xalign(0.)
            .build();
        for (panel, title, description, button) in [
            (
                &host,
                tr(
                    "本机二维码",
                    "This device’s QR code",
                    "このデバイスのQRコード",
                ),
                &status,
                &generate,
            ),
            (
                &scan,
                tr("扫描二维码", "Scan a QR code", "QRコードを読み取る"),
                &scan_status,
                &select,
            ),
        ] {
            panel.add_css_class("qr-column");
            let title = gtk::Label::builder().label(title).xalign(0.).build();
            title.add_css_class("heading");
            panel.append(&title);
            panel.append(description);
            button.set_halign(gtk::Align::Start);
            if panel == &scan {
                camera.set_halign(gtk::Align::Start);
                panel.append(&camera);
            }
            panel.append(button);
            columns.append(panel);
        }
        host.append(&image);
        widget.append(&columns);
        Rc::new(Self {
            widget,
            generate,
            select,
            camera,
            status,
            scan_status,
            scan_owner: RefCell::default(),
            image,
            owner: RefCell::new(None),
            timer: RefCell::new(None),
        })
    }
    pub fn bind_scanner(self: &Rc<Self>, parent: &gtk::Window, opened: impl Fn(String) + 'static) {
        self.camera.set_sensitive(true);
        let parent = parent.downgrade();
        let page = Rc::downgrade(self);
        let opened: Rc<dyn Fn(String)> = Rc::new(opened);
        let camera_parent = parent.clone();
        let camera_page = page.clone();
        let camera_open = opened.clone();
        self.camera.connect_clicked(move |_| {
            if let (Some(parent), Some(page)) = (camera_parent.upgrade(), camera_page.upgrade())
                && let Err(reason) = super::discovery_camera::show(&parent, camera_open.clone())
            {
                page.reject_scan(&reason);
            }
        });
        self.select.connect_clicked(move |button| {
            let (Some(parent), Some(page)) = (parent.upgrade(), page.upgrade()) else {
                return;
            };
            let button = button.clone();
            button.set_sensitive(false);
            let opened = opened.clone();
            glib::MainContext::default().spawn_local(async move {
                let filters = gio::ListStore::new::<gtk::FileFilter>();
                let filter = gtk::FileFilter::new();
                filter.add_mime_type("image/png");
                filter.add_mime_type("image/jpeg");
                filters.append(&filter);
                let dialog = gtk::FileDialog::builder()
                    .modal(true)
                    .title(tr("扫描二维码图片", "Scan QR image", "QR画像を読み取る"))
                    .filters(&filters)
                    .build();
                let result = dialog.open_future(Some(&parent)).await;
                let result = match result {
                    Ok(file) => match file.path() {
                        Some(path) => gio::spawn_blocking(move || scan(&path))
                            .await
                            .map_err(|_| "QR reader failed".to_string())
                            .and_then(|r| r),
                        None => Err("Choose a local image".into()),
                    },
                    Err(e) if e.matches(gtk::DialogError::Dismissed) => {
                        button.set_sensitive(true);
                        return;
                    }
                    Err(e) => Err(e.to_string()),
                };
                button.set_sensitive(true);
                match result {
                    Ok(link) => {
                        page.scan_status.set_text(tr(
                            "正在验证连接邀请",
                            "Validating invitation",
                            "招待を検証中",
                        ));
                        opened(link)
                    }
                    Err(reason) => page.scan_status.set_text(&reason),
                }
            });
        });
    }
    /// Only feedback for the currently scanned invitation belongs in the scanner pane.
    pub fn start_scan(&self, room: &str) {
        self.scan_owner.replace(Some(room.to_owned()));
        self.scan_status.set_text(tr(
            "已读取二维码，正在连接对方。",
            "Invitation read; connecting to the peer.",
            "QRコードを読み取りました。相手に接続しています。",
        ));
    }
    pub fn reject_scan(&self, reason: &str) {
        self.scan_owner.replace(None);
        self.scan_status.set_text(reason);
    }
    pub fn update_scan(&self, room: Option<&str>, message: &str, terminal: bool) {
        if room.is_none() || room != self.scan_owner.borrow().as_deref() {
            return;
        }
        self.scan_status.set_text(message);
        if terminal {
            self.scan_owner.replace(None);
        }
    }

    pub fn set_status(&self, text: &str) {
        self.status.set_text(text);
    }
    pub fn display(self: &Rc<Self>, owner: &str, link: Option<&str>, remaining: Duration) {
        if link.is_none() && self.owner.borrow().as_deref() != Some(owner) {
            return;
        }
        if let Some(id) = self.timer.borrow_mut().take() {
            id.remove();
        }
        self.owner.replace(None);
        self.image.set_paintable(gtk::gdk::Paintable::NONE);
        self.image.set_visible(false);
        if let Some(link) = link.filter(|_| !remaining.is_zero()) {
            match texture(link) {
                Ok(t) => {
                    self.owner.replace(Some(owner.into()));
                    self.image.set_paintable(Some(&t));
                    self.image.set_visible(true);
                    self.status.set_text(tr(
                        "请让对方扫描，再核对两端的六位数。",
                        "Scan on the other device, then compare the six digits.",
                        "相手の端末で読み取り、両方の6桁を確認してください。",
                    ));
                    let page = Rc::downgrade(self);
                    *self.timer.borrow_mut() =
                        Some(glib::timeout_add_local_once(remaining, move || {
                            if let Some(p) = page.upgrade() {
                                p.timer.borrow_mut().take();
                                p.owner.replace(None);
                                p.image.set_paintable(gtk::gdk::Paintable::NONE);
                                p.image.set_visible(false);
                                p.status.set_text(tr(
                                    "二维码已过期",
                                    "QR code expired",
                                    "QRコードの期限が切れました",
                                ));
                            }
                        }));
                }
                Err(e) => self.status.set_text(&e),
            }
        } else {
            self.status.set_text(tr(
                "二维码已失效",
                "QR invitation ended",
                "QR招待は終了しました",
            ));
        }
    }
}
impl Drop for QrPage {
    fn drop(&mut self) {
        if let Some(id) = self.timer.get_mut().take() {
            id.remove();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn lan_share_decodes_the_displayed_modules_with_a_real_quiet_zone() {
        let route = format!(
            "skybridge://lan/v1/MTkyLjE2OC4xLjU1/4545/dGVzdC1kZXZpY2U/{}/RGVzayAx/linux",
            "ab".repeat(32)
        );
        let (size, pixels) = super::qr_pixels(&route, Some(280)).unwrap();
        let gray = pixels.iter().step_by(3).copied().collect::<Vec<_>>();
        let n = size as usize;
        assert!(n <= 280 && gray.len() == n * n);
        let border = gray
            .chunks_exact(n)
            .take_while(|row| row.iter().all(|&v| v == 255))
            .count();
        assert!(border >= 8 && border.is_multiple_of(4));
        assert_eq!(
            super::decode_gray(&gray, n, n).unwrap().as_deref(),
            Some(route.as_str())
        );
    }

    #[test]
    fn scanner_decodes_a_generated_skybridge_invitation_and_rejects_other_qr_text() {
        let path = std::env::temp_dir().join(format!("skybridge-qr-{}.png", std::process::id()));
        for text in ["skybridge://connect/example", "https://example.org/"] {
            let code = QrCode::encode_text(text, QrCodeEcc::Medium).unwrap();
            let size = (code.size() as u32 + 8) * 6;
            let img = image::GrayImage::from_fn(size, size, |x, y| {
                image::Luma([if code.get_module(x as i32 / 6 - 4, y as i32 / 6 - 4) {
                    0u8
                } else {
                    255
                }])
            });
            img.save(&path).unwrap();
            if text.starts_with("skybridge:") {
                assert_eq!(scan(&path).unwrap(), text)
            } else {
                assert!(scan(&path).is_err())
            }
        }
        std::fs::remove_file(path).unwrap();
    }
}
