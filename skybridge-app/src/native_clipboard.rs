//! Bounded GDK input and output shared by the two authorized clipboard paths.
use gtk4::{gdk, glib, prelude::*};

pub(super) fn validate_image(mime: &str, data: &[u8]) -> Result<(), String> {
    if mime.starts_with("text/") {
        return Ok(());
    }
    let format = match mime {
        "image/png" => image::ImageFormat::Png,
        "image/jpeg" => image::ImageFormat::Jpeg,
        "image/tiff" => image::ImageFormat::Tiff,
        _ => return Err("unsupported clipboard image".into()),
    };
    let mut reader = image::ImageReader::with_format(std::io::Cursor::new(data), format);
    let mut limits = image::Limits::default();
    limits.max_image_width = Some(8192);
    limits.max_image_height = Some(8192);
    limits.max_alloc = Some(64 * 1024 * 1024);
    reader.limits(limits);
    reader
        .decode()
        .map_err(|_| "clipboard image is invalid or exceeds its decoded memory budget")?;
    Ok(())
}

pub(super) async fn read(
    clipboard: &gdk::Clipboard,
    accepted: &[&str],
    limit: usize,
) -> Result<(String, Vec<u8>), String> {
    let (stream, mime) = clipboard
        .read_future(accepted, glib::Priority::DEFAULT)
        .await
        .map_err(|e| e.to_string())?;
    let content = async {
        let mut data = Vec::new();
        loop {
            let next = stream
                .read_bytes_future(
                    (limit + 1 - data.len()).min(64 * 1024),
                    glib::Priority::DEFAULT,
                )
                .await
                .map_err(|e| e.to_string())?;
            if next.is_empty() {
                break;
            }
            data.extend_from_slice(&next);
            if data.len() > limit {
                return Err(format!("Clipboard content exceeds {limit} bytes"));
            }
        }
        Ok::<_, String>((mime.to_string(), data))
    }
    .await;
    let cleanup = stream
        .close_future(glib::Priority::DEFAULT)
        .await
        .map_err(|e| e.to_string());
    match (content, cleanup) {
        (Ok(payload), Ok(())) => Ok(payload),
        (Err(reason), Ok(())) | (Ok(_), Err(reason)) => Err(reason),
        (Err(reason), Err(cleanup)) => {
            Err(format!("{reason}; clipboard cleanup failed: {cleanup}"))
        }
    }
}

pub(super) fn provider(mime: &str, data: &[u8]) -> Result<gdk::ContentProvider, String> {
    validate_image(mime, data)?;
    // "text/plain" alone lets GDK assume the locale's legacy encoding.
    // A typed string gives GTK and other X11/Wayland clients an explicit
    // UTF-8 representation. URI lists remain inert plain text.
    let content = if mime.starts_with("text/") {
        let text = std::str::from_utf8(data).map_err(|_| "clipboard text is not UTF-8")?;
        gdk::ContentProvider::for_value(&text.to_value())
    } else {
        gdk::ContentProvider::for_bytes(mime, &glib::Bytes::from_owned(data.to_vec()))
    };
    Ok(content)
}
