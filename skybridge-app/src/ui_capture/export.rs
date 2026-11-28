//! Resolve a two-pixel-per-point backing surface at the archived logical size.
//! The first and last pixel centers coincide in the two grids. A center-of-bin
//! resize instead shifts the sample phase across the window, especially at text edges.

use gtk4::{gdk, glib, prelude::*};

// Downsampling by two gives a cubic reconstruction kernel an eight-pixel support.
fn cubic(distance: f32) -> f32 {
    let x = distance.abs();
    if x < 1.0 {
        (1.5 * x - 2.5) * x * x + 1.0
    } else if x < 2.0 {
        ((-0.5 * x + 2.5) * x - 4.0) * x + 2.0
    } else {
        0.0
    }
}

type Taps = [(usize, f32); 8];

fn axis(logical: usize) -> Vec<Taps> {
    let last = (2 * logical - 1) as isize;
    (0..logical)
        .map(|i| {
            let center = (i * last as usize) as f64 / (logical - 1) as f64;
            let start = center.floor() as isize - 3;
            let mut taps = std::array::from_fn(|n| {
                let pixel = start + n as isize;
                (
                    pixel.clamp(0, last) as usize,
                    cubic((center - pixel as f64) as f32 / 2.0),
                )
            });
            let sum: f32 = taps.iter().map(|(_, w)| w).sum();
            for (_, w) in &mut taps {
                *w /= sum;
            }
            taps
        })
        .collect()
}

pub(super) fn logical_texture(
    backing: &gdk::Texture,
    width: i32,
    height: i32,
) -> Result<gdk::Texture, String> {
    if width < 2 || height < 2 || backing.width() != 2 * width || backing.height() != 2 * height {
        return Err("backing surface must have exactly two pixels per logical point".into());
    }
    let (width, height) = (width as usize, height as usize);
    let format = gdk::MemoryFormat::R8g8b8a8Premultiplied;
    let mut reader = gdk::TextureDownloader::new(backing);
    reader.set_format(format);
    let (pixels, stride) = reader.download_bytes();
    if stride < 8 * width || pixels.len() < (2 * height - 1) * stride + 8 * width {
        return Err("GTK returned an incomplete RGBA backing surface".into());
    }

    let xs = axis(width);
    let mut rows = vec![[0.0_f32; 4]; 2 * height * width];
    for (y, row) in rows.chunks_exact_mut(width).enumerate() {
        let input = &pixels[y * stride..y * stride + width * 8];
        for (out, taps) in row.iter_mut().zip(&xs) {
            for &(x, weight) in taps {
                for (v, &channel) in out.iter_mut().zip(&input[4 * x..4 * x + 4]) {
                    *v += f32::from(channel) * weight;
                }
            }
        }
    }

    let mut output = Vec::with_capacity(width * height * 4);
    for taps in axis(height) {
        for x in 0..width {
            let mut pixel = [0.0; 4];
            for (y, weight) in taps {
                for (v, channel) in pixel.iter_mut().zip(rows[y * width + x]) {
                    *v += channel * weight;
                }
            }
            let [r, g, b, a] = pixel.map(|c| c.round().clamp(0.0, 255.0) as u8);
            output.extend_from_slice(&[r.min(a), g.min(a), b.min(a), a]);
        }
    }
    Ok(gdk::MemoryTexture::new(
        width as i32,
        height as i32,
        format,
        &glib::Bytes::from_owned(output),
        width * 4,
    )
    .upcast())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_linear_ramp_preserves_its_sample_centers_and_constant_coverage() {
        let taps = axis(1200);
        for (i, row) in taps.iter().enumerate() {
            let weight: f32 = row.iter().map(|v| v.1).sum();
            assert!((weight - 1.0).abs() < 0.00001);
            if (2..1198).contains(&i) {
                let value: f32 = row.iter().map(|(p, w)| *p as f32 * w).sum();
                let expected = (i * 2399) as f32 / 1199.0;
                assert!((value - expected).abs() < 0.001);
            }
        }
    }
}
