//! X11 depth is not its wire storage width: 24-bit visuals commonly use 32 bpp.
use super::super::CaptureError;
use x11rb::protocol::xproto::{ImageOrder, Screen, Setup, VisualClass};

#[derive(Clone, Copy)]
pub(super) struct PixelLayout {
    pub depth: u8,
    bits: u8,
    pad: u8,
    little_endian: bool,
    masks: [u32; 3],
}

impl PixelLayout {
    pub fn from_setup(setup: &Setup, screen: &Screen) -> Result<Self, CaptureError> {
        let format = setup
            .pixmap_formats
            .iter()
            .find(|f| f.depth == screen.root_depth)
            .ok_or_else(|| CaptureError::X11("Missing root pixmap format".into()))?;
        let visual = screen
            .allowed_depths
            .iter()
            .flat_map(|d| &d.visuals)
            .find(|v| v.visual_id == screen.root_visual)
            .ok_or_else(|| CaptureError::X11("Missing root visual".into()))?;
        if visual.class != VisualClass::TRUE_COLOR {
            return Err(CaptureError::X11(
                "Capture requires a TrueColor root visual".into(),
            ));
        }
        let layout = Self {
            depth: screen.root_depth,
            bits: format.bits_per_pixel,
            pad: format.scanline_pad,
            little_endian: setup.image_byte_order == ImageOrder::LSB_FIRST,
            masks: [visual.red_mask, visual.green_mask, visual.blue_mask],
        };
        layout.validate()?;
        Ok(layout)
    }

    fn validate(self) -> Result<(), CaptureError> {
        let valid_mask = |mask: u32| {
            let shifted = mask.checked_shr(mask.trailing_zeros()).unwrap_or(0);
            mask != 0
                && mask.count_ones() <= 16
                && shifted & (shifted + 1) == 0
                && (self.bits == 32 || mask < (1_u32 << self.bits))
        };
        if !matches!(self.bits, 16 | 24 | 32)
            || !matches!(self.pad, 8 | 16 | 32)
            || self.masks.iter().any(|mask| !valid_mask(*mask))
            || self.masks[0] & self.masks[1] != 0
            || self.masks[0] & self.masks[2] != 0
            || self.masks[1] & self.masks[2] != 0
        {
            return Err(CaptureError::X11("Unsupported X11 pixel layout".into()));
        }
        Ok(())
    }

    fn stride(self, width: u32) -> Result<usize, CaptureError> {
        (width as usize)
            .checked_mul(self.bits as usize)
            .and_then(|bits| bits.checked_add(self.pad as usize - 1))
            .map(|bits| bits / self.pad as usize * (self.pad as usize / 8))
            .ok_or_else(|| CaptureError::X11("X11 scanline size overflow".into()))
    }

    pub fn buffer_size(self, width: u32, height: u32) -> Result<usize, CaptureError> {
        if width == 0 || height == 0 || width > u32::from(u16::MAX) || height > u32::from(u16::MAX)
        {
            return Err(CaptureError::X11("Invalid X11 image dimensions".into()));
        }
        self.stride(width)?
            .checked_mul(height as usize)
            .ok_or_else(|| CaptureError::X11("X11 image size overflow".into()))
    }

    pub fn decode(self, source: &[u8], width: u32, height: u32) -> Result<Vec<u8>, CaptureError> {
        let expected = self.buffer_size(width, height)?;
        let stride = self.stride(width)?;
        if source.len() != expected {
            return Err(CaptureError::X11(
                "X11 image has an invalid byte length".into(),
            ));
        }
        let output_size = (width as usize)
            .checked_mul(height as usize)
            .and_then(|n| n.checked_mul(4))
            .ok_or_else(|| CaptureError::X11("BGRA image size overflow".into()))?;
        let mut output = Vec::with_capacity(output_size);
        let bytes = self.bits as usize / 8;
        for row in source.chunks_exact(stride) {
            for pixel in row[..width as usize * bytes].chunks_exact(bytes) {
                let value = if self.little_endian {
                    pixel
                        .iter()
                        .enumerate()
                        .fold(0_u32, |v, (i, b)| v | (u32::from(*b) << (i * 8)))
                } else {
                    pixel.iter().fold(0_u32, |v, b| (v << 8) | u32::from(*b))
                };
                for mask in self.masks.into_iter().rev() {
                    let maximum = mask >> mask.trailing_zeros();
                    let component = (value & mask) >> mask.trailing_zeros();
                    output.push(((component * 255 + maximum / 2) / maximum) as u8);
                }
                output.push(255);
            }
        }
        Ok(output)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn rgb(bits: u8, little_endian: bool) -> PixelLayout {
        PixelLayout {
            depth: 24,
            bits,
            pad: 32,
            little_endian,
            masks: [0xff0000, 0xff00, 0xff],
        }
    }
    #[test]
    fn depth_24_uses_server_advertised_32_bit_storage() {
        let layout = rgb(32, true);
        assert_eq!(layout.buffer_size(1280, 800).unwrap(), 4_096_000);
        assert_eq!(
            layout.decode(&[0x44, 0x22, 0xcc, 0], 1, 1).unwrap(),
            [0x44, 0x22, 0xcc, 255]
        );
        assert!(layout.decode(&[0x44, 0x22, 0xcc], 1, 1).is_err());
    }
    #[test]
    fn packed_rgb_rows_have_padding_and_big_endian_order() {
        assert_eq!(
            rgb(24, false)
                .decode(&[0xcc, 0x22, 0x44, 0, 0, 0xff, 0, 0], 1, 2)
                .unwrap(),
            [0x44, 0x22, 0xcc, 255, 0, 255, 0, 255]
        );
    }
    #[test]
    fn rgb565_is_normalized_and_alpha_is_opaque() {
        let layout = PixelLayout {
            depth: 16,
            bits: 16,
            pad: 32,
            little_endian: true,
            masks: [0xf800, 0x7e0, 0x1f],
        };
        layout.validate().unwrap();
        assert_eq!(
            layout.decode(&[0, 0xf8, 0, 0], 1, 1).unwrap(),
            [0, 0, 255, 255]
        );
    }
    #[test]
    fn overlapping_and_noncontiguous_masks_fail() {
        let mut layout = rgb(32, true);
        layout.masks[0] = 0xff00;
        assert!(layout.validate().is_err());
        layout.masks[0] = 0xff0001;
        assert!(layout.validate().is_err());
    }
}
