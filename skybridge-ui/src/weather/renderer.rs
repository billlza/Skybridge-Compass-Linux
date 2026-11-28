//! The EGL handle is created, used and destroyed on one render worker.
use std::{
    ffi::{CStr, c_char, c_int, c_void},
    ptr::NonNull,
};

const FRAGMENT: &[u8] = include_bytes!("../../assets/weather/atmosphere.frag");
const CLOUD_NOISE: &[u8; 528 * 528 * 4] =
    include_bytes!("../../assets/weather/cloud_noise_volume.rgba");
unsafe extern "C" {
    fn sb_scene_create(
        source: *const c_char,
        length: c_int,
        noise: *const u8,
        error: *mut c_char,
        capacity: c_int,
    ) -> *mut c_void;
    fn sb_scene_draw(
        scene: *mut c_void,
        width: c_int,
        height: c_int,
        glass_only: c_int,
        params: *const f32,
        glass: *const f32,
        glasses: c_int,
        zones: *const f32,
        count: c_int,
        out: *mut u8,
        capacity: usize,
    ) -> c_int;
    fn sb_scene_destroy(scene: *mut c_void);
}

pub(super) struct Renderer(NonNull<c_void>);
pub(super) struct Layers {
    pub background: Vec<u8>,
    pub glass: Option<Vec<u8>>,
}
impl Renderer {
    pub fn new() -> Result<Self, String> {
        let mut error = [0 as c_char; 1024];
        // SAFETY: both static inputs outlive the call. The C side writes at most error.len() bytes.
        let handle = unsafe {
            sb_scene_create(
                FRAGMENT.as_ptr().cast(),
                FRAGMENT.len() as c_int,
                CLOUD_NOISE.as_ptr(),
                error.as_mut_ptr(),
                error.len() as c_int,
            )
        };
        NonNull::new(handle).map(Self).ok_or_else(|| {
            // The last element is reserved for termination, including a truncated driver diagnostic.
            error[1023] = 0;
            // SAFETY: the array contains a terminating NUL.
            unsafe { CStr::from_ptr(error.as_ptr()) }
                .to_string_lossy()
                .into_owned()
        })
    }
    pub fn render(&self, request: &Request) -> Result<Layers, String> {
        let background = self.render_pass(request, false)?;
        let glass = if matches!(request.params[1] as i32, 2 | 6) && !request.glass.is_empty() {
            Some(self.render_pass(request, true)?)
        } else {
            None
        };
        Ok(Layers { background, glass })
    }
    fn render_pass(&self, request: &Request, glass_only: bool) -> Result<Vec<u8>, String> {
        let (w, h) = request.size;
        if !(1..=2048).contains(&w)
            || !(1..=2048).contains(&h)
            || request.glass.len() > 12
            || request.zones.len() > 8
        {
            return Err("Out-of-range weather frame geometry".into());
        }
        let mut pixels = vec![0; w as usize * h as usize * 4];
        // SAFETY: the fixed-size array elements match the GLSL vector layout. The checked
        // extent matches the output allocation; both inputs and output are borrowed for this call.
        let ok = unsafe {
            sb_scene_draw(
                self.0.as_ptr(),
                w,
                h,
                i32::from(glass_only),
                request.params.as_ptr(),
                request.glass.as_ptr().cast(),
                request.glass.len() as c_int,
                request.zones.as_ptr().cast(),
                request.zones.len() as c_int,
                pixels.as_mut_ptr(),
                pixels.len(),
            )
        };
        if ok == 1 {
            Ok(pixels)
        } else {
            Err("Could not read the rendered weather frame".into())
        }
    }
}
impl Drop for Renderer {
    fn drop(&mut self) {
        // SAFETY: this renderer owns the unique handle on its creating thread.
        unsafe { sb_scene_destroy(self.0.as_ptr()) };
    }
}
#[derive(Clone)]
pub(super) struct Request {
    pub generation: u64,
    pub size: (i32, i32),
    pub params: [f32; 7],
    pub glass: Vec<[f32; 8]>,
    pub zones: Vec<[f32; 4]>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::weather::{WeatherKind, scene::frame_parameters};
    use image::{
        RgbImage, RgbaImage,
        imageops::{self, FilterType},
    };
    use std::path::Path;

    fn difference(left: &RgbImage, right: &RgbImage) -> f64 {
        assert_eq!(left.dimensions(), right.dimensions());
        left.as_raw()
            .iter()
            .zip(right.as_raw())
            .map(|(a, b)| f64::from(a.abs_diff(*b)))
            .sum::<f64>()
            / left.as_raw().len() as f64
    }
    fn frame(renderer: &Renderer, kind: WeatherKind, time: f32) -> RgbImage {
        let (size, params) =
            frame_parameters((kind, 15., Some(125)), (320, 240), 2., 1., time, true);
        let request = Request {
            generation: 1,
            size,
            params,
            zones: vec![],
            glass: vec![[
                44. / 320.,
                56. / 240.,
                230. / 320.,
                115. / 240.,
                18. / 240.,
                0.,
                0.,
                0.,
            ]],
        };
        let layers = renderer.render(&request).expect("normal Linux renderer");
        let mut img = RgbaImage::from_raw(size.0 as u32, size.1 as u32, layers.background).unwrap();
        if let Some(glass) = layers.glass {
            assert!(
                glass.as_chunks::<4>().0.iter().any(|p| p[3] > 0),
                "wet-glass pass is empty"
            );
            let overlay = RgbaImage::from_raw(img.width(), img.height(), glass).unwrap();
            imageops::overlay(&mut img, &overlay, 0, 0);
        }
        let background = [9_u8, 17, 29];
        let composed = RgbImage::from_fn(img.width(), img.height(), |x, y| {
            let p = img.get_pixel(x, y);
            let a = u32::from(p[3]);
            image::Rgb(std::array::from_fn(|i| {
                ((u32::from(p[i]) * a + u32::from(background[i]) * (255 - a) + 127) / 255) as u8
            }))
        });
        imageops::resize(&composed, 320, 240, FilterType::Triangle)
    }
    #[test]
    fn live_provider_codes_match_the_mac_at_rest_and_in_motion() {
        let renderer = Renderer::new().expect("initialize offscreen EGL on native Linux");
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/weather-mac");
        for (code, name, time) in [
            (0, "clear", 2.4),
            (3, "cloudy", 2.4),
            (81, "rainy", 2.4),
            (73, "snowy", 2.4),
            (45, "foggy", 2.4),
            (143, "haze", 2.4),
            (95, "stormy", 9.36),
        ] {
            let kind = WeatherKind::reported(Some(code), "");
            let first = frame(&renderer, kind, 0.);
            let moving = frame(&renderer, kind, time);
            for (suffix, actual) in [("", &first), ("-motion", &moving)] {
                let reference = image::open(root.join(format!("{name}{suffix}.png")))
                    .unwrap()
                    .into_rgb8();
                let mae = difference(&reference, actual);
                println!("{name}{suffix} RGB mean absolute error {mae:.5}/255");
                assert!(
                    mae <= 2.0,
                    "{name}{suffix}: mean absolute RGB error {mae}/255"
                );
            }
            assert!(
                difference(&first, &moving) >= 0.015,
                "{name} did not animate"
            );
        }
    }
}
