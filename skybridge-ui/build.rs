fn main() {
    for file in ["egl_scene.c", "vector_scenes.c", "vector_scenes.h"] {
        println!("cargo:rerun-if-changed=src/weather/{file}");
    }
    let cairo = pkg_config::Config::new()
        .probe("cairo")
        .expect("GTK requires Cairo development headers");
    cc::Build::new()
        .includes(cairo.include_paths)
        .file("src/weather/egl_scene.c")
        .file("src/weather/vector_scenes.c")
        .compile("skybridge_weather_scene");
    println!("cargo:rustc-link-lib=EGL");
    println!("cargo:rustc-link-lib=GLESv2");
}
