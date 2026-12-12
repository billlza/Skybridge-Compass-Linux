//! Private X11 and session bus for GTK integration tests.
pub(crate) fn session(marker: &str, expected: &str) -> Option<std::path::PathBuf> {
    if std::env::var_os(marker).is_none() {
        let root = tempfile::tempdir().unwrap();
        let home = root.path();
        let test = std::thread::current().name().unwrap().to_owned();
        let result = std::process::Command::new("timeout")
            .args([
                "25s",
                "xvfb-run",
                "-a",
                "-s",
                "-screen 0 1024x768x24 -nolisten tcp",
                "dbus-run-session",
                "--",
            ])
            .arg(std::env::current_exe().unwrap())
            .args(["--exact", &test, "--nocapture"])
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap())
            .env("LANG", "C.UTF-8")
            .env("HOME", home)
            .env("TMPDIR", home)
            .env("XDG_RUNTIME_DIR", home)
            .env("GDK_BACKEND", "x11")
            .env("LIBGL_ALWAYS_SOFTWARE", "1")
            .env("GSK_RENDERER", "cairo")
            .env("GTK_A11Y", "none")
            .env(marker, home)
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&result.stdout);
        assert!(
            result.status.success() && stdout.lines().any(|s| s == expected),
            "{stdout}\n{}",
            String::from_utf8_lossy(&result.stderr)
        );
        return None;
    }

    let root = std::path::PathBuf::from(std::env::var_os(marker).unwrap());
    for name in ["TMPDIR", "HOME", "XDG_RUNTIME_DIR"] {
        assert_eq!(
            std::path::PathBuf::from(std::env::var_os(name).unwrap()),
            root
        );
    }
    let auth = std::path::PathBuf::from(std::env::var_os("XAUTHORITY").unwrap());
    assert!(auth.is_file() && auth.starts_with(&root) && auth.file_name().unwrap() == "Xauthority");
    assert_eq!(std::env::var("GDK_BACKEND").unwrap(), "x11");
    libadwaita::init().unwrap();
    assert!(std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_some());
    Some(root)
}
