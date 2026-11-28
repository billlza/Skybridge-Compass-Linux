//! Local policy for the lifetime and publication of an approved file. No file is sent to a scanning service.
use std::{
    io,
    process::{ExitStatus, Stdio},
    time::Duration,
};

/// Local scan choice for incoming files. Every enabled level scans archives and reports exceeded limits.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FileScanLevel {
    /// Check for known threats and normal ClamAV heuristics.
    #[default]
    Standard,
    /// Also reject encrypted documents and macros that cannot be inspected normally.
    Strict,
}

/// Settings captured when this file's transfer is authorized.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct LocalFilePolicy {
    /// Request a system sleep inhibitor for this active transfer only.
    pub keep_awake: bool,
    /// An absent value leaves scanning disabled.
    pub scan: Option<FileScanLevel>,
}

/// The system releases the inhibitor when its file descriptor closes.
pub struct SleepLease {
    #[cfg(target_os = "linux")]
    _fd: std::os::fd::OwnedFd,
}
impl SleepLease {
    /// A requested inhibitor must be acquired before the protected transfer starts.
    pub async fn acquire(requested: bool) -> io::Result<Option<Self>> {
        if !requested {
            return Ok(None);
        }
        #[cfg(target_os = "linux")]
        {
            let result = tokio::time::timeout(Duration::from_secs(4), async {
                let bus = zbus::Connection::system().await?;
                let manager = zbus::Proxy::new(
                    &bus,
                    "org.freedesktop.login1",
                    "/org/freedesktop/login1",
                    "org.freedesktop.login1.Manager",
                )
                .await?;
                let fd: zbus::OwnedFd = manager
                    .call(
                        "Inhibit",
                        &("sleep", "SkyBridge", "File transfer in progress", "block"),
                    )
                    .await?;
                Ok::<_, zbus::Error>(Self { _fd: fd.into() })
            })
            .await
            .map_err(|_| {
                io::Error::new(io::ErrorKind::TimedOut, "system sleep inhibition timed out")
            })?;
            result.map(Some).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "the desktop did not grant a sleep inhibitor for this file",
                )
            })
        }
        #[cfg(not(target_os = "linux"))]
        {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "no system sleep inhibitor on this platform",
            ))
        }
    }
}

impl FileScanLevel {
    pub(super) async fn inspect(self, file: &mut tokio::fs::File, size: u64) -> io::Result<()> {
        use tokio::io::AsyncSeekExt;
        if size > 256 * 1024 * 1024 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "file exceeds the configured local scan size limit",
            ));
        }
        file.seek(io::SeekFrom::Start(0)).await?;
        let input = file.try_clone().await?.into_std().await;
        // Give the scanner the held file, never an attacker-controlled argument or a destination name.
        let mut command = tokio::process::Command::new("/usr/bin/clamscan");
        command.args([
            "--no-summary",
            "--scan-archive=yes",
            "--alert-exceeds-max=yes",
            "--max-filesize=256M",
            "--max-scansize=512M",
            "--max-scantime=0",
        ]);
        if self == Self::Strict {
            command.args(["--alert-encrypted=yes", "--alert-macros=yes"]);
        }
        let mut child = command
            .arg("-")
            .stdin(Stdio::from(input))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .map_err(|error| {
                io::Error::new(error.kind(), "could not start the local ClamAV scanner")
            })?;
        match tokio::time::timeout(Duration::from_secs(22), child.wait()).await {
            Ok(status) => scan_outcome(status?),
            Err(_) => {
                child.kill().await?;
                Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "local malware scan timed out",
                ))
            }
        }
    }
}
fn scan_outcome(status: ExitStatus) -> io::Result<()> {
    match status.code() {
        Some(0) => Ok(()),
        Some(1) => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "the file was blocked by the local scanner",
        )),
        _ => Err(io::Error::other(
            "the local scanner did not complete successfully",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    #[test]
    fn only_a_clean_completed_scanner_exit_allows_publication() {
        use std::os::unix::process::ExitStatusExt;
        for (status, accepted) in [(0, true), (1 << 8, false), (2 << 8, false), (15, false)] {
            assert_eq!(scan_outcome(ExitStatus::from_raw(status)).is_ok(), accepted);
        }
    }
    #[tokio::test]
    async fn default_transfer_never_needs_system_sleep_permission() {
        assert!(SleepLease::acquire(false).await.unwrap().is_none());
    }
}
