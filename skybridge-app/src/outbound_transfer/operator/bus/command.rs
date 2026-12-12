//! These commands address an already-running app. Do not load another
//! identity, bootstrap a GUI or activate a replacement application.
use super::*;

const USAGE: &str = "skybridge-compass crossnet file recipients [--json]\nskybridge-compass crossnet file send <path> --to <file-reference> [--approval device] [--timeout-seconds 1..3600] [--json]";
pub(super) enum Action {
    List,
    Send {
        reference: String,
        path: String,
        seconds: u32,
    },
}

fn parse(args: &[String]) -> Result<(Action, bool), &'static str> {
    let mut rest = args.iter().map(String::as_str);
    let method = rest.next().ok_or(USAGE)?;
    let mut path = None;
    let mut to = None;
    let mut seconds = None;
    let mut device = false;
    let mut json = false;
    while let Some(flag) = rest.next() {
        match flag {
            "--json" if !json => json = true,
            "--to" if to.is_none() => {
                to = Some(rest.next().filter(|v| is_reference(v)).ok_or(USAGE)?)
            }
            "--approval" if !device && rest.next() == Some("device") => device = true,
            "--timeout-seconds" if seconds.is_none() => {
                seconds = Some(
                    rest.next()
                        .and_then(|v| v.parse::<u32>().ok())
                        .filter(|v| (1..=3600).contains(v))
                        .ok_or(USAGE)?,
                );
            }
            name if !name.starts_with('-') && !name.is_empty() && path.is_none() => {
                path = Some(name)
            }
            _ => return Err(USAGE),
        }
    }
    let command = match (method, path, to) {
        ("recipients", None, None) if !device && seconds.is_none() => Action::List,
        ("send", Some(path), Some(reference)) => Action::Send {
            reference: reference.into(),
            path: path.into(),
            seconds: seconds.unwrap_or(600),
        },
        _ => return Err(USAGE),
    };
    Ok((command, json))
}

async fn endpoint(connection: &gio::DBusConnection) -> Result<String, &'static str> {
    let (name,) = connection
        .call_future(
            Some(BUS),
            BUS_PATH,
            BUS,
            "GetNameOwner",
            Some(&(crate::APP_ID,).to_variant()),
            None,
            gio::DBusCallFlags::NO_AUTO_START,
            3000,
        )
        .await
        .map_err(|_| "Start SkyBridge Compass in this desktop session first.")?
        .get::<(String,)>()
        .ok_or("invalid_app_owner")?;
    require_user(connection, &name).await?;
    Ok(name)
}

async fn call(
    connection: &gio::DBusConnection,
    name: &str,
    method: &str,
    args: glib::Variant,
    seconds: u32,
) -> Result<String, &'static str> {
    let data = connection
        .call_future(
            Some(name),
            PATH,
            INTERFACE,
            method,
            Some(&args),
            None,
            gio::DBusCallFlags::NO_AUTO_START,
            (seconds as i32) * 1000,
        )
        .await
        .map_err(|error| {
            if gio::DBusError::remote_error(&error).as_deref() == Some("com.skybridge.FileError") {
                let reason = error.message().rsplit(": ").next().unwrap_or("");
                for safe in [
                    "file_recipient_no_longer_current",
                    "file_transfer_disabled",
                    "paused_transfer_pending",
                    "file_transfer_busy",
                    "transfer_failed",
                    "transfer_timed_out",
                    "regular_absolute_file_required",
                    UNKNOWN,
                ] {
                    if reason == safe {
                        return safe;
                    }
                }
            }
            if method == "Send" {
                UNKNOWN
            } else {
                "app_file_commands_unavailable"
            }
        })?;
    let (body,) = data.get::<(String,)>().ok_or("invalid_file_result")?;
    if body.len() > 1_048_576 {
        return Err("invalid_file_result");
    }
    Ok(body)
}

pub(super) async fn execute(action: Action, json: bool) -> Result<String, &'static str> {
    let connection = gio::bus_get_future(gio::BusType::Session)
        .await
        .map_err(|_| "desktop_session_unavailable")?;
    let owner = endpoint(&connection).await?;
    let body = call(&connection, &owner, "Recipients", ().to_variant(), 5).await?;
    let catalog: Catalog = serde_json::from_str(&body).map_err(|_| "invalid_file_catalog")?;
    catalog.check()?;
    match action {
        Action::List if json => Ok(body),
        Action::List if catalog.recipients.is_empty() => {
            Ok("No authenticated file recipients.".into())
        }
        Action::List => Ok(catalog
            .recipients
            .into_iter()
            .map(|r| format!("{}  {}  {}", r.name, r.transport, r.device_ref))
            .collect::<Vec<_>>()
            .join("\n")),
        Action::Send {
            reference,
            path,
            seconds,
        } => {
            let selected = catalog.select(&reference)?;
            let path = std::path::absolute(path).map_err(|_| "invalid_file_path")?;
            require_source(&path)?;
            // Match the receipt against the calling process's selection,
            // independently of the app's descriptor and its transmitted digest.
            let local = path.clone();
            let (size, hash) = gio::spawn_blocking(move || {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .map_err(|_| "source_validation_unavailable")?;
                runtime.block_on(async move {
                    let file = tokio::time::timeout(
                        Duration::from_secs(u64::from(seconds)),
                        PreparedOutgoingFile::open(&local),
                    )
                    .await
                    .map_err(|_| "source_validation_timed_out")?
                    .map_err(|_| "source_unavailable")?;
                    let info = file.metadata();
                    Ok::<_, &'static str>((
                        info.size,
                        info.hash.clone().ok_or("source_hash_missing")?,
                    ))
                })
            })
            .await
            .map_err(|_| "source_validation_failed")??;
            let path = path.to_str().ok_or("file_path_requires_utf8")?;
            let data = call(
                &connection,
                &owner,
                "Send",
                (reference.as_str(), path, seconds).to_variant(),
                seconds + 15,
            )
            .await?;
            let result: Receipt = serde_json::from_str(&data).map_err(|_| UNKNOWN)?;
            result.check(&reference, &selected.transport)?;
            if size != result.delivery.bytes || hash != result.delivery.sha256 {
                return Err(UNKNOWN);
            }
            if json {
                Ok(data)
            } else {
                Ok(format!(
                    "Verified receipt   {} bytes   SHA-256 {}",
                    size, result.delivery.sha256
                ))
            }
        }
    }
}

pub(crate) fn run_command() -> Option<glib::ExitCode> {
    let mut args = std::env::args_os().skip(1);
    if args.next().as_deref() != Some(std::ffi::OsStr::new("crossnet")) {
        return None;
    }
    let result = (|| {
        if args.next().as_deref() != Some(std::ffi::OsStr::new("file")) {
            return Err(USAGE);
        }
        let words = args
            .map(|s| s.into_string().map_err(|_| "file_path_requires_utf8"))
            .collect::<Result<Vec<_>, _>>()?;
        if words == ["--help"] {
            return Ok(USAGE.into());
        }
        let (action, json) = parse(&words)?;
        glib::MainContext::default().block_on(execute(action, json))
    })();
    Some(match result {
        Ok(message) => {
            println!("{message}");
            glib::ExitCode::SUCCESS
        }
        Err(reason) => {
            eprintln!("{reason}");
            glib::ExitCode::FAILURE
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn receiver_decides_and_session_reference_must_be_explicit_and_unique() {
        let target = format!("file-{}", "a".repeat(64));
        let words = |v: &str| {
            v.split_ascii_whitespace()
                .map(str::to_string)
                .collect::<Vec<_>>()
        };
        assert!(matches!(
            parse(&words("recipients --json")),
            Ok((Action::List, true))
        ));
        let send = format!("send /tmp/source --to {target}");
        assert!(matches!(
            parse(&words(&send)),
            Ok((Action::Send { .. }, false))
        ));
        assert!(
            parse(&words(&format!(
                "{send} --approval device --timeout-seconds 3600 --json"
            )))
            .is_ok()
        );
        for bad in [
            "--approval allow",
            "--approval deny",
            "--approval prompt",
            "--to ref",
            "--timeout-seconds 0",
            "--timeout-seconds 3601",
            "another-file",
            "--json --json",
        ] {
            assert!(parse(&words(&format!("{send} {bad}"))).is_err(), "{bad}");
        }
        for bad in [
            "send /tmp/file --to same-room",
            "send /tmp/file",
            "recipients --approval device",
            "send --to",
        ] {
            assert!(parse(&words(bad)).is_err());
        }
    }
}
