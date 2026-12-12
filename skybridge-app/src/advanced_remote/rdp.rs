//! Run only the distribution's installed X11 client. No shell, password
//! argument, stored credential, certificate prompt or classic RDP security.
use super::Target;
use std::{io, path::Path, process::Stdio, time::Duration};
use tokio::{io::AsyncWriteExt, process::Command, sync::watch, time::timeout};
use zeroize::Zeroize;

fn arguments(input: &Target) -> Result<Vec<String>, String> {
    let host =
        skybridge_desktop_remote::normalize_host(&input.address).map_err(|e| e.to_string())?;
    if input.port == 0
        || input.username.trim().is_empty()
        || input.username.len() > 255
        || input.username.chars().any(char::is_control)
        || input.password.len() > 16384
        || input.password.contains(['\r', '\n', '\0'])
    {
        return Err("Invalid RDP port or credentials".into());
    }
    let address = if host.contains(':') {
        format!("[{host}]")
    } else {
        host
    };
    Ok(vec![
        format!("/v:{address}:{}", input.port),
        format!("/u:{}", input.username),
        "/sec:nla".into(),
        "/cert:deny".into(),
        "/from-stdin:force".into(),
        "-clipboard".into(),
        "+dynamic-resolution".into(),
        "/timeout:10000".into(),
    ])
}
pub(super) async fn launch(
    mut input: Target,
    mut cancel: watch::Receiver<bool>,
    opened: tokio::sync::oneshot::Sender<()>,
) -> Result<(), String> {
    let program=["/usr/bin/xfreerdp3","/usr/bin/xfreerdp"].into_iter().find(|p|Path::new(p).is_file())
        .ok_or_else(||"FreeRDP is required for RDP. Install freerdp3-x11 or freerdp2-x11 from your distribution.".to_string())?;
    if *cancel.borrow() {
        return Ok(());
    }
    let args = arguments(&input)?;
    let profile = tempfile::tempdir().map_err(|e| e.to_string())?;
    // Do not import cookies or accepted certificate exceptions from other sessions.
    let mut cmd = Command::new(program);
    cmd.args(args)
        .env("XDG_CONFIG_HOME", profile.path())
        .env_remove("LD_LIBRARY_PATH")
        .env_remove("LD_PRELOAD")
        .env_remove("FREERDP_ASKPASS")
        .stdin(Stdio::piped())
        .stderr(Stdio::null())
        .stdout(Stdio::null())
        .kill_on_drop(true);
    let mut process = cmd.spawn().map_err(|e| format!("FreeRDP: {e}"))?;
    let mut pipe = process
        .stdin
        .take()
        .ok_or_else(|| "FreeRDP credential pipe unavailable".to_string())?;
    let written = timeout(Duration::from_secs(5), async {
        pipe.write_all(input.password.as_bytes()).await?;
        pipe.write_all(b"\n").await?;
        pipe.shutdown().await
    })
    .await;
    input.password.zeroize();
    drop(pipe);
    let result:Result<(),String>=async{
        written.map_err(|_|"FreeRDP credential input timed out".to_string())?.map_err(|e|e.to_string())?;
        opened.send(()).map_err(|_|"RDP session owner closed".to_string())?;
        tokio::select!{
            biased;
            _=cancel.changed()=>Ok(()),
            status=process.wait()=>{
                let status=status.map_err(|e|e.to_string())?;
                if status.success(){Ok(())}else{Err(format!("FreeRDP ended ({status}). Check the server certificate, address and account."))}
            }
        }
    }.await;
    if process.try_wait().map_err(|e| e.to_string())?.is_none() {
        timeout(Duration::from_secs(3), process.kill())
            .await
            .map_err(|_| {
                io::Error::new(io::ErrorKind::TimedOut, "FreeRDP did not exit").to_string()
            })?
            .map_err(|e| format!("FreeRDP shutdown: {e}"))?;
    }
    profile
        .close()
        .map_err(|e| format!("FreeRDP profile cleanup: {e}"))?;
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rdp_has_no_password_argument_or_certificate_override() {
        let mut input = Target {
            mode: super::super::Mode::Rdp,
            address: "fd00::23".into(),
            port: 3389,
            username: "local user".into(),
            name: String::new(),
            password: zeroize::Zeroizing::new("private test value".into()),
            plaintext: false,
        };
        let args = arguments(&input).unwrap();
        assert_eq!(args[0], "/v:[fd00::23]:3389");
        assert_eq!(args[1], "/u:local user");
        for required in ["/sec:nla", "/cert:deny", "/from-stdin:force", "-clipboard"] {
            assert!(args.iter().any(|s| s == required));
        }
        assert!(!args.join(" ").contains("private test value"));
        input.address = "host /cert:ignore".into();
        assert!(arguments(&input).is_err());
        input.address = "localhost".into();
        input.password.push('\n');
        assert!(arguments(&input).is_err());
    }
}
