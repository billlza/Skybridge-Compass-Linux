//! A single authenticated PTY. No agent, port forwarding or local shell.
use super::{Display, Input, Request, State, Terminal, Worker, closed, denied, invalid};
use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
use russh::{
    Channel, ChannelMsg, Disconnect, client,
    keys::{HashAlg, PublicKeyOrCertificate},
};
use std::{io, num::NonZeroU16, sync::Arc, time::Duration};
use tokio::{sync::watch, time::timeout};

pub(super) fn valid_pin(value: &str) -> bool {
    value.strip_prefix("SHA256:").is_some_and(|token| {
        token.len() == 43
            && STANDARD_NO_PAD
                .decode(token)
                .is_ok_and(|key| key.len() == 32)
    })
}

struct Authority {
    pin: Option<String>,
    state: watch::Sender<State>,
    trust: watch::Receiver<Option<String>>,
    cancel: watch::Receiver<bool>,
}
impl client::Handler for Authority {
    type Error = russh::Error;
    async fn check_server_key(
        &mut self,
        identity: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        // A raw host key pin is not a CA. Do not unwrap an unvalidated certificate.
        let PublicKeyOrCertificate::PublicKey { key, .. } = identity else {
            return Ok(false);
        };
        let fingerprint = key.fingerprint(HashAlg::Sha256).to_string();
        if !valid_pin(&fingerprint) || *self.cancel.borrow() {
            return Ok(false);
        }
        if let Some(pin) = &self.pin {
            return Ok(pin == &fingerprint);
        }
        // The UI must verify and persist this exact fingerprint before replying.
        if self
            .state
            .send(State::VerifyHost {
                fingerprint: fingerprint.clone(),
            })
            .is_err()
        {
            return Ok(false);
        }
        let matched = tokio::select! {
            biased;
            _=self.cancel.changed()=>false,
            answer=timeout(Duration::from_secs(60),self.trust.changed())=>matches!(answer,Ok(Ok(()))) && self.trust.borrow().as_ref()==Some(&fingerprint),
        };
        if matched {
            self.pin = Some(fingerprint);
            self.state.send_replace(State::Starting);
        }
        Ok(matched)
    }
}
fn ssh_error(err: russh::Error) -> io::Error {
    match err {
        russh::Error::UnknownKey => denied("SSH host key is unknown, changed or was not approved"),
        russh::Error::IO(e) => e,
        _ => invalid("SSH negotiation or channel operation failed"),
    }
}

async fn accepted(channel: &mut Channel<client::Msg>) -> io::Result<()> {
    loop {
        match channel.wait().await {
            Some(ChannelMsg::Success) => return Ok(()),
            Some(ChannelMsg::WindowAdjusted { .. }) => {}
            _ => return Err(denied("The server declined the SSH terminal request")),
        }
    }
}

fn dimension(n: u16) -> io::Result<NonZeroU16> {
    NonZeroU16::new(n).ok_or_else(|| invalid("Invalid terminal size"))
}

fn draw(parser: &vt100::Parser, worker: &Worker) -> io::Result<()> {
    let screen = parser.screen();
    let (row, column) = screen.cursor_position();
    // Only the plain cell grid crosses the UI boundary. Escape sequences never
    // reach the host terminal, clipboard, notification area or hyperlink opener.
    let lines: Vec<_> = screen.rows(0, screen.size().1.get()).collect();
    if lines.iter().map(String::len).sum::<usize>() > 256 * 1024 {
        return Err(invalid("Terminal screen too large"));
    }
    worker.show(Display::Text(Terminal {
        lines,
        row,
        column,
        hide_cursor: screen.hide_cursor(),
        application_cursor: screen.application_cursor(),
    }))
}

pub(super) async fn run(mut request: Request, mut worker: Worker) -> io::Result<()> {
    let mut stop = worker.cancel.clone();
    let authority = Authority {
        pin: request.ssh_pin.take(),
        state: worker.state.clone(),
        trust: worker.trust.clone(),
        cancel: stop.clone(),
    };
    let open = async {
        let config = client::Config {
            keepalive_interval: Some(Duration::from_secs(20)),
            keepalive_max: 3,
            ..Default::default()
        };
        let socket = request.dial().await?;
        let mut session = timeout(
            Duration::from_secs(75),
            client::connect_stream(Arc::new(config), socket, authority),
        )
        .await?
        .map_err(ssh_error)?;
        let channel = timeout(Duration::from_secs(20), async {
            let result = session
                .authenticate_password(
                    std::mem::take(&mut request.username),
                    std::mem::take(&mut request.password),
                )
                .await
                .map_err(ssh_error)?;
            if !result.success() {
                return Err(denied("SSH authentication was declined"));
            }
            let mut channel = session.channel_open_session().await.map_err(ssh_error)?;
            channel
                .request_pty(true, "xterm", 96, 28, 0, 0, &[])
                .await
                .map_err(ssh_error)?;
            accepted(&mut channel).await?;
            channel.request_shell(true).await.map_err(ssh_error)?;
            accepted(&mut channel).await?;
            Ok::<_, io::Error>(channel)
        })
        .await??;
        Ok::<_, io::Error>((session, channel))
    };
    let (session, mut channel) = tokio::select! {
        biased;
        _=stop.changed()=>return Ok(()),
        opened=open=>opened?,
    };
    let mut parser = vt100::Parser::new(dimension(28)?, dimension(96)?, 0);
    worker.active();
    draw(&parser, &worker)?;
    let mut paint = tokio::time::interval(Duration::from_millis(20));
    paint.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut dirty = false;
    let result:io::Result<()>=async{
        loop{
            tokio::select!{
                _=worker.cancel.changed()=>break Ok(()),
                _=paint.tick(),if dirty=>{draw(&parser,&worker)?;dirty=false;}
                cmd=worker.input.recv()=>match cmd {
                    Some(Input::Terminal{data})=>timeout(Duration::from_secs(5),channel.data_bytes(data.into_bytes())).await?.map_err(ssh_error)?,
                    Some(Input::Resize{cols,rows})=>{
                        timeout(Duration::from_secs(5),channel.window_change(cols.into(),rows.into(),0,0)).await?.map_err(ssh_error)?;
                        parser.set_size(dimension(rows)?,dimension(cols)?);
                        dirty=true;
                    }
                    Some(_)=>break Err(invalid("Unexpected terminal command")),
                    None=>break Ok(()),
                },
                msg=channel.wait()=>match msg {
                    Some(ChannelMsg::Data{data}|ChannelMsg::ExtendedData{data,..})=>{parser.process(&data);dirty=true;}
                    Some(ChannelMsg::ExitStatus{exit_status}) if exit_status!=0=>break Err(io::Error::other(format!("SSH shell exited with status {exit_status}"))),
                    Some(ChannelMsg::ExitSignal{..})=>break Err(closed()),
                    Some(ChannelMsg::Close)=>break Ok(()),
                    None=>break Err(closed()),
                    _=>{},
                }
            }
        }
    }.await;
    let shutdown = timeout(Duration::from_secs(2), async {
        if !session.is_closed() {
            session
                .disconnect(Disconnect::ByApplication, "Session ended", "en")
                .await
                .map_err(ssh_error)?;
        }
        Ok::<_, io::Error>(())
    })
    .await;
    result?;
    shutdown?
}
