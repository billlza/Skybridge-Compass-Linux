//! One private H.264 camera per desktop application. The controller retains
//! its exclusive slot until the RTSP socket and video decoder are closed.
mod auth;
mod description;
mod endpoint;
mod media;
mod wire;

use crate::{Display, Request, Worker, denied, invalid};
use description::Track;
pub(super) use endpoint::Endpoint;
use media::Media;
use std::{io, time::Duration};
use tokio::time::{Instant, sleep_until, timeout};
use wire::{Connection, Packet};

const SETUP: Duration = Duration::from_secs(10);
const FIRST: Duration = Duration::from_secs(15);
const QUIET: Duration = Duration::from_secs(30);
const CLEANUP: Duration = Duration::from_secs(1);

async fn describe(input: &Request, origin: &Endpoint, conn: &mut Connection) -> io::Result<Track> {
    for attempt in 0..2 {
        let reply = conn
            .request(input, "DESCRIBE", origin.uri.as_str(), None)
            .await?;
        if reply.status != 401 {
            reply.success()?;
            return Track::from_response(origin, &reply);
        }
        if attempt != 0 {
            return Err(denied("Camera authentication failed"));
        }
        conn.auth.challenge(input, &reply, origin.secure)?;
    }
    Err(denied("No accepted camera credentials"))
}

struct Playback<'a> {
    input: &'a Request,
    uri: &'a str,
    id: &'a str,
    interval: Duration,
    media: Media,
    secure: bool,
}
impl Playback<'_> {
    async fn receive(&mut self, conn: &mut Connection, worker: &mut Worker) -> io::Result<()> {
        let mut first = true;
        let mut frame_deadline = Instant::now() + FIRST;
        let mut next_ping = Instant::now() + self.interval;
        let mut pending = None;
        let mut retried = false;
        loop {
            tokio::select! {
                biased;
                _=worker.cancel.changed()=>return Ok(()),
                _=sleep_until(frame_deadline)=>return Err(io::Error::new(io::ErrorKind::TimedOut,if first{"Camera did not deliver a decoded frame in 15 seconds"}else{"Camera stopped delivering visible video"})),
                _=sleep_until(next_ping)=>{
                    if pending.is_some(){return Err(io::Error::new(io::ErrorKind::TimedOut,"Camera keepalive timed out"));}
                    pending=Some(timeout(SETUP,conn.send(self.input,"OPTIONS",self.uri,Some(self.id))).await??);
                    next_ping=Instant::now()+SETUP;
                }
                packet=conn.next()=>match packet?{
                    Packet::Reply(reply)=>{
                        reply.check(pending.take().ok_or_else(||invalid("Unsolicited RTSP response"))?)?;
                        if reply.status==401 && !retried{
                            conn.auth.challenge(self.input,&reply,self.secure)?;
                            retried=true;
                            next_ping=Instant::now();
                        }else{
                            reply.success()?;
                            if reply.one("session")?.is_some() && reply.session()?.0!=self.id{return Err(invalid("RTSP keepalive session changed"));}
                            retried=false;
                            next_ping=Instant::now()+self.interval;
                        }
                    }
                    Packet::Rtcp=>{},
                    Packet::Rtp(bytes)=>{
                        if let Some(frame)=self.media.receive(&bytes)?{
                            if first{worker.active();first=false;}
                            worker.show(Display::Picture(frame))?;
                            frame_deadline=Instant::now()+QUIET;
                        }
                    }
                }
            }
        }
    }
}

async fn teardown(conn: &mut Connection, input: &Request, uri: &str, id: &str) -> io::Result<()> {
    timeout(CLEANUP, async {
        let seq = conn.send(input, "TEARDOWN", uri, Some(id)).await?;
        // A keepalive or buffered media may precede TEARDOWN.
        for _ in 0..1024 {
            if let Packet::Reply(reply) = conn.next().await? {
                if seq > 1 && reply.check(seq - 1).is_ok() {
                    continue;
                }
                reply.check(seq)?;
                return reply.success();
            }
        }
        Err(invalid("Too many frames during camera shutdown"))
    })
    .await?
}

pub(super) async fn run(request: Request, worker: Worker) -> io::Result<()> {
    let origin = Endpoint::parse(&request)?;
    let mut stop = worker.cancel.clone();
    let conn = tokio::select! {
        biased;
        _=stop.changed()=>return Ok(()),
        opened=timeout(SETUP,Connection::open(&origin))=>opened??,
    };
    stream(request, origin, worker, conn).await
}

async fn stream(
    request: Request,
    origin: Endpoint,
    worker: Worker,
    mut conn: Connection,
) -> io::Result<()> {
    let mut stop = worker.cancel.clone();
    let setup = async {
        let track = describe(&request, &origin, &mut conn).await?;
        let media = Media::new(&track)?;
        let reply = conn
            .request(&request, "SETUP", track.control.uri.as_str(), None)
            .await?;
        reply.success()?;
        let (id, interval) = reply.session()?;
        Ok::<_, io::Error>((conn, track.play, reply, id, interval, media))
    };
    let (mut conn, play, setup_reply, id, interval, media) = tokio::select! {
        biased;
        _=stop.changed()=>return Ok(()),
        result=setup=>result?,
    };
    let uri = play.uri.as_str();
    let mut worker = worker;
    let result: io::Result<()> = async {
        setup_reply.interleaved()?;
        let reply = tokio::select! {
            biased;
            _=stop.changed()=>return Ok(()),
            result=conn.request(&request,"PLAY",uri,Some(&id))=>result?,
        };
        reply.success()?;
        if reply.one("session")?.is_some() && reply.session()?.0 != id {
            return Err(invalid("RTSP playback session changed"));
        }
        Playback {
            input: &request,
            uri,
            id: &id,
            interval,
            media,
            secure: origin.secure,
        }
        .receive(&mut conn, &mut worker)
        .await
    }
    .await;
    let cleanup = teardown(&mut conn, &request, uri, &id).await;
    match (result, cleanup) {
        (Err(primary), Err(end)) => Err(io::Error::new(
            primary.kind(),
            format!("{primary}. Camera shutdown failed: {end}"),
        )),
        (Err(e), _) | (_, Err(e)) => Err(e),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests;
