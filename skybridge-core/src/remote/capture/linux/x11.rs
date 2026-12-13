//! X11 Screen Capture Implementation
//!
//! Uses MIT-SHM extension for efficient screen capture on X11.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, oneshot};
use x11rb::connection::Connection;
use x11rb::protocol::Event;
use x11rb::protocol::randr::{self, ConnectionExt as RandrExt};
use x11rb::protocol::shm::{self, ConnectionExt as ShmExt};
use x11rb::protocol::xproto::{ConnectionExt as XprotoExt, ImageFormat, Screen};
use x11rb::rust_connection::RustConnection;

use crate::remote::capture::native_worker::{NativeCaptureWorker, NativeWorkerError};
use crate::remote::capture::{
    CaptureBackend, CaptureConfig, CaptureError, CaptureRegion, CaptureState, CapturedFrame,
    DisplayServer, PixelFormat, ScreenInfo,
};

use super::pixel_layout::PixelLayout;

const WORKER_STARTUP_TIMEOUT: Duration = Duration::from_secs(5);
const WORKER_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(3);
// Bound the work before each frame even if an input device keeps changing.
const MAX_INPUT_NOTICES_PER_FRAME: usize = 64;

fn display_error(error: impl std::fmt::Display) -> CaptureError {
    CaptureError::X11(format!(
        "Cannot verify the X11 display configuration: {error}"
    ))
}

fn image_bounds(
    region: Option<CaptureRegion>,
    size: (u32, u32),
) -> Result<(i16, i16, u16, u16), CaptureError> {
    let r = region.unwrap_or(CaptureRegion {
        x: 0,
        y: 0,
        width: size.0,
        height: size.1,
    });
    let invalid = || CaptureError::X11("Capture rectangle is outside the X11 root window".into());
    if r.x < 0
        || r.y < 0
        || r.width == 0
        || r.height == 0
        || u32::try_from(r.x)
            .ok()
            .and_then(|x| x.checked_add(r.width))
            .is_none_or(|v| v > size.0)
        || u32::try_from(r.y)
            .ok()
            .and_then(|y| y.checked_add(r.height))
            .is_none_or(|v| v > size.1)
    {
        return Err(invalid());
    }
    Ok((
        i16::try_from(r.x).map_err(|_| invalid())?,
        i16::try_from(r.y).map_err(|_| invalid())?,
        u16::try_from(r.width).map_err(|_| invalid())?,
        u16::try_from(r.height).map_err(|_| invalid())?,
    ))
}

// MappingNotify is delivered to X11 clients even when they requested only
// RandR events. A keyboard or button mapping update cannot change the approved
// capture rectangle. Drain it before checking for a monitor removal behind it.
fn require_stable_output_events(
    mut poll: impl FnMut() -> Result<Option<Event>, CaptureError>,
) -> Result<(), CaptureError> {
    let mut remaining = MAX_INPUT_NOTICES_PER_FRAME;
    loop {
        match poll()? {
            None => return Ok(()),
            Some(Event::MappingNotify(_)) if remaining != 0 => remaining -= 1,
            Some(Event::MappingNotify(_)) => {
                return Err(display_error(
                    "too many input mapping notices before the next frame",
                ));
            }
            Some(Event::RandrScreenChangeNotify(_) | Event::RandrNotify(_)) => {
                return Err(display_error(
                    "the display configuration changed during capture",
                ));
            }
            Some(_) => return Err(display_error("unexpected X11 capture event")),
        }
    }
}

fn selected_region(
    screens: &[ScreenInfo],
    id: u32,
    approved: Option<CaptureRegion>,
) -> Result<CaptureRegion, CaptureError> {
    let mut matches = screens.iter().filter(|s| s.id == id);
    let screen = matches
        .next()
        .ok_or_else(|| CaptureError::X11("The selected monitor was disconnected".into()))?;
    let actual = CaptureRegion {
        x: screen.x,
        y: screen.y,
        width: screen.width,
        height: screen.height,
    };
    if matches.next().is_some() || approved.is_some_and(|region| region != actual) {
        return Err(CaptureError::X11(
            "The approved monitor changed before capture".into(),
        ));
    }
    Ok(actual)
}

struct DisplayInventory {
    screens: Vec<ScreenInfo>,
    monitors: Option<Vec<randr::MonitorInfo>>,
}

struct BoundOutput {
    region: Option<CaptureRegion>,
    monitor: Option<randr::MonitorInfo>,
}

impl BoundOutput {
    fn require_current(&self, now: &[randr::MonitorInfo]) -> Result<(), CaptureError> {
        let Some(old) = &self.monitor else {
            return Ok(());
        };
        let mut matches = now.iter().filter(|m| m.name == old.name);
        if matches.next().is_none_or(|m| {
            m.primary != old.primary
                || m.automatic != old.automatic
                || (m.x, m.y, m.width, m.height) != (old.x, old.y, old.width, old.height)
                || m.outputs != old.outputs
        }) || matches.next().is_some()
        {
            return Err(display_error(
                "the selected logical monitor changed during capture",
            ));
        }
        Ok(())
    }
}

fn bind_output(
    conn: &RustConnection,
    root: u32,
    screen_size: (u32, u32),
    config: &CaptureConfig,
) -> Result<BoundOutput, CaptureError> {
    let Some(id) = config.screen_id else {
        image_bounds(config.region, screen_size)?;
        return Ok(BoundOutput {
            region: config.region,
            monitor: None,
        });
    };
    let screen = conn
        .setup()
        .roots
        .iter()
        .find(|s| s.root == root)
        .ok_or_else(|| CaptureError::X11("The display server changed before capture".into()))?;
    if (
        u32::from(screen.width_in_pixels),
        u32::from(screen.height_in_pixels),
    ) != screen_size
    {
        return Err(CaptureError::X11(
            "The X11 root window changed before capture".into(),
        ));
    }
    conn.randr_select_input(
        root,
        randr::NotifyMask::SCREEN_CHANGE
            | randr::NotifyMask::OUTPUT_CHANGE
            | randr::NotifyMask::CRTC_CHANGE,
    )
    .map_err(display_error)?
    .check()
    .map_err(display_error)?;
    let outputs = X11Capture::get_screen_info_internal(conn, screen)?;
    let region = selected_region(&outputs.screens, id, config.region)?;
    image_bounds(Some(region), screen_size)?;
    let monitor = outputs
        .monitors
        .map(|monitors| {
            monitors
                .into_iter()
                .find(|m| m.name == id)
                .ok_or_else(|| display_error("no matching logical monitor"))
        })
        .transpose()?;
    Ok(BoundOutput {
        region: Some(region),
        monitor,
    })
}

/// Shared memory segment for X11 capture
struct ShmSegment {
    /// Segment ID
    seg_id: shm::Seg,
    /// Pointer to shared memory
    addr: *mut libc::c_void,
    /// Size of segment
    size: usize,
}

fn cleanup_sysv_allocation(shm_id: libc::c_int, addr: *mut libc::c_void) {
    unsafe {
        if libc::shmdt(addr) < 0 {
            tracing::warn!(
                "Failed to detach SysV SHM while rolling back initialization: {}",
                std::io::Error::last_os_error()
            );
        }
        if libc::shmctl(shm_id, libc::IPC_RMID, std::ptr::null_mut()) < 0 {
            tracing::warn!(
                "Failed to remove SysV SHM while rolling back initialization: {}",
                std::io::Error::last_os_error()
            );
        }
    }
}

impl ShmSegment {
    /// Create a new shared memory segment
    fn new(conn: &RustConnection, size: usize) -> Result<Self, CaptureError> {
        unsafe {
            // Create shared memory segment
            let shm_id = libc::shmget(libc::IPC_PRIVATE, size, libc::IPC_CREAT | 0o600);
            if shm_id < 0 {
                return Err(CaptureError::X11(format!(
                    "shmget failed: {}",
                    std::io::Error::last_os_error()
                )));
            }

            // Attach to shared memory
            let addr = libc::shmat(shm_id, std::ptr::null(), 0);
            if addr == libc::MAP_FAILED {
                let attach_error = std::io::Error::last_os_error();
                if libc::shmctl(shm_id, libc::IPC_RMID, std::ptr::null_mut()) < 0 {
                    tracing::warn!(
                        "Failed to remove SysV SHM after shmat failure: {}",
                        std::io::Error::last_os_error()
                    );
                }
                return Err(CaptureError::X11(format!("shmat failed: {attach_error}")));
            }

            // Create X11 SHM segment
            let seg_id = match conn.generate_id() {
                Ok(seg_id) => seg_id,
                Err(error) => {
                    cleanup_sysv_allocation(shm_id, addr);
                    return Err(CaptureError::X11(format!(
                        "Failed to allocate X11 SHM segment ID: {error}"
                    )));
                }
            };
            let attach_result = conn
                .shm_attach(seg_id, shm_id as u32, false)
                .map_err(|error| CaptureError::X11(error.to_string()))
                .and_then(|cookie| {
                    cookie.check().map_err(|error| {
                        CaptureError::X11(format!("X11 SHM attach was rejected: {error}"))
                    })
                });
            if let Err(error) = attach_result {
                cleanup_sysv_allocation(shm_id, addr);
                return Err(error);
            }

            // Mark for deletion when all processes detach
            if libc::shmctl(shm_id, libc::IPC_RMID, std::ptr::null_mut()) < 0 {
                let cleanup_error = std::io::Error::last_os_error();
                if let Ok(cookie) = conn.shm_detach(seg_id)
                    && let Err(error) = cookie.check()
                {
                    tracing::warn!(
                        "X11 rejected SHM detach while rolling back initialization: {error}"
                    );
                }
                if libc::shmdt(addr) < 0 {
                    tracing::warn!(
                        "Failed to detach SysV SHM while rolling back initialization: {}",
                        std::io::Error::last_os_error()
                    );
                }
                return Err(CaptureError::X11(format!(
                    "Failed to mark X11 shared memory for deletion: {cleanup_error}"
                )));
            }

            Ok(Self { seg_id, addr, size })
        }
    }

    /// Get data as slice
    fn as_slice(&self) -> &[u8] {
        unsafe { std::slice::from_raw_parts(self.addr as *const u8, self.size) }
    }
}

impl Drop for ShmSegment {
    fn drop(&mut self) {
        unsafe {
            if libc::shmdt(self.addr) < 0 {
                tracing::error!(
                    "Failed to detach X11 SysV shared memory during drop: {}",
                    std::io::Error::last_os_error()
                );
            }
        }
    }
}

/// X11 screen capture backend using MIT-SHM
pub struct X11Capture {
    state: CaptureState,
    connection: Option<Arc<RustConnection>>,
    screen_num: usize,
    root_window: u32,
    pause_flag: Arc<AtomicBool>,
    capture_worker: Option<NativeCaptureWorker>,
    width: u32,
    height: u32,
    layout: Option<PixelLayout>,
}

impl X11Capture {
    /// Create a new X11 capture backend
    pub fn new() -> Self {
        Self {
            state: CaptureState::Uninitialized,
            connection: None,
            screen_num: 0,
            root_window: 0,
            pause_flag: Arc::new(AtomicBool::new(false)),
            capture_worker: None,
            width: 0,
            height: 0,
            layout: None,
        }
    }

    /// Get screen info from X11
    fn get_screen_info_internal(
        conn: &RustConnection,
        screen: &Screen,
    ) -> Result<DisplayInventory, CaptureError> {
        let mut screens = Vec::new();

        // Output order is not primary status, and an index can be reused
        // after a hotplug. Never replace a failed connector query with the
        // entire root window: that could include other displays.
        let version = conn
            .randr_query_version(1, 5)
            .map_err(display_error)?
            .reply()
            .map_err(display_error)?;
        let version = (version.major_version, version.minor_version);
        if version < (1, 2) {
            return Err(CaptureError::X11(
                "Monitor selection requires RandR 1.2 or later".into(),
            ));
        }
        let primary = if version >= (1, 3) {
            Some(
                conn.randr_get_output_primary(screen.root)
                    .map_err(display_error)?
                    .reply()
                    .map_err(display_error)?
                    .output,
            )
        } else {
            None
        };
        let res = conn
            .randr_get_screen_resources(screen.root)
            .map_err(display_error)?
            .reply()
            .map_err(display_error)?;
        for output in &res.outputs {
            let info = conn
                .randr_get_output_info(*output, res.config_timestamp)
                .map_err(display_error)?
                .reply()
                .map_err(display_error)?;
            if info.status != randr::SetConfig::SUCCESS {
                return Err(CaptureError::X11(
                    "Output list changed during display selection".into(),
                ));
            }
            if info.connection != randr::Connection::CONNECTED || info.crtc == 0 {
                continue;
            }
            let crtc = conn
                .randr_get_crtc_info(info.crtc, res.config_timestamp)
                .map_err(display_error)?
                .reply()
                .map_err(display_error)?;
            if crtc.status != randr::SetConfig::SUCCESS || crtc.mode == 0 {
                return Err(CaptureError::X11(
                    "Display geometry changed during selection".into(),
                ));
            }
            let name = String::from_utf8_lossy(&info.name).to_string();
            let refresh_rate = res
                .modes
                .iter()
                .find(|m| crtc.mode != 0 && m.id == crtc.mode)
                .map(|m| {
                    if m.htotal > 0 && m.vtotal > 0 {
                        m.dot_clock as f32 / (m.htotal as f32 * m.vtotal as f32)
                    } else {
                        60.0
                    }
                })
                .unwrap_or(60.0);

            screens.push(ScreenInfo {
                id: *output,
                name,
                width: crtc.width as u32,
                height: crtc.height as u32,
                x: crtc.x as i32,
                y: crtc.y as i32,
                refresh_rate,
                scale: 1.0,
                is_primary: primary == Some(*output),
            });
        }
        // RandR 1.5 logical monitors may tile one physical output or span
        // more than one connector. Approve exactly the visible rectangles.
        let monitors = if version >= (1, 5) {
            let logical = conn
                .randr_get_monitors(screen.root, true)
                .map_err(display_error)?
                .reply()
                .map_err(display_error)?
                .monitors;
            let outputs = std::mem::take(&mut screens);
            for monitor in &logical {
                let name = conn
                    .get_atom_name(monitor.name)
                    .map_err(display_error)?
                    .reply()
                    .map_err(display_error)?
                    .name;
                let output = outputs.iter().find(|s| monitor.outputs.contains(&s.id));
                screens.push(ScreenInfo {
                    id: monitor.name,
                    name: String::from_utf8_lossy(&name).into_owned(),
                    width: u32::from(monitor.width),
                    height: u32::from(monitor.height),
                    x: i32::from(monitor.x),
                    y: i32::from(monitor.y),
                    // A virtual monitor need not have a physical refresh clock.
                    refresh_rate: output.map_or(0., |s| s.refresh_rate),
                    scale: 1.,
                    is_primary: monitor.primary,
                });
            }
            Some(logical)
        } else {
            None
        };
        if screens.is_empty() {
            return Err(CaptureError::X11(
                "No active display is available for sharing".into(),
            ));
        }
        if let [only] = screens.as_mut_slice() {
            only.is_primary = true;
        }
        Ok(DisplayInventory { screens, monitors })
    }

    /// Capture a single frame using SHM
    fn capture_frame_shm(
        conn: &RustConnection,
        root: u32,
        segment: &ShmSegment,
        output: &BoundOutput,
        screen_size: (u32, u32),
        layout: PixelLayout,
        frame_number: u64,
    ) -> Result<CapturedFrame, CaptureError> {
        let start = Instant::now();
        let (width, height) = screen_size;

        let (x, y, w, h) = image_bounds(output.region, (width, height))?;

        // Use SHM GetImage for efficient capture
        let cookie = conn
            .shm_get_image(
                root,
                x,
                y,
                w,
                h,
                !0, // plane_mask: all planes
                ImageFormat::Z_PIXMAP.into(),
                segment.seg_id,
                0, // offset
            )
            .map_err(|e| CaptureError::X11(e.to_string()))?;

        // Some servers change logical monitors without an output or CRTC
        // event. Queue GetMonitors after GetImage before waiting for either
        // reply, so a removed tile is rejected before publication.
        let check = output
            .monitor
            .as_ref()
            .map(|_| conn.randr_get_monitors(root, true))
            .transpose()
            .map_err(display_error)?;
        let reply = cookie
            .reply()
            .map_err(|e| CaptureError::X11(e.to_string()))?;
        if let Some(request) = check {
            output.require_current(&request.reply().map_err(display_error)?.monitors)?;
        }

        let capture_latency = start.elapsed().as_micros() as u64;

        let expected = layout.buffer_size(u32::from(w), u32::from(h))?;
        if reply.depth != layout.depth || reply.size as usize != expected {
            return Err(CaptureError::X11(
                "X11 image reply differs from negotiated layout".into(),
            ));
        }
        let source = segment
            .as_slice()
            .get(..expected)
            .ok_or_else(|| CaptureError::X11("X11 image exceeds shared memory".into()))?;
        let data = layout.decode(source, u32::from(w), u32::from(h))?;

        let format = PixelFormat::Bgra8888;

        let timestamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos() as u64;

        Ok(CapturedFrame {
            width: w as u32,
            height: h as u32,
            format,
            data,
            timestamp,
            frame_number,
            capture_latency_us: capture_latency,
        })
    }
}

fn notify_startup(
    ready_tx: &mut Option<oneshot::Sender<Result<(), CaptureError>>>,
    result: Result<(), CaptureError>,
) {
    if let Some(tx) = ready_tx.take()
        && tx.send(result).is_err()
    {
        tracing::debug!("X11 capture startup observer was already dropped");
    }
}

fn wait_until(deadline: Instant, stop_flag: &AtomicBool) -> bool {
    while !stop_flag.load(Ordering::Acquire) {
        let now = Instant::now();
        if now >= deadline {
            return true;
        }
        std::thread::sleep((deadline - now).min(Duration::from_millis(25)));
    }
    false
}

struct X11CaptureTarget {
    root: u32,
    screen_size: (u32, u32),
    layout: PixelLayout,
}

fn run_x11_capture_loop(
    config: CaptureConfig,
    stop_flag: Arc<AtomicBool>,
    pause_flag: Arc<AtomicBool>,
    tx: mpsc::Sender<CapturedFrame>,
    target: X11CaptureTarget,
    mut ready_tx: Option<oneshot::Sender<Result<(), CaptureError>>>,
) -> Result<(), CaptureError> {
    let X11CaptureTarget {
        root,
        screen_size,
        layout,
    } = target;
    let (conn, _) = match RustConnection::connect(None) {
        Ok(connection) => connection,
        Err(error) => {
            notify_startup(
                &mut ready_tx,
                Err(CaptureError::X11(format!(
                    "X11 worker connection failed: {error}"
                ))),
            );
            return Ok(());
        }
    };

    let output = match bind_output(&conn, root, screen_size, &config) {
        Ok(region) => region,
        Err(error) => {
            notify_startup(&mut ready_tx, Err(error));
            return Ok(());
        }
    };
    let buffer_size = layout.buffer_size(screen_size.0, screen_size.1)?;
    let segment = match ShmSegment::new(&conn, buffer_size) {
        Ok(segment) => segment,
        Err(error) => {
            notify_startup(&mut ready_tx, Err(error));
            return Ok(());
        }
    };
    notify_startup(&mut ready_tx, Ok(()));

    let frame_interval = Duration::from_secs_f64(1.0 / config.target_fps as f64);
    let mut frame_number = 0u64;
    let mut next_frame = Instant::now();
    let worker_result = loop {
        if stop_flag.load(Ordering::Acquire) {
            break Ok(());
        }
        if pause_flag.load(Ordering::Acquire) {
            std::thread::sleep(Duration::from_millis(25));
            next_frame = Instant::now();
            continue;
        }
        if !wait_until(next_frame, &stop_flag) {
            break Ok(());
        }
        next_frame = Instant::now() + frame_interval;

        // Avoid reading shared memory and converting pixels that cannot
        // reach the next encode. Wait for the next sampling tick when full.
        let permit = match tx.try_reserve() {
            Ok(permit) => permit,
            Err(mpsc::error::TrySendError::Full(())) => {
                tracing::debug!("Skipping X11 capture while a frame is pending");
                frame_number += 1;
                continue;
            }
            Err(mpsc::error::TrySendError::Closed(())) => break Ok(()),
        };
        match X11Capture::capture_frame_shm(
            &conn,
            root,
            &segment,
            &output,
            screen_size,
            layout,
            frame_number,
        ) {
            Ok(frame) => {
                // GetImage orders all preceding output events. Never
                // publish this frame if the display may have changed.
                if config.screen_id.is_some()
                    && let Err(error) = require_stable_output_events(|| {
                        conn.poll_for_event().map_err(display_error)
                    })
                {
                    break Err(error);
                }
                permit.send(frame);
                frame_number += 1;
            }
            Err(error) => break Err(error),
        }
    };

    let detach_result = conn
        .shm_detach(segment.seg_id)
        .map_err(|error| CaptureError::X11(format!("Failed to detach X11 SHM segment: {error}")))
        .and_then(|cookie| {
            cookie
                .check()
                .map_err(|error| CaptureError::X11(format!("X11 SHM detach was rejected: {error}")))
        });
    match (worker_result, detach_result) {
        (Err(worker_error), Err(detach_error)) => Err(CaptureError::X11(format!(
            "{worker_error}; additionally, {detach_error}"
        ))),
        (Err(error), Ok(())) | (Ok(()), Err(error)) => Err(error),
        (Ok(()), Ok(())) => Ok(()),
    }
}

fn map_x11_worker_error(error: NativeWorkerError) -> CaptureError {
    match error {
        NativeWorkerError::Failed(error) => error,
        NativeWorkerError::Panicked => {
            CaptureError::X11("X11 native capture worker panicked".to_string())
        }
        NativeWorkerError::TimedOut { timeout } => CaptureError::X11(format!(
            "X11 native capture worker did not stop within {timeout:?}; worker was detached"
        )),
    }
}

async fn cleanup_failed_x11_start(
    worker: NativeCaptureWorker,
    startup_error: CaptureError,
) -> CaptureError {
    match worker.cancel_and_wait(WORKER_SHUTDOWN_TIMEOUT).await {
        Ok(()) => startup_error,
        Err(worker_error) => CaptureError::X11(format!(
            "{startup_error}; initialization cleanup also failed: {}",
            map_x11_worker_error(worker_error)
        )),
    }
}

impl Default for X11Capture {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait::async_trait]
impl CaptureBackend for X11Capture {
    async fn initialize(&mut self) -> Result<(), CaptureError> {
        // Check DISPLAY environment variable
        if std::env::var("DISPLAY").is_err() {
            return Err(CaptureError::X11("DISPLAY not set".to_string()));
        }

        // Connect to X11 server
        let (conn, screen_num) =
            RustConnection::connect(None).map_err(|e| CaptureError::X11(e.to_string()))?;

        let conn = Arc::new(conn);

        // Get screen info
        let setup = conn.setup();
        let screen = &setup.roots[screen_num];

        // Check for SHM extension
        let shm_query = conn
            .shm_query_version()
            .map_err(|e| CaptureError::X11(e.to_string()))?;
        let shm_version = shm_query
            .reply()
            .map_err(|e| CaptureError::X11(e.to_string()))?;

        if !shm_version.shared_pixmaps {
            tracing::warn!("X11 SHM shared pixmaps not available, performance may be reduced");
        }

        self.root_window = screen.root;
        self.width = screen.width_in_pixels as u32;
        self.height = screen.height_in_pixels as u32;
        self.layout = Some(PixelLayout::from_setup(setup, screen)?);
        self.screen_num = screen_num;
        let depth = screen.root_depth;
        self.connection = Some(conn);
        self.state = CaptureState::Ready;

        tracing::info!(
            "X11 capture initialized: {}x{} depth={} with MIT-SHM",
            self.width,
            self.height,
            depth
        );
        Ok(())
    }

    async fn get_screens(&self) -> Result<Vec<ScreenInfo>, CaptureError> {
        if self.state == CaptureState::Uninitialized {
            return Err(CaptureError::NotInitialized);
        }

        let conn = self
            .connection
            .as_ref()
            .ok_or(CaptureError::NotInitialized)?;

        let setup = conn.setup();
        let screen = &setup.roots[self.screen_num];

        Self::get_screen_info_internal(conn, screen).map(|inventory| inventory.screens)
    }

    async fn start(
        &mut self,
        config: &CaptureConfig,
    ) -> Result<mpsc::Receiver<CapturedFrame>, CaptureError> {
        if self.state == CaptureState::Uninitialized {
            return Err(CaptureError::NotInitialized);
        }

        if self.state == CaptureState::Capturing {
            return Err(CaptureError::AlreadyCapturing);
        }
        if self.capture_worker.is_some() {
            return Err(CaptureError::X11(
                "Previous X11 capture worker has not been stopped".to_string(),
            ));
        }
        if config.target_fps == 0 {
            return Err(CaptureError::X11(
                "Target frame rate must be greater than zero".to_string(),
            ));
        }
        let layout = self.layout.ok_or(CaptureError::NotInitialized)?;
        layout.buffer_size(self.width, self.height)?;

        let (tx, rx) = mpsc::channel(super::PENDING_FRAMES);
        let (ready_tx, ready_rx) = oneshot::channel();
        self.pause_flag.store(false, Ordering::Release);

        let root = self.root_window;
        let capture_width = self.width;
        let capture_height = self.height;
        let capture_config = config.clone();
        let pause_flag = Arc::clone(&self.pause_flag);
        let worker = NativeCaptureWorker::spawn("x11-capture", move |stop_flag| {
            run_x11_capture_loop(
                capture_config,
                stop_flag,
                pause_flag,
                tx,
                X11CaptureTarget {
                    root,
                    screen_size: (capture_width, capture_height),
                    layout,
                },
                Some(ready_tx),
            )
        })
        .map_err(CaptureError::Io)?;
        self.state = CaptureState::Capturing;

        match tokio::time::timeout(WORKER_STARTUP_TIMEOUT, ready_rx).await {
            Ok(Ok(Ok(()))) => {
                self.capture_worker = Some(worker);
            }
            Ok(Ok(Err(error))) => {
                self.state = CaptureState::Error;
                return Err(cleanup_failed_x11_start(worker, error).await);
            }
            Ok(Err(_)) => {
                self.state = CaptureState::Error;
                let error = CaptureError::X11(
                    "X11 capture initialization channel closed unexpectedly".to_string(),
                );
                return Err(cleanup_failed_x11_start(worker, error).await);
            }
            Err(_) => {
                self.state = CaptureState::Error;
                let error = CaptureError::X11(format!(
                    "X11 capture worker did not initialize within {WORKER_STARTUP_TIMEOUT:?}"
                ));
                return Err(cleanup_failed_x11_start(worker, error).await);
            }
        }

        tracing::info!("X11 screen capture started at {}fps", config.target_fps);
        Ok(rx)
    }

    async fn stop(&mut self) -> Result<(), CaptureError> {
        self.pause_flag.store(false, Ordering::Release);
        if let Some(worker) = self.capture_worker.take()
            && let Err(error) = worker.cancel_and_wait(WORKER_SHUTDOWN_TIMEOUT).await
        {
            self.state = CaptureState::Error;
            return Err(map_x11_worker_error(error));
        }

        self.state = CaptureState::Stopped;

        tracing::info!("X11 screen capture stopped");
        Ok(())
    }

    async fn pause(&mut self) -> Result<(), CaptureError> {
        if self.state != CaptureState::Capturing {
            return Err(CaptureError::X11("Not capturing".to_string()));
        }
        self.pause_flag.store(true, Ordering::Release);
        self.state = CaptureState::Paused;
        Ok(())
    }

    async fn resume(&mut self) -> Result<(), CaptureError> {
        if self.state != CaptureState::Paused {
            return Err(CaptureError::X11("Not paused".to_string()));
        }
        if self.capture_worker.is_none() {
            self.state = CaptureState::Error;
            return Err(CaptureError::X11(
                "X11 capture worker exited while capture was paused".to_string(),
            ));
        }
        self.pause_flag.store(false, Ordering::Release);
        self.state = CaptureState::Capturing;
        Ok(())
    }

    fn state(&self) -> CaptureState {
        self.state
    }

    fn display_server(&self) -> DisplayServer {
        DisplayServer::X11
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn input_mapping_notices_do_not_mask_monitor_changes_or_capture_errors() {
        let keymap = || Event::MappingNotify(Default::default());
        let mut input = [keymap(), keymap()].into_iter();
        require_stable_output_events(|| Ok(input.next())).unwrap();

        let mut mixed = [
            keymap(),
            Event::RandrScreenChangeNotify(Default::default()),
            keymap(),
        ]
        .into_iter();
        let error = require_stable_output_events(|| Ok(mixed.next())).unwrap_err();
        assert!(error.to_string().contains("display configuration changed"));
        assert_eq!(mixed.len(), 1);
        let disconnected =
            require_stable_output_events(|| Err(display_error("worker disconnected")));
        assert!(
            disconnected
                .unwrap_err()
                .to_string()
                .contains("worker disconnected")
        );

        let mut count = 0;
        let flood = require_stable_output_events(|| {
            count += 1;
            Ok(Some(keymap()))
        });
        assert!(flood.unwrap_err().to_string().contains("too many input"));
        assert_eq!(count, MAX_INPUT_NOTICES_PER_FRAME + 1);
    }

    #[test]
    fn selected_monitor_cannot_expand_to_a_different_output_or_the_root() {
        let monitor = ScreenInfo {
            id: 90,
            name: "DP-2".into(),
            width: 1280,
            height: 720,
            x: 1920,
            y: 0,
            refresh_rate: 60.,
            scale: 1.,
            is_primary: false,
        };
        let region = CaptureRegion {
            x: 1920,
            y: 0,
            width: 1280,
            height: 720,
        };
        let list = std::slice::from_ref(&monitor);
        assert_eq!(selected_region(list, 90, None).unwrap(), region);
        assert_eq!(selected_region(list, 90, Some(region)).unwrap(), region);
        assert!(selected_region(list, 80, None).is_err());
        assert!(selected_region(list, 90, Some(CaptureRegion { x: 0, ..region })).is_err());
        assert!(selected_region(&[monitor.clone(), monitor], 90, Some(region)).is_err());
        assert_eq!(
            image_bounds(Some(region), (3200, 1080)).unwrap(),
            (1920, 0, 1280, 720)
        );
        assert!(image_bounds(Some(region), (3199, 1080)).is_err());
        for bad in [
            CaptureRegion { x: -1, ..region },
            CaptureRegion { x: 32768, ..region },
            CaptureRegion { width: 0, ..region },
            CaptureRegion {
                height: u32::MAX,
                ..region
            },
        ] {
            assert!(image_bounds(Some(bad), (100000, 100000)).is_err());
        }
    }

    #[test]
    fn test_x11_capture_creation() {
        let capture = X11Capture::new();
        assert_eq!(capture.state(), CaptureState::Uninitialized);
        assert_eq!(capture.display_server(), DisplayServer::X11);
    }
}
