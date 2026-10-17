//! X11 Screen Capture Implementation
//!
//! Uses MIT-SHM extension for efficient screen capture on X11.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, oneshot};
use x11rb::connection::Connection;
use x11rb::protocol::randr::{self, ConnectionExt as RandrExt};
use x11rb::protocol::shm::{self, ConnectionExt as ShmExt};
use x11rb::protocol::xproto::{ImageFormat, Screen};
use x11rb::rust_connection::RustConnection;

use crate::remote::capture::native_worker::{NativeCaptureWorker, NativeWorkerError};
use crate::remote::capture::{
    CaptureBackend, CaptureConfig, CaptureError, CaptureRegion, CaptureState, CapturedFrame,
    DisplayServer, PixelFormat, ScreenInfo,
};

const WORKER_STARTUP_TIMEOUT: Duration = Duration::from_secs(5);
const WORKER_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(3);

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
    depth: u8,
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
            depth: 0,
        }
    }

    /// Get screen info from X11
    fn get_screen_info_internal(
        conn: &RustConnection,
        screen: &Screen,
    ) -> Result<Vec<ScreenInfo>, CaptureError> {
        let mut screens = Vec::new();

        // Try RandR first for multi-monitor support
        if let Ok(randr_version) = conn.randr_query_version(1, 5)
            && let Ok(version) = randr_version.reply()
            && version.major_version >= 1
            && version.minor_version >= 2
            && let Ok(resources) = conn.randr_get_screen_resources(screen.root)
            && let Ok(res) = resources.reply()
        {
            for (idx, output) in res.outputs.iter().enumerate() {
                let Ok(output_info) = conn.randr_get_output_info(*output, res.config_timestamp)
                else {
                    continue;
                };
                let Ok(info) = output_info.reply() else {
                    continue;
                };
                if info.connection != randr::Connection::CONNECTED || info.crtc == 0 {
                    continue;
                }
                let Ok(crtc_info) = conn.randr_get_crtc_info(info.crtc, res.config_timestamp)
                else {
                    continue;
                };
                let Ok(crtc) = crtc_info.reply() else {
                    continue;
                };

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
                    id: idx as u32,
                    name,
                    width: crtc.width as u32,
                    height: crtc.height as u32,
                    x: crtc.x as i32,
                    y: crtc.y as i32,
                    refresh_rate,
                    scale: 1.0,
                    is_primary: idx == 0,
                });
            }
        }

        // Fallback to basic screen info
        if screens.is_empty() {
            screens.push(ScreenInfo {
                id: 0,
                name: "X11 Display".to_string(),
                width: screen.width_in_pixels as u32,
                height: screen.height_in_pixels as u32,
                x: 0,
                y: 0,
                refresh_rate: 60.0,
                scale: 1.0,
                is_primary: true,
            });
        }

        Ok(screens)
    }

    /// Capture a single frame using SHM
    fn capture_frame_shm(
        conn: &RustConnection,
        root: u32,
        segment: &ShmSegment,
        region: Option<CaptureRegion>,
        screen_size: (u32, u32),
        depth: u8,
        frame_number: u64,
    ) -> Result<CapturedFrame, CaptureError> {
        let start = Instant::now();
        let (width, height) = screen_size;

        let (x, y, w, h) = match region {
            Some(r) => (r.x as i16, r.y as i16, r.width as u16, r.height as u16),
            None => (0, 0, width as u16, height as u16),
        };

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

        cookie
            .reply()
            .map_err(|e| CaptureError::X11(e.to_string()))?;

        let capture_latency = start.elapsed().as_micros() as u64;

        // Copy data from shared memory
        let bytes_per_pixel = if depth > 24 {
            4
        } else if depth > 16 {
            3
        } else {
            2
        };
        let data_size = (w as usize)
            .checked_mul(h as usize)
            .and_then(|pixels| pixels.checked_mul(bytes_per_pixel))
            .ok_or_else(|| CaptureError::X11("Captured frame size overflow".to_string()))?;
        let data = segment
            .as_slice()
            .get(..data_size)
            .ok_or_else(|| {
                CaptureError::X11(format!(
                    "X11 shared-memory frame is too small: {} < {data_size}",
                    segment.size
                ))
            })?
            .to_vec();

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

fn bytes_per_pixel_for_depth(depth: u8) -> usize {
    if depth > 24 {
        4
    } else if depth > 16 {
        3
    } else {
        2
    }
}

fn capture_buffer_size(width: u32, height: u32, depth: u8) -> Result<usize, CaptureError> {
    (width as usize)
        .checked_mul(height as usize)
        .and_then(|pixels| pixels.checked_mul(bytes_per_pixel_for_depth(depth)))
        .ok_or_else(|| CaptureError::X11("X11 shared-memory buffer size overflow".to_string()))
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
    depth: u8,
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
        depth,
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

    let buffer_size = capture_buffer_size(screen_size.0, screen_size.1, depth)?;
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

        match X11Capture::capture_frame_shm(
            &conn,
            root,
            &segment,
            config.region,
            screen_size,
            depth,
            frame_number,
        ) {
            Ok(frame) => {
                match tx.try_send(frame) {
                    Ok(()) => {}
                    Err(mpsc::error::TrySendError::Full(_)) => {
                        tracing::debug!(
                            "Dropping X11 capture frame because the bounded output queue is full"
                        );
                    }
                    Err(mpsc::error::TrySendError::Closed(_)) => break Ok(()),
                }
                frame_number += 1;
            }
            Err(error) => {
                tracing::warn!("X11 frame capture failed: {error}");
            }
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
        self.depth = screen.root_depth;
        self.screen_num = screen_num;
        self.connection = Some(conn);
        self.state = CaptureState::Ready;

        tracing::info!(
            "X11 capture initialized: {}x{} depth={} with MIT-SHM",
            self.width,
            self.height,
            self.depth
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

        Self::get_screen_info_internal(conn, screen)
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
        capture_buffer_size(self.width, self.height, self.depth)?;

        let (tx, rx) = mpsc::channel(config.target_fps as usize * 2);
        let (ready_tx, ready_rx) = oneshot::channel();
        self.pause_flag.store(false, Ordering::Release);

        let root = self.root_window;
        let capture_width = self.width;
        let capture_height = self.height;
        let depth = self.depth;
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
                    depth,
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
    fn test_x11_capture_creation() {
        let capture = X11Capture::new();
        assert_eq!(capture.state(), CaptureState::Uninitialized);
        assert_eq!(capture.display_server(), DisplayServer::X11);
    }
}
