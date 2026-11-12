use image::GenericImageView;
use ksni::TrayMethods;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};

const APP_ICON_NAME: &str = "com.skybridge.compass.ubuntu";
const TRAY_STARTING: u8 = 0;
const TRAY_ONLINE: u8 = 1;
const TRAY_OFFLINE: u8 = 2;
const TRAY_STOPPED: u8 = 3;
const TRAY_FAILED: u8 = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayReadiness {
    Disabled,
    AwaitingDesktopHost,
    Visible,
}

#[derive(Debug, Clone, Default)]
pub struct TrayAvailability {
    state: Arc<AtomicU8>,
}

impl TrayAvailability {
    pub fn is_online(&self) -> bool {
        self.state.load(Ordering::Acquire) == TRAY_ONLINE
    }

    pub fn mark_spawned(&self) {
        let _ = self.state.compare_exchange(
            TRAY_STARTING,
            TRAY_OFFLINE,
            Ordering::AcqRel,
            Ordering::Acquire,
        );
    }

    pub fn mark_starting(&self) {
        self.state.store(TRAY_STARTING, Ordering::Release);
    }

    pub fn mark_stopped(&self) {
        self.state.store(TRAY_STOPPED, Ordering::Release);
    }

    fn mark_online(&self) {
        self.state.store(TRAY_ONLINE, Ordering::Release);
    }

    fn mark_offline(&self) {
        self.state.store(TRAY_OFFLINE, Ordering::Release);
    }

    fn mark_failed(&self) {
        self.state.store(TRAY_FAILED, Ordering::Release);
    }

    pub fn has_failed(&self) -> bool {
        self.state.load(Ordering::Acquire) == TRAY_FAILED
    }

    pub fn readiness(&self) -> Result<TrayReadiness, String> {
        match self.state.load(Ordering::Acquire) {
            TRAY_ONLINE => Ok(TrayReadiness::Visible),
            TRAY_STARTING | TRAY_OFFLINE => Ok(TrayReadiness::AwaitingDesktopHost),
            TRAY_STOPPED => Ok(TrayReadiness::Disabled),
            TRAY_FAILED => {
                Err("system tray watcher failed; its error was reported by the owner".to_string())
            }
            _ => Err("system tray has an invalid lifecycle state".to_string()),
        }
    }
}

fn tray_icon_pixmap() -> Result<ksni::Icon, image::ImageError> {
    let image = image::load_from_memory_with_format(
        include_bytes!("../../skybridge-ui/assets/icons/skybridge-app-icon-64.png"),
        image::ImageFormat::Png,
    )?;
    let (width, height) = image.dimensions();
    let mut data = image.into_rgba8().into_vec();
    for pixel in data.as_chunks_mut::<4>().0 {
        pixel.rotate_right(1);
    }
    Ok(ksni::Icon {
        width: width as i32,
        height: height as i32,
        data,
    })
}

#[derive(Debug, Clone)]
pub enum TrayUiEvent {
    ShowWindow,
    HideWindow,
    Quit,
}

#[derive(Debug, Clone)]
pub struct CompassTray {
    ui_tx: tokio::sync::mpsc::Sender<TrayUiEvent>,
    status: ksni::Status,
    icon: ksni::Icon,
    availability: TrayAvailability,
}

impl CompassTray {
    pub fn new(
        ui_tx: tokio::sync::mpsc::Sender<TrayUiEvent>,
        visible: bool,
        availability: TrayAvailability,
    ) -> Result<Self, image::ImageError> {
        Ok(Self {
            ui_tx,
            status: if visible {
                ksni::Status::Active
            } else {
                ksni::Status::Passive
            },
            icon: tray_icon_pixmap()?,
            availability,
        })
    }

    pub fn set_visible(&mut self, visible: bool) {
        self.status = if visible {
            ksni::Status::Active
        } else {
            ksni::Status::Passive
        };
    }
}

impl ksni::Tray for CompassTray {
    fn id(&self) -> String {
        "skybridge-compass".into()
    }

    fn icon_name(&self) -> String {
        APP_ICON_NAME.into()
    }

    fn icon_pixmap(&self) -> Vec<ksni::Icon> {
        vec![self.icon.clone()]
    }

    fn title(&self) -> String {
        skybridge_ui::utils::app_name().into()
    }

    fn status(&self) -> ksni::Status {
        self.status
    }

    fn watcher_online(&self) {
        self.availability.mark_online();
    }

    fn watcher_offline(&self, reason: ksni::OfflineReason) -> bool {
        match reason {
            ksni::OfflineReason::No
            | ksni::OfflineReason::Error(ksni::Error::WontShow)
            | ksni::OfflineReason::Error(ksni::Error::Watcher(zbus::fdo::Error::ServiceUnknown(
                _,
            ))) => {
                self.availability.mark_offline();
                tracing::info!("system tray is awaiting a desktop StatusNotifier host");
                true
            }
            reason => {
                self.availability.mark_failed();
                tracing::error!(?reason, "system tray watcher failed");
                false
            }
        }
    }

    fn activate(&mut self, _x: i32, _y: i32) {
        if let Err(error) = self.ui_tx.try_send(TrayUiEvent::ShowWindow) {
            tracing::error!(%error, "tray show-window event queue rejected input");
        }
    }

    fn menu(&self) -> Vec<ksni::MenuItem<Self>> {
        use ksni::menu::*;

        vec![
            StandardItem {
                label: "Show Window".into(),
                icon_name: "window-restore".into(),
                activate: Box::new(|this: &mut Self| {
                    if let Err(error) = this.ui_tx.try_send(TrayUiEvent::ShowWindow) {
                        tracing::error!(%error, "tray show-window event queue rejected input");
                    }
                }),
                ..Default::default()
            }
            .into(),
            StandardItem {
                label: "Hide Window".into(),
                icon_name: "window-minimize".into(),
                activate: Box::new(|this: &mut Self| {
                    if let Err(error) = this.ui_tx.try_send(TrayUiEvent::HideWindow) {
                        tracing::error!(%error, "tray hide-window event queue rejected input");
                    }
                }),
                ..Default::default()
            }
            .into(),
            MenuItem::Separator,
            StandardItem {
                label: "Quit".into(),
                icon_name: "application-exit".into(),
                activate: Box::new(|this: &mut Self| {
                    if let Err(error) = this.ui_tx.try_send(TrayUiEvent::Quit) {
                        tracing::error!(%error, "tray quit event queue rejected input");
                    }
                }),
                ..Default::default()
            }
            .into(),
        ]
    }
}

pub async fn spawn_tray(tray: CompassTray) -> Result<ksni::Handle<CompassTray>, ksni::Error> {
    // Keep one registered owner across shell startup/restarts. Only the
    // watcher_online callback proves that an icon is actually available.
    tray.assume_sni_available(true).spawn().await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spawn_completion_does_not_overwrite_a_newer_offline_event() {
        let availability = TrayAvailability::default();
        availability.mark_starting();
        availability.mark_offline();
        availability.mark_spawned();
        assert!(!availability.is_online());

        availability.mark_online();
        assert!(availability.is_online());
        availability.mark_stopped();
        assert!(!availability.is_online());
    }

    #[test]
    fn desktop_host_absence_is_distinct_from_permission_failure() {
        let availability = TrayAvailability::default();
        let (sender, _) = tokio::sync::mpsc::channel(1);
        let tray = CompassTray::new(sender, true, availability.clone()).unwrap();
        assert!(ksni::Tray::watcher_offline(
            &tray,
            ksni::OfflineReason::Error(ksni::Error::Watcher(zbus::fdo::Error::ServiceUnknown(
                "no desktop host".into()
            )))
        ));
        availability.mark_spawned();
        assert_eq!(
            availability.readiness().unwrap(),
            TrayReadiness::AwaitingDesktopHost
        );
        assert!(!availability.is_online());
        assert!(!ksni::Tray::watcher_offline(
            &tray,
            ksni::OfflineReason::Error(ksni::Error::Watcher(zbus::fdo::Error::AccessDenied(
                "registration denied".into()
            )))
        ));
        availability.mark_spawned();
        assert!(availability.has_failed());
        assert!(availability.readiness().is_err());
    }

    #[test]
    fn registration_alone_does_not_claim_a_visible_tray() {
        let availability = TrayAvailability::default();
        availability.mark_starting();
        availability.mark_spawned();
        assert_eq!(
            availability.readiness().unwrap(),
            TrayReadiness::AwaitingDesktopHost
        );
        availability.mark_online();
        assert_eq!(availability.readiness().unwrap(), TrayReadiness::Visible);
    }
}
