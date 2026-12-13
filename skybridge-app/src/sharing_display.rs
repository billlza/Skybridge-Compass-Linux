//! A choice belongs to one pending local request. No identifier sent by
//! a viewer is allowed to select a different desktop on this host.
use gtk4::{self as gtk, prelude::*};
use skybridge_ui::utils::localized_text as tr;
use tokio::sync::oneshot;

pub(crate) struct Review {
    labels: Vec<String>,
    reply: oneshot::Sender<usize>,
}

pub(crate) struct Picker {
    pub row: gtk::Box,
    menu: gtk::DropDown,
    review: Review,
}
impl Picker {
    pub fn new(review: Review) -> Self {
        let row = gtk::Box::new(gtk::Orientation::Vertical, 5);
        let title = tr("选择共享显示器", "Display to share", "共有するディスプレイ");
        let label = gtk::Label::builder().label(title).xalign(0.).build();
        let labels: Vec<_> = review.labels.iter().map(String::as_str).collect();
        let menu = gtk::DropDown::from_strings(&labels);
        menu.set_widget_name("share-display");
        menu.update_property(&[gtk::accessible::Property::Label(title)]);
        menu.set_selected(0);
        row.append(&label);
        row.append(&menu);
        Self { row, menu, review }
    }

    pub fn confirm(self) -> bool {
        let index = self.menu.selected() as usize;
        index < self.review.labels.len() && self.review.reply.send(index).is_ok()
    }
}

#[cfg(all(test, feature = "webrtc", target_os = "linux"))]
pub(crate) fn check_picker() {
    let (reply, mut rx) = oneshot::channel();
    let picker = Picker::new(Review {
        labels: vec!["Primary".into(), "Right".into()],
        reply,
    });
    assert_eq!(picker.menu.selected(), 0);
    picker.menu.set_selected(1);
    assert!(
        rx.try_recv().is_err(),
        "changing a selection must not approve sharing"
    );
    assert!(picker.confirm());
    assert_eq!(rx.try_recv().unwrap(), 1);
    let (reply, mut rx) = oneshot::channel();
    let picker = Picker::new(Review {
        labels: vec!["Main".into(), "Right".into()],
        reply,
    });
    picker.menu.set_selected(gtk::INVALID_LIST_POSITION);
    assert!(!picker.confirm());
    assert!(matches!(
        rx.try_recv(),
        Err(oneshot::error::TryRecvError::Closed)
    ));
    let (reply, rx) = oneshot::channel();
    let picker = Picker::new(Review {
        labels: vec!["Main".into(), "Right".into()],
        reply,
    });
    drop(rx);
    assert!(!picker.confirm(), "approval survived request cancellation");
}

#[cfg(feature = "webrtc")]
pub(crate) use choices::{Pending, Target};

#[cfg(feature = "webrtc")]
mod choices {
    use super::*;
    use skybridge_core::remote::{DisplayServer, ScreenCapturer, ScreenInfo};

    /// Only the compositor may bind a Wayland portal stream. X11 needs
    /// a specific connector and the same root rectangle after approval.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub(crate) enum Target {
        Portal,
        Monitor {
            id: u32,
            name: String,
            region: (i32, i32, u32, u32),
            primary: bool,
        },
    }
    impl Target {
        fn monitor(s: &ScreenInfo) -> Self {
            Self::Monitor {
                id: s.id,
                name: s.name.clone(),
                region: (s.x, s.y, s.width, s.height),
                primary: s.is_primary,
            }
        }

        pub fn resolve<'a>(
            &self,
            server: DisplayServer,
            outputs: &'a [ScreenInfo],
            requested: Option<u32>,
        ) -> Result<&'a ScreenInfo, String> {
            let output = match (server, self) {
                (DisplayServer::Wayland, Self::Portal) if outputs.len() == 1 => outputs.first(),
                (DisplayServer::X11, Self::Monitor { id, .. })
                    if outputs.iter().filter(|s| s.id == *id).count() == 1 =>
                {
                    outputs.iter().find(|s| &Self::monitor(s) == self)
                }
                _ => None,
            }
            .ok_or("the selected display changed before sharing")?;
            if requested.is_some_and(|id| id != output.id) {
                return Err("the requested screen is not the locally approved display".into());
            }
            Ok(output)
        }
    }
    pub(crate) struct Pending {
        outputs: Vec<Target>,
        selected: Option<oneshot::Receiver<usize>>,
    }
    impl Pending {
        pub async fn enumerate() -> Result<(Self, Option<Review>), String> {
            match DisplayServer::detect() {
                DisplayServer::Wayland => Ok((
                    Self {
                        outputs: vec![Target::Portal],
                        selected: None,
                    },
                    None,
                )),
                DisplayServer::X11 => {
                    let mut capturer = ScreenCapturer::new().map_err(|e| e.to_string())?;
                    capturer.initialize().await.map_err(|e| e.to_string())?;
                    let screens = capturer.get_screens().await.map_err(|e| e.to_string())?;
                    Self::monitors(screens)
                }
                _ => Err("no desktop available to share".into()),
            }
        }

        fn monitors(mut screens: Vec<ScreenInfo>) -> Result<(Self, Option<Review>), String> {
            if screens.is_empty()
                || screens
                    .iter()
                    .any(|s| s.width < 2 || s.height < 2 || s.name.trim().is_empty())
                || screens
                    .iter()
                    .map(|s| s.id)
                    .collect::<std::collections::HashSet<_>>()
                    .len()
                    != screens.len()
            {
                return Err("cannot identify the available displays".into());
            }
            screens.sort_by_key(|s| (!s.is_primary, s.x, s.y, s.id));
            let outputs = screens.iter().map(Target::monitor).collect();
            if screens.len() == 1 {
                return Ok((
                    Self {
                        outputs,
                        selected: None,
                    },
                    None,
                ));
            }
            let labels = screens
                .iter()
                .map(|s| {
                    let name: String = s
                        .name
                        .chars()
                        .filter(|c| !c.is_control())
                        .take(32)
                        .collect();
                    let primary = if s.is_primary {
                        tr(" · 主显示器", " · Primary", " · メイン")
                    } else {
                        ""
                    };
                    format!(
                        "{name}   {} × {}   ({}, {}){primary}",
                        s.width, s.height, s.x, s.y
                    )
                })
                .collect();
            let (reply, rx) = oneshot::channel();
            Ok((
                Self {
                    outputs,
                    selected: Some(rx),
                },
                Some(Review { labels, reply }),
            ))
        }

        pub fn approved(self) -> Result<Target, String> {
            let index = match self.selected {
                None if self.outputs.len() == 1 => 0,
                None => return Err("no display choice was offered".into()),
                Some(mut rx) => rx.try_recv().map_err(|_| "no display was approved")?,
            };
            self.outputs
                .into_iter()
                .nth(index)
                .ok_or_else(|| "the display choice is out of range".into())
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        fn monitor(id: u32, primary: bool) -> ScreenInfo {
            ScreenInfo {
                id,
                name: format!("DP-{id}"),
                width: 1024,
                height: 768,
                x: if primary { 1024 } else { 0 },
                y: 0,
                refresh_rate: 60.,
                scale: 1.,
                is_primary: primary,
            }
        }
        #[test]
        fn local_selection_requires_a_choice_and_pins_the_connector_and_bounds() {
            let screens = vec![monitor(2, false), monitor(6, true)];
            let (pending, review) = Pending::monitors(screens.clone()).unwrap();
            drop(review);
            assert!(pending.approved().is_err());
            let (pending, review) = Pending::monitors(screens.clone()).unwrap();
            let review = review.unwrap();
            assert!(review.labels[0].starts_with("DP-6"));
            review.reply.send(1).unwrap();
            let target = pending.approved().unwrap();
            assert_eq!(
                target
                    .resolve(DisplayServer::X11, &screens, None)
                    .unwrap()
                    .id,
                2
            );
            assert!(
                target
                    .resolve(DisplayServer::X11, &screens, Some(6))
                    .is_err()
            );
            assert!(
                target
                    .resolve(DisplayServer::X11, &screens[1..], None)
                    .is_err()
            );
            assert!(
                target
                    .resolve(DisplayServer::Wayland, &screens, None)
                    .is_err()
            );
            for change in 0..4 {
                let mut next = screens.clone();
                match change {
                    0 => next[0].x += 1,
                    1 => next[0].width -= 1,
                    2 => next[0].name = "Dock".into(),
                    _ => next[0].id = 9,
                }
                assert!(target.resolve(DisplayServer::X11, &next, None).is_err());
            }
        }

        #[test]
        fn no_ambiguous_monitor_and_no_portal_substitution() {
            let s = monitor(8, true);
            assert!(Pending::monitors(vec![]).is_err());
            assert!(Pending::monitors(vec![s.clone(), s.clone()]).is_err());
            let (pending, review) = Pending::monitors(vec![s.clone()]).unwrap();
            assert!(review.is_none());
            assert_eq!(pending.approved().unwrap(), Target::monitor(&s));
            let (pending, review) = Pending::monitors(vec![s.clone(), monitor(9, false)]).unwrap();
            review.unwrap().reply.send(2).unwrap();
            assert!(pending.approved().is_err());
            assert!(
                Target::Portal
                    .resolve(DisplayServer::X11, std::slice::from_ref(&s), None)
                    .is_err()
            );
            assert!(
                Target::Portal
                    .resolve(DisplayServer::Wayland, &[s.clone(), s.clone()], None)
                    .is_err()
            );
            assert!(
                Target::Portal
                    .resolve(DisplayServer::Wayland, &[s], Some(9))
                    .is_err()
            );
        }
    }
}
