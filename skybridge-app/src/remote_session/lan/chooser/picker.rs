//! Snapshot the observed hosts once per dialog. A peer with many addresses
//! must neither hide another peer nor multiply that peer's discovery record.
use super::*;

struct Match {
    peer: usize,
    routes: Vec<SocketAddr>,
}

pub(super) struct Picker {
    peers: Vec<DiscoveredDevice>,
    matches: RefCell<Vec<Match>>,
    query: gtk::SearchEntry,
    host: gtk::DropDown,
    route: gtk::DropDown,
    empty: gtk::Label,
    dialog: adw::AlertDialog,
    clipboard: gtk::CheckButton,
    sound: gtk::CheckButton,
}

impl Picker {
    pub(super) fn install(
        peers: Vec<DiscoveredDevice>,
        fields: &gtk::Box,
        dialog: &adw::AlertDialog,
        clipboard: &gtk::CheckButton,
        sound: &gtk::CheckButton,
    ) -> Rc<Self> {
        let query = gtk::SearchEntry::new();
        query.set_placeholder_text(Some(tr(
            "按设备名称或地址搜索",
            "Search by device name or address",
            "端末名またはアドレスで検索",
        )));
        let host = gtk::DropDown::from_strings(&[]);
        host.set_tooltip_text(Some(tr("选择设备", "Choose a device", "端末を選択")));
        let route = gtk::DropDown::from_strings(&[]);
        route.set_tooltip_text(Some(tr(
            "桌面地址",
            "Desktop address",
            "デスクトップのアドレス",
        )));
        let empty = gtk::Label::new(Some(tr(
            "没有匹配的桌面",
            "No matching desktops",
            "一致するデスクトップがありません",
        )));
        fields.append(&query);
        fields.append(&host);
        fields.append(&route);
        fields.append(&empty);
        fields.append(clipboard);
        fields.append(sound);
        let picker = Rc::new(Self {
            peers,
            matches: RefCell::default(),
            query,
            host,
            route,
            empty,
            dialog: dialog.clone(),
            clipboard: clipboard.clone(),
            sound: sound.clone(),
        });
        // Handle changes synchronously: there must be no interval during
        // which confirming a new search would still use the old route.
        let weak = Rc::downgrade(&picker);
        picker.query.connect_changed(move |_| {
            if let Some(picker) = weak.upgrade() {
                picker.filter();
            }
        });
        let weak = Rc::downgrade(&picker);
        picker.host.connect_selected_notify(move |_| {
            if let Some(picker) = weak.upgrade() {
                picker.show_routes();
            }
        });
        let weak = Rc::downgrade(&picker);
        picker.route.connect_selected_notify(move |_| {
            if let Some(picker) = weak.upgrade() {
                picker.clear_choices();
            }
        });
        picker.filter();
        picker
    }

    fn filter(&self) {
        let query = self.query.text().trim().to_lowercase();
        let mut matches = Vec::new();
        let names = gtk::StringList::new(&[]);
        for (index, peer) in self.peers.iter().enumerate() {
            let name = label(peer);
            let by_name = query.is_empty() || name.to_lowercase().contains(&query);
            let routes: Vec<_> = peer
                .remote_addresses
                .iter()
                .filter(|addr| by_name || addr.ip().to_string().contains(&query))
                .copied()
                .collect();
            if !routes.is_empty() {
                names.append(&name);
                matches.push(Match {
                    peer: index,
                    routes,
                });
            }
        }
        let any = !matches.is_empty();
        self.matches.replace(matches);
        self.host.set_model(Some(&names));
        self.host.set_visible(any);
        self.empty.set_visible(!any);
        self.show_routes();
    }

    fn show_routes(&self) {
        let names = gtk::StringList::new(&[]);
        if let Some(entry) = self.matches.borrow().get(self.host.selected() as usize) {
            for address in &entry.routes {
                names.append(&address.to_string());
            }
        }
        self.route.set_model(Some(&names));
        self.route.set_visible(names.n_items() > 0);
        self.clear_choices();
    }

    fn clear_choices(&self) {
        self.clipboard.set_active(false);
        self.sound.set_active(false);
        let selected = self.selection().is_some();
        self.dialog.set_response_enabled("view", selected);
        self.clipboard.set_visible(selected);
        self.sound.set_visible(selected);
    }

    pub(super) fn selection(&self) -> Option<(&DiscoveredDevice, SocketAddr)> {
        let matches = self.matches.borrow();
        let row = matches.get(self.host.selected() as usize)?;
        Some((
            self.peers.get(row.peer)?,
            *row.routes.get(self.route.selected() as usize)?,
        ))
    }
}

pub(super) fn candidates(observations: &[DiscoveredDevice]) -> Vec<DiscoveredDevice> {
    let mut peers = observations
        .iter()
        .filter(|d| has_route(d))
        .cloned()
        .collect::<Vec<_>>();
    for peer in &mut peers {
        peer.remote_addresses.sort_unstable();
        peer.remote_addresses.dedup();
    }
    peers.sort_by_cached_key(|peer| (label(peer).to_lowercase(), peer.device_id.clone()));
    peers
}

#[cfg(test)]
mod tests {
    use super::*;
    use skybridge_core::discovery::Platform;

    #[test]
    fn full_picker_keeps_host_and_route_bound_across_search_and_resets_permissions() {
        const MARKER: &str = "Verified 72 desktop hosts, two addresses and retired approvals";
        let Some(_root) = crate::private_gtk::session("SKYBRIDGE_HOST_PICKER_CHILD", MARKER) else {
            return;
        };
        let device = |index: u8| {
            let mut d = DiscoveredDevice::new(
                format!("unit-{index}"),
                format!("Desktop {index:02}"),
                format!("{index:02x}").repeat(32),
                Platform::Windows,
            );
            d.is_online = true;
            d.capabilities.push(DeviceCapability::RemoteDesktopView);
            d.remote_addresses
                .push(format!("192.0.2.{index}:5901").parse().unwrap());
            d
        };
        let mut observations: Vec<_> = (1..=71).map(device).collect();
        // Many routes for the first device must not consume a global row limit.
        for n in 2..=65 {
            observations[0]
                .remote_addresses
                .push(format!("192.0.2.1:{}", 5900 + n).parse().unwrap());
        }
        let mut last = device(72);
        last.name = "Workshop Study Mac".into();
        last.remote_addresses.extend([
            "[2001:db8::b]:5901".parse::<SocketAddr>().unwrap(),
            "192.0.2.72:5901".parse().unwrap(),
        ]);
        last.transfer_addresses
            .push("198.51.100.9:5100".parse().unwrap());
        observations.push(last.clone());
        let mut offline = device(73);
        offline.is_online = false;
        observations.push(offline);
        let dialog = adw::AlertDialog::builder().build();
        dialog.add_response("view", "View");
        let fields = gtk::Box::new(gtk::Orientation::Vertical, 8);
        let clip = gtk::CheckButton::new();
        let sound = gtk::CheckButton::new();
        let picker = Picker::install(candidates(&observations), &fields, &dialog, &clip, &sound);
        assert_eq!(picker.host.model().unwrap().n_items(), 72);
        picker.host.set_selected(71);
        assert_eq!(picker.selection().unwrap().0.device_id, "unit-72");
        clip.set_active(true);
        sound.set_active(true);
        picker.query.set_text("  sTUdy  ");
        assert_eq!(picker.host.model().unwrap().n_items(), 1);
        assert_eq!(picker.route.model().unwrap().n_items(), 2);
        assert!(!clip.is_active() && !sound.is_active());
        clip.set_active(true);
        sound.set_active(true);
        picker.route.set_selected(1);
        assert!(!clip.is_active() && !sound.is_active());
        picker.query.set_text("2001:DB8::B");
        assert_eq!(picker.route.model().unwrap().n_items(), 1);
        let (chosen, address) = picker.selection().unwrap();
        assert_eq!(address, "[2001:db8::b]:5901".parse::<SocketAddr>().unwrap());
        assert!(same_choice(&last, chosen, address));
        last.remote_addresses.retain(|addr| *addr != address);
        assert!(!same_choice(&last, chosen, address));
        last.remote_addresses.push(address);
        last.public_key_fingerprint = "fe".repeat(32);
        assert!(!same_choice(&last, chosen, address));
        for term in ["198.51.100.9", "5901", "Desktop 73"] {
            picker.query.set_text(term);
            assert!(picker.selection().is_none() && !dialog.is_response_enabled("view"));
        }
        picker.query.set_text("");
        assert!(dialog.is_response_enabled("view"));
        assert_eq!(picker.host.model().unwrap().n_items(), 72);
        println!("{MARKER}");
    }
}
