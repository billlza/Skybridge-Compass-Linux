//! Session-only history. No cached row can become a connection target.
use crate::{pages::account_devices::AccountDevicesPanel, utils::localized_text as tr};
use gtk4::{self as gtk, gio, glib, prelude::*};
use skybridge_core::{discovery::DiscoveredDevice, p2p::TrustStore};
use std::{cell::RefCell, collections::HashSet, rc::Rc};

struct Visit {
    id: String,
    name: String,
}

// ID aliases here can only suppress a history row. They cannot grant trust.
pub(super) fn key(id: &str) -> String {
    let id = id.trim().to_ascii_lowercase();
    id.strip_prefix("id:").unwrap_or(&id).to_owned()
}

#[derive(Default)]
struct History {
    visits: Vec<Rc<Visit>>,
    active: HashSet<String>,
    nearby: HashSet<String>,
    hidden: bool,
}

impl History {
    fn update(&mut self, connections: Vec<(String, String)>) {
        let mut active = HashSet::new();
        for (device, name) in connections {
            let id = key(&device);
            if id.is_empty() || !active.insert(id.clone()) || self.active.contains(&id) {
                continue;
            }
            self.visits.retain(|row| row.id != id);
            self.visits.insert(0, Rc::new(Visit { id, name }));
        }
        self.visits.truncate(5);
        self.active = active;
    }

    fn offline(&self) -> Vec<Rc<Visit>> {
        self.visits
            .iter()
            .filter(|row| {
                !self.hidden && !self.active.contains(&row.id) && !self.nearby.contains(&row.id)
            })
            .cloned()
            .collect()
    }

    fn remove(&mut self, shown: &[Rc<Visit>], protected: &HashSet<String>) -> usize {
        let eligible = self.offline();
        let before = self.visits.len();
        self.visits.retain(|row| {
            protected.contains(&row.id)
                || !shown.iter().any(|selected| Rc::ptr_eq(selected, row))
                || !eligible.iter().any(|current| Rc::ptr_eq(current, row))
        });
        before - self.visits.len()
    }
}

pub(super) struct Recent {
    pub(super) root: gtk::Box,
    items: gtk::Box,
    history: RefCell<History>,
    status: gtk::Label,
    account: Rc<AccountDevicesPanel>,
}

impl Recent {
    pub(super) fn new(account: Rc<AccountDevicesPanel>) -> Rc<Self> {
        let root = gtk::Box::new(gtk::Orientation::Vertical, 8);
        root.add_css_class("discovery-recent-card");
        root.set_visible(false);
        let title = gtk::Label::builder()
            .label(tr("最近连接", "Recent connections", "最近の接続"))
            .xalign(0.)
            .build();
        title.add_css_class("heading");
        let items = gtk::Box::new(gtk::Orientation::Vertical, 6);
        let clear = gtk::Button::with_label(tr(
            "清理未配对的离线记录",
            "Clear unpaired offline history",
            "未ペアリングのオフライン履歴を消去",
        ));
        clear.set_halign(gtk::Align::Start);
        let status = gtk::Label::builder()
            .xalign(0.)
            .wrap(true)
            .visible(false)
            .build();
        root.append(&title);
        root.append(&items);
        root.append(&clear);
        root.append(&status);
        let panel = Rc::new(Self {
            root,
            items,
            history: RefCell::default(),
            status,
            account,
        });
        let weak = Rc::downgrade(&panel);
        clear.connect_clicked(move |button| {
            let Some(panel) = weak.upgrade() else { return };
            let shown = panel.history.borrow().offline();
            if shown.is_empty() || !button.is_sensitive() {
                return;
            }
            button.set_sensitive(false);
            let button = button.clone();
            glib::spawn_future_local(async move {
                let revision = TrustStore::revision();
                let known = gio::spawn_blocking(|| {
                    TrustStore::load().map(|trust| {
                        trust
                            .list_peers()
                            .into_iter()
                            .map(|peer| key(&peer.device_id))
                            .collect::<HashSet<_>>()
                    })
                })
                .await;
                button.set_sensitive(true);
                if !shown.iter().any(|old| {
                    panel
                        .history
                        .borrow()
                        .visits
                        .iter()
                        .any(|row| Rc::ptr_eq(row, old))
                }) {
                    return;
                }
                let result = match known {
                    Ok(Ok(mut known)) if revision == TrustStore::revision() => {
                        known.extend(panel.account.registered_ids().iter().map(|id| key(id)));
                        let count = panel.history.borrow_mut().remove(&shown, &known);
                        panel.render();
                        if count == 0 {
                            tr(
                                "没有可清理的离线记录。",
                                "No eligible offline history.",
                                "消去できるオフライン履歴はありません。",
                            )
                        } else {
                            tr(
                                "已清理未配对的离线记录。",
                                "Unpaired offline history cleared.",
                                "未ペアリングのオフライン履歴を消去しました。",
                            )
                        }
                    }
                    _ => tr(
                        "无法确认当前配对，未清理任何记录。",
                        "Could not verify current pairings. History was kept.",
                        "現在のペアリングを確認できないため、履歴を保持しました。",
                    ),
                };
                panel.status.set_text(result);
                panel.status.set_visible(true);
            });
        });
        panel
    }

    pub(super) fn reset(&self) {
        // Preserve the current active set: an old session still draining must
        // not insert its name into the next account's history.
        self.history.borrow_mut().visits.clear();
        self.render();
    }

    pub(super) fn update(&self, active: Vec<(String, String)>) {
        self.history.borrow_mut().update(active);
        self.render();
    }

    pub(super) fn nearby(&self, devices: &[DiscoveredDevice]) {
        let current = devices
            .iter()
            .filter(|peer| peer.is_online)
            .map(|peer| key(&peer.device_id))
            .collect();
        if self.history.borrow().nearby != current {
            self.history.borrow_mut().nearby = current;
            self.render();
        }
    }

    pub(super) fn hide(&self, hidden: bool) {
        if self.history.borrow().hidden != hidden {
            self.history.borrow_mut().hidden = hidden;
            self.render();
        }
    }

    fn render(&self) {
        while let Some(child) = self.items.first_child() {
            self.items.remove(&child);
        }
        self.status.set_visible(false);
        let rows = self.history.borrow().offline();
        self.root.set_visible(!rows.is_empty());
        for row in rows {
            self.items.append(
                &gtk::Label::builder()
                    .label(&row.name)
                    .xalign(0.)
                    .ellipsize(gtk::pango::EllipsizeMode::End)
                    .build(),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn offline_clear_retains_known_online_and_replacement_visits() {
        let mut history = History::default();
        let names = |ids: &[&str]| {
            ids.iter()
                .map(|id| (id.to_string(), "same".to_owned()))
                .collect()
        };
        history.update(names(&["one", "two", "three", "four", "five"]));
        assert!(history.offline().is_empty());
        history.update(vec![]);
        let shown = history.offline();
        history.update(names(&["one", "two"]));
        history.update(names(&["one"]));
        history.nearby.insert(key("ID:Three"));
        let protected = HashSet::from([key("id:four")]);
        history.hidden = true;
        assert_eq!(history.remove(&shown, &protected), 0);
        history.hidden = false;
        assert_eq!(history.remove(&shown, &protected), 1);
        assert_eq!(history.remove(&shown, &protected), 0);
        assert_eq!(history.visits.len(), 4);
        assert!(history.visits.iter().all(|row| row.id != "five"));
        assert_eq!(history.offline().len(), 2);
        history.visits.clear();
        history.update(names(&["one"]));
        history.update(vec![]);
        assert!(history.offline().is_empty());
    }
}
