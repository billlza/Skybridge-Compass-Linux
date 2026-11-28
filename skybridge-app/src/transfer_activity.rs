//! Bounded live projection of the existing transfer engine onto the GTK page.
use gtk4::glib;
use skybridge_core::transfer::FileTransferEngine;
use skybridge_ui::{DashboardPage, TransfersPage};
use std::{
    cell::{Cell, RefCell},
    rc::Rc,
    sync::Arc,
};

pub(crate) struct Controller {
    settings: super::RuntimeSettings,
    history: Rc<super::transfer_history::Archive>,
    runtime: Arc<tokio::runtime::Runtime>,
    engine: Arc<FileTransferEngine>,
    page: Rc<TransfersPage>,
    dashboard: std::rc::Weak<DashboardPage>,
    timer: RefCell<Option<glib::SourceId>>,
    task: RefCell<Option<tokio::task::AbortHandle>>,
    stopped: Cell<bool>,
}
impl Controller {
    pub fn new(
        history: Rc<super::transfer_history::Archive>,
        settings: super::RuntimeSettings,
        runtime: Arc<tokio::runtime::Runtime>,
        engine: Arc<FileTransferEngine>,
        page: Rc<TransfersPage>,
        dashboard: &Rc<DashboardPage>,
    ) -> Rc<Self> {
        let owner = Rc::new(Self {
            history,
            settings,
            runtime,
            engine,
            page,
            dashboard: Rc::downgrade(dashboard),
            timer: RefCell::new(None),
            task: RefCell::new(None),
            stopped: Cell::new(false),
        });
        let weak = Rc::downgrade(&owner);
        *owner.timer.borrow_mut() = Some(glib::timeout_add_seconds_local(2, move || {
            let Some(owner) = weak.upgrade() else {
                return glib::ControlFlow::Break;
            };
            owner.refresh();
            glib::ControlFlow::Continue
        }));
        owner.refresh();
        owner
    }
    fn refresh(self: &Rc<Self>) {
        if self.stopped.get() || self.task.borrow().is_some() {
            return;
        }
        let engine = self.engine.clone();
        let task = self
            .runtime
            .spawn(async move { engine.recent_transfers(128).await });
        *self.task.borrow_mut() = Some(task.abort_handle());
        let weak = Rc::downgrade(self);
        glib::MainContext::default().spawn_local(async move {
            let result = task.await;
            let Some(owner) = weak.upgrade().filter(|owner| !owner.stopped.get()) else {
                return;
            };
            owner.task.borrow_mut().take();
            match result {
                Ok((transfers, total)) => {
                    owner.history.enable(
                        owner
                            .settings
                            .require_current()
                            .is_ok_and(|s| s.transfer.keep_history),
                    );
                    owner.history.add(
                        transfers
                            .iter()
                            .rev()
                            .filter_map(super::transfer_history::Entry::outgoing),
                    );
                    owner.page.update_transfers(&transfers, total);
                    if let Some(dashboard) = owner.dashboard.upgrade() {
                        dashboard.update_transfer_count(total);
                    }
                }
                Err(error) => {
                    tracing::error!(%error, "Transfer status worker failed");
                    owner.page.set_unavailable();
                }
            }
        });
    }
    pub fn stop(&self) {
        self.stopped.set(true);
        if let Some(timer) = self.timer.borrow_mut().take() {
            timer.remove();
        }
        if let Some(task) = self.task.borrow_mut().take() {
            task.abort();
        }
    }
}
impl Drop for Controller {
    fn drop(&mut self) {
        self.stop();
    }
}
