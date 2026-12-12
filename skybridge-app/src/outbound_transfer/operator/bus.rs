//! File selection is resolved by the same GTK application that owns the
//! authenticated routes. There is no second listener or session registry.
use super::*;
use std::{cell::Cell, path::Path, rc::Rc};

mod command;
#[cfg(test)]
mod tests;
pub(crate) use command::run_command;

const PATH: &str = "/com/skybridge/compass/ubuntu/Files";
const INTERFACE: &str = "com.skybridge.compass.ubuntu.Files1";
const BUS: &str = "org.freedesktop.DBus";
const BUS_PATH: &str = "/org/freedesktop/DBus";
const XML: &str = r#"<node>
<interface name="com.skybridge.compass.ubuntu.Files1">
<method name="Recipients"><arg type="s" direction="out"/></method>
<method name="Send"><arg type="s" direction="in"/><arg type="s" direction="in"/>
<arg type="u" direction="in"/><arg type="s" direction="out"/></method>
</interface></node>"#;
const RUNTIME: &str = "linux_app_runtime";
const UNKNOWN: &str = "delivery_unconfirmed";

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Destination {
    device_ref: String,
    name: String,
    transport: String,
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Catalog {
    runtime_target: String,
    recipients: Vec<Destination>,
}

impl Catalog {
    fn current(registry: &Registry) -> Result<Self, &'static str> {
        let recipients = registry
            .targets()
            .into_iter()
            .filter_map(|(target, name)| {
                Some(Destination {
                    transport: target.transport().into(),
                    name,
                    device_ref: target.reference?,
                })
            })
            .collect();
        let catalog = Self {
            runtime_target: RUNTIME.into(),
            recipients,
        };
        catalog.check()?;
        Ok(catalog)
    }

    fn check(&self) -> Result<(), &'static str> {
        let mut seen = HashSet::new();
        if self.runtime_target != RUNTIME
            || self.recipients.len() > 256
            || !self.recipients.iter().all(|v| {
                is_reference(&v.device_ref)
                    && seen.insert(&v.device_ref)
                    && !v.name.trim().is_empty()
                    && v.name.len() <= 512
                    && !v.name.chars().any(char::is_control)
                    && matches!(v.transport.as_str(), "network" | "usb" | "webrtc")
            })
        {
            return Err("invalid_or_ambiguous_file_catalog");
        }
        Ok(())
    }

    fn select(&self, reference: &str) -> Result<&Destination, &'static str> {
        self.check()?;
        self.recipients
            .iter()
            .find(|entry| entry.device_ref == reference)
            .ok_or("file_recipient_no_longer_current")
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Receipt {
    runtime_target: String,
    device_ref: String,
    transport: String,
    receipt_verified: bool,
    delivery: VerifiedDelivery,
}

impl Receipt {
    fn check(&self, reference: &str, transport: &str) -> Result<(), &'static str> {
        if self.runtime_target != RUNTIME
            || !self.receipt_verified
            || self.device_ref != reference
            || self.transport != transport
            || !is_digest(&self.delivery.sha256)
            || !Uuid::parse_str(&self.delivery.transfer_id).is_ok_and(|id| !id.is_nil())
        {
            return Err(UNKNOWN);
        }
        Ok(())
    }
}

fn require_source(path: &Path) -> Result<(), &'static str> {
    if !path.is_absolute()
        || path.as_os_str().len() > 4096
        || path
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
        || !std::fs::symlink_metadata(path).is_ok_and(|m| m.is_file())
    {
        return Err("regular_absolute_file_required");
    }
    Ok(())
}

async fn require_user(connection: &gio::DBusConnection, peer: &str) -> Result<(), &'static str> {
    if !peer.starts_with(':') {
        return Err("local_user_required");
    }
    let uid = gio::Credentials::new()
        .unix_user()
        .map_err(|_| "local_user_unavailable")?;
    let response = connection
        .call_future(
            Some(BUS),
            BUS_PATH,
            BUS,
            "GetConnectionUnixUser",
            Some(&(peer,).to_variant()),
            None,
            gio::DBusCallFlags::NO_AUTO_START,
            3000,
        )
        .await
        .map_err(|_| "local_user_unavailable")?;
    if response.get::<(u32,)>() != Some((uid,)) {
        return Err("local_user_required");
    }
    Ok(())
}

async fn handle(
    owner: &Rc<SendControls>,
    connection: &gio::DBusConnection,
    sender: &str,
    method: &str,
    args: glib::Variant,
) -> Result<String, &'static str> {
    if method == "Recipients" {
        require_user(connection, sender).await?;
        if owner.stopped.get() {
            return Err("app_closing");
        }
        if let Some(c) = &owner.registry.classic {
            c.settings
                .require_current()
                .map_err(|_| "settings_unavailable")?;
        }
        return serde_json::to_string(&Catalog::current(&owner.registry)?)
            .map_err(|_| "file_catalog_unavailable");
    }
    if method != "Send" {
        return Err("invalid_request");
    }
    let (reference, path, seconds) = args
        .get::<(String, String, u32)>()
        .ok_or("invalid_request")?;
    if !is_reference(&reference) || !(1..=3600).contains(&seconds) {
        return Err("invalid_request");
    }
    let expires = Instant::now() + Duration::from_secs(u64::from(seconds));
    // Subscribe before checking the sender. A disconnected unique bus name
    // cannot be reused by another request or keep this transfer alive.
    let cancel = watch::Sender::new(false);
    let stop = cancel.clone();
    let _watch = connection.subscribe_to_signal(
        Some(BUS),
        Some(BUS),
        Some("NameOwnerChanged"),
        Some(BUS_PATH),
        Some(sender),
        gio::DBusSignalFlags::NONE,
        move |_| {
            stop.send_replace(true);
        },
    );
    require_user(connection, sender).await?;
    if owner.stopped.get() || owner.busy.get() {
        return Err("file_transfer_busy");
    }
    if let Some(classic) = &owner.registry.classic {
        if !classic
            .settings
            .require_current()
            .map_err(|_| "settings_unavailable")?
            .allows_file_transfers()
        {
            return Err("file_transfer_disabled");
        }
        if classic.paused.lock().is_some() {
            return Err("paused_transfer_pending");
        }
    }
    let path = PathBuf::from(path);
    require_source(&path)?;
    let target = resolve_action(&owner.registry, &reference)?;
    let transport = target.transport();
    if *cancel.borrow() || expires <= Instant::now() {
        return Err("request_expired");
    }
    let (reply, mut done) = oneshot::channel();
    owner.start(
        target,
        vec![path],
        false,
        Some(Call {
            cancel: cancel.clone(),
            reply,
        }),
    );
    let (outcome, late) = tokio::select! {
        biased;
        receipt=&mut done => (receipt.map_err(|_|UNKNOWN)?,false),
        _=glib::timeout_future(expires.saturating_duration_since(Instant::now()))=>{
            // Keep ownership until the real transfer retires. A cancelled
            // request after the final write is never evidence of non-delivery.
            cancel.send_replace(true);
            (glib::future_with_timeout(Duration::from_secs(8),done).await.map_err(|_|UNKNOWN)?.map_err(|_|UNKNOWN)?,true)
        }
    };
    let mut receipts = outcome.map_err(|(_, _, uncertain)| {
        if uncertain {
            UNKNOWN
        } else if late {
            "transfer_timed_out"
        } else {
            "transfer_failed"
        }
    })?;
    if receipts.len() != 1 {
        return Err(UNKNOWN);
    }
    let delivery = receipts.pop().ok_or(UNKNOWN)?;
    let result = Receipt {
        runtime_target: RUNTIME.into(),
        device_ref: reference.clone(),
        transport: transport.into(),
        receipt_verified: true,
        delivery,
    };
    result.check(&reference, transport)?;
    serde_json::to_string(&result).map_err(|_| UNKNOWN)
}

fn register(
    connection: &gio::DBusConnection,
    owner: std::rc::Weak<SendControls>,
) -> Result<gio::RegistrationId, String> {
    let schema = gio::DBusNodeInfo::for_xml(XML).map_err(|e| e.to_string())?;
    let info = schema
        .lookup_interface(INTERFACE)
        .ok_or("missing file command interface")?;
    let pending = Rc::new(Cell::new(0u32));
    connection
        .register_object(PATH, &info)
        .method_call(move |connection, sender, _, _, method, args, invocation| {
            let (Some(owner), Some(sender)) = (owner.upgrade(), sender) else {
                invocation.return_dbus_error("com.skybridge.FileError", "app_unavailable");
                return;
            };
            if pending.get() >= 8 {
                invocation.return_dbus_error("com.skybridge.FileError", "file_transfer_busy");
                return;
            }
            pending.set(pending.get() + 1);
            let pending = pending.clone();
            let sender = sender.to_owned();
            let method = method.to_owned();
            glib::MainContext::default().spawn_local(async move {
                let result = handle(&owner, &connection, &sender, &method, args).await;
                pending.set(pending.get() - 1);
                match result {
                    Ok(data) => invocation.return_value(Some(&(data,).to_variant())),
                    Err(code) => invocation.return_dbus_error("com.skybridge.FileError", code),
                }
            });
        })
        .build()
        .map_err(|e| e.to_string())
}

pub(in crate::outbound_transfer) fn install(
    app: &libadwaita::Application,
    owner: &Rc<SendControls>,
) {
    if app.flags().contains(gio::ApplicationFlags::NON_UNIQUE) {
        return;
    }
    let Some(connection) = app.dbus_connection() else {
        tracing::warn!("File commands unavailable without a desktop session bus");
        return;
    };
    let registration = match register(&connection, Rc::downgrade(owner)) {
        Ok(value) => Cell::new(Some(value)),
        Err(error) => {
            tracing::error!(%error,"Could not install authenticated file commands");
            return;
        }
    };
    app.connect_shutdown(move |_| {
        if let Some(id) = registration.take()
            && let Err(error) = connection.unregister_object(id)
        {
            tracing::error!(%error,"Could not withdraw authenticated file commands");
        }
    });
}
