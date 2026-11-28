//! One city-level fix from the user's desktop portal. The dedicated D-Bus connection
//! owns the request and session, so cancellation also releases pending permission UI.
use super::{Location, range};
use futures::StreamExt;
use std::{collections::HashMap, time::Duration};
use zbus::{Connection, OwnedObjectPath, OwnedVariant, Proxy, Variant};

const DEST: &str = "org.freedesktop.portal.Desktop";
const ROOT: &str = "/org/freedesktop/portal/desktop";
#[derive(Debug)]
pub(super) enum Failure {
    Unavailable,
    Declined,
    Invalid,
}
fn number(data: &HashMap<String, OwnedVariant>, key: &str) -> Option<f64> {
    data.get(key)
        .and_then(|v| v.try_clone().ok())
        .and_then(|v| f64::try_from(v).ok())
}
async fn fix(conn: &Connection) -> Result<Location, Failure> {
    let portal = Proxy::new(conn, DEST, ROOT, "org.freedesktop.portal.Location")
        .await
        .map_err(|_| Failure::Unavailable)?;
    let nonce = uuid::Uuid::new_v4().simple().to_string();
    let session_token = format!("skybridge_weather_{nonce}");
    let options = HashMap::from([
        (
            "session_handle_token",
            Variant::from(session_token.as_str()),
        ),
        ("accuracy", Variant::from(2_u32)),
    ]);
    let session: OwnedObjectPath = portal
        .call("CreateSession", &(options,))
        .await
        .map_err(|_| Failure::Unavailable)?;
    let result = async {
        let owner = conn
            .unique_name()
            .ok_or(Failure::Unavailable)?
            .as_str()
            .trim_start_matches(':')
            .replace('.', "_");
        let token = format!("skybridge_fix_{nonce}");
        let path = format!("{ROOT}/request/{owner}/{token}");
        let request = Proxy::new(conn, DEST, path.as_str(), "org.freedesktop.portal.Request")
            .await
            .map_err(|_| Failure::Unavailable)?;
        let mut responses = request
            .receive_signal("Response")
            .await
            .map_err(|_| Failure::Unavailable)?;
        let mut positions = portal
            .receive_signal("LocationUpdated")
            .await
            .map_err(|_| Failure::Unavailable)?;
        let returned: OwnedObjectPath = portal
            .call(
                "Start",
                &(
                    &session,
                    "",
                    HashMap::from([("handle_token", Variant::from(token.as_str()))]),
                ),
            )
            .await
            .map_err(|_| Failure::Unavailable)?;
        if returned.as_str() != path {
            return Err(Failure::Invalid);
        }
        let response = responses.next().await.ok_or(Failure::Unavailable)?;
        let (code, _): (u32, HashMap<String, OwnedVariant>) = response
            .body()
            .deserialize()
            .map_err(|_| Failure::Invalid)?;
        if code != 0 {
            return Err(if code == 1 {
                Failure::Declined
            } else {
                Failure::Unavailable
            });
        }
        while let Some(msg) = positions.next().await {
            let (handle, data): (OwnedObjectPath, HashMap<String, OwnedVariant>) =
                msg.body().deserialize().map_err(|_| Failure::Invalid)?;
            if handle != session {
                continue;
            }
            let latitude = number(&data, "Latitude").ok_or(Failure::Invalid)?;
            let longitude = number(&data, "Longitude").ok_or(Failure::Invalid)?;
            range(latitude, -90., 90.).map_err(|_| Failure::Invalid)?;
            range(longitude, -180., 180.).map_err(|_| Failure::Invalid)?;
            return Ok(Location {
                latitude,
                longitude,
                city: String::new(),
            });
        }
        Err(Failure::Unavailable)
    }
    .await;
    let close = async {
        let closer = Proxy::new(
            conn,
            DEST,
            session.as_str(),
            "org.freedesktop.portal.Session",
        )
        .await?;
        closer.call::<_, _, ()>("Close", &()).await
    };
    if !matches!(
        tokio::time::timeout(Duration::from_secs(2), close).await,
        Ok(Ok(()))
    ) {
        tracing::debug!("Location session closed with its private bus connection");
    }
    result
}
pub(super) async fn city() -> Result<Location, Failure> {
    tokio::time::timeout(Duration::from_secs(45), async {
        let conn = Connection::session()
            .await
            .map_err(|_| Failure::Unavailable)?;
        fix(&conn).await
    })
    .await
    .map_err(|_| Failure::Unavailable)?
}
