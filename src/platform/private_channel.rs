//! Private socket I/O shared by the two ends of the worker session.
use crate::{
    platform::wire,
    protocol::worker::{Envelope, FAILED},
};
use serde::Serialize;
use std::time::Duration;
use tokio::{net::UnixStream, time::timeout};
pub(crate) async fn send<T: Serialize>(s: &mut UnixStream, message: T) -> Result<(), &'static str> {
    timeout(
        Duration::from_millis(300),
        wire::send(
            s,
            &Envelope {
                version: 1,
                message,
            },
        ),
    )
    .await
    .map_err(|_| FAILED)?
}
pub(crate) async fn read<T: serde::de::DeserializeOwned + Serialize>(
    s: &mut UnixStream,
) -> Result<T, &'static str> {
    let envelope: Envelope<T> = wire::receive(s).await?;
    if envelope.version != 1 {
        return Err(FAILED);
    }
    Ok(envelope.message)
}
