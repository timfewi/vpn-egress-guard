//! The daemon is the only service allowed to request LocalAPI mutations.
use crate::provider::catalog::{Action, Local};
use http_body_util::{BodyExt, Full, Limited};
use hyper::{Method, Request, body::Bytes, client::conn::http1};
use hyper_util::rt::TokioIo;
use std::time::Duration;
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::UnixStream,
    time::timeout,
};

const LIMIT: usize = 1 << 20;
const FAILED: &str = "local service unavailable";
const BUDGET: Duration = Duration::from_millis(750);

pub(crate) struct SystemApi;
impl Local for SystemApi {
    fn supports(&self, version: &str) -> bool {
        matches!(version, "1.106.5" | "1.106.6")
    }
    async fn exchange(&self, action: Action) -> Result<Vec<u8>, &'static str> {
        timeout(BUDGET, async {
            let socket = UnixStream::connect("/run/tailscale/tailscaled.sock")
                .await
                .map_err(|_| FAILED)?;
            if socket.peer_cred().map_err(|_| FAILED)?.uid() != 0 {
                return Err(FAILED);
            }
            http(socket, action).await
        })
        .await
        .map_err(|_| FAILED)?
    }
}

/// The HTTP codec has no connect operation. The caller owns the connection
/// and authenticates it before sending any request. Cancelling drops both sides.
pub async fn http(
    stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    action: Action,
) -> Result<Vec<u8>, &'static str> {
    let (method, resource) = match action {
        Action::Status => (Method::GET, "status"),
        Action::Prefs => (Method::GET, "prefs"),
        Action::Patch(_) => (Method::PATCH, "prefs"),
    };
    let request = Request::builder()
        .method(method)
        .uri(format!("/localapi/v0/{resource}"))
        .header("host", "local-tailscaled.sock")
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(action.body())))
        .map_err(|_| FAILED)?;
    let (mut client, driver) = http1::Builder::new()
        .max_headers(64)
        .max_buf_size(32768)
        .handshake(TokioIo::new(stream))
        .await
        .map_err(|_| FAILED)?;
    let receive = async {
        let response = client.send_request(request).await.map_err(|_| FAILED)?;
        if response.status() != 200 {
            return Err(FAILED);
        }
        let body = Limited::new(response.into_body(), LIMIT)
            .collect()
            .await
            .map_err(|_| FAILED)?;
        Ok(body.to_bytes().to_vec())
    };
    tokio::pin!(receive);
    tokio::select! {
        result = &mut receive => result,
        result = driver => { result.map_err(|_|FAILED)?; receive.await }
    }
}
