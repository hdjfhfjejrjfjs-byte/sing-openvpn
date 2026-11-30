//! Zero-cost `sing` foundation conversions (`PacketBuf`, `CancelToken`) and Tokio async
//! wrappers (`AsyncClient`, `AsyncServer`) for `sing-openvpn`.

use sing::{CancelToken, PacketBuf};

use crate::buffer::PacketBuffer;
use crate::client::Client;
use crate::context::Context;
use crate::error::{Error, ErrorKind, Result};
use crate::options::ServerDataBuffer;
use crate::server::Server;

impl From<PacketBuf> for PacketBuffer {
    fn from(buf: PacketBuf) -> Self {
        let front = buf.front_headroom();
        let rear = buf.rear_reserved();
        Self::with_front_and_rear(front, buf.as_slice(), rear)
    }
}

impl From<PacketBuffer> for PacketBuf {
    fn from(buf: PacketBuffer) -> Self {
        let headroom = buf.start();
        Self::from_slice_with_headroom(headroom, buf.bytes(), 0)
    }
}

/// Bridges a Tokio [`CancelToken`] to a cooperative `sing-openvpn` [`Context`].
pub fn context_from_cancel_token(cancel: &CancelToken) -> Context {
    let (ctx, handle) = Context::background().with_cancel();
    if cancel.is_cancelled() {
        handle.cancel();
        return ctx;
    }
    if let Ok(rt) = tokio::runtime::Handle::try_current() {
        let tok = cancel.clone();
        rt.spawn(async move {
            tok.cancelled().await;
            handle.cancel();
        });
    }
    ctx
}

/// Tokio-friendly async facade around [`Client`].
#[derive(Clone)]
pub struct AsyncClient {
    inner: Client,
}

impl AsyncClient {
    pub fn new(inner: Client) -> Self {
        Self { inner }
    }

    pub fn inner(&self) -> &Client {
        &self.inner
    }

    pub async fn wait_ready(&self, cancel: &CancelToken) -> Result<()> {
        let client = self.inner.clone();
        let ctx = context_from_cancel_token(cancel);
        tokio::task::spawn_blocking(move || client.wait_ready(&ctx))
            .await
            .map_err(|e| Error::new(ErrorKind::Io, e.to_string()))?
    }

    pub async fn read_data_packets(&self, cancel: &CancelToken) -> Result<Vec<PacketBuf>> {
        let client = self.inner.clone();
        let ctx = context_from_cancel_token(cancel);
        let buffers = tokio::task::spawn_blocking(move || client.read_data_packets(&ctx))
            .await
            .map_err(|e| Error::new(ErrorKind::Io, e.to_string()))??;
        Ok(buffers.into_iter().map(PacketBuf::from).collect())
    }

    pub fn write_data_packets(&self, packets: Vec<PacketBuf>) -> Result<()> {
        let converted: Vec<PacketBuffer> = packets.into_iter().map(PacketBuffer::from).collect();
        self.inner.write_data_packet_buffers(converted)
    }

    pub async fn close(&self) -> Result<()> {
        let client = self.inner.clone();
        tokio::task::spawn_blocking(move || client.close())
            .await
            .map_err(|e| Error::new(ErrorKind::Io, e.to_string()))?
    }
}

/// Tokio-friendly async facade around [`Server`].
#[derive(Clone)]
pub struct AsyncServer {
    inner: Server,
}

impl AsyncServer {
    pub fn new(inner: Server) -> Self {
        Self { inner }
    }

    pub fn inner(&self) -> &Server {
        &self.inner
    }

    pub async fn read_data_packets(
        &self,
        cancel: &CancelToken,
    ) -> Result<Vec<(String, PacketBuf)>> {
        let server = self.inner.clone();
        let ctx = context_from_cancel_token(cancel);
        let buffers: Vec<ServerDataBuffer> =
            tokio::task::spawn_blocking(move || server.read_data_packets(&ctx))
                .await
                .map_err(|e| Error::new(ErrorKind::Io, e.to_string()))??;
        Ok(buffers
            .into_iter()
            .map(|b| (b.peer_address, PacketBuf::from(b.buffer)))
            .collect())
    }

    pub async fn close(&self) -> Result<()> {
        let server = self.inner.clone();
        tokio::task::spawn_blocking(move || server.close())
            .await
            .map_err(|e| Error::new(ErrorKind::Io, e.to_string()))?
    }
}
