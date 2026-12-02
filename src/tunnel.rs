use std::{
    env, panic,
    path::PathBuf,
    str::{self, FromStr},
};

use anyhow::{Context, Result, anyhow};
use iroh::{
    Endpoint, EndpointAddr, RelayMap, RelayUrl, SecretKey,
    endpoint::{Connection, RecvStream, RelayMode, SendStream, VarInt, presets},
    protocol::Router,
};
use iroh_services::ApiSecret;
use tokio::{
    io::{self, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    task::JoinSet,
};
use tracing::warn;

use crate::{
    config::Config,
    protocol::PigeonsProtocol,
    ssh::{self, dot_ssh_secret_key},
};

const DEFAULT_RELAY_URLS: [&str; 4] = [
    "https://ee92s2vncvnx9k0vd.euc1.relay.iroh-svc.com/",
    "https://ee92s2vncvnx9k0vd.use1.relay.iroh-svc.com/",
    "https://ee92s2vncvnx9k0vd.usw1.relay.iroh-svc.com/",
    "https://ee92s2vncvnx9k0vd.aps1.relay.iroh-svc.com/",
];

#[derive(Debug)]
pub struct RoostConfig {
    pub ssh_port: u16,
}

impl Default for RoostConfig {
    fn default() -> Self {
        Self { ssh_port: 22 }
    }
}

#[derive(Debug)]
pub struct TunnelBuilder {
    /// optional roost role configuration to expose a local ssh server
    /// through the tunnel
    pub roost: Option<RoostConfig>,
    /// ED25519 key to use to secure tunnel communications, the endpoint ID that
    /// identifies the tunnel is the public half of this keypair
    pub secret_key: SecretKey,
    /// the set of iroh relay urls to use. Empty set will use pigeons' default
    /// relay servers
    pub relay_urls: Vec<RelayUrl>,
    /// iroh services client for telemetry aggregation
    pub isvc_api_secret: Option<ApiSecret>,
    /// The pigeons config loaded from the toml file.
    pub config: Config,
}

impl TunnelBuilder {
    fn new(secret_key: SecretKey, config: Config) -> Result<Self> {
        let isvc_api_secret = iroh_services_api_secret(&config)?;
        Ok(Self {
            roost: None,
            secret_key,
            relay_urls: vec![],
            isvc_api_secret,
            config,
        })
    }

    pub fn api_secret(mut self, secret: Option<ApiSecret>) -> Self {
        self.isvc_api_secret = secret;
        self
    }

    pub async fn build(self) -> Result<Tunnel> {
        tracing::debug!("building tunnel, roost={}", self.roost.is_some());
        let relay_map = if self.relay_urls.is_empty() {
            tracing::debug!("using {} default relay URLs", DEFAULT_RELAY_URLS.len());
            RelayMap::try_from_iter(DEFAULT_RELAY_URLS)
                .context("pigeons contains an invalid default relay URL")?
        } else {
            tracing::debug!("using {} custom relay URLs", self.relay_urls.len());
            self.relay_urls.iter().cloned().collect()
        };

        let builder = Endpoint::builder(presets::N0)
            .secret_key(self.secret_key.clone())
            .relay_mode(RelayMode::Custom(relay_map));

        let endpoint = builder.bind().await?;
        tracing::info!("endpoint bound, id={}", endpoint.id());

        let isvc_client = match self.isvc_api_secret {
            Some(secret) => {
                let client = iroh_services::Client::builder(&endpoint)
                    .api_secret(secret)
                    .build()
                    .await?;
                Some(client)
            }
            None => None,
        };

        let mut router = Router::builder(endpoint.clone());

        if let Some(home) = &self.roost {
            tracing::debug!("roost mode: checking for sshd on port {}", home.ssh_port);
            ssh::ensure_local_ssh_server_exists(home.ssh_port).await?;
            let handler = PigeonsProtocol::new(home.ssh_port);
            router = router.accept(PigeonsProtocol::ALPN, handler);
            tracing::info!(
                "roost accepting connections on ALPN {:?}",
                str::from_utf8(PigeonsProtocol::ALPN)
            );
        }

        let router = router.spawn();
        tracing::debug!("router spawned");

        Ok(Tunnel {
            router,
            isvc_client,
        })
    }
}

#[derive(Debug, Clone)]
pub struct Tunnel {
    router: Router,
    #[allow(dead_code, reason = "held to keep the telemetry client alive")]
    isvc_client: Option<iroh_services::Client>,
}

impl Tunnel {
    pub async fn builder_ephemeral() -> Result<TunnelBuilder> {
        let config = Config::load_or_default().await;
        TunnelBuilder::new(SecretKey::generate(), config)
    }

    pub async fn builder_from_ssh_dir(ssh_dir: PathBuf) -> Result<TunnelBuilder> {
        let secret_key = dot_ssh_secret_key(ssh_dir).await?;
        let config = Config::load_or_default().await;
        let builder = TunnelBuilder::new(secret_key, config)?;
        Ok(builder)
    }

    pub async fn fly(&self, remote: impl Into<EndpointAddr>) -> Result<()> {
        let bind_addr = format!("127.0.0.1:{}", 0);
        let listener = TcpListener::bind(&bind_addr).await?;
        tracing::info!("fly: listening on {}", listener.local_addr()?);
        prepare_pigeon(self.endpoint().clone(), listener, remote.into()).await
    }

    /// Bridge stdin/stdout directly to a remote roost via iroh.
    /// Designed for use as an SSH ProxyCommand:
    ///   ProxyCommand pigeons fly --stdio <endpoint_id>
    pub async fn fly_stdio(&self, remote: impl Into<EndpointAddr>) -> Result<()> {
        let remote = remote.into();
        tracing::debug!("fly_stdio: connecting to {}", remote.id);
        let conn = self
            .endpoint()
            .connect(remote, PigeonsProtocol::ALPN)
            .await?;
        tracing::debug!("fly_stdio: connected, opening bidirectional stream");
        let (mut iroh_send, mut iroh_recv) = conn.open_bi().await?;
        iroh_send
            .write_all(&PigeonsProtocol::STREAM_PREFACE)
            .await?;
        iroh_send.flush().await?;
        tracing::debug!("fly_stdio: bridging stdin/stdout");

        let mut stdin = io::stdin();
        let mut stdout = io::stdout();

        copy_both_iroh(
            &mut stdin,
            &mut stdout,
            &mut iroh_recv,
            &mut iroh_send,
            &conn,
        )
        .await?;
        ensure_delivery(iroh_send.stopped().await?)?;

        Ok(())
    }

    pub async fn close(&self) -> Result<()> {
        self.router.shutdown().await.context("shutting down router")
    }

    /// Await [`Self::close`] after the worker returns (including errors), or before
    /// resuming a worker panic. Shutdown errors are printed; the worker result is preserved.
    ///
    /// Dropping this future requests abortion of only the direct worker; it cannot
    /// await shutdown. In particular, `fly` spawns detached per-connection bridges:
    /// cancellation releases its listener but active bridges can outlive the worker
    /// while a `Tunnel` or `Endpoint` clone keeps the endpoint alive. Callers that may
    /// cancel must retain a `Tunnel` clone and explicitly await `tunnel.close().await`
    /// afterward to close the endpoint and release active connections.
    pub async fn close_after(
        self,
        fut: impl Future<Output = Result<()>> + Send + 'static,
    ) -> Result<()> {
        // Dropping close_after must abort the worker rather than detach it.
        let mut worker = JoinSet::new();
        worker.spawn(fut);
        let ret = worker.join_next().await.expect("one worker was spawned");
        if let Err(e) = self.close().await {
            eprintln!("{e:#?}");
        }
        match ret {
            Ok(result) => result,
            Err(e) => match e.try_into_panic() {
                Ok(panic) => panic::resume_unwind(panic),
                Err(e) => Err(e.into()),
            },
        }
    }

    pub fn endpoint(&self) -> &Endpoint {
        self.router.endpoint()
    }
}

async fn prepare_pigeon(
    endpoint: Endpoint,
    listener: TcpListener,
    remote: EndpointAddr,
) -> Result<()> {
    loop {
        match listener.accept().await {
            Ok((tcp_stream, peer_addr)) => {
                tracing::info!("pigeon departing from {peer_addr}");
                let endpoint = endpoint.clone();
                let remote = remote.clone();
                tokio::spawn(async move {
                    if let Err(e) = bridge_connection(tcp_stream, &endpoint, remote).await {
                        tracing::error!("pigeon lost in transit: {e}");
                    }
                });
            }
            Err(err) => {
                tracing::error!("failed to accept connection: {err}");
                return Err(anyhow!(err));
            }
        }
    }
}

/// takes a TCP stream & adds it
async fn bridge_connection(
    tcp_stream: TcpStream,
    endpoint: &Endpoint,
    remote: EndpointAddr,
) -> anyhow::Result<()> {
    tcp_stream.set_nodelay(true)?;
    tracing::debug!("bridge_connection: connecting to {}", remote.id);
    let conn = endpoint.connect(remote, PigeonsProtocol::ALPN).await?;
    tracing::debug!("bridge_connection: connected, opening bi stream");
    let (mut iroh_send, mut iroh_recv) = conn.open_bi().await?;
    iroh_send
        .write_all(&PigeonsProtocol::STREAM_PREFACE)
        .await?;
    iroh_send.flush().await?;
    let (mut tcp_read, mut tcp_write) = tcp_stream.into_split();

    copy_both_iroh(
        &mut tcp_read,
        &mut tcp_write,
        &mut iroh_recv,
        &mut iroh_send,
        &conn,
    )
    .await?;
    ensure_delivery(iroh_send.stopped().await?)?;

    Ok(())
}

fn ensure_delivery(stopped: Option<VarInt>) -> Result<()> {
    if let Some(code) = stopped {
        return Err(anyhow!("peer stopped the stream with code {code}"));
    }
    Ok(())
}

pub(crate) async fn copy_both_iroh<AR, AW>(
    a_reader: &mut AR,
    a_writer: &mut AW,
    b_reader: &mut RecvStream,
    b_writer: &mut SendStream,
    connection: &Connection,
) -> io::Result<(u64, u64)>
where
    AR: AsyncRead + Unpin,
    AW: AsyncWrite + Unpin,
{
    // Dropping an unfinished SendStream otherwise sends FIN, hiding cancellation.
    struct ResetOnDrop<'a> {
        stream: &'a mut SendStream,
        complete: bool,
    }
    impl Drop for ResetOnDrop<'_> {
        fn drop(&mut self) {
            if !self.complete {
                let _ = self.stream.reset(VarInt::from_u32(0));
            }
        }
    }
    let mut send = ResetOnDrop {
        stream: b_writer,
        complete: false,
    };
    let stopped = send.stream.stopped();
    let result = {
        let reverse = async {
            let mut buf = [0; 8 * 1024];
            let mut total = 0;
            let closed = connection.closed();
            tokio::pin!(closed);
            loop {
                let n = AsyncReadExt::read(b_reader, &mut buf).await?;
                if n == 0 {
                    a_writer.shutdown().await?;
                    return Ok(total);
                }
                let output = async {
                    a_writer.write_all(&buf[..n]).await?;
                    a_writer.flush().await
                };
                tokio::pin!(output);
                tokio::select! {
                    result = &mut output => result?,
                    _ = &mut closed => {
                        // Connection loss can leave a complete FIN and unread data buffered.
                        let mut remaining = Vec::new();
                        AsyncReadExt::read_to_end(b_reader, &mut remaining).await?;
                        output.await?;
                        a_writer.write_all(&remaining).await?;
                        a_writer.flush().await?;
                        a_writer.shutdown().await?;
                        return Ok(total + n as u64 + remaining.len() as u64);
                    },
                }
                total += n as u64;
            }
        };
        let copy =
            async { tokio::try_join!(copy_flush_and_shutdown(a_reader, send.stream), reverse) };
        tokio::pin!(copy);
        tokio::select! {
            result = &mut copy => result,
            stopped = stopped => match stopped.map_err(io::Error::other)? {
                None => copy.await,
                Some(code) => Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    format!("peer stopped the stream with code {code}"),
                )),
            },
        }
    };
    send.complete = result.is_ok();
    result
}

#[cfg(test)]
pub(crate) async fn copy_both<AR, AW, BR, BW>(
    a_reader: &mut AR,
    a_writer: &mut AW,
    b_reader: &mut BR,
    b_writer: &mut BW,
) -> io::Result<(u64, u64)>
where
    AR: AsyncRead + Unpin,
    AW: AsyncWrite + Unpin,
    BR: AsyncRead + Unpin,
    BW: AsyncWrite + Unpin,
{
    tokio::try_join!(
        copy_flush_and_shutdown(a_reader, b_writer),
        copy_flush_and_shutdown(b_reader, a_writer),
    )
}

async fn copy_flush_and_shutdown<R, W>(reader: &mut R, writer: &mut W) -> io::Result<u64>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let copied = copy_flush(reader, writer).await?;
    writer.shutdown().await?;
    Ok(copied)
}

/// Copy data from reader to writer, flushing after every write.
/// Unlike `tokio::io::copy` (which buffers 8KB before flushing),
/// this ensures interactive data like SSH keystrokes are forwarded
/// immediately.
pub(crate) async fn copy_flush<R, W>(reader: &mut R, writer: &mut W) -> io::Result<u64>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buf = [0u8; 8 * 1024];
    let mut total = 0u64;
    loop {
        let n = reader.read(&mut buf).await?;
        if n == 0 {
            return Ok(total);
        }
        writer.write_all(&buf[..n]).await?;
        writer.flush().await?;
        total += n as u64;
    }
}

fn iroh_services_api_secret(config: &Config) -> Result<Option<ApiSecret>> {
    if !config.telemetry_enabled.unwrap_or(false) {
        return Ok(None);
    }

    if let Ok(env_secret) = env::var(iroh_services::API_SECRET_ENV_VAR_NAME) {
        match ApiSecret::from_str(&env_secret) {
            Ok(secret) => return Ok(Some(secret)),
            Err(_) => {
                warn!(
                    "{} is defined but not valid",
                    iroh_services::API_SECRET_ENV_VAR_NAME
                );
            }
        }
    }
    // fall back to the embedded API secret, if one exists
    if let Some(build_secret) = option_env!("BUILD_IROH_SERVICES_API_SECRET") {
        match ApiSecret::from_str(build_secret) {
            Ok(secret) => return Ok(Some(secret)),
            Err(_) => {
                warn!("build-embedded API secret is not valid");
            }
        }
    }
    Ok(None)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use iroh::{endpoint::Connection, protocol::ProtocolHandler};
    use std::{
        future::{Future, poll_fn},
        pin::Pin,
        task::{Context, Poll},
        time::Duration,
    };
    use tokio::{
        io::{ReadBuf, sink},
        sync::oneshot,
        time::timeout,
    };

    async fn lifecycle_tunnel() -> Tunnel {
        let endpoint = timeout(
            Duration::from_secs(10),
            Endpoint::builder(presets::Minimal)
                .relay_mode(RelayMode::Disabled)
                .bind(),
        )
        .await
        .unwrap()
        .unwrap();
        Tunnel {
            router: Router::builder(endpoint).spawn(),
            isvc_client: None,
        }
    }

    #[tokio::test]
    async fn close_after_cancellation_drops_running_worker() {
        struct NotifyDrop(Option<oneshot::Sender<()>>);
        impl Drop for NotifyDrop {
            fn drop(&mut self) {
                let _ = self.0.take().unwrap().send(());
            }
        }

        let tunnel = lifecycle_tunnel().await;
        let worker_tunnel = tunnel.clone();
        let (started_tx, started_rx) = oneshot::channel();
        let (dropped_tx, dropped_rx) = oneshot::channel();
        let mut close = Box::pin(tunnel.clone().close_after(async move {
            let _notify = NotifyDrop(Some(dropped_tx));
            let _tunnel = worker_tunnel;
            started_tx.send(()).unwrap();
            std::future::pending::<Result<()>>().await
        }));
        timeout(Duration::from_secs(10), async {
            tokio::select! {
                result = &mut close => panic!("worker unexpectedly finished: {result:?}"),
                result = started_rx => result.unwrap(),
            }
        })
        .await
        .unwrap();
        drop(close);
        let dropped = timeout(Duration::from_secs(2), dropped_rx).await;
        timeout(Duration::from_secs(10), tunnel.close())
            .await
            .unwrap()
            .unwrap();
        assert!(dropped.is_ok(), "cancelled close_after detached its worker");
    }

    #[tokio::test]
    async fn close_after_cancellation_requires_explicit_close_for_active_bridge() {
        let tunnel = lifecycle_tunnel().await;
        let server = timeout(
            Duration::from_secs(10),
            Endpoint::builder(presets::Minimal)
                .relay_mode(RelayMode::Disabled)
                .clear_ip_transports()
                .bind_addr("127.0.0.1:0")
                .unwrap()
                .alpns(vec![PigeonsProtocol::ALPN.to_vec()])
                .bind(),
        )
        .await
        .unwrap()
        .unwrap();
        let result = timeout(Duration::from_secs(15), async {
            let listener = TcpListener::bind("127.0.0.1:0").await?;
            let addr = listener.local_addr()?;
            let worker_tunnel = tunnel.clone();
            let remote = server.addr();
            let (worker_lifetime, worker_dropped) = oneshot::channel::<()>();
            let mut close = Box::pin(tunnel.clone().close_after(async move {
                let _worker_lifetime = worker_lifetime;
                // Use fly's actual accept loop with an observable listener address.
                prepare_pigeon(worker_tunnel.endpoint().clone(), listener, remote).await
            }));
            let mut local = TcpStream::connect(addr).await?;
            local.write_all(b"before").await?;
            let (peer, (mut send, mut recv)) = tokio::select! {
                result = &mut close => anyhow::bail!("accept loop ended early: {result:?}"),
                accepted = async {
                    let peer = server.accept().await
                        .ok_or_else(|| anyhow!("server stopped accepting"))?.await?;
                    let streams = peer.accept_bi().await?;
                    Ok::<_, anyhow::Error>((peer, streams))
                } => accepted?,
            };
            let mut request = [0; 7];
            recv.read_exact(&mut request).await?;
            anyhow::ensure!(
                &request == b"\0before",
                "bridge did not deliver the request"
            );
            send.write_all(b"ready").await?;
            let mut response = [0; 5];
            local.read_exact(&mut response).await?;
            anyhow::ensure!(&response == b"ready", "bridge did not deliver the response");

            drop(close);
            anyhow::ensure!(
                worker_dropped.await.is_err(),
                "direct worker was not dropped"
            );
            // Rebinding proves the cancelled worker released the listening socket.
            drop(TcpListener::bind(addr).await?);
            anyhow::ensure!(
                !tunnel.endpoint().is_closed(),
                "retained endpoint closed early"
            );
            anyhow::ensure!(
                peer.close_reason().is_none(),
                "active connection closed early"
            );

            local.write_all(b"after").await?;
            let mut after = [0; 5];
            recv.read_exact(&mut after).await?;
            anyhow::ensure!(
                &after == b"after",
                "detached bridge did not survive cancellation"
            );
            send.write_all(b"alive").await?;
            local.read_exact(&mut response).await?;
            anyhow::ensure!(
                &response == b"alive",
                "reverse bridge did not survive cancellation"
            );

            // Keep local input live and idle: no TCP shutdown or peer FIN triggers cleanup.
            tunnel.close().await?;
            anyhow::ensure!(
                tunnel.endpoint().is_closed(),
                "explicit close left endpoint open"
            );
            let _ = peer.closed().await;
            let mut byte = [0];
            anyhow::ensure!(
                matches!(local.read(&mut byte).await, Ok(0) | Err(_)),
                "explicit close did not release the active local socket"
            );
            Ok::<_, anyhow::Error>(())
        })
        .await;
        // Also shut down both endpoints if the bounded exercise fails or times out.
        let client_closed = timeout(Duration::from_secs(10), tunnel.close()).await;
        let server_closed = timeout(Duration::from_secs(10), server.close()).await;
        client_closed.unwrap().unwrap();
        server_closed.unwrap();
        result
            .expect("active bridge lifecycle must terminate")
            .unwrap();
    }

    #[tokio::test]
    async fn close_after_preserves_result_and_closes_endpoint() {
        for fail in [false, true] {
            let tunnel = lifecycle_tunnel().await;
            let result = timeout(
                Duration::from_secs(10),
                tunnel.clone().close_after(async move {
                    if fail {
                        anyhow::bail!("worker failure");
                    }
                    Ok(())
                }),
            )
            .await
            .unwrap();
            assert_eq!(result.is_err(), fail);
            if fail {
                assert_eq!(result.unwrap_err().to_string(), "worker failure");
            }
            assert!(tunnel.endpoint().is_closed());
        }
    }

    #[tokio::test]
    async fn close_after_closes_endpoint_before_resuming_panic() {
        let tunnel = lifecycle_tunnel().await;
        let task = tokio::spawn(tunnel.clone().close_after(async {
            panic!("worker panic");
        }));
        let error = timeout(Duration::from_secs(10), task)
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(
            error.into_panic().downcast_ref::<&str>(),
            Some(&"worker panic")
        );
        assert!(tunnel.endpoint().is_closed());
    }

    struct FailAfterPeerReads {
        ready: oneshot::Receiver<()>,
        sent: bool,
    }

    impl AsyncRead for FailAfterPeerReads {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            if !self.sent {
                self.sent = true;
                buf.put_slice(b"partial");
                return Poll::Ready(Ok(()));
            }
            match Pin::new(&mut self.ready).poll(cx) {
                Poll::Pending => Poll::Pending,
                Poll::Ready(_) => Poll::Ready(Err(io::Error::other("injected read failure"))),
            }
        }
    }

    #[tokio::test]
    async fn client_read_error_resets_send_instead_of_clean_eof() {
        timeout(Duration::from_secs(15), async {
            use iroh::endpoint::{ReadError, ReadToEndError};
            let server = Endpoint::builder(presets::N0)
                .relay_mode(RelayMode::Disabled)
                .alpns(vec![PigeonsProtocol::ALPN.to_vec()])
                .bind()
                .await
                .unwrap();
            let client = Endpoint::builder(presets::N0)
                .relay_mode(RelayMode::Disabled)
                .bind()
                .await
                .unwrap();
            let (connection, peer) = timeout(Duration::from_secs(10), async {
                tokio::join!(
                    client.connect(server.addr(), PigeonsProtocol::ALPN),
                    async { server.accept().await.unwrap().await }
                )
            })
            .await
            .unwrap();
            let connection = connection.unwrap();
            let peer = peer.unwrap();
            let (mut send, mut recv) = connection.open_bi().await.unwrap();
            send.write_all(&PigeonsProtocol::STREAM_PREFACE)
                .await
                .unwrap();
            let (mut peer_send, mut peer_recv) = peer.accept_bi().await.unwrap();
            let (ready_tx, ready_rx) = oneshot::channel();
            let peer_task = tokio::spawn(async move {
                let mut bytes = [0; 8];
                peer_recv.read_exact(&mut bytes).await.unwrap();
                assert_eq!(&bytes, b"\0partial");
                ready_tx.send(()).unwrap();
                let result = timeout(Duration::from_secs(10), peer_recv.read_to_end(128))
                    .await
                    .unwrap();
                // Keep the reverse stream open until the result is observed.
                let _ = &mut peer_send;
                result
            });
            let mut source = FailAfterPeerReads {
                ready: ready_rx,
                sent: false,
            };
            let result =
                copy_both_iroh(&mut source, &mut sink(), &mut recv, &mut send, &connection).await;
            assert_eq!(result.unwrap_err().to_string(), "injected read failure");
            drop(send);
            let observed = peer_task.await.unwrap();
            assert!(
                matches!(observed, Err(ReadToEndError::Read(ReadError::Reset(_)))),
                "{observed:?}"
            );
            client.close().await;
            server.close().await;
        })
        .await
        .expect("transport test must terminate");
    }

    #[test]
    fn stopped_stream_is_not_successful_delivery() {
        assert!(ensure_delivery(Some(VarInt::from_u32(7))).is_err());
        assert!(ensure_delivery(None).is_ok());
    }

    #[tokio::test]
    async fn client_can_send_after_server_eof() {
        timeout(Duration::from_secs(15), async {
            const PAYLOAD_LEN: usize = 2 * 1024 * 1024 + 17;
            let service = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let relay: RelayUrl = "http://127.0.0.1:9".parse().unwrap();
            let mut server_builder = Tunnel::builder_ephemeral().await.unwrap();
            server_builder.roost = Some(RoostConfig {
                ssh_port: service.local_addr().unwrap().port(),
            });
            server_builder.relay_urls = vec![relay.clone()];
            let server = server_builder.build().await.unwrap();
            // Consume only the roost builder's sshd availability probe.
            drop(service.accept().await.unwrap());
            let mut client_builder = Tunnel::builder_ephemeral().await.unwrap();
            client_builder.relay_urls = vec![relay];
            let client = client_builder.build().await.unwrap();
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let mut local = TcpStream::connect(listener.local_addr().unwrap())
                .await
                .unwrap();
            let (socket, _) = listener.accept().await.unwrap();
            let (bridge, received, ()) = tokio::join!(
                bridge_connection(socket, client.endpoint(), server.endpoint().addr()),
                async {
                    let (mut stream, _) = service.accept().await.unwrap();
                    stream.write_all(&vec![b'b'; PAYLOAD_LEN]).await.unwrap();
                    stream.shutdown().await.unwrap();
                    let mut request = Vec::new();
                    stream.read_to_end(&mut request).await.unwrap();
                    request
                },
                async {
                    let mut banner = Vec::new();
                    local.read_to_end(&mut banner).await.unwrap();
                    assert_eq!(banner, vec![b'b'; PAYLOAD_LEN]);
                    local.write_all(&vec![b'x'; PAYLOAD_LEN]).await.unwrap();
                    local.shutdown().await.unwrap();
                }
            );
            bridge.unwrap();
            assert_eq!(received, vec![b'x'; PAYLOAD_LEN]);
            client.close().await.unwrap();
            server.close().await.unwrap();
        })
        .await
        .expect("server EOF must not truncate the subsequent large client payload");
    }
    // Real loopback QUIC; no relays, configured identities, or external services.
    pub(crate) async fn connection_pair() -> (Endpoint, Endpoint, Connection, Connection) {
        let server = Endpoint::builder(presets::Minimal)
            .relay_mode(RelayMode::Disabled)
            .clear_ip_transports()
            .bind_addr("127.0.0.1:0")
            .unwrap()
            .alpns(vec![PigeonsProtocol::ALPN.to_vec()])
            .bind()
            .await
            .unwrap();
        let client = Endpoint::builder(presets::Minimal)
            .relay_mode(RelayMode::Disabled)
            .clear_ip_transports()
            .bind_addr("127.0.0.1:0")
            .unwrap()
            .bind()
            .await
            .unwrap();
        let (connection, peer) = tokio::join!(
            client.connect(server.addr(), PigeonsProtocol::ALPN),
            async { server.accept().await.unwrap().await }
        );
        (client, server, connection.unwrap(), peer.unwrap())
    }

    #[tokio::test]
    async fn idle_peer_stop_interrupts_client_copy() {
        timeout(Duration::from_secs(15), async {
            let (client, server, connection, peer) = connection_pair().await;
            let (mut send, mut recv) = connection.open_bi().await.unwrap();
            send.write_all(b"\0").await.unwrap();
            let (_peer_send, mut peer_recv) = peer.accept_bi().await.unwrap();
            let (mut input, _keep_input_open) = io::duplex(16);
            peer_recv.stop(VarInt::from_u32(9)).unwrap();
            let error = copy_both_iroh(&mut input, &mut sink(), &mut recv, &mut send, &connection)
                .await
                .unwrap_err();
            assert!(error.to_string().contains('9'), "{error}");
            client.close().await;
            server.close().await;
        })
        .await
        .expect("idle STOP must interrupt the bridge");
    }

    #[tokio::test]
    async fn cancelled_partial_copy_resets_instead_of_finishing() {
        use iroh::endpoint::{ReadError, ReadToEndError};
        timeout(Duration::from_secs(15), async {
            let (client, server, connection, peer) = connection_pair().await;
            let (mut send, mut recv) = connection.open_bi().await.unwrap();
            send.write_all(b"\0").await.unwrap();
            let (_peer_send, mut peer_recv) = peer.accept_bi().await.unwrap();
            let (mut input, mut producer) = io::duplex(16);
            producer.write_all(b"partial").await.unwrap();
            let mut output = sink();
            {
                let copy =
                    copy_both_iroh(&mut input, &mut output, &mut recv, &mut send, &connection);
                tokio::pin!(copy);
                let mut bytes = [0; 8];
                tokio::select! {
                    result = &mut copy => panic!("copy ended before cancellation: {result:?}"),
                    result = peer_recv.read_exact(&mut bytes) => result.unwrap(),
                }
                assert_eq!(&bytes, b"\0partial");
            }
            drop(send);
            let result = peer_recv.read_to_end(32).await;
            assert!(
                matches!(result, Err(ReadToEndError::Read(ReadError::Reset(_)))),
                "{result:?}"
            );
            // Cancelling one stream must not poison the live connection.
            let (mut next_send, mut next_recv) = connection.open_bi().await.unwrap();
            next_send.write_all(b"restart").await.unwrap();
            next_send.finish().unwrap();
            let (mut reply, mut request) = peer.accept_bi().await.unwrap();
            assert_eq!(request.read_to_end(32).await.unwrap(), b"restart");
            reply.write_all(b"ok").await.unwrap();
            reply.finish().unwrap();
            assert_eq!(next_recv.read_to_end(32).await.unwrap(), b"ok");
            ensure_delivery(next_send.stopped().await.unwrap()).unwrap();
            client.close().await;
            server.close().await;
        })
        .await
        .expect("cancelled copy and restarted stream must terminate");
    }

    struct FailAfterWrite {
        bytes: Vec<u8>,
    }

    impl AsyncWrite for FailAfterWrite {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            bytes: &[u8],
        ) -> Poll<io::Result<usize>> {
            let remaining = 7 - self.bytes.len();
            if remaining == 0 {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "injected write failure",
                )));
            }
            let n = remaining.min(bytes.len());
            self.bytes.extend_from_slice(&bytes[..n]);
            Poll::Ready(Ok(n))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn partial_read_and_write_errors_interrupt_both_directions() {
        timeout(Duration::from_secs(5), async {
            for reverse in [false, true] {
                let (ready_tx, ready_rx) = oneshot::channel();
                ready_tx.send(()).unwrap();
                let mut source = FailAfterPeerReads {
                    ready: ready_rx,
                    sent: false,
                };
                let (mut idle, _keep_open) = io::duplex(16);
                let mut delivered = Vec::new();
                let mut unused = sink();
                let result = if reverse {
                    copy_both(&mut idle, &mut delivered, &mut source, &mut unused).await
                } else {
                    copy_both(&mut source, &mut unused, &mut idle, &mut delivered).await
                };
                assert_eq!(result.unwrap_err().to_string(), "injected read failure");
                assert_eq!(delivered, b"partial");

                let mut source = &b"partial-payload"[..];
                let mut writer = FailAfterWrite { bytes: Vec::new() };
                let result = if reverse {
                    copy_both(&mut idle, &mut writer, &mut source, &mut unused).await
                } else {
                    copy_both(&mut source, &mut unused, &mut idle, &mut writer).await
                };
                assert_eq!(result.unwrap_err().kind(), io::ErrorKind::BrokenPipe);
                assert_eq!(writer.bytes, b"partial");
            }
        })
        .await
        .expect("I/O failure must cancel the idle opposite direction");
    }

    #[tokio::test]
    async fn client_partial_output_error_resets_send() {
        use iroh::endpoint::{ReadError, ReadToEndError};
        timeout(Duration::from_secs(15), async {
            let (client, server, connection, peer) = connection_pair().await;
            let (mut send, mut recv) = connection.open_bi().await.unwrap();
            send.write_all(b"\0").await.unwrap();
            let (mut peer_send, mut peer_recv) = peer.accept_bi().await.unwrap();
            let (mut input, mut producer) = io::duplex(16);
            producer.write_all(b"partial").await.unwrap();
            let mut output = FailAfterWrite { bytes: Vec::new() };
            let (result, observed) = tokio::join!(
                copy_both_iroh(&mut input, &mut output, &mut recv, &mut send, &connection),
                async {
                    let mut bytes = [0; 8];
                    peer_recv.read_exact(&mut bytes).await.unwrap();
                    assert_eq!(&bytes, b"\0partial");
                    peer_send.write_all(b"partial-response").await.unwrap();
                    peer_recv.read_to_end(32).await
                }
            );
            assert_eq!(result.unwrap_err().kind(), io::ErrorKind::BrokenPipe);
            assert_eq!(output.bytes, b"partial");
            assert!(
                matches!(observed, Err(ReadToEndError::Read(ReadError::Reset(_)))),
                "{observed:?}"
            );
            client.close().await;
            server.close().await;
        })
        .await
        .expect("partial local output failure must reset the transport");
    }

    #[tokio::test]
    async fn peer_reset_and_connection_close_interrupt_idle_client() {
        timeout(Duration::from_secs(15), async {
            for close_connection in [false, true] {
                let (client, server, connection, peer) = connection_pair().await;
                let (mut send, mut recv) = connection.open_bi().await.unwrap();
                send.write_all(b"\0").await.unwrap();
                let (mut peer_send, _peer_recv) = peer.accept_bi().await.unwrap();
                if close_connection {
                    peer.close(VarInt::from_u32(8), b"test close");
                } else {
                    peer_send.reset(VarInt::from_u32(7)).unwrap();
                }
                let (mut input, _keep_open) = io::duplex(16);
                assert!(
                    copy_both_iroh(&mut input, &mut sink(), &mut recv, &mut send, &connection)
                        .await
                        .is_err()
                );
                client.close().await;
                server.close().await;
            }
        })
        .await
        .expect("peer failure must interrupt an idle local reader");
    }

    #[tokio::test]
    async fn transport_ack_does_not_require_application_read() {
        timeout(Duration::from_secs(15), async {
            let (client, server, connection, peer) = connection_pair().await;
            let (mut send, _recv) = connection.open_bi().await.unwrap();
            send.write_all(b"unread payload").await.unwrap();
            let (_peer_send, mut peer_recv) = peer.accept_bi().await.unwrap();
            assert!(
                timeout(Duration::from_millis(50), send.stopped())
                    .await
                    .is_err()
            );
            send.finish().unwrap();
            // Receipt/FIN ACK is not evidence that the peer application read the bytes.
            assert_eq!(send.stopped().await.unwrap(), None);
            assert_eq!(peer_recv.read_to_end(32).await.unwrap(), b"unread payload");
            client.close().await;
            server.close().await;
        })
        .await
        .expect("FIN and data should be acknowledged without application consumption");
    }

    #[derive(Clone, Copy, Debug, PartialEq)]
    enum OutputGate {
        Write,
        Flush,
        Shutdown,
    }

    struct HeldOutput {
        gate: OutputGate,
        entered: Option<oneshot::Sender<()>>,
        release: oneshot::Receiver<()>,
        released: bool,
        bytes: Vec<u8>,
    }

    impl HeldOutput {
        fn poll_gate(&mut self, cx: &mut Context<'_>, gate: OutputGate) -> Poll<()> {
            if self.gate != gate || self.released {
                return Poll::Ready(());
            }
            if let Some(entered) = self.entered.take() {
                entered.send(()).unwrap();
            }
            std::task::ready!(Pin::new(&mut self.release).poll(cx)).unwrap();
            self.released = true;
            Poll::Ready(())
        }
    }

    impl AsyncWrite for HeldOutput {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            bytes: &[u8],
        ) -> Poll<io::Result<usize>> {
            std::task::ready!(self.poll_gate(cx, OutputGate::Write));
            self.bytes.extend_from_slice(bytes);
            Poll::Ready(Ok(bytes.len()))
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            std::task::ready!(self.poll_gate(cx, OutputGate::Flush));
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            std::task::ready!(self.poll_gate(cx, OutputGate::Shutdown));
            Poll::Ready(Ok(()))
        }
    }

    async fn post_ack_output_close(gate: OutputGate, complete: bool, local: bool, code: u32) {
        timeout(Duration::from_secs(15), async {
            let (client, server, connection, peer) = connection_pair().await;
            let (mut send, mut recv) = connection.open_bi().await.unwrap();
            send.write_all(b"\0").await.unwrap();
            let (mut peer_send, mut peer_recv) = peer.accept_bi().await.unwrap();
            let upload_acked = send.stopped();
            let (entered_tx, entered_rx) = oneshot::channel();
            let (release_tx, release_rx) = oneshot::channel();
            let mut output = HeldOutput {
                gate,
                entered: Some(entered_tx),
                release: release_rx,
                released: false,
                bytes: Vec::new(),
            };
            let payload = vec![b'r'; 3 * 8192 + 17];
            let mut input = io::empty();
            {
                let copy =
                    copy_both_iroh(&mut input, &mut output, &mut recv, &mut send, &connection);
                tokio::pin!(copy);
                let held = async {
                    assert_eq!(peer_recv.read_to_end(8).await.unwrap(), b"\0");
                    assert_eq!(upload_acked.await.unwrap(), None);
                    peer_send.write_all(&payload).await.unwrap();
                    if complete {
                        peer_send.finish().unwrap();
                        assert_eq!(peer_send.stopped().await.unwrap(), None);
                    }
                    entered_rx.await.unwrap();
                };
                tokio::select! {
                    result = &mut copy => panic!("copy ended before output barrier: {result:?}"),
                    () = held => {}
                }
                if local {
                    client.close().await;
                } else {
                    peer.close(VarInt::from_u32(code), b"post-ACK close");
                }
                connection.closed().await;
                if complete {
                    poll_fn(|cx| {
                        assert!(
                            copy.as_mut().poll(cx).is_pending(),
                            "buffered output must drain"
                        );
                        Poll::Ready(())
                    })
                    .await;
                    release_tx.send(()).unwrap();
                    assert_eq!(copy.await.unwrap(), (0, payload.len() as u64));
                } else {
                    let result = timeout(Duration::from_secs(1), &mut copy).await;
                    assert!(
                        result
                            .expect("terminal failure must interrupt held output")
                            .is_err()
                    );
                    drop(release_tx);
                }
            }
            if complete {
                assert_eq!(output.bytes, payload);
            }
            client.close().await;
            server.close().await;
        })
        .await
        .expect("post-ACK backpressure test must terminate");
    }

    #[tokio::test]
    async fn post_ack_peer_close_interrupts_incomplete_held_output() {
        timeout(Duration::from_secs(15), async {
            for gate in [OutputGate::Write, OutputGate::Flush] {
                for code in [0, 8] {
                    post_ack_output_close(gate, false, false, code).await;
                }
            }
        })
        .await
        .expect("peer close must release incomplete post-ACK output");
    }

    #[tokio::test]
    async fn post_ack_endpoint_close_interrupts_incomplete_held_output() {
        timeout(Duration::from_secs(15), async {
            for gate in [OutputGate::Write, OutputGate::Flush] {
                post_ack_output_close(gate, false, true, 0).await;
            }
        })
        .await
        .expect("endpoint close must release incomplete post-ACK output");
    }

    #[tokio::test]
    async fn post_ack_complete_transport_drains_held_output_after_close() {
        timeout(Duration::from_secs(15), async {
            for gate in [OutputGate::Write, OutputGate::Flush, OutputGate::Shutdown] {
                for (local, code) in [(false, 0), (false, 8), (true, 0)] {
                    post_ack_output_close(gate, true, local, code).await;
                }
            }
        })
        .await
        .expect("complete post-ACK output must drain after connection retirement");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn finished_stream_waits_for_ack_or_connection_close() {
        timeout(Duration::from_secs(15), async {
            for close_connection in [false, true] {
                let (client, server, connection, peer) = connection_pair().await;
                let (mut send, _recv) = connection.open_bi().await.unwrap();
                send.write_all(b"payload").await.unwrap();
                let (_peer_send, mut peer_recv) = peer.accept_bi().await.unwrap();
                send.finish().unwrap();
                let stopped = send.stopped();
                tokio::pin!(stopped);
                // FIN cannot be ACKed until we yield to the current-thread transport driver.
                poll_fn(|cx| {
                    assert!(stopped.as_mut().poll(cx).is_pending());
                    Poll::Ready(())
                })
                .await;
                if close_connection {
                    connection.close(VarInt::from_u32(8), b"test close");
                    assert!(stopped.await.is_err());
                } else {
                    assert_eq!(peer_recv.read_to_end(32).await.unwrap(), b"payload");
                    assert_eq!(stopped.await.unwrap(), None);
                }
                client.close().await;
                server.close().await;
            }
        })
        .await
        .expect("connection termination must release pending delivery wait");
    }

    #[tokio::test]
    async fn refused_local_service_interrupts_idle_client() {
        timeout(Duration::from_secs(15), async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let handler = PigeonsProtocol::new(listener.local_addr().unwrap().port());
            drop(listener);
            let (client, server, connection, peer) = connection_pair().await;
            let (mut send, mut recv) = connection.open_bi().await.unwrap();
            send.write_all(&PigeonsProtocol::STREAM_PREFACE)
                .await
                .unwrap();
            let (mut input, _keep_open) = io::duplex(16);
            let mut output = sink();
            let (accepted, copied) = tokio::join!(
                handler.accept(peer),
                copy_both_iroh(&mut input, &mut output, &mut recv, &mut send, &connection)
            );
            accepted.unwrap();
            assert!(copied.is_err());
            client.close().await;
            server.close().await;
        })
        .await
        .expect("failed local connect must interrupt the idle client");
    }
}
