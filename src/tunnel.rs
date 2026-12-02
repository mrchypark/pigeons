use std::{
    env, panic,
    path::PathBuf,
    str::{self, FromStr},
};

use anyhow::{Context, Result, anyhow};
use iroh::{
    Endpoint, EndpointAddr, RelayMap, RelayUrl, SecretKey,
    endpoint::{RelayMode, SendStream, VarInt, presets},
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

        copy_both_client(&mut stdin, &mut stdout, &mut iroh_recv, &mut iroh_send).await?;
        ensure_delivery(iroh_send.stopped().await?)?;

        Ok(())
    }

    pub async fn close(&self) -> Result<()> {
        self.router.shutdown().await.context("shutting down router")
    }

    /// Close after the worker completes. Cancellation aborts the worker but does not
    /// await shutdown; use `close` explicitly when awaited shutdown is required.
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

    copy_both_client(
        &mut tcp_read,
        &mut tcp_write,
        &mut iroh_recv,
        &mut iroh_send,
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

async fn copy_both_client<AR, AW, BR>(
    a_reader: &mut AR,
    a_writer: &mut AW,
    b_reader: &mut BR,
    b_writer: &mut SendStream,
) -> io::Result<(u64, u64)>
where
    AR: AsyncRead + Unpin,
    AW: AsyncWrite + Unpin,
    BR: AsyncRead + Unpin,
{
    match copy_both(a_reader, a_writer, b_reader, b_writer).await {
        Ok(counts) => Ok(counts),
        Err(error) => {
            let _ = b_writer.reset(VarInt::from_u32(0));
            Err(error)
        }
    }
}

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
mod tests {
    use super::*;
    use std::{
        future::Future,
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
        let result = copy_both_client(&mut source, &mut sink(), &mut recv, &mut send).await;
        assert_eq!(result.unwrap_err().to_string(), "injected read failure");
        drop(send);
        let observed = peer_task.await.unwrap();
        assert!(
            matches!(observed, Err(ReadToEndError::Read(ReadError::Reset(_)))),
            "{observed:?}"
        );
        client.close().await;
        server.close().await;
    }

    #[test]
    fn stopped_stream_is_not_successful_delivery() {
        assert!(ensure_delivery(Some(VarInt::from_u32(7))).is_err());
        assert!(ensure_delivery(None).is_ok());
    }

    #[tokio::test]
    async fn client_can_send_after_server_eof() {
        let service = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ssh_port = service.local_addr().unwrap().port();
        let receiver = tokio::spawn(async move {
            loop {
                let (mut stream, _) = service.accept().await.unwrap();
                if stream.write_all(b"banner").await.is_err() || stream.shutdown().await.is_err() {
                    continue;
                }
                let mut payload = Vec::new();
                if stream.read_to_end(&mut payload).await.is_ok() && !payload.is_empty() {
                    break payload;
                }
            }
        });
        let relay: RelayUrl = "http://127.0.0.1:9".parse().unwrap();
        let mut server_builder = Tunnel::builder_ephemeral().await.unwrap();
        server_builder.roost = Some(RoostConfig { ssh_port });
        server_builder.relay_urls = vec![relay.clone()];
        let server = server_builder.build().await.unwrap();
        let mut client_builder = Tunnel::builder_ephemeral().await.unwrap();
        client_builder.relay_urls = vec![relay];
        let client = client_builder.build().await.unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut local = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (socket, _) = listener.accept().await.unwrap();
        let endpoint = client.endpoint().clone();
        let remote = server.endpoint().addr();
        let bridge =
            tokio::spawn(async move { bridge_connection(socket, &endpoint, remote).await });
        let mut banner = Vec::new();
        timeout(Duration::from_secs(10), local.read_to_end(&mut banner))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(banner, b"banner");
        local.write_all(b"after-eof").await.unwrap();
        local.shutdown().await.unwrap();
        assert_eq!(
            timeout(Duration::from_secs(10), receiver)
                .await
                .unwrap()
                .unwrap(),
            b"after-eof"
        );
        bridge.await.unwrap().unwrap();
        client.close().await.unwrap();
        server.close().await.unwrap();
    }
}
