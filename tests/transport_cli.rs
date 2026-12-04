//! Unix subprocess checks use a private HOME; Windows home lookup needs its own harness.
//! Direct addresses belong to the public API, not a new CLI flag. Foreground restart
//! is covered here; service restart is deliberately not run (it elevates privileges).
//! Run in a loopback-only network sandbox: N0 discovery is independent of relay URLs.
#![cfg(unix)]

use std::{
    fs::{self, File},
    io::ErrorKind,
    net::{SocketAddr, TcpListener, UdpSocket},
    path::PathBuf,
    process::{Child, Command, ExitStatus, Output, Stdio},
    thread,
    time::{Duration, Instant},
};

use iroh::{
    Endpoint, EndpointAddr, SecretKey,
    endpoint::{ConnectError, RelayMode, presets},
};
use iroh_pigeons::{Config, RoostConfig, Tunnel, TunnelBuilder};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener as AsyncTcpListener, TcpSocket, TcpStream as AsyncTcpStream},
    time::{sleep, timeout},
};
use tracing::subscriber::set_default;

const BOUND: Duration = Duration::from_secs(15);
const SSH_CONFIG: &str = "Host untouched\n    HostName 127.0.0.1\n";

struct Fixture {
    dir: tempfile::TempDir,
    relay: String,
    relay_socket: TcpSocket,
    serial: usize,
}

fn unavailable_local_socket() -> TcpSocket {
    // Probing a released port can connect to an unrelated parallel test.
    let socket = TcpSocket::new_v4().unwrap();
    socket.bind(SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
    socket
}

impl Fixture {
    fn new() -> Self {
        let dir = tempfile::Builder::new().prefix("cli-").tempdir().unwrap();
        for config in [".config/pigeons", "Library/Application Support/pigeons"] {
            fs::create_dir_all(dir.path().join(config)).unwrap();
            fs::write(
                dir.path().join(config).join("config.toml"),
                "telemetry_enabled = false\n",
            )
            .unwrap();
        }
        fs::create_dir(dir.path().join(".ssh")).unwrap();
        fs::write(dir.path().join(".ssh/config"), SSH_CONFIG).unwrap();
        let relay_socket = unavailable_local_socket();
        Self {
            dir,
            relay: format!("http://{}", relay_socket.local_addr().unwrap()),
            relay_socket,
            serial: 0,
        }
    }

    fn spawn(&mut self, args: &[&str]) -> OwnedProcess {
        self.serial += 1;
        let stdout = self.dir.path().join(format!("{}.stdout", self.serial));
        let stderr = self.dir.path().join(format!("{}.stderr", self.serial));
        let child = Command::new(env!("CARGO_BIN_EXE_pigeons"))
            .args(args)
            .env_clear()
            .env("HOME", self.dir.path())
            .env("XDG_CONFIG_HOME", self.dir.path().join(".config"))
            .env("TMPDIR", self.dir.path())
            .env("PATH", "/usr/bin:/bin")
            .env("RUST_LOG", "pigeons=debug,iroh_pigeons=debug")
            .env("NO_COLOR", "1")
            .stdin(Stdio::null())
            .stdout(File::create(&stdout).unwrap())
            .stderr(File::create(&stderr).unwrap())
            .spawn()
            .unwrap();
        OwnedProcess {
            child,
            stdout,
            stderr,
        }
    }

    fn run(&mut self, args: &[&str]) -> Output {
        self.spawn(args).finish()
    }

    fn unchanged_ssh_config(&self) {
        assert_eq!(
            fs::read_to_string(self.dir.path().join(".ssh/config")).unwrap(),
            SSH_CONFIG
        );
    }

    async fn tunnel(&self, roost: Option<RoostConfig>) -> Tunnel {
        timeout(
            BOUND,
            TunnelBuilder {
                roost,
                secret_key: SecretKey::generate(),
                relay_urls: vec![self.relay.parse().unwrap()],
                isvc_api_secret: None,
                config: Config {
                    telemetry_enabled: Some(false),
                },
            }
            .build(),
        )
        .await
        .unwrap()
        .unwrap()
    }
}

struct OwnedProcess {
    child: Child,
    stdout: PathBuf,
    stderr: PathBuf,
}

impl OwnedProcess {
    fn output(&self, status: ExitStatus) -> Output {
        Output {
            status,
            stdout: fs::read(&self.stdout).unwrap(),
            stderr: fs::read(&self.stderr).unwrap(),
        }
    }

    fn finish(&mut self) -> Output {
        let deadline = Instant::now() + BOUND;
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                return self.output(status);
            }
            if Instant::now() >= deadline {
                self.child.kill().unwrap();
                let status = self.child.wait().unwrap();
                panic!("subprocess exceeded test bound: {:?}", self.output(status));
            }
            thread::sleep(Duration::from_millis(10));
        }
    }

    fn ready(&mut self, text: &str, stderr: bool) -> String {
        let deadline = Instant::now() + BOUND;
        loop {
            let output =
                fs::read_to_string(if stderr { &self.stderr } else { &self.stdout }).unwrap();
            if output.contains(text) {
                return output;
            }
            if let Some(status) = self.child.try_wait().unwrap() {
                panic!("subprocess exited before {text}: {:?}", self.output(status));
            }
            assert!(
                Instant::now() < deadline,
                "subprocess never reported {text}; stderr: {}",
                fs::read_to_string(&self.stderr).unwrap()
            );
            thread::sleep(Duration::from_millis(10));
        }
    }

    fn interrupt(&mut self) -> Output {
        // The readiness print precedes polling ctrl_c(), which installs the handler.
        thread::sleep(Duration::from_millis(50));
        assert!(
            Command::new("/bin/kill")
                .args(["-INT", &self.child.id().to_string()])
                .status()
                .unwrap()
                .success()
        );
        self.finish()
    }
}

impl Drop for OwnedProcess {
    fn drop(&mut self) {
        if !matches!(self.child.try_wait(), Ok(Some(_))) {
            let _ = self.child.kill();
            if let Err(error) = self.child.wait() {
                eprintln!(
                    "failed reaping owned subprocess {}: {error}",
                    self.child.id()
                );
            }
        }
    }
}

fn failed(output: &Output, code: i32, message: &str) {
    assert_eq!(output.status.code(), Some(code), "{output:?}");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains(message), "{stderr}");
    assert!(!stderr.contains("panicked"), "{stderr}");
    assert!(!stderr.contains("Send anonymous metrics?"), "{stderr}");
    assert!(output.stdout.is_empty(), "{output:?}");
}

#[test]
fn invalid_endpoint_ids_fail_without_changing_ssh_config() {
    let mut fixture = Fixture::new();
    let invalid_hex = "z".repeat(64);
    let invalid_base32 = "!".repeat(52);
    for (id, error) in [
        ("", "invalid length"),
        ("not-an-endpoint", "invalid length"),
        ("127.0.0.1:1234", "invalid length"),
        ("日本語テストデータ", "invalid length"),
        (invalid_hex.as_str(), "failed to decode hex string"),
        (invalid_base32.as_str(), "failed to decode base32 string"),
    ] {
        let relay = fixture.relay.clone();
        for stdio in [false, true] {
            let mut args = vec!["fly", id, "--relay-url", &relay];
            if stdio {
                args.push("--stdio");
            }
            let output = fixture.run(&args);
            failed(&output, 1, error);
        }
        failed(
            &fixture.run(&["add", "--id", id, "--name", "invalid-id"]),
            1,
            error,
        );
    }
    failed(
        &fixture.run(&["add", "--id", "日本語テストデータ"]),
        1,
        "invalid characters",
    );
    fixture.unchanged_ssh_config();
    assert!(!fixture.dir.path().join(".ssh/pigeons_ed25519").exists());
}

#[test]
fn malformed_relay_urls_fail_with_context() {
    let mut fixture = Fixture::new();
    let id = SecretKey::from_bytes(&[42; 32]).public().to_string();
    for url in ["not a URL", "http://[::1"] {
        failed(
            &fixture.run(&["fly", &id, "--stdio", "--relay-url", url]),
            1,
            &format!("invalid relay URL '{url}'"),
        );
        failed(
            &fixture.run(&["roost", "--ephemeral", "--relay-url", url]),
            1,
            &format!("invalid relay URL '{url}'"),
        );
    }
    fixture.unchanged_ssh_config();
}

#[test]
fn direct_address_cli_option_is_not_supported() {
    let mut fixture = Fixture::new();
    failed(
        &fixture.run(&["fly", "--direct-address", "127.0.0.1:1234"]),
        2,
        "unexpected argument '--direct-address'",
    );
}

#[test]
fn unavailable_local_ssh_target_is_an_error() {
    let mut fixture = Fixture::new();
    let relay = fixture.relay.clone();
    let ssh_socket = unavailable_local_socket();
    let ssh_addr = ssh_socket.local_addr().unwrap();
    for addr in [fixture.relay_socket.local_addr().unwrap(), ssh_addr] {
        assert_eq!(
            TcpListener::bind(addr).unwrap_err().kind(),
            ErrorKind::AddrInUse
        );
    }
    let port = ssh_addr.port().to_string();
    failed(
        &fixture.run(&[
            "roost",
            "--ephemeral",
            "--ssh-port",
            &port,
            "--relay-url",
            &relay,
        ]),
        1,
        &format!("no sshd detected on port {port}"),
    );
    fixture.unchanged_ssh_config();
}

#[test]
fn invalid_persistent_identity_is_not_replaced() {
    let mut fixture = Fixture::new();
    let relay = fixture.relay.clone();
    let secret = fixture.dir.path().join(".ssh/pigeons_ed25519");
    let public = fixture.dir.path().join(".ssh/pigeons_ed25519.pub");
    fs::write(&secret, b"!").unwrap();
    fs::write(&public, b"existing-public-key").unwrap();
    failed(
        &fixture.run(&["roost", "--relay-url", &relay]),
        1,
        "secret key is not valid z32",
    );
    assert_eq!(fs::read(&secret).unwrap(), b"!");
    assert_eq!(fs::read(&public).unwrap(), b"existing-public-key");
    fs::remove_file(&secret).unwrap();
    failed(
        &fixture.run(&["roost", "--relay-url", &relay]),
        1,
        "public key exists but secret key is missing",
    );
    assert!(!secret.exists());
    assert_eq!(fs::read(&public).unwrap(), b"existing-public-key");
    fixture.unchanged_ssh_config();
}

#[test]
fn foreground_roost_restart_preserves_identity_and_exits_cleanly() {
    // Elevated roosts publish /etc/pigeons/endpoint_id even with an isolated HOME.
    assert!(
        !self_runas::is_elevated(),
        "run foreground roost lifecycle checks as an unprivileged user"
    );
    let mut fixture = Fixture::new();
    let ssh = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = ssh.local_addr().unwrap().port().to_string();
    let relay = fixture.relay.clone();
    let mut identity = None;
    for _ in 0..2 {
        let mut child = fixture.spawn(&["roost", "--ssh-port", &port, "--relay-url", &relay]);
        let ready = child.ready("roost is running! id: ", false);
        let secret = fs::read(fixture.dir.path().join(".ssh/pigeons_ed25519")).unwrap();
        let public = fs::read(fixture.dir.path().join(".ssh/pigeons_ed25519.pub")).unwrap();
        let current = (ready, secret, public);
        if let Some(previous) = &identity {
            assert_eq!(&current, previous);
        }
        identity = Some(current);
        let output = child.interrupt();
        assert!(output.status.success(), "{output:?}");
        assert!(
            !String::from_utf8_lossy(&output.stderr).contains("Error:"),
            "{output:?}"
        );
    }
    fixture.unchanged_ssh_config();
}

#[test]
fn fly_cancellation_exits_cleanly_and_releases_its_listener() {
    let mut fixture = Fixture::new();
    let relay = fixture.relay.clone();
    let id = SecretKey::from_bytes(&[42; 32]).public().to_string();
    let mut child = fixture.spawn(&["fly", &id, "--relay-url", &relay]);
    let log = child.ready("fly: listening on ", true);
    let addr: SocketAddr = log
        .split("fly: listening on ")
        .nth(1)
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap()
        .parse()
        .unwrap();
    let output = child.interrupt();
    assert!(output.status.success(), "{output:?}");
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("shutting down..."),
        "{output:?}"
    );
    assert!(
        !String::from_utf8_lossy(&output.stderr).contains("Error:"),
        "{output:?}"
    );
    let released_socket = TcpSocket::new_v4().unwrap();
    released_socket.set_reuseaddr(true).unwrap();
    released_socket.bind(addr).unwrap();
    fixture.unchanged_ssh_config();
}

#[test]
fn stdio_connection_cancellation_keeps_stdout_clean() {
    use std::os::unix::process::ExitStatusExt;

    let mut fixture = Fixture::new();
    let relay = fixture.relay.clone();
    let id = SecretKey::from_bytes(&[42; 32]).public().to_string();
    let mut child = fixture.spawn(&["fly", &id, "--stdio", "--relay-url", &relay]);
    child.ready("fly_stdio: connecting to ", true);
    let output = child.interrupt();
    assert_eq!(output.status.signal(), Some(2), "{output:?}");
    assert!(output.stdout.is_empty(), "{output:?}");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!stderr.contains("panicked"), "{stderr}");
    assert!(!stderr.contains("Send anonymous metrics?"), "{stderr}");
    fixture.unchanged_ssh_config();
}

#[tokio::test]
async fn public_api_honors_direct_endpoint_address_and_cancellation() {
    let fixture = Fixture::new();
    let trace_path = fixture.dir.path().join("api.stderr");
    let subscriber = tracing_subscriber::fmt()
        .without_time()
        .with_ansi(false)
        .with_max_level(tracing::Level::INFO)
        .with_writer(File::create(&trace_path).unwrap())
        .finish();
    let _guard = set_default(subscriber);
    let client = fixture.tunnel(None).await;
    let server = timeout(
        BOUND,
        Endpoint::builder(presets::N0)
            .clear_address_lookup()
            .relay_mode(RelayMode::Disabled)
            .alpns(vec![b"/pigeons/1".to_vec()])
            .bind(),
    )
    .await
    .unwrap()
    .unwrap();
    let socket = server
        .bound_sockets()
        .into_iter()
        .find(|addr| addr.is_ipv4())
        .unwrap();
    let direct = EndpointAddr::new(server.id())
        .with_ip_addr(SocketAddr::from(([127, 0, 0, 1], socket.port())));
    let fly = client.clone();
    let task = tokio::spawn(async move { fly.fly(direct).await });
    let result = timeout(BOUND, async {
        let addr: SocketAddr = loop {
            let log = fs::read_to_string(&trace_path).unwrap();
            if let Some((_, rest)) = log.split_once("fly: listening on ") {
                break rest.split_whitespace().next().unwrap().parse().unwrap();
            }
            sleep(Duration::from_millis(10)).await;
        };
        let mut local = AsyncTcpStream::connect(addr).await.unwrap();
        local.write_all(b"direct-address-payload").await.unwrap();
        local.shutdown().await.unwrap();
        let connection = server.accept().await.unwrap().await.unwrap();
        let (mut send, mut recv) = connection.accept_bi().await.unwrap();
        let bytes = recv.read_to_end(128).await.unwrap();
        assert_eq!(bytes, b"\0direct-address-payload");
        send.write_all(b"direct-response").await.unwrap();
        send.finish().unwrap();
        let mut response = Vec::new();
        local.read_to_end(&mut response).await.unwrap();
        assert_eq!(response, b"direct-response");
        send.stopped().await.unwrap();
        addr
    })
    .await;
    task.abort();
    assert!(
        timeout(BOUND, task)
            .await
            .unwrap()
            .unwrap_err()
            .is_cancelled()
    );
    timeout(BOUND, client.close()).await.unwrap().unwrap();
    timeout(BOUND, server.close()).await.unwrap();
    assert!(client.endpoint().is_closed());
    let addr = result.unwrap_or_else(|error| {
        panic!(
            "direct-address API exchange exceeded test bound: {error}\n{}",
            fs::read_to_string(&trace_path).unwrap()
        )
    });
    let released_socket = TcpSocket::new_v4().unwrap();
    released_socket.set_reuseaddr(true).unwrap();
    released_socket.bind(addr).unwrap();
}

#[tokio::test]
async fn public_api_wrong_endpoint_identity_never_opens_local_ssh() {
    let fixture = Fixture::new();
    let ssh = AsyncTcpListener::bind("127.0.0.1:0").await.unwrap();
    let ssh_addr = ssh.local_addr().unwrap();
    let server = fixture
        .tunnel(Some(RoostConfig {
            ssh_port: ssh_addr.port(),
        }))
        .await;
    // Discard only the builder's deliberate sshd availability probe.
    drop(timeout(BOUND, ssh.accept()).await.unwrap().unwrap());
    let client = fixture.tunnel(None).await;
    let socket = server
        .endpoint()
        .bound_sockets()
        .into_iter()
        .find(|addr| addr.is_ipv4())
        .unwrap();
    let wrong_id = SecretKey::generate().public();
    assert_ne!(wrong_id, server.endpoint().id());
    let direct =
        EndpointAddr::new(wrong_id).with_ip_addr(SocketAddr::from(([127, 0, 0, 1], socket.port())));

    let result = timeout(BOUND, client.fly_stdio(direct)).await;
    let ssh_observation = match timeout(Duration::from_millis(100), ssh.accept()).await {
        Ok(Ok((stream, peer))) => {
            drop(stream);
            Ok(Some(peer))
        }
        Ok(Err(error)) => Err(error),
        Err(_) => Ok(None),
    };
    eprintln!("wrong endpoint Iroh result: {result:?}; SSH observation: {ssh_observation:?}");
    timeout(BOUND, client.close()).await.unwrap().unwrap();
    timeout(BOUND, server.close()).await.unwrap().unwrap();
    assert!(client.endpoint().is_closed());
    assert!(server.endpoint().is_closed());
    drop(ssh);
    drop(TcpListener::bind(ssh_addr).unwrap());

    let ssh_peer = ssh_observation.expect("failed observing the local SSH listener");
    assert!(
        ssh_peer.is_none(),
        "wrong identity reached the local SSH service from {ssh_peer:?}; Iroh result: {result:?}"
    );
    let error = result
        .expect("identity mismatch should fail the Iroh handshake within the test bound")
        .expect_err("wrong identity must not establish a Pigeons stdio bridge");
    assert!(
        error.downcast_ref::<ConnectError>().is_some(),
        "expected an Iroh connection error, got: {error:#}"
    );
    assert!(
        format!("{error:#}").contains("invalid peer certificate"),
        "expected identity authentication failure, got: {error:#}"
    );
    eprintln!("wrong endpoint identity rejected: {error:#}");
}

#[tokio::test]
async fn public_api_unusable_direct_address_cannot_connect() {
    let fixture = Fixture::new();
    let client = fixture.tunnel(None).await;
    let ssh = AsyncTcpListener::bind("127.0.0.1:0").await.unwrap();
    let ssh_addr = ssh.local_addr().unwrap();
    let server = fixture
        .tunnel(Some(RoostConfig {
            ssh_port: ssh_addr.port(),
        }))
        .await;
    drop(timeout(BOUND, ssh.accept()).await.unwrap().unwrap());
    // Reserve a UDP sink so port reuse cannot accidentally supply an Iroh peer.
    let sink = UdpSocket::bind("127.0.0.1:0").unwrap();
    let sink_addr = sink.local_addr().unwrap();
    sink.set_nonblocking(true).unwrap();
    let direct = EndpointAddr::new(server.endpoint().id())
        .with_ip_addr(sink_addr)
        .with_relay_url(fixture.relay.parse().unwrap());

    // Bound only the caller: an unreachable address need not fail promptly.
    let result = timeout(BOUND, client.endpoint().connect(direct, b"/pigeons/1")).await;
    let datagram = sink.recv_from(&mut [0; 2048]);
    let connected = matches!(&result, Ok(Ok(_)));
    eprintln!("unusable direct address result: {result:?}; UDP sink: {datagram:?}");
    drop(result);
    timeout(BOUND, client.close()).await.unwrap().unwrap();
    timeout(BOUND, server.close()).await.unwrap().unwrap();
    assert!(client.endpoint().is_closed());
    assert!(server.endpoint().is_closed());
    drop(ssh);
    drop(TcpListener::bind(ssh_addr).unwrap());
    drop(sink);
    drop(UdpSocket::bind(sink_addr).unwrap());

    assert!(
        !connected,
        "unusable direct address established a connection"
    );
    assert!(
        datagram.is_ok(),
        "no UDP attempt reached the sink: {datagram:?}"
    );
}
