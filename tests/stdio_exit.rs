#![cfg(unix)]

use std::{
    fs::{self, File},
    process::{Child, Command, ExitStatus, Stdio},
    time::{Duration, Instant},
};

use iroh::{
    Endpoint,
    address_lookup::{AddrFilter, PkarrPublisher},
    endpoint::{RelayMode, VarInt, presets},
};
use tokio::time::{sleep, timeout};

struct Process(Child);

impl Drop for Process {
    fn drop(&mut self) {
        if self.0.try_wait().unwrap().is_some() {
            return;
        }
        self.0.kill().unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while self.0.try_wait().unwrap().is_none() {
            assert!(Instant::now() < deadline, "child was not reaped after kill");
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

async fn wait(child: &mut Child) -> ExitStatus {
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            return status;
        }
        sleep(Duration::from_millis(10)).await;
    }
}

async fn stdio_exit(fail: bool) {
    let dir = tempfile::Builder::new()
        .prefix("pigeons-lifecycle-stdio-")
        .tempdir()
        .unwrap();
    for relative in [".config/pigeons", "Library/Application Support/pigeons"] {
        let config = dir.path().join(relative);
        fs::create_dir_all(&config).unwrap();
        fs::write(config.join("config.toml"), "telemetry_enabled = false\n").unwrap();
    }
    let peer = timeout(
        Duration::from_secs(10),
        Endpoint::builder(presets::Minimal)
            .relay_mode(RelayMode::Disabled)
            .clear_ip_transports()
            .bind_addr("127.0.0.1:0")
            .unwrap()
            .alpns(vec![b"/pigeons/1".to_vec()])
            .address_lookup(
                PkarrPublisher::builder("https://staging-dns.iroh.link/pkarr".parse().unwrap())
                    .addr_filter(AddrFilter::unfiltered())
                    .ttl(30),
            )
            .bind(),
    )
    .await
    .unwrap()
    .unwrap();
    let payload = vec![0x5a; 256 * 1024];
    let response = vec![0xa5; 256 * 1024];
    let input = dir.path().join("input");
    fs::write(&input, &payload).unwrap();
    let output = dir.path().join("stdout");
    let error = dir.path().join("stderr");
    let mut child = Process(
        Command::new(
            std::env::var_os("PIGEONS_TEST_BINARY")
                .unwrap_or_else(|| env!("CARGO_BIN_EXE_pigeons").into()),
        )
        .args(["fly", "--stdio", "--relay-url", "http://127.0.0.1:9"])
        .arg(peer.id().to_string())
        .env("HOME", dir.path())
        .env("XDG_CONFIG_HOME", dir.path().join(".config"))
        .env("IROH_FORCE_STAGING_RELAYS", "1")
        .env("RUST_LOG", "iroh_pigeons=debug")
        .stdin(if fail {
            Stdio::piped()
        } else {
            File::open(input).unwrap().into()
        })
        .stdout(File::create(&output).unwrap())
        .stderr(File::create(&error).unwrap())
        .spawn()
        .unwrap(),
    );
    let result = timeout(Duration::from_secs(40), async {
        let conn = peer.accept().await.unwrap().await.unwrap();
        let (mut send, mut recv) = conn.accept_bi().await.unwrap();
        let mut preface = [255];
        recv.read_exact(&mut preface).await.unwrap();
        assert_eq!(preface, [0]);
        if fail {
            send.write_all(b"ready").await.unwrap();
            timeout(Duration::from_secs(5), async {
                while fs::read(&output).unwrap() != b"ready" {
                    sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .unwrap();
            // The upload branch was polled before the observed reverse data.
            sleep(Duration::from_millis(100)).await;
            recv.stop(VarInt::from_u32(7)).unwrap();
            send.reset(VarInt::from_u32(7)).unwrap();
            let exited = timeout(Duration::from_secs(3), wait(&mut child.0)).await;
            let hung = exited.is_err();
            // Release blocked stdin on the unfixed CLI, then collect its error.
            drop(child.0.stdin.take());
            let status = match exited {
                Ok(status) => status,
                Err(_) => timeout(Duration::from_secs(10), wait(&mut child.0))
                    .await
                    .unwrap(),
            };
            let stderr = fs::read_to_string(&error).unwrap();
            eprintln!("hung_with_open_stdin={hung}; status={status}; stderr={stderr}");
            assert!(
                !status.success(),
                "transport failure was reported as success"
            );
            assert!(!hung, "CLI only exited after stdin was closed");
        } else {
            send.write_all(&response).await.unwrap();
            send.finish().unwrap();
            assert_eq!(recv.read_to_end(payload.len() + 1).await.unwrap(), payload);
            send.stopped().await.unwrap();
            let status = timeout(Duration::from_secs(10), wait(&mut child.0))
                .await
                .unwrap();
            assert!(status.success(), "{}", fs::read_to_string(&error).unwrap());
            assert_eq!(fs::read(&output).unwrap(), response);
        }
    })
    .await;
    timeout(Duration::from_secs(10), peer.close())
        .await
        .unwrap();
    result.unwrap();
    dir.close().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "uses staging DNS discovery; QUIC and relay traffic stay on loopback"]
async fn stdio_transport_error_exits_with_stdin_open() {
    stdio_exit(true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "uses staging DNS discovery; QUIC and relay traffic stay on loopback"]
async fn stdio_full_transfer_and_half_close_exit_cleanly() {
    stdio_exit(false).await;
}
