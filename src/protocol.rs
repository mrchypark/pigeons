use std::io;

use iroh::{
    endpoint::Connection,
    protocol::{AcceptError, ProtocolHandler},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt},
    net::TcpStream,
};

use crate::tunnel::copy_both_iroh;

#[derive(Debug)]
pub(crate) struct PigeonsProtocol {
    ssh_port: u16,
}

impl PigeonsProtocol {
    pub(crate) const ALPN: &[u8] = b"/pigeons/1";
    pub(crate) const STREAM_PREFACE: [u8; 1] = [0];

    /// create a new pigeons "home" that will forward incoming connections from
    /// a bound endpoint to the given local ssh server port
    pub(crate) fn new(ssh_port: u16) -> Self {
        Self { ssh_port }
    }
}

impl ProtocolHandler for PigeonsProtocol {
    async fn accept(&self, connection: Connection) -> Result<(), AcceptError> {
        let endpoint_id = connection.remote_id();

        match connection.accept_bi().await {
            Ok((mut iroh_send, mut iroh_recv)) => {
                tracing::info!("pigeon arrived from {endpoint_id}");
                if let Err(error) = read_stream_preface(&mut iroh_recv).await {
                    tracing::error!("pigeon from {endpoint_id} had an invalid preface: {error}");
                    return Ok(());
                }

                match TcpStream::connect(format!("127.0.0.1:{}", self.ssh_port)).await {
                    Ok(ssh_stream) => {
                        tracing::info!("delivering to local sshd on port {}", self.ssh_port);
                        ssh_stream.set_nodelay(true).ok();

                        let (mut local_read, mut local_write) = ssh_stream.into_split();

                        if let Err(error) = copy_both_iroh(
                            &mut local_read,
                            &mut local_write,
                            &mut iroh_recv,
                            &mut iroh_send,
                        )
                        .await
                        {
                            tracing::error!("pigeon from {endpoint_id} failed in transit: {error}");
                            return Ok(());
                        }
                        match iroh_send.stopped().await {
                            Ok(None) => {}
                            Ok(Some(code)) => {
                                tracing::error!(
                                    "pigeon from {endpoint_id} stopped the stream with code {code}"
                                );
                                return Ok(());
                            }
                            Err(error) => {
                                tracing::debug!(
                                    "pigeon from {endpoint_id} closed before delivery acknowledgement: {error}"
                                );
                                return Ok(());
                            }
                        }
                        tracing::info!("pigeon from {endpoint_id} returned home");
                    }
                    Err(e) => {
                        tracing::error!("pigeon couldn't reach sshd: {e}");
                    }
                }
            }
            Err(e) => {
                tracing::error!("pigeon dropped its message: {e}");
            }
        }

        Ok(())
    }
}

async fn read_stream_preface<R>(reader: &mut R) -> io::Result<()>
where
    R: AsyncRead + Unpin,
{
    let mut preface = [0; PigeonsProtocol::STREAM_PREFACE.len()];
    reader.read_exact(&mut preface).await?;
    if preface != PigeonsProtocol::STREAM_PREFACE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid pigeons stream preface",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::{io::duplex, time::timeout};

    use crate::tunnel::{RoostConfig, Tunnel};
    use iroh::{RelayUrl, endpoint::VarInt};
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn reset_releases_local_socket_without_waiting_for_peer_stop() {
        timeout(Duration::from_secs(15), async {
            use iroh::endpoint::{ReadError, ReadToEndError};
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let ssh_port = listener.local_addr().unwrap().port();
            let relay: RelayUrl = "http://127.0.0.1:9".parse().unwrap();
            let mut server_builder = Tunnel::builder_ephemeral().await.unwrap();
            server_builder.roost = Some(RoostConfig { ssh_port });
            server_builder.relay_urls = vec![relay.clone()];
            let server = server_builder.build().await.unwrap();
            // The roost builder connects once to check that sshd is listening.
            drop(
                timeout(Duration::from_secs(10), listener.accept())
                    .await
                    .unwrap()
                    .unwrap(),
            );
            let mut client_builder = Tunnel::builder_ephemeral().await.unwrap();
            client_builder.relay_urls = vec![relay];
            let client = client_builder.build().await.unwrap();
            let connection = timeout(
                Duration::from_secs(10),
                client
                    .endpoint()
                    .connect(server.endpoint().addr(), PigeonsProtocol::ALPN),
            )
            .await
            .unwrap()
            .unwrap();
            let (mut send, mut recv) = connection.open_bi().await.unwrap();
            send.write_all(&PigeonsProtocol::STREAM_PREFACE)
                .await
                .unwrap();
            let (mut socket, _) = timeout(Duration::from_secs(10), listener.accept())
                .await
                .unwrap()
                .unwrap();
            socket.write_all(b"partial-output").await.unwrap();
            let mut banner = [0; 14];
            recv.read_exact(&mut banner).await.unwrap();
            assert_eq!(&banner, b"partial-output");
            let mut byte = [0; 1];
            send.reset(VarInt::from_u32(7)).unwrap();
            let result = timeout(Duration::from_secs(10), recv.read_to_end(128))
                .await
                .unwrap();
            assert!(
                matches!(
                    result,
                    Err(ReadToEndError::Read(ReadError::Reset(_)))
                        | Err(ReadToEndError::Read(ReadError::ConnectionLost(_)))
                ),
                "{result:?}"
            );
            assert_eq!(
                timeout(Duration::from_secs(10), socket.read(&mut byte))
                    .await
                    .unwrap()
                    .unwrap(),
                0
            );
            client.close().await.unwrap();
            server.close().await.unwrap();
        })
        .await
        .expect("transport test must terminate");
    }

    #[tokio::test]
    async fn peer_stop_releases_local_socket() {
        use std::{
            io::Write,
            sync::{Arc, Mutex},
        };
        use tracing::instrument::WithSubscriber;
        #[derive(Clone)]
        struct LogWriter(Arc<Mutex<Vec<u8>>>);
        impl Write for LogWriter {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        timeout(Duration::from_secs(15), async {
            let logs = Arc::new(Mutex::new(Vec::new()));
            let writer = LogWriter(logs.clone());
            let subscriber = tracing_subscriber::fmt()
                .without_time()
                .with_ansi(false)
                .with_writer(move || writer.clone())
                .finish();
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let handler = PigeonsProtocol::new(listener.local_addr().unwrap().port());
            let (client, server, connection, peer) = crate::tunnel::tests::connection_pair().await;
            let (mut send, mut recv) = connection.open_bi().await.unwrap();
            send.write_all(&PigeonsProtocol::STREAM_PREFACE)
                .await
                .unwrap();
            let (accepted, ()) =
                tokio::join!(handler.accept(peer).with_subscriber(subscriber), async {
                    let (mut socket, _) = listener.accept().await.unwrap();
                    socket.write_all(b"banner").await.unwrap();
                    let mut banner = [0; 6];
                    recv.read_exact(&mut banner).await.unwrap();
                    assert_eq!(&banner, b"banner");
                    recv.stop(VarInt::from_u32(9)).unwrap();
                    socket.shutdown().await.unwrap();
                    send.shutdown().await.unwrap();
                    let mut byte = [0; 1];
                    assert_eq!(socket.read(&mut byte).await.unwrap(), 0);
                });
            accepted.unwrap();
            let output = String::from_utf8(logs.lock().unwrap().clone()).unwrap();
            assert!(
                output.contains("failed in transit")
                    || output.contains("stopped the stream with code 9"),
                "{output}"
            );
            assert!(!output.contains("returned home"), "{output}");
            client.close().await;
            server.close().await;
        })
        .await
        .expect("STOP must release the socket and report failed delivery");
    }

    #[tokio::test]
    async fn stream_preface_is_required_and_consumed() {
        timeout(Duration::from_secs(15), async {
            let (mut writer, mut reader) = duplex(16);
            writer
                .write_all(&PigeonsProtocol::STREAM_PREFACE)
                .await
                .unwrap();
            writer.write_all(b"SSH-").await.unwrap();
            read_stream_preface(&mut reader).await.unwrap();
            let mut banner = [0; 4];
            reader.read_exact(&mut banner).await.unwrap();
            assert_eq!(&banner, b"SSH-");

            let (mut writer, mut reader) = duplex(1);
            writer.write_all(&[1]).await.unwrap();
            assert_eq!(
                read_stream_preface(&mut reader).await.unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );

            let (mut writer, mut reader) = duplex(1);
            assert!(
                timeout(Duration::from_millis(50), read_stream_preface(&mut reader))
                    .await
                    .is_err()
            );
            writer.shutdown().await.unwrap();
            assert_eq!(
                read_stream_preface(&mut reader).await.unwrap_err().kind(),
                io::ErrorKind::UnexpectedEof
            );
        })
        .await
        .expect("transport test must terminate");
    }

    #[tokio::test]
    async fn clean_remote_close_is_observed_as_stream_eof() {
        timeout(Duration::from_secs(15), async {
            const PAYLOAD_LEN: usize = 2 * 1024 * 1024 + 17;
            const BANNER: &[u8] = b"SSH-2.0-pigeons-test\r\n";
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let handler = PigeonsProtocol::new(listener.local_addr().unwrap().port());
            let (client, server, connection, peer) = crate::tunnel::tests::connection_pair().await;
            let (mut send, mut recv) = connection.open_bi().await.unwrap();
            send.write_all(&PigeonsProtocol::STREAM_PREFACE)
                .await
                .unwrap();
            let (accepted, (), ()) = tokio::join!(
                handler.accept(peer),
                async {
                    let (mut socket, _) = listener.accept().await.unwrap();
                    socket.write_all(BANNER).await.unwrap();
                    let mut request = Vec::new();
                    socket.read_to_end(&mut request).await.unwrap();
                    assert_eq!(request, vec![b'x'; PAYLOAD_LEN]);
                    socket.write_all(&vec![b'y'; PAYLOAD_LEN]).await.unwrap();
                    socket.write_all(b"DRAINED").await.unwrap();
                    socket.shutdown().await.unwrap();
                },
                async {
                    // No application input precedes the server's banner.
                    let mut banner = [0; BANNER.len()];
                    recv.read_exact(&mut banner).await.unwrap();
                    assert_eq!(&banner, BANNER);
                    send.write_all(&vec![b'x'; PAYLOAD_LEN]).await.unwrap();
                    send.finish().unwrap();
                    let response = recv.read_to_end(PAYLOAD_LEN + 7).await.unwrap();
                    assert_eq!(&response[..PAYLOAD_LEN], vec![b'y'; PAYLOAD_LEN]);
                    assert_eq!(&response[PAYLOAD_LEN..], b"DRAINED");
                    assert_eq!(send.stopped().await.unwrap(), None);
                }
            );
            accepted.unwrap();
            client.close().await;
            server.close().await;
        })
        .await
        .expect("large request and trailing response must drain after client EOF");
    }
    #[tokio::test]
    async fn invalid_or_missing_preface_never_reaches_local_service() {
        timeout(Duration::from_secs(15), async {
            for preface in [b"".as_slice(), b"\x01".as_slice()] {
                let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let handler = PigeonsProtocol::new(listener.local_addr().unwrap().port());
                let (client, server, connection, peer) =
                    crate::tunnel::tests::connection_pair().await;
                let (mut send, _recv) = connection.open_bi().await.unwrap();
                send.write_all(preface).await.unwrap();
                send.finish().unwrap();
                handler.accept(peer).await.unwrap();
                assert!(
                    timeout(Duration::from_millis(50), listener.accept())
                        .await
                        .is_err()
                );
                client.close().await;
                server.close().await;
            }
        })
        .await
        .expect("rejected prefaces must finish without connecting to sshd");
    }

    #[tokio::test]
    async fn idle_peer_stop_releases_server_socket() {
        timeout(Duration::from_secs(15), async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let handler = PigeonsProtocol::new(listener.local_addr().unwrap().port());
            let (client, server, connection, peer) = crate::tunnel::tests::connection_pair().await;
            let (mut send, mut recv) = connection.open_bi().await.unwrap();
            send.write_all(&PigeonsProtocol::STREAM_PREFACE)
                .await
                .unwrap();
            let (accepted, ()) = tokio::join!(handler.accept(peer), async {
                let (mut socket, _) = listener.accept().await.unwrap();
                socket.write_all(b"server-first").await.unwrap();
                let mut banner = [0; 12];
                recv.read_exact(&mut banner).await.unwrap();
                assert_eq!(&banner, b"server-first");
                recv.stop(VarInt::from_u32(9)).unwrap();
                // Both input directions stay open; STOP alone must release the socket.
                let mut byte = [0; 1];
                assert_eq!(socket.read(&mut byte).await.unwrap(), 0);
            });
            accepted.unwrap();
            client.close().await;
            server.close().await;
        })
        .await
        .expect("idle STOP must release the local sshd connection");
    }

    #[tokio::test]
    async fn cancelled_handler_resets_partial_stream_and_accepts_reconnect() {
        use iroh::endpoint::{ReadError, ReadToEndError};
        timeout(Duration::from_secs(15), async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let handler = PigeonsProtocol::new(listener.local_addr().unwrap().port());
            let (client, server, connection, peer) = crate::tunnel::tests::connection_pair().await;
            let peer_control = peer.clone();
            let (mut send, mut recv) = connection.open_bi().await.unwrap();
            send.write_all(b"\0partial").await.unwrap();
            let mut socket = {
                let accepted = handler.accept(peer);
                tokio::pin!(accepted);
                tokio::select! {
                    result = &mut accepted => panic!("handler ended before cancellation: {result:?}"),
                    socket = async {
                        let (mut socket, _) = listener.accept().await.unwrap();
                        let mut bytes = [0; 7];
                        socket.read_exact(&mut bytes).await.unwrap();
                        assert_eq!(&bytes, b"partial");
                        socket
                    } => socket,
                }
            };
            let mut byte = [0; 1];
            assert_eq!(socket.read(&mut byte).await.unwrap(), 0);
            let result = recv.read_to_end(32).await;
            assert!(matches!(result, Err(ReadToEndError::Read(ReadError::Reset(_)))), "{result:?}");
            connection.close(VarInt::from_u32(0), b"cancelled test connection");
            drop(peer_control);
            let (connection, peer) = tokio::join!(
                client.connect(server.addr(), PigeonsProtocol::ALPN),
                async { server.accept().await.unwrap().await }
            );
            let connection = connection.unwrap();
            let (mut send, mut recv) = connection.open_bi().await.unwrap();
            send.write_all(b"\0restarted").await.unwrap();
            send.finish().unwrap();
            let (accepted, ()) = tokio::join!(handler.accept(peer.unwrap()), async {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut request = Vec::new();
                socket.read_to_end(&mut request).await.unwrap();
                assert_eq!(request, b"restarted");
                socket.write_all(b"trailer").await.unwrap();
                socket.shutdown().await.unwrap();
                assert_eq!(recv.read_to_end(32).await.unwrap(), b"trailer");
            });
            accepted.unwrap();
            client.close().await;
            server.close().await;
        }).await.expect("handler cancellation and reconnect must terminate");
    }
}
