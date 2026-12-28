use std::sync::Arc;
use std::time::Duration;

use mimify_core::Engine;
use mimify_userspace::{run_socks5_listener, Socks5Config};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

async fn echo_server() -> (u16, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let task = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buffer = [0u8; 1024];
                loop {
                    match stream.read(&mut buffer).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if stream.write_all(&buffer[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });
    (port, task)
}

#[tokio::test]
async fn socks5_connect_roundtrip_with_local_echo() {
    let (echo_port, echo_task) = echo_server().await;
    let engine = Arc::new(Engine::load(None, None).unwrap());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = listener.local_addr().unwrap();
    let mut config = Socks5Config::new(proxy_addr, engine);
    config.connect_timeout = Duration::from_secs(3);
    let (tx, rx) = watch::channel(false);
    let proxy_task = tokio::spawn(async move { run_socks5_listener(config, listener, rx).await });

    let mut client = TcpStream::connect(proxy_addr).await.unwrap();
    client.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut greeting = [0u8; 2];
    client.read_exact(&mut greeting).await.unwrap();
    assert_eq!(greeting, [0x05, 0x00]);

    let mut request = vec![0x05, 0x01, 0x00, 0x01];
    request.extend_from_slice(&[127, 0, 0, 1]);
    request.extend_from_slice(&echo_port.to_be_bytes());
    client.write_all(&request).await.unwrap();
    let mut reply = [0u8; 4];
    client.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply[0], 0x05);
    assert_eq!(reply[1], 0x00);
    let mut remainder = [0u8; 6];
    client.read_exact(&mut remainder).await.unwrap();

    let message = b"hello through mimify";
    client.write_all(message).await.unwrap();
    let mut echoed = vec![0u8; message.len()];
    client.read_exact(&mut echoed).await.unwrap();
    assert_eq!(&echoed, message);

    let _ = tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(2), proxy_task).await;
    echo_task.abort();
}
