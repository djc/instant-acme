#![cfg(feature = "reqwest")]

use std::time::Duration;

use http::{Request, StatusCode};
use instant_acme::{BodyWrapper, HttpClient};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;

#[tokio::test]
async fn send_through_proxy() -> anyhow::Result<()> {
    let proxy = TcpListener::bind("127.0.0.1:0").await?;
    let client = reqwest::Client::builder()
        .proxy(reqwest::Proxy::all(format!(
            "http://{}",
            proxy.local_addr()?
        ))?)
        .timeout(Duration::from_secs(5))
        .build()?;
    let request = Request::post("http://acme.invalid/new-order")
        .header("content-type", "application/jose+json")
        .body(BodyWrapper::from(b"{}".to_vec()))?;

    let serve = async {
        let (socket, _) = proxy.accept().await.unwrap();
        let mut stream = BufReader::new(socket);
        let mut headers = String::new();
        while !headers.ends_with("\r\n\r\n") {
            assert_ne!(stream.read_line(&mut headers).await.unwrap(), 0);
        }
        assert!(headers.starts_with("POST http://acme.invalid/new-order HTTP/1.1\r\n"));
        assert!(
            headers
                .to_ascii_lowercase()
                .contains("content-type: application/jose+json\r\n")
        );
        let mut body = [0; 2];
        stream.read_exact(&mut body).await.unwrap();
        assert_eq!(&body, b"{}");
        stream
            .write_all(
                b"HTTP/1.1 400 Bad Request\r\nReplay-Nonce: abc\r\nContent-Length: 3\r\n\r\nbad",
            )
            .await
            .unwrap();
    };
    let ((), response) = tokio::time::timeout(Duration::from_secs(10), async {
        tokio::join!(serve, HttpClient::request(&client, request))
    })
    .await?;
    let mut response = response?;
    assert_eq!(response.parts.status, StatusCode::BAD_REQUEST);
    assert_eq!(response.parts.headers["replay-nonce"], "abc");
    assert_eq!(&response.body.into_bytes().await.unwrap()[..], b"bad");
    Ok(())
}
