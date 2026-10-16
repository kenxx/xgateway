use super::*;

#[tokio::test]
async fn header_only_ss2022_handshake_preserves_server_first_payload_for_every_cipher() {
    for method in [
        "2022-blake3-aes-128-gcm",
        "2022-blake3-aes-256-gcm",
        "2022-blake3-chacha20-poly1305",
    ] {
        let node = ss_server("header-only", method).await;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let destination = listener.local_addr().unwrap();
        let banner = b"SSH-2.0-header-only-test\r\n";
        let _target = Tasks(vec![tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            stream.write_all(banner).await.unwrap();
            let mut payload = [0; 4];
            stream.read_exact(&mut payload).await.unwrap();
            assert_eq!(&payload, b"ping");
            stream.write_all(b"pong").await.unwrap();
        })]);
        let mut stream = SsClient::default()
            .connect(&node.config, destination.into())
            .await
            .unwrap();
        let mut received = vec![0; banner.len()];
        timeout(Duration::from_secs(3), stream.read_exact(&mut received))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&received, banner, "server-first banner failed for {method}");
        stream.write_all(b"ping").await.unwrap();
        let mut received = [0; 4];
        timeout(Duration::from_secs(3), stream.read_exact(&mut received))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            &received, b"pong",
            "handshake changed application bytes for {method}"
        );
    }
}
