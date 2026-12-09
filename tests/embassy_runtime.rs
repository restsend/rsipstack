//! With both backends compiled in, `set_spawn_fn` moves the stack onto the
//! embassy runtime: a transaction completes with no tokio runtime present.
//!
//! `set_spawn_fn` moves the whole test binary onto embassy for good, so keep
//! tests that need the tokio runtime out of this file.
#![cfg(all(feature = "platform-tokio", feature = "platform-embassy"))]

use rsipstack::{
    platform::{self, net},
    sip::{HeadersExt, Method, Request, SipMessage, StatusCode},
    transaction::{
        endpoint::EndpointOption,
        key::{TransactionKey, TransactionRole},
        transaction::Transaction,
        EndpointBuilder,
    },
    transport::{udp::UdpConnection, TransportLayer},
};
use std::{
    future::Future,
    net::{SocketAddr, UdpSocket},
    sync::Arc,
    time::Duration,
};
use tokio_util::sync::CancellationToken;

type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

/// One thread per task, so a task may block.
fn spawn(future: Box<dyn Future<Output = ()> + Send>) {
    std::thread::spawn(move || futures::executor::block_on(Box::into_pin(future)));
}

/// Blocking std socket; each task has its own thread.
struct StdSocket(UdpSocket);

#[async_trait::async_trait]
impl net::UdpSocket for StdSocket {
    async fn recv_from(&self, buf: &mut [u8]) -> rsipstack::Result<(usize, SocketAddr)> {
        Ok(self.0.recv_from(buf)?)
    }

    async fn send_to(&self, buf: &[u8], addr: SocketAddr) -> rsipstack::Result<usize> {
        Ok(self.0.send_to(buf, addr)?)
    }

    fn local_addr(&self) -> rsipstack::Result<SocketAddr> {
        Ok(self.0.local_addr()?)
    }
}

#[test]
fn transaction_runs_on_the_embassy_runtime() -> Result {
    platform::set_spawn_fn(spawn);
    let peer = UdpSocket::bind("127.0.0.1:0")?;
    peer.set_read_timeout(Some(Duration::from_secs(2)))?;
    let peer_addr = peer.local_addr()?;
    // Answers the retransmission, which only a running Timer E sends.
    let answer = std::thread::spawn(move || -> Result {
        let mut buf = [0; 8192];
        let mut last = None;
        for _ in 0..2 {
            let (n, from) = peer.recv_from(&mut buf)?;
            let SipMessage::Request(request) = SipMessage::try_from(&buf[..n])? else {
                return Err("expected a request".into());
            };
            assert_eq!(request.method, Method::Options);
            last = Some((request, from));
        }
        let (request, from) = last.unwrap();
        let ok = format!(
            "SIP/2.0 200 OK\r\n\
             Via: {}\r\n\
             From: {}\r\n\
             To: {};tag=peer\r\n\
             Call-ID: {}\r\n\
             CSeq: {}\r\n\
             Content-Length: 0\r\n\r\n",
            request.via_header()?.value(),
            request.from_header()?.value(),
            request.to_header()?.value(),
            request.call_id_header()?.value(),
            request.cseq_header()?.value(),
        );
        peer.send_to(ok.as_bytes(), from)?;
        Ok(())
    });
    let (done, finished) = std::sync::mpsc::channel();
    spawn(Box::new(async move {
        let _ = done.send(options_round_trip(peer_addr).await);
    }));
    finished.recv_timeout(Duration::from_secs(5))??;
    answer.join().unwrap()
}

async fn options_round_trip(peer_addr: SocketAddr) -> Result {
    let stop = CancellationToken::new();
    let transport = TransportLayer::new(stop.clone());
    let socket = Arc::new(StdSocket(UdpSocket::bind("127.0.0.1:0")?));
    transport.add_transport(UdpConnection::from_socket(socket, None, None).await?.into());
    let endpoint = Arc::new(
        EndpointBuilder::new()
            .with_transport_layer(transport)
            .with_cancel_token(stop.clone())
            .with_option(EndpointOption {
                t1: Duration::from_millis(50),
                ..Default::default()
            })
            .build(),
    );
    let serving = endpoint.clone();
    spawn(Box::new(async move {
        let _ = serving.serve().await;
    }));

    let options: Request = format!(
        "OPTIONS sip:peer@{} SIP/2.0\r\n\
         Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bK-embassy\r\n\
         From: <sip:local@example.com>;tag=local\r\n\
         To: <sip:peer@example.com>\r\n\
         Call-ID: embassy-runtime\r\n\
         CSeq: 1 OPTIONS\r\n\
         Max-Forwards: 70\r\n\
         Content-Length: 0\r\n\r\n",
        peer_addr
    )
    .as_str()
    .try_into()?;
    let key = TransactionKey::from_request(&options, TransactionRole::Client)?;
    let mut tx = Transaction::new_client(key, options, endpoint.inner.clone(), None);
    tx.send().await?;

    let Some(SipMessage::Response(response)) = tx.receive().await else {
        return Err("expected a response".into());
    };
    assert_eq!(response.status_code, StatusCode::OK);
    stop.cancel();
    Ok(())
}
