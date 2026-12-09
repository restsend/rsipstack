//! With both backends compiled in, `set_spawn_fn` moves the stack onto the
//! embassy runtime: transactions and dialogs complete with no tokio runtime
//! present.
//!
//! `set_spawn_fn` moves the whole test binary onto embassy for good, so keep
//! tests that need the tokio runtime out of this file.
#![cfg(all(feature = "platform-tokio", feature = "platform-embassy"))]

use rsipstack::{
    dialog::{dialog_layer::DialogLayer, invitation::InviteOption},
    platform::{self, net},
    sip::{HeadersExt, Method, Request, SipMessage, StatusCode},
    transaction::{
        endpoint::{Endpoint, EndpointOption},
        key::{TransactionKey, TransactionRole},
        transaction::Transaction,
        EndpointBuilder,
    },
    transport::{udp::UdpConnection, SipAddr, TransportLayer},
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

fn peer() -> Result<(UdpSocket, SocketAddr)> {
    let peer = UdpSocket::bind("127.0.0.1:0")?;
    peer.set_read_timeout(Some(Duration::from_secs(2)))?;
    let addr = peer.local_addr()?;
    Ok((peer, addr))
}

fn recv(peer: &UdpSocket) -> Result<(Request, SocketAddr)> {
    let mut buf = [0; 8192];
    let (n, from) = peer.recv_from(&mut buf)?;
    let SipMessage::Request(request) = SipMessage::try_from(&buf[..n])? else {
        return Err("expected a request".into());
    };
    Ok((request, from))
}

fn send_ok(peer: &UdpSocket, request: &Request, to: SocketAddr) -> Result {
    let ok = format!(
        "SIP/2.0 200 OK\r\n\
         Via: {}\r\n\
         From: {}\r\n\
         To: {};tag=peer\r\n\
         Call-ID: {}\r\n\
         CSeq: {}\r\n\
         Contact: <sip:peer@{}>\r\n\
         Content-Length: 0\r\n\r\n",
        request.via_header()?.value(),
        request.from_header()?.value(),
        request.to_header()?.value(),
        request.call_id_header()?.value(),
        request.cseq_header()?.value(),
        peer.local_addr()?,
    );
    peer.send_to(ok.as_bytes(), to)?;
    Ok(())
}

/// Runs `test` as a task on the embassy runtime and waits for its result.
fn on_embassy<F>(test: F) -> Result
where
    F: Future<Output = Result> + Send + 'static,
{
    platform::set_spawn_fn(spawn);
    let (done, finished) = std::sync::mpsc::channel();
    spawn(Box::new(async move {
        let _ = done.send(test.await);
    }));
    finished.recv_timeout(Duration::from_secs(5))?
}

async fn endpoint(stop: &CancellationToken) -> Result<Arc<Endpoint>> {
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
    Ok(endpoint)
}

#[test]
fn transaction_runs_on_the_embassy_runtime() -> Result {
    let (peer, peer_addr) = peer()?;
    // Answers the retransmission, which only a running Timer E sends.
    let answer = std::thread::spawn(move || -> Result {
        let mut last = None;
        for _ in 0..2 {
            let (request, from) = recv(&peer)?;
            assert_eq!(request.method, Method::Options);
            last = Some((request, from));
        }
        let (request, from) = last.unwrap();
        send_ok(&peer, &request, from)
    });
    on_embassy(options_round_trip(peer_addr))?;
    answer.join().unwrap()
}

async fn options_round_trip(peer_addr: SocketAddr) -> Result {
    let stop = CancellationToken::new();
    let endpoint = endpoint(&stop).await?;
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

#[test]
fn invite_runs_on_the_embassy_runtime() -> Result {
    let (peer, peer_addr) = peer()?;
    let answer = std::thread::spawn(move || -> Result {
        let (invite, from) = recv(&peer)?;
        assert_eq!(invite.method, Method::Invite);
        send_ok(&peer, &invite, from)?;
        let (ack, _) = recv(&peer)?;
        assert_eq!(ack.method, Method::Ack);
        Ok(())
    });
    on_embassy(invite(peer_addr))?;
    answer.join().unwrap()
}

async fn invite(peer_addr: SocketAddr) -> Result {
    let stop = CancellationToken::new();
    let layer = Arc::new(DialogLayer::new(endpoint(&stop).await?.inner.clone()));
    let options = || -> Result<InviteOption> {
        Ok(InviteOption {
            caller: "sip:alice@example.com".try_into()?,
            callee: format!("sip:bob@{peer_addr}").as_str().try_into()?,
            contact: "sip:alice@127.0.0.1".try_into()?,
            destination: Some(SipAddr::from(peer_addr)),
            ..Default::default()
        })
    };
    let (states, _) = platform::mpsc::unbounded_channel();
    assert!(layer.do_invite_async(options()?, states.clone()).is_err());

    let (_dialog, invite) = layer.do_invite_future(options()?, states)?;
    let (_, response) = invite.await?;
    assert_eq!(response.map(|r| r.status_code), Some(StatusCode::OK));
    stop.cancel();
    Ok(())
}
