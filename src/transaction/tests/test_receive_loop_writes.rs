use crate::platform::mpsc;
use crate::sip::{Method, SipMessage, StatusCode};
use crate::transaction::endpoint::TransportEventInspector;
use crate::transport::{
    channel::ChannelConnection,
    SipAddr, SipConnection,
    TransportEvent::{self, Incoming},
};
use crate::{EndpointBuilder, Result};
use async_trait::async_trait;
use std::net::{Ipv4Addr, SocketAddr};

/// Sends each INFO back by itself, on the connection that brought it.
struct InfoEcho;

#[async_trait]
impl TransportEventInspector for InfoEcho {
    async fn handle(&self, event: TransportEvent) -> Option<TransportEvent> {
        match event {
            Incoming(SipMessage::Request(req), conn, _) if req.method == Method::Info => {
                conn.send(req.into(), None).await.ok();
                None
            }
            event => Some(event),
        }
    }
}

#[tokio::test]
async fn test_full_connection_does_not_delay_another() -> Result<()> {
    let endpoint = EndpointBuilder::new()
        .with_transport_inspector(Box::new(InfoEcho))
        .build();
    let mut incoming = endpoint.incoming_transactions()?;
    let events = &endpoint.inner.transport_layer.inner.transport_tx;
    let mut serving = core::pin::pin!(endpoint.inner.serve());

    let addr = SipAddr::from(SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 5060));
    let other = SipAddr::from(SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 5070));
    let [invite, options, info] = [
        (Method::Invite, &addr),
        (Method::Options, &other),
        (Method::Info, &addr),
    ]
    .map(|(method, from)| {
        SipMessage::try_from(format!(
            "{method} sip:bob@localhost SIP/2.0\r\n\
             Via: SIP/2.0/TCP {};branch=z9hG4bK-{method}\r\n\
             From: <sip:alice@localhost>;tag=a\r\n\
             To: <sip:bob@localhost>\r\n\
             Call-ID: {method}@localhost\r\n\
             CSeq: 1 {method}\r\n\
             Content-Length: 0\r\n\r\n",
            from.addr
        ))
        .expect("valid request")
    });

    let (out, mut answers) = mpsc::channel(1);
    let conn: SipConnection = ChannelConnection::create_connection_bounded(
        mpsc::unbounded_channel().1,
        out,
        addr.clone(),
        None,
    )
    .await?
    .into();
    events.send(Incoming(invite.clone(), conn.clone(), addr.clone()))?;
    assert!(futures::poll!(&mut serving).is_pending());
    let mut tx = incoming.try_recv().expect("incoming INVITE");
    tx.reply(StatusCode::BusyHere).await?;
    drop(tx);

    // The first 486 fills the channel. Both repeats must wait for room.
    assert_eq!(answers.capacity(), 0);
    events.send(Incoming(invite.clone(), conn.clone(), addr.clone()))?;
    events.send(Incoming(invite, conn.clone(), addr.clone()))?;
    assert!(futures::poll!(&mut serving).is_pending());

    let (out, _replies) = mpsc::unbounded_channel();
    let peer =
        ChannelConnection::create_connection(mpsc::unbounded_channel().1, out, other.clone(), None)
            .await?;
    events.send(Incoming(options, peer.into(), other))?;
    assert!(futures::poll!(&mut serving).is_pending());
    let tx = incoming
        .try_recv()
        .expect("OPTIONS blocked by the repeated INVITE");
    assert_eq!(tx.original.method, Method::Options);

    // The inspector now waits behind both repeats. They must go on meanwhile.
    events.send(Incoming(info, conn, addr))?;
    assert!(futures::poll!(&mut serving).is_pending());
    let first = answers.try_recv().expect("original answer");
    assert!(futures::poll!(&mut serving).is_pending());
    let repeated = answers.try_recv().expect("repeated answer");
    assert!(matches!(
        (first, repeated),
        (Incoming(SipMessage::Response(a), _, _), Incoming(SipMessage::Response(b), _, _))
            if a.status_code == StatusCode::BusyHere && a == b
    ));

    // Only the writes that still wait hold the connection.
    assert!(!answers.is_closed());
    endpoint.shutdown();
    serving.await?;
    assert!(
        answers.is_closed(),
        "a waiting write kept the connection open"
    );
    Ok(())
}
