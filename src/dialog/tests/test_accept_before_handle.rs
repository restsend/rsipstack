//! An application may answer an INVITE (`accept()`) before it starts
//! `handle()` on the transaction. Once the 2xx is queued the UAS waits for
//! the ACK (RFC 3261 §13.3.1.4): `handle()` must not move the dialog from
//! `WaitAck` back to `Calling`.
#![allow(deprecated)]
use crate::dialog::{
    dialog::{Dialog, DialogState, DialogStateReceiver},
    dialog_layer::DialogLayer,
    invite_dialog::InviteDialog,
    server_dialog::ServerInviteDialog,
};
use crate::sip::{prelude::HeadersExt, Method, SipMessage};
use crate::transaction::transaction::Transaction;
use crate::transport::{udp::UdpConnection, TransportLayer};
use crate::EndpointBuilder;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::sync::mpsc::unbounded_channel;
use tokio_util::sync::CancellationToken;

const CALL_ID: &str = "accept-before-handle-test";

/// A new server INVITE dialog and its transaction, with `handle()` not yet
/// started, plus the raw UAC socket that sent the INVITE.
pub(super) async fn incoming_invite(
    token: &CancellationToken,
) -> crate::Result<(InviteDialog, Transaction, DialogStateReceiver, UdpSocket)> {
    incoming_with_socket(token, None).await
}

async fn incoming_with_socket(
    token: &CancellationToken,
    socket: Option<Arc<dyn crate::platform::net::UdpSocket>>,
) -> crate::Result<(InviteDialog, Transaction, DialogStateReceiver, UdpSocket)> {
    let transport_layer = TransportLayer::new(token.child_token());
    let udp = if let Some(socket) = socket {
        UdpConnection::from_socket(socket, None, Some(token.child_token())).await?
    } else {
        UdpConnection::create_connection(
            "127.0.0.1:0".parse().unwrap(),
            None,
            Some(token.child_token()),
        )
        .await?
    };
    let uas: SocketAddr = udp.get_addr().get_socketaddr()?;
    transport_layer.add_transport(udp.into());
    let endpoint = EndpointBuilder::new()
        .with_user_agent("rsipstack-test")
        .with_transport_layer(transport_layer)
        .with_cancel_token(token.child_token())
        .build();
    let dialog_layer = Arc::new(DialogLayer::new(endpoint.inner.clone()));
    let mut incoming = endpoint.incoming_transactions()?;
    let endpoint_inner = endpoint.inner.clone();
    tokio::spawn(async move {
        let _ = endpoint_inner.serve().await;
    });

    let peer = UdpSocket::bind("127.0.0.1:0").await?;
    let addr = peer.local_addr()?;
    let invite = format!(
        "INVITE sip:bob@{uas} SIP/2.0\r\n\
         Via: SIP/2.0/UDP {addr};branch=z9hG4bK-invite\r\n\
         Max-Forwards: 70\r\n\
         From: <sip:alice@{addr}>;tag=uac-tag\r\n\
         To: <sip:bob@{uas}>\r\n\
         Call-ID: {CALL_ID}\r\n\
         CSeq: 1 INVITE\r\n\
         Contact: <sip:alice@{addr}>\r\n\
         Content-Length: 0\r\n\r\n"
    );
    peer.send_to(invite.as_bytes(), uas).await?;

    let tx = tokio::time::timeout(Duration::from_secs(2), incoming.recv())
        .await
        .expect("timeout waiting for the INVITE")
        .unwrap();
    let (state_sender, states) = unbounded_channel();
    let dialog = dialog_layer.get_or_create_server_invite(&tx, state_sender, None, None)?;
    Ok((dialog, tx, states, peer))
}

/// Whether the UAC receives the 2xx to its INVITE within `wait`.
async fn receives_invite_2xx(peer: &UdpSocket, wait: Duration) -> bool {
    let mut buf = vec![0u8; 4096];
    let deadline = tokio::time::Instant::now() + wait;
    while let Ok(Ok((len, _))) = tokio::time::timeout_at(deadline, peer.recv_from(&mut buf)).await {
        let Ok(SipMessage::Response(resp)) =
            SipMessage::try_from(std::str::from_utf8(&buf[..len]).unwrap())
        else {
            continue;
        };
        if resp.status_code.code() == 200
            && resp.cseq_header().unwrap().method().unwrap() == Method::Invite
        {
            return true;
        }
    }
    false
}

/// Every state notified so far, without waiting.
fn drain(states: &mut DialogStateReceiver) -> Vec<DialogState> {
    let mut out = Vec::new();
    while let Ok(state) = states.try_recv() {
        out.push(state);
    }
    out
}

fn assert_never_back_to_calling(states: &[DialogState]) {
    let after_wait_ack = states
        .iter()
        .skip_while(|s| !matches!(s, DialogState::WaitAck(..)));
    for state in after_wait_ack {
        assert!(
            !matches!(state, DialogState::Calling(_)),
            "dialog went back to Calling after WaitAck: {states:?}"
        );
    }
}

#[tokio::test]
async fn test_invite_dialog_accept_before_handle_stays_wait_ack() -> crate::Result<()> {
    let token = CancellationToken::new();
    let (dialog, mut tx, mut states, peer) = incoming_invite(&token).await?;

    dialog.accept(None, None)?;
    let mut handler = dialog.clone();
    tokio::spawn(async move {
        let _ = handler.handle(&mut tx).await;
    });

    assert!(
        receives_invite_2xx(&peer, Duration::from_secs(1)).await,
        "handle() must send the queued 2xx"
    );
    assert!(
        matches!(dialog.state(), DialogState::WaitAck(..)),
        "dialog must wait for the ACK, got {}",
        dialog.state()
    );
    assert_never_back_to_calling(&drain(&mut states));

    token.cancel();
    Ok(())
}

#[tokio::test]
async fn test_server_invite_dialog_accept_before_handle_stays_wait_ack() -> crate::Result<()> {
    let token = CancellationToken::new();
    let (dialog, mut tx, mut states, peer) = incoming_invite(&token).await?;
    let server = ServerInviteDialog::try_from(&Dialog::Invite(dialog))?;

    server.accept(None, None)?;
    let mut handler = server.clone();
    tokio::spawn(async move {
        let _ = handler.handle(&mut tx).await;
    });

    assert!(
        receives_invite_2xx(&peer, Duration::from_secs(1)).await,
        "handle() must send the queued 2xx"
    );
    assert!(
        matches!(server.state(), DialogState::WaitAck(..)),
        "dialog must wait for the ACK, got {}",
        server.state()
    );
    assert!(
        server.inner.waiting_ack(),
        "waiting_ack() must hold until the ACK arrives"
    );
    assert_never_back_to_calling(&drain(&mut states));

    token.cancel();
    Ok(())
}

#[tokio::test]
async fn lifecycle_uas_accept_is_not_reported_when_only_queued() -> crate::Result<()> {
    use super::super::lifecycle::{dialog_lifecycle_channel, DialogLifecycleKind};
    let token = CancellationToken::new();
    let (dialog, mut tx, _, peer) = incoming_invite(&token).await?;
    let (sender, mut facts) = dialog_lifecycle_channel();
    dialog.inner.lifecycle.lock().sender = Some(sender);
    dialog.accept(None, None)?;
    assert!(facts.try_recv().is_err(), "queuing 200 is not sending it");
    let mut handler = dialog.clone();
    let task = tokio::spawn(async move { handler.handle(&mut tx).await });
    assert!(receives_invite_2xx(&peer, Duration::from_secs(1)).await);
    let event = tokio::time::timeout(Duration::from_secs(1), facts.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(
        event.kind,
        DialogLifecycleKind::InviteAccepted { .. }
    ));
    assert!(matches!(dialog.state(), DialogState::WaitAck(..)));
    assert_eq!(event.sequence, 1);
    token.cancel();
    task.abort();
    Ok(())
}

#[tokio::test]
async fn lifecycle_uas_failed_send_does_not_report_answer() -> crate::Result<()> {
    use super::super::lifecycle::dialog_lifecycle_channel;
    let token = CancellationToken::new();
    let (dialog, mut tx, _, _) = incoming_invite(&token).await?;
    let (sender, mut facts) = dialog_lifecycle_channel();
    dialog.inner.lifecycle.lock().sender = Some(sender);
    tx.connection = None;
    let response = dialog
        .inner
        .make_response(&tx.original, crate::sip::StatusCode::OK, None, None);
    assert!(tx.respond(response).await.is_err());
    assert!(facts.try_recv().is_err());
    token.cancel();
    Ok(())
}

#[tokio::test]
async fn lifecycle_local_rejection_has_no_answer_fact() -> crate::Result<()> {
    use super::super::lifecycle::{dialog_lifecycle_channel, DialogLifecycleKind as K};
    let token = CancellationToken::new();
    let (dialog, _tx, _, _peer) = incoming_invite(&token).await?;
    let (sender, mut events) = dialog_lifecycle_channel();
    dialog.inner.lifecycle.lock().sender = Some(sender);
    dialog.reject(None, None)?;
    assert!(matches!(
        events.try_recv().unwrap().kind,
        K::LocalTerminationRequested
    ));
    assert!(matches!(
        events.try_recv().unwrap().kind,
        K::DialogTerminated { .. }
    ));
    assert!(events.try_recv().is_err());
    dialog.reject(None, None)?;
    assert!(events.try_recv().is_err());
    token.cancel();
    Ok(())
}

struct DelayedSendCompletion {
    socket: UdpSocket,
    sent: CancellationToken,
    release: CancellationToken,
}

#[async_trait::async_trait]
impl crate::platform::net::UdpSocket for DelayedSendCompletion {
    async fn recv_from(&self, buf: &mut [u8]) -> crate::Result<(usize, SocketAddr)> {
        Ok(self.socket.recv_from(buf).await?)
    }
    async fn send_to(&self, buf: &[u8], addr: SocketAddr) -> crate::Result<usize> {
        let len = self.socket.send_to(buf, addr).await?;
        if matches!(SipMessage::try_from(buf), Ok(SipMessage::Response(r))
            if r.status_code == crate::sip::StatusCode::OK && r.cseq_header()?.method()? == Method::Invite)
        {
            self.sent.cancel();
            self.release.cancelled().await;
        }
        Ok(len)
    }
    fn local_addr(&self) -> crate::Result<SocketAddr> {
        Ok(self.socket.local_addr()?)
    }
}

#[tokio::test]
async fn lifecycle_uas_send_completion_after_bye_still_reports_answer() -> crate::Result<()> {
    use crate::dialog::lifecycle::{dialog_lifecycle_channel, DialogLifecycleKind as K};
    use crate::sip::{Request, StatusCode};
    use crate::transaction::key::{TransactionKey, TransactionRole};
    let stop = CancellationToken::new();
    let socket = Arc::new(DelayedSendCompletion {
        socket: UdpSocket::bind("127.0.0.1:0").await?,
        sent: CancellationToken::new(),
        release: CancellationToken::new(),
    });
    let (dialog, mut tx, _states, peer) = incoming_with_socket(&stop, Some(socket.clone())).await?;
    let connection = tx.connection.clone();
    let (sender, mut events) = dialog_lifecycle_channel();
    dialog.inner.lifecycle.lock().sender = Some(sender);
    dialog.accept(None, None)?;
    let mut handler = dialog.clone();
    let task = tokio::spawn(async move { handler.handle(&mut tx).await });
    assert!(receives_invite_2xx(&peer, Duration::from_secs(1)).await);
    tokio::time::timeout(Duration::from_secs(1), socket.sent.cancelled())
        .await
        .unwrap();
    let id = dialog.id();
    let bye = Request::try_from(format!("BYE sip:bob@{} SIP/2.0\r\nVia: SIP/2.0/UDP {};branch=z9hG4bK-bye\r\nFrom: <sip:alice@example.com>;tag={}\r\nTo: <sip:bob@example.com>;tag={}\r\nCall-ID: {}\r\nCSeq: 2 BYE\r\nContent-Length: 0\r\n\r\n",
        socket.socket.local_addr()?, peer.local_addr()?, id.remote_tag, id.local_tag, id.call_id).as_str())?;
    let mut tx = Transaction::new_server(
        TransactionKey::from_request(&bye, TransactionRole::Server)?,
        bye,
        dialog.inner.endpoint_inner.clone(),
        connection,
    );
    dialog.clone().handle(&mut tx).await?;
    let mut bytes = [0; 4096];
    let (len, _) = tokio::time::timeout(Duration::from_secs(1), peer.recv_from(&mut bytes))
        .await
        .unwrap()?;
    let SipMessage::Response(response) = SipMessage::try_from(&bytes[..len])? else {
        panic!("expected BYE response")
    };
    assert_eq!(response.status_code, StatusCode::OK);
    assert_eq!(response.cseq_header()?.method()?, Method::Bye);
    assert!(matches!(
        events.try_recv().unwrap().kind,
        K::RemoteByeReceived
    ));
    assert!(matches!(
        events.try_recv().unwrap().kind,
        K::DialogTerminated { .. }
    ));
    socket.release.cancel();
    let fact = tokio::time::timeout(Duration::from_secs(1), events.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(fact.kind, K::InviteAccepted { .. }));
    assert_eq!(fact.sequence, 3);
    assert!(dialog.state().is_terminated());
    stop.cancel();
    task.abort();
    Ok(())
}

/// Pause accept() exactly when the 200 wakes its transaction. While the
/// sender is parked, the transaction writes the 200 and the peer sends ACK.
struct HoldAtEnqueue {
    dialog: InviteDialog,
    queued: std::sync::Mutex<Option<tokio::sync::oneshot::Sender<bool>>>,
    ack_sent: std::sync::Mutex<std::sync::mpsc::Receiver<()>>,
}

impl std::task::Wake for HoldAtEnqueue {
    fn wake(self: Arc<Self>) {
        let queued = self.queued.lock().unwrap().take().unwrap();
        // A reader at the enqueue boundary must either block on the state
        // lock or already see WaitAck. Record this before letting the TU run.
        let serialized = self
            .dialog
            .inner
            .state
            .try_lock()
            .is_none_or(|s| s.waiting_ack());
        queued.send(serialized).unwrap();
        self.ack_sent
            .lock()
            .unwrap()
            .recv_timeout(Duration::from_secs(3))
            .unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn waitack_fast_ack_at_200_enqueue_keeps_sdp() -> crate::Result<()> {
    use crate::sip::{Header, Response, StatusCode};
    use crate::transaction::transaction::TransactionEvent;
    use std::future::Future;
    use std::task::{Context, Waker};

    const ANSWER: &[u8] = b"v=0\r\no=uac 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 4000 RTP/AVP 0\r\n";
    let token = CancellationToken::new();
    let (dialog, mut tx, mut states, peer) = incoming_invite(&token).await?;
    dialog.ringing(None, None)?;
    let TransactionEvent::Respond(ringing) = tx.tu_receiver.try_recv().unwrap() else {
        panic!("expected 180");
    };
    tx.respond(ringing).await?;
    assert!(matches!(states.try_recv(), Ok(DialogState::Early(..))));

    let (queued, at_enqueue) = tokio::sync::oneshot::channel();
    let (sent, ack_sent) = std::sync::mpsc::sync_channel(1);
    let invite = tx.original.clone();
    let endpoint = tx.endpoint_inner.clone();
    let mut handler = dialog.clone();
    let mut handling = std::pin::pin!(handler.handle(&mut tx));
    let waker = Waker::from(Arc::new(HoldAtEnqueue {
        dialog: dialog.clone(),
        queued: std::sync::Mutex::new(Some(queued)),
        ack_sent: std::sync::Mutex::new(ack_sent),
    }));
    assert!(handling
        .as_mut()
        .poll(&mut Context::from_waker(&waker))
        .is_pending());
    let accepting = dialog.clone();
    let accept =
        tokio::task::spawn_blocking(move || accepting.accept(None, Some(b"offer".to_vec())));
    let serialized = tokio::time::timeout(Duration::from_secs(3), at_enqueue)
        .await
        .unwrap()
        .unwrap();
    let peer_task = tokio::spawn(async move {
        let mut buf = [0; 4096];
        loop {
            let (n, from) = tokio::time::timeout(Duration::from_secs(2), peer.recv_from(&mut buf))
                .await
                .unwrap()?;
            let response = Response::try_from(std::str::from_utf8(&buf[..n]).unwrap())?;
            if response.status_code == StatusCode::OK {
                let mut ack = endpoint.make_ack(&invite, &response)?;
                ack.body = ANSWER.to_vec();
                ack.headers
                    .unique_push(Header::ContentType("application/sdp".into()));
                ack.headers
                    .unique_push(Header::ContentLength((ANSWER.len() as u32).into()));
                peer.send_to(&ack.to_bytes(), from).await?;
                sent.send(()).unwrap();
                return Ok::<(), crate::Error>(());
            }
        }
    });
    tokio::time::timeout(Duration::from_secs(5), async {
        handling.await?;
        peer_task.await.unwrap()?;
        accept.await.unwrap()
    })
    .await
    .expect("the initial handler accepts the peer's immediate ACK")?;
    assert!(
        serialized,
        "the 200 was visible while the dialog was still Early"
    );
    assert!(states.try_recv().unwrap().waiting_ack());
    assert!(states.try_recv().unwrap().is_confirmed());
    assert!(states.try_recv().is_err());
    assert_eq!(dialog.last_remote_ack().unwrap().body, ANSWER);
    token.cancel();
    Ok(())
}
