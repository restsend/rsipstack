//! Once a dialog has terminated (RFC 3261 §15: a BYE ends the dialog), the
//! state channel must not report it as anything else. A mid-dialog request
//! that the application answers after the peer's BYE must not produce a
//! `Confirmed` notification after `Terminated`.
use crate::dialog::{
    dialog::{Dialog, DialogState, DialogStateReceiver, TerminatedReason},
    dialog_layer::DialogLayer,
    invite_dialog::InviteDialog,
    server_dialog::ServerInviteDialog,
};
use crate::sip::{prelude::HeadersExt, Header, Method, Response, SipMessage, StatusCode};
use crate::transport::{udp::UdpConnection, TransportLayer};
use crate::EndpointBuilder;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::sync::mpsc::{unbounded_channel, UnboundedReceiver};
use tokio_util::sync::CancellationToken;

const CALL_ID: &str = "state-after-terminated-test";
const FROM_TAG: &str = "uac-tag";

/// A raw UAC peer.
struct Peer {
    socket: UdpSocket,
    uas: SocketAddr,
}

impl Peer {
    async fn send_request(&self, method: Method, cseq: u32, to_tag: Option<&str>) {
        self.send_request_with_headers(method, cseq, to_tag, "")
            .await;
    }

    async fn send_request_with_headers(
        &self,
        method: Method,
        cseq: u32,
        to_tag: Option<&str>,
        headers: &str,
    ) {
        let msg = self.request_with_headers(method, cseq, to_tag, headers);
        self.socket.send_to(msg.as_bytes(), self.uas).await.unwrap();
    }

    fn request_with_headers(
        &self,
        method: Method,
        cseq: u32,
        to_tag: Option<&str>,
        headers: &str,
    ) -> String {
        let addr = self.socket.local_addr().unwrap();
        let to = match to_tag {
            Some(tag) => format!("<sip:bob@{}>;tag={tag}", self.uas),
            None => format!("<sip:bob@{}>", self.uas),
        };
        let branch_method = if method == Method::Cancel {
            &Method::Invite
        } else {
            &method
        };
        format!(
            "{method} sip:bob@{uas} SIP/2.0\r\n\
             Via: SIP/2.0/UDP {addr};branch=z9hG4bK-{branch_method}-{cseq}\r\n\
             Max-Forwards: 70\r\n\
             From: <sip:alice@{addr}>;tag={FROM_TAG}\r\n\
             To: {to}\r\n\
             Call-ID: {CALL_ID}\r\n\
             CSeq: {cseq} {method}\r\n\
             Contact: <sip:alice@{addr}>\r\n\
             {headers}\
             Content-Length: 0\r\n\r\n",
            uas = self.uas,
        )
    }

    /// Wait for the final response to the request with `cseq`.
    async fn recv_final(&self, cseq: u32) -> Response {
        let mut buf = vec![0u8; 4096];
        loop {
            let (len, _) =
                tokio::time::timeout(Duration::from_secs(2), self.socket.recv_from(&mut buf))
                    .await
                    .expect("timeout waiting for a final response")
                    .unwrap();
            let text = std::str::from_utf8(&buf[..len]).unwrap();
            if let Ok(SipMessage::Response(resp)) = SipMessage::try_from(text) {
                let seq = resp.cseq_header().unwrap().seq().unwrap();
                if seq == cseq && resp.status_code.code() >= 200 {
                    return resp;
                }
            }
        }
    }
}

#[tokio::test]
async fn test_terminating_remote_bye_is_available_with_the_termination() -> crate::Result<()> {
    let token = CancellationToken::new();
    let _guard = token.clone().drop_guard();
    let (mut states, mut dialogs, peer) = setup(&token).await?;

    peer.send_request(Method::Invite, 1, None).await;
    let dialog = tokio::time::timeout(Duration::from_secs(2), dialogs.recv())
        .await
        .expect("timeout waiting for the server dialog")
        .unwrap();
    dialog.accept(None, None)?;
    let to_tag = peer
        .recv_final(1)
        .await
        .to_header()?
        .tag()?
        .unwrap()
        .value()
        .to_string();
    peer.send_request(Method::Ack, 1, Some(&to_tag)).await;
    while !matches!(next_state(&mut states).await, DialogState::Confirmed(..)) {}

    peer.send_request(Method::Info, 4, Some(&to_tag)).await;
    let DialogState::Info(_, _, handle) = next_state(&mut states).await else {
        panic!("expected the INFO to advance the remote CSeq");
    };
    handle.reply(StatusCode::OK).await?;
    assert_eq!(peer.recv_final(4).await.status_code, StatusCode::OK);

    peer.send_request_with_headers(Method::Bye, 3, Some(&to_tag), "X-Test-Context: stale\r\n")
        .await;
    peer.send_request_with_headers(
        Method::Bye,
        5,
        Some("unmatched"),
        "X-Test-Context: foreign\r\n",
    )
    .await;
    peer.send_request_with_headers(
        Method::Bye,
        6,
        Some(&to_tag),
        "X-Test-Context: accepted\r\n",
    )
    .await;
    loop {
        if matches!(next_state(&mut states).await, DialogState::Terminated(..)) {
            break;
        }
    }
    let (bye, source) = dialog
        .remote_termination_request()
        .expect("accepted BYE accompanies Terminated");
    assert_eq!(bye.cseq_header()?.seq()?, 6);
    assert!(bye
        .headers
        .iter()
        .any(|header| header.to_string() == "X-Test-Context: accepted"));
    assert_eq!(source.unwrap().get_socketaddr()?, peer.socket.local_addr()?);
    assert_eq!(peer.recv_final(6).await.status_code, StatusCode::OK);
    Ok(())
}

#[tokio::test]
async fn test_terminating_remote_cancel_is_available_with_the_termination() -> crate::Result<()> {
    check_terminating_remote_cancel(false).await
}

#[tokio::test]
async fn test_legacy_server_dialog_retains_terminating_remote_cancel() -> crate::Result<()> {
    check_terminating_remote_cancel(true).await
}

async fn check_terminating_remote_cancel(legacy_handler: bool) -> crate::Result<()> {
    let token = CancellationToken::new();
    let _guard = token.clone().drop_guard();
    let (mut states, mut dialogs, peer) = setup_with_invite_handler(&token, legacy_handler).await?;

    peer.send_request(Method::Invite, 1, None).await;
    let dialog = tokio::time::timeout(Duration::from_secs(2), dialogs.recv())
        .await
        .expect("timeout waiting for the server dialog")
        .unwrap();
    dialog.ringing(None, None)?;
    assert!(dialog.remote_termination_request().is_none());

    let reason = "Reason: SIP;cause=200;text=\"Call completed elsewhere\"";
    let cancel = peer.request_with_headers(Method::Cancel, 1, None, &format!("{reason}\r\n"));
    // Keep the INVITE transaction identifiers but use a different datagram
    // source so the test distinguishes the CANCEL's sender from the INVITE's.
    let cancel_sender = UdpSocket::bind("127.0.0.1:0").await?;
    cancel_sender.send_to(cancel.as_bytes(), peer.uas).await?;
    let terminated = loop {
        if let DialogState::Terminated(_, reason) = next_state(&mut states).await {
            break reason;
        }
    };
    assert!(matches!(terminated, TerminatedReason::UacCancel));
    let (cancel, source) = dialog
        .remote_termination_request()
        .expect("matched CANCEL accompanies Terminated");
    assert_eq!(cancel.method, Method::Cancel);
    assert_eq!(cancel.cseq_header()?.seq()?, 1);
    assert!(cancel
        .headers
        .iter()
        .any(|header| header.to_string() == reason));
    assert_eq!(
        source
            .expect("received CANCEL has a transport source")
            .get_socketaddr()?,
        cancel_sender.local_addr()?
    );
    Ok(())
}

#[tokio::test]
async fn test_local_bye_leaves_remote_termination_request_none() -> crate::Result<()> {
    let token = CancellationToken::new();
    let _guard = token.clone().drop_guard();
    let (mut states, mut dialogs, peer) = setup(&token).await?;

    peer.send_request(Method::Invite, 1, None).await;
    let dialog = tokio::time::timeout(Duration::from_secs(2), dialogs.recv())
        .await
        .expect("timeout waiting for the server dialog")
        .unwrap();
    dialog.accept(None, None)?;
    let to_tag = peer
        .recv_final(1)
        .await
        .to_header()?
        .tag()?
        .unwrap()
        .value()
        .to_string();
    peer.send_request(Method::Ack, 1, Some(&to_tag)).await;
    while !matches!(next_state(&mut states).await, DialogState::Confirmed(..)) {}

    let reply_task = tokio::spawn(async move {
        let mut buf = vec![0u8; 4096];
        loop {
            let (len, from) =
                tokio::time::timeout(Duration::from_secs(2), peer.socket.recv_from(&mut buf))
                    .await
                    .expect("timeout waiting for local BYE")
                    .unwrap();
            let text = std::str::from_utf8(&buf[..len]).unwrap();
            if let Ok(SipMessage::Request(req)) = SipMessage::try_from(text) {
                if req.method == Method::Bye {
                    let ok = format!(
                        "SIP/2.0 200 OK\r\n\
                         {}\r\n\
                         {}\r\n\
                         {}\r\n\
                         {}\r\n\
                         {}\r\n\
                         Content-Length: 0\r\n\r\n",
                        req.via_header().unwrap(),
                        req.from_header().unwrap(),
                        req.to_header().unwrap(),
                        req.call_id_header().unwrap(),
                        req.cseq_header().unwrap(),
                    );
                    peer.socket.send_to(ok.as_bytes(), from).await.unwrap();
                    return peer;
                }
            }
        }
    });

    dialog.bye().await?;
    let peer = reply_task.await.unwrap();
    while !matches!(next_state(&mut states).await, DialogState::Terminated(..)) {}
    assert!(dialog.remote_termination_request().is_none());

    // A late remote BYE after local termination must not overwrite it.
    peer.send_request(Method::Bye, 2, Some(&to_tag)).await;
    assert_eq!(peer.recv_final(2).await.status_code, StatusCode::OK);
    assert!(dialog.remote_termination_request().is_none());
    Ok(())
}

/// A UAS endpoint running the usual incoming-transaction loop.
async fn setup(
    token: &CancellationToken,
) -> crate::Result<(DialogStateReceiver, UnboundedReceiver<InviteDialog>, Peer)> {
    setup_with_invite_handler(token, false).await
}

async fn setup_with_invite_handler(
    token: &CancellationToken,
    legacy_handler: bool,
) -> crate::Result<(DialogStateReceiver, UnboundedReceiver<InviteDialog>, Peer)> {
    let transport_layer = TransportLayer::new(token.child_token());
    let udp = UdpConnection::create_connection(
        "127.0.0.1:0".parse().unwrap(),
        None,
        Some(token.child_token()),
    )
    .await?;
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

    let (state_sender, states) = unbounded_channel();
    let (dialog_sender, dialogs) = unbounded_channel();
    tokio::spawn(async move {
        while let Some(mut tx) = incoming.recv().await {
            let has_to_tag = tx.original.to_header().unwrap().tag().unwrap().is_some();
            let dialog = if has_to_tag {
                dialog_layer.match_dialog(&tx)
            } else if tx.original.method == Method::Invite {
                let dialog = dialog_layer
                    .get_or_create_server_invite(&tx, state_sender.clone(), None, None)
                    .expect("server dialog");
                dialog_sender.send(dialog.clone()).unwrap();
                Some(Dialog::Invite(dialog))
            } else {
                None
            };
            if let Some(mut dialog) = dialog {
                tokio::spawn(async move {
                    match &mut dialog {
                        Dialog::Invite(invite) if legacy_handler => {
                            let mut legacy =
                                ServerInviteDialog::from_inner(Arc::clone(&invite.inner));
                            let _ = legacy.handle(&mut tx).await;
                        }
                        _ => {
                            let _ = dialog.handle(&mut tx).await;
                        }
                    }
                });
            }
        }
    });

    let peer = Peer {
        socket: UdpSocket::bind("127.0.0.1:0").await?,
        uas,
    };
    Ok((states, dialogs, peer))
}

async fn next_state(rx: &mut DialogStateReceiver) -> DialogState {
    tokio::time::timeout(Duration::from_secs(2), rx.recv())
        .await
        .expect("timeout waiting for dialog state")
        .expect("state channel closed")
}

#[tokio::test]
async fn test_info_answered_after_peer_bye_is_not_notified_as_confirmed() -> crate::Result<()> {
    let token = CancellationToken::new();
    let (mut states, mut dialogs, peer) = setup(&token).await?;

    // Establish the call: INVITE, 200, ACK.
    peer.send_request(Method::Invite, 1, None).await;
    let dialog = tokio::time::timeout(Duration::from_secs(2), dialogs.recv())
        .await
        .expect("timeout waiting for the server dialog")
        .unwrap();
    dialog.accept(None, None)?;
    let ok = peer.recv_final(1).await;
    let to_tag = ok.to_header()?.tag()?.expect("To tag").value().to_string();
    peer.send_request(Method::Ack, 1, Some(&to_tag)).await;
    while !matches!(next_state(&mut states).await, DialogState::Confirmed(..)) {}

    // An INFO arrives; the application takes a moment to answer it.
    peer.send_request(Method::Info, 2, Some(&to_tag)).await;
    let info = loop {
        if let DialogState::Info(_, _, handle) = next_state(&mut states).await {
            break handle;
        }
    };

    // Meanwhile the peer hangs up.
    peer.send_request(Method::Bye, 3, Some(&to_tag)).await;
    assert_eq!(peer.recv_final(3).await.status_code, StatusCode::OK);
    assert!(
        matches!(next_state(&mut states).await, DialogState::Terminated(..)),
        "the peer's BYE must terminate the dialog"
    );

    // Now the application answers the INFO.
    info.reply(StatusCode::OK).await.ok();
    assert_eq!(peer.recv_final(2).await.status_code, StatusCode::OK);
    tokio::time::sleep(Duration::from_millis(200)).await;

    let mut after = Vec::new();
    while let Ok(state) = states.try_recv() {
        after.push(state.to_string());
    }
    assert!(
        after.is_empty(),
        "nothing may be notified after Terminated, got {after:?}"
    );
    assert!(dialog.state().is_terminated());

    token.cancel();
    Ok(())
}

async fn recv_request_method(peer: &Peer, expected: Method) -> crate::sip::Request {
    let mut buf = vec![0u8; 4096];
    loop {
        let (len, _) =
            tokio::time::timeout(Duration::from_secs(2), peer.socket.recv_from(&mut buf))
                .await
                .expect("timeout waiting for in-dialog request")
                .unwrap();
        let text = std::str::from_utf8(&buf[..len]).unwrap();
        if let Ok(SipMessage::Request(req)) = SipMessage::try_from(text) {
            if req.method == expected {
                return req;
            }
        }
    }
}

#[tokio::test]
async fn test_peer_bye_aborts_in_flight_refer_and_stops_retransmits() -> crate::Result<()> {
    let token = CancellationToken::new();
    let (mut states, mut dialogs, peer) = setup(&token).await?;

    // Establish the call: INVITE, 200, ACK.
    peer.send_request(Method::Invite, 1, None).await;
    let dialog = tokio::time::timeout(Duration::from_secs(2), dialogs.recv())
        .await
        .expect("timeout waiting for the server dialog")
        .unwrap();
    dialog.accept(None, None)?;
    let ok = peer.recv_final(1).await;
    let to_tag = ok.to_header()?.tag()?.expect("To tag").value().to_string();
    peer.send_request(Method::Ack, 1, Some(&to_tag)).await;
    while !matches!(next_state(&mut states).await, DialogState::Confirmed(..)) {}

    // Launch an in-dialog REFER whose peer never replies.
    let refer_dialog = dialog.clone();
    let refer_task = tokio::spawn(async move {
        refer_dialog
            .refer("<sip:carol@example.com>", None, None)
            .await
    });

    // Wait for the initial REFER on the wire, then leave it unanswered.
    let _refer_req = recv_request_method(&peer, Method::Refer).await;

    // Peer hangs up with BYE instead of replying to REFER.
    peer.send_request(Method::Bye, 2, Some(&to_tag)).await;
    assert_eq!(peer.recv_final(2).await.status_code, StatusCode::OK);
    assert!(
        matches!(next_state(&mut states).await, DialogState::Terminated(..)),
        "the peer's BYE must terminate the dialog"
    );

    // The in-flight REFER future must abort immediately (not wait 32s for 408).
    let refer_result = tokio::time::timeout(Duration::from_millis(500), refer_task)
        .await
        .expect("in-flight REFER must abort promptly on peer BYE")
        .unwrap()?;
    assert!(
        refer_result.is_none(),
        "aborted REFER should return Ok(None), got {refer_result:?}"
    );

    // Verify no Timer E REFER retransmissions leak after BYE 200 OK (past T1=500ms + 2*T1=1s).
    let mut buf = vec![0u8; 4096];
    let deadline = tokio::time::Instant::now() + Duration::from_millis(1200);
    while tokio::time::Instant::now() < deadline {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        match tokio::time::timeout(remaining, peer.socket.recv_from(&mut buf)).await {
            Ok(Ok((len, _))) => {
                let text = std::str::from_utf8(&buf[..len]).unwrap();
                if let Ok(SipMessage::Request(req)) = SipMessage::try_from(text) {
                    panic!(
                        "unexpected {} retransmission after BYE 200 OK: {text}",
                        req.method
                    );
                }
            }
            Ok(Err(e)) => return Err(e.into()),
            Err(_) => break,
        }
    }

    token.cancel();
    Ok(())
}

#[tokio::test]
async fn test_peer_bye_aborts_in_flight_reinvite_and_stops_retransmits() -> crate::Result<()> {
    let token = CancellationToken::new();
    let (mut states, mut dialogs, peer) = setup(&token).await?;

    peer.send_request(Method::Invite, 1, None).await;
    let dialog = tokio::time::timeout(Duration::from_secs(2), dialogs.recv())
        .await
        .expect("timeout waiting for the server dialog")
        .unwrap();
    dialog.accept(None, None)?;
    let ok = peer.recv_final(1).await;
    let to_tag = ok.to_header()?.tag()?.expect("To tag").value().to_string();
    peer.send_request(Method::Ack, 1, Some(&to_tag)).await;
    while !matches!(next_state(&mut states).await, DialogState::Confirmed(..)) {}

    let reinvite_dialog = dialog.clone();
    let reinvite_task = tokio::spawn(async move { reinvite_dialog.reinvite(None, None).await });

    let reinvite = recv_request_method(&peer, Method::Invite).await;

    peer.send_request(Method::Bye, 2, Some(&to_tag)).await;
    assert_eq!(peer.recv_final(2).await.status_code, StatusCode::OK);
    assert!(matches!(
        next_state(&mut states).await,
        DialogState::Terminated(..)
    ));

    let reinvite_result = tokio::time::timeout(Duration::from_millis(500), reinvite_task)
        .await
        .expect("in-flight re-INVITE must abort promptly on peer BYE")
        .unwrap()?;
    assert!(
        reinvite_result.is_none(),
        "aborted re-INVITE should return Ok(None), got {reinvite_result:?}"
    );

    let mut buf = vec![0u8; 4096];
    let deadline = tokio::time::Instant::now() + Duration::from_millis(1200);
    while tokio::time::Instant::now() < deadline {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        match tokio::time::timeout(remaining, peer.socket.recv_from(&mut buf)).await {
            Ok(Ok((len, _))) => {
                let text = std::str::from_utf8(&buf[..len]).unwrap();
                if let Ok(SipMessage::Request(req)) = SipMessage::try_from(text) {
                    panic!(
                        "unexpected {} retransmission after BYE 200 OK: {text}",
                        req.method
                    );
                }
            }
            Ok(Err(e)) => return Err(e.into()),
            Err(_) => break,
        }
    }

    // The peer owes the re-INVITE a final response, and we owe that one an ACK.
    let mut refusal = String::from("SIP/2.0 487 Request Terminated\r\n");
    for header in reinvite.headers.iter().filter(|header| {
        matches!(
            header,
            Header::Via(_) | Header::From(_) | Header::To(_) | Header::CallId(_) | Header::CSeq(_)
        )
    }) {
        refusal.push_str(&format!("{header}\r\n"));
    }
    refusal.push_str("Content-Length: 0\r\n\r\n");
    peer.socket.send_to(refusal.as_bytes(), peer.uas).await?;
    let ack = recv_request_method(&peer, Method::Ack).await;
    assert_eq!(
        ack.cseq_header()?.seq()?,
        reinvite.cseq_header()?.seq()?,
        "the late 487 must be acknowledged"
    );

    token.cancel();
    Ok(())
}
