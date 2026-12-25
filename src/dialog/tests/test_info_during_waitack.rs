//! A UAS dialog is ESTABLISHED when its 2xx goes out (RFC 3261 Section 12);
//! the ACK only completes the INVITE transaction. While the dialog sits in
//! WaitAck — because the ACK was lost on UDP or is simply late — in-dialog
//! requests from the peer must be served exactly as in the Confirmed state.
//! Historically only BYE got that courtesy: INFO (DTMF!), OPTIONS, UPDATE and
//! friends were silently ignored with no response at all, so the peer's
//! Timer F burned 32 seconds and the dialog could never carry mid-call
//! signaling.
//!
//! Regression scenario (rustpbx rolling-handover finding, 2026-12-03): the
//! takeover race eats the caller's 2xx-ACK; every later DTMF INFO then
//! blackholes.
use crate::dialog::{
    dialog::{DialogState, DialogStateReceiver},
    dialog_layer::DialogLayer,
    invite_dialog::InviteDialog,
};
use crate::sip::{prelude::HeadersExt, Method, Response, SipMessage};
use crate::transport::{udp::UdpConnection, TransportLayer};
use crate::EndpointBuilder;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::sync::mpsc::unbounded_channel;
use tokio_util::sync::CancellationToken;

const CALL_ID: &str = "info-waitack-test";
const FROM_TAG: &str = "uac-tag";
const OFFER: &str = "v=0\r\no=uas 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 4000 RTP/AVP 0\r\n";
const ANSWER: &str = "v=0\r\no=uas 2 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 4002 RTP/AVP 0\r\n";
const DTMF_BODY: &str = "Signal=5\r\nDuration=100\r\n";

/// A raw UAC that controls every byte: in particular it can withhold the
/// ACK for the 2xx so the UAS dialog parks in WaitAck.
struct Peer {
    socket: UdpSocket,
    uas: SocketAddr,
}

impl Peer {
    fn addr(&self) -> SocketAddr {
        self.socket.local_addr().unwrap()
    }

    async fn send_request(
        &self,
        method: Method,
        cseq: u32,
        branch: &str,
        to_tag: Option<&str>,
        content_type: Option<&str>,
        body: Option<&str>,
    ) {
        let to = match to_tag {
            Some(tag) => format!("<sip:bob@{}>;tag={tag}", self.uas),
            None => format!("<sip:bob@{}>", self.uas),
        };
        let (ct_header, body) = match (content_type, body) {
            (Some(ct), Some(body)) => (format!("Content-Type: {ct}\r\n"), body),
            _ => (String::new(), ""),
        };
        let msg = format!(
            "{method} sip:bob@{uas} SIP/2.0\r\n\
             Via: SIP/2.0/UDP {addr};branch={branch}\r\n\
             Max-Forwards: 70\r\n\
             From: <sip:alice@{addr}>;tag={FROM_TAG}\r\n\
             To: {to}\r\n\
             Call-ID: {CALL_ID}\r\n\
             CSeq: {cseq} {method}\r\n\
             Contact: <sip:alice@{addr}>\r\n\
             {ct_header}\
             Content-Length: {len}\r\n\r\n{body}",
            uas = self.uas,
            addr = self.addr(),
            len = body.len(),
        );
        self.socket.send_to(msg.as_bytes(), self.uas).await.unwrap();
    }

    /// Wait for a 2xx response to the request with `cseq`/`method`, skipping
    /// provisional responses (e.g. 100 Trying) and anything else.
    async fn recv_response(&self, cseq: u32, method: &str) -> Response {
        let mut buf = vec![0u8; 4096];
        loop {
            let (len, _) =
                tokio::time::timeout(Duration::from_secs(2), self.socket.recv_from(&mut buf))
                    .await
                    .expect("timeout waiting for response")
                    .unwrap();
            if let Ok(SipMessage::Response(resp)) =
                SipMessage::try_from(std::str::from_utf8(&buf[..len]).unwrap())
            {
                let seq = resp.cseq_header().unwrap().seq().unwrap();
                let resp_method = resp.cseq_header().unwrap().method().unwrap();
                if seq == cseq
                    && resp_method.to_string() == method
                    && resp.status_code.code() / 100 == 2
                {
                    return resp;
                }
            }
        }
    }

    /// Wait for the final response, of any class, to `cseq`/`method`.
    async fn recv_final(&self, cseq: u32, method: Method) -> Response {
        let mut buf = vec![0u8; 4096];
        loop {
            let (len, _) =
                tokio::time::timeout(Duration::from_secs(2), self.socket.recv_from(&mut buf))
                    .await
                    .expect("timeout waiting for a final response")
                    .unwrap();
            if let Ok(SipMessage::Response(resp)) =
                SipMessage::try_from(std::str::from_utf8(&buf[..len]).unwrap())
            {
                let cseq_header = resp.cseq_header().unwrap();
                if cseq_header.seq().unwrap() == cseq
                    && cseq_header.method().unwrap() == method
                    && resp.status_code.code() >= 200
                {
                    return resp;
                }
            }
        }
    }
}

struct Uas {
    states: DialogStateReceiver,
    dialogs: tokio::sync::mpsc::UnboundedReceiver<InviteDialog>,
    completed: tokio::sync::mpsc::UnboundedReceiver<Method>,
}

async fn setup(token: &CancellationToken) -> crate::Result<(Uas, Peer)> {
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

    // The usual UAS loop: in-dialog requests go to the matched dialog, an
    // out-of-dialog INVITE creates a server dialog.
    let (state_sender, states) = unbounded_channel();
    let (dialog_sender, dialogs) = unbounded_channel();
    let (done, completed) = unbounded_channel();
    let layer = dialog_layer.clone();
    tokio::spawn(async move {
        while let Some(mut tx) = incoming.recv().await {
            let has_to_tag = tx.original.to_header().unwrap().tag().unwrap().is_some();
            let dialog = if has_to_tag {
                layer.match_dialog(&tx)
            } else if tx.original.method == Method::Invite {
                let dialog = layer
                    .get_or_create_server_invite(&tx, state_sender.clone(), None, None)
                    .expect("server dialog");
                dialog_sender.send(dialog.clone()).unwrap();
                Some(crate::dialog::dialog::Dialog::Invite(dialog))
            } else {
                None
            };
            if let Some(mut dialog) = dialog {
                let done = done.clone();
                tokio::spawn(async move {
                    dialog.handle(&mut tx).await.unwrap();
                    let _ = done.send(tx.original.method.clone());
                });
            }
        }
    });

    let peer = Peer {
        socket: UdpSocket::bind("127.0.0.1:0").await?,
        uas,
    };
    Ok((
        Uas {
            states,
            dialogs,
            completed,
        },
        peer,
    ))
}

async fn next_state(rx: &mut DialogStateReceiver) -> DialogState {
    tokio::time::timeout(Duration::from_secs(2), rx.recv())
        .await
        .expect("timeout waiting for dialog state")
        .expect("state channel closed")
}

/// Wait until one of the UAS loop's request handlers returns.
async fn next_completed(uas: &mut Uas) -> Method {
    tokio::time::timeout(Duration::from_secs(2), uas.completed.recv())
        .await
        .expect("timeout waiting for a request handler to return")
        .expect("completion channel closed")
}

/// Receive state events, skipping everything that is not `wanted`.
async fn next_matching(
    rx: &mut DialogStateReceiver,
    wanted: impl Fn(&DialogState) -> bool,
) -> DialogState {
    loop {
        let state = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .expect("timeout waiting for dialog state")
            .expect("state channel closed");
        if wanted(&state) {
            return state;
        }
    }
}

/// INVITE → 200 (offer in the 2xx), then deliberately withhold the ACK.
/// Returns the dialog parked in WaitAck together with the To tag.
async fn establish_waitack(uas: &mut Uas, peer: &Peer) -> crate::Result<(InviteDialog, String)> {
    peer.send_request(Method::Invite, 1, "z9hG4bK-invite-1", None, None, None)
        .await;
    let dialog = tokio::time::timeout(Duration::from_secs(2), uas.dialogs.recv())
        .await
        .expect("timeout waiting for the server dialog")
        .unwrap();
    dialog.accept(None, Some(OFFER.as_bytes().to_vec()))?;
    let ok = peer.recv_response(1, "INVITE").await;
    let to_tag = ok
        .to_header()?
        .tag()?
        .expect("2xx To tag")
        .value()
        .to_string();
    assert!(
        matches!(dialog.state(), DialogState::WaitAck(..)),
        "withholding the ACK must leave the dialog in WaitAck, got {:?}",
        dialog.state()
    );
    Ok((dialog, to_tag))
}

/// INFO arriving while the UAS dialog is in WaitAck must reach the
/// application (DialogState::Info) and be answered 200 — not silently
/// dropped the way it was before the WaitAck tolerance. Repeated INFOs must
/// keep working too (remote CSeq tracking must not wedge the dialog).
#[tokio::test]
async fn info_during_waitack_reaches_tu_and_answers_200() -> crate::Result<()> {
    let token = CancellationToken::new();
    let (mut uas, peer) = setup(&token).await?;
    let (dialog, to_tag) = establish_waitack(&mut uas, &peer).await?;

    for cseq in [2u32, 3u32] {
        peer.send_request(
            Method::Info,
            cseq,
            &format!("z9hG4bK-info-{cseq}"),
            Some(&to_tag),
            Some("application/dtmf-relay"),
            Some(DTMF_BODY),
        )
        .await;
        let info = next_matching(&mut uas.states, |s| matches!(s, DialogState::Info(..))).await;
        match info {
            DialogState::Info(id, request, tx_handle) => {
                assert_eq!(id, dialog.id(), "the INFO must arrive on the dialog");
                assert_eq!(
                    String::from_utf8_lossy(request.body()),
                    DTMF_BODY,
                    "the TU must receive the INFO body"
                );
                tx_handle.reply(crate::sip::StatusCode::OK).await?;
            }
            other => panic!("expected DialogState::Info, got {other:?}"),
        }
        let ok = peer.recv_response(cseq, "INFO").await;
        assert_eq!(
            ok.status_code,
            crate::sip::StatusCode::OK,
            "INFO must be answered 200 while the dialog is in WaitAck"
        );
        assert_eq!(next_completed(&mut uas).await, Method::Info);
    }

    assert!(dialog.state().waiting_ack());
    assert!(dialog.last_remote_ack().is_none());

    token.cancel();
    Ok(())
}

/// A late ACK — arriving after the dialog already serviced in-dialog
/// requests in WaitAck — must still transition the dialog to Confirmed.
#[tokio::test]
async fn late_ack_after_waitack_service_confirms_dialog() -> crate::Result<()> {
    let token = CancellationToken::new();
    let (mut uas, peer) = setup(&token).await?;
    let (dialog, to_tag) = establish_waitack(&mut uas, &peer).await?;

    // Serve one INFO while the ACK is still withheld.
    peer.send_request(
        Method::Info,
        2,
        "z9hG4bK-info-1",
        Some(&to_tag),
        Some("application/dtmf-relay"),
        Some(DTMF_BODY),
    )
    .await;
    let info = next_matching(&mut uas.states, |s| matches!(s, DialogState::Info(..))).await;
    match info {
        DialogState::Info(_, _, tx_handle) => {
            tx_handle.reply(crate::sip::StatusCode::OK).await?;
        }
        other => panic!("expected DialogState::Info, got {other:?}"),
    }
    peer.recv_response(2, "INFO").await;
    assert_eq!(next_completed(&mut uas).await, Method::Info);

    assert!(dialog.state().waiting_ack());
    peer.send_request(Method::Ack, 1, "z9hG4bK-ack-1", Some(&to_tag), None, None)
        .await;
    assert!(matches!(
        next_state(&mut uas.states).await,
        DialogState::Confirmed(..)
    ));
    assert!(dialog.last_remote_ack().is_some());

    token.cancel();
    Ok(())
}

/// A re-INVITE that arrives while an offerless initial 200 (carrying our SDP
/// offer) waits for its ACK is answered 491 (RFC 5407 section 3.1.5).
/// The initial INVITE transaction still takes the ACK.
#[tokio::test]
async fn reinvite_during_waitack_is_answered_491() -> crate::Result<()> {
    let token = CancellationToken::new();
    let (mut uas, peer) = setup(&token).await?;
    let (dialog, tag) = establish_waitack(&mut uas, &peer).await?;

    peer.send_request(
        Method::Invite,
        2,
        "z9hG4bK-reinvite-2",
        Some(&tag),
        Some("application/sdp"),
        Some(OFFER),
    )
    .await;
    let response = peer.recv_final(2, Method::Invite).await;
    assert_eq!(response.status_code, crate::sip::StatusCode::RequestPending);
    peer.send_request(Method::Ack, 2, "z9hG4bK-reinvite-2", Some(&tag), None, None)
        .await;
    assert_eq!(next_completed(&mut uas).await, Method::Invite);
    assert!(dialog.state().waiting_ack());

    peer.send_request(Method::Ack, 1, "z9hG4bK-ack-1", Some(&tag), None, None)
        .await;
    let state = next_matching(&mut uas.states, |s| {
        matches!(s, DialogState::Confirmed(..) | DialogState::Terminated(..))
    })
    .await;
    let DialogState::Confirmed(_, invite_response) = state else {
        panic!("the initial ACK must confirm the call, got {state}");
    };
    assert_eq!(invite_response.cseq_header()?.seq()?, 1);
    assert_eq!(dialog.last_remote_ack().unwrap().cseq_header()?.seq()?, 1);

    token.cancel();
    Ok(())
}

/// When the initial INVITE carried an SDP offer and our 200 carried the answer,
/// offer/answer is already complete (RFC 5407 section 3.1.4). A re-INVITE that
/// overtakes a lost or delayed initial ACK is served normally without clearing
/// WaitAck, and the late initial ACK still confirms the dialog once.
#[tokio::test]
async fn reinvite_during_waitack_with_completed_offer_is_accepted() -> crate::Result<()> {
    let token = CancellationToken::new();
    let (mut uas, peer) = setup(&token).await?;
    peer.send_request(
        Method::Invite,
        1,
        "z9hG4bK-invite-offer-1",
        None,
        Some("application/sdp"),
        Some(OFFER),
    )
    .await;
    let dialog = tokio::time::timeout(Duration::from_secs(2), uas.dialogs.recv())
        .await
        .expect("timeout waiting for server dialog")
        .unwrap();
    dialog.accept(
        Some(vec![crate::sip::Header::ContentType(
            "application/sdp".into(),
        )]),
        Some(ANSWER.as_bytes().to_vec()),
    )?;
    let ok = peer.recv_response(1, "INVITE").await;
    let tag = ok
        .to_header()?
        .tag()?
        .expect("2xx To tag")
        .value()
        .to_string();
    assert!(dialog.state().waiting_ack());

    // Withhold ACK(1) and send a re-INVITE right away.
    peer.send_request(
        Method::Invite,
        2,
        "z9hG4bK-reinvite-2",
        Some(&tag),
        Some("application/sdp"),
        Some(OFFER),
    )
    .await;
    let DialogState::Updated(_, req, handle) =
        next_matching(&mut uas.states, |s| matches!(s, DialogState::Updated(..))).await
    else {
        panic!("expected re-INVITE Updated");
    };
    assert_eq!(req.method, Method::Invite);
    handle
        .respond(
            crate::sip::StatusCode::OK,
            Some(vec![crate::sip::Header::ContentType(
                "application/sdp".into(),
            )]),
            Some(ANSWER.as_bytes().to_vec()),
        )
        .await?;
    let reinvite_ok = peer.recv_final(2, Method::Invite).await;
    assert_eq!(reinvite_ok.status_code, crate::sip::StatusCode::OK);

    // ACK(2) completes the re-INVITE, leaving WaitAck and remote_ack intact for ACK(1).
    peer.send_request(Method::Ack, 2, "z9hG4bK-ack-2", Some(&tag), None, None)
        .await;
    assert_eq!(next_completed(&mut uas).await, Method::Invite);
    assert!(dialog.state().waiting_ack());
    assert!(dialog.last_remote_ack().is_none());

    // Late ACK(1) still confirms the dialog once with the initial 200 OK.
    peer.send_request(Method::Ack, 1, "z9hG4bK-ack-1", Some(&tag), None, None)
        .await;
    let state = next_matching(&mut uas.states, |s| {
        matches!(s, DialogState::Confirmed(..) | DialogState::Terminated(..))
    })
    .await;
    let DialogState::Confirmed(_, invite_response) = state else {
        panic!("the initial ACK must confirm the call, got {state}");
    };
    assert_eq!(invite_response.cseq_header()?.seq()?, 1);
    assert_eq!(dialog.last_remote_ack().unwrap().cseq_header()?.seq()?, 1);
    assert!(uas.states.try_recv().is_err());

    token.cancel();
    Ok(())
}

/// The application can hold an INFO handle across the initial ACK. Wait for
/// both handlers to return before checking the state and its notification queue.
#[tokio::test]
async fn waitack_request_spanning_ack_confirms_once() -> crate::Result<()> {
    let token = CancellationToken::new();
    let (mut uas, peer) = setup(&token).await?;
    let (dialog, tag) = establish_waitack(&mut uas, &peer).await?;
    peer.send_request(Method::Info, 2, "z9hG4bK-info", Some(&tag), None, None)
        .await;
    let DialogState::Info(_, _, handle) =
        next_matching(&mut uas.states, |s| matches!(s, DialogState::Info(..))).await
    else {
        panic!("expected INFO");
    };
    peer.send_request(Method::Ack, 1, "z9hG4bK-ack", Some(&tag), None, None)
        .await;
    let DialogState::Confirmed(_, invite_response) = next_state(&mut uas.states).await else {
        panic!("the initial ACK must confirm the call");
    };
    handle.reply(crate::sip::StatusCode::OK).await?;
    peer.recv_response(2, "INFO").await;
    let finished = tokio::time::timeout(Duration::from_secs(2), async {
        [
            uas.completed.recv().await.unwrap(),
            uas.completed.recv().await.unwrap(),
        ]
    })
    .await
    .expect("INVITE and INFO handlers complete");
    assert!(finished.contains(&Method::Invite) && finished.contains(&Method::Info));
    assert!(
        uas.states.try_recv().is_err(),
        "a second Confirmed was published"
    );
    assert_eq!(invite_response.cseq_header()?.method()?, Method::Invite);
    assert!(matches!(dialog.state(), DialogState::Confirmed(_, r) if r == invite_response));
    token.cancel();
    Ok(())
}

#[tokio::test]
async fn waitack_early_request_completion_preserves_ringing() -> crate::Result<()> {
    let token = CancellationToken::new();
    let (mut uas, peer) = setup(&token).await?;
    peer.send_request(Method::Invite, 1, "z9hG4bK-early", None, None, None)
        .await;
    let dialog = tokio::time::timeout(Duration::from_secs(2), uas.dialogs.recv())
        .await
        .expect("initial INVITE")
        .unwrap();
    dialog.ringing(None, None)?;
    next_matching(&mut uas.states, |s| matches!(s, DialogState::Early(..))).await;
    let tag = dialog.id().local_tag;
    for (cseq, method) in (2..).zip([Method::Info, Method::Message, Method::Refer, Method::Notify])
    {
        peer.send_request(
            method.clone(),
            cseq,
            &format!("z9hG4bK-early-{cseq}"),
            Some(&tag),
            None,
            None,
        )
        .await;
        let (event, handle) = match next_state(&mut uas.states).await {
            DialogState::Info(_, req, h)
            | DialogState::Message(_, req, h)
            | DialogState::Refer(_, req, h)
            | DialogState::Notify(_, req, h) => (req, h),
            other => panic!("expected {method} event, got {other}"),
        };
        assert_eq!(event.method, method);
        assert!(matches!(dialog.state(), DialogState::Early(..)));
        handle.reply(crate::sip::StatusCode::OK).await?;
        peer.recv_response(cseq, &method.to_string()).await;
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), uas.completed.recv())
                .await
                .unwrap(),
            Some(method)
        );
        assert!(matches!(dialog.state(), DialogState::Early(..)));
        assert!(uas.states.try_recv().is_err());
    }
    dialog.accept(None, Some(OFFER.as_bytes().to_vec()))?;
    peer.recv_response(1, "INVITE").await;
    assert!(next_state(&mut uas.states).await.waiting_ack());
    token.cancel();
    Ok(())
}
