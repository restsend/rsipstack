//! Unified INVITE dialog (`InviteDialog`).
//!
//! `InviteDialog` is the role-agnostic INVITE dialog type. It wraps the same
//! [`DialogInnerRef`] as the legacy [`ServerInviteDialog`] /
//! [`ClientInviteDialog`] wrappers and exposes the full method surface of
//! both, with role-specific behavior selected by [`InviteDialog::role`].
//!
//! This is the preferred type going forward; the legacy types are retained
//! as thin forwarding wrappers marked `#[deprecated]`.
//!
//! [`ServerInviteDialog`]: crate::dialog::server_dialog::ServerInviteDialog
//! [`ClientInviteDialog`]: crate::dialog::client_dialog::ClientInviteDialog

use super::dialog::DialogInner;
use super::dialog::InviteAck;
use super::dialog::{Dialog, DialogInnerRef, DialogState, TerminatedReason, TransactionHandle};
use super::subscription::{ClientSubscriptionDialog, ServerSubscriptionDialog};
use super::DialogId;
use crate::platform::CancellationToken;
use crate::prelude::*;
use crate::sip::prelude::{HasHeaders, HeadersExt};
use crate::sip::{Header, Method, Request, Response, SipMessage, StatusCode, StatusCodeKind};
use crate::transaction::key::TransactionRole;
use crate::transaction::transaction::{Transaction, TransactionEvent};
use crate::Result;
use core::sync::atomic::Ordering;
use futures_util::stream::{FuturesUnordered, StreamExt};
use tracing::{debug, info, trace, warn};

/// RFC 3261 section 14.1 gives the Call-ID owner and its peer disjoint
/// retry windows, in 10 ms units. The dialog role identifies that owner,
/// regardless of which party is sending this particular re-INVITE.
fn glare_backoff_ms(role: TransactionRole) -> u64 {
    let mut bytes = [0u8; 8];
    crate::transaction::fill_random_bytes(&mut bytes);
    let random = u64::from_le_bytes(bytes);
    match role {
        TransactionRole::Client => (210 + random % 191) * 10,
        TransactionRole::Server => (random % 201) * 10,
    }
}

/// Unified INVITE dialog that can act as either a UAS (Server) or UAC (Client).
///
/// Role-specific methods (e.g. `ringing`/`accept`/`reject` for UAS, or
/// `cancel`/`hangup`/`options`/`process_invite` for UAC) are no-ops when
/// invoked on the "wrong" role, except `cancel` and `process_invite`, which
/// return an error for a UAS.
#[derive(Clone)]
pub struct InviteDialog {
    pub(super) inner: DialogInnerRef,
}

// Wake local teardown if the INVITE driver is dropped during ACK. It must
// report an interrupted ACK instead of waiting forever or sending BYE first.
struct InitialAckGuard(Arc<InviteAck>);

impl Drop for InitialAckGuard {
    fn drop(&mut self) {
        self.0.done.cancel();
    }
}

impl InviteDialog {
    pub fn from_inner(inner: DialogInnerRef) -> Self {
        Self { inner }
    }

    /// The dialog role (Client = UAC we initiated, Server = UAS we received).
    pub fn role(&self) -> TransactionRole {
        self.inner.role
    }

    pub fn id(&self) -> DialogId {
        self.inner.id.lock().clone()
    }

    pub fn state(&self) -> DialogState {
        self.inner.state.lock().clone()
    }

    pub fn snapshot(&self) -> super::dialog::DialogSnapshot {
        self.inner.snapshot()
    }

    pub fn cancel_token(&self) -> &CancellationToken {
        &self.inner.cancel_token
    }

    /// The most recent ACK received for an INVITE or re-INVITE this dialog
    /// answered (the whole request, headers and body), or `None` if none has
    /// been received since the dialog was created or restored.
    ///
    /// When the INVITE or re-INVITE carried no offer, the offer goes in the
    /// 2xx and the answer comes back in the ACK body (RFC 3261 §13.2.1,
    /// §14.2). The ACK is recorded once it has arrived,
    /// before the `Confirmed` state it causes is notified. Each such ACK
    /// replaces the previous one; a new re-INVITE does not clear it, so until
    /// its ACK arrives this still returns the previous one. `Confirmed` is
    /// also notified after other mid-dialog requests: match the ACK's CSeq
    /// number against the INVITE it should acknowledge.
    pub fn last_remote_ack(&self) -> Option<Request> {
        self.inner.remote_ack.lock().clone()
    }

    /// The remote BYE or CANCEL that terminated this dialog and its transport
    /// source, when available. The request retains headers such as `Reason`.
    ///
    /// Available when the Terminated state is delivered. Local hangup and
    /// other termination paths return None.
    pub fn remote_termination_request(
        &self,
    ) -> Option<(Request, Option<crate::transport::SipAddr>)> {
        self.inner
            .remote_termination_request
            .lock()
            .as_deref()
            .cloned()
    }

    /// The initial INVITE request that created this dialog.
    pub fn initial_request(&self) -> Request {
        self.inner.initial_request.lock().clone()
    }

    // ── UAS (Server) semantics ────────────────────────────────────────────

    /// Send `180 Ringing` (or `183 Session Progress` when a body is given).
    /// No-op for UAC dialogs.
    pub fn ringing(&self, headers: Option<Vec<Header>>, body: Option<Vec<u8>>) -> Result<()> {
        if self.role() != TransactionRole::Server {
            return Ok(());
        }
        debug!(id = %self.id(), "sending ringing response");
        let resp = self.inner.make_response(
            &self.initial_request(),
            if body.is_some() {
                StatusCode::SessionProgress
            } else {
                StatusCode::Ringing
            },
            headers,
            body,
        );
        self.inner.respond_to_initial_invite(resp)
    }

    /// Accept the incoming INVITE with a `200 OK`.
    /// No-op for UAC dialogs.
    pub fn accept(&self, headers: Option<Vec<Header>>, body: Option<Vec<u8>>) -> Result<()> {
        if self.role() != TransactionRole::Server {
            return Ok(());
        }
        let resp = self
            .inner
            .make_response(&self.initial_request(), StatusCode::OK, headers, body);
        self.inner.respond_to_initial_invite(resp)
    }

    /// Accept the incoming INVITE with a NAT-aware public Contact header.
    /// No-op for UAC dialogs.
    pub fn accept_with_public_contact(
        &self,
        username: &str,
        public_address: Option<crate::sip::HostWithPort>,
        local_address: &crate::transport::SipAddr,
        headers: Option<Vec<Header>>,
        body: Option<Vec<u8>>,
    ) -> Result<()> {
        use super::registration::Registration;

        let contact_header =
            Registration::create_nat_aware_contact(username, public_address, local_address);

        let mut final_headers = headers.unwrap_or_default();
        final_headers.push(contact_header.into());

        self.accept(Some(final_headers), body)
    }

    /// Reject the incoming INVITE (default `603 Decline`).
    /// No-op for UAC dialogs.
    pub fn reject(&self, code: Option<StatusCode>, reason: Option<String>) -> Result<()> {
        if self.role() != TransactionRole::Server {
            return Ok(());
        }
        if self.inner.is_terminated() || self.inner.is_confirmed() {
            return Ok(());
        }
        {
            let state = self.inner.state.lock();
            if state.is_terminated() || state.is_confirmed() {
                return Ok(());
            }
            self.inner.record_local_termination();
        }
        debug!(id = %self.id(), ?code, ?reason, "rejecting dialog");
        let headers = reason.map(|reason| vec![Header::Reason(reason.into())]);
        let resp = self.inner.make_response(
            &self.initial_request(),
            code.unwrap_or(StatusCode::Decline),
            headers,
            None,
        );
        self.inner
            .tu_sender
            .send(TransactionEvent::Respond(resp))
            .ok();
        self.inner.transition(DialogState::Terminated(
            self.id(),
            TerminatedReason::UasDecline,
        ));
        Ok(())
    }

    // ── UAC (Client) semantics ────────────────────────────────────────────

    /// Send a BYE request to terminate the dialog.
    /// No-op for UAS dialogs (which terminate via `hangup_with_headers`).
    pub async fn hangup(&self) -> Result<()> {
        self.hangup_with_headers(None).await
    }

    /// Terminate the dialog: send BYE when confirmed, CANCEL when still early.
    /// Role-agnostic: an unanswered UAS dialog is left alone (it ends with
    /// `reject()`), and `bye_with_headers()` handles the confirmed UAS/UAC
    /// case uniformly.
    pub async fn hangup_with_headers(&self, headers: Option<Vec<Header>>) -> Result<()> {
        if self.inner.can_cancel() {
            if self.role() != TransactionRole::Client {
                return Ok(());
            }
            self.cancel().await?;
            // A 2xx may have confirmed the dialog before cancel() took the lock.
            if !self.inner.is_confirmed() {
                return Ok(());
            }
        }
        self.bye_with_headers(headers).await
    }

    /// Hang up and attach a SIP `Reason` header to the BYE.
    /// No-op for UAS dialogs.
    pub async fn hangup_with_reason(&self, reason: String) -> Result<()> {
        self.hangup_with_headers(Some(vec![Header::Reason(reason.into())]))
            .await
    }

    /// Send a CANCEL request to abort an unanswered INVITE.
    ///
    /// * `Calling` (no response yet): returns `Ok(())` at once. The CANCEL
    ///   is sent when the first provisional response arrives (RFC 3261
    ///   §9.1); `process_invite` (`do_invite`, `do_invite_async`) sends it.
    /// * `Trying` / `Early`: sends the CANCEL and returns its outcome.
    ///
    /// In both cases a 2xx to the INVITE is ACKed and then ended with a BYE
    /// (with `auto_ack_2xx` off the ACK stays the caller's), the dialog
    /// reports `Terminated(UacCancel)`, never `Confirmed`, and is not
    /// registered in the dialog layer. A challenge (401/407) is final.
    /// Once a final response arrived there is nothing to cancel: `Ok(())`.
    /// A UAS cannot send CANCEL: an error; end the INVITE with `reject()`.
    pub async fn cancel(&self) -> Result<()> {
        if self.role() != TransactionRole::Client {
            return Err(crate::Error::DialogError(
                "cancel is a UAC operation; use reject()".to_string(),
                self.id(),
                StatusCode::ServerInternalError,
            ));
        }
        {
            // Decided under the state lock, so `process_invite` either sees
            // the deferred CANCEL after leaving Calling or we see it left.
            let state = self.inner.state.lock();
            match *state {
                DialogState::Calling(_) => {
                    self.inner.record_local_termination();
                    self.inner.cancel_requested.store(true, Ordering::SeqCst);
                    self.inner.cancel_deferred.store(true, Ordering::SeqCst);
                    return Ok(());
                }
                DialogState::Trying(_) | DialogState::Early(_, _) => {
                    self.inner.record_local_termination();
                    self.inner.cancel_requested.store(true, Ordering::SeqCst);
                }
                _ => return Ok(()),
            }
        }
        self.send_cancel().await
    }

    /// Send the CANCEL `cancel()` deferred in Calling, once the INVITE got a
    /// provisional response. Skipped when a final response was processed
    /// before the task ran.
    pub(super) fn send_deferred_cancel(&self) {
        if !self.inner.cancel_deferred.swap(false, Ordering::SeqCst) {
            return;
        }
        let dialog = self.clone();
        crate::platform::spawn_detached(async move {
            if !dialog.inner.can_cancel() {
                return;
            }
            if let Err(e) = dialog.send_cancel().await {
                warn!(id = %dialog.id(), error = %e, "deferred cancel failed");
            }
        });
    }

    /// End the session a 2xx to a cancelled INVITE established: the CANCEL
    /// had no effect on it (RFC 3261 §9.1, §15). The transaction ACKs the
    /// 2xx (unless `auto_ack_2xx` is off), then a BYE follows.
    pub(super) fn bye_2xx_of_cancelled(&self, resp: Response) {
        let dialog = self.clone();
        crate::platform::spawn_detached(async move {
            super::invitation::bye_if_2xx(&dialog, Some(resp)).await;
        });
    }

    /// Send the CANCEL for the initial INVITE, whatever the dialog state.
    pub(super) async fn send_cancel(&self) -> Result<()> {
        debug!(id = %self.id(), "sending cancel request");
        let mut cancel_request = self.inner.initial_request.lock().clone();
        let invite_seq = cancel_request.cseq_header()?.seq()?;
        cancel_request
            .headers_mut()
            .retain(|h| !matches!(h, Header::ContentLength(_) | Header::ContentType(_)));

        cancel_request.method = Method::Cancel;
        cancel_request
            .cseq_header_mut()?
            .mut_seq(invite_seq)?
            .mut_method(Method::Cancel)?;
        cancel_request.body = vec![];
        let Some(response) = self.inner.do_request(cancel_request).await? else {
            return Ok(());
        };
        let status = response.status_code;
        if status.kind() != StatusCodeKind::Successful {
            return Err(crate::Error::DialogError(
                format!("CANCEL failed with response {status}"),
                self.id(),
                status,
            ));
        }
        Ok(())
    }

    /// Send an OPTIONS request within the dialog.
    /// No-op for UAS dialogs.
    pub async fn options(&self, headers: Option<Vec<Header>>) -> Result<Option<Response>> {
        if self.role() != TransactionRole::Client {
            return Ok(None);
        }
        self.request(Method::Options, headers, None).await
    }

    /// Drive the outbound INVITE transaction until a final response arrives.
    /// Only meaningful for UAC dialogs.
    /// `Confirmed` is notified before sending the initial ACK, allowing an
    /// incoming BYE immediately. This method returns after the ACK attempt;
    /// local `bye()`/`hangup()` calls wait for that attempt to complete.
    pub async fn process_invite(
        &self,
        tx: &mut Transaction,
    ) -> Result<(DialogId, Option<Response>)> {
        self.process_invite_with_registration(tx, |_| {}).await
    }

    pub(super) async fn process_invite_with_registration(
        &self,
        tx: &mut Transaction,
        mut register: impl FnMut(&DialogId) + Send,
    ) -> Result<(DialogId, Option<Response>)> {
        if self.role() != TransactionRole::Client {
            return Err(crate::Error::DialogError(
                "process_invite requires a UAC (Client) dialog".to_string(),
                self.id(),
                StatusCode::ServerInternalError,
            ));
        }
        use super::authenticate::{handle_client_authenticate, AuthRetry};

        self.inner.reserve_invite(tx)?;
        self.inner.transition(DialogState::Calling(self.id()));
        let mut auth = AuthRetry::new();
        tx.track_receipt_times(self.inner.lifecycle.lock().sender.is_some());
        tx.send().await?;
        // Record the flow the INVITE actually went out on, so later
        // in-dialog requests (BYE / re-INVITE / INFO) reuse it instead of
        // destination-routing off a possibly unroutable Contact.
        self.inner.set_server_connection(tx.connection.clone());
        self.inner.record_invite_destination(tx);
        let mut dialog_id = self.id();
        let mut final_response = None;
        loop {
            let ack = InviteAck::new();
            let _ack_guard = InitialAckGuard(ack.clone());
            let mut established = Ok(false);
            let msg = tx
                .receive_with_response_observer(|resp, received_at| {
                    let peer_uuid = resp.session_id_header().and_then(|s| s.local_uuid());
                    self.inner.observe_peer_session_uuid(peer_uuid);
                    if resp.status_code.kind() == StatusCodeKind::Successful {
                        self.inner.initial_ack.lock().replace(ack.clone());
                        established = self.establish_from_2xx(resp, received_at, &mut register);
                    }
                })
                .await;
            ack.finish();
            let cancelled = established?;
            let Some(msg) = msg else { break };
            if let SipMessage::Response(response) = &msg {
                if response.status_code.kind() == StatusCodeKind::Provisional {
                    // Timer A may have resolved the INVITE after the first send.
                    // A 2xx auto-ACK can replace the transaction's destination.
                    self.inner.record_invite_destination(tx);
                } else {
                    tx.track_receipt_times(false);
                }
            }
            match msg {
                SipMessage::Request(_) => {}
                SipMessage::Response(resp) => {
                    let status = resp.status_code.clone();

                    if status == StatusCode::Trying {
                        self.inner.transition(DialogState::Trying(self.id()));
                        self.send_deferred_cancel();
                        continue;
                    }

                    if matches!(status.kind(), crate::sip::StatusCodeKind::Provisional) {
                        // Not held back by a PRACK (RFC 3262); again after
                        // the transition for a cancel() racing this one.
                        self.send_deferred_cancel();
                        if let Some(tag) = resp.to_header()?.tag()? {
                            let tag_changed = self.id().remote_tag != tag.value();
                            self.inner.update_remote_tag(tag.value())?;
                            // RFC 3261 §12.1.2 / RFC 3262 §4: establish (or refresh
                            // when the To tag changes) the early dialog route set
                            // from Record-Route so PRACK and early UPDATE traverse
                            // the proxy chain. Keep an already-learned early route
                            // set if a later provisional in the same early dialog
                            // omits Record-Route.
                            if tag_changed || !resp.record_route_headers().is_empty() {
                                self.inner.update_route_set_from_response(&resp);
                            }
                        }
                        let prack = if resp.header_contains_token("Require", "100rel") {
                            let guard = self.inner.outgoing.lock().await;
                            match self.inner.prepare_prack_request(&resp) {
                                Ok(Some(prack)) => Some((guard, prack)),
                                Ok(None) => None,
                                Err(e) => {
                                    warn!(
                                        id = %self.id(),
                                        error = %e,
                                        "failed to prepare PRACK for reliable provisional"
                                    );
                                    None
                                }
                            }
                        } else {
                            None
                        };
                        // The provisional establishes the early dialog before
                        // PRACK completes. IMS may send UPDATE as soon as it
                        // receives PRACK, even before we consume its 200 OK.
                        self.inner.transition(DialogState::Early(self.id(), resp));
                        self.send_deferred_cancel();
                        if let Some((guard, prack)) = prack {
                            self.inner.spawn_prack_request(prack, guard).await;
                        }
                        continue;
                    }

                    // A challenge to a cancelled INVITE is its final response.
                    if matches!(
                        status,
                        StatusCode::ProxyAuthenticationRequired | StatusCode::Unauthorized
                    ) && !self.inner.cancel_requested.load(Ordering::SeqCst)
                    {
                        if !auth.should_answer(&resp) {
                            final_response = Some(resp.clone());
                            debug!(id = %self.id(), ?status, "received auth response after auth sent");
                            self.inner.transition(DialogState::Terminated(
                                self.id(),
                                TerminatedReason::ProxyAuthRequired,
                            ));
                            break;
                        }
                        if let Some(credential) = &self.inner.credential {
                            *tx = handle_client_authenticate(
                                self.inner.increment_local_seq(),
                                tx,
                                resp,
                                credential,
                            )
                            .await?;
                            self.inner.reserve_invite(tx)?;
                            tx.track_receipt_times(self.inner.lifecycle.lock().sender.is_some());
                            tx.send().await?;
                            self.inner.set_server_connection(tx.connection.clone());
                            self.inner.record_invite_destination(tx);
                            self.inner.update_remote_tag("").ok();
                            {
                                let mut req = self.inner.initial_request.lock();
                                *req = tx.original.clone();
                            }
                            continue;
                        } else {
                            // No credential to retry with: the challenge is the
                            // final response (RFC 3261 §22.2, §22.3).
                            final_response = Some(resp);
                            debug!(id = %self.id(), ?status, "received auth challenge without credential");
                            self.inner.transition(DialogState::Terminated(
                                self.id(),
                                TerminatedReason::ProxyAuthRequired,
                            ));
                            break;
                        }
                    }
                    final_response = Some(resp.clone());
                    if let Some(tag) = resp.to_header()?.tag()? {
                        self.inner.update_remote_tag(tag.value())?
                    }

                    if let Ok(id) = DialogId::try_from((&resp, TransactionRole::Client)) {
                        dialog_id = id;
                    }
                    match resp.status_code {
                        _ if resp.status_code.kind() == StatusCodeKind::Successful => {
                            // Already established before the ACK. Never confirm
                            // again: an incoming BYE may have terminated it.
                            if cancelled {
                                self.bye_2xx_of_cancelled(resp);
                            }
                        }
                        _ => {
                            self.inner.transition(DialogState::Terminated(
                                self.id(),
                                TerminatedReason::UasOther(resp.status_code.clone()),
                            ));
                        }
                    }
                    break;
                }
            }
        }
        Ok((dialog_id, final_response))
    }

    fn establish_from_2xx(
        &self,
        resp: &Response,
        received_at: super::lifecycle::LifecycleTime,
        register: &mut impl FnMut(&DialogId),
    ) -> Result<bool> {
        if let Some(tag) = resp.to_header()?.tag()? {
            self.inner.update_remote_tag(tag.value())?;
        }
        self.update_remote_target_from_2xx(resp)?;
        let id = self.id();
        let confirmed = DialogState::Confirmed(id.clone(), resp.clone());
        Ok(self
            .inner
            .confirm_unless_cancelled(confirmed, received_at, || register(&id)))
    }

    /// Take the route set, Contact and remote target from a 2xx to the INVITE.
    fn update_remote_target_from_2xx(&self, resp: &Response) -> Result<()> {
        self.inner.update_route_set_from_response(resp);
        let contact = resp.contact_header()?;
        self.inner.remote_contact.lock().replace(contact.clone());

        let contact_uri = resp
            .typed_contact_headers()?
            .first()
            .map(|c| c.uri.clone())
            .ok_or_else(|| crate::Error::Error("missing Contact header".to_string()))?;
        *self.inner.remote_uri.lock() = contact_uri;
        Ok(())
    }

    /// End the session a 2xx established after we cancelled the INVITE.
    ///
    /// A CANCEL that crosses a 2xx has no effect on the INVITE (RFC 3261
    /// §9.1, §15), so the UAC has to send a BYE once the 2xx is ACKed. The
    /// dialog was already abandoned, so no `Confirmed` state is reported.
    pub(super) async fn bye_2xx_after_cancel(&self, resp: &Response) -> Result<()> {
        if let Some(tag) = resp.to_header()?.tag()? {
            self.inner.update_remote_tag(tag.value())?;
        }
        self.update_remote_target_from_2xx(resp)?;
        self.inner.send_request(Method::Bye, None, None).await?;
        Ok(())
    }

    /// End a forked dialog a later 2xx established (RFC 3261 §13.2.2.4).
    ///
    /// Called from the Accepted-window drainer for every message the client
    /// INVITE transaction delivers after the dialog confirmed. A 2xx whose To
    /// tag differs from the confirmed dialog's is a forked branch: the
    /// transaction has already ACKed it, and the UAC — keeping a single
    /// session — terminates it with a BYE. Everything else (retransmitted
    /// 2xx with the same tag, non-2xx) is ignored. `seen` holds the forked
    /// tags already BYE'd, so a retransmitted forked 2xx sends one BYE only.
    fn end_forked_branch(
        &self,
        msg: &SipMessage,
        confirmed_remote_tag: &str,
        seen: &mut Vec<String>,
    ) -> Option<impl core::future::Future<Output = ()> + Send + 'static> {
        let SipMessage::Response(resp) = msg else {
            return None;
        };
        if resp.status_code.kind() != StatusCodeKind::Successful {
            return None;
        }
        let tag = resp.to_header().ok()?.tag().ok()??.value().to_string();
        if tag == confirmed_remote_tag || seen.iter().any(|seen| seen == &tag) {
            return None;
        }
        // The transaction fixes Call-ID/local tag; each distinct remote tag
        // identifies one fork. Reserve it before polling any cleanup future.
        seen.push(tag.clone());
        let id = self.id();
        info!(
            id = %id,
            tag = %tag,
            "forked 2xx acknowledged; ending the extra branch with a BYE (RFC 3261 §13.2.2.4)"
        );
        let dialog = self.clone();
        let response = resp.clone();
        Some(async move {
            if let Err(e) = dialog.inner.bye_forked_branch(&response).await {
                warn!(id = %id, tag = %tag, error = %e, "failed to BYE the forked branch");
            }
        })
    }

    /// One owner drives the Accepted INVITE and its independent fork BYEs.
    /// Retain receive() across cleanup completions: cancelling a partially
    /// polled receive could interrupt its ACK send. Dropping this owner drops
    /// every pending cleanup; normal completion drains them using their own
    /// transaction deadlines, without a second timeout or detached tasks.
    pub(super) async fn drain_accepted(&self, mut tx: Transaction, confirmed_tag: &str) {
        let mut seen = Vec::new();
        let mut cleanups = FuturesUnordered::new();
        loop {
            let message = {
                let mut received = core::pin::pin!(tx.receive());
                loop {
                    if cleanups.is_empty() {
                        break received.await;
                    }
                    match crate::platform::select2(cleanups.next(), &mut received).await {
                        crate::platform::Either::A(_) => {}
                        crate::platform::Either::B(message) => break message,
                    }
                }
            };
            let Some(message) = message else { break };
            if let Some(cleanup) = self.end_forked_branch(&message, confirmed_tag, &mut seen) {
                cleanups.push(cleanup);
            }
        }
        while cleanups.next().await.is_some() {}
    }

    // ── Shared request semantics ──────────────────────────────────────────

    /// Send a BYE request to terminate the dialog.
    /// Convenience alias for [`bye_with_headers`](Self::bye_with_headers).
    pub async fn bye(&self) -> Result<()> {
        self.bye_with_headers(None).await
    }

    /// Send a BYE request with custom headers (role-aware termination reason).
    ///
    /// BYE can only be sent from `Confirmed` (or `WaitAck` for a server dialog).
    /// A UAC waits for its initial ACK attempt before sending the BYE.
    /// Calling BYE in any other non-terminated state returns an error; terminated
    /// dialogs remain a silent no-op.
    ///
    /// # Returns
    /// * `Ok(())` - BYE was sent successfully or dialog is already terminated.
    /// * `Err(Error)` - Failed to build/send BYE request, or dialog is in a state where BYE does not apply.
    ///
    /// Once the BYE is handed to its transaction the dialog is `Terminated`,
    /// even when an error is returned (RFC 3261 §15.1.1).
    pub async fn bye_with_headers(&self, headers: Option<Vec<Header>>) -> Result<()> {
        let confirmed_or_waiting_ack = self.inner.is_confirmed()
            || (self.role() == TransactionRole::Server && self.inner.waiting_ack());
        if !confirmed_or_waiting_ack {
            if !self.inner.is_terminated() {
                warn!(
                    dialog_id = %self.id(),
                    state = %self.state(),
                    "bye skipped: dialog not confirmed or waiting ack"
                );
                return Err(crate::Error::Error(format!(
                    "dialog {} cannot send BYE in state {}",
                    self.id(),
                    self.state()
                )));
            }
            return Ok(());
        }

        let reason = match self.role() {
            TransactionRole::Server => TerminatedReason::UasBye,
            TransactionRole::Client => TerminatedReason::UacBye,
        };
        self.inner.send_bye(headers, reason).await
    }

    /// Send a BYE request with a SIP `Reason` header.
    pub async fn bye_with_reason(&self, reason: String) -> Result<()> {
        self.bye_with_headers(Some(vec![Header::Reason(reason.into())]))
            .await
    }

    /// Send a re-INVITE request to modify the session.
    /// Returns `DialogError` with `RequestPending` while another INVITE
    /// transaction prevents a new local INVITE (RFC 3261 §14.1).
    pub async fn reinvite(
        &self,
        headers: Option<Vec<Header>>,
        body: Option<Vec<u8>>,
    ) -> Result<Option<Response>> {
        if !self.inner.is_confirmed() {
            return Ok(None);
        }
        debug!(
            id = %self.id(),
            body = ?body.as_deref().map(String::from_utf8_lossy),
            "sending re-invite request"
        );
        self.inner.send_request(Method::Invite, headers, body).await
    }

    /// re-INVITE with glare handling (RFC 3261 §14.1): on 491 retry after a
    /// jittered backoff, up to `max_attempts` total. The original caller
    /// (Call-ID owner) waits 2.1–4.0 s; the original callee waits 0–2.0 s.
    pub async fn reinvite_with_glare_retry(
        &self,
        headers: Option<Vec<Header>>,
        body: Option<Vec<u8>>,
        max_attempts: usize,
    ) -> Result<Option<Response>> {
        for attempt in 0..max_attempts {
            let resp = self.reinvite(headers.clone(), body.clone()).await?;
            let glare = matches!(
                resp.as_ref(),
                Some(r) if r.status_code == StatusCode::RequestPending
            );
            if !glare {
                return Ok(resp);
            }
            if attempt + 1 == max_attempts {
                return Err(crate::Error::Error(alloc::format!(
                    "re-INVITE glare: exhausted {max_attempts} retries (491)"
                )));
            }
            let backoff_ms = glare_backoff_ms(self.role());
            warn!(
                id = %self.id(),
                attempt,
                backoff_ms,
                "re-INVITE glare (491), retrying"
            );
            crate::platform::sleep(core::time::Duration::from_millis(backoff_ms)).await;
        }
        Err(crate::Error::Error(alloc::string::String::from(
            "re-INVITE glare: no attempts made",
        )))
    }

    /// Send an UPDATE request to modify session parameters.
    pub async fn update(
        &self,
        headers: Option<Vec<Header>>,
        body: Option<Vec<u8>>,
    ) -> Result<Option<Response>> {
        if !matches!(
            self.state(),
            DialogState::Early(..) | DialogState::WaitAck(..) | DialogState::Confirmed(..)
        ) {
            return Ok(None);
        }
        debug!(
            id = %self.id(),
            body = ?body.as_deref().map(String::from_utf8_lossy),
            "sending update request"
        );
        self.inner.send_request(Method::Update, headers, body).await
    }

    /// Send an INFO request for mid-dialog information.
    pub async fn info(
        &self,
        headers: Option<Vec<Header>>,
        body: Option<Vec<u8>>,
    ) -> Result<Option<Response>> {
        if !self.inner.is_confirmed() {
            return Ok(None);
        }
        debug!(
            id = %self.id(),
            body = ?body.as_deref().map(String::from_utf8_lossy),
            "sending info request"
        );
        self.inner.send_request(Method::Info, headers, body).await
    }

    /// Send a generic in-dialog request.
    pub async fn request(
        &self,
        method: Method,
        headers: Option<Vec<Header>>,
        body: Option<Vec<u8>>,
    ) -> Result<Option<Response>> {
        if !self.inner.is_confirmed() {
            return Ok(None);
        }
        debug!(id = %self.id(), %method, "sending request");
        self.inner.send_request(method, headers, body).await
    }

    /// Send a NOTIFY request.
    pub async fn notify(
        &self,
        headers: Option<Vec<Header>>,
        body: Option<Vec<u8>>,
    ) -> Result<Option<Response>> {
        self.request(Method::Notify, headers, body).await
    }

    /// Send a REFER request to transfer the call.
    pub async fn refer(
        &self,
        refer_to: impl Into<crate::sip::ReferTo>,
        headers: Option<Vec<Header>>,
        body: Option<Vec<u8>>,
    ) -> Result<Option<Response>> {
        let mut headers = headers.unwrap_or_default();
        headers.push(Header::ReferTo(refer_to.into()));
        self.request(Method::Refer, Some(headers), body).await
    }

    /// Send a REFER progress notification (RFC 3515).
    pub async fn notify_refer(
        &self,
        status: StatusCode,
        sub_state: &str,
    ) -> Result<Option<Response>> {
        let headers = vec![
            Header::Event("refer".into()),
            Header::SubscriptionState(sub_state.into()),
            Header::ContentType("message/sipfrag".into()),
        ];

        let body = format!("SIP/2.0 {} {:?}", u16::from(status.clone()), status).into_bytes();

        self.notify(Some(headers), Some(body)).await
    }

    /// Send a MESSAGE request within the dialog.
    pub async fn message(
        &self,
        headers: Option<Vec<Header>>,
        body: Option<Vec<u8>>,
    ) -> Result<Option<Response>> {
        self.request(Method::Message, headers, body).await
    }

    /// Convert this INVITE dialog to a subscription dialog (role-aware).
    pub fn as_subscription(&self) -> super::dialog::Dialog {
        match self.role() {
            TransactionRole::Server => Dialog::ServerSubscription(ServerSubscriptionDialog {
                inner: self.inner.clone(),
            }),
            TransactionRole::Client => Dialog::ClientSubscription(ClientSubscriptionDialog {
                inner: self.inner.clone(),
            }),
        }
    }

    // ── Incoming request handling ─────────────────────────────────────────

    /// Handle an incoming transaction routed to this dialog.
    pub async fn handle(&mut self, tx: &mut Transaction) -> Result<()> {
        trace!(
            id = %self.id(),
            method = %tx.original.method,
            state = %self.inner.state.lock(),
            "handle request"
        );

        // RFC 7989 §8: a mid-dialog request may carry a new peer UUID;
        // responses to it must mirror the new value. CANCEL is exempt —
        // its Session-ID is always identical to the original INVITE's and
        // MUST NOT update the stored peer UUID.
        if tx.original.method != Method::Cancel {
            let peer_uuid = tx.original.session_id_header().and_then(|s| s.local_uuid());
            self.inner.observe_peer_session_uuid(peer_uuid);
        }

        // accept() may run before this task, and another request can already
        // have advanced the remote CSeq. The original transaction owns both
        // the 200's ACK and its timer, independently of the current state.
        if self.role() == TransactionRole::Server
            && tx.original.method == Method::Invite
            && (tx
                .initial_dialog
                .lock()
                .as_ref()
                .is_some_and(|owner| core::ptr::eq(owner.as_ptr(), Arc::as_ptr(&self.inner)))
                || tx.original.to_header()?.tag()?.is_none())
        {
            self.inner.reserve_invite(tx)?;
            return self.handle_invite(tx).await;
        }

        let cseq = tx.original.cseq_header()?.seq()?;
        // ACK and CANCEL reuse their INVITE's CSeq and are matched by the
        // transaction layer. Neither participates in the dialog sequence.
        let sequence = if matches!(tx.original.method, Method::Ack | Method::Cancel) {
            Ok(self.inner.remote_seq.load(Ordering::Relaxed))
        } else {
            match &tx.remote_cseq_admission {
                Some((owner, seq, admission))
                    if *seq == cseq
                        && owner
                            .upgrade()
                            .is_some_and(|inner| Arc::ptr_eq(&inner, &self.inner)) =>
                {
                    *admission
                }
                _ => self.inner.admit_remote_cseq(cseq),
            }
        };
        if let Err(remote_seq) = sequence {
            // The receiver is the UAS of this request, regardless of who
            // originated the dialog (RFC 3261 section 12.2.2).
            debug!(
                id = %self.id(),
                method = %tx.original.method,
                remote_seq = %remote_seq,
                cseq = %cseq,
                "received old request"
            );
            tx.reply(StatusCode::ServerInternalError).await?;
            return Ok(());
        }

        // RFC 3311: UPDATE is valid before the initial INVITE is accepted.
        // Dispatch it without changing the INVITE lifecycle state.
        if tx.original.method == Method::Update
            && matches!(
                self.state(),
                DialogState::Early(..) | DialogState::WaitAck(..)
            )
        {
            if DialogInner::parse_target_refresh_contact(&tx.original).is_err() {
                tx.reply(StatusCode::BadRequest).await?;
                return Ok(());
            }
            return self.handle_update(tx).await;
        }

        // The initial ACK may be in, with its transaction yet to take it:
        // confirm here instead of answering 491 below.
        if tx.original.method == Method::Invite && self.inner.waiting_ack() {
            if let Some(ack) = self.last_remote_ack() {
                self.inner.confirm_initial_ack(ack);
            }
        }

        if self.inner.is_confirmed() {
            // Validate before the application can change its media state or
            // accept the request. Receiving a Contact alone does not commit it.
            if DialogInner::is_target_refresh(&tx.original.method)
                && DialogInner::parse_target_refresh_contact(&tx.original).is_err()
            {
                tx.reply(StatusCode::BadRequest).await?;
                return Ok(());
            }
            if !self.admit_incoming_invite(tx).await? {
                return Ok(());
            }
            match tx.original.method {
                Method::Cancel => {
                    // UAS replies 200 to a CANCEL in confirmed state; UAC
                    // treats it as invalid.
                    if self.role() == TransactionRole::Server {
                        debug!(
                            id = %self.id(),
                            method = %tx.original.method,
                            uri = %tx.original.uri,
                            "received cancel in confirmed state"
                        );
                        tx.reply(StatusCode::OK).await?;
                        return Ok(());
                    }
                }
                Method::Ack => {
                    if self.role() == TransactionRole::Server {
                        debug!(
                            id = %self.id(),
                            method = %tx.original.method,
                            uri = %tx.original.uri,
                            "received ack in confirmed state"
                        );
                        return Err(crate::Error::DialogError(
                            "invalid request in confirmed state".to_string(),
                            self.id(),
                            StatusCode::MethodNotAllowed,
                        ));
                    }
                }
                Method::Invite => return self.handle_reinvite(tx).await,
                Method::Bye => return self.handle_bye(tx).await,
                Method::PRack => return self.handle_prack(tx).await,
                Method::Info => return self.handle_info(tx).await,
                Method::Options => return self.handle_options(tx).await,
                Method::Update => return self.handle_update(tx).await,
                Method::Refer => return self.handle_refer(tx).await,
                Method::Message => return self.handle_message(tx).await,
                Method::Notify => return self.handle_notify(tx).await,
                _ => {
                    debug!(id = %self.id(), method = ?tx.original.method, "invalid request method");
                    tx.reply(StatusCode::MethodNotAllowed).await?;
                    return Err(crate::Error::DialogError(
                        "invalid request".to_string(),
                        self.id(),
                        StatusCode::MethodNotAllowed,
                    ));
                }
            }
        }

        // Before a final response, keep the normal overlap admission (500
        // with Retry-After). After the 200, reject a new INVITE on its own
        // transaction even if the initial transaction is still sending it.
        if !self.inner.waiting_ack() && !self.admit_incoming_invite(tx).await? {
            return Ok(());
        }
        if self.role() == TransactionRole::Server {
            match tx.original.method {
                Method::Invite => return tx.reply(StatusCode::RequestPending).await,
                Method::PRack => return self.handle_prack(tx).await,
                Method::Ack => {
                    self.inner.tu_sender.send(TransactionEvent::Received(
                        tx.original.clone().into(),
                        tx.connection.clone(),
                    ))?;
                    return Ok(());
                }
                // Accept BYE even in WaitAck state — remote may tear down call
                // before ACK arrives (common with SIP proxies)
                Method::Bye => return self.handle_bye(tx).await,
                // WaitAck tolerance: per RFC 3261 Section 12 the dialog is
                // ESTABLISHED when the 2xx is sent - the ACK only completes
                // the INVITE transaction. A lost or delayed ACK (plain UDP
                // loss, or a rolling-upgrade takeover race) must not
                // blackhole in-dialog requests: silently ignoring INFO here
                // left established dialogs unable to process DTMF/UPDATE
                // forever, with the peer's Timer F expiring and no response
                // sent at all. Serve them exactly as the Confirmed state
                // does; a late ACK still transitions the dialog to
                // Confirmed when it arrives.
                Method::Info => return self.handle_info(tx).await,
                Method::Options => return self.handle_options(tx).await,
                Method::Refer => return self.handle_refer(tx).await,
                Method::Message => return self.handle_message(tx).await,
                Method::Notify => return self.handle_notify(tx).await,
                _ => {
                    return Ok(());
                }
            }
        }
        // The peer may send these in an early dialog we started, too.
        if matches!(self.state(), DialogState::Early(..)) {
            match tx.original.method {
                Method::Info => return self.handle_info(tx).await,
                Method::Options => return self.handle_options(tx).await,
                Method::Refer => return self.handle_refer(tx).await,
                Method::Message => return self.handle_message(tx).await,
                Method::Notify => return self.handle_notify(tx).await,
                _ => {}
            }
        }
        Ok(())
    }

    /// Apply RFC 3261 §14.2 before dispatching an INVITE to the application.
    async fn admit_incoming_invite(&self, tx: &mut Transaction) -> Result<bool> {
        if tx.original.method != Method::Invite {
            return Ok(true);
        }
        let Err(pending_role) = tx.reserve_invite(&self.inner.invite_usage) else {
            return Ok(true);
        };
        let (status, headers) = match pending_role {
            TransactionRole::Client => (StatusCode::RequestPending, None),
            TransactionRole::Server => {
                let mut random = [0u8; 4];
                crate::transaction::fill_random_bytes(&mut random);
                let delay = u32::from_ne_bytes(random) % 11;
                (
                    StatusCode::ServerInternalError,
                    Some(vec![Header::RetryAfter(delay.to_string().into())]),
                )
            }
        };
        let response = self
            .inner
            .make_response(&tx.original, status, headers, None);
        tx.respond(response).await?;
        Ok(false)
    }

    async fn handle_bye(&mut self, tx: &mut Transaction) -> Result<()> {
        debug!(id = %self.id(), uri = %tx.original.uri, "received bye");
        let reason = match self.role() {
            TransactionRole::Server => TerminatedReason::UacBye,
            TransactionRole::Client => TerminatedReason::UasBye,
        };
        self.inner.terminate_from_remote_bye(self.id(), reason, tx);
        tx.reply(StatusCode::OK).await?;
        Ok(())
    }

    async fn handle_info(&mut self, tx: &mut Transaction) -> Result<()> {
        debug!(id = %self.id(), uri = %tx.original.uri, "received info");
        let (handle, rx) = TransactionHandle::new();
        self.inner
            .transition(DialogState::Info(self.id(), tx.original.clone(), handle));
        self.inner.process_transaction_handle(tx, rx).await
    }

    async fn handle_prack(&mut self, tx: &mut Transaction) -> Result<()> {
        debug!(id = %self.id(), uri = %tx.original.uri, "received prack");

        let rack_ok = tx.original.rack_value().is_some()
            || tx
                .original
                .header_value("RAck")
                .and_then(|value| {
                    let mut items = value.split_whitespace();
                    let rseq = items.next()?.parse::<u32>().ok()?;
                    let cseq = items.next()?.parse::<u32>().ok()?;
                    let method = items.next()?.parse::<Method>().ok()?;
                    Some((rseq, cseq, method))
                })
                .is_some();

        if !rack_ok {
            warn!(id = %self.id(), "received PRACK without RAck header");
            tx.reply(StatusCode::BadRequest).await?;
            return Ok(());
        }

        tx.reply(StatusCode::OK).await?;
        Ok(())
    }

    async fn handle_options(&mut self, tx: &mut Transaction) -> Result<()> {
        debug!(id = %self.id(), uri = %tx.original.uri, "received options");
        let (handle, rx) = TransactionHandle::new();
        self.inner
            .transition(DialogState::Options(self.id(), tx.original.clone(), handle));

        self.inner.process_transaction_handle(tx, rx).await
    }

    async fn handle_update(&mut self, tx: &mut Transaction) -> Result<()> {
        debug!(id = %self.id(), uri = %tx.original.uri, "received update");
        let (handle, rx) = TransactionHandle::new();
        self.inner
            .transition(DialogState::Updated(self.id(), tx.original.clone(), handle));

        // Updated is an application event, not a lifecycle transition. In
        // particular, an UPDATE response must not confirm an early dialog or
        // overwrite a concurrent INVITE response/termination.
        self.inner.process_transaction_handle(tx, rx).await
    }

    async fn handle_refer(&mut self, tx: &mut Transaction) -> Result<()> {
        debug!(id = %self.id(), uri = %tx.original.uri, "received refer");
        let (handle, rx) = TransactionHandle::new();
        self.inner
            .transition(DialogState::Refer(self.id(), tx.original.clone(), handle));

        self.inner.process_transaction_handle(tx, rx).await
    }

    async fn handle_message(&mut self, tx: &mut Transaction) -> Result<()> {
        debug!(id = %self.id(), uri = %tx.original.uri, "received message");
        let (handle, rx) = TransactionHandle::new();
        self.inner
            .transition(DialogState::Message(self.id(), tx.original.clone(), handle));

        self.inner.process_transaction_handle(tx, rx).await
    }

    async fn handle_notify(&mut self, tx: &mut Transaction) -> Result<()> {
        debug!(id = %self.id(), uri = %tx.original.uri, "received notify");
        let (handle, rx) = TransactionHandle::new();
        self.inner
            .transition(DialogState::Notify(self.id(), tx.original.clone(), handle));

        self.inner.process_transaction_handle(tx, rx).await
    }

    async fn handle_reinvite(&mut self, tx: &mut Transaction) -> Result<()> {
        self.inner.process_reinvite(tx, true).await
    }

    async fn handle_invite(&mut self, tx: &mut Transaction) -> Result<()> {
        *tx.initial_dialog.lock() = Some(Arc::downgrade(&self.inner));
        let handle_loop = async {
            if matches!(tx.original.method, Method::Invite)
                && self.inner.transition_if_calling()
                && tx.last_response.is_none()
            {
                tx.send_trying().await.ok();
            }

            while let Some(msg) = tx.receive().await {
                match msg {
                    SipMessage::Request(req) => match req.method {
                        Method::Ack => {
                            debug!(id = %self.id(), "received ack {}", req.uri);
                            self.inner.confirm_initial_ack(req);
                            break;
                        }
                        Method::Cancel => {
                            debug!(id = %self.id(), "received cancel {}", req.uri);
                            tx.reply(StatusCode::RequestTerminated).await?;
                            self.inner.terminate_from_remote_cancel(
                                self.id(),
                                req,
                                tx.remote_cancel_source.take(),
                            );
                            break;
                        }
                        _ => {}
                    },
                    SipMessage::Response(_) => {}
                }
            }
            let answered_2xx = self.inner.waiting_ack();
            self.inner.end_session_without_ack(tx, answered_2xx).await;
            Ok::<(), crate::Error>(())
        };
        match handle_loop.await {
            Ok(_) => {
                trace!(id = %self.id(), "process done");
                Ok(())
            }
            Err(e) => {
                warn!(id = %self.id(), "handle_invite error: {:?}", e);
                Err(e)
            }
        }
    }
}

impl From<crate::dialog::server_dialog::ServerInviteDialog> for InviteDialog {
    fn from(d: crate::dialog::server_dialog::ServerInviteDialog) -> Self {
        Self { inner: d.inner }
    }
}

impl From<crate::dialog::client_dialog::ClientInviteDialog> for InviteDialog {
    fn from(d: crate::dialog::client_dialog::ClientInviteDialog) -> Self {
        Self { inner: d.inner }
    }
}

impl TryFrom<InviteDialog> for crate::dialog::server_dialog::ServerInviteDialog {
    type Error = crate::Error;

    fn try_from(d: InviteDialog) -> Result<Self> {
        if d.role() != TransactionRole::Server {
            return Err(crate::Error::DialogError(
                "InviteDialog is not a Server dialog".to_string(),
                d.id(),
                StatusCode::BadRequest,
            ));
        }
        Ok(Self { inner: d.inner })
    }
}

impl TryFrom<InviteDialog> for crate::dialog::client_dialog::ClientInviteDialog {
    type Error = crate::Error;

    fn try_from(d: InviteDialog) -> Result<Self> {
        if d.role() != TransactionRole::Client {
            return Err(crate::Error::DialogError(
                "InviteDialog is not a Client dialog".to_string(),
                d.id(),
                StatusCode::BadRequest,
            ));
        }
        Ok(Self { inner: d.inner })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn glare_backoff_uses_call_id_owner_window_and_ten_ms_units() {
        for role in [TransactionRole::Client, TransactionRole::Server] {
            for _ in 0..256 {
                let delay = glare_backoff_ms(role);
                match role {
                    TransactionRole::Client => assert!((2100..=4000).contains(&delay)),
                    TransactionRole::Server => assert!((0..=2000).contains(&delay)),
                }
                assert_eq!(delay % 10, 0, "RFC 3261 section 14.1 uses 10 ms units");
            }
        }
    }
}
