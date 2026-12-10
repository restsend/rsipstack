# Changelog

## 0.8.13

- Reliable provisional responses (100rel): PRACK is sent in the background
  without blocking or aborting the INVITE, 100rel state and provisional
  dedup are reset on a To-tag change, and reliable provisionals are no
  longer answered while a dropped INVITE is being cancelled.
- Early dialogs learn the Record-Route set from provisional responses.
- INVITE dialogs expose the remote CANCEL that terminated the dialog (and
  its transport source) through `remote_termination_request()`, alongside
  BYE (#266).
- The initial 200 is queued and WaitAck published under the dialog state
  lock, so a peer that ACKs as soon as it reads the 2xx can no longer reach
  the INVITE transaction while the dialog still looks Early (#268).
- The tokio and embassy backends can coexist under cargo feature
  unification (#270).
- embassy backend: SIP over TCP is dialed through the embassy connector
  when `embassy_runtime` is active, and `do_invite_future()` returns the
  INVITE as a future for runtimes that cannot produce a tokio JoinHandle.

## 0.8.12

- Server INVITE dialogs tolerate in-dialog requests while parked in WaitAck:
  INFO, OPTIONS, UPDATE, MESSAGE, NOTIFY and REFER are dispatched to the
  application exactly as in the Confirmed state, and serving them unwinds the
  dialog back to Confirmed. Previously only BYE was accepted in WaitAck; every
  other in-dialog request was silently ignored with no response, so a lost or
  delayed 2xx-ACK (plain UDP loss, or a rolling-upgrade takeover race) left
  established dialogs unable to carry mid-call signaling - DTMF INFO blackholed
  and the peer's Timer F expired with nothing sent. A late ACK still transitions
  the dialog to Confirmed (`invite_dialog::InviteDialog::handle`,
  `server_dialog::ServerInviteDialog::handle`).


## 0.8.8

- INVITE dialogs expose the accepted peer BYE and its optional source address
  through `remote_termination_request()` when the BYE ends the dialog (#262).
- Client INVITE transactions continue receiving and acknowledging late forked
  2xx responses while cleanup BYEs complete independently (#263).
- Known INVITE dialogs check inbound CSeq at the endpoint before dispatch,
  preserving receive order when the application handles requests concurrently
  (#264).
- Outgoing in-dialog requests are ordered by CSeq through the first successful
  transport write, including retries. Ordinary provisional responses can be
  processed while another request waits to send (#265).

## 0.8.7

- embassy backend: `spawn_with_result` no longer parks its wrapper on the
  result channel after the user future completes. A blocking `send` could
  pin the whole boxed future forever when the `JoinHandle` was not drained,
  leaking the full invite state (~5.9 KB per outbound call on
  rtcembed/ESP32-S3). The result is only used for error reporting, so it is
  now `try_send`-ed.
- Client INVITE: CANCEL is sent to the live destination learned from the
  INVITE transaction (not the contact address), so cancelling after a
  proxy/forking response reaches the peer that actually holds the branch.
- SIP: `transport=udp` in a bracketed Contact URI is preserved instead of
  being dropped when the URI is parsed and printed again.
- Documentation: security policy and stream-framing advisory.

## 0.8.6

- URIs keep existing `%HH` escapes when printing the user and password
  (merged PR #257, fixes #256). Printing a parsed URI no longer escapes the
  `%` of an existing escape, so `alice%40example.com` stays the same user and
  parse/print cycles are idempotent. This affected every URI parsed and
  printed again, such as a received Contact used as the Request-URI of
  in-dialog requests.
- Typed header and URI parsers reject text outside the RFC 3261 grammar that
  would not print back to parseable output (fixes #258): a stray `>` or `"` in
  an addr-spec, `"`/`\` in unquoted auth-param values, control octets in
  header, URI or auth-param values, and hostnames containing separators such
  as `host:`. A port must be digits only instead of silently disappearing.
- RFC 3261 quoted-pairs are now supported where they were wrongly rejected:
  `realm="a\"b"` parses, the value is unescaped on parse and `"`/`\` are
  escaped again when To/From/Contact/Route/Record-Route/Service-Route display
  names and WWW/Proxy-Authenticate, Authorization, Proxy-Authorization quoted
  values are printed.
- `sip`/`sips` hosts are validated (RFC 3261 hostname characters plus widely
  deployed `_` labels, trailing dot and IDN octets); opaque URIs such as
  `tel:+1-201-555-0123` keep storing their subscriber text verbatim.

## 0.8.5

- Client INVITE transactions retain exact ACKs separately for each dialog
  identity and CSeq. Alternating forked 2xx retransmissions reuse their own
  Via branch, SDP body, routes, and destination, including after the owner
  drops the transaction. The finished cache expires with TimerCleanup.
  An unknown fork after drop is no longer acknowledged by rewriting another
  fork's ACK; keep driving the Accepted transaction to handle new forks.
  The public `last_ack` field remains the most recently prepared/sent ACK.
- INVITE dialogs accept and send UPDATE during early dialogs and while waiting
  for ACK. UPDATE replies preserve the INVITE lifecycle instead of confirming
  an unanswered call; accepted Contact refreshes still use the transaction path.
- Incoming early-dialog requests match the learned remote tag while the pending
  INVITE remains registered under its original key. Lookup and removal validate
  the full dialog identity rather than accepting an arbitrary peer tag.
- Establish the initial early-dialog state before waiting for PRACK's response,
  so an UPDATE arriving immediately after PRACK is not silently discarded.

## 0.8.4

- Transaction timers subscribe to the wakeup signal before inspecting the
  timer queue, so inserting a new earliest deadline can no longer be missed
  by a waiting timer loop (previously a task inserted into an empty timer
  queue could stall the transaction worker until the next unrelated wakeup).
- Both original UAC and UAS INVITE dialogs now reply `500` to incoming
  requests with a lower remote CSeq (RFC 3261 section 12.2.2). Previously
  UAS dialogs silently discarded them. Rejected requests do not reach the
  application or change the remote sequence/target. ACK and CANCEL remain
  exempt from dialog sequence advancement. Public signatures are unchanged.
- Dialog registries now use the complete `DialogId` (Call-ID, local tag,
  remote tag) as their key. Hyphens in these components can no longer make
  distinct dialogs collide during registration, lookup, removal, or restore.
- New `DialogLayer::dialog_ids()` enumerates structured identities. Existing
  signatures and the `DialogId` display format remain unchanged. The legacy
  `get_dialog_with(&String)` scans display strings and returns `None` for an
  ambiguous match; `all_dialog_ids()` can contain duplicate display strings.
  Applications using strings as identity keys should retain the three fields
  and use `get_dialog(&DialogId)` instead.
- In-dialog requests and successful INVITE ACKs now support strict routing
  (RFC 3261 section 12.2.1.1): the first strict route becomes the Request-URI
  and remains the network next hop; the remote target is appended to Route.
  Dialog transactions retain the original route set across authentication
  retries and target refresh, including offerless re-INVITE ACK answers.
  Route parameters and multiple values per header are preserved. Public
  signatures are unchanged; direct `Request::destination()` remains a raw
  message helper without dialog routing context.

## 0.8.2

Digest authentication interop fixes. Note: `AuthQop`'s `nc` field widened
from `u8` to `u32` (the RFC 2617 `nonce-count` is an 8-hex-digit counter; a
`u8` wrapped at `ff` and rejected `nc=00000100+`).

- Digest: emit the unquoted token form `qop=auth` in Authorization /
  Proxy-Authorization responses (RFC 2617 §3.2.1, RFC 3261 §25.1
  `message-qop`); challenges keep the quoted `qop-options` form.
- Digest: derive `-sess` algorithm HA1 as a session key,
  `H(H(A1):nonce:cnonce)` (RFC 2617 §3.2.2.2, RFC 7616 §5); previously
  `MD5-sess` / `SHA-256-sess` hashed like their non-sess variants and always
  failed verification.
- Digest: `nc` is parsed, printed, and hashed as an 8-digit **hex** counter
  (`{:08x}`); decimal re-encoding desynchronized the server counter at
  nc >= 10.
- Parsing: accept RFC 7616 hyphenated algorithm names (`SHA-256`,
  `SHA-256-sess`, `SHA-512`, `SHA-512-sess`) alongside draft-era spellings.
- Parsing: tolerate multi-option challenge qop lists (`qop="auth,auth-int"`)
  by preferring `auth` (RFC 2617 §3.2.1–§3.2.2); previously such challenges
  failed to parse and authentication could not retry.
- Tests: golden-vector digest coverage against published RFC 2617 values,
  qop-bearing end-to-end INVITE authentication, and qop/algorithm/nc parse
  edge cases.

## 0.8.1

Fourteen fixes and additions merged (#223–#236).

- Dialog: preserve confirmed sessions on in-dialog auth rejection, RFC 3261
  glare retry windows, distinct concurrent CSeq values, atomic/idempotent
  snapshot restore, credentials on restore, atomic remote CSeq validation,
  INVITE overlap/glare handling, and confirm UAC dialogs before awaiting ACK.
- SIP parsing: extension methods via `Method::Other(String)` (**breaking**:
  `Method` is no longer `Copy`), RFC 4475 URI/name-addr/Contact/Via validation,
  and Request-Line/Status-Line/core-header validation.
- Transactions: Timer J = 0 on reliable transports (RFC 3261 §17.2.2).
- Tests: PJSUA/SIPp interoperability harness and duplicate Content-Length
  regression coverage.

No other public signatures, configuration defaults, or snapshot fields changed.

## 0.8.0

Four RFC-compliance fixes merged (#216, #217, #218, #219). **No public API
signature changed** — `TransactionKey::from_request` / `from_response`,
`Received::parse`, dialog and endpoint APIs keep their signatures, and every
new item is additive. However, several behaviours became stricter or changed
toward RFC 3261; downstream code relying on the old lenient behaviour must be
reviewed. Details below.

### IPv6 & dual-stack transports (#216)

- Listeners bound to `::` explicitly set `IPV6_V6ONLY=off`, so they always
  serve IPv4 too, regardless of the OS `net.ipv6.bindv6only` sysctl (or BSD /
  Windows defaults). Binding a specific IPv6 address stays IPv6-only. To run
  separate same-port listeners per family, bind explicit addresses (`0.0.0.0`
  and a given IPv6 address), not `::` and `0.0.0.0`.
- IPv4 peers of dual-stack sockets surface as IPv4, never as
  `::ffff:a.b.c.d`, on both UDP and TCP/TLS/WebSocket accepts.
- `Via received` for IPv6 sources is written bare (`received=2001:db8::7`,
  RFC 3261 §20.42); previously it was bracketed. Bracketed forms
  (RFC 5118 §4.5, emitted by some stacks) are now accepted when parsing.
- UDP sends pick a listener that can reach the target's address family; a
  dual-stack listener serves both.
- WebSocket client URLs bracket IPv6 hosts (`ws://[2001:db8::1]:5060/`).
- New API: `platform::net::canonical_socket_addr`, `platform::net::socket_for`
  (`platform-tokio`), `UdpConnection::can_send_to`.

### Dialog target refresh (#217)

- In-dialog INVITE and UPDATE now refresh the remote target (R-URI and
  Contact) from a single, well-formed Contact — previously the Contact of
  in-dialog refreshes was ignored, so later in-dialog requests kept going to
  the stale address. Reliable INVITE provisionals refresh the target before
  PRACK is built (RFC 6141 §4.7/4.9).
- A refresh is committed only after an accepting response is actually sent
  (2xx, or reliable 1xx for INVITE); rejections (e.g. 488) and send failures
  preserve the old target, and a slow older CSeq can never overwrite a newer
  refresh. Route sets are never learned from refreshes (RFC 3261 §12.2).
- Malformed incoming Contacts on in-dialog INVITE/UPDATE (missing Contact,
  multiple Contacts, `*`, non-SIP URI) are rejected with 400 before the
  application observes the request.
- **Behaviour change**: applications that relied on in-dialog requests always
  going to the original Contact will now see them sent to refreshed targets.

### Message body framing (#218)

- `Content-Length` is validated per RFC 3261 §18.3/§25.1: exactly one per
  message (compact `l:` counts), digits only, and a truncated body is a parse
  error instead of being silently cut.
- Stream transports (TCP/TLS/WS) require `Content-Length` on every message —
  framing without it is an error (RFC 3261 §18.3). Datagram transports treat
  a missing header as "the rest of the packet is the body".
- **Behaviour change**: peers that omit `Content-Length` on stream transports
  previously appeared to work when it defaulted to zero; they are now
  rejected. Intermediaries stripping the header will surface errors.
- UDP: malformed *requests* whose routing headers are usable get a stateless
  400 (with a repeatable To tag, RFC 3261 §8.2.7); malformed responses and
  malformed ACK/CANCEL are silently discarded.

### Transaction matching (#219)

- `TransactionKey` is a structured value instead of a formatted string.
  Server transactions match on top Via branch + sent-by + method
  (RFC 3261 §17.2.3); client transactions on branch + CSeq method only
  (§17.1.3). Requests without a `z9hG4bK` cookie branch use RFC 2543
  compatibility matching (From/To tags are now optional).
- **Behaviour changes** visible to embedders:
  - `TransactionKey`'s `Display` output changed (it was an internal
    `s.INVITE_2_...` string; it is now a diagnostic struct form). It was only
    ever used in logs — nothing serialises it.
  - `TransactionKey::from_request(.., Client)` without any Via branch now
    errors (RFC 3261 §8.1.1.7 requires one); it previously produced a legacy
    key.
  - `TransactionKey::from_response(.., Server)` for a non-cookie branch now
    errors: a legacy server key cannot be recovered from a response.
  - A CANCEL that matches no transaction is answered 481 with a To tag
    (§9.2, §8.2.6.2); CANCEL retransmissions receive the cached response and
    reach the INVITE transaction's TU only once.

### Post-merge fixes

- `src/transport/tests/test_udp.rs`: socket2 0.6 removed `Socket::domain()`;
  the IPv4-family assertion now checks that an IPv4 socket refuses to bind an
  IPv6 address.
- Clippy `never_loop` in `dialog::tests::test_refer_notify` and two unused
  variables silenced; `cargo clippy --all-features --all-targets` and
  `cargo check --no-default-features --features platform-embassy` are clean.
