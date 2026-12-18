# trackle-mbed-dtls

DTLS 1.2 server (mbedTLS) with Raw Public Key (RFC 7250), stateless session
tickets backed by a **fixed STEK**, and Connection ID (RFC 9146, patched into
this mbedTLS 2.22 vendor tree - see "Connection ID patch" below). It exposes
the same JS API shape as the sibling `trackle-wolf-dtls` (DTLS 1.3) so both
can sit behind one demux router while the CoAP/device layer stays agnostic.

## Setup

mbedTLS is vendored as a git submodule:

```bash
git submodule update --init mbedtls
```

If you don't run this, the mbedtls directory will be empty, causing
`no rule for target aes.o` errors when building.

## Building

```bash
npm install     # or: npm run build
npm test
```

## Usage

```js
const dtls = require('trackle-mbed-dtls');

const server = dtls.createServer({
  key: '/path/to/server-key.der',   // server RPK private key (PEM or DER)
  stek: process.env.DTLS12_STEK,    // base64/hex 48-byte fixed STEK (see below)
  // or stekFile: '/path/to/stek',  // or DTLS12_STEK / DTLS12_STEK_FILE env
  ticketLifetime: 7 * 24 * 60 * 60, // optional, seconds (default 7 days)
  socket: sharedDgramSocket,        // optional: shared socket from a demux router
});

server.on('secureConnection', sock => {
  // sock.publicKeyPEM (full HS), sock.ticketKeyHash (resume), sock.cid,
  // sock.sessionReused, sock.write(...), sock.on('data', ...)
});

server.listen(5684);
```

### Server

- Events: `listening`, `connection`, `secureConnection`, `clientError`,
  `unknownCid` (`cidHex`, `rinfo`), `close`.
- Methods: `listen()`, `close()`, `address()`, `getConnections()`,
  `handleMessage(msg, rinfo, cb)` (entrypoint for an external demux router).
- Options: `key`, `stek`/`stekFile`, `ticketLifetime`, `handshakeTimeoutMin`,
  `handshakeTimeoutMax`, `sendServerCertificate`, `debug`, `socket`.

### Socket (Duplex)

- `publicKey` / `publicKeyPEM`: the peer's raw public key after a **full**
  handshake. Empty after a ticket-based resume (RPK is not restored from
  the ticket).
- `ticketKeyHash`: SHA-256 of the peer's SPKI DER (Buffer, 32 bytes) after a
  ticket-based resume; empty otherwise. Use this for `deviceKeys.keyHash`
  lookup to resolve `deviceID`.
- `cid`: this connection's RFC 9146 Connection ID (Buffer). Used internally
  by the server for CID-based routing when the peer's ip:port changes. It is
  set on every socket, whether or not the peer negotiated it.
- `cidNegotiated`: `true` after a completed handshake in which the peer
  negotiated the CID (`mbedtls_ssl_get_peer_cid()`); `false` before the
  handshake and for peers without CID support.
- `sessionReused`: `true` if the completed handshake was a session-ticket
  resume rather than a full handshake.
- `updatePeer(rinfo, oldRinfo)`: called by the server when it detects the
  same CID arriving from a new ip:port; updates `remoteAddress`/`remotePort`
  and emits `'ipChanged'`.
- `send`/`write`, `end`, `receive`, `outCounter`, `sendClose`.

## Fixed STEK (Session Ticket Encryption Key)

The STEK is **static, identical on every instance**, provided via config
exactly like the server private key. Generate one once:

```js
const { generateStek } = require('trackle-mbed-dtls/stek');
console.log(generateStek().toString('base64')); // store in config / secret manager
```

Layout: 48 bytes = 16-byte key name + 32-byte AES-256 key. No rotation, no
Redis, no timers. Emergency rotation = change the value and redeploy
(invalidates all outstanding tickets; clients fall back to a full handshake).

This replaces mbedTLS's built-in `mbedtls_ssl_ticket_setup()`, which generates
random keys held only in RAM (tickets would stop working on every restart and
would not be portable across instances). The custom ticket write/parse
callbacks are implemented in `src/DtlsServer.cc` with AES-256-GCM, using the
same 48-byte wire shape as `trackle-wolf-dtls/stek.js` (env vars are
intentionally named differently - `DTLS12_STEK`/`DTLS12_STEK_FILE` here vs
`DTLS13_STEK`/`DTLS13_STEK_FILE` there - since the two ticket wire formats are
not interoperable).

Security note: unlike the DTLS 1.3/PSK+(EC)DHE resume on the sibling project,
a DTLS 1.2 ticket resume reuses the original master secret directly (no fresh
(EC)DHE), so a leaked STEK plus a captured ticket and its resumed traffic
would allow decryption of that traffic. Treat the STEK with the same care as
the server private key.

## Connection ID (RFC 9146)

Every socket generates and advertises a fixed-length (10-byte) CID at setup
time via `mbedtls_ssl_set_cid()`. `server.js` tracks `cid -> socket` in memory
and, when it sees a `tls12_cid` record (content type 25) from an unknown
ip:port whose embedded CID matches a known connection, re-routes it to that
socket and calls `updatePeer()` instead of starting a new handshake. This is
in-memory only and does not survive a restart or move across instances - a
cross-instance/restart IP change falls back to a full handshake (with ticket
resume, if the STEK is shared). A `tls12_cid` record whose CID is not known is
dropped without creating a socket, and the server emits `unknownCid`.

### Connection ID patch (draft-05 -> RFC 9146 final)

This vendored mbedTLS 2.22.0 only implements
`draft-ietf-tls-dtls-connection-id-05`, whose wire format differs from the
final RFC 9146 in two ways patched in this tree:

- `MBEDTLS_TLS_EXT_CID` in `mbedtls/include/mbedtls/ssl.h`: extension number
  changed from the draft's `254` to the RFC's assigned `54`.
- `ssl_extract_add_data_from_record()` in `mbedtls/library/ssl_msg.c`: the
  AEAD/MAC additional-data layout changed to RFC 9146 section 5's
  `seq_num_placeholder + tls12_cid + cid_length + tls12_cid + version + epoch
  + sequence_number + cid + length_of_DTLSInnerPlaintext` (23 + CID length
  bytes, up from the draft's 13 + 1 + CID length).

Both changes are commented in place with references to the RFC and to
upstream mbedTLS PR #6264, which made the same change for later mbedTLS
versions.

## What changed vs the old resume/renegotiate design

The old custom JS/native session-resume, IP-change and renegotiation
machinery (`SessionWrap`, `resumeSession`/`renegotiate` on the socket,
`resumeSocket`/`_handleIpChange`/`_forceDeviceRehandshake`/`_attemptResume` on
the server, the `newSession`/`resumeSession`/`lookupKey`/`renegotiate` events)
has been removed entirely in favor of the native mechanisms above:

- Session resume: native mbedTLS session tickets (fixed STEK) instead of a
  JS-driven session cache/lookup. Tickets carry `SHA-256(SPKI DER)`; the
  app resolves `deviceID` via `socket.ticketKeyHash` → `deviceKeys.keyHash`.
- IP change: RFC 9146 Connection ID instead of the `IP_CHANGE_CONTENT_TYPE`
  wire hack and unilateral server-side session move.

The DTLS 1.2 HelloVerifyRequest cookie mechanism (`MBEDTLS_SSL_COOKIE_C`,
unrelated to either of the above) is unchanged.
