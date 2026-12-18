# 4.2.1

* Republish of 4.2.0 without local Guardian/Cursor configuration files.

# 4.2.0

* Add `socket.cidNegotiated`: `true` only when the completed handshake
  negotiated the RFC 9146 Connection ID with the peer. `socket.cid` is set on
  every socket, so it cannot tell a CID peer from a pre-CID one.

# 4.1.2

* Fix: a `tls12_cid` record with an unknown CID from an unknown ip:port is now
  dropped instead of being fed to a new handshake socket (which always failed
  with `clientError` "SSL - An unexpected message was received from our
  peer"). The server emits `unknownCid` (`cidHex`, `rinfo`) instead.

# 4.1.1

* Upgrade bundled mbedTLS to 3.6.8 (security fixes: TLS 1.2 ClientHello and
  ClientKeyExchange over-reads, session load hardening, Spectre v1 side
  channels in AES/ECC/ECDSA). Raw Public Key patch rebased unchanged.
* Move `chai` to devDependencies.

# 4.1.0

* **Breaking:** session tickets carry `SHA-256(SPKI DER)` (32 bytes) instead of
  the peer public key DER. After a ticket resume, `socket.publicKey` /
  `socket.publicKeyPEM` are empty; use the new `socket.ticketKeyHash` for
  application identity lookup (`deviceKeys.keyHash`). Legacy tickets fail
  parse and force a full handshake.

# 4.0.0

* **Breaking:** replace the custom JS/native session-resume, IP-change and
  renegotiation machinery with native DTLS 1.2 mechanisms:
  * Session resume is now native mbedTLS session tickets, encrypted/decrypted
    with a fixed, externally supplied STEK (see `stek.js`) so tickets survive
    server restarts and are honored by any instance sharing the same STEK.
    `DtlsServer` now requires a `stek`/`stekFile` option (or `DTLS12_STEK`/
    `DTLS12_STEK_FILE` env var).
  * IP address changes are now handled via Connection ID (RFC 9146) instead of
    the `IP_CHANGE_CONTENT_TYPE` wire hack: each socket exposes a `cid`, and
    the server re-routes records arriving from a new ip:port that carry a
    known CID, via the new `socket.updatePeer()`.
  * Removed: `SessionWrap` (native + JS), `socket.resumeSession()`,
    `socket.renegotiate()`, `socket.session`, `server.resumeSocket()`,
    `server._handleIpChange()`, `server._forceDeviceRehandshake()`,
    `server._attemptResume()`, the `newSession`/`resumeSession`/`lookupKey`/
    `renegotiate`/`forceDeviceRehandshake` events, and `IP_CHANGE_CONTENT_TYPE`.
  * Added: `socket.cid`, `socket.sessionReused`, `socket.updatePeer()`,
    `server.mbedServer.ticketLifetime`, `stek.js`.
* Patched the vendored mbedTLS 2.22.0 Connection ID implementation from
  `draft-ietf-tls-dtls-connection-id-05` to the final RFC 9146 wire format
  (extension number and AEAD/MAC additional-data layout) for interop with
  RFC 9146 clients, without upgrading to mbedTLS 3.x.
* The HelloVerifyRequest cookie mechanism (`MBEDTLS_SSL_COOKIE_C`) is
  unchanged.

# 2.5.0 - 29 Jan 2019

* updating mbedtls submodule to 2.9.0

# 2.4.7 - 20 Nov 2017

* increased the maximum DTLS packet size from 768 to 800 bytes

# 2.4.4

* Add some debug loggin

# 2.4.3

* Fix copy-pasta bug

# 2.4.2

* Only handle as an IP change if the IP actually changed.

# 2.4.1

* Remove debug code.

# 2.4.0

* Handle DTLS packets with content type of 254 as IP change packets.

# 2.3.4

* Fix `getConnections` callback.

# 2.3.3

* Set `selfRestored` property on socket instead of passing through events.

# 2.3.2

* Include flag in `secureConnection` event indicating the connection was self restored.

# 2.3.1

* Guard `resumeSession` by checking for `mbedSocket`.

# 2.3.0

* Add `resumeSocket` method to server. This allows socket resumption without needing to receive a message.

# 2.2.9

* Properly unset flags on reset

# 2.2.8

* Allow undefined buffer receive calls

# 2.2.7

* Check for valid receive buffer

# 2.2.6

* Filter obviously invalid packets based on size

# 2.2.5

* Don't send alerts on any invalid MAC

# 2.2.4

* Add options to turn on/off sending `close_notify` alerts

# 2.2.3

* Fix segfault caused by accessing SessionWrap variables directly

# 2.2.2

* Fix invalid access to `msg.length` on `socket.receive`

# 2.2.1

* Do not consider session resumed unless message is understood

# 2.2.0

* Add session resumption and renegotiation support

# 2.1.1

* Emit `connection` event when receiving first message from a source ip/port quartet.

# 2.1.0

* Handle client reconnecting on the same host/port quartet

# 2.0.4

* Add null terminating byte for PEM encoded keys

# 2.0.3

* Fix npm publish

# 2.0.2

* Increase max content to 768 bytes
* Add time information to debug output
* Add setter for `handshakeTimeoutMin`

# 2.0.1

* Fix `debug` argument
* Remove test certs

# 2.0.0

* Remove public key as an argument because it can be derived from the private key

# 1.3.6

* Update mbedtls that queues Finished messages in more states for a server
* Handle socket binding errors
* Remove special state checking code

# 1.3.5

* Update mbedtls that plays nice with GCC

# 1.3.4

* Return `int` from `DtlsSocket::close` that indicates when a close alert will not be sent.
* Use direct form of callbacks from C++

# 1.3.3

* Fix send callback handling to prevent deadlock

# 1.3.2

* Fix `publicKeyPEM` property

# 1.3.1

* Update mbedtls to fix queueing corner cases

# 1.3.0

* Update mbedtls that queues out-of-sequence handshake messages and has better raw public key support.

# 1.2.1

* Allow sockets a chance to send closing alerts on server close

# 1.2.0

* change `DtlsSocket` into a `stream.Duplex`

# 1.1.1

* add `publicKeyPEM` on the socket to retrieve the public key in PEM format.

# 1.1.0

* change `socket.address` and `socket.port` to `socket.remoteAddress` and `socket.remotePort`

# 1.0.0

* Initial release
