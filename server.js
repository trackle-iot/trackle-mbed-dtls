'use strict';

// DTLS 1.2 server (mbedTLS) with RFC 9146 Connection ID and native, stateless
// session tickets. Structurally mirrors the sibling trackle-wolf-dtls
// DtlsServer (DTLS 1.3/wolfSSL) so both wrappers can sit behind the same
// demux router / CoAP-device layer:
//   - Resume is native mbedTLS session tickets with a FIXED STEK loaded from
//     config (see stek.js). There is NO custom JS-level session cache and NO
//     per-device Redis blob; the old 'resumeSession'/'lookupKey' events and
//     resumeSocket()/'forceDeviceRehandshake' machinery do not exist anymore.
//   - IP change is handled by Connection ID (RFC 9146), exposed as
//     socket.cid, with the same _cidSockets/updatePeer() pattern as the 1.3
//     wrapper.
// Differences that remain, because they don't apply/aren't possible on the
// DTLS 1.2 side:
//   - The DTLS 1.2 HelloVerifyRequest cookie mechanism (unrelated to CID or
//     tickets, unaffected by this) has no equivalent needed on the 1.3 side.
//   - sendServerCertificate lets the app skip sending the server cert during
//     the handshake (DTLS 1.2 RPK-specific option); DTLS 1.3 always sends it.
//   - There is no per-socket sendSessionTicket(deviceId): mbedTLS writes the
//     ticket synchronously as part of the handshake itself (no post-handshake
//     ticket message like TLS 1.3's), at a point where the client is already
//     authenticated via its raw public key but the app-layer deviceID is not
//     yet known. The ticket carries SHA-256(SPKI DER) instead; after a
//     ticket-based resume socket.ticketKeyHash exposes it for
//     deviceKeys.keyHash lookup. socket.publicKey/publicKeyPEM are only
//     populated after a full handshake (from the live RPK Certificate).
//
// This wrapper always expects to be driven by an external demux router via
// handleMessage(); it can also bind its own socket for standalone use/testing.

var dgram = require('dgram');
var fs = require('fs');
var EventEmitter = require('events').EventEmitter;

var DtlsSocket = require('./socket');
var stek = require('./stek');
var mbed = require('bindings')('node_mbed_dtls.node');

const ALERT_CONTENT_TYPE = 21;
const DUMB_PING_CONTENT_TYPE = 112;
// Outer content type of a DTLS 1.2 record carrying a Connection ID (RFC 9146,
// "tls12_cid"). The real content type is only known after decryption.
const TLS12_CID_CONTENT_TYPE = 25;
// Byte offset of the CID within a tls12_cid record:
// type(1) + version(2) + epoch(2) + sequence_number(6) = 11.
const CID_RECORD_OFFSET = 11;

class DtlsServer extends EventEmitter {
	constructor(options) {
		super();
		this.options = options = Object.assign({
			sendClose: true
		}, options);
		this.sockets = {};
		// CID -> { socket, key } map for CID-based IP-change routing (in-memory
		// only, not persisted — cross-instance IP changes fall back to ticket
		// resume, same as the DTLS 1.3 sibling wrapper).
		this._cidSockets = new Map();
		this._onMessage = this._onMessage.bind(this);
		this.listening = false;

		if (options.socket) {
			// Shared/external dgram socket (demux router scenario): the router
			// owns the socket lifecycle (bind/close) and dispatches each datagram
			// to handleMessage(). We must NOT bind, listen, or close it here, and
			// we must NOT subscribe to its 'message' event (the router decides
			// which wrapper handles each packet).
			this.dgramSocket = options.socket;
			this._externalSocket = true;
			this.listening = true;
		} else {
			this.dgramSocket = dgram.createSocket('udp4');
			this.dgramSocket.on('message', this._onMessage);
			this.dgramSocket.once('listening', () => {
				this.listening = true;
				this.emit('listening');
			});
			this.dgramSocket.once('error', err => {
				this.emit('error', err);
				this._closeSocket();
			});
			this.dgramSocket.once('close', () => {
				this._socketClosed();
			});
		}

		let key = Buffer.isBuffer(options.key) ? options.key : fs.readFileSync(options.key);
		// likely a PEM encoded key, add null terminating byte
		// 0x2d = '-'
		if (key[0] === 0x2d && key[key.length - 1] !== 0) {
			key = Buffer.concat([key, Buffer.from([0])]);
		}

		// Fixed STEK from config/env. Throws early (fail-fast) if missing/invalid,
		// because without it resume across restart/instances breaks silently.
		const stekKey = stek.loadStek(options);

		this.mbedServer = new mbed.DtlsServer(key, stekKey, options.debug || 0);
		this._cidLen = this.mbedServer.cidLength;

		if (options.handshakeTimeoutMin) {
			this.mbedServer.handshakeTimeoutMin = options.handshakeTimeoutMin;
		}
		if (options.handshakeTimeoutMax) {
			this.mbedServer.handshakeTimeoutMax = options.handshakeTimeoutMax;
		}
		if (typeof options.ticketLifetime === 'number') {
			this.mbedServer.ticketLifetime = options.ticketLifetime;
		}
		let sendServerCertificate = 0; // default skip send certificate to client
		if (options.sendServerCertificate) {
			sendServerCertificate = 1;
		}
		this.mbedServer.sendServerCertificate = sendServerCertificate;
	}

	listen(port, hostname, callback) {
		if (this._externalSocket) {
			// The shared socket is bound/owned by the router; nothing to bind here.
			if (typeof hostname === 'function') {
				callback = hostname;
			}
			if (callback) {
				this.once('listening', callback);
			}
			process.nextTick(() => this.emit('listening'));
			return;
		}
		this.dgramSocket.bind(port, hostname, callback);
	}

	// Public entrypoint for an external demux router to feed datagrams in.
	// Mirrors the internal _onMessage(msg, rinfo, cb) signature.
	handleMessage(msg, rinfo, cb) {
		return this._onMessage(msg, rinfo, cb);
	}

	close(callback) {
		if (callback) {
			this.once('close', callback);
		}
		this._closing = true;
		this._closeSocket();
	}

	address() {
		return this.dgramSocket.address();
	}

	getConnections(callback) {
		var numConnections = Object.keys(this.sockets).filter(skey => {
			return this.sockets[skey] && this.sockets[skey].connected;
		}).length;
		process.nextTick(() => callback(numConnections));
	}

	_debug() {
		if (this.options.debug) {
			console.log(...arguments);
		}
	}

	_onMessage(msg, rinfo, cb) {
		const key = `${rinfo.address}:${rinfo.port}`;
		this._debug(key, msg);

		let client = this.sockets[key];

		if (msg.length > 0 && msg[0] === ALERT_CONTENT_TYPE) {
			this._debug('ALERT_CONTENT_TYPE', key);
			if (client) {
				client.end();
				delete this.sockets[key];
			} else if (cb) {
				cb(null, false);
			}
			return;
		}

		// Dumb ping is a single byte with no room for a CID, so it is matched
		// purely by ip:port. If the device's IP changed since the last real
		// record, the ping is simply dropped until a real CID-bearing record
		// re-establishes routing for the new address - same accepted
		// limitation as the DTLS 1.3/wolfSSL sibling wrapper.
		if (msg.length === 1 && msg[0] === DUMB_PING_CONTENT_TYPE) {
			if (client) {
				client.emit('dumbPing');
				if (cb) {
					cb(client, true);
				}
			} else if (cb) {
				cb(null, false);
			}
			return;
		}

		// Device-restart detection: a DTLS ClientHello always uses the legacy
		// record header (content-type 0x16, epoch 0x0000 at bytes 3-4).  If a
		// connected socket already exists for this ip:port and we receive such a
		// record, the device has restarted and is starting a new handshake from
		// the same address.  Feed the packet to the old mbedTLS session would
		// cause it to be ignored (the session expects post-handshake epoch
		// traffic, not a new ClientHello).  Instead, tear down the stale socket
		// immediately and let the new handshake proceed on a fresh socket —
		// same pattern as trackle-wolf-dtls.
		if (client && client.connected &&
				msg.length >= 5 &&
				msg[0] === 0x16 &&          // DTLS Handshake record type
				msg[3] === 0x00 && msg[4] === 0x00) {  // epoch 0 → new handshake
			this._debug(`device restart detected on ${key}: replacing stale connected socket`);
			const stale = client;
			stale.sendClose = false;    // device is gone; skip close_notify
			delete this.sockets[key];   // unregister before _end() fires 'close'
			stale._end();
			client = null;
		}

		if (!client &&
				msg.length >= CID_RECORD_OFFSET + this._cidLen &&
				msg[0] === TLS12_CID_CONTENT_TYPE) {
			const cidHex = msg.slice(CID_RECORD_OFFSET, CID_RECORD_OFFSET + this._cidLen).toString('hex');
			const entry = this._cidSockets.get(cidHex);
			if (entry) {
				const oldKey = entry.key;
				if (oldKey !== key) {
					const [oldAddress, oldPortStr] = oldKey.split(':');
					const oldRinfo = { address: oldAddress, port: parseInt(oldPortStr, 10) };
					this._debug(`CID IP-change: ${oldKey} -> ${key}`);
					if (this.sockets[oldKey] === entry.socket) {
						delete this.sockets[oldKey];
					}
					entry.socket.updatePeer(rinfo, oldRinfo);
					this.sockets[key] = entry.socket;
					entry.key = key;
				}
				client = entry.socket;
			} else {
				// No session owns this CID here (expired, closed, or held by
				// another instance). A fresh socket would only fail the
				// handshake with "unexpected message".
				this._debug(`unknown CID ${cidHex} from ${key}, dropping`);
				this.emit('unknownCid', cidHex, rinfo);
				if (cb) {
					cb(null, false);
				}
				return;
			}
		}

		if (!client) {
			this.sockets[key] = client = this._createSocket(rinfo);
		}

		if (cb) {
			// we cork because we want the callback to happen
			// before the implications of the message do
			client.cork();
			const received = client.receive(msg);
			cb(client, received);
			client.uncork();
		} else {
			client.receive(msg);
		}
	}

	_createSocket(rinfo) {
		var client = new DtlsSocket(this, rinfo.address, rinfo.port);
		client.sendClose = this.options.sendClose;
		this._attachToSocket(client);
		return client;
	}

	_attachToSocket(client) {
		client.once('error', (err) => {
			if (!client.connected) {
				this.emit('clientError', err, client);
			}
		});
		client.once('close', () => {
			const key = `${client.remoteAddress}:${client.remotePort}`;
			// Guard: only delete if this socket is still the current owner of
			// the key. A CID-tracked IP change can move a socket to a new key
			// while a stale 'close' for its old key is still in flight. A device
			// restart from the same ip:port also creates a replacement socket at
			// the same key before this event fires.
			if (this.sockets[key] === client) {
				delete this.sockets[key];
			}
			// Clean up the CID mapping too (same guard: the CID entry must
			// still point to this socket).
			const cid = client.cid;
			if (cid && cid.length > 0) {
				const cidHex = cid.toString('hex');
				const entry = this._cidSockets.get(cidHex);
				if (entry && entry.socket === client) {
					this._cidSockets.delete(cidHex);
				}
			}
			if (this._closing && Object.keys(this.sockets).length === 0) {
				this._closeSocket();
			}
		});
		client.once('reconnect', socket => {
			const key = `${client.remoteAddress}:${client.remotePort}`
			// treat like a brand new connection
			socket.reset();
			this._attachToSocket(socket);
			this.sockets[key] = socket;
		});

		// After the handshake, register the CID for routing future records
		// that arrive from a different ip:port (CID-based IP change).
		client.once('secureConnect', () => {
			const cid = client.cid;
			if (cid && cid.length > 0) {
				const cidHex = cid.toString('hex');
				const key = `${client.remoteAddress}:${client.remotePort}`;
				this._cidSockets.set(cidHex, { socket: client, key });
				this._debug('CID registered', cidHex, 'for', key);
			}
			this.emit('secureConnection', client);
		});

		this.emit('connection', client);
	}

	_endSockets() {
		if (this.dgramSocket && !this._externalSocket) {
			// Only detach our own listener; with a shared socket we never
			// subscribed to 'message' (the router dispatches) and we must not
			// disturb the other wrapper sharing the same socket.
			this.dgramSocket.removeListener('message', this._onMessage);
		}
		this.dgramSocket = null;
		const sockets = Object.keys(this.sockets);
		sockets.forEach(skey => {
			const s = this.sockets[skey];
			if (s) {
				s.end();
			}
		});
		this.sockets = {};
		this._cidSockets.clear();
	}

	_socketClosed() {
		this.listening = false;
		this._endSockets();
		this.emit('close');
		this.removeAllListeners();
	}

	_closeSocket() {
		if (this._externalSocket) {
			// We don't own the shared socket: just tear down our client sockets
			// and emit 'close' without closing the underlying dgram socket.
			process.nextTick(() => {
				this._socketClosed();
			});
			return;
		}

		if (!this.listening) {
			process.nextTick(() => {
				this._socketClosed();
			});
			return;
		}

		if (this.dgramSocket) {
			this.dgramSocket.close();
		}
	}
}

module.exports = DtlsServer;
