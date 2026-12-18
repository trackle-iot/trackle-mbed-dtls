'use strict';

// DTLS 1.2 client socket (mbedTLS). Structurally mirrors the sibling
// trackle-wolf-dtls DtlsSocket (DTLS 1.3/wolfSSL): same cid/sessionReused/
// updatePeer() shape. See server.js for the remaining differences between
// the two wrappers (cookie mechanism, sendServerCertificate, resume identity
// via ticketKeyHash instead of ticketDeviceId).

const stream = require('stream');

var mbed = require('bindings')('node_mbed_dtls.node');

const HANDSHAKE_LOOP_INTERVAL = 500; // ms
const HANDSHAKE_TIMEOUT_MAX = 60000; // ms

const MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY = -0x7880;
const MBEDTLS_ERR_SSL_CLIENT_RECONNECT = -0x6780;

class DtlsSocket extends stream.Duplex {
	constructor(server, address, port) {
		super({ allowHalfOpen: false });
		this.server = server;
		this.dgramSocket = server.dgramSocket;
		this.remoteAddress = address;
		this.remotePort = port;
		this._hadError = false;
		this._sendClose = true;
		const key = `${address}:${port}`;
		this._handshakeLoop;
		this._handshakeLoopTimeout = new Date().getTime();

		try {
			this.mbedSocket = new mbed.DtlsSocket(server.mbedServer, key,
				this._sendEncrypted.bind(this),
				this._handshakeComplete.bind(this),
				this._error.bind(this));

			// handshake control loop: it calls the mbedtls receiveData like a loop in order to:
			// 1) increase dtls timeout counters for packet retransmission
			// 2) close socket after handshake max timeout if something goes wrong
			this._handshakeLoop = setInterval(() => {
				this.mbedSocket.receiveData("");
				if (new Date().getTime() - this._handshakeLoopTimeout >= HANDSHAKE_TIMEOUT_MAX) {
					this._end();
				}
			}, HANDSHAKE_LOOP_INTERVAL);
		} catch (error) {
			// Don't _error() here because that method assumues we've had
			// an active socket at some point which is not the case here.
			this.emit('error', error);
			if(this._handshakeLoop) {
				clearInterval(this._handshakeLoop);
			}
		}
	}

	get publicKey() {
		return (this.mbedSocket && this.mbedSocket.publicKey) || Buffer.alloc(0);
	}
	get publicKeyPEM() {
		return (this.mbedSocket && this.mbedSocket.publicKeyPEM) || Buffer.alloc(0);
	}
	// SHA-256(SPKI DER) from the session ticket on a ticket-based resume
	// (Buffer of 32 bytes), or empty Buffer otherwise. Used by devices-server
	// to resolve deviceID via deviceKeys.keyHash. publicKey/publicKeyPEM are
	// empty after resume; they remain available after a full handshake.
	get ticketKeyHash() {
		return (this.mbedSocket && this.mbedSocket.ticketKeyHash) || Buffer.alloc(0);
	}
	get outCounter() {
		return this.mbedSocket && this.mbedSocket.outCounter;
	}
	// RFC 9146 Connection ID of this connection (Buffer), or undefined before
	// the socket has been created. This is the server's own RX CID (what the
	// peer must send to reach us), used by server.js for CID-based routing
	// when the peer's ip:port changes.
	get cid() {
		return this.mbedSocket && this.mbedSocket.cid;
	}
	// True once a completed handshake negotiated the CID with the peer.
	// `cid` is set even when the peer did not negotiate it.
	get cidNegotiated() {
		return (this.mbedSocket && this.mbedSocket.cidNegotiated) || false;
	}
	// True if the completed handshake was a native session-ticket resumption
	// rather than a full handshake. On resume, use ticketKeyHash (not
	// publicKeyPEM) for application identity lookup.
	get sessionReused() {
		return (this.mbedSocket && this.mbedSocket.sessionReused) || false;
	}

	get sendClose() {
		return this._sendClose;
	}
	set sendClose(value) {
		this._sendClose = value;
	}

	// Update the peer address after a CID-tracked IP change. Called by
	// server.js once it observes the same CID from a new ip:port. Purely a
	// JS-side bookkeeping update: the native HelloVerifyRequest cookie is
	// only checked during the initial handshake and is unaffected by this.
	updatePeer(rinfo, oldRinfo) {
		this.remoteAddress = rinfo.address;
		this.remotePort = rinfo.port;
		this.emit('ipChanged', oldRinfo);
	}

	_read() {
		// TODO implement way to stop/start reading?
		// do nothing since chunk pushing is async
	}

	_write(chunk, encoding, callback) {
		if (!this.mbedSocket) {
			return callback(new Error('no mbed socket'));
		}

		this._sendCallback = callback;
		this.mbedSocket.send(chunk);
	}

	_sendEncrypted(msg) {
		// store the callback here because '_write' might be called
		// again before the underlying socket finishes sending
		const sendCb = this._sendCallback;
		this._sendCallback = null;
		const sendFinished = (err) => {
			if (sendCb) {
				sendCb(err);
			}
			if (this._clientEnd) {
				this._finishEnd();
			}
		};

		// make absolutely sure the socket will let us send
		if (!this.dgramSocket) {
			process.nextTick(() => {
				sendFinished(new Error('no underlying socket'));
			});
			return;
		}

		this.emit('send', msg.length);
		this.dgramSocket.send(msg, 0, msg.length, this.remotePort, this.remoteAddress, sendFinished);
	}

	_handshakeComplete() {
		this.connected = true;
		this.emit('secureConnect');
		if (this._handshakeLoop) {
			clearInterval(this._handshakeLoop);
		}
	}

	_error(code, msg) {
		if (code === MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY) {
			this._end();
			return;
		}

		if (code === MBEDTLS_ERR_SSL_CLIENT_RECONNECT) {
			this.emit('reconnect', this);
			process.nextTick(() => {
				this.receive();
			});
			return;
		}

		this._hadError = true;
		if (this._sendCallback) {
			this._sendCallback(code);
			this._sendCallback = null;
		} else {
			this.emit('error', new Error(msg));
		}
		this._end();
	}

	receive(msg) {
		if (!this.mbedSocket) {
			return false;
		}
		if (msg && msg.length < 4) {
			return false;
		}

		this.emit('receive', (msg && msg.length) || 0);
		let data;

		try {
			// We keep getting an 'unknown error' thrown from this call
			// but we cannot figure out where in the native code it is
			// coming from.
			data = this.mbedSocket.receiveData(msg);
		} catch (error) {
			// based on DTLS debug logs, this error is what mbed-tls should be giving us
			// @TODO find a way to get this message from mbed-tls
			this.server.emit('clientError', new Error('mbed-dtls receive error'), this);
			// uncomment to disconnect the device
			// this.emit('error', new Error('mbed-tls receive error'));
			this._hadError = true;
			this._end();
		}

		if (data) {
			let dataLength = Buffer.alloc(2);
			dataLength.writeInt16BE(data.length);
			const chunk = Buffer.concat([dataLength, data]);
			this.push(chunk);
			return true;
		}
		return false;
	}

	// Close the DTLS socket.
	//   end()                              → close_notify if sendClose
	//   end({ alert: false })              → silent teardown (no alert)
	//   end({ alert: { level, description } }) → that alert, no close_notify
	end(opts) {
		if (this._resetting) {
			return;
		}
		this._clientEnd = true;
		const alert = opts && Object.prototype.hasOwnProperty.call(opts, 'alert')
			? opts.alert
			: undefined;
		this._end(alert);
	}

	reset() {
		this._resetting = true;
		this.emit('close', false);
		this.removeAllListeners();
		this._resetting = false;
		this.connected = false;
		if (this._handshakeLoop) {
			clearInterval(this._handshakeLoop);
		}
	}

	// alert:
	//   undefined → honour sendClose (close_notify or nothing)
	//   false     → no alert
	//   { level, description } → sendAlert instead of close_notify
	_end(alert) {
		if (this._ending) {
			return;
		}
		this._ending = true;

		super.end();
		this.push(null);

		let noSend = true;
		if (this.mbedSocket) {
			if (alert &&
					typeof alert === 'object' &&
					typeof alert.level === 'number' &&
					typeof alert.description === 'number') {
				noSend = this.mbedSocket.sendAlert(alert.level, alert.description);
			} else if (alert !== false && this._sendClose) {
				noSend = this.mbedSocket.close();
			}
		}

		this.emit('closing');
		this.mbedSocket = null;
		if (this._handshakeLoop) {
			clearInterval(this._handshakeLoop);
		}
		if (noSend || !this._clientEnd) {
			this._finishEnd();
		}
	}

	_finishEnd() {
		this.dgramSocket = null;
		this.server = null;
		this.emit('close', this._hadError);
		this.removeAllListeners();
	}
}

module.exports = DtlsSocket;
