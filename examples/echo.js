'use strict';

var path = require('path');
var dtls = require('../index');
var stek = require('../stek');

const opts = {
	key: path.join(__dirname, '../test/private.der'),
	// A real deployment must use a FIXED STEK (env var / secret manager) so
	// tickets survive restarts and are shared across instances - see stek.js.
	// A freshly generated one is used here only because this is a throwaway
	// example process.
	stek: stek.generateStek(),
	debug: 5,
	handshakeTimeoutMin: 3000
};

const dtlsserver = dtls.createServer(opts, socket => {
	console.log(`secure connection from ${socket.remoteAddress}:${socket.remotePort} ` +
		`(cid=${socket.cid && socket.cid.toString('hex')}, sessionReused=${socket.sessionReused})`);
	socket.on('data', msg => {
		//console.log('received:', msg.toString('utf8'));
		socket.write(msg);
		if (msg.toString('utf8').indexOf('close') === 0) {
			console.log('closing');
			dtlsserver.close();
		}
	});
	socket.once('error', (err) => {
		console.error(`socket error on ${socket.remoteAddress}:${socket.remotePort}: ${err}`);
	});
	socket.once('close', () => {
		console.log(`closing socket from ${socket.remoteAddress}:${socket.remotePort}`);
	});
});
dtlsserver.on('clientError', err => {
	console.error(`clientError: ${err}`);
});
dtlsserver.on('error', err => {
	console.error(`server error: ${err}`);
});
dtlsserver.on('listening', () => {
	const addr = dtlsserver.address();
	console.log(`dtls listening on ${addr.address}:${addr.port}`);
});
dtlsserver.listen(5683);
