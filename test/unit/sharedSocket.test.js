'use strict';

const { expect } = require('chai');
const path = require('path');
const fs = require('fs');
const dgram = require('dgram');

const DtlsServer = require('../../server');
const stek = require('../../stek');

const key = fs.readFileSync(path.join(__dirname, '..', 'private.der'));
const stekKey = stek.generateStek();

describe('shared external socket', function () {
	let sharedSocket;

	beforeEach(function (done) {
		sharedSocket = dgram.createSocket('udp4');
		sharedSocket.bind(0, '127.0.0.1', done); // ephemeral port owned by the test (router stand-in)
	});

	afterEach(function (done) {
		try { sharedSocket.close(done); } catch (e) { done(); }
	});

	it('uses the injected socket instead of binding its own', function () {
		const server = new DtlsServer({ key, stek: stekKey, socket: sharedSocket });
		expect(server.dgramSocket).to.equal(sharedSocket);
		expect(server._externalSocket).to.equal(true);
		expect(server.listening).to.equal(true);
	});

	it('does not subscribe to the shared socket message event (router dispatches)', function () {
		const before = sharedSocket.listenerCount('message');
		const server = new DtlsServer({ key, stek: stekKey, socket: sharedSocket });
		expect(sharedSocket.listenerCount('message')).to.equal(before);
		expect(server).to.be.ok;
	});

	it('listen() emits listening without binding', function (done) {
		const server = new DtlsServer({ key, stek: stekKey, socket: sharedSocket });
		server.listen(5684, () => {
			done();
		});
	});

	it('close() does not close the shared socket', function (done) {
		const server = new DtlsServer({ key, stek: stekKey, socket: sharedSocket });
		server.close(() => {
			// The shared socket must still be usable after the wrapper closes.
			const addr = sharedSocket.address();
			expect(addr).to.have.property('port');
			done();
		});
	});

	it('exposes handleMessage as the router entrypoint', function () {
		const server = new DtlsServer({ key, stek: stekKey, socket: sharedSocket });
		expect(server.handleMessage).to.be.a('function');
	});

	it('drops a tls12_cid record with an unknown CID without creating a socket', function () {
		const server = new DtlsServer({ key, stek: stekKey, socket: sharedSocket });
		const cid = Buffer.alloc(server._cidLen, 0xab);
		const header = Buffer.from([25, 0xfe, 0xfd, 0x00, 0x01, 0, 0, 0, 0, 0, 1]);
		const msg = Buffer.concat([header, cid, Buffer.alloc(30)]);
		const rinfo = { address: '127.0.0.2', port: 40000, family: 'IPv4', size: msg.length };
		let unknown = null;
		let connections = 0;
		server.on('unknownCid', (cidHex, from) => { unknown = { cidHex, from }; });
		server.on('connection', () => { connections += 1; });
		let cbArgs = null;
		server.handleMessage(msg, rinfo, (...args) => { cbArgs = args; });
		expect(unknown).to.deep.equal({ cidHex: cid.toString('hex'), from: rinfo });
		expect(connections).to.equal(0);
		expect(server.sockets).to.not.have.property('127.0.0.2:40000');
		expect(cbArgs).to.deep.equal([null, false]);
	});
});
