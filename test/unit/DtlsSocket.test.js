'use strict';

const chai = require('chai')
const fs = require('fs');
const path = require('path');
const should = require('should');
const sinon = require('sinon');
const assert = require('assert');
const crypto = require('crypto');

const expect = chai.expect;

const serverKey = fs.readFileSync(path.join(__dirname, '..', 'private.der'));
// 48-byte fixed STEK (16-byte name + 32-byte AES-256 key), see stek.js.
const serverStek = crypto.randomBytes(48);
const { DtlsSocket, DtlsServer } = require('bindings')('node_mbed_dtls.node');


describe('DtlsSocket', function() {
	describe('exports', function () {
		it('should exist', function () {
			expect(DtlsSocket).to.be.a('function');
		});

		it('should be named correctly', function () {
			expect(DtlsSocket.name).to.equal('DtlsSocket');
		});
	});

	describe('constructor', function () {
		const ip = '123.45.67.89';
		let server;
		let sendCb;
		let handshakeCb;
		let errorCb;

		beforeEach(function () {
			server = new DtlsServer(serverKey, serverStek);
			sendCb = sinon.stub();
			handshakeCb = sinon.stub();
			errorCb = sinon.stub();
		});

		it('should throw if constructed with no arguments', function () {
			expect(() => { new DtlsSocket() }).to.throw();
		});

		it('should throw if called as a function', function () {
			expect(() => { DtlsSocket(key) }).to.throw();
		});

		it('should construct correctly given all arguments', function () {
			expect(new DtlsSocket(server, '123.45.67.89', sendCb, handshakeCb, errorCb)).to.be.instanceOf(DtlsSocket);
		});

		it('should expose a fixed-length cid Buffer matching the server cidLength', function () {
			const socket = new DtlsSocket(server, '123.45.67.89', sendCb, handshakeCb, errorCb);
			expect(Buffer.isBuffer(socket.cid)).to.equal(true);
			expect(socket.cid.length).to.equal(server.cidLength);
		});

		it('should have cidNegotiated === false before any handshake', function () {
			const socket = new DtlsSocket(server, '123.45.67.89', sendCb, handshakeCb, errorCb);
			expect(socket.cidNegotiated).to.equal(false);
		});

		it('should have sessionReused === false before any handshake', function () {
			const socket = new DtlsSocket(server, '123.45.67.89', sendCb, handshakeCb, errorCb);
			expect(socket.sessionReused).to.equal(false);
		});

		it('should have ticketKeyHash undefined before any handshake', function () {
			const socket = new DtlsSocket(server, '123.45.67.89', sendCb, handshakeCb, errorCb);
			expect(socket.ticketKeyHash).to.equal(undefined);
		});
	});
});
