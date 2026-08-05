'use strict';

const chai = require('chai')
const path = require('path');
const fs = require('fs');
const should = require('should');
const sinon = require('sinon');
const assert = require('assert');
const crypto = require('crypto');

const expect = chai.expect;

const { DtlsServer } = require('bindings')('node_mbed_dtls.node');

const keyFilename = path.join(__dirname, '..', 'private.der');
const certFilename = path.join(__dirname, '..', 'public.der');
const key = fs.readFileSync(keyFilename);
const cert = fs.readFileSync(certFilename);
const opts = { cert: certFilename, key: keyFilename };
// 48-byte fixed STEK (16-byte name + 32-byte AES-256 key), see stek.js.
const stek = crypto.randomBytes(48);

describe('DtlsServer', function() {
	describe('exports', function () {
		it('should exist', function () {
			expect(DtlsServer).to.be.a('function');
		});

		it('should be named correctly', function () {
			expect(DtlsServer.name).to.equal('DtlsServer');
		});
	});

	describe('constructor', function () {
		it('should throw if constructed with no arguments', function () {
			expect(() => { new DtlsServer() }).to.throw();
		});

		it('should throw if called as a function', function () {
			expect(() => { DtlsServer(key, stek) }).to.throw();
		});

		it('should throw if constructed without a STEK', function () {
			expect(() => { new DtlsServer(key) }).to.throw();
		});

		it('should throw if constructed with an invalid STEK length', function () {
			expect(() => { new DtlsServer(key, Buffer.alloc(10)) }).to.throw();
		});

		it('should construct correctly given key and STEK buffers', function () {
			expect(new DtlsServer(key, stek)).to.be.instanceOf(DtlsServer);
		});

		for (let level = 0; level < 5; level++) {
			it(`should construct correctly given key, STEK and a debug level of ${level}`, function () {
				expect(new DtlsServer(key, stek, level)).to.be.instanceOf(DtlsServer);
			});
		}
	});

	describe('accessors', function () {
		let server;
		describe('handshake timeout min', function () {
			beforeEach(function () {
				server = new DtlsServer(key, stek);
			});

			it('should have a default value of 1000ms', function () {
				expect(server.handshakeTimeoutMin).to.equal(1000);
			});

			it('should be settable', function () {
				server.handshakeTimeoutMin = 1337;
				expect(server.handshakeTimeoutMin).to.equal(1337);
			});
		});

		describe('handshake timeout max', function () {
			beforeEach(function () {
				server = new DtlsServer(key, stek);
			});

			it('should have a default value of 60000ms', function () {
				expect(server.handshakeTimeoutMax).to.equal(60000);
			});

			it('should be settable', function () {
				server.handshakeTimeoutMax = 120000;
				expect(server.handshakeTimeoutMax).to.equal(120000);
			});
		});

		describe('ticket lifetime', function () {
			beforeEach(function () {
				server = new DtlsServer(key, stek);
			});

			it('should have a default value of 7 days in seconds', function () {
				expect(server.ticketLifetime).to.equal(7 * 24 * 60 * 60);
			});

			it('should be settable', function () {
				server.ticketLifetime = 3600;
				expect(server.ticketLifetime).to.equal(3600);
			});
		});

		describe('cid length', function () {
			beforeEach(function () {
				server = new DtlsServer(key, stek);
			});

			it('should be a positive integer usable as a Buffer/slice length', function () {
				expect(server.cidLength).to.be.a('number');
				expect(server.cidLength).to.be.above(0);
			});

			it('should not be settable', function () {
				// Getter-only accessor: assignment throws in strict mode.
				expect(() => { server.cidLength = server.cidLength + 1; }).to.throw(TypeError);
			});
		});
	})
});
