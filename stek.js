'use strict';

// Fixed STEK (Session Ticket Encryption Key) loader for the DTLS 1.2 path.
//
// Design: the STEK is static, identical on every instance, and supplied via
// config exactly like the server private key. No rotation, no Redis, no
// timers. Emergency rotation = change the config value and redeploy.
// Mirrors the same pattern already in production for the DTLS 1.3 path, see
// stek.js in the sibling trackle-wolf-dtls repo.
//
// Security: the STEK only protects the session ticket (which carries the
// full session state, including the master secret). Unlike the DTLS 1.3/PSK
// path, a DTLS 1.2 ticket resume does NOT re-run (EC)DHE, so a leaked STEK
// does allow decryption of resumed sessions' traffic if an attacker also
// captured the ticket and the resumed traffic. Treat this value with the
// same care as the server private key.
//
// Wire layout (agreed with the native mbedTLS addon ticket callback, see
// src/DtlsServer.cc):
//   bytes [0..16)  -> key name / kid   (16 bytes)
//   bytes [16..48) -> AES-256 key      (32 bytes)
// Total: 48 bytes.
//
// Distinct env var names from the DTLS 1.3/wolfSSL path's DTLS13_STEK: the
// two libraries' ticket wire formats are not interchangeable even though
// they share the same 48-byte STEK shape.

const fs = require('fs');
const crypto = require('crypto');

const STEK_NAME_LEN = 16;
const STEK_KEY_LEN = 32;
const STEK_LEN = STEK_NAME_LEN + STEK_KEY_LEN; // 48

function decodeStek(value) {
	if (Buffer.isBuffer(value)) {
		return value;
	}
	if (typeof value !== 'string') {
		throw new TypeError('STEK must be a Buffer or string');
	}
	const trimmed = value.trim();
	if (/^[0-9a-fA-F]+$/.test(trimmed) && trimmed.length === STEK_LEN * 2) {
		return Buffer.from(trimmed, 'hex');
	}
	return Buffer.from(trimmed, 'base64');
}

function validateStek(buf) {
	if (!Buffer.isBuffer(buf) || buf.length !== STEK_LEN) {
		throw new Error(
			`Invalid STEK: expected ${STEK_LEN} bytes (16-byte name + 32-byte key), ` +
			`got ${Buffer.isBuffer(buf) ? buf.length : typeof buf} bytes. ` +
			`Generate one with require('trackle-mbed-dtls/stek').generateStek().`
		);
	}
	return buf;
}

function loadStek(options) {
	options = options || {};
	if (options.stek != null) {
		return validateStek(decodeStek(options.stek));
	}
	if (options.stekFile) {
		return validateStek(readStekFile(options.stekFile));
	}
	if (process.env.DTLS12_STEK) {
		return validateStek(decodeStek(process.env.DTLS12_STEK));
	}
	if (process.env.DTLS12_STEK_FILE) {
		return validateStek(readStekFile(process.env.DTLS12_STEK_FILE));
	}
	throw new Error(
		'No STEK configured for the DTLS 1.2 path. Provide options.stek / options.stekFile ' +
		'or set DTLS12_STEK / DTLS12_STEK_FILE. Generate one with ' +
		"require('trackle-mbed-dtls/stek').generateStek()."
	);
}

function readStekFile(path) {
	const raw = fs.readFileSync(path);
	if (raw.length === STEK_LEN) {
		return raw;
	}
	return decodeStek(raw.toString('utf8'));
}

function generateStek() {
	return crypto.randomBytes(STEK_LEN);
}

module.exports = {
	STEK_NAME_LEN,
	STEK_KEY_LEN,
	STEK_LEN,
	loadStek,
	decodeStek,
	validateStek,
	generateStek,
};
