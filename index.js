'use strict';

var DtlsServer = require('./server');
var mbed = require('bindings')('node_mbed_dtls.node');

function createServer(options, secureConnectionListener) {
	options = options || {};
	const server = new DtlsServer(options);

	if (secureConnectionListener) {
		server.on('secureConnection', secureConnectionListener);
	}

	return server;
}

// e.g. "Mbed TLS 3.6.7" - useful to confirm at runtime which mbedTLS build a
// consuming project (e.g. devices-server) is actually linked against.
module.exports = { createServer, mbedtlsVersion: mbed.mbedtlsVersion };
