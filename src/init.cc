#include <napi.h>

#include "mbedtls/version.h"

#include "Constants.h"
#include "DtlsServer.h"
#include "DtlsSocket.h"

Napi::Object init(Napi::Env env, Napi::Object exports) {
	Constants::Initialize(env, exports);
	DtlsServer::Initialize(env, exports);
	DtlsSocket::Initialize(env, exports);

	char version[18]; // e.g. "Mbed TLS 3.6.7", 18 bytes max including NUL (see mbedtls/version.h)
	mbedtls_version_get_string_full(version);
	exports.Set("mbedtlsVersion", Napi::String::New(env, version));

	return exports;
}

NODE_API_MODULE(node_mbed_dtls, init)
