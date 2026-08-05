#ifndef __DTLS_SERVER_H__
#define __DTLS_SERVER_H__

#include <napi.h>

#include "mbedtls/entropy.h"
#include "mbedtls/ctr_drbg.h"
#include "mbedtls/certs.h"
#include "mbedtls/x509.h"
#include "mbedtls/ssl.h"
#include "mbedtls/ssl_cookie.h"
#include "mbedtls/cipher.h"
#include "mbedtls/error.h"
#include "mbedtls/debug.h"

#if defined(MBEDTLS_SSL_CACHE_C)
#include "mbedtls/ssl_cache.h"
#endif

#define CHECK_MBEDTLS(_expr)				\
	do {															\
		const int _r = _expr;						\
		if (_r != 0) {									\
			throwMbedTlsError(env, _r);		\
			return;												\
		}																\
	} while (false)

void throwMbedTlsError(Napi::Env& env, int error);

// Layout agreed with stek.js: 16-byte key name + 32-byte AES-256 key. Kept
// distinct in name from node-wolf-dtls's WOLF_STEK_* constants: the two
// libraries' ticket wire formats are not interchangeable even though they
// share the same 48-byte STEK shape.
#define MBED_STEK_NAME_LEN 16
#define MBED_STEK_KEY_LEN 32
#define MBED_STEK_LEN (MBED_STEK_NAME_LEN + MBED_STEK_KEY_LEN)

// Fixed CID length (bytes) used for every connection served by a given
// DtlsServer/DtlsSocket pair, matching node-wolf-dtls's own_cid length for
// operational consistency (mbedTLS requires a single fixed length per
// mbedtls_ssl_config, see mbedtls_ssl_conf_cid()).
#define MBED_CID_LEN 8

class DtlsServer : public Napi::ObjectWrap<DtlsServer> {
public:
	static Napi::Object Initialize(Napi::Env env, Napi::Object exports);
	inline mbedtls_ssl_config* config() { return &conf; }
	inline mbedtls_ctr_drbg_context* rng() { return &ctr_drbg; }
	inline size_t cidLen() { return MBED_CID_LEN; }
	DtlsServer(const Napi::CallbackInfo& info);
	~DtlsServer();
private:
	static Napi::FunctionReference constructor;
	mbedtls_ssl_cookie_ctx cookie_ctx;
	mbedtls_entropy_context entropy;
	mbedtls_ctr_drbg_context ctr_drbg;
	mbedtls_ssl_config conf;
	mbedtls_x509_crt srvcert;
	mbedtls_pk_context pkey;
#if defined(MBEDTLS_SSL_CACHE_C)
	mbedtls_ssl_cache_context cache;
#endif

	// Fixed STEK (Session Ticket Encryption Key) ticket write/parse, mirroring
	// the pattern already in production in node-wolf-dtls (see stek.js there):
	// no rotation, no timers, no Redis. The STEK is supplied by Node exactly
	// like the server private key; "rotation" means generating a new STEK and
	// redeploying every instance. This lets tickets survive server restarts
	// and be honored by any instance that shares the same STEK, unlike the
	// stock mbedtls_ssl_ticket_setup() which only keeps random keys in RAM.
	unsigned char stek_name_[MBED_STEK_NAME_LEN];
	mbedtls_cipher_context_t ticket_cipher_ctx;
	bool ticket_cipher_ready_ = false;
	uint32_t ticket_lifetime_ = 7 * 24 * 60 * 60; // seconds (default 7 days)

	void ConfigureTicketKey(const unsigned char* stek, Napi::Env& env);

	// mbedtls_ssl_ticket_write_t / mbedtls_ssl_ticket_parse_t implementations,
	// registered via mbedtls_ssl_conf_session_tickets_cb(). Ported from the
	// on-disk-key-free approach in mbedtls/library/ssl_ticket.c, but keyed off
	// our external, persistent STEK instead of ssl_ticket.c's own randomly
	// generated in-RAM keys.
	static int TicketWrite(void *p_ticket, const mbedtls_ssl_session *session,
		unsigned char *start, const unsigned char *end,
		size_t *tlen, uint32_t *lifetime);
	static int TicketParse(void *p_ticket, mbedtls_ssl_session *session,
		unsigned char *buf, size_t len);

	void SetHandshakeTimeoutMin(const Napi::CallbackInfo& info, const Napi::Value& value);
	void SetHandshakeTimeoutMax(const Napi::CallbackInfo& info, const Napi::Value& value);
	void SetSendServerCertificate(const Napi::CallbackInfo& info, const Napi::Value& value);
	Napi::Value GetHandshakeTimeoutMin(const Napi::CallbackInfo& info);
	Napi::Value GetHandshakeTimeoutMax(const Napi::CallbackInfo& info);
	Napi::Value GetTicketLifetime(const Napi::CallbackInfo& info);
	void SetTicketLifetime(const Napi::CallbackInfo& info, const Napi::Value& value);
	// Read-only: lets server.js compute the fixed CID byte offset/length in a
	// raw DTLS 1.2 CID record (content type tls12_cid=25) for its own
	// address-roaming routing, without duplicating the MBED_CID_LEN constant.
	Napi::Value GetCidLength(const Napi::CallbackInfo& info);
};

#endif
