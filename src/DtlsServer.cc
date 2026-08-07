
#include "DtlsServer.h"
#include <stdio.h>
#include <string.h>
#include <sys/time.h>
#include "mbedtls/pk.h"
#include "mbedtls/platform.h"
#include "mbedtls/sha256.h"
#define mbedtls_printf     printf
#define mbedtls_fprintf    fprintf

// Ticket wire format (agreed with stek.js), independent from and not
// interoperable with mbedtls's own mbedtls_ssl_ticket_write/parse (which use
// a 4-byte key name and short-lived in-RAM keys, see ssl_ticket.c):
//
//   key_name(16) + iv(12) + state_len(2) + encrypted_state(state_len) + tag(16)
//
// key_name + iv + state_len are the additional authenticated data (AAD).
//
// encrypted_state, once decrypted, has its own inner framing (all of it
// authenticated by the same GCM tag as the outer ticket):
//
//   session_len(2) + session_data(session_len) + key_hash(32)
//
// session_data is the verbatim output of mbedtls_ssl_session_save(). It is
// wrapped in its own explicit length because mbedtls_ssl_session_load()
// requires consuming its input exactly (see ssl_session_load() in ssl_tls.c).
//
// key_hash is SHA-256 of the peer's SPKI DER (mbedtls_pk_write_pubkey_der).
// mbedtls_ssl_session_save() does not serialize the RPK peer cert, so we
// carry this compact identity for application-level resume lookup
// (deviceKeys.keyHash).
//
// Transport to JS after TicketParse: with MBEDTLS_SSL_KEEP_PEER_CERTIFICATE
// there is no peer_cert_digest field, and session->id is overwritten by
// ssl_parse_session_ticket_ext() with the ClientHello session id. We stash
// the 32-byte hash in a placeholder peer_cert whose raw.{p,len} holds the
// hash and whose pk is left empty — GetPublicKey(PEM) then fail cleanly,
// while GetTicketKeyHash reads raw. A live RPK full-handshake peer_cert
// has pk set and raw.len == 0, so the two cases do not collide.
static const size_t kTicketNameLen = MBED_STEK_NAME_LEN;
static const size_t kTicketIvLen = 12;
static const size_t kTicketLenBytes = 2;
static const size_t kTicketTagLen = 16;
static const size_t kTicketHeaderLen = kTicketNameLen + kTicketIvLen + kTicketLenBytes;
static const size_t kSessionLenBytes = 2;
static const size_t kKeyHashLen = 32;
// Generous upper bound for a peer's SPKI DER: this config only enables
// SECP256R1 (91-byte DER), but leaves headroom for other curves.
static const size_t kMaxPeerPubKeyDerLen = 256;

// RFC 7250 raw public keys, no X.509 fallback: devices present (and expect
// from us) a bare SubjectPublicKeyInfo instead of a certificate chain,
// matching node-wolf-dtls's wolfSSL_CTX_set_client/server_cert_type(RPK)
// configuration.
static const int kRawPublicKeyCertTypes[] = {
	MBEDTLS_TLS_CERT_TYPE_RAW_PUBLIC_KEY,
	MBEDTLS_TLS_CERT_TYPE_NONE
};

void throwMbedTlsError(Napi::Env& env, int error) {
	char buf[256] = {};
	mbedtls_strerror(error, buf, sizeof(buf));
	Napi::Error::New(env, buf).ThrowAsJavaScriptException();
}

static void my_debug( void *ctx, int level,
											const char *file, int line,
											const char *str )
{
	((void) level);

	struct timeval tp;
	gettimeofday(&tp, NULL);
	long int ms = tp.tv_sec * 1000 + tp.tv_usec / 1000;

	mbedtls_fprintf((FILE *) ctx, "%013ld:%s:%04d: %s", ms, file, line, str);
	fflush((FILE *) ctx);
}

Napi::FunctionReference DtlsServer::constructor;

Napi::Object DtlsServer::Initialize(Napi::Env env, Napi::Object exports) {
	Napi::HandleScope scope(env);

	Napi::Function func = DefineClass(env, "DtlsServer", {
		InstanceAccessor("handshakeTimeoutMin", &DtlsServer::GetHandshakeTimeoutMin, &DtlsServer::SetHandshakeTimeoutMin),
		InstanceAccessor("handshakeTimeoutMax", &DtlsServer::GetHandshakeTimeoutMax, &DtlsServer::SetHandshakeTimeoutMax),
		InstanceAccessor("sendServerCertificate", nullptr, &DtlsServer::SetSendServerCertificate),
		InstanceAccessor("ticketLifetime", &DtlsServer::GetTicketLifetime, &DtlsServer::SetTicketLifetime),
		InstanceAccessor("cidLength", &DtlsServer::GetCidLength, nullptr),
	});

	constructor = Napi::Persistent(func);
	constructor.SuppressDestruct();

	exports.Set("DtlsServer", func);

	return exports;
}

// new DtlsServer(keyBuffer, stekBuffer[, debugLevel])
DtlsServer::DtlsServer(const Napi::CallbackInfo& info) : Napi::ObjectWrap<DtlsServer>(info) {
	Napi::Env env = info.Env();
	Napi::HandleScope scope(env);

	// init first so our constructor does not segfault
	const char *pers = "dtls_server";
	mbedtls_ssl_config_init(&conf);
	mbedtls_ssl_cookie_init(&cookie_ctx);
#if defined(MBEDTLS_SSL_CACHE_C)
	mbedtls_ssl_cache_init(&cache);
#endif
	mbedtls_x509_crt_init(&srvcert);
	mbedtls_pk_init(&pkey);
	mbedtls_entropy_init(&entropy);
	mbedtls_ctr_drbg_init(&ctr_drbg);
	mbedtls_cipher_init(&ticket_cipher_ctx);

	// Required 1st param: key, 2nd param: STEK (fixed session ticket
	// encryption key, see stek.js). Fail fast if either is missing instead of
	// silently falling back to something that would break resume across
	// restarts/instances.
	if (info.Length() < 2 || !info[0].IsBuffer() || !info[1].IsBuffer()) {
		Napi::TypeError::New(env, "DtlsServer(keyBuffer, stekBuffer[, debug]) requires key and STEK buffers").ThrowAsJavaScriptException();
		return;
	}

	Napi::Buffer<unsigned char> key_buffer = info[0].As<Napi::Buffer<unsigned char>>();
	size_t key_len = key_buffer.Length();
	unsigned char * key = key_buffer.Data();

	Napi::Buffer<unsigned char> stek_buffer = info[1].As<Napi::Buffer<unsigned char>>();
	if (stek_buffer.Length() != MBED_STEK_LEN) {
		Napi::Error::New(env, "STEK must be 48 bytes (16-byte name + 32-byte key)").ThrowAsJavaScriptException();
		return;
	}

	int debug_level = 0;
	if (info.Length() > 2) {
		debug_level = info[2].ToNumber().Uint32Value();
	}

#if defined(MBEDTLS_DEBUG_C)
	mbedtls_debug_set_threshold(debug_level);
#endif

	// Seed the RNG before parsing the key: since mbedTLS 3.x,
	// mbedtls_pk_parse_key() takes an f_rng/p_rng pair (used for blinding),
	// so it must come after mbedtls_ctr_drbg_seed(), not before.
	CHECK_MBEDTLS(mbedtls_ctr_drbg_seed(&ctr_drbg, mbedtls_entropy_func, &entropy, (const unsigned char *) pers, strlen(pers)));

	/** This, as is, will not work for PEM keys, only DER */
	int parse_key_result = mbedtls_pk_parse_key(&pkey, key, key_len, NULL, 0, mbedtls_ctr_drbg_random, &ctr_drbg);
	CHECK_MBEDTLS(parse_key_result);

	CHECK_MBEDTLS(mbedtls_ssl_config_defaults(&conf, MBEDTLS_SSL_IS_SERVER, MBEDTLS_SSL_TRANSPORT_DATAGRAM, MBEDTLS_SSL_PRESET_DEFAULT));

	// mbedtls_ssl_conf_min_version()/MAJOR_VERSION_3/MINOR_VERSION_3 were
	// removed by MBEDTLS_DEPRECATED_REMOVED; mbedtls_ssl_conf_min_tls_version()
	// is the replacement.
	mbedtls_ssl_conf_min_tls_version(&conf, MBEDTLS_SSL_VERSION_TLS1_2);

	mbedtls_ssl_conf_rng(&conf, mbedtls_ctr_drbg_random, &ctr_drbg);
	mbedtls_ssl_conf_dbg(&conf, my_debug, stdout);

	CHECK_MBEDTLS(mbedtls_ssl_conf_own_cert(&conf, &srvcert, &pkey));
	CHECK_MBEDTLS(mbedtls_ssl_cookie_setup(&cookie_ctx, mbedtls_ctr_drbg_random, &ctr_drbg));

	mbedtls_ssl_conf_dtls_cookies(&conf, mbedtls_ssl_cookie_write, mbedtls_ssl_cookie_check, &cookie_ctx);
	mbedtls_ssl_conf_authmode(&conf, MBEDTLS_SSL_VERIFY_OPTIONAL);

	// RFC 7250 raw public keys for both directions: devices identify
	// themselves with a bare EC public key (no X.509 chain/CA involved --
	// trust is established out of band by the application via key hash /
	// deviceId lookup on the JS side), and we don't ask devices to validate
	// a server certificate either.
	mbedtls_ssl_conf_client_certificate_types(&conf, kRawPublicKeyCertTypes);
	mbedtls_ssl_conf_server_certificate_types(&conf, kRawPublicKeyCertTypes);

	// RFC 9146 Connection ID: fixed length for every connection on this
	// server/config, unrecognized incoming CIDs are silently ignored rather
	// than failing the connection (a stale/rotated-away CID from a peer we no
	// longer track should not tear down anything).
	CHECK_MBEDTLS(mbedtls_ssl_conf_cid(&conf, MBED_CID_LEN, MBEDTLS_SSL_UNEXPECTED_CID_IGNORE));

	// Fixed-STEK stateless session tickets (see ConfigureTicketKey/TicketWrite/
	// TicketParse below), replacing mbedtls_ssl_ticket_setup()'s randomly
	// generated in-RAM keys.
	ConfigureTicketKey(stek_buffer.Data(), env);
	if (env.IsExceptionPending()) {
		return;
	}
	mbedtls_ssl_conf_session_tickets_cb(&conf, DtlsServer::TicketWrite, DtlsServer::TicketParse, this);
}

void DtlsServer::ConfigureTicketKey(const unsigned char* stek, Napi::Env& env) {
	memcpy(stek_name_, stek, MBED_STEK_NAME_LEN);
	const unsigned char* aes_key = stek + MBED_STEK_NAME_LEN;

	const mbedtls_cipher_info_t* cipher_info = mbedtls_cipher_info_from_type(MBEDTLS_CIPHER_AES_256_GCM);
	if (cipher_info == NULL) {
		Napi::Error::New(env, "AES-256-GCM cipher not available (check MBEDTLS_GCM_C)").ThrowAsJavaScriptException();
		return;
	}

	int ret = mbedtls_cipher_setup(&ticket_cipher_ctx, cipher_info);
	if (ret != 0) {
		throwMbedTlsError(env, ret);
		return;
	}

	// With GCM the same context can both encrypt and decrypt (same approach
	// as mbedtls's own ssl_ticket_gen_key() in ssl_ticket.c).
	ret = mbedtls_cipher_setkey(&ticket_cipher_ctx, aes_key, MBED_STEK_KEY_LEN * 8, MBEDTLS_ENCRYPT);
	if (ret != 0) {
		throwMbedTlsError(env, ret);
		return;
	}

	ticket_cipher_ready_ = true;
}

// See the ticket wire format comment near the top of this file.
int DtlsServer::TicketWrite(void *p_ticket, const mbedtls_ssl_session *session,
		unsigned char *start, const unsigned char *end,
		size_t *tlen, uint32_t *lifetime) {
	DtlsServer* self = static_cast<DtlsServer*>(p_ticket);
	*tlen = 0;

	if (self == nullptr || !self->ticket_cipher_ready_) {
		return MBEDTLS_ERR_SSL_INTERNAL_ERROR;
	}

	if ((size_t) (end - start) < kTicketHeaderLen + kTicketTagLen) {
		return MBEDTLS_ERR_SSL_BUFFER_TOO_SMALL;
	}

	unsigned char* key_name = start;
	unsigned char* iv = key_name + kTicketNameLen;
	unsigned char* state_len_bytes = iv + kTicketIvLen;
	unsigned char* state = state_len_bytes + kTicketLenBytes;

	memcpy(key_name, self->stek_name_, kTicketNameLen);

	int ret = mbedtls_ctr_drbg_random(&self->ctr_drbg, iv, kTicketIvLen);
	if (ret != 0) {
		return ret;
	}

	size_t state_avail = (size_t) (end - state) - kTicketTagLen;
	if (state_avail < kSessionLenBytes + kKeyHashLen) {
		return MBEDTLS_ERR_SSL_BUFFER_TOO_SMALL;
	}

	unsigned char* session_len_bytes = state;
	unsigned char* session_data = session_len_bytes + kSessionLenBytes;

	size_t session_len;
	ret = mbedtls_ssl_session_save(session, session_data,
		state_avail - kSessionLenBytes - kKeyHashLen, &session_len);
	if (ret != 0) {
		return ret;
	}
	if (session_len > 0xFFFF) {
		return MBEDTLS_ERR_SSL_BUFFER_TOO_SMALL;
	}
	session_len_bytes[0] = (unsigned char) ((session_len >> 8) & 0xFF);
	session_len_bytes[1] = (unsigned char) (session_len & 0xFF);

	// Append SHA-256(SPKI DER) for application resume identity lookup.
	unsigned char* key_hash = session_data + session_len;
	memset(key_hash, 0, kKeyHashLen);
	if (session->peer_cert != NULL) {
		unsigned char der_buf[kMaxPeerPubKeyDerLen];
		mbedtls_pk_context pk = session->peer_cert->pk;
		int der_ret = mbedtls_pk_write_pubkey_der(&pk, der_buf, sizeof(der_buf));
		if (der_ret > 0) {
			size_t der_len = (size_t) der_ret;
			// mbedtls_pk_write_pubkey_der() writes at the end of the buffer.
			ret = mbedtls_sha256(der_buf + (sizeof(der_buf) - der_len), der_len,
				key_hash, 0 /* SHA-256 */);
			if (ret != 0) {
				return ret;
			}
		}
		// der_ret <= 0: leave key_hash zeroed; resume will fail app lookup
		// and fall back to a full handshake.
	}

	size_t clear_len = kSessionLenBytes + session_len + kKeyHashLen;
	if (clear_len > 0xFFFF) {
		return MBEDTLS_ERR_SSL_BUFFER_TOO_SMALL;
	}
	state_len_bytes[0] = (unsigned char) ((clear_len >> 8) & 0xFF);
	state_len_bytes[1] = (unsigned char) (clear_len & 0xFF);

	// mbedtls_cipher_auth_encrypt() was removed in favor of the _ext variant,
	// which appends the tag to the output right after the ciphertext (i.e.
	// exactly at `state + clear_len`, matching our wire format) instead of
	// taking a separate tag output pointer.
	size_t out_capacity = (size_t) (end - state);
	size_t out_len;
	ret = mbedtls_cipher_auth_encrypt_ext(&self->ticket_cipher_ctx,
		iv, kTicketIvLen,
		/* Additional data: key name, IV and state length */
		key_name, kTicketHeaderLen,
		state, clear_len,
		state, out_capacity,
		&out_len, kTicketTagLen);
	if (ret != 0) {
		return ret;
	}
	if (out_len != clear_len + kTicketTagLen) {
		return MBEDTLS_ERR_SSL_INTERNAL_ERROR;
	}

	*lifetime = self->ticket_lifetime_;
	*tlen = kTicketHeaderLen + out_len;
	return 0;
}

// See the ticket wire format comment near the top of this file.
int DtlsServer::TicketParse(void *p_ticket, mbedtls_ssl_session *session,
		unsigned char *buf, size_t len) {
	DtlsServer* self = static_cast<DtlsServer*>(p_ticket);

	if (self == nullptr || !self->ticket_cipher_ready_) {
		return MBEDTLS_ERR_SSL_INTERNAL_ERROR;
	}

	if (len < kTicketHeaderLen + kTicketTagLen) {
		return MBEDTLS_ERR_SSL_BAD_INPUT_DATA;
	}

	unsigned char* key_name = buf;
	unsigned char* iv = key_name + kTicketNameLen;
	unsigned char* state_len_bytes = iv + kTicketIvLen;
	unsigned char* state = state_len_bytes + kTicketLenBytes;

	if (memcmp(key_name, self->stek_name_, kTicketNameLen) != 0) {
		// Ticket from a different/unknown STEK (e.g. after a manual STEK
		// rotation+redeploy): not fatal, the client just falls back to a full
		// handshake and gets a fresh ticket under the new STEK.
		return MBEDTLS_ERR_SSL_SESSION_TICKET_EXPIRED;
	}

	size_t enc_len = ((size_t) state_len_bytes[0] << 8) | (size_t) state_len_bytes[1];
	if (len != kTicketHeaderLen + enc_len + kTicketTagLen) {
		return MBEDTLS_ERR_SSL_BAD_INPUT_DATA;
	}
	// mbedtls_cipher_auth_decrypt() was removed in favor of the _ext variant,
	// which expects the tag concatenated right after the ciphertext in the
	// input (exactly our wire format: tag immediately follows state[0..enc_len)),
	// instead of taking a separate tag input pointer.
	size_t clear_len;
	int ret = mbedtls_cipher_auth_decrypt_ext(&self->ticket_cipher_ctx,
		iv, kTicketIvLen,
		key_name, kTicketHeaderLen,
		state, enc_len + kTicketTagLen,
		state, enc_len,
		&clear_len, kTicketTagLen);
	if (ret != 0) {
		return ret == MBEDTLS_ERR_CIPHER_AUTH_FAILED ? MBEDTLS_ERR_SSL_INVALID_MAC : ret;
	}
	if (clear_len != enc_len) {
		return MBEDTLS_ERR_SSL_INTERNAL_ERROR;
	}

	// session_data has its own explicit length; trailer is a fixed 32-byte
	// key hash (legacy tickets with variable-length pubkey DER fail here).
	if (clear_len < kSessionLenBytes + kKeyHashLen) {
		return MBEDTLS_ERR_SSL_BAD_INPUT_DATA;
	}
	unsigned char* session_len_bytes = state;
	unsigned char* session_data = session_len_bytes + kSessionLenBytes;
	size_t session_len = ((size_t) session_len_bytes[0] << 8) | (size_t) session_len_bytes[1];
	if (session_len != clear_len - kSessionLenBytes - kKeyHashLen) {
		return MBEDTLS_ERR_SSL_BAD_INPUT_DATA;
	}

	ret = mbedtls_ssl_session_load(session, session_data, session_len);
	if (ret != 0) {
		return ret;
	}

	// Stash key hash in a placeholder peer_cert (see wire-format comment).
	// Do not restore a real pk — publicKey/publicKeyPEM stay empty on resume.
	unsigned char* key_hash = session_data + session_len;
	if (session->peer_cert == NULL) {
		mbedtls_x509_crt* peer_cert =
			(mbedtls_x509_crt*) mbedtls_calloc(1, sizeof(mbedtls_x509_crt));
		if (peer_cert == NULL) {
			mbedtls_ssl_session_free(session);
			return MBEDTLS_ERR_SSL_ALLOC_FAILED;
		}
		mbedtls_x509_crt_init(peer_cert);
		peer_cert->raw.p = (unsigned char*) mbedtls_calloc(1, kKeyHashLen);
		if (peer_cert->raw.p == NULL) {
			mbedtls_x509_crt_free(peer_cert);
			mbedtls_free(peer_cert);
			mbedtls_ssl_session_free(session);
			return MBEDTLS_ERR_SSL_ALLOC_FAILED;
		}
		memcpy(peer_cert->raw.p, key_hash, kKeyHashLen);
		peer_cert->raw.len = kKeyHashLen;
		session->peer_cert = peer_cert;
	}

#if defined(MBEDTLS_HAVE_TIME)
	mbedtls_time_t now = mbedtls_time(NULL);
	if (now < session->start ||
			(uint32_t) (now - session->start) > self->ticket_lifetime_) {
		return MBEDTLS_ERR_SSL_SESSION_TICKET_EXPIRED;
	}
#endif

	return 0;
}

DtlsServer::~DtlsServer() {
	mbedtls_x509_crt_free( &srvcert );
	mbedtls_pk_free( &pkey );
	mbedtls_ssl_config_free( &conf );
	mbedtls_ssl_cookie_free( &cookie_ctx );
#if defined(MBEDTLS_SSL_CACHE_C)
	mbedtls_ssl_cache_free( &cache );
#endif
	if (ticket_cipher_ready_) {
		mbedtls_cipher_free( &ticket_cipher_ctx );
	}
	mbedtls_ctr_drbg_free( &ctr_drbg );
	mbedtls_entropy_free( &entropy );
}

Napi::Value DtlsServer::GetHandshakeTimeoutMin(const Napi::CallbackInfo& info) {
	Napi::Env env = info.Env();
	return Napi::Number::New(env, this->config()->hs_timeout_min);
}

Napi::Value DtlsServer::GetHandshakeTimeoutMax(const Napi::CallbackInfo& info) {
	Napi::Env env = info.Env();
	return Napi::Number::New(env, this->config()->hs_timeout_max);
}

void DtlsServer::SetHandshakeTimeoutMin(const Napi::CallbackInfo& info, const Napi::Value& value) {
	uint32_t hs_timeout_min = value.As<Napi::Number>().Uint32Value();
	mbedtls_ssl_conf_handshake_timeout(this->config(), hs_timeout_min, this->config()->hs_timeout_max);
}

void DtlsServer::SetHandshakeTimeoutMax(const Napi::CallbackInfo& info, const Napi::Value& value) {
	uint32_t hs_timeout_max = value.As<Napi::Number>().Uint32Value();
	mbedtls_ssl_conf_handshake_timeout(this->config(), this->config()->hs_timeout_min, hs_timeout_max);
}

void DtlsServer::SetSendServerCertificate(const Napi::CallbackInfo& info, const Napi::Value& value) {
	bool send_certificate = value.ToBoolean();
	mbedtls_ssl_conf_certificate_send(this->config(),
		send_certificate ? MBEDTLS_SSL_SEND_CERTIFICATE_ENABLED : MBEDTLS_SSL_SEND_CERTIFICATE_DISABLED);
	(void) info;
}

Napi::Value DtlsServer::GetTicketLifetime(const Napi::CallbackInfo& info) {
	return Napi::Number::New(info.Env(), (double) ticket_lifetime_);
}

void DtlsServer::SetTicketLifetime(const Napi::CallbackInfo& info, const Napi::Value& value) {
	if (value.IsNumber()) {
		ticket_lifetime_ = (uint32_t) value.As<Napi::Number>().Int64Value();
	}
}

Napi::Value DtlsServer::GetCidLength(const Napi::CallbackInfo& info) {
	return Napi::Number::New(info.Env(), (double) MBED_CID_LEN);
}

