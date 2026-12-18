
#include "DtlsSocket.h"

#include <stdlib.h>

// ssl_internal.h was renamed to ssl_misc.h and moved from the public
// mbedtls/include/mbedtls/ to the private mbedtls/library/ (see
// mbedtls/library/ssl_misc.h). We need it for the full definition of
// mbedtls_ssl_handshake_params (ssl_context.handshake->resume below):
// mbedtls/ssl.h only forward-declares that type.
#include "ssl_misc.h"
#include "mbedtls/pk.h"

using namespace Napi;

Napi::FunctionReference DtlsSocket::constructor;

Napi::Value DtlsSocket::Initialize(Napi::Env& env, Napi::Object& exports) {
	Napi::HandleScope scope(env);

	// Constructor
	Napi::Function func = DefineClass(env, "DtlsSocket", {
		InstanceMethod("receiveData", &DtlsSocket::ReceiveDataFromNode),
		InstanceMethod("close", &DtlsSocket::Close),
		InstanceMethod("sendAlert", &DtlsSocket::SendAlert),
		InstanceMethod("send", &DtlsSocket::Send),
		InstanceAccessor("publicKey", &DtlsSocket::GetPublicKey, nullptr),
		InstanceAccessor("publicKeyPEM", &DtlsSocket::GetPublicKeyPEM, nullptr),
		InstanceAccessor("ticketKeyHash", &DtlsSocket::GetTicketKeyHash, nullptr),
		InstanceAccessor("outCounter", &DtlsSocket::GetOutCounter, nullptr),
		InstanceAccessor("cid", &DtlsSocket::GetCid, nullptr),
		InstanceAccessor("cidNegotiated", &DtlsSocket::GetCidNegotiated, nullptr),
		InstanceAccessor("sessionReused", &DtlsSocket::GetSessionReused, nullptr),
	});

	constructor = Napi::Persistent(func);
	constructor.SuppressDestruct();

	exports.Set("DtlsSocket", func);

	return exports;
}

Napi::Value DtlsSocket::ReceiveDataFromNode(const Napi::CallbackInfo& info) {
	Napi::Env env = info.Env();
	Napi::HandleScope scope(env);

	if (info.Length() >= 1 && info[0].IsBuffer()) {
		Napi::Buffer<unsigned char> recv = info[0].As<Napi::Buffer<unsigned char>>();
		store_data(reinterpret_cast<unsigned char *>(recv.Data()), recv.Length());
	}

	unsigned char buf[RECV_BUF_LENGTH];
	memset(buf, 0, RECV_BUF_LENGTH);
	size_t len = receive_data(buf, RECV_BUF_LENGTH);

	return len > 0 ? Napi::Buffer<unsigned char>::Copy(env, buf, len) : env.Undefined();
}

Napi::Value DtlsSocket::GetPublicKey(const Napi::CallbackInfo& info) {
	Napi::Env env = info.Env();

	if (ssl_context.session == NULL || ssl_context.session->peer_cert == NULL) {
		return env.Undefined();
	}

	unsigned char buf[KEY_BUF_LENGTH];
	mbedtls_pk_context pk = ssl_context.session->peer_cert->pk;
	int ret = mbedtls_pk_write_pubkey_der(&pk, buf, KEY_BUF_LENGTH);

	if (ret < 0) {
		return env.Undefined();
	}

	// key is written at the end
	return Napi::Buffer<unsigned char>::Copy(env, buf + (KEY_BUF_LENGTH - ret), ret);
}

Napi::Value DtlsSocket::GetPublicKeyPEM(const Napi::CallbackInfo& info) {
	Napi::Env env = info.Env();

	if (ssl_context.session == NULL || ssl_context.session->peer_cert == NULL) {
		return env.Undefined();
	}

	unsigned char buf[KEY_BUF_LENGTH];
	mbedtls_pk_context pk = ssl_context.session->peer_cert->pk;
	int ret = mbedtls_pk_write_pubkey_pem(&pk, buf, KEY_BUF_LENGTH);

	if (ret < 0) {
		return env.Undefined();
	}

	return Napi::Buffer<unsigned char>::Copy(env, buf, strlen((char *) buf));
}

// SHA-256(SPKI DER) stashed in peer_cert->raw by TicketParse on resume
// (placeholder cert with empty pk). Empty after a full handshake (RPK
// peer_cert has raw.len == 0).
Napi::Value DtlsSocket::GetTicketKeyHash(const Napi::CallbackInfo& info) {
	Napi::Env env = info.Env();

	if (!session_reused_ ||
			ssl_context.session == NULL ||
			ssl_context.session->peer_cert == NULL ||
			ssl_context.session->peer_cert->raw.p == NULL ||
			ssl_context.session->peer_cert->raw.len != 32) {
		return env.Undefined();
	}

	return Napi::Buffer<unsigned char>::Copy(
		env, ssl_context.session->peer_cert->raw.p, 32);
}

Napi::Value DtlsSocket::GetOutCounter(const Napi::CallbackInfo& info) {
	Napi::Env env = info.Env();
	return Napi::Buffer<unsigned char>::Copy(env, ssl_context.cur_out_ctr, 8);
}

Napi::Value DtlsSocket::GetCid(const Napi::CallbackInfo& info) {
	Napi::Env env = info.Env();
	return Napi::Buffer<unsigned char>::Copy(env, cid, MBED_CID_LEN);
}

// `cid` is set on every socket, but the peer only uses it if it sent the CID
// extension in its ClientHello (pre-CID firmware never does).
Napi::Value DtlsSocket::GetCidNegotiated(const Napi::CallbackInfo& info) {
	int enabled = MBEDTLS_SSL_CID_DISABLED;
	if (mbedtls_ssl_get_peer_cid(&ssl_context, &enabled, NULL, NULL) != 0) {
		enabled = MBEDTLS_SSL_CID_DISABLED;
	}
	return Napi::Boolean::New(info.Env(), enabled == MBEDTLS_SSL_CID_ENABLED);
}

Napi::Value DtlsSocket::GetSessionReused(const Napi::CallbackInfo& info) {
	return Napi::Boolean::New(info.Env(), session_reused_);
}

Napi::Value DtlsSocket::Close(const Napi::CallbackInfo& info) {
	Napi::Env env = info.Env();
	int ret = close();

	return Napi::Number::New(env, ret);
}

Napi::Value DtlsSocket::SendAlert(const Napi::CallbackInfo& info) {
	Napi::Env env = info.Env();
	if (info.Length() < 2 || !info[0].IsNumber() || !info[1].IsNumber()) {
		Napi::TypeError::New(env, "sendAlert(level, description) requires two numbers")
			.ThrowAsJavaScriptException();
		return env.Undefined();
	}
	unsigned char level = (unsigned char) info[0].As<Napi::Number>().Uint32Value();
	unsigned char description = (unsigned char) info[1].As<Napi::Number>().Uint32Value();
	return Napi::Number::New(env, send_alert(level, description));
}

Napi::Value DtlsSocket::Send(const Napi::CallbackInfo& info) {
	Napi::Env env = info.Env();
	Napi::Buffer<unsigned char> buf = info[0].As<Napi::Buffer<unsigned char>>();
	int ret = send(buf.Data(), buf.Length());
	return Napi::Number::New(env, ret);
}

int net_send( void *ctx, const unsigned char *buf, size_t len ) {
	DtlsSocket* socket = (DtlsSocket*)ctx;
	return socket->send_encrypted(buf, len);
}

int net_recv( void *ctx, unsigned char *buf, size_t len ) {
	DtlsSocket* socket = (DtlsSocket*)ctx;
	return socket->recv(buf, len);
}

// new DtlsSocket(server, ip, sendCb, handshakeCb, errorCb)
DtlsSocket::DtlsSocket(const Napi::CallbackInfo& info) :
		Napi::ObjectWrap<DtlsSocket>(info),
		env(info.Env()) {
	// Bounds/type-check before Unwrap(): with NAPI_DISABLE_CPP_EXCEPTIONS set,
	// an invalid/missing argument here would otherwise silently produce a
	// garbage native pointer instead of throwing, crashing the process on
	// first use rather than raising a catchable JS exception.
	if (info.Length() < 5 || !info[0].IsObject() || !info[1].IsString() ||
			!info[2].IsFunction() || !info[3].IsFunction() || !info[4].IsFunction()) {
		Napi::TypeError::New(env, "DtlsSocket(server, ip, sendCb, handshakeCb, errorCb) requires all 5 arguments").ThrowAsJavaScriptException();
		return;
	}

	DtlsServer *server = Napi::ObjectWrap<DtlsServer>::Unwrap(info[0].As<Napi::Object>());
	std::string client_ip = (std::string) info[1].As<Napi::String>();
	send_cb = Napi::Persistent(info[2].As<Napi::Function>());
	handshake_cb = Napi::Persistent(info[3].As<Napi::Function>());
	error_cb = Napi::Persistent(info[4].As<Napi::Function>());
	recv_buf = nullptr;
	recv_len = 0;
	int ret;

	if((ip = (unsigned char *)calloc(1, client_ip.length())) == NULL) {
		throwError(MBEDTLS_ERR_SSL_ALLOC_FAILED);
		return;
	}

	memcpy(ip, client_ip.c_str(), client_ip.length());
	ip_len = client_ip.length();

	mbedtls_ssl_init(&ssl_context);
	ssl_config = server->config();

	if((ret = mbedtls_ssl_setup(&ssl_context, ssl_config)) != 0)
	{
		throwError(ret);
	}

	mbedtls_ssl_set_timer_cb(&ssl_context,
													 &timer,
													 mbedtls_timing_set_delay,
													 mbedtls_timing_get_delay);
	mbedtls_ssl_set_bio(&ssl_context, this, net_send, net_recv, NULL);
	mbedtls_ssl_session_reset(&ssl_context);

	/* For HelloVerifyRequest cookies */
	if((ret = mbedtls_ssl_set_client_transport_id(&ssl_context, ip, ip_len)) != 0)
	{
		throwError(ret);
		return;
	}

	/* RFC 9146 Connection ID: pick the CID we want the peer to use when
	 * sending us encrypted records, so we can keep routing to this same
	 * DtlsSocket after the peer's IP:port changes (see server.js CID
	 * routing). This applies to subsequent handshakes on this context and
	 * does not itself trigger one. */
	if((ret = mbedtls_ctr_drbg_random(server->rng(), cid, MBED_CID_LEN)) != 0)
	{
		throwError(ret);
		return;
	}
	if((ret = mbedtls_ssl_set_cid(&ssl_context, MBEDTLS_SSL_CID_ENABLED, cid, MBED_CID_LEN)) != 0)
	{
		throwError(ret);
		return;
	}
}

void DtlsSocket::reset() {
	int ret;
	mbedtls_ssl_session_reset(&ssl_context);

	/* For HelloVerifyRequest cookies */
	if((ret = mbedtls_ssl_set_client_transport_id(&ssl_context, ip, ip_len)) != 0)
	{
		return error(ret);
	}
}

int DtlsSocket::send_encrypted(const unsigned char *buf, size_t len) {
	send_cb.Call({
		Napi::Buffer<unsigned char>::Copy(env, (unsigned char *)buf, len)
	});

	return len;
}

int DtlsSocket::recv(unsigned char *buf, size_t len) {
	if (recv_len != 0) {
		len = recv_len;
		memcpy(buf, recv_buf, recv_len);
		recv_len = 0;
		return len;
	}

	return MBEDTLS_ERR_SSL_WANT_READ;
}

int DtlsSocket::send(const unsigned char *buf, size_t len) {
	int ret;
	ret = mbedtls_ssl_write(&ssl_context, buf, len);
	if (ret < 0)
	{
		error(ret);
		return ret;
	}
	len = ret;
	return ret;
}

int DtlsSocket::receive_data(unsigned char *buf, size_t len) {
	int ret;

	if (ssl_context.state == MBEDTLS_SSL_HANDSHAKE_OVER) {
		// normal reading of unencrypted data
		memset(buf, 0, len);
		ret = mbedtls_ssl_read(&ssl_context, buf, len);
		if (ret <= 0 && ret != MBEDTLS_ERR_SSL_WANT_READ) {
			error(ret);
			return 0;
		}
		return ret;
	}

	return step();
}

int DtlsSocket::step() {
	int ret;
	// handshake
	while (ssl_context.state != MBEDTLS_SSL_HANDSHAKE_OVER) {
		// mbedTLS frees ssl_context.handshake as soon as the handshake
		// completes (see mbedtls_ssl_handshake_wrapup_free_hs_transform()),
		// so this is the last point at which the resume flag decided during
		// this handshake (native session ticket resume, or none) can be read.
		if (ssl_context.handshake != NULL) {
			session_reused_ = (ssl_context.handshake->resume == 1);
		}

		ret = mbedtls_ssl_handshake_step(&ssl_context);
		if (ret == 0) {
			// keep looping to send everything
			continue;
		} else if (ret == MBEDTLS_ERR_SSL_HELLO_VERIFY_REQUIRED) {
			// client will start a new session, so reset things
			reset();
			continue;
		} else if (ret == MBEDTLS_ERR_SSL_WANT_READ) {
			// we just need more data, so return
			if (recv_len > 0)
				continue;

			return 0;
		} else if (ret != 0) {
			// bad things
			error(ret);
			return 0;
		}
	}

	// this should only be called once when we first finish the handshake
	handshake_cb.Call({});
	return 0;
}

void DtlsSocket::throwError(int ret) {
	char error_buf[255];
	mbedtls_strerror(ret, error_buf, 254);
	Napi::Error::New(env, error_buf).ThrowAsJavaScriptException();
}

void DtlsSocket::error(int ret) {
	char error_buf[255];
	mbedtls_strerror(ret, error_buf, 254);

	error_cb.Call({
		Napi::Number::New(env, ret),
		Napi::String::New(env, error_buf)
	});
}

void DtlsSocket::error(const char *buf) {
	error_cb.Call({
		Napi::Number::New(env, 0),
		Napi::String::New(env, buf)
	});
}

int DtlsSocket::store_data(const unsigned char *buf, size_t len) {
	if (recv_buf == nullptr) {
		recv_buf = (unsigned char *) malloc(len);
	} else if (recv_len < len) {
		recv_buf = (unsigned char *) realloc(recv_buf, len);
	}

	if (recv_buf == nullptr) {
		return 0;
	}

	memcpy(recv_buf, buf, len);
	recv_len = len;
	return len;
}

int DtlsSocket::close() {
	if(ssl_context.state != MBEDTLS_SSL_HANDSHAKE_OVER) {
		return 1;
	}
	return mbedtls_ssl_close_notify(&ssl_context);
}

int DtlsSocket::send_alert(unsigned char level, unsigned char message) {
	if (ssl_context.state != MBEDTLS_SSL_HANDSHAKE_OVER) {
		return 1;
	}
	return mbedtls_ssl_send_alert_message(&ssl_context, level, message);
}

DtlsSocket::~DtlsSocket() {
	if (ip != nullptr) {
		free(ip);
		ip = nullptr;
	}

	if (recv_buf != nullptr) {
		free(recv_buf);
		recv_buf = nullptr;
	}

	mbedtls_ssl_free(&ssl_context);
}
