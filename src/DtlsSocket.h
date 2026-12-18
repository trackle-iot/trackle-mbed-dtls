#ifndef __DTLS_SOCKET_H__
#define __DTLS_SOCKET_H__

#include <napi.h>

#include "mbedtls/ssl.h"
#include "mbedtls/timing.h"

#include "DtlsServer.h"

#define KEY_BUF_LENGTH 1024
#define RECV_BUF_LENGTH 1400

class DtlsSocket : public Napi::ObjectWrap<DtlsSocket> {
public:
	static Napi::Value Initialize(Napi::Env& env, Napi::Object& target);
	static Napi::Object New(const Napi::CallbackInfo& info);
	Napi::Value ReceiveDataFromNode(const Napi::CallbackInfo& info);
	Napi::Value Close(const Napi::CallbackInfo& info);
	Napi::Value SendAlert(const Napi::CallbackInfo& info);
	Napi::Value Send(const Napi::CallbackInfo& info);
	Napi::Value GetPublicKey(const Napi::CallbackInfo& info);
	Napi::Value GetPublicKeyPEM(const Napi::CallbackInfo& info);
	Napi::Value GetTicketKeyHash(const Napi::CallbackInfo& info);
	Napi::Value GetOutCounter(const Napi::CallbackInfo& info);
	Napi::Value GetCid(const Napi::CallbackInfo& info);
	Napi::Value GetCidNegotiated(const Napi::CallbackInfo& info);
	Napi::Value GetSessionReused(const Napi::CallbackInfo& info);
	DtlsSocket(const Napi::CallbackInfo& info);
	int send_encrypted(const unsigned char *buf, size_t len);
	int recv(unsigned char *buf, size_t len);
	int send(const unsigned char *buf, size_t len);
	int receive_data(unsigned char *buf, size_t len);
	int step();
	int store_data(const unsigned char *buf, size_t len);
	int close();
	int send_alert(unsigned char level, unsigned char message);
	void error(int ret);
	void error(const char *buf);
	void reset();

	~DtlsSocket();

private:
	Napi::Env env;
	static Napi::FunctionReference constructor;
	void throwError(int ret);
	Napi::FunctionReference send_cb;
	Napi::FunctionReference error_cb;
	Napi::FunctionReference handshake_cb;
	mbedtls_ssl_context ssl_context;
	mbedtls_timing_delay_context timer;
	mbedtls_ssl_config* ssl_config;
	unsigned char *recv_buf;
	size_t recv_len;
	unsigned char *ip;
	size_t ip_len;

	// RFC 9146 Connection ID for this connection: generated once at socket
	// creation and set via mbedtls_ssl_set_cid() before the first handshake.
	// It survives mbedtls_ssl_session_reset() (used by DtlsSocket::reset()
	// on HelloVerifyRequest retries), since the CID API doc explicitly states
	// it applies to "subsequent handshakes" on the same context.
	unsigned char cid[MBED_CID_LEN];

	// Captured from ssl_context.handshake->resume right before the handshake
	// params get freed (mbedTLS frees ssl->handshake as soon as the
	// handshake completes, unlike e.g. wolfSSL's wolfSSL_session_reused()
	// which can be queried live after the fact). See step().
	bool session_reused_ = false;
};

#endif
