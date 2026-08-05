{
  "targets": [
    {
      "target_name": "mbedtls",
      "type": "static_library",
      "sources": [
        "mbedtls/library/debug.c",
        "mbedtls/library/net_sockets.c",
        "mbedtls/library/ssl_cache.c",
        "mbedtls/library/ssl_ciphersuites.c",
        "mbedtls/library/ssl_client.c",
        "mbedtls/library/ssl_tls12_client.c",
        "mbedtls/library/ssl_tls12_server.c",
        "mbedtls/library/ssl_cookie.c",
        "mbedtls/library/ssl_debug_helpers_generated.c",
        "mbedtls/library/ssl_msg.c",
        "mbedtls/library/ssl_ticket.c",
        "mbedtls/library/ssl_tls.c"
      ],
      "include_dirs": [
        "mbedtls/include",
        "config"
      ],
      "defines": [
        "MBEDTLS_CONFIG_FILE=\"config-ecc-ccm-rpk-dtls1_2.h\""
      ]
    },
    {
      "target_name": "mbedx509",
      "type": "static_library",
      "sources": [
        "mbedtls/library/x509.c",
        "mbedtls/library/x509_create.c",
        "mbedtls/library/x509_crl.c",
        "mbedtls/library/x509_crt.c",
        "mbedtls/library/x509_csr.c",
        "mbedtls/library/x509write.c",
        "mbedtls/library/x509write_crt.c",
        "mbedtls/library/x509write_csr.c"
      ],
      "include_dirs": [
        "mbedtls/include",
        "config"
      ],
      "defines": [
        "MBEDTLS_CONFIG_FILE=\"config-ecc-ccm-rpk-dtls1_2.h\""
      ]
    },
    {
      "target_name": "mbedcrypto",
      "type": "static_library",
      "sources": [
        "mbedtls/library/aes.c",
        "mbedtls/library/aesni.c",
        "mbedtls/library/aesce.c",
        "mbedtls/library/asn1parse.c",
        "mbedtls/library/asn1write.c",
        "mbedtls/library/base64.c",
        "mbedtls/library/bignum.c",
        "mbedtls/library/bignum_core.c",
        "mbedtls/library/bignum_mod.c",
        "mbedtls/library/bignum_mod_raw.c",
        "mbedtls/library/block_cipher.c",
        "mbedtls/library/camellia.c",
        "mbedtls/library/ccm.c",
        "mbedtls/library/cipher.c",
        "mbedtls/library/cipher_wrap.c",
        "mbedtls/library/constant_time.c",
        "mbedtls/library/ctr_drbg.c",
        "mbedtls/library/des.c",
        "mbedtls/library/dhm.c",
        "mbedtls/library/ecdh.c",
        "mbedtls/library/ecdsa.c",
        "mbedtls/library/ecp.c",
        "mbedtls/library/ecp_curves.c",
        "mbedtls/library/ecp_curves_new.c",
        "mbedtls/library/entropy.c",
        "mbedtls/library/entropy_poll.c",
        "mbedtls/library/error.c",
        "mbedtls/library/gcm.c",
        "mbedtls/library/hmac_drbg.c",
        "mbedtls/library/md.c",
        "mbedtls/library/md5.c",
        "mbedtls/library/memory_buffer_alloc.c",
        "mbedtls/library/oid.c",
        "mbedtls/library/padlock.c",
        "mbedtls/library/pem.c",
        "mbedtls/library/pk.c",
        "mbedtls/library/pk_ecc.c",
        "mbedtls/library/pk_wrap.c",
        "mbedtls/library/pkcs12.c",
        "mbedtls/library/pkcs5.c",
        "mbedtls/library/pkparse.c",
        "mbedtls/library/pkwrite.c",
        "mbedtls/library/platform_util.c",
        "mbedtls/library/platform.c",
        "mbedtls/library/ripemd160.c",
        "mbedtls/library/rsa.c",
        "mbedtls/library/rsa_alt_helpers.c",
        "mbedtls/library/sha1.c",
        "mbedtls/library/sha256.c",
        "mbedtls/library/sha512.c",
        "mbedtls/library/threading.c",
        "mbedtls/library/timing.c",
        "mbedtls/library/version.c",
        "mbedtls/library/version_features.c"
      ],
      "include_dirs": [
        "mbedtls/include",
        "config"
      ],
      "defines": [
        "MBEDTLS_CONFIG_FILE=\"config-ecc-ccm-rpk-dtls1_2.h\""
      ]
    },
    {
      "target_name": "node_mbed_dtls",
      "sources": [
        "src/init.cc",
        "src/Constants.cc",
        "src/DtlsServer.cc",
        "src/DtlsSocket.cc"
      ],
      "include_dirs": [
        "<!@(node -p \"require('node-addon-api').include\")",
        "mbedtls/include",
        "mbedtls/library",
        "config"
      ],
      "dependencies": [
        "<!(node -p \"require('node-addon-api').gyp\")",
        "mbedtls",
        "mbedx509",
        "mbedcrypto"
      ],
      "defines": [
        "MBEDTLS_CONFIG_FILE=\"config-ecc-ccm-rpk-dtls1_2.h\"",
        "NAPI_DISABLE_CPP_EXCEPTIONS",
        "MBEDTLS_ALLOW_PRIVATE_ACCESS"
      ]
    }
  ]
}
