#ifndef ZSY_HTTP_BRIDGE_H
#define ZSY_HTTP_BRIDGE_H
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <moonbit.h>
#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <windows.h>
#else
#include <sys/socket.h>
#include <sys/time.h>
#include <netinet/in.h>
#include <dlfcn.h>
#endif

/* Public OpenSSL 3 ABI. The native package can be built without development
 * headers. QUIC-only symbols are resolved only for HTTP/3 contexts. */
typedef struct ssl_st SSL;
typedef struct ssl_ctx_st SSL_CTX;
typedef struct ssl_method_st SSL_METHOD;
typedef struct bio_st BIO;
typedef struct bio_method_st BIO_METHOD;
typedef union bio_addr_st BIO_ADDR;
typedef struct X509_VERIFY_PARAM_st X509_VERIFY_PARAM;
typedef struct x509_store_ctx_st X509_STORE_CTX;
typedef struct x509_st X509;
typedef struct x509_store_st X509_STORE;
typedef struct x509_lookup_st X509_LOOKUP;
typedef struct x509_lookup_method_st X509_LOOKUP_METHOD;
typedef struct stack_st_X509 X509Stack;
typedef struct stack_st OPENSSL_STACK;
typedef struct evp_md_st EVP_MD;
typedef struct ocsp_cert_id_st OCSP_CERTID;
typedef struct ocsp_basic_response_st OCSP_BASICRESP;
typedef struct ocsp_response_st OCSP_RESPONSE;
typedef struct asn1_string_st ASN1_GENERALIZEDTIME;
typedef int (*alpn_cb)(SSL *, const unsigned char **, unsigned char *, const unsigned char *,
                       unsigned int, void *);
typedef int (*password_cb)(char *, int, int, void *);
typedef struct bio_msg_st {
  void *data;
  size_t data_len;
  BIO_ADDR *peer, *local;
  uint64_t flags;
} Dgram;
typedef struct ssl_shutdown_ex_args_st {
  uint64_t quic_error_code;
  const char *quic_reason;
} CloseArgs;
typedef struct ssl_stream_reset_args_st {
  uint64_t quic_error_code;
} ResetArgs;
typedef struct bio_poll_descriptor_st {
  uint32_t type;
  union {
    int fd;
    void *custom;
    uintptr_t custom_ui;
    SSL *ssl;
  } value;
} Descriptor;
typedef struct ssl_poll_item_st {
  Descriptor desc;
  uint64_t events, revents;
} PollItem;

#define TLS_API(X)                                                                                 \
  X(unsigned long, OpenSSL_version_num, (void))                                                    \
  X(void, ERR_clear_error, (void))                                                                 \
  X(unsigned long, ERR_get_error, (void))                                                          \
  X(void, ERR_error_string_n, (unsigned long, char *, size_t))                                     \
  X(const SSL_METHOD *, TLS_method, (void))                                                        \
  X(SSL_CTX *, SSL_CTX_new, (const SSL_METHOD *))                                                  \
  X(void, SSL_CTX_free, (SSL_CTX *))                                                               \
  X(long, SSL_CTX_ctrl, (SSL_CTX *, int, long, void *))                                            \
  X(uint64_t, SSL_CTX_set_options, (SSL_CTX *, uint64_t))                                          \
  X(int, SSL_CTX_set_cipher_list, (SSL_CTX *, const char *))                                       \
  X(void, SSL_CTX_set_verify, (SSL_CTX *, int, int (*)(int, X509_STORE_CTX *)))                    \
  X(int, SSL_CTX_set_default_verify_paths, (SSL_CTX *))                                            \
  X(X509_STORE *, SSL_CTX_get_cert_store, (const SSL_CTX *))                                       \
  X(int, SSL_CTX_load_verify_locations, (SSL_CTX *, const char *, const char *))                   \
  X(void, SSL_CTX_set_default_passwd_cb, (SSL_CTX *, password_cb))                                 \
  X(int, SSL_CTX_use_certificate_chain_file, (SSL_CTX *, const char *))                            \
  X(int, SSL_CTX_use_PrivateKey_file, (SSL_CTX *, const char *, int))                              \
  X(int, SSL_CTX_check_private_key, (const SSL_CTX *))                                             \
  X(void, SSL_CTX_set_alpn_select_cb, (SSL_CTX *, alpn_cb, void *))                                \
  X(SSL *, SSL_new, (SSL_CTX *))                                                                   \
  X(void, SSL_free, (SSL *))                                                                       \
  X(void, SSL_set_accept_state, (SSL *))                                                           \
  X(void, SSL_set_connect_state, (SSL *))                                                          \
  X(void, SSL_set_bio, (SSL *, BIO *, BIO *))                                                      \
  X(BIO *, SSL_get_rbio, (const SSL *))                                                            \
  X(BIO *, SSL_get_wbio, (const SSL *))                                                            \
  X(int, SSL_set_alpn_protos, (SSL *, const unsigned char *, unsigned int))                        \
  X(void, SSL_get0_alpn_selected, (const SSL *, const unsigned char **, unsigned int *))           \
  X(int, SSL_set1_host, (SSL *, const char *))                                                     \
  X(void, SSL_set_hostflags, (SSL *, unsigned int))                                                \
  X(X509_VERIFY_PARAM *, SSL_get0_param, (SSL *))                                                  \
  X(int, X509_VERIFY_PARAM_set1_ip_asc, (X509_VERIFY_PARAM *, const char *))                       \
  X(long, SSL_ctrl, (SSL *, int, long, void *))                                                    \
  X(int, SSL_do_handshake, (SSL *))                                                                \
  X(int, SSL_get_error, (const SSL *, int))                                                        \
  X(int, SSL_shutdown, (SSL *))                                                                    \
  X(int, SSL_read, (SSL *, void *, int))                                                           \
  X(int, SSL_write, (SSL *, const void *, int))                                                    \
  X(const BIO_METHOD *, BIO_s_mem, (void))                                                         \
  X(BIO *, BIO_new, (const BIO_METHOD *))                                                          \
  X(int, BIO_free, (BIO *))                                                                        \
  X(int, BIO_write, (BIO *, const void *, int))                                                    \
  X(int, BIO_read, (BIO *, void *, int))                                                           \
  X(size_t, BIO_ctrl_pending, (BIO *))

#define CRL_API(X)                                                                                 \
  X(X509_LOOKUP_METHOD *, X509_LOOKUP_file, (void))                                                \
  X(X509_LOOKUP *, X509_STORE_add_lookup, (X509_STORE *, X509_LOOKUP_METHOD *))                    \
  X(int, X509_load_crl_file, (X509_LOOKUP *, const char *, int))                                   \
  X(int, X509_STORE_set_flags, (X509_STORE *, unsigned long))

#define OCSP_API(X)                                                                                \
  X(long, SSL_CTX_callback_ctrl, (SSL_CTX *, int, void (*)(void)))                                 \
  X(void *, CRYPTO_memdup, (const void *, size_t, const char *, int))                              \
  X(void, CRYPTO_free, (void *, const char *, int))                                                \
  X(X509Stack *, SSL_get0_verified_chain, (const SSL *))                                           \
  X(void *, OPENSSL_sk_value, (const OPENSSL_STACK *, int))                                        \
  X(const EVP_MD *, EVP_sha256, (void))                                                            \
  X(OCSP_RESPONSE *, d2i_OCSP_RESPONSE, (OCSP_RESPONSE **, const unsigned char **, long))          \
  X(void, OCSP_RESPONSE_free, (OCSP_RESPONSE *))                                                   \
  X(int, OCSP_response_status, (OCSP_RESPONSE *))                                                  \
  X(OCSP_BASICRESP *, OCSP_response_get1_basic, (OCSP_RESPONSE *))                                 \
  X(void, OCSP_BASICRESP_free, (OCSP_BASICRESP *))                                                 \
  X(int, OCSP_basic_verify, (OCSP_BASICRESP *, X509Stack *, X509_STORE *, unsigned long))          \
  X(OCSP_CERTID *, OCSP_cert_to_id, (const EVP_MD *, const X509 *, const X509 *))                  \
  X(void, OCSP_CERTID_free, (OCSP_CERTID *))                                                       \
  X(int, OCSP_resp_find, (OCSP_BASICRESP *, OCSP_CERTID *, int))                                   \
  X(int, OCSP_resp_find_status,                                                                    \
    (OCSP_BASICRESP *, OCSP_CERTID *, int *, int *, ASN1_GENERALIZEDTIME **,                       \
     ASN1_GENERALIZEDTIME **, ASN1_GENERALIZEDTIME **))                                            \
  X(int, OCSP_check_validity, (ASN1_GENERALIZEDTIME *, ASN1_GENERALIZEDTIME *, long, long))

#define QUIC_API(X)                                                                                \
  X(const SSL_METHOD *, OSSL_QUIC_server_method, (void))                                           \
  X(const SSL_METHOD *, OSSL_QUIC_client_method, (void))                                           \
  X(int, SSL_set_blocking_mode, (SSL *, int))                                                      \
  X(int, SSL_set_default_stream_mode, (SSL *, uint32_t))                                           \
  X(int, SSL_set_incoming_stream_policy, (SSL *, int, uint64_t))                                   \
  X(int, SSL_set1_initial_peer_addr, (SSL *, const BIO_ADDR *))                                    \
  X(int, SSL_handle_events, (SSL *))                                                               \
  X(int, SSL_poll, (PollItem *, size_t, size_t, const struct timeval *, uint64_t, size_t *))       \
  X(int, SSL_get_event_timeout, (SSL *, struct timeval *, int *))                                  \
  X(SSL *, SSL_new_listener, (SSL_CTX *, uint64_t))                                                \
  X(int, SSL_listen, (SSL *))                                                                      \
  X(SSL *, SSL_accept_connection, (SSL *, uint64_t))                                               \
  X(size_t, SSL_get_accept_connection_queue_len, (SSL *))                                          \
  X(SSL *, SSL_new_stream, (SSL *, uint64_t))                                                      \
  X(SSL *, SSL_accept_stream, (SSL *, uint64_t))                                                   \
  X(size_t, SSL_get_accept_stream_queue_len, (SSL *))                                              \
  X(uint64_t, SSL_get_stream_id, (SSL *))                                                          \
  X(int, SSL_stream_conclude, (SSL *, uint64_t))                                                   \
  X(int, SSL_stream_reset, (SSL *, const ResetArgs *, size_t))                                     \
  X(int, SSL_shutdown_ex, (SSL *, uint64_t, const CloseArgs *, size_t))                            \
  X(int, SSL_get_shutdown, (const SSL *))                                                          \
  X(unsigned long, ERR_peek_last_error, (void))                                                    \
  X(int, BIO_new_bio_dgram_pair, (BIO **, size_t, BIO **, size_t))                                 \
  X(long, BIO_ctrl, (BIO *, int, long, void *))                                                    \
  X(int, BIO_sendmmsg, (BIO *, Dgram *, size_t, size_t, uint64_t, size_t *))                       \
  X(int, BIO_recvmmsg, (BIO *, Dgram *, size_t, size_t, uint64_t, size_t *))                       \
  X(BIO_ADDR *, BIO_ADDR_new, (void))                                                              \
  X(void, BIO_ADDR_free, (BIO_ADDR *))                                                             \
  X(int, BIO_ADDR_rawmake, (BIO_ADDR *, int, const void *, size_t, unsigned short))                \
  X(int, BIO_ADDR_rawaddress, (const BIO_ADDR *, void *, size_t *))                                \
  X(unsigned short, BIO_ADDR_rawport, (const BIO_ADDR *))

typedef struct {
#ifdef _WIN32
  HMODULE lib, crypto;
#else
  void *lib;
#endif
#define DECLARE(type, name, params) type(*name) params;
  TLS_API(DECLARE)
  CRL_API(DECLARE)
  OCSP_API(DECLARE)
  QUIC_API(DECLARE)
#undef DECLARE
  SSL_CTX *ctx;
  int server, proto, require_ocsp;
  moonbit_bytes_t staple;
  char error[240];
} Context;

typedef struct {
  Context *ctx;
  SSL *ssl;
  BIO *net;
  BIO_ADDR *address;
  char error[240];
} Handle;

enum { AUTO = 0, HTTP11 = 1, HTTP2 = 2, HTTP3 = 3 };
enum { FAILED = -1, AGAIN = -2, CLOSED = 0 };
enum { DGRAM_WOULD_BLOCK = (32 << 23) | 112, STREAM_LIMIT = 411 };
Handle *http_handle(Context *c);
int http_error(Handle *h, const char *msg);
int http_client_setup(Handle *h, const char *host, int ip);
int http_revocation(Context *c, const char *crl, moonbit_bytes_t staple);
int http_check_staple(Handle *h);
MOONBIT_FFI_EXPORT void zhttp_close(Handle *h);
#endif
