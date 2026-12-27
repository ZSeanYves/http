/* Applications need only the OpenSSL shared libraries. CI also compiles
 * against the development headers to check the dynamically loaded ABI.
 * Rename local tags here so both definitions can be compared in one TU. */
#define bio_msg_st zhttp_bio_msg_st
#define ssl_shutdown_ex_args_st zhttp_ssl_shutdown_ex_args_st
#define ssl_stream_reset_args_st zhttp_ssl_stream_reset_args_st
#define bio_poll_descriptor_st zhttp_bio_poll_descriptor_st
#define ssl_poll_item_st zhttp_ssl_poll_item_st
#include "../openssl/bridge.h"
#undef bio_msg_st
#undef ssl_shutdown_ex_args_st
#undef ssl_stream_reset_args_st
#undef bio_poll_descriptor_st
#undef ssl_poll_item_st
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/quic.h>
#include <openssl/ocsp.h>
#include <openssl/x509v3.h>
#include <stddef.h>
_Static_assert(sizeof(Dgram) == sizeof(BIO_MSG), "dgram");
_Static_assert(offsetof(Dgram, data_len) == offsetof(BIO_MSG, data_len), "dgram");
_Static_assert(offsetof(Dgram, local) == offsetof(BIO_MSG, local), "dgram");
_Static_assert(sizeof(CloseArgs) == sizeof(SSL_SHUTDOWN_EX_ARGS), "close");
_Static_assert(sizeof(ResetArgs) == sizeof(SSL_STREAM_RESET_ARGS), "reset");
_Static_assert(sizeof(PollItem) == sizeof(SSL_POLL_ITEM), "poll");
_Static_assert(offsetof(PollItem, events) == offsetof(SSL_POLL_ITEM, events), "poll-events");
_Static_assert(offsetof(Descriptor, value) == offsetof(BIO_POLL_DESCRIPTOR, value), "poll-value");
_Static_assert(DGRAM_WOULD_BLOCK == ERR_PACK(ERR_LIB_BIO, 0, BIO_R_NON_FATAL), "retry error");
_Static_assert(STREAM_LIMIT == SSL_R_STREAM_COUNT_LIMITED, "stream allocation");
_Static_assert((X509_V_FLAG_CRL_CHECK | X509_V_FLAG_CRL_CHECK_ALL) == 12, "CRL flags");
_Static_assert(OCSP_NOEXPLICIT == 32 && V_OCSP_CERTSTATUS_GOOD == 0, "OCSP flags");
_Static_assert(SSL_CTRL_SET_TLSEXT_STATUS_REQ_CB == 63 &&
                   SSL_CTRL_SET_TLSEXT_STATUS_REQ_CB_ARG == 64 &&
                   SSL_CTRL_SET_TLSEXT_STATUS_REQ_TYPE == 65 &&
                   SSL_CTRL_GET_TLSEXT_STATUS_REQ_OCSP_RESP == 70 &&
                   SSL_CTRL_SET_TLSEXT_STATUS_REQ_OCSP_RESP == 71,
               "OCSP controls");
_Static_assert(offsetof(CloseArgs, quic_reason) == offsetof(SSL_SHUTDOWN_EX_ARGS, quic_reason),
               "close reason");
#define PollItem SSL_POLL_ITEM
#define Dgram BIO_MSG
#define CloseArgs SSL_SHUTDOWN_EX_ARGS
#define ResetArgs SSL_STREAM_RESET_ARGS
#define CHECK(type, name, params)                                                                  \
  _Static_assert(__builtin_types_compatible_p(type(*) params, __typeof__(&name)), #name);
TLS_API(CHECK)
CRL_API(CHECK)
OCSP_API(CHECK)
QUIC_API(CHECK)
