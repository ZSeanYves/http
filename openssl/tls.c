#include "bridge.h"

MOONBIT_FFI_EXPORT Handle *zhttp_tls(Context *c, moonbit_bytes_t host, int ip) {
  Handle *h = http_handle(c);
  c->ERR_clear_error();
  h->ssl = c->SSL_new(c->ctx);
  if (!h->ssl)
    goto fail;
  BIO *input = c->BIO_new(c->BIO_s_mem());
  BIO *output = c->BIO_new(c->BIO_s_mem());
  if (!input || !output) {
    if (input)
      c->BIO_free(input);
    if (output)
      c->BIO_free(output);
    goto fail;
  }
  c->SSL_set_bio(h->ssl, input, output);
  if (c->server)
    c->SSL_set_accept_state(h->ssl);
  else {
    c->SSL_set_connect_state(h->ssl);
    if (!http_client_setup(h, (char *)host, ip))
      goto fail;
  }
  return h;
fail:
  http_error(h, "TLS setup failed");
  return h;
}

/* SSL_get_error must immediately follow the failed operation on this thread. */
static int status(Handle *h, int n) {
  if (n > 0)
    return n;
  switch (h->ctx->SSL_get_error(h->ssl, n)) {
  case 2:
  case 3:
    return AGAIN;
  case 6:
    return CLOSED;
  default:
    return http_error(h, "TLS I/O failed");
  }
}

MOONBIT_FFI_EXPORT int zhttp_handshake(Handle *h) {
  if (!h->ssl)
    return FAILED;
  h->ctx->ERR_clear_error();
  int result = status(h, h->ctx->SSL_do_handshake(h->ssl));
  /* Do not expose either transport to HTTP until peer status is verified. */
  if (result == 1 && h->ctx->require_ocsp && !http_check_staple(h))
    return http_error(h, "missing or invalid OCSP staple");
  return result;
}

MOONBIT_FFI_EXPORT int zhttp_selected(Handle *h) {
  const unsigned char *p = NULL;
  unsigned int n = 0;
  if (!h->ssl)
    return FAILED;
  h->ctx->SSL_get0_alpn_selected(h->ssl, &p, &n);
  if (n == 2 && !memcmp(p, "h2", 2))
    return HTTP2;
  if (n == 2 && !memcmp(p, "h3", 2))
    return HTTP3;
  if (!n || (n == 8 && !memcmp(p, "http/1.1", 8)))
    return HTTP11;
  return FAILED;
}

MOONBIT_FFI_EXPORT int zhttp_feed(Handle *h, moonbit_bytes_t data) {
  if (!h->ssl)
    return FAILED;
  Context *c = h->ctx;
  c->ERR_clear_error();
  int n = Moonbit_array_length(data);
  if (c->BIO_write(c->SSL_get_rbio(h->ssl), data, n) != n)
    return http_error(h, "TLS input failed");
  return n;
}

MOONBIT_FFI_EXPORT int zhttp_drain(Handle *h, moonbit_bytes_t data) {
  if (!h->ssl)
    return FAILED;
  Context *c = h->ctx;
  BIO *bio = c->SSL_get_wbio(h->ssl);
  if (!c->BIO_ctrl_pending(bio))
    return 0;
  int n = c->BIO_read(bio, data, Moonbit_array_length(data));
  return n <= 0 ? http_error(h, "TLS output failed") : n;
}

MOONBIT_FFI_EXPORT int zhttp_read(Handle *h, moonbit_bytes_t data) {
  if (!h->ssl)
    return FAILED;
  h->ctx->ERR_clear_error();
  return status(h, h->ctx->SSL_read(h->ssl, data, Moonbit_array_length(data)));
}

MOONBIT_FFI_EXPORT int zhttp_write(Handle *h, moonbit_bytes_t data, int off, int len) {
  if (!h->ssl || off < 0 || len < 0 || off > Moonbit_array_length(data) - len)
    return FAILED;
  h->ctx->ERR_clear_error();
  return status(h, h->ctx->SSL_write(h->ssl, data + off, len));
}

MOONBIT_FFI_EXPORT void zhttp_shutdown(Handle *h) {
  if (h->ssl)
    h->ctx->SSL_shutdown(h->ssl);
}
