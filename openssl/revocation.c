#include "bridge.h"

/* OpenSSL 3.6 can re-encode a configured response before sending it.
 * Require exactly one object when reading either config or peer data. */
static OCSP_BASICRESP *parse_staple(Context *c, const unsigned char *data, long size) {
  const unsigned char *end = data + size;
  OCSP_RESPONSE *resp = c->d2i_OCSP_RESPONSE(NULL, &data, size);
  if (!resp)
    return NULL;
  OCSP_BASICRESP *basic = NULL;
  if (data == end && c->OCSP_response_status(resp) == 0)
    basic = c->OCSP_response_get1_basic(resp);
  c->OCSP_RESPONSE_free(resp);
  return basic;
}

/* The TLS stack owns the copy on successful SSL_set_tlsext_status_ocsp_resp.
 * Keep the template immutable so concurrent handshakes cannot race over it. */
static int attach_staple(SSL *ssl, void *arg) {
  Context *c = arg;
  int n = Moonbit_array_length(c->staple);
  void *copy = c->CRYPTO_memdup(c->staple, (size_t)n, __FILE__, __LINE__);
  if (!copy)
    return 2; /* SSL_TLSEXT_ERR_ALERT_FATAL */
  if (!c->SSL_ctrl(ssl, 71, n, copy)) {
    c->CRYPTO_free(copy, __FILE__, __LINE__);
    return 2;
  }
  return 0;
}

int http_revocation(Context *c, const char *crl, moonbit_bytes_t staple) {
  if (*crl) {
    /* A CRL bundle must not introduce any new trust anchors. */
    X509_STORE *store = c->SSL_CTX_get_cert_store(c->ctx);
    if (!store)
      return 0;
    X509_LOOKUP *files = c->X509_STORE_add_lookup(store, c->X509_LOOKUP_file());
    if (!files || c->X509_load_crl_file(files, crl, 1) <= 0 ||
        !c->X509_STORE_set_flags(store, 4 | 8))
      return 0;
  }
  if (c->require_ocsp && !c->SSL_CTX_ctrl(c->ctx, 65, 1, NULL))
    return 0;
  if (Moonbit_array_length(staple)) {
    OCSP_BASICRESP *basic = parse_staple(c, staple, Moonbit_array_length(staple));
    if (!basic)
      return 0;
    c->OCSP_BASICRESP_free(basic);
    moonbit_incref(staple);
    c->staple = staple;
    if (!c->SSL_CTX_ctrl(c->ctx, 64, 0, c) ||
        !c->SSL_CTX_callback_ctrl(c->ctx, 63, (void (*)(void))attach_staple))
      return 0;
  }
  return 1;
}

/* Match exactly one status for the verified leaf and its actual issuer.
 * The digest here identifies a certificate. OpenSSL verifies the signature
 * and responder authorization separately via OCSP_basic_verify. */
static int good_leaf(Context *c, OCSP_BASICRESP *basic, X509Stack *chain) {
  X509 *leaf = c->OPENSSL_sk_value((const OPENSSL_STACK *)chain, 0);
  X509 *issuer = c->OPENSSL_sk_value((const OPENSSL_STACK *)chain, 1);
  if (!leaf || !issuer)
    return 0;
  int found = 0;
  const EVP_MD *hashes[] = {c->EVP_sha256(), NULL}; /* NULL selects the default OCSP CertID */
  for (int i = 0; i < 2; ++i) {
    OCSP_CERTID *id = c->OCSP_cert_to_id(hashes[i], leaf, issuer);
    if (!id)
      return 0;
    int index = c->OCSP_resp_find(basic, id, -1);
    if (index >= 0) {
      int status = -1;
      ASN1_GENERALIZEDTIME *current = NULL, *next = NULL;
      int ok = !found && c->OCSP_resp_find(basic, id, index) < 0 &&
               c->OCSP_resp_find_status(basic, id, &status, NULL, NULL, &current, &next) &&
               status == 0 && current &&
               c->OCSP_check_validity(current, next, 300, next ? -1 : 86400);
      c->OCSP_CERTID_free(id);
      if (!ok)
        return 0;
      found = 1;
    } else {
      c->OCSP_CERTID_free(id);
    }
  }
  return found;
}

int http_check_staple(Handle *h) {
  Context *c = h->ctx;
  const unsigned char *data = NULL;
  long size = c->SSL_ctrl(h->ssl, 70, 0, &data);
  if (!data || size <= 0 || size > 1048576)
    return 0;
  X509Stack *chain = c->SSL_get0_verified_chain(h->ssl);
  X509_STORE *store = c->SSL_CTX_get_cert_store(c->ctx);
  if (!chain || !store)
    return 0;
  OCSP_BASICRESP *basic = parse_staple(c, data, size);
  if (!basic)
    return 0;
  /* OCSP_NOEXPLICIT requires an issuer or delegated signer. */
  int ok = c->OCSP_basic_verify(basic, chain, store, 32) == 1 && good_leaf(c, basic, chain);
  c->OCSP_BASICRESP_free(basic);
  return ok;
}
