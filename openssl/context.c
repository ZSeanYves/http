#include "bridge.h"

static void release_context(void *data) {
  Context *c = data;
  if (c->ctx)
    c->SSL_CTX_free(c->ctx);
  if (c->staple)
    moonbit_decref(c->staple);
#ifdef _WIN32
  if (c->lib)
    FreeLibrary(c->lib);
  if (c->crypto)
    FreeLibrary(c->crypto);
#else
  if (c->lib)
    dlclose(c->lib);
#endif
}

static int load_library(Context *c) {
  const char *root = getenv("OPENSSL_ROOT_DIR");
  char path[4096];
#ifdef _WIN32
  if (!root || !*root)
    root = "C:\\Program Files\\OpenSSL-Win64";
  if (!root[1] || root[1] != ':' || (root[2] != '\\' && root[2] != '/'))
    return 0;
  const char *pattern = "%s\\bin\\lib%s-3-x64.dll";
  if (snprintf(path, sizeof(path), pattern, root, "crypto") >= (int)sizeof(path))
    return 0;
  c->crypto = LoadLibraryExA(path, NULL, LOAD_WITH_ALTERED_SEARCH_PATH);
  if (!c->crypto)
    return 0;
  if (snprintf(path, sizeof(path), pattern, root, "ssl") >= (int)sizeof(path))
    return 0;
  c->lib = LoadLibraryExA(path, NULL, LOAD_WITH_ALTERED_SEARCH_PATH);
#else
#ifdef __APPLE__
  const char *name = "libssl.3.dylib";
#else
  const char *name = "libssl.so.3";
#endif
  if (root && *root) {
    if (*root != '/')
      return 0;
    if (snprintf(path, sizeof(path), "%s/lib/%s", root, name) >= (int)sizeof(path))
      return 0;
    c->lib = dlopen(path, RTLD_NOW | RTLD_LOCAL);
    if (!c->lib) {
      if (snprintf(path, sizeof(path), "%s/lib64/%s", root, name) >= (int)sizeof(path))
        return 0;
      c->lib = dlopen(path, RTLD_NOW | RTLD_LOCAL);
    }
  } else {
#ifdef __APPLE__
    c->lib = dlopen("/opt/homebrew/opt/openssl@3/lib/libssl.3.dylib", RTLD_NOW | RTLD_LOCAL);
    if (!c->lib)
      c->lib = dlopen("/usr/local/opt/openssl@3/lib/libssl.3.dylib", RTLD_NOW | RTLD_LOCAL);
#else
    c->lib = dlopen(name, RTLD_NOW | RTLD_LOCAL);
#endif
  }
#endif
  return c->lib != NULL;
}

static void *symbol(Context *c, const char *name) {
#ifdef _WIN32
  FARPROC fn = GetProcAddress(c->lib, name);
  return (void *)(fn ? fn : GetProcAddress(c->crypto, name));
#else
  return dlsym(c->lib, name);
#endif
}

static int load_api(Context *c, int crl, int ocsp) {
  if (!load_library(c)) {
    strcpy(c->error, "OpenSSL 3 unavailable. Check OPENSSL_ROOT_DIR");
    return 0;
  }
#define RESOLVE(type, name, params)                                                                \
  c->name = (type(*) params)symbol(c, #name);                                                      \
  if (!c->name) {                                                                                  \
    strcpy(c->error, "missing OpenSSL symbol " #name);                                             \
    return 0;                                                                                      \
  }
  TLS_API(RESOLVE)
  if ((c->OpenSSL_version_num() >> 28) != 3) {
    strcpy(c->error, "expected OpenSSL 3.x");
    return 0;
  }
  if (crl) {
    CRL_API(RESOLVE)
  }
  if (ocsp) {
    OCSP_API(RESOLVE)
  }
  if (c->proto == HTTP3) {
    QUIC_API(RESOLVE)
  }
#undef RESOLVE
  return 1;
}

static void ssl_error(Context *c, char *buf, const char *msg) {
  unsigned long code = c->ERR_get_error();
  if (code) {
    char detail[180];
    c->ERR_error_string_n(code, detail, sizeof(detail));
    snprintf(buf, 240, "%s: %s", msg, detail);
  } else
    snprintf(buf, 240, "%s", msg);
}

int http_error(Handle *h, const char *msg) {
  ssl_error(h->ctx, h->error, msg);
  return FAILED;
}

static moonbit_bytes_t message(const char *s) {
  size_t len = strlen(s);
  moonbit_bytes_t result = moonbit_make_bytes_raw((int32_t)len);
  if (len)
    memcpy(result, s, len);
  return result;
}

MOONBIT_FFI_EXPORT moonbit_bytes_t zhttp_context_error(Context *c) { return message(c->error); }
MOONBIT_FFI_EXPORT moonbit_bytes_t zhttp_error(Handle *h) { return message(h->error); }

/* Never prompt on a service's stdin for an encrypted key. */
static int no_password(char *buf, int size, int rw, void *arg) {
  (void)buf;
  (void)size;
  (void)rw;
  (void)arg;
  return 0;
}

static const char *protocols(int proto) {
  switch (proto) {
  case HTTP11:
    return "\010http/1.1";
  case HTTP2:
    return "\002h2";
  case HTTP3:
    return "\002h3";
  default:
    return "\002h2\010http/1.1";
  }
}

static int select_protocol(SSL *ssl, const unsigned char **out, unsigned char *size,
                           const unsigned char *client, unsigned int len, void *arg) {
  (void)ssl;
  const char *list = protocols(((Context *)arg)->proto);
  for (; *list; list += *list + 1) {
    unsigned int n = (unsigned char)*list;
    for (unsigned int i = 0; i < len;) {
      unsigned int m = client[i++];
      if (!m || m > len - i)
        return 2;
      if (m == n && !memcmp(list + 1, client + i, m)) {
        *out = client + i;
        *size = (unsigned char)m;
        return 0;
      }
      i += m;
    }
  }
  return 2; /* SSL_TLSEXT_ERR_ALERT_FATAL */
}

MOONBIT_FFI_EXPORT Context *zhttp_context(int server, int proto, moonbit_bytes_t cert,
                                          moonbit_bytes_t key, moonbit_bytes_t ca,
                                          moonbit_bytes_t crl, moonbit_bytes_t staple,
                                          int require_ocsp) {
  Context *c = moonbit_make_external_object(release_context, sizeof(Context));
  memset(c, 0, sizeof(*c));
  c->server = server;
  c->proto = proto;
  c->require_ocsp = require_ocsp;
  if (!load_api(c, *crl, require_ocsp || Moonbit_array_length(staple)))
    return c;
  c->ERR_clear_error();
  const SSL_METHOD *method =
      proto == HTTP3 ? (server ? c->OSSL_QUIC_server_method() : c->OSSL_QUIC_client_method())
                     : c->TLS_method();
  c->ctx = c->SSL_CTX_new(method);
  if (!c->ctx)
    goto fail;
  if (proto != HTTP3) {
    /* SSL_CTRL_SET_MIN_PROTO_VERSION, TLS 1.2. No compression or renegotiation. */
    if (!c->SSL_CTX_ctrl(c->ctx, 123, 0x0303, NULL))
      goto fail;
    c->SSL_CTX_set_options(c->ctx, (1ULL << 17) | (1ULL << 30));
    /* RFC 9113 section 9.2.2. This affects TLS 1.2 only. */
    if (!c->SSL_CTX_set_cipher_list(c->ctx, "ECDHE+AESGCM:ECDHE+CHACHA20"))
      goto fail;
  }
  if (server)
    c->SSL_CTX_set_alpn_select_cb(c->ctx, select_protocol, c);
  if (server || *cert) {
    c->SSL_CTX_set_default_passwd_cb(c->ctx, no_password);
    if (!c->SSL_CTX_use_certificate_chain_file(c->ctx, (char *)cert) ||
        !c->SSL_CTX_use_PrivateKey_file(c->ctx, (char *)key, 1) ||
        !c->SSL_CTX_check_private_key(c->ctx))
      goto fail;
  }
  if (!server || *ca) {
    /* PEER and, for mTLS listeners, FAIL_IF_NO_PEER_CERT. */
    c->SSL_CTX_set_verify(c->ctx, server ? 3 : 1, NULL);
    if (*ca) {
      if (!c->SSL_CTX_load_verify_locations(c->ctx, (char *)ca, NULL))
        goto fail;
    } else if (!c->SSL_CTX_set_default_verify_paths(c->ctx))
      goto fail;
  }
  if (!http_revocation(c, (const char *)crl, staple))
    goto fail;
  return c;
fail:
  ssl_error(c, c->error, "TLS context configuration failed");
  return c;
}

int http_client_setup(Handle *h, const char *host, int ip) {
  Context *c = h->ctx;
  const char *list = protocols(c->proto);
  if (!*host || c->SSL_set_alpn_protos(h->ssl, (const unsigned char *)list, (unsigned)strlen(list)))
    return 0;
  if (ip)
    return c->X509_VERIFY_PARAM_set1_ip_asc(c->SSL_get0_param(h->ssl), host);
  /* RFC 9525. NO_PARTIAL_WILDCARDS and NEVER_CHECK_SUBJECT require SAN. */
  c->SSL_set_hostflags(h->ssl, 0x04 | 0x20);
  return c->SSL_set1_host(h->ssl, host) == 1 &&
         c->SSL_ctrl(h->ssl, 55, 0, (void *)host) == 1; /* SNI */
}

MOONBIT_FFI_EXPORT void zhttp_close(Handle *h) {
  if (!h->ctx)
    return;
  Context *c = h->ctx;
  if (h->ssl)
    c->SSL_free(h->ssl);
  if (h->net)
    c->BIO_free(h->net);
  if (h->address)
    c->BIO_ADDR_free(h->address);
  h->ssl = NULL;
  h->ctx = NULL;
  moonbit_decref(c);
}

static void release_handle(void *p) { zhttp_close(p); }

Handle *http_handle(Context *c) {
  Handle *h = moonbit_make_external_object(release_handle, sizeof(Handle));
  memset(h, 0, sizeof(*h));
  moonbit_incref(c);
  h->ctx = c;
  return h;
}
