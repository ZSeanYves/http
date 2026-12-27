#include "bridge.h"

/* The MoonBit UDP socket drives a datagram pair. Keep addressing metadata
 * with each packet so a single listener can route multiple clients. */
static int set_address(Handle *h, moonbit_bytes_t addr, int port) {
  unsigned char net[2] = {(unsigned char)(port >> 8), (unsigned char)port};
  unsigned short wire;
  memcpy(&wire, net, 2);
  int size = Moonbit_array_length(addr);
  return (size == 4 || size == 16) &&
         h->ctx->BIO_ADDR_rawmake(h->address, size == 4 ? AF_INET : AF_INET6, addr, size, wire);
}

static int configure(Handle *h) {
  Context *c = h->ctx;
  return c->SSL_set_blocking_mode(h->ssl, 0) && c->SSL_set_default_stream_mode(h->ssl, 0) &&
         c->SSL_set_incoming_stream_policy(h->ssl, 1, 0);
}

MOONBIT_FFI_EXPORT Handle *zhttp_quic(Context *c, moonbit_bytes_t host, int ip,
                                      moonbit_bytes_t peer, int port) {
  Handle *h = http_handle(c);
  c->ERR_clear_error();
  h->ssl = c->server ? c->SSL_new_listener(c->ctx, 0) : c->SSL_new(c->ctx);
  h->address = c->BIO_ADDR_new();
  BIO *inner = NULL;
  if (!h->ssl || !h->address || !c->BIO_new_bio_dgram_pair(&inner, 262144, &h->net, 262144))
    goto fail;
  c->SSL_set_bio(h->ssl, inner, inner);
  /* SET_CAPS for the network and TLS ends, then SET_LOCAL_ADDR_ENABLE.
   * The network end provides the source address and handles destinations. */
  if (!c->BIO_ctrl(h->net, 87, 6, NULL) || !c->BIO_ctrl(inner, 87, 9, NULL) ||
      !c->BIO_ctrl(h->net, 84, 1, NULL))
    goto fail;
  if (c->server) {
    if (!c->SSL_set_blocking_mode(h->ssl, 0) || !c->SSL_listen(h->ssl))
      goto fail;
  } else {
    if (!configure(h) || !set_address(h, peer, port) ||
        !c->SSL_set1_initial_peer_addr(h->ssl, h->address) ||
        !http_client_setup(h, (char *)host, ip))
      goto fail;
  }
  return h;
fail:
  http_error(h, "QUIC setup failed");
  return h;
}

MOONBIT_FFI_EXPORT int zhttp_push(Handle *h, moonbit_bytes_t data, moonbit_bytes_t ip, int port) {
  if (!h->ssl || !h->net)
    return FAILED;
  Context *c = h->ctx;
  if (!Moonbit_array_length(data))
    return 0;
  c->ERR_clear_error();
  if (!set_address(h, ip, port))
    return http_error(h, "QUIC source address");
  Dgram msg = {data, Moonbit_array_length(data), NULL, h->address, 0};
  size_t count = 0;
  if (!c->BIO_sendmmsg(h->net, &msg, sizeof(msg), 1, 0, &count) || count != 1) {
    /* BIO_sendmmsg does not set BIO_should_retry. When the pair is full
     * it rolls back the packet and reports ERR_PACK(BIO, BIO_R_NON_FATAL).
     * Let the pump drain the pair without closing unrelated connections. */
    if (c->ERR_peek_last_error() == DGRAM_WOULD_BLOCK) {
      c->ERR_clear_error();
      return 0;
    }
    return http_error(h, "QUIC packet input");
  }
  return 1;
}

/* Address buffer: 2 network-order port bytes, then 4 or 16 address bytes. */
MOONBIT_FFI_EXPORT int zhttp_pop(Handle *h, moonbit_bytes_t data, moonbit_bytes_t addr) {
  if (!h->ssl || !h->net || Moonbit_array_length(addr) < 19)
    return FAILED;
  Context *c = h->ctx;
  if (!c->BIO_ctrl_pending(h->net))
    return 0;
  c->ERR_clear_error();
  Dgram msg = {data, Moonbit_array_length(data), NULL, c->server ? h->address : NULL, 0};
  size_t count = 0, len = 16;
  if (!c->BIO_recvmmsg(h->net, &msg, sizeof(msg), 1, 0, &count) || count != 1)
    return http_error(h, "QUIC recvmmsg");
  if (!c->server)
    return (int)msg.data_len;
  if (!c->BIO_ADDR_rawaddress(h->address, addr + 2, &len) || (len != 4 && len != 16))
    return http_error(h, "QUIC server output address");
  unsigned short port = c->BIO_ADDR_rawport(h->address);
  memcpy(addr, &port, 2);
  addr[18] = (unsigned char)len;
  return (int)msg.data_len;
}

MOONBIT_FFI_EXPORT int zhttp_tick(Handle *h) {
  if (!h->ssl)
    return FAILED;
  h->ctx->ERR_clear_error();
  if (!h->ctx->SSL_handle_events(h->ssl))
    return http_error(h, "QUIC event loop");
  return 1;
}

MOONBIT_FFI_EXPORT int zhttp_timeout(Handle *h) {
  if (!h->ssl)
    return FAILED;
  struct timeval tv;
  int infinite = 0;
  if (!h->ctx->SSL_get_event_timeout(h->ssl, &tv, &infinite))
    return http_error(h, "QUIC timeout");
  if (infinite || tv.tv_sec > 60)
    return 60000;
  return (int)(tv.tv_sec * 1000 + (tv.tv_usec + 999) / 1000);
}

MOONBIT_FFI_EXPORT int zhttp_ready(Handle *h, int listener) {
  if (!h->ssl)
    return FAILED;
  Context *c = h->ctx;
  if (listener)
    return c->SSL_get_accept_connection_queue_len(h->ssl) > 0;
  if (c->SSL_get_shutdown(h->ssl))
    return FAILED;
  return c->SSL_get_accept_stream_queue_len(h->ssl) > 0;
}

/* SSL_POLL_FLAG_NO_HANDLE_EVENTS. The endpoint already advanced the event
 * domain. A failure wakes the waiter to inspect its own SSL object. */
MOONBIT_FFI_EXPORT int zhttp_poll(Handle *h, int events) {
  if (!h->ssl || !events)
    return 1;
  PollItem item = {0};
  item.desc.type = 2; /* BIO_POLL_DESCRIPTOR_TYPE_SSL */
  item.desc.value.ssl = h->ssl;
  item.events = (uint32_t)events;
  struct timeval zero = {0};
  size_t count = 0;
  if (!h->ctx->SSL_poll(&item, 1, sizeof(item), &zero, 1, &count))
    return 1;
  return count != 0;
}

MOONBIT_FFI_EXPORT Handle *zhttp_accept(Handle *parent, int listener) {
  Context *c = parent->ctx;
  Handle *h = http_handle(c);
  c->ERR_clear_error();
  if (listener) {
    h->ssl = c->SSL_accept_connection(parent->ssl, 1);
    if (!h->ssl || !configure(h))
      http_error(h, "QUIC connection accept failed");
  } else {
    h->ssl = c->SSL_accept_stream(parent->ssl, 1);
    if (!h->ssl)
      http_error(h, "QUIC stream accept failed");
  }
  return h;
}

MOONBIT_FFI_EXPORT Handle *zhttp_open(Handle *parent, int uni) {
  Context *c = parent->ctx;
  Handle *h = http_handle(c);
  c->ERR_clear_error();
  h->ssl = c->SSL_new_stream(parent->ssl, 2 | (uni ? 1 : 0));
  if (!h->ssl) {
    unsigned long code = c->ERR_get_error();
    if ((code & 0x7fffff) != STREAM_LIMIT) {
      if (code)
        c->ERR_error_string_n(code, h->error, sizeof(h->error));
      else
        strcpy(h->error, "QUIC stream open failed");
    }
  }
  return h;
}

MOONBIT_FFI_EXPORT int64_t zhttp_id(Handle *h) {
  return h->ssl ? (int64_t)h->ctx->SSL_get_stream_id(h->ssl) : -1;
}

MOONBIT_FFI_EXPORT int zhttp_fin(Handle *h) {
  if (!h->ssl)
    return FAILED;
  h->ctx->ERR_clear_error();
  return h->ctx->SSL_stream_conclude(h->ssl, 0) ? 1 : http_error(h, "QUIC FIN failed");
}

MOONBIT_FFI_EXPORT void zhttp_reset(Handle *h, int code) {
  if (h->ssl) {
    ResetArgs args = {(uint32_t)code};
    h->ctx->SSL_stream_reset(h->ssl, &args, sizeof(args));
  }
}

MOONBIT_FFI_EXPORT void zhttp_quit(Handle *h, int code) {
  if (h->ssl) {
    CloseArgs args = {(uint32_t)code, NULL};
    /* One-shot close cannot wait for peer ACKs. Flush is the responsibility
     * of the asynchronous drain path before this final close. */
    h->ctx->SSL_shutdown_ex(h->ssl, 1 | 2 | 4, &args, sizeof(args));
  }
}

/* No rapid shutdown here. QUIC needs the event pump until outstanding
 * stream bytes are acknowledged, including bytes queued before a FIN. */
MOONBIT_FFI_EXPORT int zhttp_finish_quic(Handle *h, int code) {
  if (!h->ssl)
    return FAILED;
  CloseArgs args = {(uint32_t)code, NULL};
  h->ctx->ERR_clear_error();
  int n = h->ctx->SSL_shutdown_ex(h->ssl, 4, &args, sizeof(args));
  if (n >= 0)
    return n;
  int err = h->ctx->SSL_get_error(h->ssl, n);
  return (err == 2 || err == 3) ? 0 : http_error(h, "QUIC shutdown");
}
