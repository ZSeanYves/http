///|
priv type Provider

///|
priv type Handle

///|
#borrow(cert, key, ca, crl, staple)
extern "c" fn provider(
  server : Bool,
  proto : Int32,
  cert : Bytes,
  key : Bytes,
  ca : Bytes,
  crl : Bytes,
  staple : Bytes,
  require_ocsp : Bool,
) -> Provider = "zhttp_context"

///|
#borrow(c)
extern "c" fn provider_error(c : Provider) -> Bytes = "zhttp_context_error"

///|
#borrow(c, host)
extern "c" fn tls(c : Provider, host : Bytes, ip : Bool) -> Handle = "zhttp_tls"

///|
#borrow(h)
extern "c" fn problem(h : Handle) -> Bytes = "zhttp_error"

///|
#borrow(h)
extern "c" fn close(h : Handle) -> Unit = "zhttp_close"

///|
#borrow(h)
extern "c" fn handshake(h : Handle) -> Int32 = "zhttp_handshake"

///|
#borrow(h)
extern "c" fn selected(h : Handle) -> Int32 = "zhttp_selected"

///|
#borrow(h, data)
extern "c" fn feed(h : Handle, data : Bytes) -> Int32 = "zhttp_feed"

///|
#borrow(h, data)
extern "c" fn drain(h : Handle, data : FixedArray[Byte]) -> Int32 = "zhttp_drain"

///|
#borrow(h, data)
extern "c" fn read_data(h : Handle, data : FixedArray[Byte]) -> Int32 = "zhttp_read"

///|
#borrow(h, data)
extern "c" fn write_data(
  h : Handle,
  data : Bytes,
  off : Int32,
  len : Int32,
) -> Int32 = "zhttp_write"

///|
#borrow(h)
extern "c" fn shutdown(h : Handle) -> Unit = "zhttp_shutdown"
