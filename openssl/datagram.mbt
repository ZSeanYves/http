///|
#borrow(c, host, peer)
extern "c" fn quic(
  c : Provider,
  host : Bytes,
  ip : Bool,
  peer : Bytes,
  port : Int32,
) -> Handle = "zhttp_quic"

///|
#borrow(h, data, ip)
extern "c" fn push_packet(
  h : Handle,
  data : Bytes,
  ip : Bytes,
  port : Int32,
) -> Int32 = "zhttp_push"

///|
#borrow(h, data, address)
extern "c" fn pop_packet(
  h : Handle,
  data : FixedArray[Byte],
  address : FixedArray[Byte],
) -> Int32 = "zhttp_pop"

///|
#borrow(h)
extern "c" fn tick(h : Handle) -> Int32 = "zhttp_tick"

///|
#borrow(h)
extern "c" fn timeout(h : Handle) -> Int32 = "zhttp_timeout"

///|
#borrow(h)
extern "c" fn ready(h : Handle, listener : Bool) -> Int32 = "zhttp_ready"

///|
#borrow(h)
extern "c" fn poll(h : Handle, events : Int32) -> Bool = "zhttp_poll"

///|
#borrow(h)
extern "c" fn accept(h : Handle, listener : Bool) -> Handle = "zhttp_accept"

///|
#borrow(h)
extern "c" fn open_stream(h : Handle, uni : Bool) -> Handle = "zhttp_open"

///|
#borrow(h)
extern "c" fn stream_id(h : Handle) -> Int64 = "zhttp_id"

///|
#borrow(h)
extern "c" fn fin(h : Handle) -> Int32 = "zhttp_fin"

///|
#borrow(h)
extern "c" fn reset(h : Handle, code : Int32) -> Unit = "zhttp_reset"

///|
#borrow(h)
extern "c" fn quit(h : Handle, code : Int32) -> Unit = "zhttp_quit"

///|
#borrow(h)
extern "c" fn finish_quic(h : Handle, code : Int32) -> Int32 = "zhttp_finish_quic"

///|
fn address_bytes(ip : @socket.IpAddr) -> Bytes {
  match ip {
    Ipv4(v) => Bytes::makei(4, i => (v >> (24 - i * 8)).to_byte())
    Ipv6(bytes, ..) => bytes
  }
}

///|
fn destination(buf : FixedArray[Byte]) -> @socket.Addr {
  let ip = if buf[18] == 4 {
    let mut v = 0U
    for i in 2..<6 {
      v = (v << 8) | buf[i].to_uint()
    }
    @socket.IpAddr::v4(v)
  } else {
    @socket.IpAddr::v6(Bytes::from_array(buf[2:18]))
  }
  @socket.Addr(ip, ((buf[0].to_int() << 8) | buf[1].to_int()).to_uint16())
}
