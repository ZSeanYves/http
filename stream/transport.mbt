///|
/// Host byte stream. read returns None for EOF, write sends the entire view,
/// and close interrupts outstanding I/O and must be idempotent.
pub(all) struct Duplex {
  read : async () -> Bytes?
  write : async (BytesView) -> Unit
  close : () -> Unit
}

///|
/// The host owns stream IDs, congestion control and delivery. A normal finish
/// closes the write side only. Reset aborts the stream with an application code.
pub(all) struct QuicStream {
  id : Int64
  io : Duplex
  finish : async () -> Unit
  reset : (Int32) -> Unit
}

///|
pub(all) struct Quic {
  open_stream : async (Bool) -> QuicStream
  accept_stream : async () -> QuicStream
  /// Wait for acknowledgement of submitted data during graceful shutdown.
  /// Hosts without a drain operation may supply None. close must still be
  /// idempotent and able to interrupt a pending stream operation.
  drain : (async (Int32) -> Unit)?
  close : (Int32) -> Unit
}

///|
pub type Handler = async (Incoming) -> Reply
