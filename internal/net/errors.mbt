///|
#borrow(fd)
pub extern "c" fn interrupt_tcp(fd : @types.Fd) -> Unit = "zhttp_interrupt_tcp"

///|
extern "c" fn transient(code : Int32, accepting : Bool) -> Bool = "zhttp_transient_socket_error"

///|
/// Only the listener shares a socket between unrelated peers. A dedicated
/// client's errors and permanent socket failures must propagate.
pub fn packet_lost(e : Error) -> Bool {
  e is @os_error.OsError(_, raw_code~, ..) && transient(raw_code, false)
}

///|
/// A single aborted peer should not stop the listener. Cap the backoff and
/// return persistent failures to the owner instead of retrying forever.
pub async fn accept(
  listener : @socket.TcpServer,
  on_error : (Error) -> Unit,
) -> @socket.Tcp {
  for delay = 5; ; delay = delay * 2 {
    let conn = listener.accept() catch {
      @os_error.OsError(_, raw_code~, ..) as e if delay <= 1000 &&
        transient(raw_code, true) => {
        on_error(e)
        @async.sleep(delay)
        continue
      }
      e => raise e
    }
    return conn
  }
}
