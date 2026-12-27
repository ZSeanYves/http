///|
priv struct Session {
  ep : Endpoint
  h : Handle
  mut ended : Bool
  client : Bool
}

///|
fn Session::check_open(self : Session) -> Unit raise {
  self.ep.ensure_open()
  if self.ended {
    raise TlsError("QUIC connection closed")
  }
}

///|
fn Session::stream(self : Session, h : Handle) -> @stream.QuicStream {
  let ep = self.ep
  let id = stream_id(h)
  let buffer : FixedArray[Byte] = FixedArray::make(16384, 0)
  let mut reading = false
  let mut writing = false
  let dispose = () => {
    close(h)
    ep.wake()
    if reading || writing {
      ep.notify()
    }
  }
  let io : @stream.Duplex = {
    read: () => {
      if reading {
        raise TlsError("concurrent stream read")
      }
      reading = true
      defer {
        reading = false
      }
      for ;; {
        self.check_open()
        let n = check(h, read_data(h, buffer))
        if n == 0 {
          return None
        }
        if n > 0 {
          ep.wake()
          return Some(Bytes::from_array(buffer[:n]))
        }
        ep.wait(h, 0x54) // SSL_POLL_EVENT_RE | EC
      }
    },
    write: bytes => {
      if writing {
        raise TlsError("concurrent stream write")
      }
      writing = true
      defer {
        writing = false
      }
      let mut data = bytes
      while !data.is_empty() {
        self.check_open()
        let n = check(
          h,
          write_data(
            h,
            data.data(),
            data.start_offset(),
            data.length().min(16384),
          ),
        )
        ep.wake()
        if n == 0 {
          raise TlsError("closed write stream")
        }
        if n > 0 {
          data = data[n:]
        } else {
          ep.wait(h, 0xa4)
        } // WE | EC
      }
    },
    close: dispose,
  }
  {
    id,
    io,
    finish: () => {
      self.check_open()
      ignore(check(h, fin(h)))
      ep.wake()
    },
    reset: code => {
      reset(h, code)
      dispose()
    },
  }
}

///|
async fn Session::open(self : Session, uni : Bool) -> @stream.QuicStream {
  for ;; {
    self.check_open()
    let h = open_stream(self.h, uni)
    verify(h)
    if stream_id(h) >= 0 {
      return self.stream(h)
    }
    close(h)
    self.ep.wait(self.h, if uni { 0x1004 } else { 0x804 }) // OSU or OSB, plus EC
  }
}

///|
async fn Session::incoming(self : Session) -> @stream.QuicStream {
  self.check_open()
  while check(self.h, ready(self.h, false)) == 0 {
    self.ep.wait(self.h, 0x604) // SSL_POLL_EVENT_ISE
    self.check_open()
  }
  let h = accept(self.h, false)
  verify(h)
  self.stream(h)
}

///|
fn session(ep : Endpoint, h : Handle, client : Bool) -> @stream.Quic {
  let s : Session = { ep, h, client, ended: false, }
  {
    open_stream: uni => s.open(uni),
    accept_stream: () => s.incoming(),
    drain: Some(async fn(code) {
      while !s.ended {
        s.check_open()
        let complete = check(h, finish_quic(h, code))
        ep.wake()
        if complete == 1 {
          return
        }
        ep.wait(h, 0)
      }
    }),
    close: code => {
      if s.ended {
        return
      }
      s.ended = true
      quit(h, code)
      if s.client {
        ep.closing = true
      } else {
        close(h)
      }
      ep.wake()
      ep.notify(all=true)
    },
  }
}
