///|
test "bench decode 1 KiB request" (b : @bench.T) {
  let wire = b"POST /upload HTTP/1.1\r\nHost: example.test\r\nContent-Length: 1024\r\n\r\n" +
    Bytes::make(1024, b'a')
  b.bench(() => {
    let d = @h1.Decoder::request()
    try! d.feed(wire)
    let mut events = 0
    while (try! d.next()) is Some(_) {
      events += 1
    }
    b.keep(events)
  })
}
