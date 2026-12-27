///|
/// Recover the message boundary relative to the whole input, even when
/// the decoder reaches End before all fragments have been submitted.
fn decode_fragments(
  wire : Bytes,
  width : Int32,
) -> (Bytes, Bytes, Array[@http.Field], Int32)? raise {
  try {
    let decoder = @h1.Decoder::request()
    let mut head = b""
    let mut data = b""
    let mut trailers = []
    for start = 0; start < wire.length(); start = start + width {
      let part = wire[start:start + width]
      decoder.feed(part)
      let stop = start + part.length()
      if stop == wire.length() {
        decoder.finish_input()
      }
      while decoder.next() is Some(event) {
        match event {
          Request(h, _) => head = @h1.Encoder::request(h).head
          Data(bytes) => data = data + bytes.to_owned()
          Trailers(fields) => trailers = fields.fields().to_owned()
          End =>
            return Some(
              (head, data, trailers, stop - decoder.remainder().length()),
            )
          Response(_, _) => fail("unexpected response event")
        }
      }
    }
    fail("unfinished message at EOF")
  } catch {
    @http.Invalid(_)
    | @http.Incomplete(_)
    | @http.Unsupported(_)
    | @http.Limit(_) => None
    e => raise e
  }
}

///|
test "mutated requests keep the same validity and boundary across read widths" {
  let next = b"GET /tail HTTP/1.0\r\n\r\n"
  for
    input in [
      b"POST / HTTP/1.1\r\nHost: site\r\nContent-Length: 4\r\n\r\nbody", b"POST /a HTTP/1.1\r\nHost: site\r\nTransfer-Encoding: chunked\r\n\r\n2;t=\"a\"\r\nxx\r\n0\r\nx-v: yes\r\n\r\n",
    ] {
    for i in 0..<input.length() {
      for
        replacement in [
          b'\x00', b'\t', b' ', b'\r', b'\n', b'0', b'3', b':', b'\x7f', b'\xff',
        ] {
        let wire = Bytes::makei(input.length(), j => {
            if i == j {
              replacement
            } else {
              input[j]
            }
          }) +
          next
        let expected = decode_fragments(wire, wire.length())
        for width in [1, 3, 17] {
          if expected != decode_fragments(wire, width) {
            fail("position \{i}, replacement \{replacement}, width \{width}")
          }
        }
      }
    }
  }
}
