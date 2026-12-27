///|
#cfg(not(target="wasm-gc"))
fn fragmented(data : Bytes, width : Int32) -> @stream.Body {
  let mut offset = 0
  @stream.Body(() => {
    if offset == data.length() {
      return End(@http.Headers::of([("x-tail", "ok")]))
    }
    let chunk = data[offset:offset + width]
    offset += chunk.length()
    Chunk(chunk)
  })
}

///|
#cfg(not(target="wasm-gc"))
async test "compressed streams keep exact view offsets, trailers and checksums" {
  for coding in [@content.Gzip, Deflate] {
    for
      raw in [
        b"",
        b"abc",
        Bytes::make(350000, b'0'),
        Bytes::from_array(
          FixedArray::makei(130021, i => ((i * i + i * 97) >> 7).to_byte()),
        ),
      ] {
      let encoded = @content.encode(fragmented(raw, 137), coding).collect()
      let decoded = @content.decode(
        fragmented(encoded, 1),
        coding,
        max_output_bytes=raw.length().to_int64(),
      )
      assert_true(decoded.collect() == raw)
      assert_eq(decoded.trailers().text("x-tail"), Some("ok"))
      let damaged = encoded[:encoded.length() - 1].to_owned() + b"\x42"
      for
        bad in [
          b"",
          encoded[:encoded.length() - 1].to_owned(),
          encoded + b"x",
          damaged,
        ] {
        @test.assert_raise_async(() => {
          @content.decode(@stream.Body::bytes(bad), coding).collect()
        })
      }
    }
  }
}

///|
#cfg(not(target="wasm-gc"))
async test "stacked content codings, concatenated gzip members and decoded limit" {
  let data = @gzip.compress(b"abc") + @gzip.compress(b"def")
  let reply = @stream.Reply(
    200,
    headers=@http.Headers::of([("Content-Encoding", "GZip, deflate")]),
    data=@zlib.compress(data),
  )
  let result = @content.decode_reply(reply, "GET", max_output_bytes=100)
  assert_eq(result.head.headers.get("content-encoding"), None)
  assert_eq(result.body.collect(), b"abcdef")
  let bomb = @gzip.compress(Bytes::make(300000, 0))
  let mut cancelled = false
  let src = @stream.Body(() => Chunk(bomb), cancel=() => cancelled = true)
  let decoded = @content.decode(src, Gzip, max_output_bytes=4096)
  @test.assert_raise_async(() => decoded.read())
  assert_true(cancelled)
  let partial = @stream.Reply(
    206,
    headers=@http.Headers::of([("content-encoding", "br")]),
    data=b"raw",
  )
  assert_eq(@content.decode_reply(partial, "GET").body.collect(), b"raw")
}
