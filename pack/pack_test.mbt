///|
test "RFC 7541 C.4, Huffman request sequence with shared context" {
  let dec = @pack.HpackDecoder()
  let enc = @pack.HpackEncoder()
  for
    hex in [
      "828684418cf1e3c2e5f23a6ba0ab90f4ff", "828684be5886a8eb10649cbf", "828785bf408825a849e95ba97d7f8925a849e95bb8e8b4bf",
    ] {
    let block = @hex.decode(hex)
    let fields = dec.decode(block)
    assert_eq(fields[3].name, b":authority")
    assert_eq(fields[3].value, b"www.example.com")
    assert_eq(enc.encode(fields), block)
  }
}

///|
test "all Huffman symbols, exact padding and output budget" {
  let data = Bytes::makei(256, i => i.to_byte())
  let encoded = @pack.huffman_encode(data)
  assert_eq(@pack.huffman_decode(encoded, max_bytes=256), data)
  @test.assert_raise(() => @pack.huffman_decode(encoded, max_bytes=255))
  for i in 0..<256 {
    let s = data[i:]
    assert_eq(@pack.huffman_decode(@pack.huffman_encode(s)), s.to_owned())
  }
  for hex in ["ff", "ffffffff", "00", "fffffffc", "f1e3c2e5f23a6ba0ab90f4fe"] {
    @test.assert_raise(() => @pack.huffman_decode(@hex.decode(hex)))
  }
}

///|
test "dynamic eviction, required minimum and never-indexed secrets" {
  let e = @pack.HpackEncoder()
  let d = @pack.HpackDecoder()
  let fields = [
    @pack.Field(b"x", b"1"),
    @pack.Field(b"authorization", b"token"),
  ]
  let first = e.encode(fields)
  assert_true(d.decode(first)[1].sensitive)
  let second = e.encode(fields)
  assert_eq(second[0], b'\xbe')
  assert_eq(second[1], b'\x1f')
  assert_true(d.decode(second)[1].sensitive)
  for cap in [0, 128] {
    e.set_limit(cap)
    d.set_limit(cap)
  }
  let resized = e.encode(fields)
  assert_eq(resized[0], b'\x20')
  assert_eq(d.decode(resized)[0].value, b"1")
  d.set_limit(0)
  @test.assert_raise(() => d.decode(b"\x82"))
  @test.assert_raise(() => d.decode(b"\x20\x82"))
}

///|
test "invalid indices, integer overflow, incomplete literals and decompressed cap" {
  for
    hex in [
      "80", "be", "ff80808080808080808001", "82ff", "8220", "3fe21f", "40036162",
    ] {
    @test.assert_raise(() => @pack.HpackDecoder().decode(@hex.decode(hex)))
  }
  let d = @pack.HpackDecoder(limits=@http.Limits(header_bytes=60))
  @test.assert_raise(() => d.decode(b"\x82\x82"))
}

///|
test "bench Huffman www.example.com" (b : @bench.T) {
  b.bench(() => b.keep(@pack.huffman_encode(b"www.example.com").length()))
}
