///|
test "RFC 9204 B.1 through B.4 including post-base and delayed insert" {
  let d = @pack.QpackDecoder(capacity=220)
  guard d.decode(@hex.decode("0000510b2f696e6465782e68746d6c"))
    is Ready(fields, acknowledge=false) else {
    fail("literal")
  }
  assert_eq(fields[0].value, b"/index.html")
  let section = @hex.decode("03811011")
  assert_true(d.decode(section) is Blocked(2))
  for
    hex in [
      "3fbd01", "c00f7777772e6578616d706c652e636f6d", "c10c2f73616d706c652f70617468",
    ] {
    let wire = @hex.decode(hex)
    let count = d.insert_count()
    for i in 0..<wire.length() {
      @test.assert_raise(() => d.instruction(wire[:i]))
      assert_eq(d.insert_count(), count)
    }
    assert_eq(d.instruction(wire), wire.length())
  }
  guard d.decode(section) is Ready(h, acknowledge=true) else {
    fail("dynamic references")
  }
  assert_eq(h[0].value, b"www.example.com")
  assert_eq(h[1].value, b"/sample/path")
  assert_eq(@pack.Acknowledge(4).encode(), b"\x84")
  ignore(
    d.instruction(
      @hex.decode("4a637573746f6d2d6b65790c637573746f6d2d76616c7565"),
    ),
  )
  let delayed = @hex.decode("050080")
  assert_true(d.decode(delayed) is Blocked(4))
  ignore(d.instruction(b"\x02"))
  guard d.decode(delayed) is Ready(h2, acknowledge=true) else {
    fail("duplicate")
  }
  assert_true(h2[0] == h[0])
}

///|
test "encoder pins acknowledged references, wraps counters and handles cancellation" {
  let enc = @pack.QpackEncoder(capacity=70)
  let dec = @pack.QpackDecoder(capacity=70)
  ignore(dec.instruction(enc.resize(70)))
  for n in 0..<40 {
    let f = @pack.Field(b"x", Bytes::make(1, n.to_byte()))
    ignore(dec.instruction(enc.insert(f)))
    @test.assert_raise(() => enc.resize(0))
    let early = enc.encode(0, [f])
    assert_true(dec.decode(early) is Ready(_, acknowledge=false))
    ignore(enc.instruction(@pack.Increment(1).encode()))
    let compressed = enc.encode(0, [f])
    guard dec.decode(compressed) is Ready(got, acknowledge=true) else {
      fail("dynamic")
    }
    assert_true(got == [f])
    @test.assert_raise(() => enc.resize(0))
    ignore(
      enc.instruction(
        if n % 2 == 0 {
          @pack.Acknowledge(0).encode()
        } else {
          @pack.Cancel(0).encode()
        },
      ),
    )
  }
  ignore(dec.instruction(enc.resize(0)))
  @test.assert_raise(() => enc.instruction(b"\x80"))
  @test.assert_raise(() => enc.instruction(b"\x01"))
  @test.assert_raise(() => enc.insert(@pack.Field(b"authorization", b"secret")))
}

///|
test "QPACK static indices, sensitive values and malformed references" {
  let fields = [
    @pack.Field(b":method", b"GET"),
    @pack.Field(b"x", b"\xff"),
    @pack.Field(b"set-cookie", b"a=b"),
  ]
  let enc = @pack.QpackEncoder()
  let dec = @pack.QpackDecoder()
  let block = enc.encode(0, fields)
  assert_eq(block[2], b'\xd1')
  assert_eq(
    enc.encode(0, [@pack.Field(b":status", b"204")]),
    b"\x00\x00\xff\x01",
  )
  guard dec.decode(block) is Ready(f, acknowledge=false) else { fail("static") }
  assert_eq(f[1].value, b"\xff")
  assert_true(f[2].sensitive)
  for s in ["", "00", "0100", "0080", "000080", "0000ff24", "000010", "00004f"] {
    @test.assert_raise(() => dec.decode(@hex.decode(s)))
  }
  @test.assert_raise(() => dec.instruction(b"\x21"))
}
