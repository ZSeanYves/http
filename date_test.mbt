///|
test "three HTTP dates, centuries and UNIX seconds" {
  let now_s = 1798353652L
  let imf = "Sun, 06 Nov 1994 08:49:37 GMT"
  for
    text in [imf, "Sunday, 06-Nov-94 08:49:37 GMT", "Sun Nov  6 08:49:37 1994"] {
    assert_eq(@http.parse_date(text, now_s~), Some(784111777L))
  }
  assert_eq(@http.format_date(784111777L), imf)
  assert_eq(@http.format_date(0), "Thu, 01 Jan 1970 00:00:00 GMT")
  for
    n in [
      -11644473600L, -2203891200L, -1L, 0L, 1L, 951782400L, 2147483648L, 4107542400L,
      253402300799L,
    ] {
    assert_eq(@http.parse_date(@http.format_date(n), now_s~), Some(n))
  }
  for
    text in [
      "Wed, 29 Feb 1900 00:00:00 GMT", "Sun, 06 Nov 1994 28:49:37 GMT", "Sun, 06 Nov 1994 08:49:37 UTC",
      "not a date", "Sun, 06 Foo 1994 08:49:37 GMT",
    ] {
    assert_eq(@http.parse_date(text, now_s~), None)
  }
  @test.assert_raise(() => @http.format_date(253402300800L))
}
