///|
/// RFC 9111 delta-seconds saturate at 2^31 rather than wrapping.
fn seconds(s : StringView) -> Int64? {
  if s.is_empty() {
    return None
  }
  let mut n = 0L
  for i in 0..<s.length() {
    if s[i] < '0' || s[i] > '9' {
      return None
    }
    n = (n * 10 + s[i].to_int().to_int64() - 48).min(2147483648L)
  }
  Some(n)
}
