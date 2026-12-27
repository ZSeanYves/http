///|
fn main {
  match @env.args() {
    [_, "hpack", root] => hpack(root)
    [_, "qpack", root] => qpack(root)
    _ => fail("usage: corpus (hpack|qpack) <repository>")
  }
}
