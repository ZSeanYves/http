///|
pub struct Input {
  mut input : BytesView
  priv mut partial : @buffer.Buffer?
}

///|
pub fn Input::Input() -> Input {
  { input: b"", partial: None, }
}

///|
pub fn Input::supply(self : Input, bytes : BytesView) -> Unit {
  self.input = bytes
}

///|
pub fn Input::first(self : Input) -> Byte {
  match self.partial {
    Some(b) => b.view()[0]
    None => self.input[0]
  }
}

///|
pub fn Input::fragmented(self : Input) -> Bool {
  self.partial is Some(_)
}

///|
pub fn Input::take(self : Input, n : Int32) -> BytesView? {
  let input = self.input
  if self.partial is Some(b) {
    let left = n - b.length()
    b.write_bytesview(input[:left])
    self.input = input[left:]
    if b.length() < n {
      return None
    }
    self.partial = None
    Some(b.to_bytes()[:])
  } else if n <= input.length() {
    self.input = input[n:]
    Some(input[:n])
  } else {
    if !input.is_empty() {
      self.partial = Some(@buffer.from_bytes(input))
    }
    self.input = b""
    None
  }
}
