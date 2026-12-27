///|
/// Encode an HPACK/QPACK string without the length prefix.
pub fn huffman_encode(input : BytesView) -> Bytes {
  let out = @buffer.Buffer(capacity=input.length())
  let mut bits = 0UL
  let mut count = 0
  for b in input {
    let (code, width) = codes[b.to_int()]
    bits = (bits << width) | code.to_uint64()
    count += width
    while count >= 8 {
      count -= 8
      out.write_byte((bits >> count).to_byte())
    }
  }
  if count > 0 {
    let pad = 8 - count
    out.write_byte(((bits << pad) | ((1UL << pad) - 1)).to_byte())
  }
  out.to_bytes()
}

///|
/// The shortest code is five bits. Each four-bit transition therefore emits
/// at most one symbol. Low nine bits are symbol+1, high bits are the next node.
fn transitions() -> (FixedArray[Int32], FixedArray[Bool]) {
  let edges = FixedArray::make(512, 0)
  let accept = FixedArray::make(256, false)
  accept[0] = true
  let mut next = 1
  for symbol, pair in codes {
    let (bits, width) = pair
    let mut node = 0
    for i = width - 1; i >= 0; i = i - 1 {
      let edge = 2 * node + ((bits >> i) & 1)
      if i == 0 {
        edges[edge] = -1 - symbol
      } else {
        if edges[edge] == 0 {
          edges[edge] = next
          next += 1
        }
        node = edges[edge]
        if symbol == 256 && width - i <= 7 {
          accept[node] = true
        }
      }
    }
  }
  let table = FixedArray::make(4096, 0)
  for i in 0..<4096 {
    let mut node = i >> 4
    let mut emit = 0
    for bit = 3; bit >= 0; bit = bit - 1 {
      node = edges[2 * node + ((i >> bit) & 1)]
      if node < 0 {
        emit = -node
        node = 0
      }
    }
    table[i] = (node << 9) | emit
  }
  (table, accept)
}

///|
let decode_table : (FixedArray[Int32], FixedArray[Bool]) = transitions()

///|
/// Reject EOS in the payload, incomplete codes and non-EOS padding.
pub fn huffman_decode(
  input : BytesView,
  max_bytes~ : Int32 = 65536,
) -> Bytes raise @http.HttpError {
  if max_bytes < 0 ||
    input.length().to_int64() * 8 > max_bytes.to_int64() * 30 + 7 {
    raise @http.Limit("Huffman output")
  }
  let (table, accept) = decode_table
  let out = @buffer.Buffer(capacity=input.length().min(max_bytes))
  let mut state = 0
  for b in input {
    for shift = 4; shift >= 0; shift = shift - 4 {
      let step = table[(state << 4) | ((b.to_int() >> shift) & 15)]
      state = step >> 9
      let symbol = (step & 511) - 1
      if symbol >= 0 {
        if symbol == 256 {
          raise @http.Invalid("Huffman EOS")
        }
        if out.length() >= max_bytes {
          raise @http.Limit("Huffman output")
        }
        out.write_byte(symbol.to_byte())
      }
    }
  }
  guard accept[state] else { raise @http.Invalid("Huffman padding") }
  out.to_bytes()
}
