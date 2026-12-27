///|
/// HTTP deflate uses the zlib wrapper, including the Adler-32 trailer.
#derive(Eq, Debug)
pub(all) enum Coding {
  Gzip
  Deflate
}

///|
priv enum Codec {
  GzipIn(@gzip.Decoder)
  GzipOut(@gzip.Encoder)
  ZlibIn(@zlib.Decoder)
  ZlibOut(@zlib.Encoder)
}

///|
fn Codec::step(
  self : Codec,
  input : BytesView,
  output : MutArrayView[Byte],
  eof : Bool,
) -> @flate.StepResult raise {
  let action : @flate.DeflateAction = if eof { Finish } else { Continue }
  let ret = match self {
    GzipIn(d) => d.step(input, output)
    ZlibIn(d) => d.step(input, output)
    GzipOut(e) => return e.step(input, output, action~)
    ZlibOut(e) => return e.step(input, output, action~)
  }
  if eof && ret.status == NeedMoreInput {
    let status = match self {
      GzipIn(d) => d.check_end()
      ZlibIn(d) => d.check_end()
      _ => ret.status
    }
    return { ..ret, status, }
  }
  ret
}

///|
fn transform(
  source : @stream.Body,
  codec : Codec,
  limit : Int64,
) -> @stream.Body {
  let mut remaining = limit
  let mut rest : BytesView = b""
  let mut status : @flate.Status = NeedMoreInput
  let mut members = 0
  let output : FixedArray[Byte] = FixedArray::make(16384, 0)
  @stream.Body(
    () => {
      for ;; {
        if rest.is_empty() && status != NeedMoreOutput && !source.finished() {
          if source.read() is Some(data) {
            rest = data
          }
        }
        if status == Done {
          if codec is ZlibIn(d) && !d.unused_input().is_empty() {
            raise @http.Invalid("trailing deflate data")
          }
          if rest.is_empty() {
            return End(source.trailers())
          }
          guard codec is GzipIn(d) else {
            raise @http.Invalid("trailing content")
          }
          members += 1
          if members >= 1024 {
            raise @http.Limit("gzip members")
          }
          d.reset()
        }
        let input = rest[:rest.length().min(16384)]
        let result = codec.step(input, output.mut_view(), source.finished()) catch {
          _ => raise @http.Invalid("damaged or truncated compressed content")
        }
        rest = rest[result.consumed:]
        status = result.status
        if result.produced > 0 {
          if result.produced.to_int64() > remaining {
            raise @http.Limit("decoded content")
          }
          remaining -= result.produced.to_int64()
          return Chunk(Bytes::from_array(output[:result.produced])[:])
        }
        if result.consumed == 0 &&
          status != Done &&
          (source.finished() || !input.is_empty()) {
          raise @http.Invalid("content codec made no progress")
        }
      }
    },
    cancel=() => source.cancel(),
  )
}

///|
/// Pull-based compression. The resulting body has unknown length. Set
/// Content-Encoding and remove any old Content-Length before sending.
pub fn encode(body : @stream.Body, coding : Coding) -> @stream.Body {
  let codec : Codec = match coding {
    Gzip => GzipOut(@gzip.Encoder())
    Deflate => ZlibOut(@zlib.Encoder())
  }
  transform(body, codec, 0x7fffffffffffffffL)
}

///|
/// Validate checksums and reject truncation and trailing garbage at EOF.
/// Consume the complete body before treating decoded bytes as verified.
pub fn decode(
  body : @stream.Body,
  coding : Coding,
  max_output_bytes~ : Int64 = 8388608L,
) -> @stream.Body raise @http.HttpError {
  if max_output_bytes < 0 {
    raise @http.Invalid("negative decompression limit")
  }
  let codec : Codec = match coding {
    Gzip => GzipIn(@gzip.Decoder())
    Deflate => ZlibIn(@zlib.Decoder())
  }
  transform(body, codec, max_output_bytes)
}

///|
/// Apply Content-Encoding in reverse order. Each layer has its own output
/// bound. Leave partial responses and metadata alone. Keep validators for
/// the original representation and remove obsolete wire framing.
pub fn decode_reply(
  reply : @stream.Reply,
  meth : String,
  max_output_bytes~ : Int64 = 8388608L,
) -> @stream.Reply raise @http.HttpError {
  errdefer reply.body.cancel()
  if @http.payload(meth, reply.head.status) != Content ||
    reply.head.status == 206 ||
    reply.head.headers.get("content-encoding") is None {
    return reply
  }
  let codings : Array[Coding] = []
  for field in reply.head.headers.all("content-encoding") {
    for item in @ascii.decode_lossy(field).split(",") {
      if codings.length() == 4 {
        raise @http.Limit("content coding layers")
      }
      match item.trim(chars=" \t").to_lower() {
        "gzip" | "x-gzip" => codings.push(Gzip)
        "deflate" => codings.push(Deflate)
        _ => raise @http.Unsupported("content coding")
      }
    }
  }
  let mut body = reply.body
  while codings.pop() is Some(coding) {
    body = decode(body, coding, max_output_bytes~)
  }
  let headers = reply.head.headers.copy()
  for name in ["content-encoding", "content-length", "transfer-encoding"] {
    headers.remove(name)
  }
  { head: { ..reply.head, headers, }, body, }
}
