///|
#cfg(not(target="wasm-gc"))
async test "body overrun cancels once and never returns partial data" {
  let mut stopped = 0
  let body = @stream.Body(() => Chunk(b"too big"), cancel=() => stopped += 1)
  @test.assert_raise_async(() => body.collect(max_bytes=5))
  body.cancel()
  assert_eq(stopped, 1)
  @test.assert_raise_async(() => body.read())
  let short = @stream.Body(() => End(@http.Headers()), length=1)
  @test.assert_raise_async(() => short.collect())
}

///|
#cfg(not(target="wasm-gc"))
async test "cancel in-flight and reject concurrent reads" {
  let mut stop = false
  let body = @stream.Body(
    () => {
      @async.sleep(20)
      Chunk(b"x")
    },
    cancel=() => stop = true,
  )
  @async.with_task_group(group => {
    let read = group.spawn(() => body.read(), allow_failure=true)
    @async.sleep(1)
    @test.assert_raise_async(() => body.read())
    body.cancel()
    @test.assert_raise_async(() => read.wait())
  })
  assert_true(stop)
}
