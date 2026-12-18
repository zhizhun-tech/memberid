import assert from "node:assert/strict"
import test from "node:test"
import { saveResourceEdit } from "../src/api-resource-save.ts"

test("only removed names need confirmation and cancellation makes no request", () => {
  const read = { name: "read" },
    write = { name: "write" },
    publish = { name: "publish" }
  let requests = 0
  const send = () => {
    requests++
  }
  for (const after of [
    [read, write],
    [write, read],
    [read, publish, write],
  ]) {
    saveResourceEdit(
      [read, write],
      after,
      () => assert.fail("unexpected confirmation"),
      send
    )
  }
  for (const agreed of [false, true]) {
    saveResourceEdit(
      [read, write],
      [read, publish],
      (message) => {
        assert.match(message, /write/)
        assert.doesNotMatch(message, /read|publish/)
        return agreed
      },
      send
    )
    assert.equal(requests, agreed ? 4 : 3)
  }
})
