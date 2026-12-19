import assert from "node:assert/strict"
import { spawn } from "node:child_process"
import { once } from "node:events"
import { mkdtemp, readFile, rm } from "node:fs/promises"
import { join } from "node:path"
import { setTimeout as sleep } from "node:timers/promises"

const [, , browser, temporaryRoot, url, ...operations] = process.argv
assert.ok(operations.length)
const profile = await mkdtemp(join(temporaryRoot, "profile-"))
const child = spawn(browser, [
  "--headless=new", "--disable-gpu", "--no-first-run", "--disable-background-networking",
  "--disable-sync", "--remote-debugging-port=0", "--remote-debugging-address=127.0.0.1",
  "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1", "--user-data-dir=" + profile, "about:blank",
], { windowsHide: true, stdio: "ignore" })
const exited = once(child, "exit")
let socket
try {
  let port
  for (let i = 0; !port && i < 150; i++) {
    await sleep(100)
    const file = await readFile(join(profile, "DevToolsActivePort"), "utf8").catch(() => "")
    port = parseInt(file, 10)
  }
  assert.ok(port, "browser startup")
  const pages = await (await fetch("http://127.0.0.1:" + port + "/json/list")).json()
  socket = new WebSocket(pages.find(page => page.type === "page").webSocketDebuggerUrl)
  await once(socket, "open")
  let id = 0
  async function send(method, params = {}) {
    socket.send(JSON.stringify({ id: ++id, method, params }))
    const signal = AbortSignal.timeout(10000)
    for (;;) {
      const [event] = await once(socket, "message", { signal })
      const message = JSON.parse(event.data)
      if (message.id !== id) continue
      assert.equal(message.error, undefined)
      return message.result
    }
  }
  const navigation = await send("Page.navigate", { url })
  assert.equal(navigation.errorText, undefined)
  // Large documents use a virtual list. Observe each operation while it is
  // mounted and scroll through the list until all requested rows appear.
  const missing = new Set(operations)
  for (let i = 0; i < 100; i++) {
    await sleep(100)
    const { result } = await send("Runtime.evaluate", {
      expression: `({
        ids: [...document.querySelectorAll(".opblock")].map(el => el.id),
        buttons: document.querySelectorAll(".try-out__btn, .authorize, .authorization__btn").length,
      })`,
      returnByValue: true,
    })
    assert.equal(result.value.buttons, 0)
    for (const op of missing) if (result.value.ids.some(id => id.endsWith("-" + op))) missing.delete(op)
    if (!missing.size) break
    if (result.value.ids.length) {
      await send("Runtime.evaluate", { expression: "window.scrollBy(0, innerHeight * 0.8)" })
    }
  }
  assert.deepEqual([...missing], [])
  const { result } = await send("Runtime.evaluate", {
    expression: `({
      page: location.href,
      title: document.title,
      resources: performance.getEntriesByType("resource").map(entry => entry.name),
    })`,
    returnByValue: true,
  })
  assert.ok(result.value.resources.every(resource => resource.startsWith(url)))
} finally {
  if (socket?.readyState === WebSocket.OPEN) {
    socket.send(JSON.stringify({ id: 1000, method: "Browser.close" }))
    socket.close()
  }
  await Promise.race([exited, sleep(10000, undefined, { ref: false })])
  if (child.exitCode === null && child.signalCode === null) child.kill()
  await exited
  // On Windows a browser subprocess may still hold its profile database.
  await rm(profile, { recursive: true, maxRetries: 10, retryDelay: 100 })
}
