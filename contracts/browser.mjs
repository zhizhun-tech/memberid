import assert from "node:assert/strict"
import { spawn } from "node:child_process"
import { once } from "node:events"
import { readFile } from "node:fs/promises"
import { join } from "node:path"
import { setTimeout as sleep } from "node:timers/promises"

const [, , browser, profile, url, operation] = process.argv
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
  for (let i = 0; i < 100; i++) {
    await sleep(100)
    const { result } = await send("Runtime.evaluate", {
      expression: 'document.querySelector(".opblock")?.id',
    })
    if (result.value) break
  }
  const { result } = await send("Runtime.evaluate", {
    expression: `({
      page: location.href,
      title: document.title,
      operations: [...document.querySelectorAll(".opblock")].map(el => el.id),
      buttons: document.querySelectorAll(".try-out__btn, .authorize, .authorization__btn").length,
      resources: performance.getEntriesByType("resource").map(entry => entry.name),
    })`,
    returnByValue: true,
  })
  assert.ok(result.value.operations.includes("operations-default-" + operation), JSON.stringify(result.value))
  assert.equal(result.value.buttons, 0)
  assert.ok(result.value.resources.every(resource => resource.startsWith(url)))
} finally {
  if (socket?.readyState === WebSocket.OPEN) {
    socket.send(JSON.stringify({ id: 1000, method: "Browser.close" }))
    socket.close()
  }
  await Promise.race([exited, sleep(3000, undefined, { ref: false })])
  if (child.exitCode === null && child.signalCode === null) child.kill()
  await sleep(500)
}
