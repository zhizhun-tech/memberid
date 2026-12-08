import { createRoot } from "react-dom/client"
import { DingTalkDirectory } from "../src/DingTalkDirectory"

const root = createRoot(document.getElementById("root")!)
const tick = () => new Promise<void>((done) => setTimeout(done, 10))
async function until(check: () => boolean, message: string) {
  for (let i = 0; i < 150; i++) {
    if (check()) return
    await tick()
  }
  throw new Error(message)
}
const button = (text: string) =>
  [...document.querySelectorAll("button")].find(
    (item) => item.textContent?.trim() === text
  )

async function exercise(count: number) {
  const sources = ["First", "Second"]
    .slice(0, count)
    .map((id) => ({ id, displayName: id }))
  const calls: string[] = []
  async function request<T>(path: string, init?: RequestInit): Promise<T> {
    if (path.endsWith("/sources")) {
      calls.push("sources")
      return { items: sources } as T
    }
    if (path.endsWith("/search")) {
      const { providerId, query } = JSON.parse(String(init?.body))
      calls.push(`search ${providerId} ${query}`)
      return { items: [] } as T
    }
    throw new Error("Unexpected request")
  }
  root.render(
    <DingTalkDirectory
      key={count}
      base="/test"
      csrf=""
      request={request}
      onDone={() => {}}
      onCloseAfterProvision={() => {}}
    />
  )
  await until(
    () =>
      !!button("从钉钉通讯录添加") && !document.querySelector("[role=dialog]"),
    "dialog should start closed"
  )
  button("从钉钉通讯录添加")!.click()
  await until(
    () => calls.length > 0 && !document.body.textContent?.includes("正在加载…"),
    "sources must load before searching"
  )
  const input = document.querySelector<HTMLInputElement>("#dt-name")!
  const trigger = document.querySelector<HTMLButtonElement>("#dt-source")!
  if (count !== 1 && (!input.disabled || !button("查询")?.disabled))
    throw new Error("source selection required")
  if (!count) {
    if (
      !document.body.textContent?.includes("无可用身份源") ||
      calls.join() !== "sources"
    )
      throw new Error("expected empty state")
    return
  }
  if (count === 2) {
    trigger.click()
    await until(
      () => document.querySelectorAll("[role=option]").length === 2,
      "show both options"
    )
    const option = [
      ...document.querySelectorAll<HTMLElement>("[role=option]"),
    ].find((el) => el.textContent === "Second")!
    option.dispatchEvent(
      new PointerEvent("pointerdown", { bubbles: true, pointerType: "mouse" })
    )
    option.click()
  }
  const selected = sources.at(-1)!.id
  await until(
    () => !input.disabled && !!trigger.textContent?.includes(selected),
    "select the intended source"
  )
  Object.getOwnPropertyDescriptor(
    HTMLInputElement.prototype,
    "value"
  )!.set!.call(input, "Example")
  input.dispatchEvent(new Event("input", { bubbles: true }))
  await until(() => button("查询")?.disabled === false, "enable first search")
  button("查询")!.click()
  await until(
    () => !!document.body.textContent?.includes("未找到可见员工"),
    "first search should return a page"
  )
  if (calls.join() !== `sources,search ${selected} Example`)
    throw new Error("wrong source or duplicate requests")
}

void (async () => {
  for (const count of [2, 1, 0]) await exercise(count)
  document.body.dataset.verdict = "passed"
})().catch((error: Error) => {
  document.body.dataset.verdict = error.message
})
