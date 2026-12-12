import assert from "node:assert/strict"
import { execFile } from "node:child_process"
import { mkdtemp, rm, writeFile } from "node:fs/promises"
import { tmpdir } from "node:os"
import { dirname, join, resolve } from "node:path"
import { test } from "node:test"
import { pathToFileURL } from "node:url"
import { promisify } from "node:util"
import { build } from "vite"
import { directoryErrorMessage } from "../src/dingtalk-directory-error.ts"
import { RequestError } from "../src/request-error.ts"

test("directory feedback distinguishes permissions, throttling and outages", () => {
  for (const [code, operation, expected] of [
    ["forbidden", undefined, /MemberID 拒绝/],
    ["directory_permission_denied", "employeeSearch", /缺少搜索员工的权限/],
    ["directory_permission_denied", "employeeDetail", /缺少读取员工详情的权限/],
    ["provider_rate_limited", "employeeDetail", /读取员工详情时触发钉钉限流/],
    ["provider_unavailable", "employeeSearch", /搜索员工失败，请稍后重试/],
    ["provider_authorization_revoked", "applicationToken", /重新授权/],
    ["unknown", "employeeSearch", /^查询失败$/],
  ] as const) {
    const error = new RequestError(403, "private diagnostic", code, operation)
    assert.match(directoryErrorMessage(error, "查询失败"), expected)
  }
  assert.equal(
    directoryErrorMessage(new Error("private"), "查询失败"),
    "查询失败"
  )
})

const browser = process.env.MEMBERID_TEST_BROWSER
test(
  "directory lookup and application authentication restrictions use selected sources",
  { skip: !browser },
  async (t) => {
    const dir = await mkdtemp(join(tmpdir(), "memberid-directory-"))
    t.after(async () => {
      assert.equal(dirname(dir), resolve(tmpdir()))
      await rm(dir, { recursive: true, force: true, maxRetries: 4 })
    })
    const root = resolve(import.meta.dirname, "..")
    await build({
      root,
      configFile: false,
      logLevel: "error",
      resolve: { alias: { "@": join(root, "src") } },
      define: { "process.env.NODE_ENV": JSON.stringify("production") },
      build: {
        outDir: dir,
        emptyOutDir: false,
        lib: {
          entry: join(import.meta.dirname, "dingtalk-directory.browser.tsx"),
          formats: ["iife"],
          name: "DirectoryTest",
          fileName: () => "test.js",
        },
      },
    })
    const page = join(dir, "test.html")
    await writeFile(
      page,
      '<!doctype html><meta charset="utf-8"><div id="root"></div><script src="test.js"></script>'
    )
    const { stdout } = await promisify(execFile)(
      browser!,
      [
        "--headless=new",
        "--disable-gpu",
        "--no-first-run",
        "--disable-background-networking",
        "--user-data-dir=" + join(dir, "profile"),
        "--virtual-time-budget=12000",
        "--dump-dom",
        pathToFileURL(page).href,
      ],
      { windowsHide: true, timeout: 45000 }
    )
    assert.equal(stdout.match(/data-verdict="([^"]+)"/)?.[1], "passed")
  }
)
