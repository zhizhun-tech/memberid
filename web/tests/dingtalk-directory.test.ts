import assert from "node:assert/strict"
import { execFile } from "node:child_process"
import { mkdtemp, rm, writeFile } from "node:fs/promises"
import { tmpdir } from "node:os"
import { dirname, join, resolve } from "node:path"
import { test } from "node:test"
import { pathToFileURL } from "node:url"
import { promisify } from "node:util"
import { build } from "vite"

const browser = process.env.MEMBERID_TEST_BROWSER
test(
  "directory sources load on open and the first search uses the selected source",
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
