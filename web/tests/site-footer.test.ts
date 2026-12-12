import assert from "node:assert/strict"
import { test } from "node:test"
import { createElement } from "react"
import { renderToStaticMarkup } from "react-dom/server"
import { runnerImport } from "vite"

test("the console footer renders ordered plain labels and native links only when configured", async () => {
  const { module } = await runnerImport<
    typeof import("../src/components/site-footer.tsx")
  >("./src/components/site-footer.tsx", { configFile: false })
  const { SiteFooter } = module
  assert.equal(
    renderToStaticMarkup(createElement(SiteFooter, { items: [] })),
    ""
  )
  const markup = renderToStaticMarkup(
    createElement(SiteFooter, {
      items: [
        { text: "© <Example>" },
        { text: "Terms & privacy", url: "https://example.invalid/privacy" },
        { text: "Support" },
      ],
    })
  )
  assert.match(
    markup,
    /<span>© &lt;Example&gt;<\/span><a href="https:\/\/example.invalid\/privacy"[^>]*>Terms &amp; privacy<\/a><span>Support<\/span>/
  )
})
