import assert from "node:assert/strict"
import { createHash } from "node:crypto"
import { readFileSync, readdirSync, writeFileSync } from "node:fs"

const source = readFileSync("package-lock.json")
assert.equal(
  createHash("sha256").update(source).digest("hex"),
  "b175d8ce142a445e4b16c4887b438c096c36e7b7acfc2339f94b7fd09b6e0133",
  "Review changed Admin Portal packages and distribution notices"
)

// Include the full production graph and Vite's browser helpers. Combine
// identical notices without dropping any distinct copyright holders.
const notices = new Map()
for (const [dir, entry] of Object.entries(JSON.parse(source).packages)) {
  if (!dir || (entry.dev && dir !== "node_modules/vite")) continue
  const name = dir.split("node_modules/").at(-1)
  const manifest = JSON.parse(readFileSync(dir + "/package.json"))
  assert.equal(manifest.version, entry.version, name)
  assert.equal(manifest.license, "MIT", name)
  let files = readdirSync(dir).filter((file) => /^(license|notice)(\.|$)/i.test(file))
  // The SVG archive omits the repository's license. The React icons
  // package carries the identical text from the same upstream.
  if (name === "@ant-design/icons-svg") files = ["../icons/LICENSE"]
  if (name === "is-mobile") files = ["README.md"]
  assert.ok(files.length, "Missing license for " + name)
  for (const file of files) {
    let notice = readFileSync(dir + "/" + file, "utf8").trim()
    if (name === "is-mobile") {
      notice = notice.split("## License").at(-1).trim().replaceAll("&lt;", "<").replaceAll("&gt;", ">")
    }
    assert.match(notice, /permission is hereby granted/i)
    if (!notices.has(notice)) notices.set(notice, new Set())
    notices.get(notice).add(name + "@" + entry.version)
  }
}
writeFileSync(
  "dist/NOTICES.txt",
  Array.from(notices, ([text, names]) => [...names].join("\n") + "\n\n" + text + "\n").join("\n")
)
