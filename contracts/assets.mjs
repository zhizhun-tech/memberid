import assert from "node:assert/strict"
import { createHash } from "node:crypto"
import { mkdirSync, readFileSync, writeFileSync } from "node:fs"
import { fileURLToPath } from "node:url"
import reviewed from "./reviewed.json" with { type: "json" }

process.chdir(fileURLToPath(new URL(".", import.meta.url)))
const output = "../internal/contracts/swagger/dist"
const dist = "node_modules/swagger-ui-dist"

function reviewedFile(path, hash) {
  const data = readFileSync(path)
  assert.equal(createHash("sha256").update(data).digest("hex"), hash, "Review " + path)
  return data
}

reviewedFile("package-lock.json", reviewed.npmLockSHA256)
const notices = []
mkdirSync(output, { recursive: true })
for (const [file, hash] of Object.entries(reviewed.swaggerSHA256)) {
  const directory = file === "ieee754-LICENSE.txt" ? "../third_party/swagger-ui" : dist
  const data = reviewedFile(directory + "/" + file, hash)
  if (file === "swagger-ui-bundle.js" || file === "swagger-ui.css") {
    writeFileSync(output + "/" + file, data)
  } else {
    notices.push(file + "\n\n" + data.toString("utf8"))
  }
}
writeFileSync(output + "/NOTICES.txt", notices.join("\n\n"))
