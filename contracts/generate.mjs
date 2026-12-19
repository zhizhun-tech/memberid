import assert from "node:assert/strict"
import { execFileSync } from "node:child_process"
import { mkdirSync, readFileSync, writeFileSync } from "node:fs"
import { fileURLToPath } from "node:url"
import openapiTS, { astToString } from "openapi-typescript"
import reviewed from "./reviewed.json" with { type: "json" }

process.chdir(fileURLToPath(new URL(".", import.meta.url)))
const source = "../internal/contracts"
mkdirSync("generated", { recursive: true })
// The grant review exercise stays test-only until its operations go live.
for (const name of ["management", "scim", "bff", "grants"]) {
  const spec = name === "grants" ? "grants.json" : `${source}/${name}.json`
  const dir = `${source}/generated/${name}`
  mkdirSync(dir, { recursive: true })
  execFileSync("go", ["tool", "oapi-codegen", "-config", "codegen.yaml",
    "-package", name, "-o", `${dir}/api.gen.go`, spec], { stdio: "inherit" })
  const types = await openapiTS(JSON.parse(readFileSync(spec, "utf8")))
  writeFileSync(`generated/${name}.d.ts`, astToString(types))
}

const modules = execFileSync("go", [
  "list", "-mod=readonly", "-deps", "-f",
  "{{with .Module}}{{if not .Main}}{{.Path}}@{{.Version}}{{end}}{{end}}",
  "./internal/contracts/...", "github.com/oapi-codegen/oapi-codegen/v2/cmd/oapi-codegen",
], { cwd: "..", encoding: "utf8" })
assert.deepEqual(new Set(modules.split(/\r?\n/).filter(Boolean)), new Set(Object.keys(reviewed.go)),
  "Review changed Go contract dependencies in contracts/reviewed.json")
