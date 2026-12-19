import assert from "node:assert/strict"
import { execFileSync } from "node:child_process"
import { mkdirSync, readFileSync, writeFileSync } from "node:fs"
import { fileURLToPath } from "node:url"
import openapiTS, { astToString } from "openapi-typescript"
import reviewed from "./reviewed.json" with { type: "json" }

process.chdir(fileURLToPath(new URL(".", import.meta.url)))
const source = "../internal/contracts"
const portalOnly = process.argv[2] === "--bff"
if (!portalOnly) execFileSync("go", ["generate", source], { stdio: "inherit" })
mkdirSync("generated", { recursive: true })
// The grant review exercise stays test-only until its operations go live.
for (const name of portalOnly ? ["bff"] : ["management", "scim", "bff", "grants"]) {
  const spec = name === "grants" ? "grants.json" : `${source}/${name}.json`
  const types = await openapiTS(JSON.parse(readFileSync(spec, "utf8")))
  writeFileSync(`generated/${name}.d.ts`, astToString(types))
}
if (portalOnly) process.exit(0)

const modules = execFileSync("go", [
  "list", "-mod=readonly", "-deps", "-f",
  "{{with .Module}}{{if not .Main}}{{.Path}}@{{.Version}}{{end}}{{end}}",
  "./internal/contracts/...", "./internal/managementsdk", "github.com/oapi-codegen/oapi-codegen/v2/cmd/oapi-codegen",
], { cwd: "..", encoding: "utf8" })
assert.deepEqual(new Set(modules.split(/\r?\n/).filter(Boolean)), new Set(Object.keys(reviewed.go)),
  "Review changed Go contract dependencies in contracts/reviewed.json")

const sdk = execFileSync("go", ["list", "-mod=readonly", "-deps", "./internal/managementsdk"],
  { cwd: "..", encoding: "utf8" }).split(/\r?\n/)
const internal = "github.com/zhizhun-tech/memberid/internal/"
assert.deepEqual(sdk.filter(path => path.startsWith(internal)).sort(), [
  internal + "contracts/generated/management", internal + "managementsdk",
], "Keep the management SDK independent of server code and other contracts")
assert.ok(!sdk.some(path => path.startsWith("github.com/jackc/") || path === "database/sql"),
  "The management SDK cannot depend on the database")

const workstation = execFileSync("go", ["list", "-mod=readonly", "-deps", "./cmd/management/memberid"],
  { cwd: "..", encoding: "utf8" }).split(/\r?\n/)
assert.deepEqual(workstation.filter(path => path.startsWith(internal)).sort(), [
  internal + "contracts/generated/management", internal + "managementcli/workstation", internal + "managementsdk",
], "Keep the workstation independent of installation commands and server code")
assert.ok(!workstation.some(path => path.startsWith("github.com/jackc/") || path === "database/sql"),
  "The management CLI cannot depend on the database")

const portal = execFileSync("go", ["list", "-mod=readonly", "-deps", "./cmd/memberid-admin-portal-bff"],
  { cwd: "..", encoding: "utf8" }).split(/\r?\n/)
const allowed = ["contracts", "contracts/generated/bff", "contracts/generated/management",
  "managementsdk", "portalbff", "portalstore", "server"]
for (const path of portal.filter(path => path.startsWith(internal))) {
  const name = path.slice(internal.length)
  assert.ok(allowed.includes(name) || name.startsWith("portalbff/"), "Unexpected Admin Portal BFF dependency " + path)
}
