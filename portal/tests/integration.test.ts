import assert from "node:assert/strict"
import { test } from "node:test"
import { integrationInfo } from "../src/applications/integration.ts"

test("API handoff separates the audience, client requests and local permissions", () => {
  const issuer = "https://issuer.example.test"
  const serviceDocumentation = "https://docs.example.test/0.16.0/api/"
  const id = "7160a273-0f93-456d-988f-000000000005"
  const resource = {
    id, defaultUri: "api://" + id, customUris: ["https://orders.example.test/v1"],
    scopes: [{ id: "internal", name: "read", description: "private description" }],
    verifier: "private credential",
  }
  const metadata = { issuer, serviceDocumentation, items: [{ id: "other" }] }
  const info = JSON.parse(integrationInfo(metadata, resource))
  assert.deepEqual(info, {
    issuer, discovery: issuer + "/.well-known/openid-configuration", audience: id,
    permissions: ["read"],
    clientRequests: [
      { resource: "api://" + id, scopes: ["api://" + id + "/read"] },
      { resource: "https://orders.example.test/v1", scopes: ["https://orders.example.test/v1/read"] },
    ],
    apiEndpoint: "请向 API 提供方获取实际服务地址，不能从资源标识推断。",
    guide: serviceDocumentation,
  })
  assert.match(JSON.parse(integrationInfo({ issuer }, resource)).guide, /安装包/)
})
