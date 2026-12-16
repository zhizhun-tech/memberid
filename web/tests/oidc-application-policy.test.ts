import assert from "node:assert/strict"
import { test } from "node:test"
import {
  evidencePolicyError,
  isExactApplicationURL,
  isLoginRedirectAllowed,
} from "../src/oidc-application-policy.ts"

test("Member evidence requires a custom scope and exact resource audience together", () => {
  const scope = "member:evidence"
  const resource = "https://api.example.test/reports"
  assert.equal(evidencePolicyError("", "", false), "")
  assert.equal(evidencePolicyError(scope, resource, false), "")
  assert.equal(evidencePolicyError("member.evidence", resource, false), "")
  for (const [name, audience] of [
    [scope, ""],
    ["groups", resource],
    ["", resource],
    ["profile", resource],
    ["organization.read", resource],
    ["memberid.organization", resource],
    ["Member Evidence", resource],
    [scope, resource + "?"],
    [scope, resource + "?tenant=one"],
    [scope, resource + "#fragment"],
    [scope, "https://user@api.example.test"],
    [scope, "https://*.example.test"],
    [scope, "https:///reports"],
    [scope, "http://api.example.test"],
  ]) {
    assert.ok(evidencePolicyError(name, audience, false))
  }
})

test("HTTP evidence audiences require the configured loopback exception", () => {
  const loopback = "http://127.0.0.1:8080/resource"
  assert.ok(evidencePolicyError("example", loopback, false))
  assert.equal(evidencePolicyError("example", loopback, true), "")
  assert.ok(evidencePolicyError("example", "http://localhost/resource", true))
})

test("web login redirects use explicit loopback hosts and exact per-client registration", () => {
  for (const host of [
    "127.0.0.1",
    "127.0.0.2",
    "127.255.255.255",
    "[::1]",
    "localhost",
    "APP.localhost",
    "a.b.localhost",
  ]) {
    const uri = `http://${host}:8080/auth/callback`
    assert.ok(isLoginRedirectAllowed(uri, [], true), host)
    assert.ok(isLoginRedirectAllowed(uri, [uri], false))
    assert.equal(isLoginRedirectAllowed(uri, [], false), false)
    assert.equal(isLoginRedirectAllowed(uri + "/changed", [uri], false), false)
    assert.equal(isExactApplicationURL(uri, true), host === "127.0.0.1")
  }
  for (const host of [
    "192.168.1.2",
    "[::2]",
    "127.example.test",
    "localhost.example",
    "*.localhost",
    ".localhost",
    "-x.localhost",
    "127.1",
    "0177.0.0.1",
    "2130706433",
    "example.invalid@localhost",
    "localhost:0",
    "localhost:65536",
  ]) {
    assert.equal(
      isLoginRedirectAllowed(`http://${host}/cb`, [], true),
      false,
      host
    )
  }
  assert.ok(isLoginRedirectAllowed("https://app.example.test/cb", [], false))
})
