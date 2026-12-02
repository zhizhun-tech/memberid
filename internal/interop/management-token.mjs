import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";

// Obtain a named administrator token through the packaged issuer's normal
// login forms. The caller supplies its fixture-specific TLS and cookie handling.
export async function managementToken(
  request,
  issuer,
  registration,
  callback,
  admin,
) {
  const discovery = JSON.parse(
    (await request(issuer + "/.well-known/openid-configuration")).body,
  );
  const verifier = randomBytes(32).toString("base64url");
  const state = randomBytes(16).toString("hex");
  const start = new URL(discovery.authorization_endpoint);
  start.search = new URLSearchParams({
    client_id: registration.client_id,
    redirect_uri: callback,
    response_type: "code",
    scope: "openid memberid.management",
    resource: issuer + "/management",
    code_challenge_method: "S256",
    code_challenge: createHash("sha256").update(verifier).digest("base64url"),
    state,
    nonce: randomBytes(16).toString("hex"),
  });
  let url = start;
  let response = await request(url);
  for (let i = 0; i < 16; i++) {
    if ([302, 303].includes(response.status)) {
      url = new URL(response.headers.location, url);
      if (url.origin + url.pathname === callback) {
        assert.equal(url.searchParams.get("state"), state);
        assert.ok(
          url.searchParams.get("code"),
          "expected management authorization code",
        );
        const credentials =
          registration.client_id + ":" + registration.client_secret;
        const token = await request(
          discovery.token_endpoint,
          {
            grant_type: "authorization_code",
            code: url.searchParams.get("code"),
            redirect_uri: callback,
            code_verifier: verifier,
          },
          {
            Authorization:
              "Basic " + Buffer.from(credentials).toString("base64"),
          },
        );
        assert.equal(token.status, 200, "management token exchange");
        return JSON.parse(token.body).access_token;
      }
      assert.equal(url.origin, issuer);
      response = await request(url);
      continue;
    }
    assert.equal(response.status, 200, "management login form");
    const form = response.body;
    const field = (name) => {
      const match = form.match(
        new RegExp('name="' + name + '" value="([^"]+)"'),
      );
      assert.ok(match, "expected " + name);
      return match[1];
    };
    const action = form.match(
      /<form method="post" action="(\/login(?:\/[a-zA-Z0-9_-]+)?)"/,
    )?.[1];
    assert.ok(action, "expected management login action");
    const fields = { request: field("request"), csrf: field("csrf") };
    if (form.includes('value="choose-organization"'))
      Object.assign(fields, {
        action: "choose-organization",
        organization: admin.organization,
      });
    else if (form.includes('name="password"'))
      Object.assign(fields, {
        action: "password",
        username: admin.username,
        password: admin.password,
      });
    else
      Object.assign(fields, {
        action: "continue",
        member: admin.member,
        consent: "yes",
      });
    url = new URL(action, issuer);
    response = await request(url, fields);
  }
  throw Error("management login did not reach its callback");
}
