import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";

export async function managementToken(
  request,
  issuer,
  registration,
  callback,
  admin,
) {
  const tokens = await signInTokens(
    request,
    issuer,
    registration,
    callback,
    admin,
    {
      scope: "openid memberid.management",
      resource: issuer + "/management",
    },
  );
  return tokens.access_token;
}

// Use the packaged issuer's normal login forms with the fixture's TLS and cookies.
export async function signInTokens(
  request,
  issuer,
  registration,
  callback,
  account,
  authorization,
) {
  const discovery = JSON.parse(
    (await request(issuer + "/.well-known/openid-configuration")).body,
  );
  assert.equal(discovery.issuer, issuer);
  const verifier = randomBytes(32).toString("base64url");
  const state = randomBytes(16).toString("hex");
  const start = new URL(discovery.authorization_endpoint);
  start.search = new URLSearchParams({
    client_id: registration.client_id,
    redirect_uri: callback,
    response_type: "code",
    ...authorization,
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
        assert.ok(url.searchParams.get("code"), "expected authorization code");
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
        assert.equal(token.status, 200, "authorization code exchange");
        return JSON.parse(token.body);
      }
      assert.equal(url.origin, issuer);
      response = await request(url);
      continue;
    }
    assert.equal(response.status, 200, "login form");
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
    assert.ok(action, "expected login action");
    const fields = { request: field("request"), csrf: field("csrf") };
    if (form.includes('value="choose-organization"'))
      Object.assign(fields, {
        action: "choose-organization",
        organization: account.organization,
      });
    else if (form.includes('name="password"'))
      Object.assign(fields, {
        action: "password",
        username: account.username,
        password: account.password,
      });
    else
      Object.assign(fields, {
        action: "continue",
        member: account.member,
        consent: "yes",
      });
    url = new URL(action, issuer);
    response = await request(url, fields);
  }
  throw Error("login did not reach its callback");
}
