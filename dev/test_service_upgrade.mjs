// Exercise a released schema 59 or 62 installation and its matching executable after
// recovery. Only local disposable clusters and loopback HTTP are used.
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { once } from "node:events";
import { cpSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { setTimeout as sleep } from "node:timers/promises";
import { freeLoopbackPort, startPostgres } from "./postgres.mjs";
import { signInTokens } from "../internal/interop/management-token.mjs";

const binaries = process.argv.slice(2).map((value) => resolve(value));
assert.equal(binaries.length, 5, "supply old operator, old issuer, current operator, current issuer and original runtime grants");
const [oldOperator, oldIssuer, operator, identity, originalGrants] = binaries;
const host = "127.0.0.1:" + await freeLoopbackPort();
const issuer = "http://" + host;
const callback = "https://library.example.test/callback";
const root = mkdtempSync(join(tmpdir(), "memberid-service-upgrade-"));
const file = (name) => join(root, name);
const read = (name) => readFileSync(file(name), "utf8").trim();
const environment = Object.fromEntries(Object.entries(process.env)
  .filter(([name]) => /^(path|systemroot|windir|tmp|temp|tmpdir|lang)$/i.test(name)));
const env = (cluster) => ({ ...environment, MEMBERID_DATABASE_URL: cluster.url });
function run(binary, args, environment, input) {
  const cmd = spawnSync(binary, args, { env: environment, input, windowsHide: true, encoding: "utf8" });
  if (cmd.error) throw cmd.error;
  // Suppress raw diagnostics, command arguments, keys and token bodies.
  assert.equal(cmd.status, 0, "failed to run " + binary + " " + args[0]);
  return cmd.stdout.trim();
}
const sql = (cluster, input) => run("psql", ["-X", "-qAt", "-v", "ON_ERROR_STOP=1"], cluster.env, input);
const version = (cluster) => Number(sql(cluster, "SELECT version FROM memberid_schema"));
const snapshot = (cluster, revised = false) => sql(cluster, `
  SELECT root_member_id FROM installation_identities;
  SELECT id FROM members ORDER BY id;
  SELECT client_id,revision - ${revised ? 1 : 0},registration->>'secret_sha256' FROM oidc_clients ORDER BY client_id;
  SELECT id,actor,action,organization_id FROM management_events ORDER BY id;`);

function browser() {
  const cookies = new Map();
  return async (url, fields, headers = {}) => {
    assert.equal(new URL(url).origin, issuer);
    const response = await fetch(url, {
      method: fields ? "POST" : "GET", redirect: "manual",
      headers: { Cookie: [...cookies].map(([k, v]) => k + "=" + v).join("; "),
        ...(fields ? { Origin: issuer } : {}), ...headers },
      body: fields && new URLSearchParams(fields),
    });
    for (const item of response.headers.getSetCookie()) {
      const pair = item.split(";")[0];
      cookies.set(pair.slice(0, pair.indexOf("=")), pair.slice(pair.indexOf("=") + 1));
    }
    return { status: response.status, headers: Object.fromEntries(response.headers), body: await response.text() };
  };
}

async function serve(cluster, binary, directory, exercise) {
  if (!cluster.runtime) {
    const url = new URL(cluster.url);
    url.username = "identity_runtime";
    url.password = randomBytes(32).toString("hex");
    sql(cluster, `CREATE ROLE identity_runtime LOGIN PASSWORD '${url.password}';
      CREATE ROLE management_runtime LOGIN;
      REVOKE ALL ON DATABASE postgres FROM PUBLIC;
      GRANT CONNECT ON DATABASE postgres TO identity_runtime, management_runtime;`);
    cluster.runtime = url.href;
  }
  const grants = binary === oldIssuer ? originalGrants : new URL("../scripts/runtime-grants.sql", import.meta.url);
  run("psql", ["-X", "-q", "-v", "ON_ERROR_STOP=1", "-v", "identity_role=identity_runtime",
    "-v", "management_role=management_runtime"], cluster.env, readFileSync(grants, "utf8"));
  const child = spawn(binary, ["--directory", directory, "--listen", host],
    { env: { ...environment, MEMBERID_DATABASE_URL: cluster.runtime }, windowsHide: true, stdio: "ignore" });
  const done = once(child, "exit");
  try {
    for (let i = 0; i < 150; i++) {
      if (child.exitCode != null) throw Error("issuer exited");
      const response = await fetch(issuer + "/.well-known/openid-configuration").catch(() => undefined);
      if (response?.ok && (await response.json()).issuer === issuer) return await exercise();
      await sleep(100);
    }
    throw Error("issuer startup timeout");
  } finally {
    child.kill();
    await done;
    for (let i = 0; i < 50; i++) {
      if (sql(cluster, "SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND pid<>pg_backend_pid() AND backend_type='client backend'") === "0") break;
      await sleep(100);
    }
  }
}

function upgrade(cluster, directory, backup) {
  const destination = ["--backup-directory", backup];
  const result = JSON.parse(run(operator, ["database", "upgrade", "--maintenance-confirmed", "--directory", directory, ...destination], env(cluster)));
  assert.equal(result.upgraded, true, "released database was incorrectly treated as current");
  run(operator, ["database", "backup-check", ...destination], env(cluster));
  run(operator, ["database", "check"], env(cluster));
  assert.equal(version(cluster), 63);
  assert.equal(sql(cluster, "SELECT count(*) FROM directory_profile_checks"), "0");
  assert.equal(sql(cluster, "SELECT count(*) FROM service_grants"), "0");
}

let source, restored;
try {
  source = await startPostgres(file("source"));
  const home = file("installation");
  const old = (...args) => run(oldOperator, args, env(source));
  old("config", "init", "--directory", home, "--issuer", issuer, "--allow-loopback-http-issuer");
  old("database", "init", "--initial-root-password-file", file("initial"));
  const originalVersion = version(source);
  assert.ok([59, 62].includes(originalVersion), "expected a schema 59 or 62 source");
  const legacy = originalVersion === 59;
  const registration = JSON.parse(old("client", "register", "--directory", home, "--profile", "web",
    "--reference", "library", "--name", "Library", "--redirect", callback, "--resource", issuer + "/management",
    legacy ? "--session-refresh" : "--refresh", "--preauthorized", "--secret-file", file("secret")));
  const credentials = { client_id: registration.clientId, client_secret: read("secret") };
  const account = { username: "root", password: read("initial"),
    member: sql(source, "SELECT root_member_id FROM installation_identities"),
    organization: sql(source, "SELECT system_organization_id()") };
  const signIn = () => signInTokens(browser(), issuer, credentials, callback, account,
    { scope: legacy ? "openid memberid.management" : "openid memberid.management offline_access", resource: issuer + "/management", memberid_organization: account.organization });
  const refresh = async (value, status, expectedError = "invalid_grant") => {
    const basic = Buffer.from(credentials.client_id + ":" + credentials.client_secret).toString("base64");
    const result = await browser()(issuer + "/oauth/token", { grant_type: "refresh_token", refresh_token: value },
      { Authorization: "Basic " + basic });
    assert.equal(result.status, status, "unexpected renewal decision");
    const body = JSON.parse(result.body);
    if (status === 400) assert.equal(body.error, expectedError);
    return body;
  };
  const check = (tokens) => {
    assert.ok(tokens.access_token && tokens.refresh_token, "expected renewable Member access");
    const claims = JSON.parse(Buffer.from(tokens.access_token.split(".")[1], "base64url"));
    assert.ok(claims.sub === account.member && claims.iss === issuer, "Member subject changed");
  };

  const original = await serve(source, oldIssuer, home, signIn);
  check(original);
  const before = snapshot(source);
  assert.ok(Number(sql(source, "SELECT count(*) FROM management_events")) > 0);
  const backup = file("before");
  upgrade(source, home, backup);
  assert.ok(snapshot(source, legacy) === before, "upgrade changed an identity, credential or historical actor");
  const checkCutover = async (token) => {
    if (!legacy) {
      check(await refresh(token, 200));
      check(await signIn());
      return;
    }
    await refresh(token, 400, "unauthorized_client");
    const online = await signIn();
    assert.ok(online.access_token && !online.refresh_token, "retired policy gained offline access");
  };
  await serve(source, identity, home, () => checkCutover(original.refresh_token));
  console.log(legacy ? "Verified schema 59 upgrade, retirement of session renewal and access-only login"
    : "Verified schema 62 upgrade, continued renewal and new login");

  restored = await startPostgres(file("restored"));
  run("pg_restore", ["--dbname=postgres", "--exit-on-error", "--single-transaction", "--no-owner", "--no-acl",
    join(backup, "database.dump")], restored.env);
  const copy = file("recovered");
  cpSync(join(backup, "installation"), copy, { recursive: true });
  run(oldOperator, ["config", "check", "--directory", copy], env(restored));
  run(oldOperator, ["database", "check"], env(restored));
  assert.equal(version(restored), originalVersion);
  assert.ok(snapshot(restored) === before, "recovery changed retained records");
  const config = JSON.parse(read("installation/memberid.json"));
  for (const name of [config.signingKeyFile, config.publicKeysFile, config.secretsFile]) {
    assert.ok(readFileSync(join(home, name)).equals(readFileSync(join(copy, name))), "key material changed");
  }
  sql(restored, readFileSync(new URL("../docs/recovery-sessions.sql", import.meta.url), "utf8"));
  const fresh = await serve(restored, oldIssuer, copy, async () => {
    await refresh(original.refresh_token, 400);
    return signIn();
  });
  check(fresh);
  upgrade(restored, copy, file("next"));
  assert.ok(snapshot(restored, legacy) === before, "subsequent upgrade changed retained records");
  await serve(restored, identity, copy, () => checkCutover(fresh.refresh_token));
  console.log("Verified original version restore, old renewal rejection, fresh login and independent upgrade");
} finally {
  try {
    restored?.stop();
  } finally {
    source?.stop();
  }
  rmSync(root, { recursive: true, maxRetries: 5, retryDelay: 200 });
}
