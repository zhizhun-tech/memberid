// Offline rehearsal with a trusted package, two private PostgreSQL clusters
// and matching database names. Never connect to a caller-supplied database.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { startPostgres } from "./postgres.mjs";

const pkg = resolve(process.argv[2]);
const release = JSON.parse(readFileSync(join(pkg, "release.json"), "utf8"));
const operator = join(pkg, "components", "memberid-operator",
  process.platform === "win32" ? "memberid-operator.exe" : "memberid-operator");
const root = mkdtempSync(join(tmpdir(), "memberid-recovery-"));
const file = name => join(root, name);
const digest = name => createHash("sha256").update(readFileSync(file(name))).digest("hex");
const verifier = name => createHash("sha256").update(readFileSync(file(name), "utf8").trim()).digest("hex");
const roles = ["portal_owner", "portal_runtime"];
const maintenance = "--maintenance-confirmed";
const issuer = "https://issuer.example.test";

function run(bin, args, env, input) {
  const result = spawnSync(bin, args, { env, input, windowsHide: true, encoding: "utf8" });
  if (result.error) throw result.error;
  // Database diagnostics can contain SQL values. Keep them out of test logs.
  if (result.status !== 0) {
    throw new Error(`${bin} ${args[0]} ${args[1]} exited ${result.status}`);
  }
  return result.stdout.trim();
}

async function installation(name) {
  const cluster = await startPostgres(file(name));
  const passwords = roles.map(() => randomBytes(32).toString("hex"));
  const sql = (input, db = "postgres") => run("psql",
    ["-X", "-qAt", "-v", "ON_ERROR_STOP=1", "-d", db], cluster.env, input);
  const env = Object.fromEntries(Object.entries(cluster.env).filter(([key]) =>
    /^(path|systemroot|windir|tmp|temp|tmpdir|lang)$/i.test(key)));
  const core = (...args) => run(operator, args,
    { ...env, MEMBERID_DATABASE_URL: cluster.url });
  const bff = (command, ...args) => {
    const url = new URL(cluster.url);
    const role = command === "check" ? 1 : 0;
    url.username = roles[role];
    url.password = passwords[role];
    url.pathname = "/portal";
    return JSON.parse(run(operator, ["bff", command, ...args],
      { ...env, MEMBERID_BFF_DATABASE_URL: url.href }));
  };
  try {
    sql(roles.map((role, i) => `CREATE ROLE ${role} LOGIN PASSWORD '${passwords[i]}';`).join("\n") + `
      REVOKE ALL ON DATABASE postgres FROM PUBLIC;
      CREATE DATABASE portal OWNER portal_owner;
      REVOKE ALL ON DATABASE portal FROM PUBLIC;
      GRANT CONNECT ON DATABASE portal TO portal_runtime;`);
    return { ...cluster, sql, core, bff };
  } catch (error) {
    cluster.stop();
    throw error;
  }
}

function rehearse(source, target) {
  const directory = ["--directory", file("identity")];
  const portal = ["--directory", file("bff")];
  const backup = ["--backup-directory", file("portal-backup")];
  source.core("config", "init", ...directory, "--issuer", issuer);
  source.core("database", "init", "--initial-root-password-file", file("password"));
  source.bff("init", ...portal, "--runtime-role", roles[1], "--core-database", "postgres");
  const register = ["client", "register", "--reference", "customer", "--profile", "web",
    "--name", "Customer", "--resource", issuer + "/management", "--redirect", "https://client.example.test/callback"];
  const client = JSON.parse(source.core(...register, ...directory, "--secret-file", file("first")));
  const rotate = ["client", "rotate-secret", "--id", client.clientId, "--expected-revision", String(client.revision)];
  const registration = db => db.sql("SELECT registration->>'secret_sha256' FROM oidc_clients WHERE display_name='Customer'");
  const original = registration(source);
  assert.ok(original === verifier("first"));
  // Opaque markers are enough to detect accidental session restoration.
  // TestPortalDatabaseLifecycle separately checks encrypted revocation work.
  source.sql(`INSERT INTO authentication_sessions (id,secret_hash,verification,expires_at,absolute_expires_at)
    VALUES (gen_random_uuid(),'fixture','{}',now()+interval '1 hour',now()+interval '2 hours')`);
  source.sql(`INSERT INTO admin_portal.sessions
    (secret_hash,grant_hash,logout_hash,sealed,authenticated_at,absolute_expires_at,expires_at,rotation_id,rotating_since)
    VALUES (sha256('session'),sha256('grant'),sha256('logout'),'fixture',now(),now()+interval '2 hours',
      now()+interval '1 hour',gen_random_uuid(),now())`, "portal");

  // No services or writers run between these two independent snapshots.
  run("pg_dump", ["--format=custom", "--no-owner", "--no-acl", "--file", file("core.dump")], source.env);
  cpSync(file("identity"), file("settings"), { recursive: true });
  const checksum = digest("core.dump");
  const receipt = source.bff("backup", ...portal, ...backup, maintenance);
  assert.equal(receipt.schemaVersion, release.bffSchemaVersion);
  assert.deepEqual(target.bff("backup-check", ...backup), receipt);
  source.core(...rotate, ...directory, "--secret-file", file("rotated"));
  assert.ok(registration(source) === verifier("rotated") && registration(source) !== original);

  assert.equal(digest("core.dump"), checksum);
  run("pg_restore", ["--exit-on-error", "--single-transaction", "--no-owner", "--no-acl",
    "--dbname=postgres", file("core.dump")], target.env);
  const restored = ["--directory", file("restored")];
  cpSync(file("settings"), restored[1], { recursive: true });
  const config = JSON.parse(readFileSync(file("restored/memberid.json"), "utf8"));
  for (const name of [config.signingKeyFile, config.secretsFile, config.publicKeysFile]) {
    assert.ok(digest("restored/" + name) === digest("identity/" + name));
  }
  target.core("config", "check", ...restored);
  target.core("database", "check");
  assert.equal(Number(target.sql("SELECT version FROM memberid_schema")), release.schemaVersion);
  assert.ok(registration(target) === original);
  assert.equal(target.sql("SELECT count(*) FROM authentication_sessions"), "1");

  // A verified core restore is insufficient if the BFF set is damaged.
  cpSync(backup[1], file("damaged"), { recursive: true });
  writeFileSync(file("damaged/installation/portal-store.json"), "{}");
  assert.throws(() => target.bff("recover", "--directory", file("failed"),
    "--backup-directory", file("damaged"), maintenance), /bff recover exited/);
  assert.equal(target.sql("SELECT to_regnamespace('admin_portal') IS NULL", "portal"), "t");
  const recovered = ["--directory", file("restored-bff")];
  target.bff("recover", ...recovered, ...backup, maintenance);
  assert.equal(target.bff("check", ...recovered).schemaVersion, release.bffSchemaVersion);
  assert.ok(digest("restored-bff/portal-store.json") === digest("bff/portal-store.json"));
  assert.equal(target.sql("SELECT count(*) FROM admin_portal.sessions", "portal"), "0");

  // Keep ingress closed through cleanup and the recorded post-snapshot
  // revocation. A restored verifier can otherwise undo a later rotation.
  target.sql(readFileSync(join(pkg, "docs/recovery-sessions.sql"), "utf8"));
  assert.equal(target.sql("SELECT count(*) FROM authentication_sessions"), "0");
  target.core(...rotate, ...restored, "--secret-file", file("replacement"));
  assert.ok(registration(target) === verifier("replacement"));
  assert.ok(registration(target) !== original && registration(target) !== registration(source));
  assert.equal(JSON.parse(target.core(...register, ...restored)).clientId, client.clientId);
  assert.equal(source.sql("SELECT count(*) FROM admin_portal.sessions", "portal"), "1");
  console.log("Verified paired recovery", release.version, release.schemaVersion, release.bffSchemaVersion);
}

let source, target;
try {
  source = await installation("source");
  target = await installation("target");
  rehearse(source, target);
} finally {
  try {
    target?.stop();
  } finally {
    source?.stop();
  }
  rmSync(root, { recursive: true, maxRetries: 5, retryDelay: 200 });
}
