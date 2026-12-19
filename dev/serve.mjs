import { execFileSync, spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { once } from "node:events";
import { copyFileSync, existsSync, mkdirSync, readFileSync, unlinkSync, writeFileSync } from "node:fs";
import https from "node:https";
import path from "node:path";
import { setTimeout as sleep } from "node:timers/promises";
import { freeLoopbackPort, startPostgres } from "./postgres.mjs";

const [state, port, authHost, adminHost, managementHost, components] = process.argv.slice(2);
const file = (name) => path.join(state, name);
function binary(name) {
  const program = name + (process.platform === "win32" ? ".exe" : "");
  return components && name !== "proxy" ? path.join(components, name, program) : file(program);
}
const issuer = `https://${authHost}:${port}`;
const origin = `https://${adminHost}:${port}`;
const installation = file("installation");
const ca = readFileSync(file("tls/ca.pem"));
const children = [];
let stopping = false;
let cluster;
process.on("SIGINT", () => { stopping = true; });
process.on("SIGTERM", () => { stopping = true; });

function launch(name, args, env) {
  const child = spawn(binary(name), args, { env, windowsHide: true, stdio: ["ignore", "inherit", "inherit"] });
  children.push(child);
}

function checkChildren() {
  if (children.some((child) => child.exitCode !== null || child.signalCode !== null)) {
    throw new Error("A native service stopped unexpectedly");
  }
}

async function ready(url, status) {
  for (let attempt = 0; attempt < 100; attempt++) {
    checkChildren();
    if (stopping || existsSync(file("stop"))) throw new Error("Startup stopped");
    const result = await new Promise((resolve) => {
      const target = new URL(url);
      const request = https.get({
        hostname: "127.0.0.1", port: target.port, path: target.pathname,
        servername: target.hostname, headers: { Host: target.host }, ca, agent: false, timeout: 1500,
      }, (response) => {
        response.resume();
        resolve(response.statusCode);
      });
      request.on("timeout", () => request.destroy());
      request.on("error", () => resolve(0));
    });
    if (result === status) return;
    await sleep(150);
  }
  throw new Error("Service did not become ready: " + url);
}

async function legacy() {
  const env = { ...cluster.env, MEMBERID_DATABASE_URL: cluster.url };
  const operator = (...args) => execFileSync(binary("memberid"), args, {
    env, windowsHide: true, encoding: "utf8", stdio: ["ignore", "pipe", "inherit"],
  });
  if (!existsSync(file("initialized"))) {
    if (existsSync(installation)) throw new Error("Incomplete initialization; inspect the instance before retrying");
    operator("config", "init", "--directory", installation, "--issuer", issuer);
    operator("database", "init", "--initial-root-password-file", file("initial-root-password"));
    const client = JSON.parse(operator("client", "add", "--directory", installation, "--system",
      "--name", "MemberID 管理台", "--redirect", origin + "/auth/callback", "--preauthorized"));
    writeFileSync(path.join(installation, "console-client-secret"), client.client_secret, { flag: "wx", mode: 0o600 });
    copyFileSync(file("tls/ca.pem"), path.join(installation, "issuer-ca.pem"));
    writeFileSync(path.join(installation, "console.json"), JSON.stringify({
      origin, clientId: client.client_id, clientSecretFile: "console-client-secret", issuerCaFile: "issuer-ca.pem",
    }), { flag: "wx", mode: 0o600 });
    writeFileSync(file("initialized"), issuer, { flag: "wx", mode: 0o600 });
  }
  const authPort = await freeLoopbackPort();
  launch("memberid", ["serve", "--directory", installation, "--listen", "127.0.0.1:" + authPort], env);
  let adminPort = await freeLoopbackPort();
  while (adminPort === authPort) adminPort = await freeLoopbackPort();
  launch("proxy", [port, file("tls"), authHost, String(authPort), adminHost, String(adminPort)], process.env);
  await ready(issuer + "/.well-known/openid-configuration", 200);
  launch("memberid", ["serve-console", "--directory", installation, "--listen", "127.0.0.1:" + adminPort], env);
  await ready(origin + "/api/session", 401);
  const managementPort = await freeLoopbackPort();
  launch("memberid", ["serve-management", "--directory", installation, "--listen", "127.0.0.1:" + managementPort], env);
  console.log("Private management listener: http://127.0.0.1:" + managementPort);
  return { url: cluster.url };
}

async function packaged() {
  const portal = adminHost !== "-";
  const management = `https://${managementHost}:${port}`;
  const write = (name, value) => writeFileSync(file(name), JSON.stringify(value), { flag: "wx", mode: 0o600 });
  const read = (name) => JSON.parse(readFileSync(file(name), "utf8"));
  const roles = ["identity_runtime", "management_runtime"];
  if (portal) roles.push("portal_owner", "portal_runtime");
  const fresh = !existsSync(file("initialized"));
  const passwords = fresh ? Object.fromEntries(roles.map(role => [role, randomBytes(32).toString("hex")])) : read("roles.json");
  function connection(role) {
    const url = new URL(cluster.url);
    url.username = role;
    url.password = passwords[role];
    if (role.startsWith("portal_")) url.pathname = "/memberid_portal";
    return url.href;
  }
  // Never pass the cluster's PostgreSQL administrator environment to a service.
  const environment = Object.fromEntries(Object.entries(process.env).filter(([key]) =>
    /^(path|systemroot|windir|tmp|temp|tmpdir|lang)$/i.test(key)));
  const operator = (db, ...args) => execFileSync(binary("memberid-operator"), args, {
    env: { ...environment, ...db }, windowsHide: true, encoding: "utf8", stdio: ["ignore", "pipe", "inherit"],
  });
  const owner = { MEMBERID_DATABASE_URL: cluster.url };
  const register = (...args) => JSON.parse(operator(owner, "client", "register", "--directory", installation,
    "--resource", issuer + "/management", ...args)).clientId;
  if (fresh) {
    write("roles.json", passwords);
    const sql = (input, ...args) => execFileSync("psql", ["-X", "-q", "-v", "ON_ERROR_STOP=1", ...args], {
      input, env: cluster.env, windowsHide: true, stdio: ["pipe", "ignore", "inherit"],
    });
    operator(owner, "config", "init", "--directory", installation, "--issuer", issuer);
    operator(owner, "database", "init", "--initial-root-password-file", file("initial-root-password"));
    sql(roles.map(role => `CREATE ROLE ${role} LOGIN PASSWORD '${passwords[role]}';`).join("\n") +
      "\nREVOKE ALL ON DATABASE postgres FROM PUBLIC; GRANT CONNECT ON DATABASE postgres TO identity_runtime, management_runtime;");
    sql("", "-v", "identity_role=identity_runtime", "-v", "management_role=management_runtime",
      "-f", path.join(components, "memberid-operator", "runtime-grants.sql"));
    const { issuerValidation, oidc, authenticationEventRetentionDays, publicKeysFile, secretsFile } = read("installation/memberid.json");
    const { providerKey } = read("installation/" + secretsFile);
    mkdirSync(file("management"), { mode: 0o700 });
    copyFileSync(file("installation/" + publicKeysFile), file("management/" + publicKeysFile));
    write("management/management.json", { issuer, issuerValidation, oidc, authenticationEventRetentionDays,
      publicKeysFile, providerKey, origins: [management], documentationOrigin: management });
    const workstation = register("--profile", "native", "--reference", "workstation", "--name", "Management CLI");
    write("workstation.json", { issuer, api: management, clientId: workstation });
    if (portal) {
      sql("CREATE DATABASE memberid_portal OWNER portal_owner;\nREVOKE ALL ON DATABASE memberid_portal FROM PUBLIC;\n" +
        "GRANT CONNECT ON DATABASE memberid_portal TO portal_runtime;");
      operator({ MEMBERID_BFF_DATABASE_URL: connection("portal_owner") }, "bff", "init", "--directory",
        file("portal"), "--runtime-role", "portal_runtime", "--core-database", "postgres");
      const clientId = register("--profile", "web", "--reference", "portal", "--name", "Admin Portal",
        "--redirect", origin + "/auth/callback", "--session-refresh", "--preauthorized", "--secret-file", file("portal/client-secret"));
      write("portal/portal.json", { origin, issuer, clientId, managementOrigin: management, documentation: true });
      copyFileSync(file("tls/ca.pem"), file("portal/ca.pem"));
    }
    write("initialized", issuer);
  }
  const instance = (directory, listen) => ["--directory", file(directory), "--listen", "127.0.0.1:" + listen];
  const ports = new Set([Number(port)]);
  async function nextPort() {
    let candidate = await freeLoopbackPort();
    while (ports.has(candidate)) candidate = await freeLoopbackPort();
    ports.add(candidate);
    return candidate;
  }
  const authPort = await nextPort();
  launch("memberid-identity", instance("installation", authPort),
    { ...environment, MEMBERID_DATABASE_URL: connection("identity_runtime") });
  const apiPort = await nextPort();
  launch("memberid-management", instance("management", apiPort),
    { ...environment, MEMBERID_DATABASE_URL: connection("management_runtime") });
  const bffPort = portal ? await nextPort() : 0;
  launch("proxy", [port, file("tls"), authHost, String(authPort), adminHost, String(bffPort),
    managementHost, String(apiPort), path.join(components, "memberid-admin-portal")], environment);
  await ready(issuer + "/.well-known/openid-configuration", 200);
  await ready(issuer + "/ready", 200);
  await ready(issuer + "/api/v1/me", 404);
  await ready(management + "/healthz", 401);
  await ready(management + "/api/v1/me", 401);
  await ready(management + "/api/v1/docs/openapi.json", 200);
  if (portal) {
    launch("memberid-admin-portal-bff", instance("portal", bffPort),
      { ...environment, MEMBERID_BFF_DATABASE_URL: connection("portal_runtime") });
    await ready(origin + "/bff/v1/session", 401);
    await ready(origin + "/version.json", 200);
    await ready(origin + "/api/v1/me", 404);
  }
  const workstation = read("workstation.json");
  console.log("Management CLI: memberid login --profile local --issuer", issuer,
    "--api", management, "--client-id", workstation.clientId);
  return { url: cluster.url, workstation };
}

writeFileSync(file("running"), String(process.pid), { flag: "wx", mode: 0o600 });
try {
  cluster = await startPostgres(file("postgres"));
  const connection = components ? await packaged() : await legacy();
  writeFileSync(file("connection.json"), JSON.stringify(connection), { flag: "wx", mode: 0o600 });
  console.log("MemberID ready:", issuer, adminHost === "-" ? "" : origin);
  console.log("Initial system/root password file:", file("initial-root-password"));
  while (!stopping && !existsSync(file("stop"))) {
    checkChildren();
    await sleep(200);
  }
} finally {
  for (const child of children.reverse()) {
    if (child.exitCode !== null || child.signalCode !== null) continue;
    const exited = once(child, "exit");
    child.kill();
    await exited;
  }
  cluster?.stop();
  if (existsSync(file("connection.json"))) unlinkSync(file("connection.json"));
  unlinkSync(file("running"));
}
