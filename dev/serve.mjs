import { execFileSync, spawn } from "node:child_process";
import { once } from "node:events";
import { copyFileSync, existsSync, readFileSync, unlinkSync, writeFileSync } from "node:fs";
import https from "node:https";
import path from "node:path";
import { setTimeout as sleep } from "node:timers/promises";
import { freeLoopbackPort, startPostgres } from "./postgres.mjs";

const [state, port, authHost, adminHost] = process.argv.slice(2);
const file = (name) => path.join(state, name);
const binary = (name) => file(name + (process.platform === "win32" ? ".exe" : ""));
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

writeFileSync(file("running"), String(process.pid), { flag: "wx", mode: 0o600 });
try {
  cluster = await startPostgres(file("postgres"));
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
  writeFileSync(file("connection.json"), JSON.stringify({ url: cluster.url }), { flag: "wx", mode: 0o600 });
  console.log("MemberID ready:", issuer, origin);
  console.log("Private management listener: http://127.0.0.1:" + managementPort);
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
