import { execFileSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import net from "node:net";
import path from "node:path";

export async function freeLoopbackPort() {
  const server = net.createServer();
  await new Promise((resolve, reject) =>
    server.once("error", reject).listen(0, "127.0.0.1", resolve),
  );
  const port = server.address().port;
  await new Promise((resolve) => server.close(resolve));
  return port;
}

// The caller owns the private directory and removes it only after stop succeeds.
// All utilities come from the same host installation, including on Debian
// where pg_config can locate server tools outside PATH.
export async function startPostgres(directory, { profile = false } = {}) {
  const environment = Object.fromEntries(Object.entries(process.env).filter(([key]) =>
    !key.toUpperCase().startsWith("PG") && key.toUpperCase() !== "PATH",
  ));
  const bindir = process.env.MEMBERID_PG_BINDIR ||
    execFileSync("pg_config", ["--bindir"], { encoding: "utf8" }).trim();
  const binary = (name) => path.join(bindir, name + (process.platform === "win32" ? ".exe" : ""));
  const run = (name, args, options = {}) => execFileSync(binary(name), args, {
    env: { ...environment, PATH: process.env.PATH }, windowsHide: true, stdio: ["ignore", "pipe", "inherit"], ...options,
  });
  if (!/^postgres \(PostgreSQL\) 18\./.test(run("postgres", ["--version"]).toString())) {
    throw new Error("Select PostgreSQL 18 using MEMBERID_PG_BINDIR");
  }
  mkdirSync(directory, { recursive: true, mode: 0o700 });
  const data = path.join(directory, "data");
  const passwordFile = path.join(directory, "password");
  if (!existsSync(data)) {
    writeFileSync(passwordFile, randomBytes(32).toString("hex") + "\n", { flag: "wx", mode: 0o600 });
    run("initdb", ["-D", data, "-U", "postgres", "--auth=scram-sha-256",
      "--pwfile", passwordFile, "--encoding=UTF8", "--locale=C"]);
  }
  const password = readFileSync(passwordFile, "utf8").trim();
  const port = await freeLoopbackPort();
  let options = `-h 127.0.0.1 -p ${port} -c unix_socket_directories=`;
  if (profile) options += " -c shared_preload_libraries=pg_stat_statements";
  // The Windows postmaster can inherit pg_ctl's stdout pipe and keep the
  // launcher waiting after pg_ctl has exited. Send server output to its log.
  run("pg_ctl", ["start", "-D", data, "-w", "-l", path.join(directory, "postgres.log"), "-o", options],
    { stdio: ["ignore", "ignore", "inherit"] });
  return {
    url: `postgres://postgres:${password}@127.0.0.1:${port}/postgres?sslmode=disable`,
    env: { ...environment, PGHOST: "127.0.0.1", PGPORT: String(port), PGUSER: "postgres", PGPASSWORD: password,
      PGDATABASE: "postgres", PGSSLMODE: "disable", PATH: bindir + path.delimiter + process.env.PATH },
    stop: () => run("pg_ctl", ["stop", "-D", data, "-w", "-m", "fast"]),
  };
}
