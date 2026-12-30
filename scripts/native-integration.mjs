import { spawn } from "node:child_process";
import { once } from "node:events";
import { mkdtempSync, rmSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { startPostgres } from "../dev/postgres.mjs";

const directory = mkdtempSync(path.join(os.tmpdir(), "memberid-integration-"));
const profile = process.env.MEMBERID_TEST_QUERY_PROFILE === "1";
let cluster;
let child;
let interrupted = false;
function interrupt() {
  interrupted = true;
  child?.kill("SIGTERM");
}
process.on("SIGINT", interrupt);
process.on("SIGTERM", interrupt);
try {
  const started = performance.now();
  cluster = await startPostgres(directory, { profile });
  const env = {
    ...cluster.env,
    MEMBERID_TEST_DATABASE_URL: cluster.url,
    MEMBERID_PG_START_SECONDS: ((performance.now() - started) / 1000).toFixed(2),
  };
  if (interrupted) {
    process.exitCode = 1;
  } else {
    child = spawn("sh", ["scripts/run-integration.sh"], { env, stdio: "inherit" });
    const [status] = await once(child, "exit");
    process.exitCode = status ?? 1;
  }
} finally {
  if (cluster) {
    cluster.stop();
    rmSync(directory, { recursive: true });
  } else {
    console.error("Inspect incomplete PostgreSQL setup at", directory);
  }
}
