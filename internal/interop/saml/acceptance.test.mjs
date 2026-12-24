import { startPostgres } from "../../../dev/postgres.mjs";
import { managementToken, signInTokens } from "../management-token.mjs";
import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import {
  createHash,
  randomBytes,
  randomUUID,
  X509Certificate,
} from "node:crypto";
import { once } from "node:events";
import {
  cpSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import http from "node:http";
import https from "node:https";
import net from "node:net";
import path from "node:path";
import { setTimeout as sleep } from "node:timers/promises";
import { fileURLToPath } from "node:url";
import { test } from "node:test";
import { alterAndSign, createConsumer, parse } from "./consumer.mjs";

const root = fileURLToPath(new URL("../../../", import.meta.url));
const distribution = process.env.MEMBERID_SAML_PACKAGE;
const upgradeBaseline = process.env.MEMBERID_UPGRADE_BASELINE_PACKAGE;

function command(executable, args, env = process.env) {
  try {
    return execFileSync(executable, args, {
      env,
      encoding: "utf8",
      windowsHide: true,
      timeout: 60_000,
      stdio: ["ignore", "pipe", "pipe"],
    }).trim();
  } catch {
    // CLI stdout can contain generated credentials; never include it in failures.
    throw new Error(
      `${path.basename(executable)} ${args.slice(0, 2).join(" ")} failed`,
    );
  }
}

function hidden(body, name) {
  const match = body.match(new RegExp(`name="${name}" value="([^"]*)"`));
  assert.ok(match, `missing ${name} form field`);
  return parse(`<value>${match[1]}</value>`).documentElement.textContent;
}

function client(ca) {
  const cookies = new Map();
  return async (target, form, headers = {}) => {
    const url = new URL(target);
    const jar = cookies.get(url.host) ?? new Map();
    const data = form ? new URLSearchParams(form).toString() : undefined;
    return new Promise((resolve, reject) => {
      const request = https.request(
        url,
        {
          ca,
          agent: false,
          lookup: (_host, options, callback) =>
            options.all
              ? callback(null, [{ address: "127.0.0.1", family: 4 }])
              : callback(null, "127.0.0.1", 4),
          method: data ? "POST" : "GET",
          headers: {
            ...headers,
            Cookie: [...jar].map(([k, v]) => `${k}=${v}`).join("; "),
            ...(data
              ? {
                  Origin: url.origin,
                  "Content-Type": "application/x-www-form-urlencoded",
                  "Content-Length": Buffer.byteLength(data),
                }
              : {}),
          },
        },
        (response) => {
          for (const item of response.headers["set-cookie"] ?? []) {
            const [name, ...value] = item.split(";", 1)[0].split("=");
            jar.set(name, value.join("="));
          }
          cookies.set(url.host, jar);
          let body = "";
          response.setEncoding("utf8");
          response.on("data", (chunk) => {
            body += chunk;
          });
          response.on("end", () =>
            resolve({
              status: response.statusCode,
              headers: response.headers,
              body,
            }),
          );
        },
      );
      request.setTimeout(10_000, () =>
        request.destroy(new Error("HTTP fixture timed out")),
      );
      request.on("error", reject);
      request.end(data);
    });
  };
}

test(
  "packaged MemberID with an independent Node-SAML SP",
  { skip: !distribution, timeout: 180_000 },
  async (t) => {
    assert.ok(
      path.isAbsolute(distribution),
      "MEMBERID_SAML_PACKAGE must be absolute",
    );
    const binaryName =
      process.platform === "win32" ? "memberid.exe" : "memberid";
    const component = (name) => "components/" + name + "/" + name + (process.platform === "win32" ? ".exe" : "");
    const operator = component("memberid-operator");
    let executable = path.join(distribution, operator);
    const upgradedExecutable = executable;
    const build = readFileSync(path.join(distribution, "BUILDINFO"), "utf8");
    assert.ok(
      build.includes(
        `goos=${process.platform === "win32" ? "windows" : "linux"}\n`,
      ) && build.includes("cgo=0\n"),
    );
    const digest = createHash("sha256")
      .update(readFileSync(executable))
      .digest("hex");
    assert.ok(
      readFileSync(path.join(distribution, "SHA256SUMS"), "utf8")
        .split(/\r?\n/)
        .some(
          (line) =>
            line === `${digest}  ./${operator}` ||
            line === `${digest} *./${operator}`,
        ),
      "packaged executable checksum",
    );
    if (upgradeBaseline) {
      assert.ok(path.isAbsolute(upgradeBaseline));
      executable = path.join(upgradeBaseline, binaryName);
      const baselineHash = createHash("sha256")
        .update(readFileSync(executable))
        .digest("hex");
      assert.ok(
        readFileSync(path.join(upgradeBaseline, "SHA256SUMS"), "utf8")
          .split(/\r?\n/)
          .some(
            (line) =>
              line === `${baselineHash}  ./${binaryName}` ||
              line === `${baselineHash} *./${binaryName}`,
          ),
      );
    }

    const owner = randomBytes(6).toString("hex");
    const local = path.join(root, ".local");
    mkdirSync(local, { recursive: true });
    const directory = mkdtempSync(path.join(local, "saml-interop-"));
    let cluster;
    let processHandle;
    let edge;
    let logs = "";
    t.after(async () => {
      if (edge?.listening) await new Promise((resolve) => edge.close(resolve));
      if (
        processHandle &&
        processHandle.exitCode === null &&
        processHandle.signalCode === null
      ) {
        const exited = once(processHandle, "exit");
        processHandle.kill();
        await exited;
      }
      cluster?.stop();
      assert.equal(path.dirname(directory), local, "fixture cleanup boundary");
      rmSync(directory, { recursive: true });
    });

    const authHost = `auth-saml-${owner}.memberid.localhost`;
    const spHost = `sp-saml-${owner}.memberid.localhost`;
    function certificate(name, extensions = []) {
      const key = path.join(directory, `${name}-key.pem`);
      const cert = path.join(directory, `${name}.pem`);
      command("openssl", [
        "req",
        "-x509",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-days",
        "1",
        "-subj",
        `/CN=MemberID synthetic ${name}`,
        "-keyout",
        key,
        "-out",
        cert,
        ...extensions,
      ]);
      return {
        key: readFileSync(key, "utf8"),
        cert: readFileSync(cert, "utf8"),
      };
    }
    const tls = certificate("tls", [
      "-addext",
      `subjectAltName=DNS:${authHost},DNS:${spHost}`,
    ]);
    const idpKeys = certificate("idp");
    const spKeys = certificate("sp");
    const sessions = new Map();
    let existingAccounts;
    let consumer;
    let issuer, spOrigin, acs;
    let upstreamPort;
    let lastFailure = "";
    edge = https.createServer(tls, async (request, response) => {
      response.setHeader("Cache-Control", "no-store");
      if (request.headers.host === new URL(issuer).host) {
        const proxy = http.request(
          {
            hostname: "127.0.0.1",
            agent: false,
            port: upstreamPort,
            path: request.url,
            method: request.method,
            headers: { ...request.headers, "x-forwarded-proto": "https" },
          },
          (result) => {
            response.writeHead(result.statusCode, result.headers);
            result.pipe(response);
          },
        );
        proxy.on("error", () => {
          response.writeHead(503).end();
        });
        request.pipe(proxy);
        return;
      }
      if (request.headers.host !== new URL(spOrigin).host) {
        response.writeHead(404).end();
        return;
      }
      try {
        const sid = request.headers.cookie?.match(
          /(?:^|; )sp-session=([^;]+)/,
        )?.[1];
        if (request.method === "GET" && request.url === "/login") {
          const location = await consumer.saml.getAuthorizeUrlAsync(
            "https://opaque.example.test/return",
          );
          sessions.delete(sid);
          response.setHeader(
            "Set-Cookie",
            "sp-session=; Secure; HttpOnly; SameSite=None; Path=/; Max-Age=0",
          );
          response.writeHead(302, { Location: location }).end();
        } else if (request.method === "POST" && request.url === "/acs") {
          let body = "";
          for await (const chunk of request) {
            body += chunk;
            if (body.length > 1_048_576) throw new Error("Oversized response");
          }
          const form = Object.fromEntries(new URLSearchParams(body));
          if (form.RelayState !== "https://opaque.example.test/return")
            throw new Error("RelayState mismatch");
          const profile = await consumer.consume(form);
          if (existingAccounts) {
            const account = existingAccounts.get(profile.nameID);
            if (!account) throw new Error("No existing application account");
            profile.accountId = account.id;
          }
          const session = randomBytes(24).toString("hex");
          sessions.set(session, profile);
          response.setHeader(
            "Set-Cookie",
            `sp-session=${session}; Secure; HttpOnly; SameSite=None; Path=/`,
          );
          response.writeHead(303, { Location: "/session" }).end();
        } else if (request.method === "GET" && request.url === "/session") {
          const profile = sessions.get(sid);
          response
            .writeHead(profile ? 200 : 401, {
              "Content-Type": "application/json",
            })
            .end(JSON.stringify(profile ?? {}));
        } else response.writeHead(404).end();
      } catch (error) {
        lastFailure = error.message;
        response.writeHead(400).end("SAML response rejected");
      }
    });
    for (let port = 19001; port <= 19009; port++) {
      try {
        await new Promise((resolve, reject) => {
          edge.once("error", reject);
          edge.listen(port, "127.0.0.1", () => {
            edge.removeListener("error", reject);
            resolve();
          });
        });
        issuer = `https://${authHost}:${port}`;
        spOrigin = `https://${spHost}:${port}`;
        break;
      } catch (error) {
        if (error.code !== "EADDRINUSE") throw error;
      }
    }
    assert.ok(issuer, "a free HTTPS port from 19001 through 19009 is required");
    acs = `${spOrigin}/acs`;
    const consumerOptions = {
      issuer: `${spOrigin}/metadata`,
      callbackUrl: acs,
      entryPoint: `${issuer}/saml/sso`,
      idpCert: idpKeys.cert,
      idpIssuer: `${issuer}/saml/metadata`,
      privateKey: spKeys.key,
    };
    consumer = createConsumer(consumerOptions);
    cluster = await startPostgres(path.join(directory, "postgres"));
    const env = { ...cluster.env, MEMBERID_DATABASE_URL: cluster.url };
    const pg = (sql) => command("psql", [
      "--dbname", "postgres", "--no-psqlrc", "--tuples-only", "--no-align",
      "--set", "ON_ERROR_STOP=1", "--command", sql,
    ], env);
    const cli = (...args) => command(executable, args, env);
    // Keep ownership credentials in the operator. Restore grants separately
    // because recovery deliberately omits database ACLs.
    const passwords = { identity_runtime: randomBytes(32).toString("hex"), management_runtime: randomBytes(32).toString("hex") };
    const installed = new Set();
    function runtime(role) {
      const url = new URL(env.MEMBERID_DATABASE_URL);
      if (!installed.size) {
        for (const [name, password] of Object.entries(passwords)) {
          pg("CREATE ROLE " + name + " LOGIN PASSWORD '" + password + "'");
        }
      }
      if (!installed.has(url.pathname)) {
        command("psql", ["-X", "-d", url.pathname.slice(1), "-v", "ON_ERROR_STOP=1",
          "-v", "identity_role=identity_runtime", "-v", "management_role=management_runtime",
          "-f", path.join(distribution, "components/memberid-operator/runtime-grants.sql")], env);
        installed.add(url.pathname);
      }
      url.username = role;
      url.password = passwords[role];
      const serviceEnv = { ...env, MEMBERID_DATABASE_URL: url.href };
      for (const key of Object.keys(serviceEnv)) {
        if (key.startsWith("PG")) delete serviceEnv[key];
      }
      return serviceEnv;
    }
    let installation = path.join(directory, "installation");
    cli("config", "init", "--directory", installation, "--issuer", issuer);
    const configFile = path.join(installation, "memberid.json");
    const configuration = JSON.parse(readFileSync(configFile, "utf8"));
    configuration.saml = {
      enabled: true,
      signingKeyFile: "saml-key.pem",
      certificateFile: "saml.pem",
    };
    writeFileSync(configFile, JSON.stringify(configuration), { mode: 0o600 });
    writeFileSync(path.join(installation, "saml-key.pem"), idpKeys.key, {
      mode: 0o600,
    });
    writeFileSync(path.join(installation, "saml.pem"), idpKeys.cert, {
      mode: 0o600,
    });
    cli("database", "init");
    const organization = JSON.parse(
      cli("organization", "create", "--name", "Synthetic SAML organization"),
    );
    const member = JSON.parse(
      cli(
        "member",
        "create",
        "--organization",
        organization.id,
        "--name",
        "Synthetic SAML member",
      ),
    );
    const password = cli(
      "member",
      "set-password",
      "--organization",
      organization.id,
      "--member",
      member.id,
      "--username",
      "saml-fixture",
    );
    const oidcSecret = randomBytes(32).toString("hex");
    if (upgradeBaseline) {
      writeFileSync(
        path.join(installation, configuration.clientsFile),
        JSON.stringify([
          {
            client_id: "app_00jsckx0jw4bb31md670kvqht67",
            secret_sha256: createHash("sha256")
              .update(oidcSecret)
              .digest("hex"),
            redirect_uris: [`${spOrigin}/oidc-callback`],
            subjectKind: "member",
            organizationId: organization.id,
            refresh: true,
          },
        ]),
        { mode: 0o600 },
      );
      const administrator = JSON.parse(
        cli(
          "member",
          "create",
          "--organization",
          organization.id,
          "--name",
          "Synthetic upgrade administrator",
        ),
      );
      cli(
        "member",
        "set-password",
        "--organization",
        organization.id,
        "--member",
        administrator.id,
        "--username",
        "upgrade-admin",
      );
      cli(
        "administrator",
        "grant",
        "--organization",
        organization.id,
        "--member",
        administrator.id,
      );
    }
    const spFile = path.join(directory, "registration.json");
    writeFileSync(
      spFile,
      JSON.stringify({
        ...(upgradeBaseline
          ? { id: "app_00jsckx0jw4bb31md670kvqht68" }
          : { usernameTemplates: { [organization.id]: "{username}" }, attributes: [] }),
        organizationId: organization.id,
        entityId: `${spOrigin}/metadata`,
        acsUrl: acs,
        enabled: true,
        signingCertificates: [spKeys.cert],
      }),
    );
    const initialSP = JSON.parse(
      cli("saml", "sp", "apply", "--directory", installation, "--file", spFile),
    );
    const probe = net.createServer();
    await new Promise((resolve) => probe.listen(0, "127.0.0.1", resolve));
    upstreamPort = probe.address().port;
    await new Promise((resolve) => probe.close(resolve));
    const browser = client(tls.cert);
    async function startProvider() {
      const current = executable === upgradedExecutable;
      processHandle = spawn(
        current ? path.join(distribution, component("memberid-identity")) : executable,
        [
          ...(current ? [] : ["serve"]),
          "--directory",
          installation,
          "--listen",
          `127.0.0.1:${upstreamPort}`,
        ],
        { env: current ? runtime("identity_runtime") : env, windowsHide: true, stdio: ["ignore", "pipe", "pipe"] },
      );
      processHandle.stdout.on("data", (chunk) => {
        logs += chunk;
      });
      processHandle.stderr.on("data", (chunk) => {
        logs += chunk;
      });
      for (let i = 0; i < 60; i++) {
        if ((await browser(`${issuer}/saml/metadata`)).status === 200) return;
        if (processHandle.exitCode !== null) break;
        await sleep(200);
      }
      assert.fail("packaged MemberID startup");
    }
    async function stopProvider() {
      const exited = once(processHandle, "exit");
      processHandle.kill();
      await exited;
      processHandle = undefined;
      assert.equal((await browser(`${issuer}/saml/metadata`)).status, 503);
    }
    await startProvider();

    async function responseForm({
      agent = browser,
      loginOrganization,
      username = "saml-fixture",
      credential = password,
      memberId = member.id,
      beforeConsent,
      scoped = false,
      requirePassword = false,
    } = {}) {
      const start = await agent(`${spOrigin}/login`);
      assert.equal(start.status, 302);
      const request = await agent(start.headers.location);
      assert.equal(request.status, 303, "signed Node-SAML request admission");
      let page = await agent(new URL(request.headers.location, issuer));
      assert.equal(page.status, 200);
      const submit = (action, extra) =>
        agent(`${issuer}/login`, {
          request: hidden(page.body, "request"),
          csrf: hidden(page.body, "csrf"),
          action,
          ...extra,
        });
      if (scoped) {
        assert.equal(
          new URL(request.headers.location, issuer).pathname,
          "/login/" + loginOrganization,
        );
        assert.ok(
          !page.body.includes('value="choose-organization"'),
          "scoped request requires no selection",
        );
      } else if (
        loginOrganization &&
        page.body.includes('value="choose-organization"')
      ) {
        const chosen = await submit("choose-organization", {
          organization: loginOrganization,
        });
        assert.equal(chosen.status, 303, "consumer organization selected");
        page = await agent(new URL(chosen.headers.location, issuer));
      }
      const needsPassword = page.body.includes('name="password"');
      if (requirePassword)
        assert.ok(needsPassword, "restored browser must reauthenticate");
      if (needsPassword) {
        page = await submit("password", { username, password: credential });
        assert.equal(page.status, 200, "password authentication");
      }
      if (beforeConsent) await beforeConsent();
      const result = await submit("continue", {
        member: memberId,
        consent: "yes",
      });
      assert.equal(result.status, 200, "SAML issuance");
      assert.ok(result.headers["content-security-policy"].includes(spOrigin));
      assert.ok(
        !result.headers["content-security-policy"].includes(
          "opaque.example.test",
        ),
      );
      const form = {
        SAMLResponse: hidden(result.body, "SAMLResponse"),
        RelayState: hidden(result.body, "RelayState"),
      };
      assert.equal(form.RelayState, "https://opaque.example.test/return");
      return form;
    }

    await t.test(
      "login creates a consumer session and rejects repeated assertions",
      async () => {
        const form = await responseForm();
        assert.equal((await browser(acs, form)).status, 303);
        const session = await browser(`${spOrigin}/session`);
        assert.equal(session.status, 200);
        const profile = JSON.parse(session.body);
        assert.ok(profile.nameID && profile.inResponseTo);
        assert.equal(
          (await client(tls.cert)(acs, form)).status,
          400,
          "SP rejected ordinary replay",
        );
        // Restore only the request-cache entry to isolate assertion-ID replay
        // protection from request consumption. The assertion cache remains intact.
        await consumer.saml.cacheProvider.saveAsync(
          profile.inResponseTo,
          new Date().toISOString(),
        );
        assert.equal(
          (await client(tls.cert)(acs, form)).status,
          400,
          "SP rejected assertion replay even with a pending request",
        );
        assert.match(
          lastFailure,
          /replay|already.*(used|consumed)|already been/i,
        );
        assert.ok(
          !logs.includes(form.SAMLResponse) &&
            !logs.includes(profile.nameID) &&
            !logs.includes(password),
          "credentials and assertions absent from logs",
        );
      },
    );
    await t.test(
      "managed email requires release permission and retains the subject",
      async () => {
        const emailArgs = [
          "--organization",
          organization.id,
          "--member",
          member.id,
        ];
        const setEmail = (address, revision) =>
          JSON.parse(
            cli(
              "member",
              "email",
              "set",
              ...emailArgs,
              "--address",
              address,
              "--revision",
              String(revision),
            ),
          );
        const missing = JSON.parse(
          cli("member", "email", "inspect", ...emailArgs),
        );
        assert.equal(missing.address, "");
        assert.equal(missing.mailboxVerified, false);
        const saved = setEmail("managed@example.test", 0);
        assert.equal(saved.source, "administrator");
        assert.equal(saved.updatedBy, "installation-operator");
        assert.equal(saved.mailboxVerified, false);
        const session = async () => {
          assert.equal((await browser(acs, await responseForm())).status, 303);
          return JSON.parse((await browser(`${spOrigin}/session`)).body);
        };
        const before = await session();
        assert.equal(before.email, undefined, "unapproved email was omitted");
        const registration = JSON.parse(
          cli(
            "saml",
            "sp",
            "inspect",
            "--directory",
            installation,
            "--id",
            initialSP.id,
          ),
        );
        assert.equal(before.organizationId, undefined);
        if (upgradeBaseline) {
          registration.attributes = ["Email"];
          writeFileSync(spFile, JSON.stringify(registration));
          cli("saml", "sp", "apply", "--directory", installation, "--file", spFile);
        } else {
          const args = ["--directory", installation, "--id", initialSP.id, "--organization", organization.id];
          const use = JSON.parse(cli("saml", "sp", "inspect-use", ...args));
          cli("saml", "sp", "configure-use", ...args, "--revision", String(use.revision),
            "--attributes", "Email,OrganizationID");
        }
        const released = await session();
        assert.equal(released.email, "managed@example.test");
        if (!upgradeBaseline) {
          const workspaces = new Map([[organization.id, "finance"]]);
          assert.equal(workspaces.get(released.organizationId), "finance");
        }
        assert.equal(released.nameID, before.nameID);
        setEmail("changed@example.test", 1);
        const changed = await session();
        assert.equal(changed.email, "changed@example.test");
        assert.equal(changed.nameID, before.nameID);
        setEmail("", 2);
        const cleared = await session();
        assert.equal(
          cleared.email,
          undefined,
          "missing email was not synthesized",
        );
        assert.equal(cleared.nameID, before.nameID);
      },
    );
    await t.test(
      "legacy NameID opens the existing account before and after restart",
      async () => {
        const legacyID = "old-account-42";
        const account = {
          id: "existing-account-7",
          savedWork: "retained business data",
        };
        existingAccounts = new Map([[legacyID, account]]);
        const file = path.join(directory, "legacy-sp.json");
        writeFileSync(
          file,
          JSON.stringify({
            ...(upgradeBaseline ? { id: "app_00jsckx0jw4bb31md670kvqht69" } : { allowMissingUsername: true }),
            organizationId: organization.id,
            entityId: `${spOrigin}/legacy-metadata`,
            acsUrl: acs,
            nameIdFormat: "unspecified",
            enabled: true,
            signingCertificates: [spKeys.cert],
          }),
        );
        const registration = JSON.parse(
          cli(
            "saml",
            "sp",
            "apply",
            "--directory",
            installation,
            "--file",
            file,
          ),
        );
        const args = [
          "--directory",
          installation,
          "--organization",
          organization.id,
          "--sp",
          registration.id,
          "--member",
          member.id,
        ];
        const mapping = JSON.parse(
          cli(
            "saml",
            "nameid",
            "provision",
            ...args,
            "--value",
            legacyID,
            "--revision",
            String(registration.revision),
          ),
        );
        assert.equal(mapping.source, "legacy");
        const identifierFormat =
          "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified";
        consumer = createConsumer({
          ...consumerOptions,
          issuer: `${spOrigin}/legacy-metadata`,
          identifierFormat,
        });
        try {
          for (const restart of [false, true]) {
            if (restart) {
              await stopProvider();
              await startProvider();
            }
            assert.equal(
              (await browser(acs, await responseForm())).status,
              303,
            );
            const result = await browser(`${spOrigin}/session`);
            assert.equal(result.status, 200);
            const profile = JSON.parse(result.body);
            assert.equal(profile.nameID, legacyID);
            assert.equal(profile.nameIDFormat, identifierFormat);
            assert.equal(profile.accountId, account.id);
            assert.equal(existingAccounts.size, 1);
            assert.equal(
              existingAccounts.get(legacyID).savedWork,
              "retained business data",
            );
            assert.deepEqual(
              JSON.parse(cli("saml", "nameid", "inspect", ...args)),
              mapping,
            );
          }
        } finally {
          existingAccounts = undefined;
          consumer = createConsumer(consumerOptions);
        }
      },
    );
    await t.test(
      "concurrent responses create only one SP session",
      async () => {
        const form = await responseForm();
        const results = await Promise.all([
          client(tls.cert)(acs, form),
          client(tls.cert)(acs, form),
        ]);
        assert.deepEqual(results.map((r) => r.status).sort(), [303, 400]);
      },
    );

    const changes = {
      audience: [
        (d, s) => {
          s(
            "/p:Response/a:Assertion/a:Conditions/a:AudienceRestriction/a:Audience",
            d,
          )[0].textContent = "https://other.example.test";
        },
        /audience/i,
      ],
      recipient: [
        (d, s) => {
          s(
            "/p:Response/a:Assertion/a:Subject/a:SubjectConfirmation/a:SubjectConfirmationData",
            d,
          )[0].setAttribute("Recipient", `${acs}/other`);
        },
        /Recipient/,
      ],
      destination: [
        (d) => {
          d.documentElement.setAttribute("Destination", `${acs}/other`);
        },
        /Destination/,
      ],
      correlation: [
        (d) => {
          d.documentElement.setAttribute("InResponseTo", "_unknown");
        },
        /InResponseTo/,
      ],
      "subject correlation": [
        (d, s) => {
          s(
            "/p:Response/a:Assertion/a:Subject/a:SubjectConfirmation/a:SubjectConfirmationData",
            d,
          )[0].setAttribute("InResponseTo", "_other");
        },
        /InResponseTo/,
      ],
      expired: [
        (d, s) => {
          s("/p:Response/a:Assertion/a:Conditions", d)[0].setAttribute(
            "NotOnOrAfter",
            new Date(Date.now() - 300_000).toISOString(),
          );
        },
        /expired/i,
      ],
      future: [
        (d, s) => {
          s("/p:Response/a:Assertion/a:Conditions", d)[0].setAttribute(
            "NotBefore",
            new Date(Date.now() + 300_000).toISOString(),
          );
        },
        /not yet valid/i,
      ],
      "expired confirmation": [
        (d, s) => {
          s(
            "/p:Response/a:Assertion/a:Subject/a:SubjectConfirmation/a:SubjectConfirmationData",
            d,
          )[0].setAttribute(
            "NotOnOrAfter",
            new Date(Date.now() - 300_000).toISOString(),
          );
        },
        /expired|confirmation/i,
      ],
      issuer: [
        (d, s) => {
          s("/p:Response/a:Assertion/a:Issuer", d)[0].textContent =
            "https://unknown.example.test";
        },
        /issuer/i,
      ],
    };
    for (const [name, [change, message]] of Object.entries(changes)) {
      await t.test(
        `consumer rejects correctly signed ${name} violation`,
        async () => {
          const form = await responseForm();
          form.SAMLResponse = alterAndSign(
            form.SAMLResponse,
            change,
            idpKeys.key,
            idpKeys.cert,
          );
          assert.equal((await browser(acs, form)).status, 400);
          assert.match(
            lastFailure,
            message,
            "rejection must identify the constraint, not a broken test signature",
          );
          assert.equal((await browser(`${spOrigin}/session`)).status, 401);
        },
      );
    }
    await t.test("consumer rejects signature tampering", async () => {
      const form = await responseForm();
      const xml = Buffer.from(form.SAMLResponse, "base64").toString("utf8");
      form.SAMLResponse = Buffer.from(
        xml.replace(acs, `${acs}/tampered`),
      ).toString("base64");
      assert.equal((await browser(acs, form)).status, 400);
      assert.match(lastFailure, /signature/i);
      assert.equal((await browser(`${spOrigin}/session`)).status, 401);
    });
    await t.test(
      "supported baseline upgrades with stable identities and recovers with the old executable",
      { skip: !upgradeBaseline },
      async () => {
        const oldExecutable = executable;
        let namedToken;
        // Each request uses a fresh management process against the selected installation.
        async function withManagement(run) {
          const probe = net.createServer();
          await new Promise((resolve) => probe.listen(0, "127.0.0.1", resolve));
          const address = "127.0.0.1:" + probe.address().port;
          await new Promise((resolve) => probe.close(resolve));
          const current = executable === upgradedExecutable;
          let settings = installation;
          if (current) {
            settings = mkdtempSync(path.join(directory, "management-"));
            const read = (file) => JSON.parse(readFileSync(path.join(installation, file), "utf8"));
            const { issuer, issuerValidation, oidc, authenticationEventRetentionDays, publicKeysFile, secretsFile } = read("memberid.json");
            cpSync(path.join(installation, publicKeysFile), path.join(settings, publicKeysFile));
            writeFileSync(path.join(settings, "management.json"), JSON.stringify({
              issuer, issuerValidation, oidc, authenticationEventRetentionDays, publicKeysFile,
              providerKey: read(secretsFile).providerKey, origins: ["https://" + address],
            }), { mode: 0o600 });
          }
          const processHandle = spawn(
            current ? path.join(distribution, component("memberid-management")) : executable,
            [
              ...(current ? [] : ["serve-management"]),
              "--directory",
              settings,
              "--listen",
              address,
            ],
            {
              env: current ? runtime("management_runtime") : env,
              windowsHide: true,
              stdio: "ignore",
            },
          );
          const exited = once(processHandle, "exit");
          const headers = {
            Authorization:
              "Bearer " +
              (executable === oldExecutable
                ? readFileSync(
                    path.join(installation, "management-secret"),
                    "utf8",
                  ).trim()
                : namedToken),
            "Content-Type": "application/json",
          };
          try {
            let ready = false;
            for (let i = 0; i < 100 && processHandle.exitCode === null; i++) {
              try {
                ready = (
                  await fetch("http://" + address + "/healthz", { headers })
                ).ok;
              } catch {
                /* startup */
              }
              if (ready) break;
              await sleep(50);
            }
            assert.ok(ready, "private management process ready");
            return await run(
              async (route, body, method = body ? "POST" : "GET") => {
                const response = await fetch("http://" + address + (current ? "/api" : "") + route, {
                  headers,
                  method,
                  body: body && JSON.stringify(body),
                });
                assert.equal(response.status, 200);
                return response.json();
              },
            );
          } finally {
            if (
              processHandle.exitCode === null &&
              processHandle.signalCode === null
            )
              processHandle.kill();
            await exited;
          }
        }
        const management = (route, body) =>
          withManagement((request) => request(route, body));
        const factorID = "af_00jsckx0jw4bb31md670kvqht71";
        pg(
          `INSERT INTO authentication_factors(id,type,namespace,subject) VALUES('${factorID}','phone','phone:e164','+8619900000001')`,
        );
        const enrollmentRoute = "/v1/organization-enrollments";
        const legacyBody = {
          organizationId: "org_00jsckx0jw4bb31md670kvqht72",
          memberId: "mbr_00jsckx0jw4bb31md670kvqht73",
          name: "Legacy enrollment",
          bindingId: randomUUID(),
          authenticationFactorId: factorID,
        };
        const legacyReceipt = await management(enrollmentRoute, legacyBody);
        const receiptRoute =
          "/v1/organizations/" + legacyReceipt.organizationId + "/enrollment";
        const snapshot = (systemID) =>
          Object.fromEntries(
            pg(
              "SELECT tablename FROM pg_tables WHERE schemaname='public' AND tablename NOT IN ('memberid_schema','installation_identities','database_upgrades','feishu_memberships','oidc_clients','organization_login_slugs','application_ids','resource_ids','oidc_application_enablements','saml_application_enablements','saml_organization_approvals','saml_username_templates','management_application_identities','management_application_tokens','dingtalk_provisioning_guards','authentication_providers','oauth_api_resources','oauth_evidence_audiences','oidc_logout_sessions','oauth_personal_consents','oauth_organization_consents','oauth_api_decisions','oauth_api_verifiers','oauth_api_delegations','oidc_grant_api_resources','application_withdrawals') ORDER BY tablename",
            )
              .split(/\r?\n/)
              .map((name) => {
                assert.match(name, /^[a-z_]+$/);
                // Compare every field except the columns intentionally changed by cutover.
                let row =
                  {
                    organizations: `CASE WHEN t.id='${systemID}' THEN to_jsonb(t) - 'id' ELSE to_jsonb(t) END - 'oidc_external_allowed' - 'allow_self_service_username'`,
                    dingtalk_applications:
                      "to_jsonb(t) - 'auto_create_members' - 'last_revocation_revision'",
                    feishu_applications: "to_jsonb(t) - 'auto_create_members'",
                    // Keep the original event identifiers and payloads in the comparison.
                    management_events:
                      "to_jsonb(t) - 'organization_uuid' - 'member_uuid'",
                    authentication_events:
                      "to_jsonb(t) - 'organization_uuid' - 'member_uuid' - 'client_uuid'",
                    authentication_sessions:
                      "to_jsonb(t) - 'account_member_id' - 'authentication_factor_id'",
                    member_updates:
                      "to_jsonb(t) - 'original_organization_id' - 'original_member_id' - 'request_hash_version'",
                    member_auth_factor_bindings:
                      "to_jsonb(t) - 'source_deleted'",
                    organization_enrollments: "to_jsonb(t) - 'idempotency_key' - 'request_hash_version'",
                    oidc_grants: "to_jsonb(t) - 'revoked_at' - 'member_id' - 'organization_id' - 'authentication_factor_id' - 'binding_id' - 'delegation_id'",
                    account_link_requests: "to_jsonb(t) - 'member_id' - 'client_id'",
                    authentication_requests:
                      "to_jsonb(t) - 'consumed_at' - 'saml_service_provider_id' - 'grant_id'",
                    saml_service_providers:
                      "(to_jsonb(t) - 'id' - 'login_revision' - 'authentication_policy') #- '{data,id}'",
                    saml_name_ids: "to_jsonb(t) - 'service_provider_id'",
                  }[name] ?? "to_jsonb(t)";
                // Project native keys back into the original documents before comparing
                // every retained field. This fixture has password and phone factors.
                if (systemID !== "org_system") {
                  if (["organizations", "members", "authentication_factors", "member_auth_factor_bindings", "saml_service_providers"].includes(name))
                    row = "(" + row + ") - 'resource_kind'";
                  const keys = {
                    organizations: { id: "org" },
                    members: { id: "mbr", organization_id: "org" },
                    member_emails: { member_id: "mbr", organization_id: "org" },
                    authentication_factors: { id: "af" },
                    password_credentials: { authentication_factor_id: "af" },
                    saml_service_providers: { organization_id: "org" },
                    saml_name_ids: { member_id: "mbr" },
                    administrators: { organization_id: "org", member_id: "mbr" },
                    organization_enrollments: { organization_id: "org", member_id: "mbr", authentication_factor_id: "af" },
                    member_auth_factor_bindings: { organization_id: "org", member_id: "mbr", authentication_factor_id: "af" },
                  }[name];
                  if (keys) {
                    const pairs = Object.entries(keys).map(([field, kind]) =>
                      "'"+field+"',resource_id(t."+field+",'"+kind+"')"
                    );
                    const projected = "(to_jsonb(t) || jsonb_build_object(" + pairs.join(",") + "))";
                    row = row.replaceAll("to_jsonb(t)", projected).replace("t.id=", "resource_id(t.id,'org')=");
                  }
                  if (name === "authentication_requests" || name === "oidc_grants")
                    row = "("+row+") || jsonb_build_object('client_id',coalesce(resource_id(t.client_id,'app'),''))";
                  if (name === "saml_service_providers")
                    row = `jsonb_set((${row}), '{data}', (t.data || jsonb_build_object(
                      'organizationId',resource_id(t.organization_id,'org'),'entityId',t.entity_id)))`;
                  if (name === "authentication_factors")
                    row = "("+row+" - 'organization_id' - 'provider_id') || jsonb_build_object('namespace',coalesce(resource_id(t.organization_id,'org'),'phone:e164'))";
                  if (name === "member_auth_factor_bindings")
                    row = "("+row+" - 'provider_id' - 'password_organization_id') || jsonb_build_object('provider_namespace',NULL)";
                  if (name === "authentication_sessions")
                    row = "jsonb_set(("+row+"),'{verification,factor}', ((t.verification->'factor') - 'organizationId') || jsonb_build_object('namespace',t.verification#>>'{factor,organizationId}'))";
                }
                return [
                  name,
                  pg(
                    `SELECT md5(coalesce(jsonb_agg(${row} ORDER BY (${row})::text),'[]'::jsonb)::text) FROM public.${name} t`,
                  ),
                ];
              }),
          );
        const sourceSchemaVersion = Number(
          pg("SELECT version FROM memberid_schema"),
        );
        assert.ok([26, 27].includes(sourceSchemaVersion));
        const previousUpgrades =
          sourceSchemaVersion === 26
            ? 0
            : Number(pg("SELECT count(*) FROM database_upgrades"));
        assert.equal((await browser(acs, await responseForm())).status, 303);
        const originalNameID = JSON.parse(
          (await browser(`${spOrigin}/session`)).body,
        ).nameID;
        const verifier = randomBytes(32).toString("base64url");
        const discovery = JSON.parse(
          (await browser(`${issuer}/.well-known/openid-configuration`)).body,
        );
        const authorization = new URL(discovery.authorization_endpoint);
        authorization.search = new URLSearchParams({
          client_id: "app_00jsckx0jw4bb31md670kvqht67",
          redirect_uri: `${spOrigin}/oidc-callback`,
          response_type: "code",
          scope: "openid profile offline_access",
          state: "upgrade-state",
          nonce: "upgrade-nonce",
          code_challenge_method: "S256",
          code_challenge: createHash("sha256")
            .update(verifier)
            .digest("base64url"),
        }).toString();
        async function authorizeClient(clientID) {
          authorization.searchParams.set("client_id", clientID);
          const start = await browser(authorization);
          let page = await browser(new URL(start.headers.location, issuer));
          if (page.status === 303) {
            const scoped = new URL(page.headers.location, issuer);
            assert.equal(scoped.origin, issuer);
            page = await browser(scoped);
          }
          assert.equal(page.status, 200);
          const action = page.body.match(
            /<form method="post" action="(\/login(?:\/[a-zA-Z0-9_-]+)?)"/,
          )?.[1];
          assert.ok(action);
          const completed = await browser(new URL(action, issuer), {
            request: hidden(page.body, "request"),
            csrf: hidden(page.body, "csrf"),
            action: "continue",
            member: member.id,
            consent: "yes",
          });
          const redirected = await browser(
            new URL(completed.headers.location, issuer),
          );
          const callback = new URL(redirected.headers.location, issuer);
          assert.equal(callback.searchParams.get("state"), "upgrade-state");
          return callback.searchParams.get("code");
        }
        const code = await authorizeClient("app_00jsckx0jw4bb31md670kvqht67");
        const pendingCode = await authorizeClient("app_00jsckx0jw4bb31md670kvqht67");
        const authHeader = {
          Authorization: `Basic ${Buffer.from(`app_00jsckx0jw4bb31md670kvqht67:${oidcSecret}`).toString("base64")}`,
        };
        const exchanged = await browser(
          discovery.token_endpoint,
          {
            grant_type: "authorization_code",
            code,
            redirect_uri: `${spOrigin}/oidc-callback`,
            code_verifier: verifier,
          },
          authHeader,
        );
        assert.equal(exchanged.status, 200);
        const tokens = JSON.parse(exchanged.body);
        assert.ok(tokens.refresh_token);
        const claims = JSON.parse(
          Buffer.from(tokens.id_token.split(".")[1], "base64url").toString(),
        );
        assert.equal(claims.sub, member.id);
        await stopProvider();
        const before = snapshot("org_system");
        executable = upgradedExecutable;
        const recovery = path.join(directory, "upgrade-recovery");
        const manifestFile = path.join(directory, "application-ids.json");
        cli(
          "database",
          "application-id-plan",
          "--directory",
          installation,
          "--output-file",
          manifestFile,
        );
        const manifest = JSON.parse(readFileSync(manifestFile, "utf8"));
        const sourceClientID = manifest.find(
          (row) => row.protocol === "oidc" && row.oldId === "app_00jsckx0jw4bb31md670kvqht67",
        ).newId;
        assert.match(sourceClientID, /^app_[0-9bcdfghjkmnpqrstvwxz]{27}$/);
        const upgradeArgs = [
          "database",
          "upgrade",
          "--directory",
          installation,
          "--application-id-manifest",
          manifestFile,
          "--backup-directory",
          recovery,
          "--maintenance-confirmed",
        ];
        const checkpoint = JSON.parse(cli(...upgradeArgs));
        assert.equal(checkpoint.upgraded, true);
        assert.equal(checkpoint.currentVersion, 52);
        const sourceSystemID = pg("SELECT resource_id(system_organization_id(),'org')");
        assert.match(sourceSystemID, /^org_[0-9bcdfghjkmnpqrstvwxz]{27}$/);
        assert.equal(
          pg(
            "SELECT count(*) FROM authentication_sessions WHERE account_member_id IS NOT NULL",
          ),
          "0",
          "older sessions retain an unknown account Member",
        );
        assert.equal(
          pg("SELECT count(*) FROM management_application_identities"),
          "0",
          "upgrade did not grant application identities",
        );
        assert.equal(
          pg("SELECT count(*) FROM management_application_tokens"),
          "0",
          "upgrade did not issue application tokens",
        );
        assert.equal(
          pg("SELECT count(*) FROM dingtalk_provisioning_guards"),
          "0",
        );
        assert.equal(
          pg("SELECT count(*) FROM organizations WHERE allow_self_service_username"),
          "0",
        );
        assert.equal(pg("SELECT count(*) FROM saml_organization_approvals"), "0");
        assert.equal(pg("SELECT count(*) FROM saml_username_templates"), "0");
        assert.equal(pg("SELECT count(*) FROM oauth_api_verifiers"), "0");
        assert.equal(pg("SELECT count(*) FROM oauth_api_delegations"), "0");
        assert.equal(pg("SELECT count(*) FROM oidc_grant_api_resources"), "0");
        assert.equal(pg("SELECT count(*) FROM application_withdrawals"), "0");
        assert.equal(pg("SELECT count(delegation_id) FROM oidc_grants"), "0");
        assert.equal(
          pg("SELECT count(*) FROM saml_service_providers WHERE authentication_policy IS NOT NULL"),
          "0",
        );
        assert.equal(
          pg(`SELECT EXISTS (
            SELECT 1 FROM oidc_grants g
            JOIN authentication_sessions s ON s.id=g.session_id
            JOIN member_auth_factor_bindings b ON b.id=g.binding_id
            WHERE b.member_id=g.member_id AND b.organization_id=g.organization_id
              AND b.authentication_factor_id=g.authentication_factor_id
              AND s.authentication_factor_id=g.authentication_factor_id
              AND resource_id(g.member_id,'mbr')=g.data->>'memberId')`),
          "t",
          "upgraded grants and sessions retain their original binding",
        );
        assert.equal(
          pg(`SELECT EXISTS (
            SELECT 1 FROM authentication_requests q JOIN oidc_grants g ON g.id=q.grant_id
            WHERE q.id=g.id AND q.consumed_at IS NOT NULL AND q.code_hash IS NOT NULL)`),
          "t",
          "upgrade links the original consumed OIDC request to its grant",
        );
        assert.deepEqual(snapshot(sourceSystemID), before);
        const reserved = new Set(manifest.flatMap((row) => [row.oldId, row.newId]));
        assert.deepEqual(new Set(pg("SELECT resource_id(id,'app') FROM application_ids").split(/\r?\n/)), reserved);
        assert.equal(
          pg(
            "SELECT resource_id(owner_organization_id,'org') FROM oidc_clients WHERE display_name='app_00jsckx0jw4bb31md670kvqht67'",
          ),
          sourceSystemID,
        );
        // Model elapsed time on this isolated fixture after checking the
        // complete checkpoint. The retired grants remain until the cutover.
        pg("UPDATE oidc_access_tokens SET expires_at=now()-interval '1 hour'; UPDATE password_attempt_windows SET expires_at=now()-interval '1 hour'");
        const reviewed = path.join(directory, "resource-ids.json");
        cli("database", "id-migration-plan", "create", "--directory", installation,
          "--output-file", reviewed);
        const data = readFileSync(reviewed);
        const { mappings } = JSON.parse(data);
        const mapped = (kind, id) => {
          const row = mappings.find((m) => m.kind === kind && m.id === id);
          assert.ok(row, `missing ${kind} mapping`);
          return row.targetUuid;
        };
        const cutover = [
          "database", "upgrade", "--directory", installation,
          "--backup-directory", path.join(directory, "schema52-backup"),
          "--maintenance-confirmed", "--manifest", reviewed,
          "--manifest-sha256", createHash("sha256").update(data).digest("hex"),
          "--quiet-since", new Date(Date.now() - 3600_000).toISOString(),
        ];
        const upgraded = JSON.parse(cli(...cutover));
        assert.equal(upgraded.upgraded, true);
        const release = JSON.parse(readFileSync(path.join(distribution, "release.json"), "utf8"));
        assert.equal(upgraded.currentVersion, release.schemaVersion);
        assert.equal(pg("SELECT count(*) FROM oidc_grants"), "0");
        assert.equal(pg("SELECT count(*) FROM authentication_sessions"), "0");
        const { organizationId: systemID } = JSON.parse(cli("setup", "identities"));
        assert.equal(systemID, mapped("organization", sourceSystemID));
        const clientID = mapped("application", sourceClientID);
        const oldOrg = organization.id, oldMember = member.id;
        const currentOrg = mapped("organization", oldOrg);
        const currentMember = mapped("member", oldMember);
        organization.id = currentOrg;
        member.id = currentMember;
        t.diagnostic(`Verified the schema 52 checkpoint and committed schema ${upgraded.currentVersion}`);
        cli(
          "client",
          "add",
          "--directory",
          installation,
          "--name",
          "owner-fixture",
          "--owner-organization",
          organization.id,
          "--redirect",
          `${spOrigin}/oidc-callback`,
        );
        assert.equal(
          pg(
            `SELECT owner_organization_id = login_organization_id
               AND resource_id(owner_organization_id,'org') = '${organization.id}'
               AND NOT registration ? 'organizationId'
             FROM oidc_clients WHERE display_name='owner-fixture'`,
          ),
          "t",
        );
        assert.equal(
          Number(pg("SELECT count(*) FROM organization_login_slugs")),
          1,
        );
        assert.equal(JSON.parse(cli(...cutover)).upgraded, false);
        assert.equal(
          Number(pg("SELECT count(*) FROM database_upgrades")),
          previousUpgrades + upgraded.currentVersion - sourceSchemaVersion,
        );
        cli("database", "backup-check", "--backup-directory", recovery);
        assert.throws(() => command(oldExecutable, ["database", "check"], env));
        pg(
          `INSERT INTO organization_login_slugs(organization_id,slug) VALUES (resource_uuid('${organization.id}','org'),'example-team')`,
        );
        await startProvider();
        const manager = JSON.parse(
          cli(
            "member",
            "create",
            "--organization",
            systemID,
            "--name",
            "Cutover administrator",
          ),
        );
        const username = "cutover-admin";
        const adminPassword = cli(
          "member",
          "set-password",
          "--organization",
          systemID,
          "--member",
          manager.id,
          "--username",
          username,
        );
        cli(
          "administrator",
          "grant",
          "--organization",
          systemID,
          "--member",
          manager.id,
        );
        const callback = spOrigin + "/management-callback";
        const registration = JSON.parse(
          cli(
            "client",
            "add",
            "--directory",
            installation,
            "--name",
            "Cutover management",
            "--system",
            "--management-access",
            "--redirect",
            callback,
          ),
        );
        namedToken = await managementToken(
          client(tls.cert),
          issuer,
          registration,
          callback,
          { organization: systemID, member: manager.id, username, password: adminPassword },
        );
        const currentReceipt = {
          ...legacyReceipt,
          organizationId: mapped("organization", legacyReceipt.organizationId),
          memberId: mapped("member", legacyReceipt.memberId),
          authenticationFactorId: mapped("authenticationFactor", factorID),
        };
        assert.deepEqual(
          await management(`/v1/organizations/${currentReceipt.organizationId}/enrollment`),
          currentReceipt,
        );
        const newBody = {
          idempotencyKey: randomUUID(),
          displayName: "Keyed enrollment",
          authenticationFactorId: currentReceipt.authenticationFactorId,
        };
        const accepted = await management(enrollmentRoute, newBody);
        assert.deepEqual(await management(enrollmentRoute, newBody), accepted);
        assert.notEqual(accepted.memberId, currentReceipt.memberId);
        assert.notEqual(accepted.organizationId, currentReceipt.organizationId);
        const alias = await browser(`${issuer}/login/example-team`);
        assert.equal(alias.status, 303);
        assert.equal(alias.headers.location, `/login/${organization.id}`);
        const newAuth = {
          Authorization: `Basic ${Buffer.from(`${clientID}:${oidcSecret}`).toString("base64")}`,
        };
        const refresh = (value, headers) =>
          browser(
            discovery.token_endpoint,
            { grant_type: "refresh_token", refresh_token: value },
            headers,
          );
        const exchange = (value, headers) =>
          browser(
            discovery.token_endpoint,
            {
              grant_type: "authorization_code",
              code: value,
              redirect_uri: `${spOrigin}/oidc-callback`,
              code_verifier: verifier,
            },
            headers,
          );
        assert.equal(
          (await refresh(tokens.refresh_token, authHeader)).status,
          401,
        );
        assert.equal(
          (await refresh(tokens.refresh_token, newAuth)).status,
          401,
        );
        assert.equal((await exchange(pendingCode, newAuth)).status, 400);
        const ownerPath = `/v1/organizations/${systemID}/oidc-applications/${clientID}`;
        await withManagement(async (request) => {
          const policy = await request(ownerPath + "/audience");
          assert.equal(policy.audience, "ownerOnly");
          const reviewed = await request(
            ownerPath + "/audience",
            { audience: "enrollable", expectedRevision: policy.revision },
            "PUT",
          );
          await request(
            ownerPath + "/status",
            { enabled: true, expectedRevision: reviewed.revision },
            "PUT",
          );
          await request(
            `/v1/organizations/${organization.id}/oidc-applications/${clientID}/enablement`,
            { enabled: true },
            "PUT",
          );
        });
        assert.equal((await exchange(pendingCode, newAuth)).status, 400);
        assert.equal(
          (await refresh(tokens.refresh_token, newAuth)).status,
          400,
        );
        // The old browser session is gone. Complete the real password and
        // consent forms with the reviewed replacements.
        const freshTokens = await signInTokens(
          browser, issuer,
          { client_id: clientID, client_secret: oidcSecret },
          spOrigin + "/oidc-callback",
          { organization: organization.id, member: member.id, username: "saml-fixture", password },
          { scope: "openid profile offline_access", memberid_organization: organization.id },
        );
        const renewed = await refresh(freshTokens.refresh_token, newAuth);
        assert.equal(renewed.status, 200);
        const freshClaims = JSON.parse(
          Buffer.from(
            JSON.parse(renewed.body).id_token.split(".")[1],
            "base64url",
          ),
        );
        assert.equal(freshClaims.sub, mapped("member", claims.sub));
        assert.notEqual(freshClaims.sub, claims.sub);
        assert.equal(freshClaims.iss, claims.iss);
        t.diagnostic(
          "cutover rejected old credentials and returned the reviewed subject on a fresh grant",
        );
        const upgradedSP = JSON.parse(
          cli("saml", "sp", "list", "--directory", installation),
        ).find((sp) => sp.entityId === initialSP.entityId);
        assert.equal(upgradedSP.allowMissingUsername, false);
        await assert.rejects(responseForm(), /SAML issuance/);
        upgradedSP.usernameTemplates = { [organization.id]: "{username}" };
        writeFileSync(spFile, JSON.stringify(upgradedSP));
        cli("saml", "sp", "apply", "--directory", installation, "--file", spFile);
        assert.equal((await browser(acs, await responseForm())).status, 303);
        assert.equal(
          JSON.parse((await browser(`${spOrigin}/session`)).body).nameID,
          originalNameID,
        );
        await stopProvider();
        // Rehearse a failed deployment: restore the pre-upgrade set to a new DB
        // and directory; retain the upgraded database without reverse migration.
        command("createdb", ["recovered26"], env);
        command("pg_restore", ["--dbname", "recovered26", "--no-owner", "--no-acl",
          "--exit-on-error", "--single-transaction", path.join(recovery, "database.dump")], env);
        command("psql", ["--dbname", "recovered26", "--set", "ON_ERROR_STOP=1",
          "--file", path.join(root, "docs", "recovery-sessions.sql")], env);
        installation = path.join(directory, "recovered26-installation");
        cpSync(path.join(recovery, "installation"), installation, {
          recursive: true,
          errorOnExist: true,
          force: false,
        });
        const oldURL = env.MEMBERID_DATABASE_URL;
        env.MEMBERID_DATABASE_URL = oldURL.replace(
          "/postgres?",
          "/recovered26?",
        );
        executable = oldExecutable;
        organization.id = oldOrg;
        member.id = oldMember;
        cli("database", "check");
        assert.deepEqual(await management(receiptRoute), legacyReceipt);
        assert.deepEqual(
          await management(enrollmentRoute, legacyBody),
          legacyReceipt,
        );
        await startProvider();
        t.diagnostic("upgrade rehearsal: recovered source schema started");
        assert.equal(
          (
            await browser(
              discovery.token_endpoint,
              {
                grant_type: "refresh_token",
                refresh_token: tokens.refresh_token,
              },
              authHeader,
            )
          ).status,
          400,
        );
        assert.equal((await browser(acs, await responseForm())).status, 303);
        assert.equal(
          JSON.parse((await browser(`${spOrigin}/session`)).body).nameID,
          originalNameID,
        );
        await stopProvider();
        // Return to the preserved upgraded installation for remaining checks.
        installation = path.join(directory, "installation");
        env.MEMBERID_DATABASE_URL = oldURL;
        executable = upgradedExecutable;
        organization.id = currentOrg;
        member.id = currentMember;
        await startProvider();
      },
    );
    await t.test(
      "one shared SP admits enabled organizations independently",
      async () => {
        const sharedSP = JSON.parse(
          cli("saml", "sp", "list", "--directory", installation),
        ).find((sp) => sp.entityId === initialSP.entityId);
        assert.ok(sharedSP);
        const inspect = () =>
          JSON.parse(
            cli(
              "saml",
              "sp",
              "inspect",
              "--directory",
              installation,
              "--id",
              sharedSP.id,
            ),
          );
        function configure(changes) {
          writeFileSync(spFile, JSON.stringify({ ...inspect(), ...changes }));
          cli(
            "saml",
            "sp",
            "apply",
            "--directory",
            installation,
            "--file",
            spFile,
          );
        }
        function organizationLogin(label, loginName) {
          const org = JSON.parse(
            cli("organization", "create", "--name", label),
          );
          if (loginName)
            pg(
              `INSERT INTO organization_login_slugs(organization_id,slug) VALUES (resource_uuid('${org.id}','org'),'${loginName}')`,
            );
          const actor = JSON.parse(
            cli("member", "create", "--organization", org.id, "--name", label),
          );
          const credential = cli(
            "member",
            "set-password",
            "--organization",
            org.id,
            "--member",
            actor.id,
            "--username",
            "shared-member",
          );
          const use = (enabled) =>
            cli(
              "saml",
              "sp",
              enabled ? "enable-use" : "withdraw-use",
              "--directory",
              installation,
              "--id",
              sharedSP.id,
              "--organization",
              org.id,
            );
          async function signIn(beforeConsent, scoped = false, expectedUsername) {
            const agent = client(tls.cert);
            const form = await responseForm({
              agent,
              loginOrganization: scoped ? org.id : (loginName ?? org.id),
              scoped,
              memberId: actor.id,
              username: "shared-member",
              credential,
              beforeConsent,
            });
            assert.equal((await agent(acs, form)).status, 303);
            const profile = JSON.parse(
              (await agent(`${spOrigin}/session`)).body,
            );
            assert.equal(profile.organizationId, org.id);
            assert.equal(profile.username, expectedUsername);
            return profile.nameID;
          }
          const nameID = (action) =>
            JSON.parse(
              cli(
                "saml", "nameid", action, "--directory", installation,
                "--organization", org.id, "--sp", sharedSP.id, "--member", actor.id,
              ),
            );
          return { id: org.id, use, signIn, nameID };
        }
        const b = organizationLogin("Subscriber B", "subscriber-b"),
          c = organizationLogin("Subscriber C");
        configure({ enrollmentMode: "open" });
        b.use(true);
        c.use(true);
        assert.throws(() => b.nameID("inspect"));
        const reserved = b.nameID("allocate");
        assert.equal(reserved.ownerOrganizationId, sharedSP.organizationId);
        assert.equal(reserved.organizationId, b.id);
        assert.equal(reserved.createdBy, "installation-operator");
        assert.deepEqual(b.nameID("allocate"), reserved);
        const subjectB = reserved.value;
        assert.equal(inspect().allowMissingUsername, false);
        const inventory = readFileSync(
          path.join(distribution, "docs", "saml-username-preflight.sql"),
          "utf8",
        );
        const blocked = pg(inventory);
        for (const org of [b, c]) {
          assert.ok(blocked.includes(`${sharedSP.id}|${org.id}||missing template`));
        }
        await assert.rejects(b.signIn(), /SAML issuance/);
        await assert.rejects(c.signIn(), /SAML issuance/);
        assert.throws(() => c.nameID("inspect"));
        const both = { [b.id]: "{username}", [c.id]: "partner-{username}" };
        configure({ usernameTemplates: both });
        const repaired = pg(inventory);
        for (const org of [b, c]) {
          assert.ok(!repaired.includes(`${sharedSP.id}|${org.id}|`));
        }
        consumer = createConsumer({ ...consumerOptions, allowCreate: false });
        try {
          assert.equal(await b.signIn(undefined, false, "shared-member"), subjectB);
        } finally {
          consumer = createConsumer(consumerOptions);
        }
        const subjectC = await c.signIn(undefined, false, "partner-shared-member");
        assert.equal(c.nameID("inspect").value, subjectC);
        assert.equal(c.nameID("inspect").createdBy, "protocol");
        assert.notEqual(subjectB, subjectC);
        configure({ usernameTemplates: { ...both, [c.id]: "{username}" } });
        assert.equal(await c.signIn(undefined, false, "shared-member"), subjectC);
        b.use(false);
        assert.deepEqual(b.nameID("inspect"), reserved);
        assert.throws(() => b.nameID("allocate"));
        b.use(true);
        assert.deepEqual(b.nameID("allocate"), reserved);
        await assert.rejects(b.signIn(), /SAML issuance/);
        configure({ allowMissingUsername: true });
        assert.equal(await b.signIn(), subjectB);
        configure({ usernameTemplates: { [b.id]: "{username}" } });
        const select = (...ids) =>
          configure({ enrollmentMode: "selected", approvedOrganizationIds: ids });
        select(b.id, c.id);
        // An unrelated revocation must not invalidate C's pending consent.
        assert.equal(await c.signIn(() => select(c.id)), subjectC);
        assert.throws(() => b.use(true));
        await assert.rejects(b.signIn(), /consumer organization selected/);
        assert.equal(inspect().usernameTemplates, undefined);
        select(b.id, c.id);
        await assert.rejects(b.signIn(), /consumer organization selected/);
        b.use(true);
        await assert.rejects(
          b.signIn(() => {
            select(c.id);
            select(b.id, c.id);
            b.use(true);
          }),
          /SAML issuance/,
        );
        assert.equal(await b.signIn(), subjectB);
        configure({ enrollmentMode: "open", approvedOrganizationIds: [] });
        assert.equal(await c.signIn(), subjectC);
        const metadataURL = `${issuer}/saml/organizations/${b.id}/metadata`;
        const metadata = await browser(metadataURL);
        assert.equal(metadata.status, 200);
        const descriptor = parse(metadata.body).documentElement;
        assert.equal(
          descriptor.getAttribute("entityID"),
          consumerOptions.idpIssuer,
        );
        const destination = descriptor
          .getElementsByTagNameNS(
            "urn:oasis:names:tc:SAML:2.0:metadata",
            "SingleSignOnService",
          )[0]
          .getAttribute("Location");
        assert.equal(destination, `${issuer}/saml/organizations/${b.id}/sso`);
        consumer = createConsumer({
          ...consumerOptions,
          entryPoint: destination,
        });
        try {
          assert.equal(await b.signIn(undefined, true), subjectB);
          await assert.rejects(
            b.signIn(() => b.use(false), true),
            /SAML issuance/,
          );
          await assert.rejects(
            b.signIn(undefined, true),
            /signed Node-SAML request admission/,
          );
          b.use(true);
        } finally {
          consumer = createConsumer(consumerOptions);
        }
        await assert.rejects(
          b.signIn(() => {
            b.use(false);
            b.use(true);
          }),
          /SAML issuance/,
        );
        b.use(false);
        await assert.rejects(b.signIn(), /consumer organization selected/);
        assert.equal(await c.signIn(), subjectC);
        configure({ enrollmentMode: "ownerOnly" });
        assert.throws(() => b.use(true));
        configure({ enrollmentMode: "open" });
        await assert.rejects(c.signIn(), /consumer organization selected/);
        c.use(true);
        assert.equal(await c.signIn(), subjectC);
        configure({ enabled: false });
        await assert.rejects(c.signIn(), /signed Node-SAML request admission/);
        configure({
          enabled: true,
          enrollmentMode: "ownerOnly",
          allowMissingUsername: false,
          usernameTemplates: { [organization.id]: "{username}" },
        });
      },
    );
    await t.test(
      "signing rollover, rollback and consistent backup restore preserve the SP account",
      async () => {
        const old = JSON.parse(
          cli("saml", "signing", "inspect", "--directory", installation),
        );
        assert.equal(old.status, "expiring");
        const jwks = JSON.parse(
          (await browser(`${issuer}/.well-known/jwks.json`)).body,
        );
        const login = async ({ agent = browser, ...options } = {}) => {
          assert.equal(
            (await agent(acs, await responseForm({ agent, ...options })))
              .status,
            303,
          );
          const session = await agent(`${spOrigin}/session`);
          assert.equal(session.status, 200);
          return JSON.parse(session.body).nameID;
        };
        const backedUpBrowser = client(tls.cert);
        const nameID = await login({ agent: backedUpBrowser });
        const callback = spOrigin + "/oidc-callback";
        const registration = JSON.parse(
          cli(
            "client",
            "add",
            "--directory",
            installation,
            "--name",
            "Recovery sign-in",
            "--owner-organization",
            organization.id,
            "--redirect",
            callback,
            "--refresh",
          ),
        );
        const discovery = JSON.parse(
          (await browser(issuer + "/.well-known/openid-configuration")).body,
        );
        const signIn = async () => {
          const agent = client(tls.cert);
          const tokens = await signInTokens(
            agent,
            issuer,
            registration,
            callback,
            {
              organization: organization.id,
              member: member.id,
              username: "saml-fixture",
              password,
            },
            { scope: "openid offline_access" },
          );
          const info = await agent(discovery.userinfo_endpoint, undefined, {
            Authorization: "Bearer " + tokens.access_token,
          });
          assert.equal(info.status, 200);
          assert.equal(JSON.parse(info.body).sub, member.id);
          assert.ok(tokens.refresh_token, "expected a refresh token");
          return tokens.refresh_token;
        };
        const originalToken = await signIn();
        const refresh = () =>
          browser(
            discovery.token_endpoint,
            {
              grant_type: "refresh_token",
              refresh_token: originalToken,
            },
            {
              Authorization:
                "Basic " +
                Buffer.from(
                  registration.client_id + ":" + registration.client_secret,
                ).toString("base64"),
            },
          );
        const sourceSchema = pg("SELECT version FROM memberid_schema");

        // Quiesce the IdP and back up its database and protected files together.
        await stopProvider();
        const backup = path.join(directory, "protected-backup");
        cpSync(installation, backup, {
          recursive: true,
          errorOnExist: true,
          force: false,
        });
        const dump = path.join(directory, "saml-backup.dump");
        command("pg_dump", ["--format=custom", "--file", dump, "postgres"], env);
        await startProvider();

        // Consume the exact credential on the source only after the backup captured it.
        assert.equal(
          (await refresh()).status,
          200,
          "source accepts the backed-up credential",
        );
        const next = certificate("next-idp");
        writeFileSync(path.join(installation, "next-key.pem"), next.key, {
          mode: 0o600,
        });
        writeFileSync(path.join(installation, "next.pem"), next.cert, {
          mode: 0o600,
        });
        const signing = (operation, ...args) =>
          cli(
            "saml",
            "signing",
            operation,
            "--directory",
            installation,
            ...args,
          );
        const candidateFlags = [
          "--key-file",
          "next-key.pem",
          "--certificate-file",
          "next.pem",
        ];
        const candidate = JSON.parse(signing("inspect", ...candidateFlags));
        const publicCertificate = signing(
          "export-certificate",
          ...candidateFlags,
        );
        assert.equal(
          new X509Certificate(publicCertificate).fingerprint256
            .replaceAll(":", "")
            .toLowerCase(),
          candidate.sha256,
        );
        assert.ok(!publicCertificate.includes("PRIVATE"));
        const fingerprint = async () => {
          const response = await browser(`${issuer}/saml/metadata`);
          assert.equal(response.status, 200);
          const certs = parse(response.body).getElementsByTagNameNS(
            "http://www.w3.org/2000/09/xmldsig#",
            "X509Certificate",
          );
          assert.equal(
            certs.length,
            1,
            "metadata publishes only the running signer",
          );
          return createHash("sha256")
            .update(Buffer.from(certs[0].textContent, "base64"))
            .digest("hex");
        };
        assert.equal(await fingerprint(), old.sha256);
        const originalConfiguration = readFileSync(configFile);
        assert.throws(() =>
          signing(
            "activate",
            "--key-file",
            "saml-key.pem",
            "--certificate-file",
            "next.pem",
            "--expected-sha256",
            old.sha256,
            "--backup-file",
            "rejected.json",
          ),
        );
        assert.ok(
          readFileSync(configFile).equals(originalConfiguration),
          "invalid candidate preserves configuration",
        );

        // Trust both public certificates before changing the configured signer.
        consumer = createConsumer({
          ...consumerOptions,
          idpCert: [idpKeys.cert, publicCertificate],
        });
        const pendingOld = await responseForm();
        const activated = JSON.parse(
          signing(
            "activate",
            ...candidateFlags,
            "--expected-sha256",
            old.sha256,
            "--backup-file",
            "before-rotation.json",
          ),
        );
        assert.equal(activated.restartRequired, true);
        assert.equal(activated.sha256, candidate.sha256);
        assert.equal(
          await fingerprint(),
          old.sha256,
          "file activation does not silently reload the running process",
        );
        const restart = async () => {
          const started = performance.now();
          await stopProvider();
          await startProvider();
          const elapsed = Math.ceil(performance.now() - started);
          assert.ok(
            elapsed < 30_000,
            "restart outage exceeds the fixture bound",
          );
          t.diagnostic(`signing restart outage: ${elapsed} ms`);
        };
        await restart();
        assert.equal(await fingerprint(), candidate.sha256);
        assert.equal(
          (await browser(acs, pendingOld)).status,
          303,
          "overlap accepts the old in-flight response after restart",
        );
        assert.equal(await login(), nameID);
        assert.deepEqual(
          JSON.parse((await browser(`${issuer}/.well-known/jwks.json`)).body),
          jwks,
        );

        // Rehearse a missed SP trust update and recover using the retained signer.
        consumer = createConsumer(consumerOptions);
        assert.equal((await browser(acs, await responseForm())).status, 400);
        assert.match(lastFailure, /signature/i);
        assert.equal((await browser(`${spOrigin}/session`)).status, 401);
        signing(
          "activate",
          "--key-file",
          "saml-key.pem",
          "--certificate-file",
          "saml.pem",
          "--expected-sha256",
          candidate.sha256,
          "--backup-file",
          "before-rollback.json",
        );
        await restart();
        assert.equal(await fingerprint(), old.sha256);
        assert.equal(await login(), nameID);

        signing(
          "activate",
          ...candidateFlags,
          "--expected-sha256",
          old.sha256,
          "--backup-file",
          "before-second-rotation.json",
        );
        consumer = createConsumer({
          ...consumerOptions,
          idpCert: publicCertificate,
        });
        await restart();
        assert.equal(await login(), nameID);
        const retired = await responseForm();
        retired.SAMLResponse = alterAndSign(
          retired.SAMLResponse,
          () => {},
          idpKeys.key,
          idpKeys.cert,
        );
        assert.equal(
          (await browser(acs, retired)).status,
          400,
          "retired signing key is no longer trusted",
        );
        assert.match(lastFailure, /signature/i);

        // Restore into a new owned database and directory; never overwrite the
        // current database or discard the installation being recovered from.
        await stopProvider();
        command("createdb", ["restored"], env);
        command("pg_restore", ["--exit-on-error", "--dbname", "restored", dump], env);
        installation = path.join(directory, "restored-installation");
        cpSync(backup, installation, {
          recursive: true,
          errorOnExist: true,
          force: false,
        });
        env.MEMBERID_DATABASE_URL = cluster.url.replace("/postgres?", "/restored?");
        command("psql", ["-d", "restored", "-v", "ON_ERROR_STOP=1",
          "-f", path.join(distribution, "docs", "recovery-sessions.sql")], env);
        cli("database", "check");
        consumer = createConsumer(consumerOptions);
        await startProvider();
        const rejected = await refresh();
        assert.equal(rejected.status, 400);
        assert.equal(JSON.parse(rejected.body).error, "invalid_grant");
        await signIn();
        assert.equal(await fingerprint(), old.sha256);
        assert.equal(
          await login({ agent: backedUpBrowser, requirePassword: true }),
          nameID,
          "consistent restore preserves the established SP account",
        );
        t.diagnostic(
          `Recovered schema ${sourceSchema}: old refresh token rejected, old browser login required a password, fresh OIDC and SAML sign-ins retained their accounts`,
        );
        assert.deepEqual(
          JSON.parse((await browser(`${issuer}/.well-known/jwks.json`)).body),
          jwks,
        );
        assert.ok(
          !logs.includes("PRIVATE KEY") &&
            !logs.includes(next.key.trim()) &&
            !logs.includes(idpKeys.key.trim()),
          "signing private material absent from logs",
        );
      },
    );
    await t.test(
      "Member blocking stops pending issuance but preserves an existing SP session",
      async () => {
        const accepted = await responseForm();
        assert.equal((await browser(acs, accepted)).status, 303);
        const existing = await browser(`${spOrigin}/session`);
        assert.equal(existing.status, 200);

        // Start another IdP transaction using the authenticated browser, without
        // replacing its existing downstream application session.
        const start = await browser(
          await consumer.saml.getAuthorizeUrlAsync(
            "https://opaque.example.test/return",
          ),
        );
        assert.equal(start.status, 303);
        const page = await browser(new URL(start.headers.location, issuer));
        assert.equal(page.status, 200);
        assert.ok(
          page.body.includes(`value="${member.id}"`),
          "shared SSO offers the established Member",
        );
        cli(
          "member",
          "block",
          "--organization",
          organization.id,
          "--member",
          member.id,
        );
        const denied = await browser(`${issuer}/login`, {
          request: hidden(page.body, "request"),
          csrf: hidden(page.body, "csrf"),
          action: "continue",
          member: member.id,
          consent: "yes",
        });
        assert.equal(denied.status, 200);
        assert.ok(
          denied.body.includes("This account cannot currently sign in") &&
            denied.body.includes("Use another account") &&
            !denied.body.includes('value="continue"'),
          "the pending login must report the Member's ineligibility",
        );
        assert.ok(
          !denied.body.includes('name="SAMLResponse"'),
          "blocked Member must not receive an assertion",
        );
        const retained = await browser(`${spOrigin}/session`);
        assert.equal(retained.status, 200);
        assert.equal(
          JSON.parse(retained.body).nameID,
          JSON.parse(existing.body).nameID,
        );
      },
    );
    t.diagnostic(
      `Node-SAML 5.2.0; ${build.split("\n")[0]}; packaged binary SHA-256 ${digest}; HTTPS port ${new URL(issuer).port}`,
    );
  },
);
