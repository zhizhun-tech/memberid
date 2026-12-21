# Run the web session example

[Field reports](../examples/web-session) serves a page, a browser backend and
a report API in one Go process. One synthetic Member can publish one report.
The application chooses that Member by issuer and subject within the configured
organization. MemberID management roles have no part in this decision.

## Prepare a disposable installation

Use the [native prerequisites and trusted development CA](local-development.md#first-time-setup).
Use a clean checkout and a new temporary instance with synthetic data. Run
from the repository root in a POSIX shell or Git Bash.

```sh
python3 dev/local.py start
```

Leave it running. In another terminal run `python3 dev/local.py list` and
locate **this checkout's temporary** directory (port 19001–19009). Use its
absolute path below. The helper issues a separate leaf under the development
CA. The RP only needs its own leaf, key and the public CA certificate.

```sh
export REPORTS_DIR='<temporary instance directory>/reports'
python3 -B - <<'PY'
import os
from pathlib import Path
from dev.tls import issue_leaf

out = Path(os.environ["REPORTS_DIR"])
instance = out.parent
assert (instance / "owner").read_text() == instance.name
assert "MEMBERID_LOCAL_HTTPS_PORT=19000" not in (instance / "instance.env").read_text()
host = "reports-dev-" + instance.name[:10] + ".memberid.localhost"
out.mkdir(mode=0o700)
issue_leaf(instance.parents[1] / "dev-ca", out, (host, "unused-" + host))
print("RP origin", "https://" + host + ":19493")
PY
```

Use a free loopback port if 19493 is busy. Keep the chosen RP origin identical
in all three places below, including its port and with no trailing slash.

## Register the application and API

Open the temporary admin URL. Sign in as `root@system` with the disposable
password from the file named at startup. Use **System organization** for all
three authorities. Record the organization ID and the root Member ID from
the organization and Member details. Using this account for the example is
a convenience for this empty installation only.

1. In **应用接入 → OIDC 应用**, add an organization-owned application
   `Quarterly reports` with login callback `<RP origin>/callback`. Select
   **允许申请离线访问** (`refresh`). Keep personal confirmation enabled. Save the client ID
   and one-time secret.
2. In **API 资源**, add `Reports` with resource URI `<RP origin>/reports`
   and permission `publish` described as `Publish sample reports`. Record
   the resource ID. The URI identifies the in-process API. There is no public
   Bearer endpoint on the browser origin.
3. In **API 授权** enter both IDs and [approve](management-api.md#api-access-decisions)
   `publish` as resource owner, client owner and consuming organization.
   For this isolated example choose **全部符合条件的成员** for `publish`.
   Leave **免个人确认（仅在线访问）** unchecked.
4. Open the resource and **令牌查询凭据**. [Issue a verifier](management-api.md#resource-verifiers)
   named `Reports` for the same organization. Put its **credential ID** (`credentialId`) in the example's `verifierId` field. Keep it and the one-time secret separately from
   the client credentials.

Create `config.json` in the private `$REPORTS_DIR` directory alongside
`server.pem`, `server-key.pem` and `ca.pem`. Restrict access to your account.
Replace the placeholders locally. Never print or commit the completed file.

```json
{
  "issuer": "<temporary auth origin>",
  "origin": "<RP origin>",
  "organizationId": "<organization ID>",
  "publisher": "<Member ID>",
  "clientId": "<application ID>",
  "clientSecret": "<application secret>",
  "resourceId": "<resource ID>",
  "verifierId": "<credential ID>",
  "verifierSecret": "<verifier secret>"
}
```

```sh
go test ./examples/web-session
go run ./examples/web-session "$REPORTS_DIR"
```

Open the printed `/report` URL in a private browser. Sign in with MemberID and
approve the listed API permission. The browser returns to `/report` with a
draft showing 42 sightings. Only the server sees OAuth tokens. Its
[code flow](../examples/web-session/issuer.go) requests `openid` and
`<resource ID>/publish` with the resource URI. The ID Token identifies both
the client and the requested resource in its audience. The access token
targets only the report API.

For a [staged rotation](management-api.md#rotating-introspection-credentials),
replace `verifierId` and `verifierSecret` together in the private configuration,
restart the example and exercise a protected request. Check the new credential's
last use before finishing the rotation. To roll back, restore the old pair and
restart before cancelling. Keep the application client credentials unchanged.

## Exercise the session contract

Use fresh sessions for independent rows of the [acceptance matrix](web-sessions.md#acceptance-matrix).
Restart the example to reset the published flag. Perform withdrawal last.

| Check | Expected observation |
| --- | --- |
| Open a second tab, switch back and select **Continue** | The tabs share one cookie. Only deliberate activity updates the four-hour idle deadline. |
| Leave the page alone across access-token expiry (at most one hour) | Data disappears. **Continue** rotates the Refresh Token once and verifies the replacement. The original authentication time still applies. |
| Choose **Publish report** five minutes after authentication | Sign in again and approve any new permissions. The report remains a draft until **Confirm publication**. Cancel leaves it unchanged. |
| Stop the issuer with `python3 dev/local.py stop` while the access token is valid. Reload, then restart with `python3 dev/local.py start` | Access is unavailable. **Retry check** restores the report after online verification without extending either deadline or repeating a write. |
| Sign out locally | Both tabs lose the RP session and the RP requests revocation of this grant. A separate browser and issuer sign-ins are unaffected. |
| Sign out through `/oauth/logout` | This example has no logout receiver. Its approved offline access survives ordinary sign-out. |
| Choose **End this sign-in** in **My sign-ins** | The next online check denies access. A separate sign-in by the same Member remains usable. |
| Withdraw the consumer approval in **API 授权** with a pending publication | Confirmation fails on the next check. Restoring approval requires a new authorization. |

The Go tests use a controlled clock, signed ID Tokens and an in-process HTTP
issuer fixture. They check the original 24-hour boundary after SSO reuse,
four hours without activity, concurrent tabs, callback and CSRF bindings,
rotation failure, permission loss and explicit confirmation. They run without
the development CA or PostgreSQL.

### Differences from the Admin Portal

- The Admin Portal checks management authority and its underlying grant internally.
  This RP uses the [public verifier](oidc.md#resource-server-introspection) on
  every protected operation. Only sensitive operations ask for
  `memberid_auth_time=true`. No response, a malformed response or a verifier
  error withholds data. An inactive token ends the dependent session.
- The example uses online checks for explicit revocation. It does not register a
  back-channel URL because MemberID disallows delivery to loopback. A page
  already displayed can remain visible until the next check. The next
  protected request always requires a new decision.
- The RP locks one in-memory store across verification, rotation and the local
  write. A lost refresh response ends the local session. Start a new login
  instead of retrying the old token. Explicit logout discards local access
  even if remote revocation fails. Use **My sign-ins** to revoke a remaining
  grant. Restarting the RP loses all local state and requires sign-in.
  A replicated deployment needs shared, protected storage and serialization
  per grant across processes.
- The only target is the fixed report. The callback replaces the session ID
  and CSRF value and retains the original absolute deadline. There is no
  in-session identity switch or management role lookup.

## Clean up

Stop the RP with Ctrl+C and close the private browser. Check the preview below
before confirming. The disposable installation includes the example directory,
credentials, keys, registration and data. Keep the shared development CA.

```sh
python3 dev/local.py stop
python3 dev/local.py clean
python3 dev/local.py clean --confirm
```
