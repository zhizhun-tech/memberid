# MemberID management CLI

The standalone `memberid` program works from a workstation with HTTPS access to
the issuer and management service. The Admin Portal can be absent. Keep
installation keys and database credentials on the protected installation host.

During the transition, [build the workstation binary](../CONTRIBUTING.md#setup)
in its own directory. The examples below use `memberid` from `dist/workstation/`.
The [older launcher](administration.md#remote-management-cli) in `dist/` still
has the `remote` prefix and local installation commands.

## Sign in

An operator [registers a public native client](operations.md#register-clients-by-stable-reference)
once and supplies the client ID and two trusted HTTPS origins. Check the
origins with the operator before entering them. A public registration needs
no shared secret and grants no administrator role.

```sh
memberid login --profile team --issuer https://id.example.test \
  --api https://management.example.test --client-id CLIENT_ID
memberid --profile team me
memberid --profile team identities
memberid --profile team request GET '/api/v1/organizations?limit=10'
```

Sign in with the intended Member in the system browser. Use `--manual`
with `login` to print the URL to standard error and open it on that same
workstation. Keep this URL private. The CLI starts an IPv4 loopback listener
at `http://127.0.0.1:{port}/memberid/callback` for one transaction. Only the
port varies, following [RFC 8252](https://www.rfc-editor.org/rfc/rfc8252.html#section-7.3).
It checks issuer discovery, requests `openid memberid.management` for
`ISSUER/management`, and uses Authorization Code with S256 PKCE, state and
nonce. It verifies the ID Token with the issuer's public keys and compares
the subject with [the administrator returned by the API](management-api.md#administrator-context-under-apiv1)
before saving a short-lived access token. No refresh token or password is stored.

Choose a separate profile name per installation and Member. Use 1–63 lowercase
ASCII letters, digits, hyphens or underscores, starting with a letter or digit.
There is no implicit current profile. `me` checks the current administrator
online. `identities` follows the eligible identities cursor and returns
`items`. A password sign-in returns an empty list. To use a different Member,
sign in explicitly under a different profile.

Profiles contain a **bearer credential**. Use only a trusted, private OS
account. On Unix, `memberid/sessions` under the user configuration directory
must be private (0700), with owner-only files (0600). On Windows, keep
`%LOCALAPPDATA%\memberid\sessions` private using the user profile ACL.
Do not sync, share, log or manually edit these files. Each profile pins its
issuer, API origin, client, Member, organization and expiry. Login never
overwrites an existing profile.

```sh
memberid --profile team logout
```

Logout deletes only the selected local profile, including after expiry. It
leaves browser sign-ins, other profiles and issued tokens alone. The public
client has no credential for the confidential revocation endpoint. If a
credential may have been copied, revoke the grant in **My sign-ins**.
See [token lifetimes and logout](oidc.md#lifetimes-revocation-and-logout).

## Command migration

Select `--profile team` instead of `--session FILE`. Sign in again when moving
from the older launcher. The standalone program never reads an old session.

| Old command after `memberid remote` | Standalone command after `memberid` | Management operation |
| --- | --- | --- |
| `login` or `login --fresh` | `login` or `login --fresh` with the same issuer, API and client ID | `getCurrentAdministrator` verifies access |
| `organization create --name NAME` | `organization create --name NAME` | `createOrganization` |
| `member create --organization ORG --name NAME` | `member create --organization ORG --name NAME` | `createMember` |
| `member block` or `member unblock` | Same verbs with `--organization ORG --member ID` | `updateMember` sets or clears the manual block |
| `administrator grant` or `administrator revoke` | Same verbs with `--organization ORG --member ID` | `setMemberAdministrator` |
| `request METHOD PATH` | `request METHOD /api/v1/…` using the [operation map](management-operation-map.md) | Any documented management method and path, subject to the same authority checks |
| Manual session file removal | `logout` | Removes local state only |

Use the [OpenAPI document](../internal/contracts/management.json) and
[API examples](management-api.md) to choose the exact method, path, query,
request fields and receipt key. Changing only a path prefix can change the
meaning of a request. Supply JSON on standard input for a mutation (32 KiB
maximum). Use `--no-body` for a bodyless mutation such as a provider check.
The server validates path values, query parameters, bodies and current
permissions. The SDK rejects foreign URLs, redirects and unregistered
method/path combinations. It cannot reach browser, SCIM or operator functions.

```sh
memberid --profile team member create --organization ORG --name "Example Member"
memberid --profile team request POST /api/v1/organization-enrollments < enrollment.json
memberid --profile team request GET "/api/v1/organizations/$ORG/members?limit=20"
```

## Results and review

Success exits with code 0. Single API operations return a JSON envelope on
standard output with `status`, the returned `requestId`, optional receipt
`location` and the unmodified JSON value under `result` when present. Protect
output from operations that issue passwords or credentials. Treat a receipt
as data. Read it through the documented API operation on the same origin.

Errors go to standard error as JSON, including HTTP `status`, `requestId`
and a typed `problem` when available. Manual login prints its sign-in
instructions separately. The CLI never repeats an operation automatically.

| Exit | Action |
| --- | --- |
| 1 | Check the profile, login or reported API failure. |
| 2 | Correct command syntax, IDs, method, path or JSON. Use `--help` on a command. |
| 3 | Sign in again. For `insufficient_user_authentication`, use `login --fresh` with the origins, client ID and a new profile. Check `me` and review the target and current state before resubmitting. |
| 4 | Stop. The authenticated Member lacks authority. Never retry under installation authority. |
| 5 | Review current state and revisions. For `administrator_impact_required`, inspect `problem.impact` and repeat the same change with `--confirm-impact DIGEST` only if you approve that exact impact. A changed impact needs new review. |
| 6 | A service was unavailable or the result is uncertain. Check the original receipt or current state before deciding whether to submit again. Retain the same idempotency key when the operation supports it. |

Bootstrap and recovery belong to [`memberid-operator`](operations.md).
Neither is available as a fallback in the workstation program.
