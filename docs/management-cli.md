# MemberID management CLI

The standalone `memberid` program works from a workstation with HTTPS access to
the issuer and management service. The Admin Portal can be absent. Keep
installation keys and database credentials on the protected installation host.

Build the [workstation binary](../CONTRIBUTING.md#setup) from `cmd/memberid` or use the verified CLI component of a [distribution](distribution.md).

## Terminal sessions

The [multi-account acceptance record](multi-account-acceptance.md#real-terminal-sessions)
covers selection, expiry and reauthorization with two terminals.

Initialize each top-level terminal once. In PowerShell, run the following
command or add it to the startup profile for new interactive terminals.

```powershell
$env:MEMBERID_SESSION = memberid session start
```

For a POSIX shell or an independent script, initialize a fresh session
before selecting the account. Stop on failure in automation.

```sh
set -e
MEMBERID_SESSION=$(memberid session start)
export MEMBERID_SESSION
trap 'memberid session end' EXIT
memberid switch team
memberid me
```

`session start` prints a random reference with no credentials. Each
reference has its own private selection file. Children inherit the same
selection unless they initialize a new session. Give parallel scripts
separate references. Avoid setting a persistent machine or user default.
`session end` forgets this terminal's selection without signing out.
Unset the variable when done. An abandoned file contains only a local ID.

`accounts` marks the selected account and authorization with `active`.
`switch ALIAS` changes subsequent commands in this terminal. An already
started command keeps its original actor. There is no automatic fallback
when access expires or a command fails. Logout invalidates the selection
in every terminal using the removed account, even if the alias is reused.
A login initializes an empty terminal. Adding another account leaves the
selection in place. You can list or add accounts without a terminal session,
but management commands require a selected account.

## Sign in

An operator [registers a public native client](operations.md#register-clients-by-stable-reference)
once and supplies the client ID and two trusted HTTPS origins. Check the
origins with the operator before entering them. A public registration needs
no shared secret and grants no administrator role.

```sh
memberid login --alias team --issuer https://id.example.test \
  --api https://management.example.test --client-id CLIENT_ID
memberid switch team
memberid me
memberid identities
memberid request GET '/api/v1/organizations?limit=10'
```

Sign in with the intended Member in the system browser. The CLI waits
[30 minutes by default](login-timeouts.md), including time before opening the
browser. It [reads the timeout from issuer discovery](../internal/managementcli/workstation/login.go#L53-L71)
and [applies it from login start](../internal/managementcli/workstation/login.go#L102-L112).
If the command times out, run it again and open only the new URL. The
previous local callback listener has closed.

The loopback page only confirms receipt or denial of the browser response.
Check the original terminal for the final result. The CLI still needs to
exchange the code, verify the identity and save the session. Canceling the
sign-in leaves previously saved sessions alone.

Use `--manual` with `login` to print the URL to standard error and open it on that
same workstation. Keep this URL private. The CLI starts an IPv4 loopback listener
at `http://127.0.0.1:{port}/memberid/callback` for one transaction. Only the
port varies, following [RFC 8252](https://www.rfc-editor.org/rfc/rfc8252.html#section-7.3).
It checks issuer discovery, requests `openid memberid.management` for
`ISSUER/management`, and uses Authorization Code with S256 PKCE, state and
nonce. It verifies the ID Token with the issuer's public keys and compares
the subject with [the administrator returned by the API](management-api.md#administrator-context-under-apiv1)
before saving a short-lived access token. No refresh token or password is stored.

## Reauthorize an account

An expired account stays visible and selected. Use `memberid login` to
authorize the selected Member again. To update an inactive account, use
`memberid login --alias team`. Both use the saved issuer, management origin
and public client. Check the Member and organization in the browser.
A different Member, changed settings, cancellation or a late callback after
logout or replacement cannot overwrite the authorization. Terminals still
using this alias receive the new authorization on their next command.

For a fresh authentication challenge, use `memberid login --fresh`. Check
`memberid me`, the intended target and the previous result before manually
submitting a write. No command automatically replays submitted work.
If another terminal needs a different account it can switch immediately.
Selecting an expired account leaves the previous selection in place.
Automation should stop on exit 3 and arrange interactive sign-in. A
permission denial (exit 4) requires an administrator to check authority.

## Local accounts

Use a local alias of 1–63 lowercase ASCII letters, digits, hyphens or
underscores starting with a letter or digit. The CLI asks the issuer to
let you select an account. Signing in under a new name for an existing
issuer, Member, organization, API and client updates the existing
authorization. Use the alias returned in `alias`. An alias already in
use cannot be redirected to a different Member or installation.

```sh
memberid accounts
memberid logout team
memberid logout --all
```

`accounts` returns JSON `items` grouped by verified issuer and subject.
Each item includes the organization and its `authorizations` with alias,
API, client ID, expiry and local `expired` or `unexpired` status. There is
no fixed account limit. `me` checks the administrator online. `identities`
lists other eligible identities of the current sign-in, which can be empty
for password authentication.

The private account file contains **bearer credentials**. Keep it on a
trusted local filesystem. On Unix, keep `memberid/sessions` in the user
configuration directory private (0700) with owner-only files (0600).
Windows uses the user profile ACL on `%LOCALAPPDATA%\memberid\sessions`.
Do not share, sync, log or manually edit these files.

Stop older CLI versions before upgrading. On first access, the CLI imports
existing `profile-*.json` files, including expired sessions. It preserves
aliases, endpoint bindings and deadlines. Separate registrations or legacy
aliases for one Member remain addressable under that one account. Writers
take an OS file lock and replace `accounts.json` before removing imported
files. If interrupted, rerun the command. An unreadable or conflicting
profile stops import without overwriting the existing authorization.
Older CLI versions cannot read the new file.

`logout` uses the current selection. `logout ALIAS` removes all local authorizations for that issuer and Member,
including expired ones. `logout --all` clears this OS user's CLI accounts.
Browser sessions, other users and issued grants are unaffected. If a
credential may have been copied, revoke the grant in MemberID under
**Permissions**. See [token lifetimes and logout](oidc.md#lifetimes-revocation-and-logout).

## Command migration

The per-command `--profile` flag has been removed. Old commands fail
before contacting management. Use `login --alias team` to enroll a new
account. Existing profiles are imported automatically. Initialize a
[terminal session](#terminal-sessions), run `memberid switch team` once
and remove the flag from every business command. Check `memberid me`
before making changes. The older launcher's `--session FILE` format
predates workstation profiles and cannot be imported.

| Old command after `memberid remote` | Standalone command after `memberid` | Management operation |
| --- | --- | --- |
| `login` or `login --fresh` | `login` or `login --fresh` after selecting the account | `getCurrentAdministrator` verifies access |
| `organization create --name NAME` | `organization create --name NAME` | `createOrganization` |
| `member create --organization ORG --name NAME` | `member create --organization ORG --name NAME` | `createMember` |
| `member block` or `member unblock` | Same verbs with `--organization ORG --member ID` | `updateMember` sets or clears the manual block |
| `administrator grant` or `administrator revoke` | Same verbs with `--organization ORG --member ID` | `setMemberAdministrator` |
| `request METHOD PATH` | `request METHOD /api/v1/…` using the [operation map](management-operation-map.md) | Any documented management method and path, subject to the same authority checks |
| Manual session file removal | `logout` | Removes local state only |

Use the [OpenAPI document](../internal/contracts/management.json) and
[API examples](management-api.md) to choose the exact method, path, query,
request fields and receipt key. Changing only a path prefix can change the
meaning of a request. Supply JSON on standard input for a mutation. The limit
is 32 KiB, or 256 KiB for API Resource creation and editing (POST on the
collection or PATCH on the resource). Use `--no-body` for a bodyless mutation such as a provider check.
The server validates path values, query parameters, bodies and current
permissions. The SDK rejects foreign URLs, redirects and unregistered
method/path combinations. It cannot reach browser, SCIM or operator functions.

```sh
memberid member create --organization ORG --name "Example Member"
memberid request POST /api/v1/organization-enrollments < enrollment.json
memberid request GET "/api/v1/organizations/$ORG/members?limit=20"
```

## Directory grant review

The [operator preflight](database-upgrades.md#directory-grant-migration)
identifies historical rights requiring a decision. Keep the report on the
installation. Give each responsible administrator only the affected
organization and client IDs through a protected channel. They can also find
their pending decisions without the report. Sign in as an administrator with
a terminal session and check `me` before proceeding. No portal is needed.

```sh
memberid directory list --organization "$ORG" --status pendingReview
memberid directory inspect --organization "$ORG" --client "$CLIENT"
```

`list` returns one page under `result.items`. Pass `--after` the returned
`result.nextAfter` and keep the same filters. Use `--limit` (1–100, default
50), `--client`, `--status` (active, inactive or pendingReview) and
`--permission` (lookup, read, groupDirectoryRead or enrollmentRead). The
permission filter matches configured rights. Read includes lookup. For a
first grant, obtain the client ID from application inventory and inspect the
pair directly.

Check the organization, publisher and client IDs in `result`, the current
relationship, `signInPolicy` and `policyAllowsSignIn`. Compare `configured`
with `effective` and check `reason`, credential readiness and group selection.
For a migration, read each historical status and reason under `pending`.
The separate `review` field explains the effects of the available actions.
Use `result.revision` from that inspection as `$REV`. A preflight report
cannot authorize a decision.

### Resolve a historical decision

Choose **one** action listed in `pending.decisions`. Nothing is granted by
default. A disabled application permits only revocation.

| Decision | Effect |
| --- | --- |
| `revoke` | Discard the pending rights. Independent grants and login policy survive. |
| `enroll` | **Reveals this organization to the application owner.** The new enrollment blocks sign-in from its first instant. Supply `--sign-in-policy block`. |
| `grant` | Approve Member access on an existing enrollment. Leave the separately established sign-in policy alone. |

For `enroll` and `grant`, choose `--member-access lookup` to resolve known
Member IDs, or `--member-access read` to allow search and enumeration as
well. Neither choice restores a group selection or grants enrollment read.
These are alternatives for different reviewed states.

```sh
memberid directory resolve --organization "$ORG" --client "$CLIENT" \
  --revision "$REV" --decision revoke

memberid directory resolve --organization "$ORG" --client "$CLIENT" \
  --revision "$REV" --decision enroll --member-access lookup --sign-in-policy block

memberid directory resolve --organization "$ORG" --client "$CLIENT" \
  --revision "$REV" --decision grant --member-access read
```

### Replace current settings

Use `replace` for a pair without a pending decision. Specify the complete
set of applicable [directory rights](management-api.md#directory-grants-under-apiv1).
For example, restrict an enrolled consumer with a positive revision to
lookup only, with group reads off.

```sh
memberid directory replace --organization "$ORG" --client "$CLIENT" \
  --revision "$REV" --member-access lookup --group-read=false
```

Use `--member-access none` to remove Member access. Pass
`--enrollment-read=true` or `--enrollment-read=false` for owners only.
For a consumer at revision zero also pass `--activation-id` with the reviewed
`activationId`. Before enabling `--group-read=true`, review the selected
groups and pass `--group-selection-revision` with `groupSelectionRevision`.

Check the committed result and retain its request ID for audit. After a
conflict or authentication challenge, stop, sign in again if required and
**inspect again** before choosing a new action. Never substitute the latest
revision into an old command automatically. If a response was lost, check
the current grant, pending list and audit history first. A revoked pending
pair without a relationship may no longer be visible.

## Service administration

Sign in as a Member administrator. Use `memberid login --fresh` for sensitive changes
when required. The commands below use the same management API as the portal.
Generate a new UUIDv4 creation key per intended account and keep it for retries.

```sh
memberid service create --organization "$ORG" --name Importer --creation-key "$REQUEST"
memberid service inspect --organization "$ORG" --subject "$ACCOUNT"
O="/api/v1/organizations/$ORG"
memberid request GET "$O/service-accounts/$ACCOUNT"
memberid request GET "$O/service-accounts/$ACCOUNT/hosts/$APP"
memberid request PUT "$O/service-accounts/$ACCOUNT/hosts/$APP" < trust.json
memberid request GET "$O/service-grants/$CLIENT/$API"
memberid request PUT "$O/service-grants/$CLIENT/$API" < decision.json
memberid request GET "$O/service-grants/$ACCOUNT/$API"
memberid request PUT "$O/service-grants/$ACCOUNT/$API" < subject.json
memberid request GET "/api/v1/events?organizationId=$ORG"
```

Read each review from `result`. For [trust](management-api.md#service-access-and-hosting-trust)
submit `expectedReview` and `enabled`. For an Application acting on its own use
`$O/application-identities/$APP/service-access`. For [API grants](management-api.md#application-only-api-grants)
send one offered authority, the exact review and local scope names. Each participant
reviews its own organization. Use an empty array to withdraw a decision. Inspect
the Service Account or local Application Identity to verify the effective paths,
then compare the administrator and calling client in history.

For two independent installations, repeat [enrollment](management-api.md#installation-enrollment)
with different key pairs and request IDs. Use `request POST` with JSON on stdin
to prepare and activate at `$O/service-enrollments/$REQUEST`. Protect the
one-time challenge output. Inspect with GET after an uncertain response.
Never place private keys, challenges or proofs in command arguments or logs.

For [batch approval](management-api.md#batch-approval-for-enrolled-installations),
set `O` to the deciding organization's path. Use the same signed-in Member
for the preview, submission and receipt. Preserve `list.json` and its order
in `approval.json`. Add an `expectedReviews` object mapping only selected
client IDs to their `result.rows[].review` values. Retain the new UUIDv4
`BATCH` before submitting. Read the receipt after an uncertain response.

```sh
P="$O/service-grant-batches/$API"
memberid request POST "$P" < list.json
memberid request PUT "$P/$BATCH" < approval.json
memberid request GET "$P/$BATCH"
```

For [rotation](management-api.md#service-keys) use GET and POST on
`$O/service-accounts/$ACCOUNT/service-keys` for one installation or
`$O/oidc-applications/$APP/service-keys` for a shared Application. Review
fingerprints, overlap and the affected paths. For suspension or permanent
retirement, send `request PATCH` to the account with the current
`expectedRevision`, the activity review as `expectedImpact` and the selected
`status`. Refresh both reads after a conflict. See the [portal equivalents](admin-portal.md#service-administration).

### Continuing delegation

Review [policy responsibilities](management-api.md#continuing-delegation-policies)
and use a Member administrator account for each organization. The proposal
and each decision are separate operations.

```sh
memberid service continuing propose --organization "$CONSUMER" \
  --client "$HOST" --use host --binding "$BINDING" --resource "$API" \
  --permission read,write --presentation browser,backend --max-days 30
memberid service continuing list --organization "$ORG"
memberid service continuing approve --organization "$ORG" --policy "$POLICY" --revision "$REV"
memberid service continuing narrow --organization "$ORG" --policy "$POLICY" --revision "$REV" --permission read
memberid service continuing withdraw --organization "$ORG" --policy "$POLICY" --revision "$REV"
```

Read the current revision before each change. For direct use select
`--use application` or `--use account` and omit `--binding`. Members review
and withdraw their own grants in Application permissions.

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
| 1 | Check the account, login or reported API failure. |
| 2 | Correct command syntax, IDs, method, path or JSON. Use `--help` on a command. |
| 3 | Sign in again. For `insufficient_user_authentication`, use `memberid login --fresh` for the selected account. Check `me` and review the target and current state before resubmitting. |
| 4 | Stop. The authenticated Member lacks authority. Never retry under installation authority. |
| 5 | Review current state and revisions. For `administrator_impact_required`, inspect `problem.impact` and repeat the same change with `--confirm-impact DIGEST` only if you approve that exact impact. A changed impact needs new review. |
| 6 | A service was unavailable or the result is uncertain. Check the original receipt or current state before deciding whether to submit again. Retain the same idempotency key when the operation supports it. |

Bootstrap and recovery belong to [`memberid-operator`](operations.md).
Neither is available as a fallback in the workstation program.
