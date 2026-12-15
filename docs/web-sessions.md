# Web session contract

Use the [administration console](console.md#sessions-requests-and-audit) as a
reference for a confidential web relying party (RP). Serve the UI and its
backend at one HTTPS origin. The issuer and resource APIs can have different
origins. The application can host the callback and session store itself
without a separate proxy service or access to MemberID storage.

## Session and token lifetimes

| State | Owner and purpose | Current MemberID limits |
| --- | --- | --- |
| Browser SSO | The issuer recognizes a browser sign-in and checks whether it can authenticate a Member for this client. | Seven-day browser lifetime. The console requests `max_age=14400`, so reuse at sign-in requires an eligible authentication at most four hours old. |
| Local session | The RP maps an opaque cookie to the signed-in Member and the RP's own session state. | The console allows four hours idle, capped at 24 hours from the original authentication. Only explicit foreground activity renews the idle time. |
| Client grant | The issuer records delegated access for a client, subject and approved scopes and resources. | By default, seven days from creation or last successful refresh, capped at 365 days from authentication. [Per-client limits](oidc.md#per-client-grant-limits) can shorten either window. Page views and introspection cannot extend it. |
| Resource access token | The intended API accepts a Bearer credential for a particular resource and permissions. | At most ten minutes. Issuance, use and rotation give no evidence of user presence. |

These are separate clocks. The four-hour sign-in check does not interrupt an
active local session at hour four. A valid cookie cannot extend an expired
grant. Ending a local session does not withdraw consent for offline access.
The [OIDC profile](oidc.md#lifetimes-revocation-and-logout) describes issuer
policy. Each RP must enforce its own local limits.

## Sign in through the public interfaces

1. Register a Member client with an exact HTTPS callback. Discover endpoints
   and signing keys from the configured issuer and verify the discovered
   issuer exactly. Use Authorization Code with `openid`, `max_age=14400` and
   [S256 PKCE](https://www.rfc-editor.org/rfc/rfc9700.html#section-2.1).
   For a [registered API](oidc.md#registered-api-identifiers), obtain the
   required approvals and request its exact `resource` and qualified scopes.
2. Generate fresh `state`, `nonce` and a PKCE verifier for each attempt. Bind them to
   the initiating browser and store a validated local page for the return.
   Send the verifier's S256 challenge, `state` and `nonce` to `/oauth/authorize`.
   At the callback, require the matching browser and state, consume the
   transaction once and reject malformed, expired or replayed responses.
   Exchange the code once at `/oauth/token` with `client_secret_basic`, the
   original redirect URI and verifier. Keep credentials and callback queries
   out of logs.
3. Use a maintained library for [ID Token validation](https://openid.net/specs/openid-connect-core-1_0.html#IDTokenValidation).
   Check the RS256 signature, exact issuer, client audience, authorized party,
   expiry, nonce and any access-token hash. Require a valid signed `auth_time`
   for the requested maximum age. Identify a Member by `(iss, sub)` and
   check `org_id` against the intended workspace. Never match on contact
   details. An ID Token authenticates the Member to this client only.
4. Rotate the local session identifier and CSRF value on successful login or
   identity change. Bind server-side state to the issuer, client, Member,
   organization, original authentication time and deadlines. Keep any tokens
   server-side. Retain the verified `sid` for back-channel logout when enabled.
   Redirect to a clean local page and check access there before showing data.

The console's login cookie and pending transaction last **12 minutes** from
login start. This allows for the issuer's **10-minute** interaction plus
redirects. A code expires at the earlier of the interaction deadline and
**one minute** from issue. Neither a **five-minute** ID Token lifetime nor a
five-minute recent-authentication rule sets the callback deadline.

## Protect a request

**Browser to backend.** Use a random opaque `__Host-` cookie with `Secure`,
`HttpOnly`, `SameSite=Lax`, `Path=/` and no `Domain`. Require the exact
configured Origin and a session-bound CSRF header for mutations, including
logout and explicit activity updates. Reject missing or mismatched values.
Keep protected responses out of caches. The console requests `openid profile`
without a Refresh Token. Its [management service](authorization-boundaries.md#when-management-authorization-is-checked)
checks current eligibility, grant, source sign-in and management authority at
the operation boundary. It can do so after the original access token expires.
MemberID management roles stay private. Each application checks its own
business permissions for the actual target on every operation.

**Direct API call.** A backend calling a registered API sends
`Authorization: Bearer <access-token>` for that API. Reject browser cookies
and ID Tokens as API credentials. Check the trusted
issuer, API audience, lifetime, client, Member, organization and exact scopes.
For current authorization, use [online introspection](oidc.md#resource-server-introspection)
on every protected request. The issuing client can check its own access
tokens. A separate API uses its scoped verifier credentials. Require a fresh
positive result and local permission. [Offline JWT verification](oidc.md#resource-server-checks)
checks type, signature and claims but may accept a revoked token until expiry.
Never use it as a fallback for an unavailable online check.

**Renewal during use.** Register a confidential Member web client with
`sessionRefresh=true` and omit `offline_access`. When foreground work needs
a new access token, check the local session and use
[`grant_type=refresh_token`](oidc.md#standard-refresh) at `/oauth/token`.
The issuer caps this grant at the original sign-in's expiry. The RP enforces
user activity and revokes the grant on local sign-out. Serialize rotation
per grant across tabs and replicas and save the replacement on the backend.
Start a new authorization when renewal is unavailable or its outcome is
unknown. Never replay the old token. Approved offline access remains a
separate policy.

## Local session rules

The following are acceptance requirements for RPs. See the [console's local
session handling](console.md#sessions-requests-and-audit) for an example of
activity reporting and recovery. Each RP supplies its own browser backend.

- Use server time. Set the initial activity time at local sign-in and the
  absolute deadline at the original `auth_time` plus 24 hours. Before serving
  a request, require `now < min(last activity + 4 hours, absolute deadline)`.
  Check and update atomically across replicas. No late request, restart,
  token rotation or identity switch can revive a session or move its cap.
- Count deliberate foreground work such as following a link, editing a form
  or choosing **Continue** in an accessible expiry warning. Record the
  activity on the server while the session is live. A visible tab, focus,
  session probe, timer, poll or token request alone never counts. After
  sleep, recheck before displaying protected data or accepting input.
- Tabs sharing a cookie share one deadline. Reconcile on return to a tab.
  Discard stale responses, forms and privileged views after logout or a
  change of identity. Never submit an old form as the new Member. After
  expiry, offer login with a safe local return page. Never replay a mutation.
- Local sign-out deletes the selected session and clears its cookie. Allow
  sign-out after permission loss. Use [issuer logout](oidc.md#lifetimes-revocation-and-logout)
  separately to end the selected sign-in and its grants. Invalidate matching
  local sessions on verified [back-channel logout](oidc.md#back-channel-logout).
  Delivery is best effort. Individual grant revocation, eligibility changes
  and passive expiry do not send that notification.
- On loss of permission, deny the operation. On confirmed revocation, stop
  using the affected credentials and invalidate dependent access. A timeout
  or verifier error leaves authorization unknown. Withhold protected data
  and writes, allow a safe retry and keep the original deadlines.
- For a sensitive action, check recent authentication at the operation.
  The console's [account-link entry](console.md#member-binding-details-and-self-service-entry)
  requests fresh login and checks the same Member and an authentication age
  under five minutes. [Sensitive administration changes](console.md#recent-authentication-for-sensitive-changes)
  also require authentication less than five minutes old. Bind any
  reauthentication to the initiating session, identity and target. Request
  `prompt=login` when fresh proof is needed, verify signed `auth_time`, then
  require confirmation and recheck permission.
  A registered API cannot infer freshness from `iat` or the current verifier
  response. It needs trusted authentication-time evidence before allowing
  an operation that requires it.

## Acceptance matrix

Run each row independently with synthetic identities, controlled time and
two tabs sharing a session. Use a second browser as an isolation check.
Assume authentication and local sign-in at 08:00 unless specified. For API
checks use an otherwise valid token at the time of each event. The matrix
specifies expected outcomes.

| Scenario | Timeline | Expected result |
| --- | --- | --- |
| Login window | Start the RP and issuer clocks at 08:00. Complete login at 08:06 and redeem immediately. In a separate run, issue a code at 08:09:40. | The first login can succeed. The second code expires by 08:10. At 08:12 even a matching pending login is expired. |
| SSO reuse | Start local login at 11:00 with the 08:00 authentication. Try another login at 12:01. | Reuse is eligible at 11:00. Initial idle expiry is 15:00, absolute expiry 08:00 next day. At 12:01 a new login requires fresh authentication. |
| Unattended tabs | Poll every minute through 11:59, then wake a tab at 12:00. | Deny at 12:00. Polling, sleep and a still-present cookie cannot extend the session. |
| Shared activity | Tab A confirms Continue at 11:59. Tab B checks at 12:01. | Both share the new idle deadline of 15:59. The check leaves it unchanged. |
| Absolute expiry | Switch Member at 09:00. Stay active at intervals under four hours through 07:59 next day. | Reject at 08:00 next day, even with a just-rotated token. Reject the old tab's CSRF value after the switch. |
| Restart | Restart the issuer and RP at 10:00 with keys, configuration, session state and cookies preserved. | An observation at 10:01 succeeds. With no activity, expiry remains 12:00. Missing state requires sign-in. |
| Token expiry | Present an API token at its 08:10 expiry. | Reject it. Obtain a valid token before calling again. The local session can remain live. |
| Local logout | Sign out in tab A at 09:00. Resume B with a pending edit. | Both lose this session. Discard the edit. The other browser and eligible issuer SSO remain usable. |
| Issuer logout | End this sign-in at 09:00. Delay or duplicate its logout notice. | The next online check denies affected access. End only matching sessions on delivery. Preserve other sign-ins. |
| Revocation | At 09:00 revoke a grant or remove a local permission while a form is open. | Deny the next affected operation without waiting for a notification. No write occurs. |
| Outage | At 09:00 the required verifier times out. Retry a read at 09:01 after recovery. | No protected result during the outage. Resume only after fresh checks succeed. Never retry a write automatically. |
| Recent authentication | At 08:06 try an action requiring authentication within five minutes. The token was issued at 08:05 after authentication at 08:00. | Request reauthentication. Cancellation or a different Member leaves the target unchanged. With fresh matching proof, confirm and check permission again. |

The [console handler](../internal/console/http.go), [session store](../internal/consolestate/store.go)
and [provider interaction](../internal/browserauth/interaction.go) define the
reference timings. In the [console integration tests](../internal/oidcprovider/console_integration_test.go),
`TestConsoleLoginWindow` checks the delayed callback and login expiry,
`TestConsoleSessionDeadlines` checks passive reads, explicit activity, identity
switch and the absolute cap. `TestConsoleSessionActivityAfterLockWait` and
`TestConsoleSessionLookupRecovery` exercise concurrent expiry and temporary
failure. `TestConsoleInvalidatesExistingSession` checks expiry and loss of
authority. Run them with the
[isolated PostgreSQL procedure](../CONTRIBUTING.md#postgresql-integration-tests).
