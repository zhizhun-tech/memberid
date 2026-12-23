# Login timeouts

These settings govern an unfinished sign-in. They do not change [issued token
lifetimes](oidc.md#lifetimes-revocation-and-logout), existing sessions, account
linking requirements or the five-minute recent-authentication check.

| What starts the timer | Setting | Default | Range in minutes | Implementation |
| --- | --- | ---: | ---: | --- |
| Management CLI starts login, including manual mode | `cli` | 30 min | 1–60 | [Discovery](../internal/oidcprovider/http.go#L398-L401), [CLI deadline](../internal/managementcli/workstation/login.go#L111) |
| Identity accepts an OIDC request | `browser` | 30 min | 1–60 | [Request](../internal/oidcprovider/storage.go#L144), [entry validation](../internal/oidcprovider/oidc_login.go#L48-L76), [direct login](../internal/oidcprovider/direct_login.go#L58) |
| Identity creates an SMS challenge | `sms` | 10 min | 1–10 | [Challenge](../internal/identity/phone.go#L125), [SMS template and delivery](../internal/sms/aliyun.go#L68-L74) |
| MemberID starts a DingTalk or Feishu sign-in | `dingTalk`, `feishu` | 30 min each | 1–60 | [DingTalk](../internal/oidcprovider/dingtalk.go#L54), [Feishu](../internal/oidcprovider/feishu.go#L37), [callback check](../internal/oidcprovider/external_login_callback.go#L98-L102) |
| Admin Portal BFF starts login or an identity action | `loginTimeoutMinutes` in `portal.json` | 30 min | 1–60 | [BFF settings](../internal/portalbff/service.go#L60-L65), [cookie](../internal/portalbff/login.go#L27-L35), [transaction](../internal/portalbff/login.go#L115-L119), [store](../internal/portalstore/sessions.go#L91-L101) |
| Identity issues a single-use OAuth authorization code | `authorizationCode` | 10 min | 1–10 | [Code deadline](../internal/oidcprovider/storage.go#L241-L243) |

The earliest applicable deadline wins. For example, a CLI started at 09:00
closes its listener at 09:30 by default even if the browser first opens at
09:20. Choosing an organization, requesting another SMS or returning from a
provider does not restart the original OIDC timer. If the OIDC request starts
at 09:00 and Identity issues a code at 09:29, the client has at most one minute
to redeem it. The CLI or portal can time out even earlier during redirects.

## Configure one installation

Set the top-level [login timeout field](../internal/config/config.go#L23) in the Identity installation's
[`memberid.json`](../internal/config/config.go#L98-L107). The example shows the
[Identity defaults](../internal/config/login.go#L37-L57).

```json
{
  "loginTimeoutMinutes": {
    "cli": 30,
    "browser": 30,
    "sms": 10,
    "dingTalk": 30,
    "feishu": 30,
    "authorizationCode": 10
  }
}
```

In the separate [BFF directory](portal-bff.md), add a single top-level number
to [`portal.json`](../internal/portalbff/service.go#L49-L65). The same value
covers the Lax cookie and encrypted login row.

```json
{
  "loginTimeoutMinutes": 30
}
```

Use whole minutes. An omitted field or zero selects its default. Explicit
values such as a 60-minute wait or a five-minute code remain in effect after
an upgrade. Negative, fractional or [out-of-range values](../internal/config/login.go#L21-L35)
fail startup. Apply the same settings to all replicas of each service and
restart them. New requests use the new values.
Issued codes, sealed forms and stored transactions keep their recorded deadlines.
The [CLI](management-cli.md#sign-in) reads `memberid_cli_login_timeout_minutes`
from the configured issuer's HTTPS discovery document on each login. Older
issuers omit it, so the CLI [falls back to 30 minutes](../internal/managementcli/workstation/login.go#L53-L55)
while the issuer still enforces its own deadline. Older CLIs retain their
built-in timeout.

Upgrade all readers before adding the optional fields. Older binaries reject
unknown settings. Avoid running older cleanup workers alongside longer-lived
requests. They may discard completed request IDs or logout receipts too soon.
Current [request cleanup](../internal/oidcprovider/http.go#L499) and
[logout receipts](../internal/portalstore/sessions.go#L337) cover the maximum
one-hour window even if an operator later shortens the setting.

Direct organization sign-in uses `browser` separately for the entry form
and the transaction started by submitting credentials. A transaction keeps
its reservation at least until the signed form expires to prevent reuse.
SAML retains its own ten-minute request limit. External providers control
their QR codes, sessions and authorization codes. A longer MemberID wait
cannot prolong them. Other applications can impose shorter callback limits.

## Choose a timeout and recover

For delayed human responses, adjust the waiting windows first. Longer windows
keep more pending requests, browser cookies and loopback listeners alive.
Keep credentials short-lived. [RFC 6749 §4.1.2](https://www.rfc-editor.org/rfc/rfc6749.html#section-4.1.2)
recommends at most ten minutes for an authorization code.
[NIST SP 800-63B-4 §3.1.3](https://pages.nist.gov/800-63-4/sp800-63b.html#out-of-band)
limits out-of-band authentication to ten minutes. [SMS verification](phone-authentication.md)
retains single use, five failed attempts, replacement invalidation and the
60-second resend cooldown.

After expiry, [start a new sign-in](../internal/oidcprovider/callback_recovery.go#L50).
For a direct sign-in use the MemberID link. For an application, return to its
sign-in page. In the Admin Portal choose the sign-in button again. For the CLI,
rerun the original `memberid login` command and use only its new URL. A direct
MemberID account sign-in cannot reconnect an expired client transaction.
If only the provider attempt has expired, return to sign-in options in the
original browser and choose the provider again.
