# Multi-account acceptance

These checks cover [the multi-account journeys](https://github.com/zhizhun-tech/memberid/issues/839).
The product under test was [282e147](https://github.com/zhizhun-tech/memberid/commit/282e14727e710193ad6428646998c1885b894fa9),
built by [CI attempt 1](https://github.com/zhizhun-tech/memberid/actions/runs/51625537903/attempts/1).
The Linux image digest was
`sha256:27f15e61cb99be90260647b1e155979f9a85ea0ef6485d168e5d7a54488d20ca`.
[Full CI](https://github.com/zhizhun-tech/memberid/actions/runs/51627672159/attempts/1)
passed for this same commit and digest with the updated Firefox test from
[1ae97e4](https://github.com/zhizhun-tech/memberid/commit/1ae97e47df76f7f175eeed2a8bc4774893774f2c).
It covered Linux and Windows builds, race tests, native HTTPS, PostgreSQL
integration, recovery and Firefox. The checks used disposable installations
and synthetic Members on December 24–25, 2026. No release or shared
deployment was performed.

## Repeat the focused checks

Follow [Setup](../CONTRIBUTING.md#setup) and generate the client contracts.
Use the repository runtime versions and a shell with native PostgreSQL 18
tools. Leave external database and profiling settings unset. The integration
script creates and removes a test cluster. All 25 listed integration tests
passed locally.

```sh
go test -count=1 ./internal/managementcli/...
npm --prefix portal test
MEMBERID_TEST_SELECTION='{
  "internal/identity": [
    "TestSchema61BrowserInventoryUpgrade",
    "TestDatabaseUpgradeRecovery"
  ],
  "internal/operatorcli": [
    "TestPortalDatabaseLifecycle"
  ],
  "internal/oidcprovider": [
    "TestBrowserInventorySize",
    "TestBrowserInventoryTransition",
    "TestBrowserInventoryParallelLogins",
    "TestBrowserSignInKeepsEarlierDeadlines",
    "TestBrowserSignInChoices",
    "TestActiveBrowserMember",
    "TestAddingAnotherPersonalAccountKeepsSelection",
    "TestPersonalReauthenticationKeepsMember",
    "TestBrowserSharedMemberChoices",
    "TestAccountLinkPreservesMemberSessionAndOIDCSubject",
    "TestEndOneBrowserMember",
    "TestEndAllBrowserAccounts",
    "TestEndRepeatedBrowserMethod",
    "TestRevokeAllSignInsSharedBrowser",
    "TestAccountAccessAfterBrowserLogout",
    "TestDeclineBoundAuthorization",
    "TestDeclineSAMLReturnsToRegisteredApplication",
    "TestSAMLSharedIdentityAndAuthenticationTime",
    "TestPortalSavedAccounts",
    "TestPortalIdentitySwitch",
    "TestWorkstationManagement",
    "TestWorkstationDirectoryMigration"
  ]
}' sh scripts/test-integration.sh
```

### Browser accounts and persistence

| Check | Observed outcome |
| --- | --- |
| [Browser inventory](../internal/oidcprovider/browser_inventory_integration_test.go) | Signed in 13 different password accounts over HTTP and selected the thirteenth. The Cookie header value measured 212 bytes with 1 and 13 sign-ins. After seeding another 243 live sessions, the header was still 212 bytes. A 256-session read took 7.3 ms in the final local run. Timings vary by machine and load. |
| [Account selection](../internal/oidcprovider/browser_selection_integration_test.go) | Additional verification kept one row per Member with separate methods. A different account or an equal display name could not replace the selected Member during verification. Shared phone bindings retained distinct Members. Pending application choices stayed scoped to their own requests. |
| [Sign-out](account-linking.md) | Ended one method, one Member including repeated verifications, or all browser accounts. A shared phone did not restore the removed Member. A stale confirmation could not broaden its target. Checked another device and continued access separately from Member-wide revocation. |
| [Core upgrade](database-upgrades.md) | Populated schema 61 advanced to 62 with existing sessions, pending authentication requests and grants preserved. Upgrade did not infer new browser membership. Mixed old cookies and new references, interrupted transition, earlier deadlines and concurrent responses were exercised separately. |
| [Portal storage](portal-storage.md) | Populated BFF schema 1 advanced to 2 with a live session, pending login and rotation in progress. Two database connections competing to switch produced one winner. A stale callback or expired target could not displace the current account. Paired same-version recovery verified core 62 and BFF 2. |

The fixed-size reference moves the inventory to PostgreSQL. Issuing another
snapshot copies live entries. Neither that database work nor rendering the
account list is constant time.

## Reproduce the interactive journeys

The final native run used Windows amd64, Go 1.27.4, Node.js 26.13.1, npm 11.20.0,
PostgreSQL 18.7, PowerShell 7.6.9 and headless Edge 159.0.4402.72. Each
feature used a [temporary HTTPS instance](local-development.md#temporary-feature-deployments).
The issuer layout was also exercised without a portal. Use private browser
profiles and an isolated CLI configuration directory. Never reuse an
operator's account list or database. Create a synthetic organization and
a password-authenticated organization administrator through
[the portal](admin-portal.md), separate from the bootstrap administrator.
Use an additional eligible administrator for the role-removal case.

### Identity service

At desktop and 320 CSS pixels, follow the [account center](account-linking.md)
starting at `/login`. Use Tab, Enter and the visible back or cancel action.
The component runs covered these results.

- Qualified usernames and scoped organization entry both worked. Long
  names reflowed. The SMS input kept its value, focus and position through
  countdown and resend. A controlled clock checked the original ten-minute
  deadline after resending at minute nine.
- Search revealed account 13. Switching back, rejecting an old choice and
  adding an account were distinct actions. Checked the shared frame at
  640 CSS pixels with device scale 2 as well.
- Username setup and linking kept the target Member visible. Phone
  feedback masked the number. Cancellation, lost freshness and reopening
  the original task were checked. A method bound elsewhere stayed there.
- Approval, refusal, the application return, permissions, sign-in activity,
  scoped logout and recovery retained their corresponding Member and
  application context. A stale confirmation showed a way back. SAML POST
  worked with scripts enabled and with manual submission to a test ACS.

[Firefox 161.0](https://github.com/zhizhun-tech/memberid/actions/runs/51626992891/job/159576633560)
saved two qualified usernames, offered both entries, updated one password
and rejected the retired name after a rename. The
[first Full CI run](https://github.com/zhizhun-tech/memberid/actions/runs/51625922498)
looked for an obsolete combined label. The [corrected test](../scripts/firefox_passwords.py)
checks both IDs in their separate rows.

### Portal tabs

1. Sign in as the platform administrator. Use **添加账号** to authorize the
   organization administrator. Confirm the original administrator remains
   active and the header shows the home organization separately from the
   organization being managed.
2. Submit one organization creation. Start a second creation and leave a
   distinctive draft in the open dialog. Open a second tab on the same
   origin and use **切换账号**. Bring the first tab back to the foreground.
3. Switch back, check history, sign out and explicitly select the remaining
   administrator. Remove that role and return to the tab. Compare with an
   independent private browser context.

The accepted creation had one audit entry under the original administrator.
The second tab at 320 pixels and the background tab at desktop width
converged on the same account. The draft disappeared, with a message to
check the account and re-enter work. The other browser context kept its
original selection. Local sign-out had no fallback. Role loss removed the
workspace. Portal tests also rejected delayed replies and did not resubmit
a rejected write.

### Real terminal sessions

Use the installation settings from the temporary launcher and the
[management CLI](management-cli.md#terminal-sessions). In each of two
independent PowerShell terminals run the following once.

```powershell
$env:MEMBERID_SESSION = memberid session start
```

1. In A, use `login --alias one` with the temporary issuer, API and client ID
   for the platform administrator. Add `two` for the organization
   administrator with the same installation settings. Repeat the first
   login under an unused alias. `memberid accounts` listed two Members.
   The repeated login returned `one`. A separate import of a legacy
   profile containing a live synthetic authorization passed `memberid me`
   without another browser sign-in.
2. Switch A twice. Invoke `memberid accounts` in a child shell. B retained
   its own choice and a new third terminal started empty. The three-shell
   check also used independent synthetic local profiles.
3. Select `one` in both terminals. Leave the portal open and wait until the
   reported deadline. A live ten-minute authorization expired naturally.
   B's `memberid me` exited 3 and `accounts` still marked `one` active.
4. In A, run `memberid login --fresh` and authenticate as the wrong Member.
   Replacement failed. Repeat with the expected Member. Both terminals
   then reached the management API under the original Member. Tests also
   covered cancellation, stale callbacks, an independently switched
   terminal, permission denial and a write that lost its response.
5. Run `memberid logout one`. Both terminals lost their selection while
   `two` remained available. The portal still showed its own administrator.
   End the test sessions and remove only the temporary instance and its
   data using the [cleanup procedure](local-development.md#instance-lifecycle).

## Interoperability and scope

[GitLab CE 19.5.5-ce.0](https://github.com/zhizhun-tech/memberid/actions/runs/51625898507/attempts/1)
used the [unmodified OmniAuth client](gitlab.md) with the selected image.
The fixture checked the anonymous response, completed the OIDC callback
and verified the linked account using GitLab's authenticated
`/api/v4/user`. This was an automated HTTP session.

The [Linux job](https://github.com/zhizhun-tech/memberid/actions/runs/51625922498/job/159573137179)
passed all 19 [Node-SAML 5.2.0 checks](saml-interop.md), including the
parent test. The independent SP verified the signed response and assertion
through its own ACS. After the [historical ID cutover](database-upgrades.md)
from schema 26, old credentials failed and fresh OIDC and SAML sign-ins
retained the intended accounts. The separate 61 to 62 transition preserved
valid sign-ins. The packaged CLI without a portal and the packaged portal
both passed Chrome sign-in before and after local certificate renewal.

SMS delivery and DingTalk and Feishu responses used fixtures. No live
provider delivery, production traffic, staging acceptance or protocol
certification is claimed.
