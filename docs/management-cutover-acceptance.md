# Management cutover acceptance

[Issue #628](https://github.com/zhizhun-tech/memberid/issues/628) verifies the
[operation map](management-operation-map.md), [client design](management-architecture-design.md)
and [SCIM scenarios](directory-access-design.md#acceptance-examples) before #629.
The legacy entry points were still present throughout this historical run. See the [cutover guide](management-cutover.md) for current commands. No shared installation
was upgraded. This record covers synthetic acceptance only.

## After the switch

Use a fresh output directory and unset external database selection.
The following commands exercise the current source, component manifest,
protected probe, removed route inventory and paired recovery.

```sh
sh scripts/check.sh
go test ./internal/managementapi ./internal/contracts
sh scripts/package.sh cutover dist/package
python3 -B packaging/components.py verify dist/package cutover
node dev/test_recovery.mjs dist/package
MEMBERID_TEST_SELECTION='{"internal/oidcprovider":["TestManagementClientParity","TestPortalDirectoryGrants","TestPortalDirectoryDecisions","TestSCIMUsers","TestSCIMGroups","TestSCIMEnrolledOrganizations","TestWorkstationDirectoryMigration"]}' sh scripts/test-integration.sh
```

`TestRetiredManagementRoutes` exercises the superseded paths both without
a bearer and with a test verifier. `TestManagementClientParity` compares
real authorized and denied calls. Use [the packaged upgrade test](database-upgrades.md)
for historical recovery and [native HTTPS](local-development.md) for a
fresh installation with or without the portal. The remaining sections
describe the original pre-switch run.

## Reproduction

The runtime under test was `99cba0b95da82ab3a04c1699fe9b7617be1c4ca2`,
packaged locally as `acceptance-99cba0b` on Windows amd64 with Go 1.27.4,
Node 26.13.1, npm 11.20.0, PostgreSQL 18.7 and Chrome 159.0.8154.107.
Use the checks in this change with a clean output path. Follow the
[native setup](local-development.md) and leave external database selection unset.

```sh
sh scripts/check.sh
go vet -tags=integration ./internal/oidcprovider
sh scripts/package.sh acceptance-99cba0b dist/acceptance-628
python3 -B packaging/components.py verify dist/acceptance-628 acceptance-99cba0b
node dev/test_recovery.mjs dist/acceptance-628
```

For the integration cases below use the repository's selected-test runner.
For example, the following verifies the three clients and the two portal
roles. Each named test must finish with a pass. Run the longer historical
database cases separately from browser and protocol tests.

```sh
MEMBERID_TEST_SELECTION='{"internal/oidcprovider":["TestManagementClientParity","TestPortalPlatform","TestPortalFederation","TestSCIMGroups"]}' sh scripts/test-integration.sh
```

## Management requests

`TestManagementOperationMap` accounts for 128 shared, 57 versioned, 11 web
and one probe registration. The [map](management-operation-map.md#registered-requests)
pairs the old methods with their replacements. For each of the 145 management
operation IDs below, [TestManagementClientBoundary](../internal/contracts/management_test.go)
checks that a browser cookie alone yields a 401 bearer challenge on the
actual handler. It also checks method, relative path and ID for 142 direct
BFF equivalents. The three context calls are mediated by `getSession`,
`listIdentities` and `switchIdentity`. The two [OpenAPI](api-contracts.md)
registrations are checked separately against the running route definitions.

Each row names a successful HTTPS scenario under
[internal/oidcprovider](../internal/oidcprovider) and representative additional
denials. Prefix short test names with `TestPortal`. The checks use a synthetic
browser session, the BFF, the generated SDK, a restricted management server
and PostgreSQL. Match public methods and path templates to the contract,
including the BFF's 200 response for a management create returning 201.
The context rows describe their downstream calls. These are HTTP tests.
[Browser evidence](#browser-and-installation-evidence) covers user journeys.

| Test | Successful management operations | Denied or failed path |
| --- | --- | --- |
| `BFF` | `getCurrentAdministrator` | session 401 after logout, 503 during outage |
| `IdentitySwitch` | `listEligibleIdentities`, `checkIdentitySwitch` | old session CSRF 403, conflicting completion 409 |
| `SensitiveReview` | `setMemberAdministrator` | stale authentication 401, wrong actor 403 |
| `Platform` | `createOrganization`, `getOrganization`, `updateOrganization`, `putOrganizationLoginSlug`, `enrollOrganization`, `getOrganizationEnrollment`, `listAllMembers`, `createMemberPassword`, `resetMemberPassword`, `putMemberLoginName`, `bindMemberFactor`, `revokeMemberBinding`, `getFactor`, `listAuthenticationEvents`, `getAuthenticationEvent`, `listOIDCApplications`, `createOIDCApplication`, `updateOIDCApplication`, `rotateOIDCSecret`, `listLogoutDestinations`, `createLogoutDestination`, `replaceLogoutDestination`, `deleteLogoutDestination` | organization administrator 403 in People, MemberAccess, GroupsAndHistory and Registrations |
| `People` | `listOrganizations`, `listMembers`, `putMemberEmail`, `getMemberEmail`, `getMember` | stale CSRF 403, foreign Member 404 |
| `MemberAccess` | `createMember`, `updateMember`, `checkMemberSignIn`, `getMemberLifecycle`, `changeMemberLifecycle`, `previewMemberLifecycle`, `getMemberUpdateReceipt`, `applyMemberUpdateOnce`, `listMemberBindings`, `checkMemberEligibility`, `queryEligibleMembers`, `listMemberGrants`, `listGrantAPIScopes` | receipt conflict 409, another Member’s grant 404 |
| `GroupsAndHistory` | `listGroups`, `getGroup`, `replaceGroup`, `deleteGroup`, `listGroupCandidates`, `listGroupMembers`, `changeGroupMembers`, `previewGroupMembers`, `addGroupMember`, `removeGroupMember`, `listMemberGroups`, `changeMemberGroups`, `listMemberGroupCandidates`, `previewMemberGroups`, `listManagementEvents`, `listOrganizationAuthenticationEvents`, `getOrganizationAuthenticationEvent`, `createGroup` | changed roster 409, foreign event hidden |
| `Providers` | `updateProvider`, `deleteProvider`, `checkProviderCredentials`, `checkProviderDirectory`, `previewProviderDeletion`, `getDingTalkApplication`, `listProviders`, `createProvider` | stale revision 409, unauthorized list 403 |
| `Employees` | `configureDingTalkApplication`, `listDirectorySources`, `listDingTalkDirectorySources`, `searchDingTalkEmployees`, `previewDingTalkEmployee`, `provisionDingTalkEmployee`, `verifyDingTalkBatchRow`, `reviewDingTalkBatchRows`, `confirmDingTalkBatchRow`, `listFeishuDirectorySources`, `searchFeishuEmployees`, `previewFeishuEmployee`, `provisionFeishuEmployee`, `verifyFeishuBatchRow`, `reviewFeishuBatchRows`, `confirmFeishuBatchRow` | denied 403, rate limited 429, upstream error 503, changed review 409 |
| `Registrations` | `listOwnedOIDCApplications`, `rotateOwnedOIDCSecret`, `getOIDCAudience`, `createOwnedOIDCApplication`, `setOIDCAudience`, `setOIDCStatus` | stale CSRF 403, stale rotation 409 |
| `TestManagementClientParity` | `updateOwnedOIDCApplication` | foreign edit 403, stale edit 409 |
| `OIDCUse` | `listOIDCUses`, `getOIDCUse`, `getOIDCSignInDefault`, `setOIDCSignInDefault`, `getOIDCSignInPolicy`, `getOIDCAuthenticationPolicy`, `setOIDCAuthenticationPolicy`, `getOIDCAdmission`, `putOIDCAdmission`, `evaluateOIDCAdmission`, `getGroupVisibility`, `putGroupVisibility`, `setOIDCEnrollment`, `setOIDCSignInPolicy` | forbidden enrollment 403, stale visibility 409 |
| `Federation` | `getSAMLAuthenticationPolicy`, `setSAMLAuthenticationPolicy`, `getSAMLAdmission`, `putSAMLAdmission`, `evaluateSAMLAdmission`, `getSAMLIdentityProvider`, `listSAMLServiceProviders`, `createSAMLServiceProvider`, `getSAMLServiceProvider`, `replaceSAMLServiceProvider`, `retireSAMLServiceProvider`, `listSAMLUses`, `getSAMLUse`, `setSAMLEnrollment`, `inspectEnrolledSAMLNameID`, `allocateEnrolledSAMLNameID` | consumer retirement 403, withdrawn NameID 404 |
| `APIAccess` | `listAPIResources`, `createAPIResource`, `getAPIResource`, `updateAPIResource`, `listAPIVerifiers`, `createAPIVerifier`, `getAPIAccess`, `putAPIAccess`, `previewMemberAPIAccess`, `createAPIDelegation`, `getAPIDelegation`, `replaceAPIDelegation` | unauthorized verifier 403, stale approval 409 |
| `ApplicationAuthority` | `getApplicationIdentity`, `setApplicationAdministrator`, `setDirectoryProvisioning`, `getDirectoryAccess`, `setDirectoryAccess` | unauthorized grant 403, unavailable identity 404 |
| `DirectoryGrants` | `listDirectoryGrants`, `getDirectoryGrant`, `replaceDirectoryGrant` | foreign read 403, stale replacement 409 |
| `DirectoryDecisions` | `resolveDirectoryGrantMigration` | forbidden resolution 403, stale review 409 |

### Authority and audit

[Server-side comparison](../internal/oidcprovider/management_parity_integration_test.go)
uses three independent registrations and code exchanges for one administrator
against one OIDC registration. The portal uses its own session. The CLI uses
its native profile and `request`. The [customer backend](../internal/oidcprovider/portal_registration_integration_test.go)
uses standard HTTP, published field names, a client secret and PKCE. The test
fixture provisions the clients and supplies issuer login, TLS and audit
inspection. The customer's management requests use no MemberID SDK or store.

All three read the same ID, name and revision after each write. No list
returns a secret. Each caller gets 403 outside the organization, 200 for
its own update and 409 for the repeated revision. With authentication aged
five minutes each gets 401 `insufficient_user_authentication` for rotation.
The audit contains exactly one creation and three edits, each under the
same Member, with the expected calling client and four distinct request IDs.
The challenges and conflicts write nothing.

`TestContractRequests` checks the CLI's SDK transport for every documented
method and path using a test server. `TestRejectUndocumentedRequestAndRedirect`
rejects unknown operations and redirects. `TestWorkstationManagement` and
`TestWorkstationDirectoryMigration` exercise live HTTP. The three-client
comparison covers one shared target. Only the portal runs the full matrix.

## Browser and installation evidence

Both local installations used the same six-component package on separate
temporary HTTPS instances, with independent databases, hostnames and Chrome
profiles. The CLI-only run used `dev/local.py start --package dist/acceptance-628 --without-portal`.
With the portal absent, `memberid login --manual` completed an actual Chrome
sign-in and consent, the random loopback callback, `me` and logout. The next
`me` failed. The OS default browser launcher was outside this check. With
the full package, the portal returned to `/session` with a visible deadline
and same-origin resources only. The organization list returned 403 without
CSRF and 200 with it. Logout returned 204, then session returned 401.
Both installations passed TLS checks and were removed. The Linux
[packaged browser check](../dev/test_native_https.py) also covers renewal.

| Workflow | Earlier browser observations and related negative checks |
| --- | --- |
| Entry, activity, exit | [Deep links, assets, focus, network interruption and two tabs](https://github.com/zhizhun-tech/memberid/pull/650). The static files are public. `TestPortalBFF` covers login, callback, session, activity, rotation across replicas, revocation, backchannel errors and outage. `TestManagementProbeRequiresBearer` checks 401 and 200 on the separate probe with a test verifier. |
| Identity and confirmation | [Switch, rejected older tab and self-service](https://github.com/zhizhun-tech/memberid/pull/654), [cancel and explicit confirmation after fresh login](https://github.com/zhizhun-tech/memberid/pull/657). `TestPortalAccountLink` checks rejected and completed actions. Sensitive review covers assignment lookup, completion and cancellation. |
| People and history | [Organization selection and Member edits](https://github.com/zhizhun-tech/memberid/pull/660), [grant scopes and receipts](https://github.com/zhizhun-tech/memberid/pull/661), [stale removal, fresh review and history](https://github.com/zhizhun-tech/memberid/pull/663). |
| Providers | [Credential settings and deletion](https://github.com/zhizhun-tech/memberid/pull/666), [partial batch and stale preview](https://github.com/zhizhun-tech/memberid/pull/668). Employee results in the browser used fixtures. Go tests simulate DingTalk and Feishu. |
| Federation | [OIDC and rotation](https://github.com/zhizhun-tech/memberid/pull/659), [organization policy and withdrawal](https://github.com/zhizhun-tech/memberid/pull/662), [SAML enrollment and withdrawal](https://github.com/zhizhun-tech/memberid/pull/664). |
| Grants | [API and delegation approval](https://github.com/zhizhun-tech/memberid/pull/665), [application authority with simulated provider selection](https://github.com/zhizhun-tech/memberid/pull/667), [directory list and detail, 409 without replay](https://github.com/zhizhun-tech/memberid/pull/669). |

The synthetic connection in #666 reported incomplete synchronization.
`TestReconciliationPassContinuesAcrossOrganizations` reproduces an incomplete
pass when one upstream is unavailable. The next organization is still
checked. `TestSynchronizationReconnectsAfterCoordinationConnectionLoss`
covers reconnection. `TestDingTalkAuthorizationEvidenceAndPhoneEligibility`
and `TestDingTalkRevocationPreservesPhoneOIDCGrants` distinguish provider
authority from independent phone access. These tests do not identify
the original warning's cause or establish connectivity to a live tenant.

## Directory reads and migration

The seven [application reads](management-operation-map.md#application-directory-reads)
use an independent HTTPS SCIM reader. Management prepares grants separately.
The reader has the issuer, application registration and its own credentials.
It has no management bearer. Member eligibility stays on management.

| Tests | Observed boundary |
| --- | --- |
| `TestSCIMUsers`, `TestSCIMApplicationTokens` | Exact lookup succeeds while collection, filtered ID, search and count require read. Hidden and absent IDs look alike. Pagination and projection expose only the allowed attributes. Downgrade and reapproval cannot restore enumeration to the old token. Wrong audience, expiry and rotation deny access. Unavailable storage fails closed. |
| `TestSCIMGroups` | A visible empty group and hidden populated group yield one result with no roster. Selection differs by application. Check ID lists at 100 and 101, malformed filters and changed visibility. Interactive authorization obtains a code while allowed. Blocking sign-in prevents silent authorization for the same Member. The live User and Group tokens still work. |
| `TestSCIMEnrolledOrganizations` | Direct and proxied requests reach only the issuer. The owner appears once. A blocked enrolled consumer appears, an absent or withdrawn consumer does not. A consumer cannot claim the owner grant. Preserve encoded schema URLs and projections across the proxy. |
| `TestDirectoryConcurrentWithdrawal`, `TestDirectoryReviewConcurrentWithdrawal` | Race issuance and administrator review with withdrawal. New checks cannot use withdrawn access. Re-enrollment alone restores no prior grant. |
| `TestDirectoryUpgradeFrom58`, `TestDirectoryGrantReview`, `TestDirectoryMigrationDecisions`, `TestWorkstationDirectoryMigration` | Pending evidence confers no enrollment or extra disclosure. Preserve unrelated rights. Use Operator preflight and CLI remediation without a portal. Changed relationships require a fresh review. Check blocked enrollment, independent sign-in policy, rejection, revocation and administrator audit. |

## Upgrades and recovery

The core target for these checks was schema 59 after frozen 58 in `0.12.0`. The portal starts
at its own schema 1. No service version or schema was published by these
checks. See the [core recovery procedure](database-upgrades.md#recover-an-unusable-deployment)
and [portal storage rules](portal-storage.md).

| Evidence | Observation |
| --- | --- |
| `TestDatabaseUpgradeRecovery`, `TestFrozenIDCutover` | Core backup and recovery cases for 26 through 59, plus refusal of 25 and 60. Exercise populated 27 through 52 individually across the ID transition. |
| `TestSchema53UpgradePreservesSignInsUntilBlock`, `TestAPIVerifierUpgradeAndRecovery`, `TestSchema55DirectoryUpgrade`, `TestSchema56ClientRevisions`, `TestSchema57ScopeEligibility`, `TestSchema58UpgradePreservesClientRevisions` | Check populated inputs for 53 through 58 including verifier state, eligibility, IDs and revisions. These use frozen schema fixtures. |
| `TestDatabaseUpgradeMaintenanceAndConcurrentAttempts`, `TestDatabaseUpgradeAtomicFailureAndRetry`, `TestBackupCheckIndependentOfMigrationTarget` | Enforce maintenance, reject competing changes, retry failed migration and keep backup verification bound to its source. |
| `TestExplicitConsoleAdoption`, `TestOperatorClientRegistration`, `TestAdministratorRecoveryWithoutRoot` | An explicitly matched console client keeps its ID. Mismatched credentials, redirect, revision or client fail adoption. A replacement gets a distinct ID. Protected local recovery remains possible independently of portal login. |
| `TestPortalDatabaseLifecycle` | Cross-database connections fail in both directions. Reject an incorrect key, active writers and invalid role grants. The forward-step scenario is simulated. A normal restart retains state. Recovery rejects pending sign-ins, ordinary and uncertain sessions and refresh replay. Encrypted revocation work remains until acknowledged. |

The [paired rehearsal](../dev/test_recovery.mjs) uses one packaged Operator
and two private PostgreSQL clusters. Snapshot both databases and settings
with writers stopped, then rotate a confidential client on the source.
Restore the core on the target and compare the signing, public and secret
files. A damaged portal backup fails with no partial portal schema. Keep
traffic closed, restore the aligned portal backup and verify its key file
and runtime role. The portal session marker is absent. Apply the packaged
[session cleanup](recovery-sessions.sql) and check the core marker is gone.
The snapshot still has the old verifier, so explicitly rotate again on the
target and verify that only the replacement matches. The source stays intact.

The paired test uses opaque markers for deletion checks. The lifecycle test
uses actual encrypted records. Core cleanup cannot recall already issued
offline JWTs or sessions owned by downstream applications. Reconcile all
post-snapshot changes before reopening a restored installation.
