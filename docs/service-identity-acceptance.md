# Service identity acceptance

Two libraries share a catalog Application. One library runs two copies of
an importer, lets two Applications operate one account and uses a hosted
assistant to prepare reading lists. The assistant reads lists for its own indexing job
and can also read a list for a Member who is away.

## Run the example

Use the [repository toolchain](../CONTRIBUTING.md) and local PostgreSQL 18
tools. Run from a clean checkout with no external test database, selection
or profiling settings. Each invocation starts a disposable cluster.

```sh
unset MEMBERID_TEST_DATABASE_URL MEMBERID_TEST_SELECTION MEMBERID_TEST_QUERY_PROFILE
MEMBERID_TEST_PATTERN='^TestLibraryService.*$' sh scripts/test-integration.sh
MEMBERID_TEST_PATTERN='^(TestService.*|TestAutonomousServiceTokens|TestIndependentJobTokens|TestInstallationEnrollment.*|TestPortalServiceAdministration|TestRaceServiceGrantReview|TestCoincidentServiceGrantRoles)$' sh scripts/test-integration.sh
MEMBERID_TEST_PATTERN='^(TestPasswordLoginOrganizationIsolationAndRefreshRevocation|TestOfflineRefresh.*|TestExplicitOfflineRenewal|TestRefresh.*|TestConcurrentRefreshAndExplicitRevocation|TestResourceIndicatorsCodeAndRefresh|TestAPIVerifier.*|TestIntrospectionUnavailable|TestAPIIntrospectionTransitions|TestConstrainedDelegation|TestDelegationCombinedAuthority)$' sh scripts/test-integration.sh
MEMBERID_TEST_PATTERN='^(TestSchema59.*|TestDatabaseUpgradeRecovery)$' sh scripts/test-integration.sh
```

The [executable example](../internal/oidcprovider/service_acceptance_integration_test.go)
uses public management and OAuth requests for approvals, enrollment,
authentication, issuance and withdrawal. Test fixtures create synthetic
administrators, expire a sign-in and interrupt verifier storage. The small
HTTPS resource server loads discovery and public keys once. Its two routes
have fixed authorization policies. `/offline` validates the signed token
locally. `/online` also requires a matching active response from the issuer.
Both require the configured organization, Resource UUID audience, local `read` permission
and allowed caller. The API owns the list-level decision.

## Configure and withdraw access

1. Register the catalog and lists APIs with different resource URIs. Offer
   `read` in [both modes](management-api.md#permission-modes) where needed.
   For online checks issue a [verifier](management-api.md#resource-verifiers)
   restricted to the API's consuming organizations.
2. Select a path below. For autonomous access the API owner offers permissions,
   the client controller selects them and the consuming administrator approves
   the client and grants the subject its permissions. Each party can remove
   its own [decision](management-api.md#application-only-api-grants). A client
   requests one resource and one explicit [service path](oidc.md#autonomous-service-access).
3. For delegated work the initiating client obtains the Member's approval
   for the exact [mapping](oidc.md#constrained-service-delegation) and separate
   consent for offline renewal. Only this client holds the Refresh Token.
   The host exchanges a current source access token once for the target API.
   The Member can end the sign-in or revoke the grant. An administrator can
   withdraw the mapping or the host binding.

| Path | Minimum setup | Independent withdrawal |
| --- | --- | --- |
| Hosted Application | Register one Application with client credentials, publish it and register its [public key](management-api.md#service-keys). Each library enables its own Application Identity. | The publisher controls the key across libraries. Each consumer can disable local service access. |
| Standalone importer | Generate a key per installation. A local administrator [enrolls](management-api.md#installation-enrollment) each public key after fingerprint review and proof. Each receipt names a distinct account and client. | Disable just that direct client. Suspending its account also stops hosted access for that account. |
| Hosted assistant | Create a Service Account and [trust the host](management-api.md#service-access-and-hosting-trust). Select the exact binding. A hosted-only account needs no private key. | The consumer can remove one binding or withdraw a subject permission across all clients. |

## Observed results

The following checks passed locally using synthetic data on Windows with
PostgreSQL 18.7. The test issuer uses loopback HTTP. Resource URIs under
`.example.test` select the APIs and receive no network traffic. The signed
audiences are the resource UUIDs.

| Check | Observation |
| --- | --- |
| `TestLibraryServicePaths` | Both organizations retained their distinct subjects during key overlap and after retirement. The retired key could neither authenticate nor be registered again. Another Application from the same publisher could not use the first binding. Missing or duplicate bindings, an ungranted account and a mixed read and publish request failed. |
| Same test, independent withdrawal | Two hosts and a direct client used one account. Removing one binding left the other routes working. Removing the subject permission stopped all three. New approval did not revive old tokens. Disabling one direct client left its host, the other installation and both libraries working. Concurrent activation and cancellation produced one success and one conflict. |
| `TestServiceTokenRaces`, `TestServiceAssertions`, `TestInstallationEnrollment` | Stale reviews and reused proofs failed. Issuance rechecked a queued withdrawal, suspension, organization disablement or key retirement. Ordinary retirement preserved existing access. |
| `TestLibraryServiceDelegation` | The API distinguished a Member, an autonomous assistant and two delegated assistants for the same Member through one host. Introspection and local activity retained attribution. Offline renewal after browser expiry allowed one exchange. Exchange failed without consent, with a different actor, with a Refresh Token or with another exchanged token. |
| Same test, verifier | Two offline reads needed zero introspections. An HTTP 500 denied the online read while the local read still worked. Withdrawing trust stopped online access for one assistant. The signed token worked locally before expiry and failed at its deadline. |
| `TestServiceDelegationOffline`, `TestServiceDelegationSeparation`, `TestServiceDelegationConsent` | Silent consent, expired input, revoked authority, lost scope and logout could not authorize continued exchange. No failure switched to autonomous access. |
| `TestPortalServiceAdministration` and Member regressions | Management clients shared the same decisions. Password sign-in, session and offline renewal, verifier boundaries and the original constrained exchange passed. |
| `TestSchema59ServiceAccountUpgrade`, `TestSchema59UpgradePreservesApplicationGrants` | Existing grants, selections and delegation survived upgrade. Permissions remained delegated. After recovery cleanup and a second upgrade the schema matched a fresh installation and the old renewal was gone. |
| `TestDatabaseUpgradeRecovery`, `TestAutonomousServiceTokens` | Recovery checks passed for schemas 26 through 60. A raw schema 60 restore retained live and revoked status. [Recovery cleanup](database-upgrades.md#recover-an-unusable-deployment) invalidated outstanding service access and cancelled pending enrollment while preserving grants and issuance evidence. Restart with issuer key rollover preserved unaffected access. |

## Repeat the versioned recovery rehearsal

Use the current checkout and one released source tree per rehearsal.
Use `0.17.0` (`1dcf0965b7361a4164372443954d59d657249ca3`) for the released
schema 62 or `0.13.0` (`d540691ce6689f3af1e5f4e038186478d12242a6`) for schema 59.
In each tree set `OUT` to a different private absolute output directory.
On Windows append `.exe` to the four binary paths when building and running.

```sh
go generate ./internal/contracts
go build -o "$OUT/operator" ./cmd/memberid-operator
go build -o "$OUT/issuer" ./cmd/memberid-identity
```

From the current checkout supply those directories as `OLD` and `CURRENT`,
and the archived source root as `SOURCE`.

```sh
node dev/test_service_upgrade.mjs "$OLD/operator" "$OLD/issuer" \
  "$CURRENT/operator" "$CURRENT/issuer" "$SOURCE/scripts/runtime-grants.sql"
```

The [rehearsal](../dev/test_service_upgrade.mjs) verifies continued renewal
and fresh sign-in across 62 → 63. From 59, the schema 61 cutover retires
session-only renewal and advances the client revision once. Signing in
without renewal still works. For either source, the test restores the
backup with the original executables, checks that recovery cleanup
invalidates the original token, signs in again and repeats the upgrade.

The earlier schema 60 run used each version's runtime
grants. An existing login renewed after upgrade. The original executable
started against the restored schema 59 database, configuration and keys.
After recovery cleanup the previous renewal failed and the same Member
signed in again. The new login renewed after a separate forward upgrade.
Member IDs, client IDs, revisions, credential digests and historical
management actors matched the original snapshot.

This evidence covers local source builds. It excludes release images, staging,
production, real provider accounts and downstream products. The resource
server reuses MemberID's verifier code. Independent verifier interoperability,
mutual TLS, workload federation, SPIFFE and repeated-installation preapproval
are outside this [core acceptance](service-identity-design.md#implementation-scope).
