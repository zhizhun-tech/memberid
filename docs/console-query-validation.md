# Management API query validation

The management service verifies the access token and current grant, then
authorizes the operation against live data. The profile measures this boundary
directly. Portal cookie handling and the BFF database are outside the sample.

## Reproduce the profile

From the repository root, with the documented toolchains and PostgreSQL 18 with the pg_stat_statements extension:

```sh
MEMBERID_TEST_QUERY_PROFILE=1 sh scripts/test-integration.sh
```

The script uses the same native PostgreSQL 18 fixture as the integration suite,
preloads its bundled `pg_stat_statements` module, and runs only
`TestManagementQueryProfile`, without the race detector. It removes its owned
cluster afterward. No extension is added to an installation's database and
the production service does not depend on this module.

The fixture creates its own database, synthetic identities and administrators,
logs in through the real OIDC callback, and calls the management API over loopback HTTP.
External providers are stubbed. Each repeated operation has five warmup requests
and 100 sequential measured requests. Grant, revoke and Provider creation are
measured once to preserve their state transitions. The two ordinary organizations
have eligible backup administrators, so the administrator-preservation checks run.

Counts cover statements in the fixture database, including token, grant and
role checks, mutations, advisory locks and audit insertion. The measurement
query and transaction control statements are excluded.

## Measured SQL calls per request

The following counts were observed during the management cutover with
PostgreSQL 18 on Windows. The test checks the total for each request type
against these budgets. The reported latency is diagnostic and depends on
hardware and load.

| Operation | Calls |
| --- | ---: |
| Current administrator | 7 |
| Organization list or detail | 8 |
| Global Member list | 8 |
| Organization Member list | 9 |
| Member detail | 8 |
| Providers | 9 |
| Events | 8 |
| Create organization or Member | 12 |
| Update organization | 13 |
| Update Member | 14 |
| Grant or revoke administrator | 14 |
| Create Feishu provider | 15 |

For authorization and revocation tests, see the
[management acceptance record](management-cutover-acceptance.md).
