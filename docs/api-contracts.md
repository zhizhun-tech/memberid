# Building the target API contracts

[Administrator context](management-api.md#administrator-context-under-apiv1) and
[organization and Member operations](management-api.md#organizations-and-members-under-apiv1)
use the live management listener. The transitional routes and existing
document remain available. The SCIM and browser contracts still run in
isolated HTTP tests.

| Owner | Source | First exercise | Documentation mount when enabled |
| --- | --- | --- | --- |
| Management | [management.json](../internal/contracts/management.json) | Read the current administrator, list eligible identities and check a switch | [`/api/v1/docs/`](service-boundaries.md#optional-management-documentation) |
| Identity | [scim.json](../internal/contracts/scim.json) | Read a projected User in the token's organization | `/scim/v2/docs/` |
| Admin Portal BFF | [bff.json](../internal/contracts/bff.json) | Read the signed-in actor, CSRF value and deadlines | `/bff/v1/docs/` |

## Reproduce the checks

Use the [repository toolchain](../CONTRIBUTING.md#setup) from the root of a
clean checkout. Set `GOWORK=off` when a parent workspace exists.

```sh
npm --prefix web ci
npm --prefix contracts ci --ignore-scripts
npm --prefix contracts run assets
npm --prefix contracts run generate
node web/node_modules/typescript/bin/tsc -p contracts
go test -tags contracts -count=1 ./internal/contracts
```

[Regular checks](../scripts/check.sh) include this sequence. Set
`MEMBERID_TEST_BROWSER` to an installed Chromium executable for the optional
headless Swagger rendering check. It uses a fresh profile per surface,
loopback HTTP and disabled external DNS resolution. No test needs an issuer,
administrator credentials or a database.

Generation uses the pinned Go tool and [configuration](../contracts/codegen.yaml)
to write models, typed clients and standard HTTP handlers to
`internal/contracts/generated/<surface>`. TypeScript path types go to
`contracts/generated/<surface>.d.ts`. Generate before importing those packages,
running `go mod tidy` or building a consumer. Keep outputs out of Git.
The [tool inventory](../contracts/reviewed.json) covers the resolved generator,
route checker and generated Go packages. Check the [license review](third-party-components.md#api-contracts-and-swagger-ui)
before changing pins, artifacts or distribution.

The earlier [grant review fixture](../contracts/grants.json) remains a
generation and transport test for unions, revision conflicts and field
presence. Its generated package is `grants`. Only live operations belong
in the management document, the management client and Swagger UI.

## Extend one surface

1. Edit that OpenAPI 3.1.2 JSON document first. Keep references local, use
   full paths and take stable, unique operation IDs from the migration map.
   Describe caller credentials, media types, required headers, errors and
   the difference between omission, explicit zero and null. Separate SCIM
   schema URIs and errors from management and browser Problem Details.
2. Regenerate and implement the typed interface. For management register
   handlers in [RegisterV1](../internal/managementapi/bearer.go) and test with
   the generated client. The listener uses native HTTP registration so a
   clean Go build works without generated files and the strict decoder
   sees original query values, headers and bodies. Keep live authorization,
   canonical identifier checks, caller limits and audit writes in the
   service. The [examples](../internal/contracts/roundtrip_test.go) use
   synthetic responses and a legacy error recorder only inside tests.
3. Exercise the service's actual registration function in tests with a
   [recording mux](../internal/contracts/contracttest/routes.go). Call
   `mux.Check(t.Context(), contracts.Management)` (or `SCIM` or `BFF`) on
   exactly one business surface before adding probes, static paths and docs.
   It validates the document, then compares every explicit method and path in
   both directions. Keep the existing listener inventory until cutover.
4. Test real requests with the generated clients, including rejection cases.
   Include the service's own persistence and permission checks as each
   operation lands. Extend or replace the synthetic fixture alongside the
   operation. Publish docs only for implemented operations.

## What the generators cover

- Use `oapi-codegen` with `net/http` for path binding, typed models and
  transport. A typed Go value alone cannot distinguish omitted required
  booleans from false. Keep the strict management decoder for flat objects
  under the 32 KiB limit. Decode into fields with explicit presence, reject
  duplicates, case variants, unknown fields, null and trailing values, then
  check required fields, enumerations, ownership and revisions. Use
  `application/problem+json` with a stable code and request ID on errors.
  A stale write returns 409 and requires another review.
- Check `oneOf` against the schema before interpreting a generated union
  accessor. A Go conversion can succeed even on the wrong branch. Check
  actual response headers too. The Go JSON parser accepts multiple JSON
  media types. SCIM still requires `application/scim+json`, standard schema
  URIs, string error status and bearer challenges.
- Use `openapi-typescript` with its supported TypeScript 5 peer in the
  isolated generator directory. Compile the [openapi-fetch consumer](../contracts/session.ts)
  using the portal's TypeScript 6 compiler. Its explicit cookie is for the
  Node test only. The browser relies on a same-origin HttpOnly session and
  receives no OAuth credentials.

## Documentation access

The [package build](../scripts/package.sh) prepares local Swagger assets
before Go compilation. The surface owner calls e.g.
`contracts.SCIM.RegisterDocs(mux, protectDocs)` and handles the registration
error at startup. Supply the listener's documentation access middleware.
It wraps the HTML, JavaScript, CSS, `openapi.json` and `NOTICES.txt` together.
A missing policy or bundle fails registration. Keep the mount disabled
until the operator has an appropriate access path for the browser.
Do not pass bearer credentials in URLs or relax business API restrictions.

Swagger UI uses a relative same-origin document, disables URL configuration,
external validation, persisted authorization and submission, and hides
credential controls. The handler sets no-store and a same-origin connection
policy. The bundle contains no hosted dependency. Continue to use the issuer's
discovery endpoints and SCIM capability discovery for protocol negotiation.
