# Building the target API contracts

[Administrator context](management-api.md#administrator-context-under-apiv1),
[organization and Member operations](management-api.md#organizations-and-members-under-apiv1)
and [application management](management-api.md#oidc-and-saml-under-apiv1)
use the live management listener. The [Admin Portal BFF](portal-bff.md) serves
its own browser contract. The issuer serves [SCIM discovery, Users, Groups and EnrolledOrganizations](scim.md)
and [known-ID display names](scim.md#display-name-lookup).
The SCIM checks compare the real routes with the contract and exercise the
generated client over HTTPS with an isolated database.

| Owner | Source | First exercise | Documentation mount when enabled |
| --- | --- | --- | --- |
| Management | [management.json](../internal/contracts/management.json) | Read the current administrator, list eligible identities and check a switch | [`/api/v1/docs/`](service-boundaries.md#optional-management-documentation) |
| Identity | [scim.json](../internal/contracts/scim.json) | Discover Users, selected Groups and the application's EnrolledOrganizations under their separate grants | [`/scim/v2/docs/`](scim.md#optional-swagger-ui) |
| Admin Portal BFF | [bff.json](../internal/contracts/bff.json) | Browser sessions, identity switching, personal settings, administrator assignments and [sensitive change review](portal-bff.md#sensitive-changes) | [`/bff/v1/docs/`](portal-bff.md#browser-requests) |

## Reproduce the checks

Use the [repository toolchain](../CONTRIBUTING.md#setup) from the root of a
clean checkout. Set `GOWORK=off` when a parent workspace exists.

```sh
npm --prefix portal ci --ignore-scripts
npm --prefix contracts ci --ignore-scripts
npm --prefix contracts run assets
npm --prefix contracts run generate
node portal/node_modules/typescript/bin/tsc -p contracts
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

## Internal Go Management SDK

The [SDK](../internal/managementsdk/client.go) is a client of the versioned
management contract. It ships only inside its consumers. The
[standalone CLI](management-cli.md) uses generated calls for frequent operations.
Its `request` command uses `Client.Request`, which checks the generated method
and path patterns before reading JSON and acquiring the bearer. This is a
workstation facility. Browser operations still need an explicit BFF allowlist.
The Admin Portal reaches management through its separately registered BFF.
Run `go generate ./internal/contracts` before Go-only builds and tests. Full generation also
checks the SDK's imports for unwanted links to the server or database.

Construct a client with the configured HTTPS origin alone, without a path,
query or user information. Use the platform trust store or provide the
installation's CA pool in `RootCAs`. The caller supplies an access token for
the current request. It handles discovery, sign-in, session lifetime and
any renewal outside the SDK.

```go
client, err := managementsdk.New(managementsdk.Config{
    Origin:      "https://management.example.test",
    AccessToken: accessToken, // func(context.Context) (string, error)
})
if err != nil {
    return err
}
me, err := client.GetCurrentAdministratorWithResponse(ctx, nil)
if err != nil {
    return err
}
if me.JSON200 == nil {
    return errors.New("missing administrator response")
}
```

Each operation from the generated management `ClientWithResponsesInterface`
is available after regeneration. Check the expected success variant before
using it. Use `EligibleIdentities(ctx, 50)` to iterate until the last page,
an error or an early break. Use the generated list method for a single page.
Pass a context with the workflow deadline, including for token lookup.
The HTTP exchange also has a 30-second timeout.

* Pin each profile to one trusted origin. Never pass browser-controlled
  request editors or arbitrary headers. The transport adds the bearer after
  editors run, rejects redirects and omits the request from response metadata.
* Supply a correlation UUID through the operation's `XRequestID` parameter
  or let the SDK assign one. Keep the returned `X-Request-ID` and any receipt
  `Location` from `HTTPResponse.Header`. Reconcile a receipt using its original
  key and typed operation. Never follow a returned URL with credentials.
* Use `errors.AsType[*managementsdk.HTTPError]` for non-success status,
  request ID, bearer challenge and optional typed Problem Details. Preserve
  the distinction between an invalid bearer, a 403 denial and a service
  outage. `errors.Is` identifies `ErrFreshAuthentication`, `ErrConflict`
  and `ErrUnavailable`. Follow the [administrator review rules](management-api.md#request-correlation-and-failures).
  Send `managementsdk.ConfirmImpact(digest)` only on an explicitly reviewed
  submission that requires the confirmation header.
* A token source failure returns `ErrAccessToken` without forwarding its
  error text. A transport failure, deadline or cancellation can leave a
  write outcome unknown. Never replay it automatically. Log only safe
  metadata and keep request bodies, response payloads and credentials private.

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
  under the shared request limit (256 KiB for API Resource creation and
  editing, 32 KiB otherwise). Decode into fields with explicit presence, reject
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
