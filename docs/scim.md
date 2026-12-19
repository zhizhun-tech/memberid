# Read-only SCIM directory

Use the issuer's `/scim/v2` endpoint with an [organization-bound access
token](oidc.md#directory-application-access-tokens). A caller that knows one
permanent Member ID can display the name without receiving search access.
Clients need only the issuer. The same authorization and disclosure rules
apply on every network path.

This read profile uses [RFC 7643](https://www.rfc-editor.org/rfc/rfc7643.html)
and [RFC 7644](https://www.rfc-editor.org/rfc/rfc7644.html). Send
`Authorization: Bearer <access-token>` on every protocol operation. Send
and receive `application/scim+json`. The token selects one organization.
Each call checks current authority and reads results in one database
snapshot. A sign-in restriction by itself does not hide a Member.

## Discovery

Any valid SCIM access token can inspect the following endpoints without
disclosing tenant records. Discovery describes the server's implemented
capabilities. A client still needs the applicable grant and token scope.

| Method and path under `/scim/v2` | Response |
| --- | --- |
| `GET /ServiceProviderConfig` | Bearer authentication, filter support and maximum page size |
| `GET /ResourceTypes` and `GET /ResourceTypes/User` | Resource type list or the User endpoint and schema |
| `GET /Schemas` and `GET /Schemas/urn:ietf:params:scim:schemas:core:2.0:User` | Schema list or the individual read-only attributes |

Discovery ignores paging and sorting parameters. A filter on discovery
returns 403. The server does not offer cross-resource searches, bulk
operations, writes, password management, sorting or entity tags.

## User reads

| Method and path | Required scope |
| --- | --- |
| `GET /Users/{id}` | `memberid.members.lookup` or `memberid.members.read` |
| `GET /Users` or `POST /Users/.search` | `memberid.members.read` |

An exact filter, projection or count-only operation on a collection still
requires read. The directory includes existing Members who have never
signed in or cannot sign in. It provides no evidence of eligibility to
administer another application. Use the separate management candidate
check when assigning a role.

```http
GET /scim/v2/Users/22222222-2222-4222-8222-222222222222 HTTP/1.1
Host: id.example.test
Authorization: Bearer <access-token>
Accept: application/scim+json
```

```json
{
  "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
  "id": "22222222-2222-4222-8222-222222222222",
  "userName": "22222222-2222-4222-8222-222222222222",
  "displayName": "Alex Chen",
  "meta": {
    "resourceType": "User",
    "location": "https://id.example.test/scim/v2/Users/22222222-2222-4222-8222-222222222222"
  }
}
```

Both `id` and `userName` carry the same lowercase permanent UUID. Display
names can change and need not be unique. Never use them as identifiers.
The server omits login names, contact data, credentials, sign-in state,
roles and group memberships.

## Search and pagination

Prefer POST for names so they stay out of URLs. Use one JSON SearchRequest.
Do not mix query parameters with its body.

```http
POST /scim/v2/Users/.search HTTP/1.1
Host: id.example.test
Authorization: Bearer <access-token>
Content-Type: application/scim+json

{
  "schemas": ["urn:ietf:params:scim:api:messages:2.0:SearchRequest"],
  "filter": "displayName sw \"Alex\"",
  "attributes": ["displayName"],
  "startIndex": 1,
  "count": 20
}
```

* GET takes the same fields as query parameters, excluding `schemas`.
  Use comma-separated projection paths on GET or an array on POST.
  Specify at most 32 paths of up to 256 bytes using either `attributes`
  or `excludedAttributes`. Unknown and undisclosed fields never appear.
  `schemas` and `id` are always returned for Users.
* A filter is one string comparison on `id` or `userName` with `eq`, or
  `displayName` with `eq`, `co` (contains) or `sw` (starts with).
  Names use the database's lowercase comparison. Percent and underscore
  characters are literal. Use a JSON-quoted string of at most 256 Unicode
  code points. The query string and request body each have a 16 KiB limit.
* `startIndex` defaults to 1 and values below 1 start at 1. `count`
  defaults to 50 and is capped at 100. Zero or negative values return
  only the count and page metadata with an empty `Resources` array.
  The ListResponse includes `totalResults`, `startIndex`, `itemsPerPage`
  and `Resources` in ascending ID order. Totals reflect authorized matches.
  Separate pages may reflect intervening changes.

## Errors and limits

A SCIM Error includes a string `status` and a safe `detail`. HTTP 400 with
`scimType: invalidFilter` rejects unsupported comparisons. Invalid search
requests return 400, excessive bodies or URLs return 413 or 414 and an
unsupported POST media type returns 415. An absent, expired, wrong-audience
or fully revoked token returns 401. A valid token with insufficient scope
returns 403. Both include a Bearer challenge. For an authorized lookup,
missing and foreign IDs share the same 404. An unavailable authorization
store returns 503. All protocol responses set `Cache-Control: no-store`.

Each issuer process uses independent one-minute budgets. GET collection
and POST search share one budget, including count-only calls.

| Operations | Per client | Per organization | Per process |
| --- | ---: | ---: | ---: |
| ID lookup | 300 | 1,500 | 30,000 |
| Collection | 60 | 300 | 6,000 |
| Discovery | 60 | 300 | 6,000 |

HTTP 429 includes `Retry-After` in seconds. Renewing a token does not reset
the counters. Account for replica count when configuring an additional
aggregate ingress limit. Keep request headers, paths with IDs, query
strings and bodies out of proxy logs. The issuer logs time, operation,
HTTP status and `X-Request-ID`, plus verified organization and client IDs
when available. It never needs a Member's name or a bearer in the log.

## Optional Swagger UI

The reference is off by default. To publish static documentation at the
issuer, [prepare the reviewed local assets](api-contracts.md#reproduce-the-checks)
before building, set `"scimDocumentation": true` in the issuer's
`memberid.json` and restart Identity. The service fails startup if enabled
without the bundle. Route `/scim/v2/docs/` and all its children through
the desired documentation access policy at the proxy. The static reference
and [OpenAPI document](../internal/contracts/scim.json) at
`/scim/v2/docs/openapi.json` can be read without an application token by
anyone allowed through that route. No submission or token entry is enabled.
SCIM discovery and data operations always require their own token.
