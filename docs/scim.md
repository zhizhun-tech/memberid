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
| `GET /ResourceTypes` and `GET /ResourceTypes/{type}` | List or one resource type. Use `User`, `Group` or `EnrolledOrganization` |
| `GET /Schemas` and `GET /Schemas/{schemaId}` | List or one schema. Use the resource type's `schema` encoded as a single path segment |

Discovery ignores paging and sorting parameters. A filter on discovery
returns 403. The server does not offer cross-resource searches, bulk
operations, writes, password management, sorting or entity tags.

## Display name lookup

Use the MemberID extension `POST /scim/v2/DisplayNameLookup` for known IDs
on an audit page. Request [a directory token](oidc.md#directory-application-access-tokens)
with `memberid.names.lookup`. For names alone, select the organization that
registered the calling application. No management or directory grant is
needed. To include Members or groups, select the organization being read
and request the corresponding approved scopes in the same token.

| Input ID | When a name is available |
| --- | --- |
| Organization | Across organizations, including those that never enrolled the caller. No relationship is returned. |
| OIDC application registration | The token organization owns or currently enrolls the application. Availability for enrollment alone is insufficient. Blocking sign-in or pausing the target preserves the name. Withdrawal ends external visibility on the next request. |
| Member | The token organization contains the Member and the token still allows [User lookup](#user-reads). |
| Group | The token has [Group read](#group-reads) and the token organization currently selects the group for this caller. |
| Application Identity | The subject belongs to the calling application's owner. Its own subject ID maps to the associated application's name. |
| Service Account | The subject belongs to the calling application's owner. Use the account ID and its own name. A direct client ID or host ID cannot stand in for the account. |

For example, a publisher's backend can request the token for a customer that
granted Member lookup. It sees applications enrolled by that customer and
the customer's Members. Only the publisher's local service subjects are visible.

```http
POST /scim/v2/DisplayNameLookup HTTP/1.1
Host: id.example.test
Authorization: Bearer <directory-access-token>
Content-Type: application/scim+json
Accept: application/scim+json

{
  "schemas": ["https://github.com/zhizhun-tech/memberid#DisplayNameLookupRequest-2.0"],
  "ids": [
    "11111111-1111-4111-8111-111111111111",
    "22222222-2222-4222-8222-222222222222",
    "33333333-3333-4333-8333-333333333333"
  ]
}
```

With just the name scope, an organization and an enrolled application
resolve. The third ID, a Member, is omitted.

```json
{
  "schemas": ["https://github.com/zhizhun-tech/memberid#DisplayNameLookupResponse-2.0"],
  "items": [
    {"id": "11111111-1111-4111-8111-111111111111", "displayName": "City Library"},
    {"id": "22222222-2222-4222-8222-222222222222", "displayName": "Loan Desk"}
  ]
}
```

Send only these two fields and no query parameters. Supply 1–100 canonical
lowercase UUIDv4 strings before deduplication. The UTF-8 body limit is 16 KiB.
An invalid ID or count fails the request with 400. Each distinct input ID
uses one [lookup](#errors-and-limits) regardless of visibility.

Match by ID in any order. Each visible ID occurs once. Unknown, hidden,
retired, unsupported and unnamed targets are omitted alike. A successful
response with no matches contains `"items": []`. A store failure returns 503.
Fall back to the original ID. Names can change or coincide. Preserve names
captured at event time and keep access decisions independent of labels.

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

## Group reads

Use `memberid.groups.read` for `GET /Groups/{id}`, `GET /Groups` and
`POST /Groups/.search`. The organization must grant
[`groupDirectoryRead`](management-api.md#directory-grants-under-apiv1)
and select the groups on its [visibility list](management-api.md#oidc-group-visibility).
The interactive `groups` scope and Member directory access grant no Group
reads. Blocking sign-in alone leaves the directory available.

The application sees all selected groups including empty ones. No membership
is required. The server omits rosters, membership counts and descriptions.
An omitted roster says nothing about whether the group is empty.
An empty selection returns an empty list. A valid token sees selection
changes and renames on the next read. Deleting and recreating a group
requires selecting the new ID. Withdrawal ends access and clears the selection.

For batch lookup, join `id eq` comparisons with `or`. Duplicate values
count once. The limit is 100 distinct IDs. The response includes each
matching visible group once in ID order, subject to normal pagination.
Request `count: 100` to retrieve up to 100 matches in one page.

```http
POST /scim/v2/Groups/.search HTTP/1.1
Host: id.example.test
Authorization: Bearer <access-token>
Content-Type: application/scim+json

{
  "schemas": ["urn:ietf:params:scim:api:messages:2.0:SearchRequest"],
  "filter": "id eq \"33333333-3333-4333-8333-333333333333\" or id eq \"44444444-4444-4444-8444-444444444444\"",
  "attributes": ["displayName"],
  "count": 100
}
```

If only the first ID is selected, the result is the same whether the second
group exists or not.

```json
{
  "schemas": ["urn:ietf:params:scim:api:messages:2.0:ListResponse"],
  "startIndex": 1,
  "totalResults": 1,
  "itemsPerPage": 1,
  "Resources": [{
    "schemas": ["urn:ietf:params:scim:schemas:core:2.0:Group"],
    "id": "33333333-3333-4333-8333-333333333333",
    "displayName": "Editors"
  }]
}
```

## Enrolled organization reads

The MemberID resource type `EnrolledOrganization` uses the stable schema
identifier `https://github.com/zhizhun-tech/memberid#EnrolledOrganization-2.0`.
Follow the schema's `meta.location` or request
`/scim/v2/Schemas/https:%2F%2Fgithub.com%2Fzhizhun-tech%2Fmemberid%23EnrolledOrganization-2.0`.
Proxies must preserve the encoded slashes and fragment delimiter.

An administrator of the application's owner organization grants
[`enrollmentRead`](management-api.md#directory-grants-under-apiv1).
Request `memberid.enrollments.read` with that owner's ID as
`memberid_organization`. Use `GET /EnrolledOrganizations/{id}`,
`GET /EnrolledOrganizations` or `POST /EnrolledOrganizations/.search`.

Registration enrolls the owner automatically. Looking up an organization's
name grants no access to enrollment details. The result includes the owner once and only this
client's current enrolled consumers. An external management assignment alone
does not add an organization. A consumer appears even before the first sign-in and while sign-in
is blocked. Withdrawal removes it on the next read, including for previously
issued tokens. Other applications' customers remain hidden even when the
publisher is the same. A consumer cannot grant this permission. Reading an
organization's ID and name confers no right to its Members or groups.

For example, the following resource identifies an enrolled customer. The
owner has `"relationship": "owner"` instead.

```json
{
  "schemas": ["https://github.com/zhizhun-tech/memberid#EnrolledOrganization-2.0"],
  "id": "55555555-5555-4555-8555-555555555555",
  "displayName": "City Library",
  "relationship": "consumer",
  "meta": {
    "resourceType": "EnrolledOrganization",
    "location": "https://id.example.test/scim/v2/EnrolledOrganizations/55555555-5555-4555-8555-555555555555"
  }
}
```

## Migrating directory readers

1. Follow the [directory migration preflight](database-upgrades.md#directory-grant-migration)
   and [review pending decisions from the CLI](management-cli.md#directory-grant-review)
   before switching application traffic. A pending record conveys no access.
2. Obtain a fresh [Client Credentials token](oidc.md#directory-application-access-tokens)
   for `ISSUER/scim/v2`. Replace `memberid.management` with just the scopes
   needed below. Select the organization when requesting the token. Never
   send an old management token to SCIM or select a tenant by resource query.

   | Previous application read | Issuer resource | Scope |
   | --- | --- | --- |
   | Member by ID | `/Users/{id}` | `memberid.members.lookup` |
   | Member search or list | `/Users` | `memberid.members.read` |
   | Selected group lookup, list or batch | `/Groups` | `memberid.groups.read` |
   | Owner and current enrollments | `/EnrolledOrganizations` | `memberid.enrollments.read` |

3. Use `id` for the permanent resource identifier. Replace cursor-based
   search with SCIM filters and one-based pages. An ID substring has no
   equivalent. Use `eq` for exact IDs. Read `Resources` and `totalResults`
   and handle SCIM errors, including 429. See the [operation map](management-operation-map.md)
   for each old method and path.
4. If assigning a role, check eligibility separately using
   `POST /api/v1/organizations/{organizationId}/member-eligibility` with a
   [management token](management-api.md#organizations-and-members-under-apiv1)
   on the management service. A directory grant must allow full Member read
   to authorize that check. Lookup alone is insufficient. Treat an unavailable
   check as unknown. A name alone never proves eligibility.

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
  `schemas` and `id` are always returned for all three resource types.
* Use one comparison on `id` with `eq`, or `displayName` with `eq`,
  `co` (contains) or `sw` (starts with). Users also accept `userName eq`.
  Only Groups accept the flat ID disjunction above.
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
missing, retired, unselected and foreign IDs share the same 404. An unavailable authorization
store returns 503. All protocol responses set `Cache-Control: no-store`.

Each issuer process uses one-minute budgets shared by all directory operations. GET collection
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
