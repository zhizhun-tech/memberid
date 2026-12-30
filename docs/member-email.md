# Member email

MemberID stores one unverified address per Member. Independent SAML and OIDC policies govern disclosure. An address grants no authority over a mailbox or another account. Member IDs, OIDC subjects and persistent SAML NameIDs are independent of this value.

## Authority and provenance

**Implemented.** Email follows the [primary source](directory-synchronization.md#primary-source-and-profile-fields).
The local source is `administrator`. With a mapping, `source` is `dingtalk`
or `feishu`. The current employment binding selects the application. This
also applies when the employee has no email. A secondary sign-in cannot
change the value. To resume local editing, remove the mapping on the
connection or return the Member to local management. Both retain the
last address. A departure alone says nothing about mailbox ownership.

On the saved connection choose the directory email (`email`) or enterprise
mailbox (`org_email` on DingTalk and `enterprise_email` on Feishu).
This choice affects all Members managed by the connection, including new
hires. Check downstream account matching before enabling it. An explicit
empty string clears the field. Omission, null, unreadable or invalid data
preserves the previous value. Correct mapped data at its source.

MemberID uses compatible reads during provisioning, sign-in, return
verification, event checks and periodic membership checks. A change of
mapping or primary connection takes effect for editing immediately.
The next successful read supplies the value. No separate 24-hour wait or
per-Member email request is required. An optional field error alone does
not deny admission. A result from a superseded mapping or binding cannot
replace the new value.

The managed record includes `address`, `source`, `mailboxVerified`,
`revision`, `updatedBy` and `updatedAt`. For mapped email, `providerId`
identifies the connection, `sourceField` identifies the selected field
and `syncStatus` reports `pending`, `synced`, `unavailable` or `invalid`.
This status describes the field on the latest processed profile read.
Source availability and failed membership checks are separate diagnostics.
`mailboxVerified` remains false. `updatedBy` identifies the editing actor
or `directory` for a synchronized change. An unset address starts at
revision zero with empty `updatedBy` and null `updatedAt`.

Platform administrators can manage any organization and organization
administrators can manage their own. The management API checks the acting
Member or application identity's email permission. Self-service has no
write access. Local operator commands respect the same field ownership.

Every effective change records the actor, organization, Member, previous address/revision, resulting value/provenance, and timestamp in the management audit. Attribute and audit commit together; an audit failure rolls back the change. Management history contains personal data and requires appropriate access, backup, and retention controls. Authentication events do not include email values.

## Values and updates

The supported profile is one ASCII address of at most 254 bytes, with an unquoted local part of at most 64 bytes and a DNS-style domain containing a dot. Display names, comments, lists, quoted local parts, domain literals, whitespace, and internationalized local parts are rejected. Internationalized domains must use ASCII A-labels. Domain casing is normalized; local-part casing is preserved. No DNS, delivery, or mailbox-ownership check is performed.

Members can share the same address within an organization or across
organizations. A downstream service that requires unique addresses can
reject a shared mailbox or select the wrong account. Use stable account
identifiers and coordinate any address changes with those services.

Writes require both `address` and the inspected current `revision`. Empty address explicitly clears the attribute while preserving revision history. Effective updates increment the revision; identical values with the correct revision return the current record. Stale revisions return `409 conflict`, including recreation of a cleared value with revision zero. After an uncertain response, inspect the current record before another intentional write.

An update does not revoke sessions or recall an already issued assertion.

## Management interfaces

Member detail shows the address, its source and the latest field outcome.
Administrators can edit a local value. A mapped value is read-only. Changes
appear in the Member's operation history.

The management API supports `GET` and `PUT /api/v1/organizations/{organizationId}/members/{memberId}/email` using the caller’s management access token. Local updates use this replacement shape.

```json
{"address":"member@example.test","revision":0}
```

See the [OpenAPI contract](../internal/contracts/management.json). Ordinary OIDC tokens do not authorize this interface. The operator CLI uses `MEMBERID_DATABASE_URL`:

```sh
memberid-operator member email inspect --organization ORG_ID --member MEMBER_ID
memberid-operator member email set --organization ORG_ID --member MEMBER_ID --address member@example.test --revision 0
memberid-operator member email set --organization ORG_ID --member MEMBER_ID --address '' --revision 1
```

## SAML release and account association

Use the [local disclosure settings](saml.md#local-disclosure) to select `Email` for the using organization. New uses include it by default. Existing opt-outs survive upgrade. `Email` and `DisplayName` are independent entries; unknown or duplicate entries are rejected. The [default output](saml.md#attribute-names) uses name `email`, NameFormat `urn:oasis:names:tc:SAML:2.0:attrname-format:basic`, and one `xs:string` value. No mailbox-verification attribute is emitted.

Missing or cleared email is omitted even when permitted. Authentication can still succeed; an SP requiring email must enforce that provisioning requirement itself. The final issuance transaction reads the current address under the Member lock, serializing against updates, including first assignment. Opting out takes effect at issuance. Expanding the selection requires a new request for that organization.

Use persistent NameID for recurring account identification. Automatic email association is appropriate only when the SP operator has independently established that the trusted directory authority controls the relevant existing accounts, the address belongs to the intended account, and reassignment is coordinated. This feature alone proves none of those downstream ownership facts. Otherwise, use authenticated account linking or an authorized explicit mapping. An administrator-provided email is not proof of control of an existing account.

## OIDC disclosure

The [UserInfo contract](oidc.md#managed-email-through-userinfo) uses the same managed value for the Member's preferred organizational contact address. A separate [email sharing policy](management-api.md#oidc-email-sharing) and the requested `email` scope govern release. When present, the unverified address is paired with the boolean `email_verified=false`. A SAML mapping or directory update cannot authorize OIDC disclosure.

## Validation and installation boundary

MemberID stores email separately from Members and authentication factors. Startup rejects incompatible schemas without automatic migration or data deletion. [Explicit forward upgrades](database-upgrades.md) start at schema 26.

Focused checks cover mailbox input, management and self-service boundaries, organization isolation, shared addresses, stale and concurrent writes, audit rollback, and issuance locking. HTTP tests cover current-value release, missing attributes, stable NameID after edits, equal addresses on independent Members, and phone/password/DingTalk/Feishu reuse without unauthorized OIDC email disclosure. [Independent consumer acceptance](saml-interop.md) exercises the packaged CLI and checks omitted, released, changed, and cleared email at the SP. Upstreams are synthetic; mailbox delivery, real-provider email authority, and automatic downstream account association are not claimed.

Before shared addresses were introduced, Chrome validation on 2026-11-16 on a disposable HTTPS deployment confirmed administrator sign-in, duplicate-address feedback, setting and clearing email, re-assignment, before/after audit display, and the SP Email checkbox persisting after save. The temporary deployment and its database were removed after acceptance.
