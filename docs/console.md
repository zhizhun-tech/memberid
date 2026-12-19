# Administration console

The administration console is the user interface for the MemberID management service. A separate HTTP process in the MemberID executable serves both the React/shadcn UI and its same-origin `/api`. The console signs in through OIDC Authorization Code flow with PKCE S256. Its API checks the Member's session and current management role. The [private management API](management-api.md) at `/v1` serves trusted integrations using access tokens for named Members or organization-specific application identities.

## Production hostnames

Use two HTTPS hostnames for a production deployment that includes the browser console. Run both processes from the same MemberID release. They can share a host, installation directory, and PostgreSQL database.

| Hostname example | Process and internal port | Audience |
| --- | --- | --- |
| `auth.example.invalid` | `memberid serve` on port 8080 | Users and OIDC clients. This is the issuer, and it serves sign-in, discovery, and other OIDC endpoints. |
| `admin.example.invalid` | `memberid serve-console` on port 8082 | Administrators. This serves the console UI, its same-origin API, and the OIDC callback. |

A single HTTPS reverse proxy can listen on port 443 for both hostnames. Route requests by hostname to the corresponding listener and preserve the configured HTTPS origins. Keep the backend ports reachable only on loopback or the private network used by the proxy. Set the console hostname's access policy at the proxy or network layer, such as requiring VPN access for administrators. Keep the issuer reachable by user browsers, relying parties, and the console process. If you use `serve-management` for installation-wide integrations, expose it only to trusted callers on a private listener.

Administrators start at the console hostname. The browser goes to the issuer to authenticate and returns to the console's registered `/auth/callback` URL to establish the console session. Choose the issuer before integrating applications and keep it stable when moving the proxy or console. Changing the console hostname requires updating `console.json` and its registered callback. Changing the issuer also requires coordinating client configuration and existing account associations. See [GitLab account association](gitlab.md#associate-the-intended-gitlab-account).

Both processes currently use the protected installation configuration and the same database. The console's configuration loader reads the OIDC signing key. The two hostnames let operators enforce different network access policies for the login and console endpoints.

The [installation footer](operations.md#installation-footer) is shared by the console and authentication pages. Configure it in `memberid.json` for both processes.

## First-version access model

Fresh database initialization creates the enabled system organization with a generated ID and the permanent login name `system`. It cannot be created by ordinary organization APIs, adopted through enrollment, or disabled. There is no organization-kind field, default customer organization, or organization-less Member.

A stored administrator assignment plus a currently eligible Member is required for console access. System organization membership alone grants nothing. Assignments are Member-specific; a second Member sharing a phone number or natural person receives no implied access.

The table lists the console operations available to each [MemberID management role](roles.md). See [management scopes and actions](management-permissions.md) for the underlying authorization rules.

| Operation | Platform administrator (system organization) | Organization administrator |
| --- | --- | --- |
| List/view organizations | All organizations | Own organization only |
| Create or enable/disable ordinary organizations | Yes | No |
| Rename organization | Any | Own organization |
| Set the first organization login slug | Any ordinary organization | Own organization |
| Rename an existing organization login slug | Any ordinary organization | No |
| List/create/rename/block/unblock Members | Any organization | Own organization |
| Grant/revoke administrator assignment | Any organization | Own organization |
| Read bindings and management events | Any organization | Own organization |
| Assign or rename a Member login username | Any organization except the protected root Member | Own organization, including self |
| Issue or reset a Member password | Any organization, including the system organization | No |
| List, configure and disable identity providers | Any organization | Own organization |
| Create, inspect, update, disable and retire SAML applications | Any organization | Own organization |
| List OIDC applications | All or selected owner | Own organization |
| Register and maintain OIDC applications | Any organization or installation-wide | Own Member applications |
| Read, set or clear a Member's managed email | Any organization | Own organization |

Platform administrators can switch organizations from the management scope in the header while retaining their original operator identity. The sidebar groups Organizations, Members, and Identity providers under Identity management; OIDC and SAML applications under Application integrations; and Authentication events and Operation history under Activity. Switching between them keeps the selected organization. In the all-organization scope, platform administrators see members from every organization. Each row identifies its organization and opens the member detail in that organization. Organization administrators see their own organization in the header. These permissions apply only to the MemberID management service. There are no custom roles, invitations, deletion, or bulk operations in this version. Explicit operator binding and first-administrator recovery use the operator tools.

## Switch the signed-in Member

The account menu's **切换身份** action selects a different administrator Member.
This is separate from the platform administrator's management-scope selector.
Candidates are limited to explicit, currently eligible bindings of the phone
factor used by the current console grant, with a current administrator assignment
on each Member. Membership, contact attributes, another login method, or platform
administrator privileges do not add candidates. Password and external-provider
sessions show no phone-switch candidates; authenticate with phone to use this flow.

`GET /api/identities` returns this self-service list in pages of 50, with `after`
and `nextAfter` Member cursors. `POST /api/identity-switch` accepts `memberId` and a
local `returnTo` page, and requires the current console cookie, exact Origin and
CSRF value. It returns an authorization URL, not an authentication credential.
The browser navigates to the normal OIDC Authorization Code flow with PKCE S256,
`login_hint` identifying the selected Member, `prompt=none`, and the console's
four-hour authentication-age limit. The console client must be preauthorized
for this silent flow, as in the documented setup. Missing SSO, required consent,
or expired authentication fails the switch without silently authenticating again.

The single-use login state retains the selected Member and initiating console
session hash. The callback validates the returned subject, source session, current
source and target eligibility and administrator assignments, and identical phone
factor and SSO-session provenance. It creates a separate grant for the selected
Member and atomically replaces only the initiating console session, rotating its
CSRF value. Permissions are resolved independently for the new Member on each
management operation. Switching does not merge roles, revoke other applications'
grants, reset authentication time, or extend the original authentication deadline.

Success returns to the new Member's console home with a full page load, clearing
the previous identity's forms and cached data. Failure does not replace the previous
session and returns to its stored page with an error. Browser tabs share the
console cookie. Tabs send same-origin notifications without credentials or
profile data. Each tab checks the server when notified of a login change,
on focus or visibility return, and on page restoration. A new session opens
the new identity's home. Old forms cannot
write with the previous CSRF value, and the replaced session is no longer usable.

## Console navigation and directories

The console follows the shadcn Base Nova [Sidebar-07 example](https://ui.shadcn.com/blocks/sidebar#sidebar-07), with collapsible first-level menus and nested page links. The menu containing the current page starts open; each menu can be toggled independently. The header trigger and clickable sidebar edge toggle the desktop navigation; Ctrl+B or Command+B provides the same shortcut. Collapsing retains only first-level icons and shows menu names in tooltips on hover or keyboard focus. Clicking a parent icon opens its page links in a Dropdown Menu to the right, with a check beside the current page. Selecting a page closes the menu and keeps the sidebar collapsed. Arrow keys navigate the popup, Escape dismisses it and returns focus to the parent icon, and outside interaction also dismisses it. This popup extends the official example; the expanded sidebar and mobile Sheet continue to use inline collapsible menus. The selected page highlights its nested link and parent menu; collapsing the sidebar preserves each menu's open state. The sidebar starts expanded on page load. Below 768 CSS pixels, the same navigation becomes a modal Sheet that closes on navigation, Escape, or outside interaction. Both navigation modes preserve the selected organization. The organization selector sits at the top of the sidebar; the header contains the navigation toggle and page breadcrumbs. Breadcrumbs link back to parent pages; Member detail and filtered history retain the originating Member directory and its filters. Long names truncate without exposing entity IDs. Narrow screens retain a single-line breadcrumb, preserving the current page label in three-level paths. Clicking the current administrator's name or avatar opens an account menu beside the desktop sidebar, or within the viewport on mobile, with their name, management role, Member details, and console sign-out. The Member details link always targets the signed-in identity, independently of the selected management scope.

Organization, Member, identity-provider, and operation-history lists share a directory layout with a toolbar, consistent row spacing, status labels, and a record-count footer. Rows display a single line of readable names, status, and other relevant fields; long names are truncated with the full text available on hover. Organization and Member names open their detail pages, and provider names open a detail dialog. Entity IDs are omitted from directory rows and remain available in details with selectable text and a copy action. Copy failures remain visible and allow manual selection. Operation history shows recorded actor and target names, specific actions, and one-line before/after differences. The all-organization view includes an organization column; a selected organization omits it. Target names link to the corresponding Member, organization, or provider detail. The details action opens full timestamps, names, identifiers, and raw previous/submitted fields. Detail pages group information and actions with Card components and use semantic Badge variants with explicit status text. Sign-in blockers remain visible in an Alert. Counts describe the current page, not the total matching records. Existing cursor pagination and server-side Member search/filter semantics are unchanged.

Member search and filters share a compact toolbar directly above the table, without a second directory title. Search matches display names and full or partial public Member IDs without regard to case. A complete ID can also match another Member's display name. The server applies the organization scope and filters before pagination and orders results by Member UUID. Opening a Member from a filtered directory and returning preserves the original scope and filters. Page errors appear in a persistent, dismissible notification without moving the directory controls. Dialog validation continues to use its reserved feedback area.

The Member grant list and account sign-in page show the current application name when available, then the name recorded at authorization, then the public application ID. A missing application registration does not change the grant's identity.

Organization details show an editable name with an explicit Save action and reserved validation, request-error, and success feedback. A successful save updates the displayed organization name without reloading the page. The organization ID remains read-only. Enabled/disabled status and its separate confirmation action are grouped below the profile; only platform administrators can change ordinary organization status, and the disable confirmation retains its sign-in warning.

## Member groups

Open **身份管理 → 成员组**. Platform administrators can choose any organization including the system organization. Organization administrators work in their own ordinary organization. Search by group display name or ID. The group list, roster and Member picker show IDs alongside names to distinguish namesakes.

Create an empty group or select a name to edit its details, add Members or remove them individually. The picker searches only Members of the selected organization who are outside this group. A Member can appear in several groups and keeps those memberships when changing sign-in methods. If your organization selects a group for an OIDC application, its Members can qualify through that group. Membership grants no administrative access.

Review the name, ID, membership count and affected applications before deleting. Cancel leaves the group intact. Confirmation removes the group, its memberships and its references in OIDC and SAML admission lists. Direct selections and other groups remain. An empty restricted list denies everyone. If the group or affected applications changed, refresh and review the impact again. See the [management contract](management-api.md#member-groups) for concurrency and audit details.

Open **操作记录** from group details to see the [group history](management-api.md#group-operation-history). For a deleted group, enter its permanent ID in **成员组 ID** on the operation history page. Filter by Member ID and action to trace a specific change. Selecting a recorded group name opens its timeline. **查看详情** shows the recorded actor, time, IDs and original change, including the other edits in a transfer. Closing details and paging keep the filters. Switching organizations clears them.

From a Member detail page, open **所属成员组** to search current memberships by group name or ID. Select a group name to inspect its roster in a separate tab. Choose **变更记录** for that Member and group, or **全部组变更** for all membership edits including past groups. Use **加入成员组** to find groups outside the current list, or **移出** on a current group to review a removal. Each edit takes effect individually. If another administrator changes the group, review the refreshed list before trying again.

For a transfer, choose **调动成员组** in **所属成员组**. Select the destination and source groups across searches and pages. Open **核对** to inspect all edits and the resulting admission, API permission and UserInfo changes. Confirm once to apply the [entire transfer](management-api.md#transfer-a-member-between-groups). Separate edits can interrupt access even if the destination later restores eligibility.

Use **批量调整** in a group to select up to 50 Members across searches and pages. Switch between **选择加入** and **选择移出**, then open **核对** to check names and IDs or remove selections. Members already in the requested state cannot be selected for that action. Confirm once to apply the entire batch. If the roster changed or the outcome is uncertain, reload the group and review the remaining changes.

Before confirming a removal from any of these views, check **移出影响**. The console shows OIDC and SAML admission, UserInfo disclosure and individual API permissions separately. For admission and API permissions, check which other groups or direct selections still qualify the Member. Existing application sessions and offline tokens can outlive a change. Cancel to leave the roster unchanged. If a lookup fails, choose **重新检查**. If the roster changed, reload it before trying again.

## Initial login usernames

On an ordinary organization's identity source, choose the [initial username rule](management-api.md#initial-directory-usernames). Enable rejection only if every new employee needs a valid username. Check the read-only preview when adding a DingTalk employee. Edit the username afterward on the Member detail page. A later sign-in does not fill missing usernames.

## Self-service login usernames

In **组织资料**, choose **允许成员首次自行设置登录名** and save to let recently authenticated Members choose a first username. New organizations and every organization upgraded to schema 48 start with this option off. Existing usernames remain visible. Review which organizations should allow self-service after the upgrade.

Platform administrators and administrators of the selected organization can update `allowSelfServiceUsername` through `PATCH /api/organizations/{organizationId}`. Omission leaves it unchanged. The private management API accepts the same field on `PATCH /v1/organizations/{organizationId}` under the same organization update permission. Changes appear in operation history. Administrator assignment and rename permissions, including for their own usernames, are independent. The bootstrap root username remains protected.

## Managed Member email

Member detail includes **受管邮箱** for administrators. Setting, changing or clearing an address uses the dedicated email resource and an expected revision. Conflicting addresses or stale revisions leave the dialog open with actionable feedback. The dialog warns that changes can affect downstream account association. Operation history records the administrator and the before/after values. Ordinary Members cannot edit this field through account self-service. See [managed email](member-email.md) for authority, validation and reassignment boundaries.

## Organization identity providers

Choose an organization, then open **身份源** (Identity sources). This directory lists the configured DingTalk and Feishu applications. Add multiple applications of either type with distinct application IDs and recognizable display names. Edit the display name, rotate the application secret, or enable and disable a source independently. The provider type, application ID, and tenant or corporation ID identify the binding namespace and stay fixed after creation. A replacement application gets its own row.

Saving a new secret verifies the application credentials before storing an encrypted value. Leaving the secret blank during editing keeps the existing one. Review the impact before disabling a source with active bindings. A confirmed upstream revocation takes effect immediately. Configuration changes are audited with actor and provider IDs, display name, type, and enabled state.

The create/edit and detail views show separate login and account-link callback URLs and upstream permission requirements. **检查已保存凭据** performs a bounded, non-mutating application-token check using the saved secret. Its result identifies the configuration revision and check time, distinguishes acceptance, explicit upstream denial and unavailable verification, and never returns tokens or upstream messages. It does not verify directory permissions, member visibility, enterprise identity or callback registration, and never changes source authorization or binding status. This session/CSRF-protected `POST /api/organizations/{organizationId}/providers/{kind}/{providerId}/check` requires the built-in provider `credential.check` permission before and after upstream I/O; organization administrators are limited to their own organization. Configuration changes during a check invalidate its result.

For an active DingTalk source in an enabled ordinary organization, enter a specific employee name in the detail view and choose **检查通讯录**. The [directory check](dingtalk.md#check-directory-access) shows the scope and observation time of each attempted step. Changing the query or closing the dialog clears the result.

To suspend a source and keep its saved credential and bindings, edit the source and turn off **启用**. For permanent removal, open the source details and select **删除身份源**. Review the organization, connection, number of bound Members and how many currently rely on it as their sole usable method. The preview identifies loss of your current session or the last available administrator and shows how to recover access. Select **确认永久删除** to proceed, including when no administrator will remain. If the impact changes, review it again.

Deletion removes the connection and its encrypted credential from the live database. It revokes the source's bindings, SSO sessions and OIDC grants, including refresh. For Members managed by this connection, deletion retires access across all methods and transfers them to blocked local management. Other Members keep independent methods. Pending callbacks and code exchange for the deleted source fail. A new connection gets a new ID and must be explicitly linked to reuse an existing Member. The source ID, actor, organization and deletion time remain in the operation history. Review [authority changes, departure correction and rehire](member-lifecycle.md) on the Member detail page. Offline JWT validation may accept a previously issued token until expiration. Upstream applications, their credentials and existing backups remain under their owners' control.

The console's scoped `GET /api/organizations/{organizationId}/providers/{kind}/{providerId}/deletion-impact` returns `revision`, `affectedMembers`, `losingLastSignIn` and `losesLastAdministrator` with the organization and source names and IDs. The boolean is true only when deletion would reduce the number of available administrators from a positive number to zero. A CSRF-protected `DELETE` on the source requires `expectedRevision`, both counts and the [impact confirmation header](management-api.md#administrator-access-review) from that preview. An authorized retry of a completed deletion succeeds without another audit entry.

The provider registry retains the deletion time for the exact organization, provider type and provider UUID. A retry can still confirm that deletion if the corresponding audit event is unavailable.

See [Feishu setup](feishu.md) and [DingTalk setup](dingtalk.md) for the required application and runtime settings.

## Automatic Member creation

In the organization’s identity sources, edit a DingTalk or Feishu application and select **首次登录时自动创建成员** to admit previously unbound identities. Each source defaults to off, including all sources upgraded to schema 47. Review each source after upgrading. The system organization keeps its operator approval requirement and cannot opt in.

The console providers API returns `autoCreateMembers` and the independent `autoReactivateMembers` option for verified returns. Each is optional. Omit it on creation for false, or on edit to retain the current setting. Changing it advances the provider revision and invalidates pending login attempts. MemberID checks the current source inside the admission transaction. Turning it off preserves existing Members, bindings, explicit account linking and administrator-initiated DingTalk directory provisioning. It does not grant or revoke access in downstream applications.

## OIDC applications

Platform administrators open **OIDC 应用** in the application integrations group. For a Member application, the console assigns the immutable client ID and configures the display name, login and logout callbacks, account-link return destinations, the organization audience, refresh, consent, and optional identity evidence. The console can also edit the registration, enable or disable it, and rotate its secret. `prompt=consent` still requires confirmation for a preauthorized application.

A Member registration has one owner. Creating in a selected organization assigns it to that organization; creating in the installation-wide directory assigns it to the system organization. Owner administrators can manage callbacks, credentials and the audience. Platform administrators retain control of evidence scopes, evidence recipients and consent bypass.

On an interactive client, the same registration administrators can set [grant limits](oidc.md#per-client-grant-limits). Enter minutes under **授权空闲时限** and **自认证起最长授权**. Leave a field empty to use the issuer default. Changing either setting revokes existing user grants for this application. Use the [operator CLI](operations.md#register-confidential-clients) for protected system clients.

Under **令牌续期**, select [disabled, session-bound or offline renewal](oidc.md#standard-refresh). Both registration routes accept `sessionRefresh` and `refresh`. Send both as false to disable renewal. Set only `sessionRefresh` to true for renewal during a Member's sign-in or only `refresh` for approved offline access. On edit, omitting `sessionRefresh` preserves it. As before, omitting `refresh` disables offline access. Turning off either enabled mode, including switching modes, revokes existing user grants for this application. Status-only changes cannot set a renewal policy.

The installation and owner registration routes accept `grantIdleMinutes` and `grantMaxAgeMinutes` on create and edit. On a registration edit, send the current `expectedRevision` with the usual registration fields. Omit a limit to keep it or send zero to reset it. Status changes cannot include these fields. Responses and management history omit limits using the default. History records the registration before and after each edit.

In **本组织管理**, set the audience to **仅本组织** (the default) or **允许其他组织接入**. For an open registration, copy **接入链接** from its details. The link contains the public client ID. A recipient administrator checks the publisher and the acting organization and confirms **接入应用**. Previewing the link leaves the organization unchanged. **本组织使用** lists owned and explicitly enrolled applications.

Console registration creation and editing accept `audience` (`ownerOnly` or `enrollable`). An owner can also send a CSRF-protected `PUT /api/organizations/{ownerId}/oidc-applications/{clientId}/audience` with `{"audience":"enrollable","expectedRevision":1}`. The consumer's `PUT /api/organizations/{consumerId}/oidc-applications/{clientId}/enablement` accepts `{"enabled":true}` for enrollment or `{"enabled":false}` for **解除接入**. Consumers see the publisher, application name and ID, status and local use; credentials and callbacks stay under the owner's control.

After a consumer withdraws from an OIDC or SAML application, the enrollment link remembers that choice independently of audit history. Rejoining clears the withdrawal and starts a new enrollment. If the publisher removes and later restores eligibility for an enrolled consumer, the application is available for a fresh enrollment. Access never resumes automatically.

When opening an OIDC or SAML enrollment link, a platform administrator can
choose **切换使用组织** or switch organizations in the sidebar. Each selection
reloads the preview for that organization, even if the previous organization
could not access the application. Check the publisher, consumer and current
status before confirming. Opening a link or changing organizations does not
enroll an organization. Choosing **所有组织** leaves the preview.

Under **本组织使用**, **已接入外部应用的默认登录策略** controls enrolled external apps that inherit their organization's setting. New and upgraded organizations start with **允许使用**. Open an enrolled app and select **使用组织默认**, **允许使用** or **阻止使用**, then select **保存策略**. The directory and detail show the effective result and its source. A local block keeps the enrollment and its share link. Withdrawal removes the enrollment and its override. Owned apps allow local use by default and support a local block independently of their audience. The protected console uses its own access rules.

Open **本组织使用** → **查看** → **登录成员范围** on an owned or enrolled Member OIDC application. Choose **所有符合条件的成员** or **所选成员或成员组**. In the second mode search for Members or groups by name or ID, select entries and choose **保存范围**. An empty selection blocks everyone. Search for a Member and choose **查看准入途径** to inspect direct selection and every qualifying group in the saved rule. The organization, authentication source and Member checks still apply. Withdrawal clears this list. Re-enrollment starts with all eligible Members, so use the organization block while configuring a restricted rollout.

Withdrawing a consumer (`{"enabled":false}`) prevents further authorization and revokes its grants, including refresh and online UserInfo access. Other consumers remain eligible. A new enablement requires fresh authorization. Unpublishing removes all external enablements and revokes their grants. Global application disablement revokes every grant. Offline JWT validation can continue until token expiry, and relying parties control their own sessions.

Member applications receive the signing-in Member’s organization ID as `org_id` in both the ID token and the access token. See [Member organization in ID and access tokens](oidc.md#member-organization-in-id-and-access-tokens).

In **本组织使用** → **查看** → **应用可见成员组**, search by name or ID, select up to 500 groups and choose **保存可见范围**. An empty list discloses no groups. Existing `groups` grants see the change on the next UserInfo request. Use **登录成员范围** separately to control admission. Deletion previews distinguish both uses. The `groups` scope is reserved for [UserInfo](oidc.md#group-memberships-through-userinfo).

For applications with Client Credentials, **授予组目录读取权限** gives the backend [read-only directory access](management-api.md#read-an-organizations-group-directory) to the IDs and names of all groups on this list, including empty groups and future selections. Review the saved list before granting access. **撤销组目录读取权限** ends that access without changing the selections or UserInfo.

To release identity evidence, enter a custom scope such as `member:evidence` and an exact resource audience such as `https://api.example.test`. When the client requests that scope, the access token for that audience carries the organization, Member and binding IDs along with authentication factor ID, type, method and times. An ordinary login without the evidence scope uses the UserInfo audience. The recipient must validate the token and decide its own resource permissions. See [access-token claims](oidc.md#token-validation-and-eligibility).

Send `evidenceScope` and `evidenceAudience` together when editing the policy. Omitting both preserves the existing pair. Two empty strings remove it. Omitted account-return and consent fields also retain their values. Changing or removing an existing pair revokes grants containing its old scope. An already issued JWT may still be accepted offline until expiry. Updates require the current revision, and the management history records policy changes.

The installation operator creates protected system clients (`--system`) and factor-subject clients (`--subject factor`). The console shows the subject kind and the evidence policy of factor clients read-only. The protected console registration is read-only. Its secret can be rotated with the operator's `memberid client rotate-secret` command. Ordinary Members have no application management access.

The create and rotate dialogs return the new secret once. Rotation immediately replaces the old verifier. Disabling a registration blocks fresh authorization, code exchange and renewal, and revokes its current MemberID grants. Re-enabling requires a new authorization. The application's own session and offline JWT expiration continue to follow the relying party's policy. New registration events record the management owner and acting administrator, including platform administrators acting on an organization's application. Historical entries retain their original attribution. Secret values and verifiers are excluded.

## SAML applications

Open **本组织使用** → **查看** → **登录成员范围** to choose all eligible Members or specific Members and groups. Use **查看准入途径** to check the saved selections. A restricted empty list denies everyone. Changes apply to new assertions, including pending requests. Existing application sessions remain under the service provider’s control. See [SAML Member admission](saml.md#member-admission).

Choose an organization, then open **SAML 应用**. Platform administrators can select any organization; organization administrators remain in their own organization. Ordinary Members cannot access this directory or its API. The all-organization entry is an organization picker, not an aggregate of foreign trust policies.

**接入信息** reads the running authentication service’s fixed `/saml/metadata` endpoint and displays its Entity ID, HTTP-Redirect SSO endpoint, metadata URL and one public signing certificate with SHA-256 fingerprint and validity. The downloadable PEM contains only that certificate. The console uses normal TLS verification, a five-second timeout, no redirects and a 64 KiB response limit, and rejects unexpected issuer, endpoint or certificate shapes. It does not read local signing files or change deployment settings. Unavailable metadata is reported without claiming SAML is disabled or showing a stale certificate. A successful read describes the replica that answered, not every replica or a completed SP login. The same-origin `GET /api/organizations/{organizationId}/saml-identity-provider` checks current organization-view permission before and after the fetch.

Under **用户名映射（Username）**, each row shows an organization name, permanent ID and send status. Enter `{username}` or a template such as `partner-{username}`. The badge shows the number of enabled rules out of the owner and enrolled organizations. **未保存** marks a draft. **模板无效** blocks saving. The detail view shows saved rules and the application’s username requirement.

**登录时必须提供有效用户名（Username）** is checked by default for new and upgraded applications. An empty rule shows **未配置，无法登录** and blocks that organization. Members also need a valid local username. Uncheck the setting only for an application that accepts missing usernames. Its valid rules still send usernames when available. Clearing all rules then shows **已关闭**. See [username mapping](saml.md#username-mapping).

Add an application with its external entity ID, exact HTTPS POST ACS, request-signature certificates and policy, allowed attributes, consent policy, and enabled state. The detail view displays the fixed binding and the configured NameID format. New console registrations use persistent; edits preserve the existing format. Use the operator CLI or private registration API to select unspecified before any mapping exists. [Legacy mapping administration](saml-nameid.md) is operator-only and has no console form. The form accepts PEM public certificates, never private keys. Signed requests are required by default; the unsigned exception is explicit and does not bypass verification of a present signature. Registration does not enable the SAML listener or configure its signing identity.

The allowed attributes include independent `DisplayName`, `Email`, and `OrganizationID` checkboxes. `OrganizationID` releases the signed-in Member's organization ID and defaults to off. Email is disabled by default, comes only from the managed Member record, and is omitted when unset. Allowing it does not assert mailbox ownership.

For an enabled external SAML application, open **本组织使用** → **查看** → **成员 NameID**. Copy the exact Member ID from your organization's Member detail, enter it and select **查询**. Confirm the returned name and format. If the result is **未分配**, select **预分配 NameID** to make the reservation permanent. An existing value can be copied. Switching the entered ID clears the previous result. Stopping use closes this operation and preserves the reservation. See [NameID lifetime and retries](saml-nameid.md#reserve-a-generated-nameid-before-first-sign-in).

Under **使用范围**, choose **仅归属组织**, **指定组织** or **所有组织**. For **指定组织**, enter one permanent organization ID per line. Remove a line to revoke approval. Saving removes enrollments outside the new scope. Leaving **指定组织** clears the list. Review the warning before saving. Shared applications show their link in the detail view. Eligible consumer administrators can enable or withdraw under **本组织使用**. A removed organization must enable the application again after reapproval. See [sharing a registration](saml.md#sharing-a-registration) for effects on pending sign-ins and existing sessions.

Edit an application's enabled state to disable it reversibly. The detail dialog offers permanent retirement with a separate confirmation and a reversible disable alternative. Retirement preserves the entity ID and NameID mappings, cannot be undone, and does not sign out existing downstream sessions. Retired applications remain inspectable. A concurrent update returns a conflict without overwriting the other administrator's work; refresh and inspect before saving again. An uncertain response is not retried automatically.

The directory is paginated by stable registration ID, 50 per page. Its same-origin API uses `/api/organizations/{organizationId}/saml-service-providers` with the registration contract in the [private API guide](management-api.md#saml-service-provider-registration), but uses the console session, CSRF protection, and current Member authorization. It returns 200 for successful writes. Service authorization constrains every operation to its organization's resources; installation credentials and account self-service contexts cannot enter this boundary. Public before/after trust settings and the authenticated actor are captured atomically in operation history. History links open the referenced application even when it is not on the directory's first page.

## Page URLs and navigation

The console uses ordinary paths at the root of its dedicated origin. Organization
and Member IDs identify resources; names do not participate in routing.

| Path | Page |
| --- | --- |
| `/organizations` | Organization directory (platform administrators). |
| `/organizations/{organizationId}` | Organization details. |
| `/organizations/{organizationId}/members` | Organization Member directory. |
| `/organizations/{organizationId}/members/{memberId}` | Member details. |
| `/groups` | Organization picker for group management (platform administrators). |
| `/organizations/{organizationId}/groups` | Member groups with optional search and paging. |
| `/organizations/{organizationId}/groups/{groupId}` | Group details and roster. |
| `/organizations/{organizationId}/providers` | Organization identity providers. |
| `/organizations/{organizationId}/events` | Organization operation history. |
| `/members` | All-organization Member directory (platform administrators). |
| `/events` | All-organization operation history (platform administrators). |
| `/authentication-events` | Platform authentication events. |
| `/organizations/{organizationId}/authentication-events` | Organization authentication events. |
| `/providers` | Organization picker for provider management (platform administrators). |
| `/api-resources` | Select a resource owner as a platform administrator. |
| `/organizations/{organizationId}/api-resources` | [Manage API registrations](management-api.md#oauth-api-resources) and [review client access](management-api.md#api-access-decisions) for this organization. |
| `/oidc-applications` | Installation OIDC application management with all-organization management scope (platform administrators). |
| `/organizations/{organizationId}/oidc-applications` | Registrations owned by the selected organization. Organization administrators can create and manage their own Member applications here. Platform administrators can use the installation-wide view to create platform-owned applications. |
| `/saml-service-providers` | Organization picker for SAML application management (platform administrators). |
| `/organizations/{organizationId}/saml-service-providers` | Organization SAML applications; `after` cursor and optional `serviceProviderId` detail selection. |

After login, `/` replaces itself with `/organizations` for a platform administrator
or `/organizations/{organizationId}/members` for an organization administrator.
Concrete links keep their explicit scope; an unauthorized link displays an access
error instead of silently substituting another organization. Server-side API
authorization remains authoritative. The system organization uses the ordinary
`/organizations/{systemOrganizationId}` path.

Member lists use query parameters `q`, `status` (`active` or `blocked`),
`administrator` (`yes` or `no`), and `after`. Organization directories also use
`after`. Operation history uses `memberId` to filter to a Member and `before` for
pagination. For example, `/organizations/{organizationId}/events?memberId={memberId}`
opens that Member's operation history. Changing filters resets pagination.
Switching organizations retains the current section and clears resource details,
filters, and pagination. Hash fragments are not application routes.

Provider details can be opened with `providerId` on the organization provider directory.

Resource links support opening in a new tab, refreshing, and browser back/forward
navigation. When a Member is opened from a list, browser history state retains the
list's scope, filters, and cursor for the return link, including through a page
refresh. A directly opened Member detail defaults to its own organization's list.
Create/edit dialogs remain page-local; a successful create opens the new resource.

The Go console serves its frontend entry point for the listed page paths, including
direct deep-link requests. `/assets/` serves files; missing files, unknown paths,
and unknown API/authentication endpoints do not receive the frontend entry point.
The reverse proxy only needs the existing hostname routing, without a global
fallback or rewrite rule.

An unauthenticated deep link displays the login entry at that address.
`/auth/login?returnTo=...` accepts only a local, supported page path with its query
string (at most 4096 bytes). The server stores this destination with the expiring,
browser-bound, single-use login transaction. The registered callback stays
`/auth/callback`; its query cannot replace the stored destination. Successful login
returns to the requested page. A failed login returns there with an error so a retry
retains the target. Expired console sessions offer the same login entry at the
current page. External URLs and API/authentication endpoints are rejected as return
targets. Explicit console logout returns to `/`.

If the callback matches an expired login and its browser cookie, the console
shows **本次登录已超时**. **重新登录** starts a fresh login for the saved local
page. Missing or mismatched cookies, consumed state and malformed callbacks
show **本次登录已失效** and retry from the console home. An expired cookie
alone cannot confirm a timeout. Storage failures show a temporary service
error. The console logs only the recovery category, without callback URLs,
codes, state or cookies.

The login cookie and its matching server-side record expire 12 minutes after the
console starts sign-in. This covers the provider's 10-minute interaction window
plus two minutes for redirects to the provider and back. The allowance does not
extend authorization codes, authenticated sessions or recent-authentication checks.

## Build and register the console

Build with `sh scripts/check.sh` or `sh scripts/package.sh VERSION NEW_OUTPUT_DIRECTORY`. Both build the locked frontend before embedding it in Go. Node/npm are build dependencies; the resulting executable needs neither at runtime.

Initialize a protected installation and a new database as described in [operator setup](operations.md). Fresh installations use schema version **52**. Existing schema 26–51 databases use the [explicit forward upgrade](database-upgrades.md); startup never migrates or erases data. Start the OIDC process before starting the console so its discovery and keys are reachable.

Register a dedicated confidential Member client with no organization restriction:

```sh
memberid client add --directory .local/memberid --name "MemberID Console" --system \
  --redirect https://admin.example.invalid/auth/callback --preauthorized
```

Capture the returned secret directly into a protected file named `console-client-secret` in the installation directory; do not copy the JSON object into that file. The file contains only the secret, optionally followed by a newline. Protect its directory and Windows ACLs as for other installation credentials. Create `console.json` in that directory:

```json
{
  "origin": "https://admin.example.invalid",
  "clientId": "<returned client_id>",
  "clientSecretFile": "console-client-secret"
}
```

For a private issuer CA, set the optional `issuerCaFile` to a PEM certificate filename in the installation directory. The console verifies issuer HTTPS requests against that CA bundle. Omitting the field uses the operating system trust store. If the configured file is unavailable or invalid, follow the [issuer CA recovery procedure](database-upgrades.md#recover-a-missing-or-invalid-console-issuer-ca).

The console validates the client, secret, all-organization Member policy, and exact callback against the database registration. It requests only `openid profile`, with no Refresh Token. The registration is available immediately. After rotating the protected console secret, replace its local secret file and restart the console process to load it.

```sh
memberid serve --directory .local/memberid --listen 127.0.0.1:8080
# In a second process using the same installation and database:
memberid serve-console --directory .local/memberid --listen 127.0.0.1:8082
```

For production, set the console origin to the HTTPS origin at the root of its hostname and use the [hostname routing above](#production-hostnames). For loopback-only development, explicitly initialize with both `--allow-loopback-http-issuer` and `--allow-loopback-http-redirect-registration`, register `http://127.0.0.1:8082/auth/callback`, and set the console origin to `http://127.0.0.1:8082`. Use the exact `127.0.0.1` address in the development configuration.

## Bootstrap and recovery

Follow [first-time setup](administration.md#first-time-setup) to provision `system/root` during deployment. Then open the standard administration console and sign in with the password from the protected file. The [operator bootstrap](administration.md#bootstrap-and-recovery) supports installations that prefer a verified phone or DingTalk binding. The console checks administrator access at the OIDC callback and on subsequent management requests.

Ordinary organization administrators can then be assigned in the console once their login binding is available. Creating a Member does not verify a phone or fabricate an external binding. The console disables direct removal of your own management role. Review the number of affected Members, loss of access and the recovery route before confirming high-risk changes. The organization directory and detail view show [advisory warnings and recovery guidance](administration.md#availability-and-audit).

Platform administrators can use [Member password management](administration.md#organization-scoped-passwords) from the Member detail to prepare the first organization administrator's login. Give the recipient the organization ID, username and generated password through a protected channel.

## Sessions, requests, and audit

The browser-bound, single-use login transaction lasts 12 minutes, including the
provider's 10-minute interaction window and two minutes for redirects. Each
authorization code is single-use and expires within one minute, at the latest
when the provider interaction expires. The five-minute authentication check for
[account linking](#member-binding-details-and-self-service-entry) is independent.

The maintained OIDC relying-party implementation checks ID Token issuer, audience, signature, expiry, nonce, and access-token hash. The console ties the verified response to its exact stored grant. The browser receives an opaque HttpOnly SameSite=Lax cookie, Secure with a `__Host-` name on HTTPS. It never receives OIDC bearer credentials or the client secret.

The console sends `max_age=14400` on OIDC authorization requests. At sign-in, it can reuse an eligible MemberID authentication from the same browser within the past four hours. An older authentication requires fresh verification.

The four-hour idle period starts at local sign-in. Ordinary API requests,
`GET /api/session`, focus changes and periodic checks leave both deadlines
unchanged. The UI sends `POST /api/session/activity` on trusted foreground
clicks, editing and keyboard interaction. It groups bursts by reporting at
most once every 15 seconds, with no trailing timer. The server uses the time
of the accepted report. This console-only operation requires a live session,
current administrator authority, exact Origin and CSRF. It takes no client
timestamp and issues no tokens. The server checks both deadlines after
acquiring the session lock and rejects activity at or after either deadline.

Both session endpoints return `actor`, `csrf`, `serverTime`, `expiresAt` and
`absoluteExpiresAt`. Times use RFC 3339 and `expiresAt` is the earlier deadline.
The browser uses the server's remaining time, accounts for request delay and
checks the visible page at least once per minute while timers run normally.
In the final five minutes an alert offers **继续使用** for idle expiry. This
explicit action bypasses the activity throttle. At the absolute cap the alert
warns the user to save changes and offers no extension.

Hiding a tab shields its content and dialogs until a successful check on
return. Background checks preserve an active form for the same session.
Protected reads carry the page's CSRF value too, so another tab's new
cookie cannot load data into the old page. Logout, expiry or identity
replacement discards forms and invalidates outstanding requests. A network
failure or `503 session_unavailable` hides protected data and offers **重试**
to check the session again. Neither retry nor sign-in repeats a mutation.
See the [web session contract](web-sessions.md) for example timelines.

Active use can continue past the four-hour sign-in freshness window. The session
ends at the earlier of idle expiry and 24 hours from the original authentication.
Reusing SSO or switching Member identities preserves that authentication time.
Sessions created under an earlier policy retain their stored absolute deadline
and must still be valid on their next request to renew.

The API entry point resolves the opaque console session and passes the session
hash, Member and grant references to the operation service. The service checks
the same local session and its deadlines alongside the current administrator
assignment, identity eligibility and grant/SSO validity. Reads check before
response queries and mutations check inside their transaction. Provider
configuration also checks before upstream verification and again in the save
transaction. The session view resolves its current administrator directly.

Mutations require the exact configured Origin and a session-bound CSRF header. For management operations and the session view, a lost administrator assignment or invalid source identity/grant/session returns `401 sign_in_required`; an eligible administrator without the requested permission receives `403 forbidden`. Request-shape, CSRF, and route validation can reject a request before service authorization. No authority is cached across requests. Revocation takes effect at subsequent authorization checks; a completed earlier response is not recalled. Provider directory changes apply once verified and recorded by the existing reconciliation/stream machinery.

The [authorization timing and revocation design](authorization-boundaries.md)
defines the agreed operation boundary: an already authorized short operation
may finish after a concurrent revocation, while subsequent independent operations
need a fresh server-side decision. It does not require permission checks before
every internal step. The transaction checks described above are current console
behavior. See [query validation](console-query-validation.md) for the measured
query reductions and the opt-in profiling fixture.

“Sign out of console” deletes the session identified by the console cookie and clears that cookie. A valid console session, the exact configured Origin, and its CSRF token suffice even after administrator access or the source grant has been revoked. Other console sessions, MemberID SSO, and downstream application grants and sessions retain their own lifetimes. A subsequent login can reuse eligible SSO within the original authentication limit.

The browser uses `/api/session`, `/api/organizations`, `/api/members` (platform administrators only), `/api/organizations/{organizationId}/members`, the Member `administrator` subresource, `/api/organizations/{organizationId}/providers`, `/api/events`, and `/api/logout`. The console and the [private management listener](management-api.md#signed-in-member-access) serve the same management operation handlers. Browser sessions, logout and identity selection belong to the console. The private listener authenticates direct clients with a management access token. Direct foreign-organization requests are rejected regardless of visible navigation. Directory pages contain at most 50 records, ordered by opaque ID; event pages use descending numeric IDs. In the Member directory, search names or IDs and filter by identity status or administrator assignment. These conditions apply across the selected scope before pagination. A successful create opens the new organization workspace or Member detail. An interrupted create request is not automatically retried: refresh the directory before creating another record.

The Member detail separates identity status from sign-in blockers. It shows disabled organizations, Member blocks, and missing or revoked bindings using the current detail data. Sign-in also checks factor and provider availability.

From a Member detail page, open the operation history filtered to that Member. The history shows the selected Member and lets administrators return to the detail page or view the full organization history.

Successful console changes and administrator CLI operations write atomic events containing the actor Member ID, target IDs, action, changed fields, and timestamp. Events also preserve the actor, organization, and target display names at the time of the write, along with previous editable values for renames, manual blocks, organization status, administrator assignments, system admission, and provider configuration. Later renames do not rewrite these snapshots. Provider events identify the application and record credential updates only as a boolean. Missing historical names or previous values are not inferred from live entities; known submitted values remain visible without an invented before value. A removed manual block is shown as unblocked, not as proof of overall sign-in eligibility. Selected operator update/revocation operations use `installation-operator`. The console summarizes known changes and retains the raw payload for each record. These are management change records, not a complete authentication/security log; failed attempts, provider reconciliation, and historical operations are not reconstructed. No tokens, codes, provider secrets, or admission union IDs are included. Configure database access, backups, and retention for private identity data; automatic management-history retention is not implemented.

## Recent authentication for sensitive changes

The MemberID management service checks that the acting Member authenticated
less than five minutes ago when authorizing each of these changes.

- Grant or revoke Member and application administrator roles or application directory grants.
- Issue or reset a Member password.
- Rotate an OIDC client secret, including through the installation-wide registration view.
- Create, edit, enable, disable or delete an organization identity provider.
  This includes changes to credentials and automatic Member creation.

The service checks the original authentication time on the live grant and
its authentication session. Browsing, ordinary profile changes and provider
credential checks keep their existing authorization rules. A new access token
does not restart the five minutes.

If authentication is too old, the console offers **验证身份** in a new tab.
It requests [OIDC authentication](https://openid.net/specs/openid-connect-core-1_0.html#AuthRequest)
with `prompt=login`, `max_age=300`, a new state, nonce and S256 PKCE.
The callback verifies the signed ID Token, issuer, audience, nonce, Member,
organization and `auth_time` against the original session. Authentication must
have happened since the challenge started and still be recent. The original
session, grant and absolute deadline stay in effect.

Return to the initiating tab and review the operation and target. Choose
**确认提交** to submit once or **取消** to discard the pending operation.
The callback cannot submit the form. Each tab keeps its own form in memory.
The server binds the challenge to the original session, organization and a
keyed digest of the method, request URI and exact body. Neither the redirect
nor the tab notification contains the form. Keep request bodies, authorization
URLs and callback queries out of logs.

The server consumes the confirmation once, even if the operation then fails.
It checks the session, current permissions, live grants, authentication time
and applicable resource revisions again. An expired or replaced session
cannot confirm. After confirmation the same session can reuse that live
authentication for the remainder of its five minutes. If the result is
uncertain, inspect the target and history before starting another operation.
See [direct client policy](management-api.md#recent-authentication).

## Authentication event API

The authorized [authentication-event query API](authentication-events.md#query-api)
provides platform and organization list/detail endpoints with bounded filtering,
cursor pagination, retention exclusion and organization-safe fields. It uses this
console's session and authorization boundary. Select **认证记录** (Authentication events) in the activity navigation.
Authentication events are best-effort evidence and have a default 90-day retention;
this policy does not change transactional management history.

Filter by event type, outcome, or method. **更多筛选** adds Member/client/grant IDs,
request/interaction IDs, and a time range. Time controls use the browser's local
timezone and send explicit UTC instants; start is inclusive and end exclusive.
Filters and the cursor live in the URL, survive refresh/back/forward, and apply on
the server before pagination. New filters and organization switching reset the
cursor. Counts describe only the displayed page. Organization cells show current names; technical organization IDs remain in record details. The empty state reports no matching
records, not proof that authentication did not occur.

Details fetch the record again with current authorization and show occurrence and
persistence times separately, established actor/target references, and classified
reasons. Request and interaction links start a new query in the selected view;
causal links fetch only through that view's endpoint. Expired or inaccessible
records can disappear between the list and detail request. Organization views do
not reconstruct missing platform fields. The warning that records may be incomplete
reflects best-effort delivery, including failures the service cannot observe.

The page supports desktop and narrow-screen navigation, scrollable tables/details,
keyboard dismissal with focus return, bounded pagination, and retryable loading
errors. Authentication events and transactional operation history remain separate
navigation entries.

## Validation

Database/HTTP integration tests cover scoped access, ordinary-member rejection, explicit system admission, browser-bound callbacks, replay rejection, CSRF, current eligibility, audit attribution, and concurrent administrator changes. They use synthetic phone/provider fixtures. They do not establish real SMS delivery, live DingTalk behavior, or a deployed HTTPS/proxy configuration.

Identity-switch HTTP tests additionally cover a single SMS verification reused
across independent organization and platform Members, candidate filtering and
cursors, independent read/write permissions, preserved authentication deadlines,
source-session consumption, concurrent callbacks, stale CSRF, callback replay,
subject/provenance mismatches, logout, revocation, and transactional insert failure.
OIDC hint tests require the current binding and registered client policy and
preserve the independent `id_token_hint` subject constraint.

A separate temporary HTTPS deployment on 2026-11-16 exercised the packaged
implementation with synthetic seeded phone-session evidence. Desktop and
390-pixel browser inspection covered the account menu, identity dialog, completed
organization/platform switches, foreign-organization denial and stale-CSRF
rejection. The other-tab session handler was exercised by dispatching a focus
event because the headless browser reports both pages as visible and focused.
The isolated browser context ignored local certificate errors; separate HTTPS
requests verified both endpoints against the generated development CA. This
establishes UI behavior, not browser trust-store acceptance or real SMS delivery.

For targeted browser inspection, build the frontend and run the opt-in fixture against a disposable PostgreSQL server:

```sh
go generate ./internal/contracts
MEMBERID_CONSOLE_BROWSER_FILE=/private/new-console-status.json \
  go test -tags=integration -run '^TestConsoleBrowserFixture$' -timeout 22m -v ./internal/oidcprovider
```

Set `MEMBERID_TEST_DATABASE_URL` as documented in CONTRIBUTING. The private status file contains the temporary URL, synthetic phone number, and latest synthetic code. Create a sibling file with suffix `.stop` to end inspection and clean up that fixture's database/status files. The fixture times out after 20 minutes and is never compiled into the release executable. Do not expose its status file or test server publicly.

For console layout changes, inspect the desktop and collapsed sidebar, the narrow-screen navigation drawer (including Escape and focus return), long names and IDs, filtered and empty Member directories, detail-to-directory return, and each directory's pagination. Keep synthetic fixture screenshots separate from real identity data.

## Member binding details and self-service entry

Each sign-in method in a Member detail opens read-only binding metadata: status and binding/revocation times, provider namespace/name, application and enterprise identifiers, and the stored external identity (Feishu OpenID or DingTalk UnionID and, when known, employee ID). Reads retain Member/organization ownership and administrator checks. Phone values, credential verifiers and provider secrets are not added to this projection. Provider identity fields cannot be edited or reassigned here.

**绑定本人的登录方式** appears only on the current administrator's own Member. The session/CSRF-protected `POST /api/account-link` accepts no target Member or return URL; it requests fresh OIDC authentication with the current Member as a login hint. The callback requires that same Member and authentication within five minutes before opening the issuer's `/account?memberId=...` page. An identity selected from another organization cannot satisfy this continuation. The account page independently checks the verified browser session, its freshness and Member evidence, and lists only configured linking methods. Binding still requires the existing account flow's explicit provider/phone proof and CSRF checks. It cannot use administrator authority to bind another Member, recover or transfer a revoked binding, or merge identities. No NameID or migration operation is introduced.

## Member application grants

**查看应用授权** in a Member's sign-in methods opens a read-only, paginated OIDC grant list. It shows the client name/ID, original scopes, authentication time, effective grant deadline and stored lifecycle state (active, expired or revoked). This is not the application's session inventory or its authorization policy, nor proof of current Member eligibility. Browser idle expiry alone does not expire an otherwise valid grant; session revocation and absolute expiry do affect it. Expired records can disappear under the existing protocol cleanup policy, so this is not an audit archive.

`GET /api/organizations/{organizationId}/members/{memberId}/grants` requires current Member-view and `M/grants:list` permission. Platform administrators can inspect any organization's Members; organization administrators stay within their organization. Ownership and both the grant's organization and Member subject are checked explicitly. Grants for another Member or a shared factor subject are excluded. Pages contain 50 records by default (maximum 100), ordered by opaque grant ID with an `after` cursor. Responses omit bearer/refresh tokens, credential verifiers, factor IDs and shared browser-session IDs. The console offers no grant-revocation action.

Select **核对 API 权限** on a grant to compare its original permissions with the [current result for each API](management-api.md#inspect-an-existing-member-grant). **需重新授权** means that the Member qualifies again after a gap. The older grant still excludes those permissions. **当前不符合成员范围** identifies permissions outside the current selection. Use **重新核对** after an edit. A failed lookup gives no usable result.

## Restrict application sign-in methods

Open an OIDC or SAML application under **本组织使用**. The publisher controls the list shared by all organizations. Review the effective methods and optionally select specific local DingTalk or Feishu sources before choosing **保存登录方式**. A disabled, revoked or deleted source cannot satisfy a restriction. Allow another method or replace the source to restore access. See [authentication methods](management-api.md#application-authentication-methods).
