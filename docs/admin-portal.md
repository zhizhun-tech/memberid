# MemberID Admin Portal

The static `memberid-admin-portal` build opens **组织管理** for platform
administrators and **身份管理 → 成员** for organization administrators.
The account menu provides **个人账户** at `/account`, **登录会话** at
`/session` and local sign-out. The portal is optional. The
[management CLI](management-cli.md) works independently.

The [information architecture](admin-portal-information-architecture.md)
describes the two management spaces. Platform administrators can open an
organization with **进入管理** and leave with **返回平台管理**. The `org`
query parameter identifies the selected organization. The signed-in
Member stays the same. Without a selected organization, the platform's
`/members` and `/history` search across organizations. Organization
administrators always work within their own organization.

## Organizations and Members

In an organization's **成员 → 自定义字段**, define a technical key and
display label. Edit labels in place. Review the affected Member count,
applications and mappings before permanent deletion. In **编辑资料 → 自定义字段**, save
or clear one Member value at a time. See [field identity and deletion](management-api.md#organization-member-fields).

On the shared SAML registration, use **额外输出属性** to set a key and
an output name. Changing a name preserves local rules. Removing the key
removes the corresponding mappings across organizations. On **应用接入**,
open the SP and choose **本组织的额外属性映射** for the local sources,
transformations and constants. Review [the resulting attributes](saml.md#additional-attributes)
before saving.

Open a Member and choose **编辑资料 → 工作资料** to maintain employee ID,
primary department, job title and hire date. Use **同步工作资料** on a saved
connection to select which fields it manages. Mapped fields display their
latest result and are read-only here. The time input uses the browser's
local time. Clear a value and save the profile to remove it. Review the
changed fields before confirming. See [work profile access and disclosure](management-api.md#member-work-profile).

Choose **撤销全部登录** on the Member profile and verify the organization
and Member before confirming. This affects all devices and offline access.
The Member can sign in again. Independent application sessions and tokens
checked offline may last until their own checks or expiry. Revoking your
own access also invalidates the grant that opened this portal.

Use **组织设置 → 基本信息** to review the selected organization's name, username policy,
login slug and administrator availability. Only the platform administrator
can create organizations, change their status or change a previously
assigned login slug. Changing an existing slug frees it for reuse.

To set up an administrator after **新建组织**, optionally set the organization
login name, then choose **配置管理员 → 添加管理员**. Select an existing
Member or use **新建成员**. For a new account, enter the login username,
choose **设置登录密码** and save the one-time result. Review and confirm
**授予管理权限** separately. The administrator can sign in with
`username@<organization ID>` and the password.

To enroll with a verified phone instead, save the request ID before submitting
the verified phone factor ID. After an interruption use the saved key
and identical input to reconcile the receipt. Ordinary creation has no
such guarantee. Check the organization list before trying again.

Under **身份管理 → 成员**, search by name, status or administrator assignment.
Use **平台管理 → 成员管理** for cross-organization search. Check both IDs
in the detail drawer. Selecting a different organization discards the old
page and its drafts without changing the signed-in Member. A manual unblock
does not undo a departure. Email changes compare the current revision
and do not verify mailbox ownership. A username change frees the previous
name. Only platform administrators can set or reset a password. Save the
one-time result before closing it. Never repeat a write after losing a
response without checking the current record and operation history.

### Directory sync review

In **成员 → 同步问题**, choose a Member to see the current profile and
edit local fields. For a mapped field, correct the value in the directory.
If the application lacks permission, grant it upstream and check the
employee's visibility. To manage the field locally instead, remove the
mapping for the connection. That change affects everyone who uses it
as their primary source.

Use **重试资料同步** to read all mapped fields for one Member now, or
wait for periodic reconciliation. Check the refreshed list for any
remaining problems. **补齐用户名** applies the connection's username
rule separately. If the source value is unavailable or the name is
taken, open the Member to set a username manually.

### Domain verification

Open **组织设置 → 域名验证** for the selected organization. Enter a domain
such as `example.test`, choose **添加域名** and copy the TXT name and value
into DNS. Choose **验证** once the record is visible. Retry after propagation
or a temporary DNS error. For an expired request use **放弃验证** and add
the name again to get a new value.

**移除** lists blocking references if the domain is in use. Clear those
bindings before releasing the name. A new owner must publish a fresh
[DNS challenge](management-api.md#organization-domains) after release.

Platform administrators can open **争议复核** on the verified owner's row,
review the affected bindings and enter a reason. **要求重新提供 DNS 证明**
shows a fresh TXT record to that organization. Use **核对 TXT 记录** to
check the result. **暂停使用** reserves the names while the dispute is
open. End the review to keep the domain or confirm loss to release it.
See [recovery for both organizations](management-api.md#reviewing-a-disputed-domain).

In OIDC or SAML application details, open **发布者域名 → 设置** to
choose a verified domain of the publishing organization. Choose **清除**
to remove the selection. Publication also works without a domain. During
enrollment compare the organization name and ID with the publisher domain.
During API approval check the API owner's domain separately from that of
the application publisher.

### Member access

- **凭据绑定** lists active and revoked bindings. Choose **从通讯录绑定**,
  search the organization's DingTalk or Feishu connection and confirm the
  employee and target Member. The employee can then sign in as that Member
  when eligible. Check any retained administrator role before binding.
  To release a login, first change **在职状态以谁为准** if the binding governs
  employment, then choose **撤销绑定**. These operations also work for a
  departed Member. If automatic creation is enabled, the next eligible login
  may create a separate Member. To prevent access, keep the binding and
  manually block the Member. Only platform administrators can look up
  and bind arbitrary existing factors by ID or revoke phone and password
  bindings.
- **在职管理** shows who determines the Member's employment status. For
  example, **在职状态以钉钉为准** means a confirmed departure from that DingTalk
  connection blocks all sign-in methods for the Member. To [change the
  source](member-lifecycle.md#administration), select **MemberID 管理员**
  or a verified connection under **在职状态以谁为准**, preview the impact
  and confirm. These controls also apply to your own Member. If you switch
  to local management, a later departure from that connection leaves other
  eligible methods and your administrator assignment available.
  With an enabled external authority you can preview **重新入职** even
  when the source still shows **离职**. Confirmation checks the employee
  with that authority. A failed check keeps the restriction. Review current
  assignments, especially administrator roles. Automatic reactivation can
  make them usable before manual review. Manual blocks remain in effect.
- **登录诊断** explains current sign-in conditions and admission for each
  application. Inspect a single result for visible groups and API policy.
  **登录授权** lists grants with their current scope evidence. Neither
  inspection signs in the Member or grants access.
- **带回执的更新** accepts a caller-supplied update ID. Save the ID before
  submitting. Look it up after an interruption. Reload the Member for
  current status because receipts describe the original acceptance.

## Groups and history

Use **成员组** to create a group, search the roster or select candidates.
Choose up to 50 additions and removals across pages. Preview the effects
before submitting. To move one Member between groups, start in **成员**
and open **所属成员组**. Submit the additions and removals together. Two
separate edits can lose access that one transfer would preserve.
Under **组设置**, review the application references and affected counts
before deleting a group. A new group with the same name starts empty.
After a conflict or an uncertain result, read the current roster and
[review again](management-api.md#groups-and-history-under-apiv1).

**审计日志** shows management and authentication events in the current
management space. Open it from the platform for all organizations. Member and
group detail also have scoped history tabs. Use the permanent ID to find
a deleted group. A recorded name is historical. Open an authentication
event to fetch the retained detail under the same scope as the list.
Time filters use the browser's local time.

## Identity providers

Open **身份源管理** in the target organization. Register the sign-in and
account-link callbacks separately with the upstream provider. When editing,
leave the secret empty to keep it. The provider type, tenant and application
ID are fixed. Create another source for a new application. Where at most one
DingTalk connection exists, **钉钉应用凭据** can configure it or rotate only
its credential.

On a saved source, **成员姓名** selects local management, the directory
name or, on Feishu, the English name. A missing English name falls back
to the directory name. Correct a mapped name in the directory. Removing
the mapping leaves the current name editable. The login username remains
independent.

**成员邮箱** selects local management, directory email or
enterprise email. The mapping applies to all Members whose employment is
managed by that source. Member details show the [effective source and sync
outcome](member-email.md). Correct a mapped email in the upstream directory.

For [Feishu events](feishu.md#directory-events), edit the saved source and
select **接收飞书通讯录事件** after verifying permissions. Clear it for polling only.
For Feishu or [DingTalk HTTP delivery](dingtalk.md#https-delivery), edit the saved
source. Copy **通讯录事件回调地址** and set both callback credentials together.
Leave both blank to preserve them. Changing the pair requires updating the
upstream application. The operator controls the installation delivery mode.

**检查已保存凭据** checks a stored credential. **检查通讯录** separately
tests directory access for a sample name. For DingTalk, review **离职记录**
separately. If denied, [grant the required read permission](dingtalk.md#check-directory-access)
and repeat the check. A successful credential check
alone does not establish directory access. Review each reported step.

To suspend sign-in temporarily, disable the connection. For permanent
removal, review the bound Members, loss of a last sign-in method and
administrator recovery. Deletion clears the saved credential and revokes
related bindings, sessions and grants. Members managed by the source move
to blocked local management. A changed impact requires a new preview.

### Employee import

Open **从通讯录添加** from the Member list of an ordinary organization.
The portal loads the visible connections immediately and selects a sole
source. Otherwise choose a connection by platform, name and client ID.
A search-only connection allows inspection without adding employees.
Select up to 50 distinct employees across searches and pages. Switching
the connection or organization clears the selection and pending reviews.

Use **预览名单** to review even one employee. Check proposed usernames,
skips, existing bindings and pending invitation or activation status.
Removing a row recomputes username conflicts for the remaining selection.
**确认添加** commits eligible rows individually. A successful row opens
the resulting Member through **查看成员**. Filter to new Members with
**仅显示新建成员**. No group or application access is assigned here.

If a response is lost, check the Member list before continuing. A completed
binding can appear as reuse on a fresh preview. **重新预览** checks only
unfinished rows and still requires explicit confirmation. For a provider
failure, give the operator the displayed operation and request reference.

## Personal identity

The header shows the active administrator and their home organization.
Open the account menu and choose **添加账号** to authorize another Member
through MemberID. The current account stays selected. Authorizing the same
Member again replaces that account's authorization. Choose **切换账号**
to search by Member or organization name or by either ID. Choose **显示 ID**
to inspect the full identifiers. Matching names in the same organization
show Member IDs even while searching. Choose **切换** to switch. A saved
account marked **需验证权限** is checked on selection.

On **个人账户**, choose **切换身份** to select a different administrator
bound to the phone used at sign-in. Check the organization, role and Member
ID, especially for identical names. Password and external-provider sign-ins
cannot switch by phone. Selecting an organization as a platform administrator
does not change the signed-in Member.

Save work in all tabs before adding, reauthorizing or switching accounts.
A successful change creates a new browser view. Other tabs return to the
current administrator's home on notification or when next visible. Missing
SSO or a consent requirement stops the shared-phone switch. Sign in
explicitly if needed. A failed switch leaves a still-valid session usable.

Choose **绑定登录方式** to sign in again as the current Member and open the
issuer's personal account page. Complete proof of ownership there. An
administrator cannot link an account for another Member.

## Review a sensitive change

Open **组织设置 → 管理员** or **平台设置 → 平台管理员**. Search the
administrator list to revoke a role, or choose **添加管理员** to search
other Members by name or ID. Check the name and both IDs before changing
management access. The portal omits removal of your own role.

If prompted, choose **验证身份** to sign in again as the same administrator
in a new tab. Return to the original tab and review the target again. Only
**确认提交** sends the reviewed change. An impact warning requires its own
review. **取消** discards the operation. If the verification tab closes early
or the target changes, cancel and query again. If submission is interrupted,
check the assignment and management history before starting another change.

## Manage applications

In **应用接入**, **所有方已接入** identifies the local use created during
registration. Use that entry for Member admission, sign-in or local SAML
disclosure. Manage shared callbacks and output names on the registration.
Owners need no second enrollment action. An external organization's
administrator still chooses whether to enroll.

**应用管理 → 注册的应用 → OIDC** lists registrations owned by the selected
organization. Search by name or ID, then verify the owner and client IDs.
An application with no login redirect needs client credentials enabled.
Registration alone does not grant management, provisioning or directory
access. System registrations remain read-only.

Use **允许接入** to let other organizations enroll. Changing back to
owner-only withdraws their enrollments and dependent grants. Use **暂停** for maintenance across all organizations. It blocks sign-in,
renewal and online token use while retaining Member approvals, service
permissions and hosting trust. **重新启用** lets eligible Members and
services resume within existing deadlines. An unexpired service API token
may work again. For suspected compromise, follow the [recovery steps](operations.md#pause-an-application-and-handle-suspected-compromise).
To end Member access,
[revoke grants explicitly](operations.md#inspect-and-revoke-oidc-grants).
Blocking sign-in in just one organization ends its grants for that application.

Save a newly issued or
rotated secret securely before closing the dialog. Rotation immediately
invalidates the previous credential. If the result is uncertain, check the
revision and history before deciding whether a new rotation is necessary.

Platform administrators can use **平台管理 → 应用管理** for installation-wide changes
such as preauthorization and evidence scope. New registrations there belong
to the system organization. **平台设置 → 私网退出地址** lists the platform's explicit
host, port and network exceptions for private back-channel logout delivery.
Review changes to the destination and network scope before confirmation.

Use **应用管理 → 使用的应用 → OIDC** in the consuming organization. Search the local list by
name or paste a complete client ID and choose **按 ID 查看接入** for a
published application. Confirm the publisher, recipient and inherited
sign-in policy before enrollment. An external application inherits the
organization default until an administrator explicitly allows or blocks
it. An owned application can inherit or block sign-in. System registrations
do not expose these policy controls.

Use **邮箱共享** for an interactive Member application. Choose **禁止共享**,
**由成员授权** or **由组织预授权** and review the change. New uses start with
Member consent. Upgraded uses start disabled. Disabling sharing can prevent
sign-in to an application that requires email. See [email sharing](management-api.md#oidc-email-sharing).

Under **认证方式**, a method must be allowed by the publisher and the local
organization. Search local identity providers by display name or stable ID.
Clearing a method's provider list allows every provider of that type.
The publisher's method list is
read-only for other organizations. **成员范围** allows everyone eligible or
limits sign-in to selected Members and groups. An empty selection admits
nobody. **核对成员** evaluates a saved rule against a Member. It also shows
the current sign-in diagnostics, method blockers and effective API access.
A rule match alone cannot establish eligibility to sign in.

**可见成员组** controls which groups appear to a directory reader.
This list grants neither sign-in nor directory access. Withdrawal ends
dependent access. After a conflict or re-enrollment, read the current
selection and review it again.

The OIDC and SAML registration details provide a **接入链接** for shared
applications. A platform administrator first selects the consuming
organization. Opening the link grants no access.
Check both organizations and confirm the change explicitly.

For OIDC the publisher controls where future login responses are sent.
An edit under **登录回调地址** takes effect across enrolled organizations.
Adding a destination does not require another enrollment or API approval.
Review [in-flight login behavior](oidc.md#changing-login-callbacks) before
removing an address.

Use **应用管理 → 注册的应用 → SAML** to inspect issuer metadata, certificate status and paged
service provider registrations. Verify the entity ID, ACS and public
signing certificates. Never paste a private key. Review unsigned request
acceptance, consent, attributes and the Username rules for each participating
organization. A missing required rule blocks sign-in. Restricting sharing
can remove external enrollments and their rules. Disable for a temporary
pause. Retirement permanently reserves the entity ID and subject mappings.

Use **应用管理 → 使用的应用 → SAML** to inspect a shared application by its registration ID.
Confirm the publisher, enable the application and set local authentication
and admission. An enrolled organization can select a Member under **成员 NameID**.
Reading does not allocate a subject. Preallocation reserves it permanently.
Withdrawal blocks new sign-ins and does not sign out an existing SP session.
See [SAML sharing and Username rules](saml.md).

### Directory grants

Open **授权管理 → 目录授权** in the organization disclosing data. Filter
by exact client ID, status or configured permission. The list includes
disabled registrations and decisions awaiting review. Compare names and
permanent IDs for the application, its owner and the acting organization.
The owner's list does not aggregate customer grants.

For a first grant, open a client with Client Credentials enabled under
**注册的应用 → OIDC → 查看 → 目录授权** or use **使用的应用 → OIDC → 接入详情 → 目录授权**
for an enrolled client. Both open the same review. Check configured and
effective rights separately. Enabling credentials alone grants no rights.
Blocking sign-in does not block directory reads.

- **仅按 ID 查姓名** resolves known Member IDs. **完整读取** allows
  searching and listing even Members who never signed in to the app.
- **读取所选成员组** exposes only group names and IDs. Inspect the
  selection before granting access. An empty selection exposes no groups.
  Edit it in **OIDC 接入 → 可见成员组**.
- Only the application owner can enable **读取接入组织**. This discloses
  the owner and current consumer organizations, including those blocking
  sign-in. It grants no access to a consumer's Member directory.

For **待审核**, inspect the historical reason for each permission. Revocation
discards the pending record and preserves independent grants. A new enrollment
reveals the organization to the owner and explicitly blocks login. Approving
Member access after a separate enrollment preserves its login policy.
Review the exact change before confirming. To revoke ordinary access, turn
off the relevant rights even if the client is disabled. Withdrawing the
enrollment also ends dependent sign-in and authorization.

After a conflict, close the failed confirmation and choose **刷新授权**.
The form keeps edited fields and incorporates current values for untouched
rights. Compare the draft with the refreshed record before confirming again.
After a lost response check operation history first. See the equivalent
[CLI decisions](management-cli.md#directory-grant-review).

### API authorization

- In **API 资源**, register the API with named scopes and descriptions.
  For delegated access, select **委托权限同意人**. Choosing **仅管理员可同意**
  ends personal approvals for this permission. In the consuming organization,
  approve on behalf of eligible Members and review whether offline access
  is included. See [who can consent](management-api.md#who-can-consent).
  Leave the custom URI blank for the generated default. For an HTTPS
  identifier, use **验证组织域名** to verify the API owner's domain in a
  separate tab, then return to the registration form. Open an enabled API
  and choose **添加自定义 URI** to keep both names during a migration.
  **替换** releases the previous name immediately. **移除** releases
  only the selected name. Review the affected permissions and remaining
  URIs before saving. See [changing custom identifiers](management-api.md#changing-custom-https-identifiers).
  Check the revision before saving changes. **停用** pauses issuance and
  online validation. **启用** lets valid permissions work again without new
  approvals. For a permanent withdrawal revoke the affected permissions
  or credentials separately. Use **令牌查询凭据** to set each verifier's deployment
  name and organizations. Review broad coverage carefully. Save the ID and
  secret once. For rolling deployments, inspect both generations, recent
  usage and the deadline before finishing or cancelling a staged rotation.
  Revoking one credential leaves the other's deadline intact.
- Use **移入回收站** to delete an API. Disabled APIs stay under **已注册**.
  In **回收站**, check the deadline and prior state. **恢复 API** restores
  that state before the deadline. **永久删除** releases the custom URIs
  and permanently removes access. [Review the impact](management-api.md#recovering-a-deleted-api)
  before confirming.
- In **授权管理 → API 授权**, use **本组织的委托权限同意策略** to choose
  who can give new consent. New and upgraded organizations start with
  administrators only. Already granted consent continues until independently withdrawn.
  The consumer review shows administrator requirements and withdrawals.
- From an interactive OIDC application's details, open **应用 API 权限**.
  An enrolled organization can also enter the application ID alone in
  **授权管理 → API 授权**. Compare **应用声明** with **本组织批准**.
  **应用已暂停** and **API 已暂停** identify paused registrations. Both
  entry points still allow permission changes. Preview shows no eligible
  permissions until both registrations are enabled.
  Choose **查看与编辑** or enter the API resource ID to review another API.
  An enrolled organization can review an offered permission marked
  **未声明** and approve it without changing the application's configuration.
  Change **静态权限声明** to update the application configuration. To revoke
  existing approval, change the consuming organization's decision separately.
- For the same application, use **组织同意** and **个人同意** to see
  [current approvals](management-api.md#review-an-applications-delegated-consent)
  in the selected organization. On a personal row choose **撤销个人同意**.
  Check the Member, permission and remaining organization coverage before
  confirming. Online-only coverage cannot authorize offline renewal.
  Check operation history after a lost response. An offline verifier can
  accept an already issued token until expiry.
- In a Member's Grant details, **查看本次授权的原始 API 权限** limits the
  result to the original grant. Permissions approved later for the same
  application appear in the consent views even if this grant began with
  no API permissions.
- New delegated permissions allow requests by default.
  The API owner can set **委托权限申请** for each permission. To override
  these defaults for one application, clear **遵循 API 默认规则** and select
  only the permissions it may request. An empty list denies all requests.
  Select **遵循 API 默认规则** again to reset that application. The client
  owner selects the requested permissions. Each scope newly selected by
  the consuming organization starts at
  **所有符合条件的成员**. Keep the defaults or restrict individual scopes
  under **设置范围** and confirm together. Existing lists stay in place.
  An empty restricted list
  admits nobody. Choose Members and groups by name or ID. Bulk changes
  can replace or extend lists. A departed Member cannot use an assignment
  until eligible again. Compare the current and proposed
  lists and preview eligibility for a Member before saving. A preview grants
  no access. Adding a permission clears the individual consent waiver.
  After a conflict, read the current review before preparing a new change.
- In **授权管理 → API 委托**, the consumer proposes the source scope and target scopes.
  Give the resulting ID to the other participants. Each organization must
  review all of its roles. For a dedicated actor only the source approval
  shows the credential. For a service actor choose the exact Application
  Identity or Service Account, authenticated client and applicable binding.
  Verify the initiating Application separately. A service actor uses its
  current credential. Withdrawal is permanent.

See the [management API](management-api.md#api-access-decisions) for
decision lifetimes, revocation and credential recovery.

### Service administration

Open an organization and choose **身份管理 → 服务身份**. Use **服务账号**
to create an account or open its details. Creation gives no client or access.
Check the organization and permanent subject ID before editing. The same
name can be used by more than one installation.

| Task | Where to work | What to check |
| --- | --- | --- |
| Connect an Application | **应用身份服务访问** | Look up the Application ID. Confirm its controller and the local Application Identity. Approval here does not turn on Member login or management access. |
| Approve a host | **服务账号 → 查看详情 → 托管信任** | Check the exact Application, account and common approved permissions. A binding has no permission editor. Withdraw this pair to keep other hosts and the direct client. |
| Register an installation | **安装登记** for a new account, or **安装登记** in an existing account | Keep the registration ID. Paste only the installation's public key. Compare fingerprints, deliver the challenge securely once, then enter the independently obtained fingerprint and signature. Only the initiating administrator can activate. After loss, cancellation, lockout or expiry, review the receipt and prepare a fresh invitation. |
| Rotate one key | **服务账号 → 查看详情 → 直属客户端** or **应用管理 → 注册的应用 → OIDC → 查看详情 → 服务凭据** | Check the fingerprint and affected organizations, hosts or permissions. Register the new public key with a 1–60 minute overlap. Switch deployments, verify traffic and retire the old key. Cancellation requires a live overlap. Mark a compromised key separately to block its tokens online. |
| Grant autonomous access | **应用权限** | Use the client ID and API ID for the API owner, client controller and consumer decisions. Then use the local subject ID and API ID for the subject decision. Compare all affected paths. Clear selected permissions to withdraw. A wider subject grant can immediately expand access through a trusted host. |
| Approve enrolled installations | **批量审批** | Choose one API and approval step. Enter the consuming organization, additional scope names and up to 100 direct client IDs. Expand rows to inspect paths, select the exact recipients and confirm. Use the API and batch IDs to retrieve the [receipt](management-api.md#batch-approval-for-enrolled-installations). Review changed entries again. |
| Investigate a failure | **访问与记录** and **审计日志** | Check suspension, client availability, expired keys, missing trust and API decisions. Compare issuing client, binding and acting subject with the Member and initiating Application on delegated calls. The latest 20 issuances are historical evidence. Use introspection for current authorization. |

Review the impact before suspension or retirement. Retiring a direct client
leaves the account and its hosts in place. Retiring the account ends all its
paths permanently. After a conflict check the refreshed record before
submitting a new decision. See the [CLI workflow](management-cli.md#service-administration)
and [installation protocol](management-api.md#installation-enrollment).

### Application identities

In **身份管理 → 应用身份** or **平台设置 → 应用身份授权**, select an application or enter its full client ID. Inspect
the client and acting organization before granting
administrative access. A system organization assignment grants platform
authority. On other organizations, review individual provider access
separately. A bulk DingTalk grant replaces existing direct settings for
current connections. Turning it off deletes all DingTalk permissions for
this application in the organization, including individually set rights.
New connections do not inherit direct permissions. Removing direct access
leaves the administrator role intact. Revoking the role leaves separate
direct permissions intact.

## Build from a clean checkout

Use the repository's [Node.js and npm versions](../CONTRIBUTING.md#setup)
from the root. This sequence uses the browser contract without a Go build.

```sh
npm --prefix contracts ci --ignore-scripts
npm --prefix contracts run generate -- --bff
npm --prefix portal ci --ignore-scripts
npm --prefix portal test
npm --prefix portal run build
```

The generated path types come from the versioned [BFF contract](../internal/contracts/bff.json).
The portal calls those paths with `openapi-fetch`. The portal uses Ant Design's
default theme and a shared `ConfigProvider` for the Chinese locale.
The issuer styles its own login page independently. All portal rendering
takes place in the browser.

## Serve at the BFF origin

Set up the [BFF](portal-bff.md) and its client registration first. Publish
only `portal/dist/`, including `NOTICES.txt`. Do not copy any installation
files, environment variables, client credentials or databases into it.
Serve at the root of the configured HTTPS portal origin. For example, with
Caddy and a BFF listening on loopback on the same host:

```caddyfile
admin.example.test {
    header Referrer-Policy no-referrer
    header X-Content-Type-Options nosniff
    @backend path /auth /auth/* /bff/v1 /bff/v1/*
    handle @backend {
        reverse_proxy 127.0.0.1:8083
    }
    handle {
        root * /srv/memberid-admin-portal
        header Cache-Control no-store
        header Content-Security-Policy "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'"
        try_files {path} /index.html
        file_server
    }
}
```

Keep the original Host and Origin. Never cache BFF traffic, record callback
queries or log authorization data, request bodies or cookies. The static
policy permits Ant Design's runtime styles. Configure a separate policy for
BFF documentation if enabled. Confirm that an unknown `/bff/v1/` route returns
a backend error and a direct navigation to `/session` loads the portal.

## Session behavior

The portal starts authorization by navigating to `/auth/login` with a local
return path. It reads `/bff/v1/session` before displaying protected content.
Only the opaque HttpOnly cookie and a tab's in-memory CSRF value accompany
browser operations. The BFF owns all OAuth credentials. A session read or
focus change never renews idle time. Trusted foreground interactions report
activity at most once per 15 seconds, with no trailing report.

The page checks access on startup, return to the foreground, page
restoration and trusted activity. Overlapping reads share one check.
Warning and expiry timers operate locally. An unattended tab sends no
periodic session requests, including when a token expires. On a subsequent
request the BFF can silently renew a token with five minutes or less left,
including after expiry, for a view with its original CSRF value. It checks
current authority before use. This renewal window displays no warning. A new view without that value must
sign in again if renewal is needed.

These checks leave the four-hour idle deadline and the 24-hour limit from
original authentication unchanged. The page uses the earlier server deadline,
accounting for round-trip time. During the last five minutes before idle
expiry, **继续使用** reports foreground use. An absolute expiry warning asks
the administrator to save changes. It offers no extension.

If access is revoked remotely or your permissions change while you are viewing
a page, information already on the screen may remain visible until the next
session check or the local session deadline, whichever comes first. The portal
hides protected content when the session expires and rechecks access when
you return to a suspended tab. The server checks every protected request and
rejects any operation you are no longer authorized to perform. A logout
notification received by the backend cannot clear an open browser tab on its
own. Lock your screen when stepping away.

A hidden page or an outage shields the workspace and dialogs. A successful
read for the same identity preserves drafts and focus. **重试** only checks the
session. A stale tab, permission loss, expiry or sign-out discards the
workspace and aborts its outstanding requests. Cross-tab messages request a
new check without carrying identity or credentials. A stale view starts a
fresh document at home. Check the name and organization before entering
the changes again. Check history first if a submitted change had no
confirmed result. The portal never resubmits a write on account change.

**退出登录** ends only the active local session and schedules revocation
of its grant. Use **切换账号** on the sign-in page to choose another saved
administrator explicitly. No remaining account is selected automatically.
Other browser profiles, CLI terminals and applications are independent. Signing out of MemberID
elsewhere ends the portal session when a verified logout event arrives.
If delivery fails, the portal can remain active until local expiry or
explicit revocation. Other issuer sessions remain independent. An interrupted logout
requires an explicit retry.

## Browser verification

See the [multi-account acceptance record](multi-account-acceptance.md#portal-tabs)
for the two-tab and independent browser results.

Use a disposable HTTPS installation with separate issuer, management and
portal origins and synthetic administrators. In a clean browser profile:

1. Open `/session`, use the keyboard to sign in and verify the callback
   returns to that page. Check the cookie flags and confirm no management
   requests, bearer credentials or identity data in browser storage.
2. Check both pages at 320 CSS pixels and at desktop width. Verify keyboard
   focus, readable text and error announcements. While editing, hide and
   resume the tab. Check that the input, selection and focus survive.
3. Interrupt the session endpoint. Confirm the page hides account details
   and offers a retry. Restore connectivity and check that recovery uses a
   read. Inspect the network for background activity writes.
4. Add a second administrator. Edit a form in one tab and switch in another.
   Return to the first tab and verify the new administrator, home page and
   cleared draft. Repeat in reverse. Check an independent browser profile.
   Sign out and explicitly select the remaining account on the sign-in page.
   Check that no old response or unsent change crosses the switch.
5. After five minutes, start an administrator change and cancel. Repeat,
   verify in the other tab and check the original role is still present.
   Submit once by keyboard and query the Member again.
