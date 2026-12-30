# Member account linking

MemberID hosts self-service pages for linking a freshly verified phone, DingTalk, or Feishu identity to an existing Member. It uses MemberID's own browser session and current binding eligibility. It needs no application-specific roles, management API credential, or special identity-evidence scope. This is account functionality, not an alternative login, token, or refresh protocol.

## Choose a personal account

Open `/login` to see the accounts held by this browser. Each Member appears once in this issuer, even after repeated verification. Choose **Switch account** to change the active personal account across tabs. Shared phone bindings can supply separate Members. Only the active Member can open their self-service pages. The `memberId` in a link or form identifies the expected account and cannot switch the session. Reopen a form after switching. If the selected sign-in expires or is revoked, choose another explicitly.

## Manage sign-in methods

Use **Add account** to sign in to another Member. The current account stays active until you choose **Switch account**. Repeating a sign-in for the same Member keeps a single row.

Choose **Manage sign-in methods** on the active account or open **Methods**. From an organization's personal sign-in page, **Link a sign-in method** prompts you to sign in with an existing method first. If the intended account is already active, follow the link with its name. For another account, choose it in **Accounts** first. Ordinary provider sign-in still follows the organization's provisioning policy.

Check the Member, organization and login username, when set, before choosing **Verify and link**. If several applications are available, select the configured application by name. Cancel before verification to return to the same Member's settings.

**Methods** shows the login username, whether a password has been set, and the existing bindings. **Used for this sign-in** identifies the original verification. Phone numbers are masked after submission. Completing a link keeps the same account selected. Choose **View sign-in methods** to check the result.

If fresh authentication is required while linking, choose **Sign in again in a new tab**, verify the same Member, then return to the original tab and choose **Reopen account page**. MemberID checks the active Member and any registered return destination again. It never submits the earlier action automatically.

## Change your password

Under **Methods**, choose **Change password** for the active account. Enter
your current password and a different new one. Use 15–128 Unicode characters.
Spaces count, including at the beginning and end. You can paste a password,
use a password manager or choose **Show passwords** to check both entries.

The change is optional and available only after a [local password has been
issued](administration.md#organization-scoped-passwords). You can sign in
with another method. Your current password verifies this change even if you
signed in more than five minutes ago. It does not refresh your sign-in for
other operations. Password checks share the sign-in attempt limit.

Use the new password next time. Existing sign-ins, application grants and
their deadlines remain unchanged. Choose **Manage sign-ins** to review
activity and end access on other devices.

## Sign out of one browser sign-in

Open `/login` to review live sign-ins in this browser. Each row shows the Member and organization. When both names match another row, check the Member ID shown next to the name. Expand **Account details** to inspect IDs and sign out. If an account has several methods, open **Method details** for the one you want to end.

- **Sign out method** ends this factor's repeated verifications in the browser, including any shared use by other Members. Other verified methods remain available.
- **Sign out of this account** removes the selected Member from every applicable sign-in held here. A shared phone still works for other Members and for independent factor-only sessions. The removed Member must verify again.
- **Sign out of all accounts** ends every sign-in held here. No action chooses a replacement for an account that has been signed out.

The review names the scope, lists the affected Members with expandable IDs and separates grants that end from offline access. Repeated verifications of the same method show the number of sign-ins that will end. **Stay signed in** cancels the review without switching accounts. After confirmation, the account center refreshes the available accounts. If the reviewed set changes or confirmation expires, reopen the list and review it again. A relying party logout hint still addresses only the associated sign-in. The confirmation lists affected Member choices, alternative verifications and active MemberID grants grouped by application and Member. Application policies determine which alternatives are usable. An organization-specific chooser shows the effects for that organization and links to the full browser view.

Confirmation ends the reviewed browser access, pending authorizations and dependent online grants within that scope. It also covers grants added between review and confirmation. MemberID queues back-channel logout where configured. Each application manages its own sessions and can revoke its interactive grants on receipt. Delivery can fail. To end independent offline access use **My sign-ins**. Offline token validators can accept previously issued tokens until expiry.

Other sign-ins, including ones on other devices, keep their original lifetimes. The credential stays linked and the upstream provider keeps its own session. After sign-out, the chooser recalculates which methods can still represent each Member. A pending authorization tied to the ended sign-in cannot switch to another method.

## My sign-ins

**Recent activity** shows up to 20 entries at a time for the selected
Member and organization. Use **Older activity** for earlier entries.
The same five-minute authentication check applies. After switching accounts
or signing in again, reopen **Sign-ins** to start a fresh page.

Verification, OIDC grant issuance and SAML assertion issuance are separate
steps. A rejection can follow a successful verification. An incorrect
password identifies the account targeted, while the person who entered it
remains unknown. Attempts without a reliable target, including ambiguous
phone attempts, are omitted. Events can be delayed, missing or outside the
[retention period](authentication-events.md#storage-and-retention).

History remains visible after a session ends. It cannot confirm whether
an app session exists. Use the sign-in controls above it to review or end
access. If history is unavailable, these controls remain available.

Open **Sign-ins** in the account center to view **My sign-ins** at `/account/sign-ins` with the active `+"`memberId`"+`. Each sign-in lists its own app grants and distinguishes online and offline access. The page marks the current sign-in and other sign-ins held in this browser. A signed-out or expired browser sign-in stays visible while one of its grants has a valid Refresh Token.

The page and its action receipts identify the organization and Member by name and ID. A receipt says whether this browser stayed signed in. Other Members are named only when the caller holds the original live browser session, that session actually granted access for those Members, and their original bindings are still eligible. Remote sessions do not disclose other identities or applications.

**Revoke all sign-ins** requires confirmation and fresh authentication for the displayed Member. It ends that Member’s access on this browser and every other device, including offline grants after browser expiry. Other Members sharing a phone or browser keep their access. The Member can sign in again with their existing methods. Earlier codes and grants cannot restore access. MemberID queues logout for participating applications. Independent app sessions and offline token verification may continue until their own checks or expiry.

Managing this Member’s sign-ins through **My sign-ins** requires a fresh authentication within five minutes for this Member in their organization. **End this sign-in** ends the selected browser session and all its OIDC grants atomically. **Revoke this app grant** stops renewal for one grant. Other devices keep their own sessions. Ending the session queues [back-channel logout](oidc.md#back-channel-logout) for participating apps. Apps manage their local sessions, and services validating issued access tokens offline may accept them until expiry.

One SSO session can hold grants for independent Members or a factor-only application. In those cases the page shows only the selected Member’s grants and offers individual revocation. Schema 41 and earlier did not record the originating Member. After upgrading, authenticate again to use this view. Historical grants remain individually manageable; an expired historical session can also be ended when all its grants belong to this Member. Existing sessions with no recorded Member or Member grant cannot be attributed to an account.

## Application permissions

Choose **Access** in the account center to review `/account/permissions?memberId=<member-id>` after recent authentication. Each application lists its permissions and recipients. Personal approval and any independent organization approval show their own online or offline scope.

Withdrawing personal approval affects all devices. An independent organization approval can continue to cover an API permission. Withdrawing required identity or delegation permissions ends dependent grants. To end a single grant while preserving approvals, use **Sign-ins**. See [OIDC consent](oidc.md) for the effects on issued tokens and renewal.

## Choose a login username

When the organization [enables self-service](admin-portal.md), a Member authenticated within the last five minutes can set a first local username at `/account?memberId=<member-id>`. The default is off for both new and upgraded organizations. While off the page hides the form and rejects submissions, including forms opened before the change. The name is unique within the selected organization and is displayed in lowercase. The form is bound to the selected Member, source binding, browser and session. Concurrent first assignments share the same reservation as administrator provisioning.

Choosing a name does not issue a password. A platform administrator or installation operator can [issue the first password](administration.md#organization-scoped-passwords) for that name. Once a username exists, the account page displays it. Ask an administrator of the organization to rename it. Administrators also use the Admin Portal for later changes to their own names.

## Open the page

For phone linking, enable the optional [phone adapter](phone-authentication.md). It currently supports mainland China mobile numbers. For DingTalk linking, enable the DingTalk login adapter, configure the organization's application, and register `<issuer>/account/dingtalk/callback` as an exact DingTalk callback in addition to the ordinary login callback. The application needs the same corporation and directory permissions as [DingTalk login](dingtalk.md). For Feishu, enable its adapter, configure an enabled application for the organization, and register `<issuer>/account/feishu/callback` as an additional exact callback in the Feishu application security settings. It uses the same tenant and UserInfo permissions as [Feishu login](feishu.md). Feishu linking is limited to ordinary organizations.

After authenticating through a registered OIDC application, navigate to:

```text
<issuer>/account/link/phone?memberId=<member-id>
<issuer>/account/link/dingtalk?memberId=<member-id>
<issuer>/account/link/feishu?memberId=<member-id>
```

The selected Member must already be eligible through the browser session's verified factor. MemberID checks the explicit binding and displays the organization's name and identifier and the Member's name and identifier before starting verification. A caller-supplied Member identifier never establishes ownership. No session or an ineligible Member produces a generic error without exposing another Member's details.

To return to a relying party, register a separate exact account destination with `memberid-operator client add --account-return <url>` (or the corresponding client configuration), then supply both `client_id` and `returnUri`. URL-encode their values:

```text
<issuer>/account/link/dingtalk?memberId=<member-id>&client_id=<client-id>&returnUri=<encoded-account-url>
```

The client must use the Member subject profile and allow that organization. Only `accountReturnUris` authorizes the destination: OIDC callbacks, logout destinations, prefixes, and arbitrary URLs are not accepted. Supplying only a return URL is invalid. Both parameters may be omitted for a MemberID-only page with no external return link. The page does not redirect automatically after linking; the user can inspect the result and follow the registered return link. It transports no access token, provider token, authentication proof, or new login session to that destination.

## Verification and lifetime

Linking requires a MemberID session authenticated within the preceding five minutes, both when starting and when committing the binding. An older session can view the page but must authenticate again through a registered application before linking. An RP can request fresh authentication through standard OIDC `prompt=login` or `max_age`; a Refresh Token does not reset `auth_time` or satisfy this requirement. The five-minute rule is MemberID account policy, not an OIDC requirement.

The pages keep identity fields, verification controls, action buttons, and feedback areas in stable positions. The phone number and code fields remain mounted throughout verification; cancel a pending attempt to edit the accepted number. A fresh form is bound to the browser, session, selected Member, original binding, client, and return destination. Same-origin form submissions require its CSRF value. Account forms expire after five minutes; external provider attempts also use random, hashed upstream state. Reopening the same pending flow preserves its cancellation action. Starting a newer flow for the same session and Member cancels older forms and attempts.

### DingTalk

For both sign-in and linking, an interrupted DingTalk or Feishu callback explains how to return to the original window. A different browser cannot confirm whether the request exists or continue it. If the original window is gone, start sign-in again from the application or reopen the intended Member account for linking. Refreshing a callback cannot restore a session.

When the browser and pending operation are verified, the recovery button cancels the previous attempt using the original form’s CSRF protection. It returns to the sign-in options or account linking form. A new attempt requires fresh provider authorization. Linking rechecks the session, Member, original binding, registered return destination and recent authentication. No callback parameters are forwarded.

The callback requires the same browser and current MemberID session. State is consumed atomically before contacting DingTalk. Replay, concurrent callbacks, wrong browsers, canceled attempts, expired forms, and failed responses cannot reuse it. A failed verification can be canceled and restarted. The provider must freshly establish the configured corporation and consistent internal-employee identifiers. Linking uses the same [employee, organization and application checks](dingtalk.md#employee-verification-during-directory-changes) as sign-in. Another employee's departure leaves an eligible link in progress.

After provider I/O, one transaction rechecks the session, request, current factor and binding, organization, Member eligibility, and current client return policy before applying the link. Session revocation, source-factor disablement, binding revocation, departure, manual block, cancellation, or a changed provider configuration prevents an in-flight link from committing. Partial failure leaves no new factor, binding, or admitted identity.

### Feishu

Feishu uses the same authenticated account form and final transaction checks as DingTalk, with a separate callback and provider-specific evidence. Select an enabled Feishu application belonging to the selected Member's organization. The server binds its configuration, authorization, and organization revisions to random hashed single-use state and a PKCE S256 verifier. It consumes state before upstream I/O, clears the stored verifier, exchanges the code with the exact account callback, and fetches UserInfo. The returned tenant key must exactly match the configured tenant; the open ID is interpreted only in that application's namespace.

Canceling an attempt, denying upstream authorization, a failed exchange, or an expired form leaves existing identities and grants intact. After failure, cancel and restart to obtain fresh state and PKCE. A conflicting identity or occupied application slot produces an explicit failure. After [release](directory-synchronization.md#choosing-a-member-on-return), fresh verification can create a separate binding. Other unoccupied Feishu application slots remain available. No phone, email, or name matching participates in this decision.

### Phone

Sending a code first reserves the form in PostgreSQL so concurrent submissions cannot send twice. The same [phone verification service](phone-authentication.md#verification-state) binds the challenge to this account request and stores only its keyed HMAC. Login challenges and other account forms cannot redeem it. Reopening a pending request preserves its accepted phone number and cancellation action. Delivery failures retain rate limits and require cancellation before a new attempt; cancellation during delivery cannot revive the old form.

Verification consumes the SMS challenge, creates or checks the active phone factor, checks the original Member association, inserts the binding, and completes the account request in one transaction. Failed writes roll back together. Incorrect codes persist their attempt counts without attempting a binding. The current session, fresh authentication, browser/CSRF, request expiry, original factor and binding, organization, Member, stored application-authorization eligibility, and registered return destination must still be valid. Self-service never accepts an account identifier or target number from the verification submission as new binding evidence.

The result is a completed account operation, not a reusable phone-authentication credential. It does not issue tokens or create a new login. A failed, expired, canceled, conflicting, or replayed request cannot add a partial binding.

## Identity and session effects

The Member's identifier and locally managed display name remain unchanged. The same verified phone or provider person may link to separate Members in different organizations. DingTalk bindings use independent provider namespaces; phone bindings keep each organization's Member distinct. Matching contacts or names never merge identities. A provider identity already bound to another Member in the organization is a conflict. Self-service cannot replace an occupied factor slot, restore a revoked binding, remove a factor, or transfer one between Members. Operators handle those administrative decisions through the separate management interface.

Successful linking adds the verified factor binding to the selected Member. It does not change the source session, create an OIDC grant, reset authentication time, extend deadlines, or replace the current browser cookie. Existing grants retain their original factor provenance and limits; subsequent eligibility checks observe the new binding and applicable directory evidence. A later standard login with the linked factor resolves to the same Member subject in that organization. The result page offers the registered return link when supplied.

See [database upgrades](database-upgrades.md) for the supported schema and migration procedure. Existing login sessions and grants retain their normal lifetimes within a compatible installation. Account requests become eligible for cleanup after five minutes. The running authentication process removes them during normal expiry cleanup; removing an expired session also removes its account requests. No upstream authorization code or provider token is stored in these requests.

## Validation boundary

Automated HTTP and disposable-PostgreSQL tests cover real forms and callbacks, phone attempt limits, atomic verification rollback, cancellation during SMS delivery, CSRF, browser and session binding, exact return validation, fresh authentication, cancellation, concurrent replay, failed upstream verification, eligibility changes during provider I/O, binding conflicts, distinct organizations, stable OIDC subjects, and original session/grant preservation. Feishu HTTP/database regressions additionally cover PKCE, wrong tenant and application selection, cross-organization requests, source changes during upstream I/O, conflicting and released slots, concurrent callbacks, unchanged sessions/grants, and stable OIDC subjects and SP-specific SAML NameIDs. These checks simulate SMS delivery, DingTalk, and Feishu and do not establish real upstream authorization or live GitLab acceptance.

### Browser regression: external authorization redirects

Keep the original browser window open for both sign-in and linking. After
scanning a desktop QR code, return to that desktop window. When approving
on the same phone, return to the browser or in-app window that started the
operation. If the window is gone, restart sign-in or reopen the intended
Member's account and start linking again. Verify actual QR approval, mobile
app switching and embedded browser behavior with each provider's client.

Feishu sign-in and account linking finish the form POST on MemberID and open a new top-level navigation to the authorization endpoint. Further redirects by Feishu do not require changes to the MemberID form policy. The page includes a **Continue to Feishu** link and a link back to the pending operation. Reopen that operation to cancel verification and start again. DingTalk still uses its provider-specific form redirect.

Run `go generate ./internal/contracts` to prepare the integration package. Set `MEMBERID_TEST_BROWSER` to the path of a Chromium or Edge executable and run `go test -tags integration ./internal/oidcprovider -run TestFeishuTopLevelBrowser` with an isolated PostgreSQL fixture. The test exercises both forms in fresh browser profiles. Synthetic authorization responses redirect through a second origin and return to the real MemberID callback.

On 2026-11-16, Chrome inspection of the production handlers and templates in an
isolated HTTPS fixture reached both provider origins with synthetic applications.
The old Feishu policy control stayed on the form despite a server-side 303;
the corrected policy reached Feishu's invalid-application page. DingTalk reached
its corresponding application-error page. No real provider login was performed.

## Scoped self-service authorization

Account views and final phone/DingTalk/Feishu binding creation use the shared
[scope/action evaluator](management-permissions.md). The server constructs an
account principal from the authenticated SSO session and selected Member's source
binding. Authorization resolves current session and binding evidence and permits
only `get` of that Member's fixed account-page context and `create` on its binding
collection. It grants no Admin Portal directories, Member updates, unbinding, or access
to other Members that happen to share the source factor. Administrator assignments
do not expand this account context.

The final check occurs after target verification and before the binding write.
Existing browser, request, source freshness, client, conflict and replay checks
remain required. The initial page does not reserve permission for the later
commit. Subjects, authentication time, grants and token lifetimes are unchanged.

Administrators can start this flow from their own Member detail in the Admin Portal using **绑定本人的登录方式**. It first requests fresh authentication and rejects a different returned Member. The public `/account?memberId=...` chooser also independently checks session freshness and Member evidence, then links to the existing phone, DingTalk or Feishu flows supported by that installation and organization. It accepts no return destination and does not establish a binding itself.
