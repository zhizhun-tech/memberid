# Preparing an assignment before first sign-in

This design for [#524](https://github.com/zhizhun-tech/memberid/issues/524)
uses an ordinary Member OIDC application. The application stores a proposed
business role as **pending** and decides who may prepare or approve it.
Exclude pending entries from every access decision, including background jobs.
MemberID stores no application role and this design adds no endpoint or claim.

## What the application needs

An organization can own or enroll in the application without granting
[Member directory access](management-api.md#read-an-organizations-member-directory).
Conversely, an application can have directory access without enrollment.
The [organization lookup specified in #575](https://github.com/zhizhun-tech/memberid/issues/575)
covers only the relationship to the calling client. A temporary sign-in block
can leave that relationship intact. With only a Member directory grant, the
backend cannot verify enrollment. If it lacks an authorized source for this
check, stop before saving.

| Step | Evidence and decision |
| --- | --- |
| Select | Check the operator's local authority and the organization's relationship to this client. Use the backend's organization-specific directory grant to search. Show `displayName` and `memberId` to distinguish namesakes. Bind the choice to the configured issuer, client, organization and exact Member ID. |
| Save pending | Recheck the operator and relationship. Resolve the selection with `GET /v1/organizations/{organizationId}/member-directory/{memberId}`. A matching ID confirms existence even if no binding qualifies yet. If enrollment or read access was withdrawn since selection, the ID is missing or a check fails, reject the save. Never fall back to a search result. |
| First use | Require a successful [OIDC sign-in](oidc.md#login-and-independent-subjects) for this client. Match the validated `(iss, sub)` and `org_id` to the stored issuer, Member ID and organization. Recheck the relationship and [candidate eligibility](management-api.md#candidate-member-eligibility) with `POST /v1/organizations/{organizationId}/member-eligibility`. Require the selected ID in the result and current application approval before enabling the role. |

These checks capture separate snapshots. If a required fact is unavailable,
keep any existing proposal inactive and retry the check. A successful empty
`eligibleMemberIds` means no candidate qualified. It reveals no reason.
A positive result establishes a usable binding under stored eligibility rules.
It cannot establish admission to this client or validate a session.

## Example and limits

An application prepares a reviewer role for Lin in North. A separately
authorized [Feishu provisioning](feishu.md#prepare-employees) operation can
return a Member ID with `waiting` set to `acceptance` or `activation`.
The Member directory returns only ID and name. An application needs neither
provisioning rights nor the invitation status to prepare the role.

- **Activation.** Verified activation preserves Lin's Member ID. Run the
  first-use checks before enabling the role. A rename changes only the label.
- **Withdrawal.** If the inviting connection is authoritative, confirmed
  withdrawal triggers the [departure rules](member-lifecycle.md#departure-and-return).
  Lin can still appear in the directory. Cancel the proposal if the application
  learns that the invitation it depended on was withdrawn. If another authority applies,
  withdrawal affects only the dependent method and access. Leave unrelated
  assignments alone.
- **Replacement.** A new Member with Lin's name, job number, email or phone
  needs a new selection and approval. Never transfer the proposal.

Neither lookup reports invitation history or proves uninterrupted enrollment.
A directory-only application cannot tell whether an invitation was withdrawn
and reissued between checks. If approval depends on a particular invitation
or enrollment, require separate evidence of continuity or fresh review.
Never revive a cancelled assignment on a new invitation or re-enrollment.
