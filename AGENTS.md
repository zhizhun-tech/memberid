# Repository Guidelines

MemberID is a self-hosted OpenID Connect provider with independent member identities for each organization. Use **MemberID** in documentation and UI, and `memberid` for repository, package, executable, and image names where appropriate.

## Project components

Identity and management build as [separate Go executables](docs/service-boundaries.md) and share one authoritative PostgreSQL database through distinct runtime roles.

- **Identity service** (`memberid-identity`) owns sign-in, account self-service, [OIDC and OAuth](docs/oidc.md), issuer signing keys, the [read-only SCIM directory](docs/scim.md) and optional [SAML](docs/saml.md).
- **MemberID management service** (`memberid-management`) exposes the [management API](docs/management-api.md) and enforces management permissions and auditing. The independent executable loads a dedicated configuration and public verification keys.
- **[MemberID Admin Portal](docs/admin-portal.md)** (`memberid-admin-portal`) builds independently from `portal/` with React, TypeScript, Vite and Ant Design 6. The static app uses the generated same-origin BFF contract for identity, sessions, organizations, Members, groups, providers, history, administrator assignments, application management and sign-out.
- **[Management CLI](docs/management-cli.md)** (`memberid`, built separately from `cmd/memberid`) signs in a Member through the system browser and calls the management API through the internal SDK. Keep it independent of installation credentials, the database and Operator CLI.
- **[Internal Go Management SDK](docs/api-contracts.md#internal-go-management-sdk)** (`internal/managementsdk`) supplies typed HTTPS operations for the management CLI and Admin Portal backend. It owns no sessions, persistence or authorization decisions and has no separate release.
- **[Operator CLI](docs/operations.md)** (`memberid-operator`) uses protected local access for setup, client registration, database maintenance, keys and recovery. It can run with all HTTP services stopped.
- **[Admin Portal BFF](docs/portal-bff.md)** (`memberid-admin-portal-bff`) handles sign-in, Member switching, personal account navigation, sensitive operation review, session renewal and local logout through OIDC and the management SDK. Its [independent PostgreSQL database](docs/portal-storage.md) has its own key, schema history and recovery set. `memberid-operator bff` manages it offline.

## Human approval for component changes

- Obtain explicit human approval before adding, removing, retiring, splitting, merging or replacing any application, service, CLI, library, SDK or other architectural component, or narrowing its responsibilities. This includes merging two API services or introducing a shared SDK. Agents may propose these changes but cannot authorize them.
- Before implementation, explain the concrete problem, why the change is needed, what happens if the current design stays in place, and the alternatives and trade-offs for users, operators and maintainers. If the change is optional, say so. An explicit human request for that specific change counts as approval. A general feature request or permission to deliver a PR does not.
- Keep this inventory current as approved changes are implemented. Distinguish the running components from design proposals.

## Architecture decisions

- Before designing, implementing or reviewing a change, read the relevant decisions, starting with [delegation profiles](docs/delegation-profiles.md), and check the owning contract and current implementation. Resolve discrepancies explicitly before relying on a work item or example.
- Record approved changes in the decision and affected guides in the same PR. Explain the reason, scope and consequences. Link to the owning specification and remaining work. Keep examples generic and consumer configuration private.
- Use **Proposed** for discussion, **Accepted** for an agreed design awaiting implementation, **Implemented** for behavior backed by code and tests, and **Superseded** with a link to the replacement. Record release, deployment and live verification separately.

## Design principles

- **Prefer simple designs.** Among designs that meet product and security requirements and preserve the [project invariants](docs/invariants.md), prefer the one that is simplest to implement, understand, verify and maintain. Add complexity only when it solves a concrete problem and the benefits justify the cost.
  Before making a behavior a long-term requirement, ask whether we would accept a simpler, equally safe design that behaves differently. If so, document why we chose the current behavior and leave room to change it.
- **Keep concurrency simple and correct.** Prefer atomic operations, conditional updates or database constraints when they can enforce the required behavior without explicit locks. When locks are necessary, minimize their number, scope and duration. Choose the weakest lock mode sufficient for the entire operation to avoid unnecessary upgrades. When acquiring multiple locks, document and follow a consistent order across all affected code paths. Use concurrency tests to verify critical business outcomes under different execution orders.
- **Keep data atomic.** Give each field one meaning and keep identifiers opaque.
- **Prefer orthogonal designs.** Avoid unnecessary coupling between independent concerns.

## Project invariants

- **Before starting any design, development or code review task, read [docs/invariants.md](docs/invariants.md) in full.** Check that the proposed changes preserve every applicable invariant. If a change would violate one, stop the conflicting work, explain the conflict and obtain an explicit human decision before proceeding.
- Define all MemberID invariants in that document alone. Elsewhere, link to the relevant ID instead of copying the definition. Keep implementation guidance and tests near the code they describe.
- **Agents must obtain explicit human approval before adding, changing or removing any invariant.** This includes editing either language, renumbering, splitting, merging or retiring entries. A human request for the specific change counts as approval. General permission to implement a feature, review code or update documentation does not. Agents may propose changes for discussion but must leave the document unchanged until approval.
- Keep the set small. Propose an invariant only if it protects an important business or architectural property, would still matter after a rewrite, cannot be derived from existing invariants and can be tested. Describe a concrete violation, its consequences and how to detect it. Existing behavior alone does not establish an invariant.
- Give each approved invariant a stable `INV-NNN` ID. Never reuse an ID. Write the title, rule and examples together in Chinese and English with the same scope and meaning. If the versions disagree, ask a human to resolve the ambiguity before changing either one.

## Product and Identity Boundaries

- Keep MemberID independently buildable, deployable, and manageable. A clean checkout must build and run using only its declared public dependencies and documented configuration.
- Provide one MemberID implementation and release artifact for all supported deployments. Applications integrate through documented interfaces; keep application-specific adapters in their owning projects.
- Apply [INV-001](docs/invariants.md#inv-001) when modeling Members and linking accounts. Do not introduce a mandatory global User account. Keep Member identities separate from authentication factors and external provider bindings.
- Apply [INV-002](docs/invariants.md#inv-002) when assigning identifiers or mapping accounts. Identify OIDC accounts by the standard `(iss, sub)` pair.
- MemberID owns organization and Member identity, authentication, provider bindings, and its own management access. Use **MemberID management service** for the product's management functionality. Its two **MemberID management roles** are platform administrator and organization administrator. Registered applications and services cannot learn those roles through OIDC or SAML sign-in. Consuming applications own their business roles, resource permissions, and authorization decisions. Do not import application-specific administrative roles or resource grants into identity claims.
- Keep management interfaces separate from OIDC protocol interfaces. Document management authentication and authorization explicitly; being an authenticated Member must not imply administrative access.
- Treat the MemberID Admin Portal and any backend acting for it as an ordinary client of the [documented management API](docs/management-api.md). Use OIDC for sign-in and the signed-in Member's OAuth management access token for every management operation. Make each operation available to other equally authorized clients under the same checks and audit rules. Do not give the portal special privileges or let it bypass the API through direct access to the identity store or internal services.
- Provide routine administration through the management API and Admin Portal. Use the same API for automation through the Management CLI. Keep an operation exclusive to the Operator CLI only when a specific security boundary, bootstrap dependency or recovery need requires protected local access. Document the reason for each exception.
- Keep external authentication providers optional and isolated behind their integration boundaries. Do not make a particular SMS vendor, enterprise platform, or downstream application a prerequisite for operating MemberID.

## UUID allocation

- Default to a cryptographically random UUIDv4 for new MemberID-assigned UUIDs. Before introducing UUIDv7, document the specific need here with measured evidence and a review of who could learn the embedded creation time. Use explicit timestamps and revisions for ordering.
- Use distinct Go key types and PostgreSQL `uuid` keys and references. Keep wire encoding separate from storage and generation. Resolve kind from context and registered data. Never infer kind or authority from spelling, UUID version or possession.
- Reserve each permanent resource ID once and never reassign it. Share it where meaning and lifetime coincide. Give independent records and generations their own IDs, including requests, grants, sessions, tokens, verifier credentials on issuance or rotation, activations and verification or decision revisions.
- Schema 53 uses canonical lowercase hyphenated UUIDv4 resource IDs. Preserve issued IDs after the [one-time reassignment](docs/identity-model.md#planned-resource-id-cutover). Keep legacy decoding confined to frozen upgrades, offline tools and evidence. Reject alternate spellings at live boundaries.
- Honor caller-provided idempotency keys, upstream identifiers and protocol-defined values according to their own contracts. This policy does not require a surrogate key for every row.
- Generate secrets with the dedicated cryptographic or protocol mechanism. Possession of a UUID alone must never grant access.

## OpenID Connect and Token Lifecycle

- Implement standard OIDC and OAuth behavior using suitable maintained protocol libraries. Keep protocol and cryptographic behavior grounded in maintained implementations and published standards.
- Use Authorization Code flow with PKCE using `S256` for interactive clients. Document supported discovery metadata, endpoints, client authentication methods, scopes, claims, and logout behavior. Advertise only capabilities actually implemented.
- Use the standard token endpoint and Refresh Token grant for renewal. Do not introduce a private renewal endpoint, a proprietary intermediate authentication proof, or a mandatory iframe flow.
- Server-side state for authorization transactions, sessions, grants, and Refresh Token rotation is allowed. Choose state and transaction boundaries that support protocol correctness, replay detection, revocation, and documented logout behavior.
- Keep ID Tokens, access tokens, and Refresh Tokens distinct in purpose and validation. ID Tokens authenticate a user to their intended client; they are not API bearer credentials. APIs must validate access tokens for the intended issuer, recipient, lifetime, and permissions.
- Validate redirect URIs, client identity, PKCE, issuer, audience, signatures, expiry, and applicable nonce and state bindings at the correct protocol boundaries. Authorization codes must be single-use and bound to the original client and authorization request.
- Protect Refresh Tokens and client credentials at rest and in logs. Make token rotation and replay handling atomic. Keep original authentication time, session limits, and grant expiry explicit; renewal must not silently turn an expiring login into an unlimited one.
- Clients may refresh automatically during foreground use through standard OAuth requests, without a separate confirmation click or navigation when the existing grant remains valid. Fresh authentication, consent, or interaction may still be required when the protocol or configured policy requires it.
- Keep Admin Portal BFF renewal request-driven. Start a refresh only to serve a browser request that needs a management access token. Never schedule token refreshes or poll stored sessions to keep grants alive. Session checks and token rotation do not count as user activity or extend local deadlines. Keep background cleanup and revocation separate from renewal.
- Do not require a shared browser origin or application-specific behavior for protocol interoperability. Browser and backend clients must follow their documented security model, including appropriate credential storage, cookie protection, and CSRF defenses.
- Treat compatibility with an unmodified GitLab OIDC client as an acceptance target. Do not claim OIDC certification or complete conformance from a successful integration alone.

## Access invalidation

- Preserve valid access and pending sign-ins by default across edits, credential rotation, releases and migrations. A version or revision change alone is insufficient reason to invalidate state. Keep stale-write checks independent of access decisions.
- Apply [INV-003](docs/invariants.md#inv-003). Identify the condition that no longer holds and trace dependencies through approvals, delegations, grants, sessions, credentials and pending requests. If a required check cannot be completed, deny the affected operation and preserve unrelated access.
- Never silently expand permissions, extend lifetimes, bypass a required check or revive expired, consumed, withdrawn or revoked state. Reversing an edit must not restore lost authority.
- When broader invalidation is unavoidable, document why, which users or integrations are affected and how they can recover. Follow the [review and regression guidance](CONTRIBUTING.md#reviewing-access-changes).

## Security and Responsible Development

- Follow applicable usage policies and safety requirements. Respect safety interventions and never try to bypass them.
- Keep security work within the authorized scope of defensive development, code review, remediation, and regression testing. Never expand routine development into offensive testing or exploit development on your own.
- Use isolated environments and synthetic data. Verify both that unauthorized operations fail and that authorized workflows still succeed. Obtain explicit authorization before accessing production environments or real user data.
- Report new security issues with their impact, available evidence, and recommended remediation. Distinguish confirmed behavior from suspected risks and redact sensitive evidence.

## Project Structure, Build, and Run

- Before changing code, read applicable directory instructions and relevant documentation. Inspect the actual implementation, dependency manifests, lockfiles, scripts, and runtime requirements rather than assuming a stack or layout.
- Create directories and abstractions only when implementation needs them. Keep protocol handling, identity rules, persistence, provider integrations, and management UI responsibilities clear without speculative frameworks.
- Once tooling is introduced, use the runtime versions, package manager, lockfiles, and commands declared by this repository. Record reproducible installation, build, test, run, and deployment commands in `CONTRIBUTING.md` and `docs/`.
- Run commands from the repository root unless documented otherwise. Verify the target shell, tool versions, executable permissions, and line endings when crossing host or container boundaries. POSIX scripts and hooks must use LF line endings.
- Prioritize existing toolchains and dependencies in the host environment. Resolve tools using the following precedence:
  1. If matching versions are already available in system or user scopes (on PATH or via system package managers), reuse those installations directly without downloading redundant copies.
  2. Check Go and Node.js independently. When a required version is missing and `mise` is available, run `mise install go` or `mise install node` for that runtime from the repository root. These commands use the versions in `.mise.toml`. Activate the selected runtime and keep using any matching host runtime. Reserve `mise` for Go and Node.js.
  3. Host infrastructure tools (such as Git, Gitleaks, GitHub CLI, GitLab CLI, PostgreSQL 18 tools, OpenSSL, Python 3, and POSIX shell tools) must be provided by the host environment. Evaluate and check these tools on demand only when the active task or invoked workflow actually requires them; do not perform blanket upfront checks or block unrelated work because an unused infrastructure tool is absent. If a tool required by the current operation is absent or not running, stop and report the missing prerequisite to the user with standard installation recommendations. Do not install ad hoc toolchains or unpack standalone distributions into temporary directories or private project folders without explicit user authorization, and do not modify the host's global package manager or shell configuration without approval.
- Run local development, PostgreSQL integration tests and temporary HTTPS acceptance using native host processes and PostgreSQL 18 tools. Use an isolated instance or an explicitly designated test database service with a dedicated role. Keep each test database and installation separate and remove only resources owned by that run. Never test against an operator's working database. Containers remain available for CI, published images and real GitLab interoperability.
- Support Gitleaks 8.x (with 8.30.1 as the minimum baseline). Secret scanning hooks must never be bypassed using `--no-verify`. Scope each reviewed `.gitleaksignore` or `.gitleaks.toml` exception to the specific fixture finding. A repository `.gitleaks.toml` must preserve the built-in detection rules by setting `useDefault = true` under `[extend]`. CI enforces the exact reviewed baseline release with SHA-256 archive checksum verification.
- Keep standalone build and deployment validation independent of local workspace overrides and consumer repositories. Application-specific deployment and authorization configuration belongs in the consuming application.
- Keep generated output, caches, runtime data, database files, and raw logs out of version control. Add appropriate ignore rules when introducing them.

## Coding Style and Documentation

- Use English for documentation, code comments, commits, and all repository collaboration. This includes issue, work item, and PR titles, descriptions, discussions, reviews, inline comments, and replies. Localized UI and explicitly localized documentation use their target language.
- Follow the conventions and formatters of each language and package. Prefer clear domain names such as `organization` over project-defined abbreviations.
- In Go, use `ID` for identifier initialisms, such as `OrganizationID`, and `id` for a standalone unexported identifier. Use explicit JSON tags for API names.
- Use lowerCamelCase for project-defined HTTP/JSON fields, with `Id` suffixes such as `organizationId` and `memberId`. Preserve names required by OIDC, OAuth, and other external protocols, including `client_id`, `redirect_uri`, and `refresh_token`.
- Use descriptive plural snake_case database table names and snake_case columns. Keep independently owned identifiers and revision counters distinct.
- Validate untrusted input at actual boundaries. Avoid silent security fallbacks, speculative compatibility layers, and retries of non-idempotent operations without an explicit safety mechanism.
- Keep each change focused on one coherent outcome, including relevant tests and documentation. Preserve unrelated work and user data; do not reset a checkout or delete data to simplify a change.
- Keep `README.md` concise: project purpose, getting started, and documentation entry points. Keep repository policy in `AGENTS.md`, contributor procedures in `CONTRIBUTING.md`, and detailed architecture, protocols, deployment, and operations in `docs/`.
- Document identity boundaries, token lifecycle, configuration, supported client behavior, and operational limitations when they change. Do not present design intentions as verified behavior.
- For login and management UI, keep fields and action areas stable during validation, requests, and countdowns. Reserve space for feedback or use accessible feedback outside normal layout; do not hide actionable messages to prevent layout shifts.
- Preserve the active field, its current value, and keyboard focus during background refreshes, verification code countdowns, and asynchronous validation.
- Make UI self-explanatory through clear labels, structure, and interactions. Do not add explanatory subtitles, helper prose, or slogans by default; supplementary explanation should be reserved for important warnings that materially affect the user's decision. Keep routine guidance in documentation, and retain concise state, operation results, and actionable error messages in the UI.

## Admin Portal UI Design

- **Use Ant Design components first.** In `portal/`, use the built-in components for navigation, layout, data display, forms, and feedback whenever they fit the task. Build a custom alternative only when a specific requirement cannot be met by composing existing components.
- **Start with the default theme.** Keep Ant Design's default colors, typography, spacing, control sizes, corner radii, and shadows. For necessary brand or usability adjustments, configure design tokens centrally through `ConfigProvider`.
- **Minimize custom CSS.** Prefer component props and layout components such as `Flex`, `Space`, `Row`, and `Col`. Add custom styles only for requirements these APIs cannot meet, such as a specific responsive layout or accessibility need. Do not target Ant Design's internal DOM or `.ant-*` classes.
- **Encapsulate business behavior.** Use shared components for recurring MemberID tasks such as choosing an organization or reviewing a sensitive operation. Avoid generic wrappers that duplicate `Button`, `Input`, `Table`, or other Ant Design components.
- **Keep common workflows consistent.** Follow familiar administration patterns for browsing, filtering, viewing details, creating, editing, and deleting records. Use consistent labels, action placement, confirmation, and feedback for equivalent tasks across pages.
- **Reuse pages and workflows across administrator roles.** When platform and organization administrators perform the same operation on the same type of object, reuse the same pages, components, and interaction flows wherever possible. Use the current management scope to determine which records to show and the administrator's permissions to determine which actions to offer. Avoid duplicating equivalent interfaces for each role.

## Identity service UI Design

- Follow the Admin Portal design rules for all issuer pages. Use one focused column for authentication and authorization, and the shared account navigation for self-service. Keep the same four destinations on small screens. Display organization and Member together and provide stable identifiers to distinguish equal names.
- Keep issuer HTML independently server-rendered. Ant Design's React components require a JavaScript runtime and hydration that the issuer does not ship. Use semantic HTML forms and controls with the shared issuer styles for this rendering constraint. Follow the [issuer UI guidance](CONTRIBUTING.md#identity-service-pages) for defaults, documented exceptions and validation.

## Testing and Acceptance

- Schema 26 is the first supported database upgrade baseline. Persisted schema changes from this baseline require explicit versioned forward migrations, populated-installation upgrade acceptance, and a tested recovery procedure. Do not add reverse migrations or promise support for earlier demo schemas. Normal service startup must remain non-destructive; neither an upgrade nor recovery authorizes deleting or replacing existing user data. Changes unrelated to persistence do not require repeating upgrade rehearsals without a relevant regression risk.
- Release `0.12.0` froze schema 58. Preserve forward upgrades from all schemas 26 through 58 and every subsequent [frozen schema](docs/database-upgrades.md#schema-version-policy). Keep the definitions, migrations and checksums through 58 frozen. The first database change requiring an upgrade may set the source target to `N+1` and open one pending `N → N+1` step before any service version is assigned.
- Apply the same schema rules to unversioned commits and Alpha releases. Neither triggers a schema increment or freeze by itself. Continue refining the same pending step across commits, PR merges, SHA snapshots, and Alphas. Only publication of a numbered service release other than Alpha (including Beta, RC, and stable) freezes its definition, migration history, and checksums. Service-only releases reuse the existing schema.
- Recovery supports only the backed-up version. Restore its database, configuration, and keys together and verify the restored installation with the executable from that deployment. Any later upgrade is a separate, explicit forward migration. See the [recovery procedure](docs/database-upgrades.md#recover-an-unusable-deployment).
- Deploy each feature in its own temporary local environment for validation. Use a free HTTPS port from 19001 through 19009, distinct hostnames, and an isolated database. When the work is complete, remove the temporary environment and its data. Port 19000 is reserved for the persistent local development preview. Update the preview version only when explicitly requested by a human.
- Local tooling must automatically allocate and register temporary instances across worktrees and support safe cleanup after checkout removal. Follow the [native instance ownership and cleanup procedure](docs/local-development.md#temporary-feature-deployments).
- Prioritize implemented business behavior and focused automated checks. Use actual-browser inspection for a concrete UI or browser-specific uncertainty, not as a mandatory gate for every change. Do not repeat passed acceptance without a relevant change, failed assertion, or unresolved gap.
- Own acceptance from setup through cleanup. Run the [automated sign-in checks](CONTRIBUTING.md#sign-in-acceptance) with isolated synthetic accounts. Prefer the built-in browser for interactive checks when available. Use a dedicated browser when the behavior depends on it. Do not ask the requester to run available commands, repeat a demo or supervise routine checks.
- For routine sign-in UI changes, use provider fixtures. Keep requested live checks, changes to upstream integration behavior and release requirements explicit. Use an already authorized test environment when available. Prepare everything possible first and group any remaining human-only steps, such as tenant approval or a provider scan, into one handoff. Record unavailable live checks as blocked. Never substitute a fixture result for live evidence or assume permission to deploy.
- For local TLS, trust, or renewal changes, follow the [local TLS and CA workflow](docs/local-development.md#local-tls-and-ca-changes) and verify trust in the affected browser.
- Test meaningful behavior and security regressions, not implementation details or coverage counts. Reuse existing helpers before adding new test infrastructure.
- For meaningful bug fixes, check whether an existing test detects the original failure. If none does, add a regression test that reproduces the failure and verifies the corrected behavior from the caller's or user's perspective.
- Use synthetic identities, credentials, organizations, and fixtures. Isolate test databases and state, clean up owned test resources, and never run destructive tests against a user's working database.
- Stub external providers in unit tests. Use targeted integration tests for actual database transactions, token issuance and validation, session expiry, concurrent code redemption, Refresh Token rotation and replay, revocation, and organization isolation.
- Verify that separate Members remain distinct even when they share contact attributes. Test account binding and management authorization boundaries explicitly.
- Verify discovery, authorization, token exchange, UserInfo, key rotation, and supported logout behavior through real HTTP interfaces. Include negative cases for invalid clients, redirect URIs, audiences, expired credentials, and replayed credentials.
- Validate GitLab compatibility with an unmodified GitLab deployment and its standard OIDC integration. Document the exact versions, configuration, and observed outcomes. A simulated client is insufficient. Automated checks against an actual GitLab deployment must complete its OIDC callback and confirm its authenticated application session; distinguish this from actual-browser inspection.
- Keep generic interoperability checks here and application-specific integration checks in each consuming application. Both must consume the same MemberID release implementation.
- Run checks appropriate to the change and report their results. Distinguish static checks, unit tests, database integration tests, browser verification, real provider verification, and deployed acceptance. Mark checks not performed or blocked explicitly.
- Do not invent existing CI jobs, scripts, coverage thresholds, or successful checks. Follow the tooling actually present in the repository.

## Issue Management

- Maintain current product decisions in affected issue descriptions. Clearly identify provisional decisions as approved for implementation but subject to change.
- Prefer GitHub's native issue types, fields and milestones for tracking work. Set Priority and Effort only when assessed. Use an existing milestone for an agreed release target.
- Use GitHub's native parent, sub-issue and dependency relationships. Reserve blocking dependencies for genuine prerequisites.
- Use labels for additional categories that help people filter issues. Avoid duplicating fields or relationships in labels or manual checklists.

## Commits and Pull Requests

- When the repository owner requests implementation or fixes, that request authorizes the complete delivery workflow within the requested scope: create branches, edit code, run checks, commit, push, open PRs, address CI and review findings, and squash-merge into `main`. Do not request another merge confirmation once the merge conditions are satisfied.
- Explicit task boundaries override this default. Discussion, planning, review-only work, and requests to prepare changes without submitting them do not authorize publication or merging. Follow explicit instructions such as "do not commit", "draft PR only", or "wait for my review".
- Create a GitHub milestone only when the repository owner explicitly requests one. Assigning issues to a target release does not authorize milestone creation.
- For a task containing multiple independent issues, work sequentially by default: implement and validate one focused fix, submit one PR, wait for its checks, resolve blocking findings, and squash-merge it before starting implementation of the next issue. Start the next branch from the updated `main`. Do not accumulate completed, unmerged PRs unless the owner requests that workflow.
- Prefer a focused correction over speculative abstractions or unnecessary defensive code.
- Before adding a restriction, identify the concrete problem and check whether existing safeguards already address it. Avoid extra rejection conditions, duplicate checks, confirmation steps or broader invalidation unless a requirement, protocol or the actual implementation shows why they are needed.
- Before merging, review the complete PR diff and existing review feedback, verify that required checks pass for the latest revision, and satisfy repository protection and approval requirements. Resolve routine CI failures and merge conflicts within scope without asking for renewed permission. Never bypass checks or required approvals.
- An implementation item is complete only after its PR is verified as merged into `main`, or the issue is explicitly skipped with evidence. Opening a PR alone does not complete an implementation task.
- For tasks spanning multiple PRs, treat each merge as progress. Complete the task when the owner's acceptance criteria are met. Obtain the owner's agreement before deferring a known gap or removing it from scope.
- Use Conventional Commits, such as `feat: add OIDC client registration`. Keep each commit focused.
- Use a Conventional Commit PR title and retain it as the squash commit title. Mark breaking public interface or configuration changes with `!` in the title and document migration in the PR. Follow the [manual release policy](docs/releases.md).
- Scope each PR to one clearly stated purpose and a complete outcome that can be reviewed, validated, and merged independently. Include the implementation, tests, and documentation needed for that outcome.
- Split unrelated cleanup, broad refactoring, and additional features into separate PRs when they provide independently useful results. Do not bundle independent concerns into the same PR.
- Keep tightly coupled changes together so intermediate merged states build, remain usable, and preserve correctness. Do not split a change so that a later PR is required to make an earlier one work correctly.
- Judge PR size by the reasoning and validation required to review it. Use diff size as a review signal, not a hard line-count limit. A reviewer should be able to understand the whole change around one concrete problem; split changes that require independent lines of reasoning.
- For an unusually large PR, explain why its changes form one coherent outcome, why further splitting is not reasonable, and provide validation evidence covering the affected components and their interactions.
- The first commit on the empty default branch requires explicit authorization. After bootstrap, integrate changes into `main` through PRs. Do not push directly or force-push to `main`.
- Merge pull requests using squash merge. The PR merge operation must not create a merge commit; merge commits already present in the source branch are allowed.
- Local, unpublished work may be rebased. Once a branch has been pushed, synchronize it with `main` only by merging `main` into that branch. Never rebase a published branch for synchronization. For a separately necessary history correction, preserve other contributors' work and use `--force-with-lease`.
- Require the lightweight PR and repository security checks. Run the full suite nightly and bind full release validation to the selected commit and immutable image digest before publication. See [CI procedures](CONTRIBUTING.md#pull-requests).
- Keep required CI checks enabled, but disable GitHub's "Require branches to be up to date before merging" requirement. A PR branch does not need updating solely because `main` advanced. Resolve conflicts or incompatible changes in the existing PR when needed; do not recreate it just to follow newer `main` commits.
- Use descriptive purpose-based branch names such as `feat/oidc-discovery` or `fix/refresh-token-replay`. Do not use agent-branded prefixes such as `codex/`, `claude/`, `copilot/`, or `cursor/`, or include agent credits elsewhere in branch names.
- Preserve the configured human Git identity. Verify author and committer identities before committing and the submitting account before opening a PR.
- Review the complete staged diff and proposed commit message. Run `git diff --check`, `git diff --cached --check`, relevant validation, and a successful Gitleaks scan of the exact staged changes for every commit. Repeat the scan after any index change. If Gitleaks is unavailable, the scan is incomplete, or it reports a finding, stop the commit and report the reason. Installing Gitleaks requires separate explicit authorization. Never bypass hooks or weaken checks.
- When versioned hooks exist under `.githooks/`, enable them with `git config --local core.hooksPath .githooks`. Verify that the directory and hooks exist first; until then, run the required checks explicitly.
- Describe the concrete problem, resulting behavior, and validation in each PR. Include relevant UI evidence where useful and identify any unperformed checks. Merge only within the authorized scope after required checks pass and blocking findings are resolved.
- Treat releases, package or image publication, deployment, and shared-environment changes as separate operations that require authorization within the task scope.
- Before creating any version tag, verify a passing [staging acceptance record](docs/releases.md#staging-acceptance) for the exact commit and image digest. This applies to RCs, direct stable releases and promotions. If evidence is missing, blocked or mismatched, stop at preview.
- Never implement, trigger, or coordinate deployments to operator-managed installations through GitHub Actions. Use Actions for CI, disposable test environments, and artifact publication. Keep installation-specific topology, rollout policy, and infrastructure references out of this repository.

## Secrets, Dependencies, and Licensing

- Treat all repository content as public. Never commit secrets, real identity data, private business information, personal machine configuration, machine-specific absolute paths, or unreviewed logs and screenshots.
- Use placeholders and synthetic examples. Review proposed files and Git metadata for credentials, private infrastructure details, internal identifiers, unrelated personal information, and third-party material before publication.
- Review the actual versions and license files of direct and transitive dependencies, copied code, assets, generators, and bundled material before adoption or updates. Include browser-delivered, build, development, test, and distributed binary or image contents in the review.
- Prefer the latest suitable upstream-supported LTS release, or the latest stable release when no LTS exists. Verify support status and compatibility, and document any constraint requiring an older supported version.
- Record dependency versions, licenses, attribution requirements, and distribution constraints in `docs/third-party-components.md` when introducing third-party components. Preserve required notices and keep the resolved inventory current.
- Require [automated inventory checks](CONTRIBUTING.md#licensing) for resolved Go and npm dependencies and distribution notices. Review the actual license terms and distribution obligations separately.
- Do not incorporate material with missing, unclear, or incompatible license terms. Do not introduce disclosure obligations, commercial-use restrictions, or redistribution constraints without an explicit project licensing decision.
- MemberID's project license has not been selected. Public repository visibility does not settle that decision. Do not add a project license file, declare a project license in metadata, or describe a release as licensed open source until the owner selects the license.

## Coding Agent Attribution

- Never credit a coding agent, model, tool, or vendor for authorship, assistance, review, or sign-off. This covers every part of branch names, commit subjects, bodies and trailers (including merge and squash messages), issues, PRs, reviews, inline comments, replies, files, generated notices, badges, hidden markup, session links or IDs, and other metadata. Factual references to products being integrated or documented are allowed.
- Preserve legitimate human authorship. Never use agent identities, bot accounts acting for agents, or agent aliases as authors, committers, submitters, reviewers, or commenters. Never invent a human identity or claim someone else's review or sign-off.
- The ban applies regardless of capitalization, formatting, or trailer name, including agent credits in `Co-Authored-By`, `Assisted-by`, `Generated-by`, `Signed-off-by`, or `Reviewed-by`.
- Disable automatic attribution wherever supported. Before creating a branch or commit, check effective settings, the proposed branch name, Git identities, and the complete message as applicable. Before posting or editing content, verify the submitting account and inspect the raw text, including template footers and hidden markup.
- If a tool or enforced setting cannot comply, stop before creating the affected Git object or publishing the affected content and report the blocker. Never bypass security controls or accept prohibited attribution.
