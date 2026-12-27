# Choosing a delegation profile

**Implemented** for the issuer. [#833](https://github.com/zhizhun-tech/memberid/issues/833) introduced continuing delegation. [#837](https://github.com/zhizhun-tech/memberid/issues/837) updated issuance limits. Neither change enrolls a consumer or demonstrates a live integration.

## Decision

Choose the authority before requesting a token. When a service needs to act without a Member token, use a separately approved continuing grant. This lets the Member withdraw that authority independently of interactive sign-in.

| Authority available | Protocol | Evidence at the target API |
| --- | --- | --- |
| A source API has a Member token and an approved delegation path | [Constrained Token Exchange](oidc.md#constrained-service-delegation) | Verify the initiating client and actor under the exchange profile. |
| A service holds an approved path and the Member granted the requested use | [Continuing delegation](oidc.md#continuing-member-delegation) | [Verify the continuing token](oidc.md#verify-a-continuing-token), including its presentation, service and applicable hosting binding. |

A hosted service signs one grant assertion per target on its backend. Only the issuer receives the assertion. If the service needs API A and API B, each request must independently qualify. A refusal for B leaves unrelated authority for A intact under [INV-003](invariants.md#inv-003). Never retry a denial with another grant type. [#827](https://github.com/zhizhun-tech/memberid/issues/827) tracks separate examples for two source-token exchanges.

## Consequences for consumers

- For a browser operation, release only the target-specific browser access token to the service's own browser component. Keep signing material and backend tokens on the server. Presentation alone cannot prove who sent a bearer token.
- MemberID checks the grant. The application handles any confirmation of the exact action. The API checks business access, prevents duplicate writes and controls receipt access.
- Follow the signed validity window. The issuer applies its ceiling and may shorten it. Do not reproduce issuance limits in API validators or confuse them with assertion redemption or application confirmation. Where immediate withdrawal matters, require successful online validation.

The [issuance code](../internal/oidcprovider/continuing_token.go) and [presentation tests](../internal/oidcprovider/continuing_presentation_integration_test.go) cover the issuer boundary. Consumer acceptance belongs with the consumer.
