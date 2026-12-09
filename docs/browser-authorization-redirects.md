# Browser redirects during authorization

A Member can authenticate successfully and still be looking at the consent form. Chromium may apply the form page's Content Security Policy (`form-action`) to later destinations in the same redirect chain. For example, the registered callback can receive a request and return a 303, then the browser can block its redirect to another origin. Submitting the form again may report a completed transaction because the server already processed the first submission. [CSP form-action](https://www.w3.org/TR/CSP3/#directive-form-action)

## From MemberID to an upstream identity provider

Consider a form on `https://id.example.invalid` that starts verification at `https://provider.example.invalid/authorize`. The provider may send the browser on to `https://accounts.example.invalid/login`. MemberID's Feishu sign-in and account-linking handlers finish the POST before navigating to the provider.

1. Process the POST on MemberID, validate the browser and CSRF binding, and save the pending attempt with its state and S256 PKCE verifier.
2. Return an HTML 200 page with a **Continue to Feishu** link and a link back to the pending interaction. Build the destination from the configured provider endpoint and the saved transaction. A nonce-authorized script follows the visible link as a fresh top-level navigation. The form submission has now ended, so the provider can perform its own redirects.
3. At the registered MemberID callback, consume the browser-bound state once and use the stored verifier to exchange the upstream code. For sign-in, confirm the selected Member reaches the relying application. For linking, confirm the new binding belongs to the Member who started the operation. [Feishu browser regression](account-linking.md#browser-regression-external-authorization-redirects)

If upstream verification fails, **Cancel verification** posts to the login interaction for the selected organization. The callback remains GET-only. A retry starts a new upstream authorization in the original interaction and cannot reuse the previous callback state.

## From a registered HTTPS callback to a desktop application

Suppose a desktop application opens the system browser and its confidential backend registers `https://app.example.invalid/oidc/callback` with MemberID. Use query response mode so the backend receives the code. Before opening the browser, the desktop binds a listener to a loopback IP on an available port. The backend associates that listener with the pending desktop login.

1. At the registered HTTPS callback, match and consume the pending state, check the expected issuer, and exchange the code once on the backend using the registered redirect URI, client credentials and original S256 verifier. Validate the ID Token signature, issuer, audience, expiry and transaction nonce. Keep the authorization code and tokens on the backend.
2. Finish the callback with an HTML 200 page. For a web application the page can show its signed-in session directly. For a desktop handoff it can open the listener in a fresh navigation. The example below shows a synthetic listener selected for one transaction. Validate the loopback IP literal, port and path against that transaction. Never use a destination supplied in the callback query.
3. Let the desktop complete its own session with the backend. If the handoff uses a ticket, bind it to the initiating desktop instance and transaction, limit its lifetime and redeem it once. The listener being reached is only one checkpoint. Verify that the desktop can access a protected application resource. [RFC 8252 loopback interfaces](https://www.rfc-editor.org/rfc/rfc8252.html#section-7.3)

A minimal callback page can expose the same destination to a user and to automatic navigation. Send `Cache-Control: no-store` and `Referrer-Policy: no-referrer`. Use an HTML-escaping template for the validated destination and a fresh script nonce authorized by the page's CSP. Keep the initiating form policy scoped to its intended destinations.

```html
<a id="continue" href="http://127.0.0.1:49152/complete">Return to the desktop app</a>
<script nonce="{{.Nonce}}">
  location.replace(document.getElementById("continue").href);
</script>
```

## Verify the flow in a browser

1. Use a fresh Chromium or Edge profile and a synthetic account. Open the Console and Network panels, preserve the network log, and start a new transaction in the application.
2. Submit the form once. Include one additional origin after the provider endpoint or registered callback. Check which page the browser displays and whether the Console reports a `form-action` violation. A 302 or 303 in Network establishes only that the server issued a redirect.
3. Follow the top-level document requests. Verify that the HTML page loads, the automatic navigation reaches the expected origin, and the registered callback receives the response once. Repeat in a fresh transaction using the visible link with automatic navigation disabled.
4. Check the issuer’s verification result and acceptance of the consent POST, the client’s receipt of the callback, and access to a protected resource as the expected Member in the final application. For a desktop client, check the application after the loopback listener returns. Record the browser version, origins, paths, status and outcome. Redact callback queries and fragments, cookies, authorization codes, handoff tickets and tokens before sharing traces.

For the upstream example, the [contributor browser test](../CONTRIBUTING.md#postgresql-integration-tests) exercises sign-in and linking through a synthetic additional origin. Verify the backend-to-loopback handoff in the consuming desktop application.
