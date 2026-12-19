# Third-party components

The project license remains undecided. This inventory records third-party obligations without assigning a license to MemberID.

The [component package](distribution.md) reuses the reviewed Go, Swagger UI and
browser dependencies below. Keep `third_party/` with the Go programs and the
local `NOTICES.txt` files with the static portal and each API reference. The
static export has no bundled HTTP server. The scratch targets add no base
system packages. Python 3.11+ and its standard library are host tools for
packaging and verification. Only the repository's verification script and
its input specification accompany the distribution.

## Runtime and toolchain

The executable uses Go 1.27.4 and the reviewed PostgreSQL driver dependencies listed below. The [upstream stable release index](https://go.dev/dl/?mode=json) and exact `go1.27.4` license files were reviewed.

Go is distributed under BSD-3-Clause with an additional patent grant. Standard-library vendored `golang.org/x/crypto`, `x/net`, `x/sys`, and `x/text` carry BSD-3-Clause notices and patent grants. Retained notices are under `third_party/go/` and must accompany distributed binaries. No Go source is modified. Default builds do not enable the optional BoringCrypto implementation.

The toolchain includes build-only third-party material, including its Go module tooling, pprof, demangle, and compiler support packages. Their upstream license and patent files remain in the unmodified toolchain distribution; the compiler itself is not redistributed as part of MemberID. This review does not cover future container base images, which need a separate inventory before adoption.

## Operator CLI

The Operator CLI, standalone management CLI and transitional `memberid` dispatcher link the
unmodified [Cobra v1.10.2](https://github.com/spf13/cobra/releases/tag/v1.10.2)
(Apache-2.0) and pflag v1.1.0 (BSD-3-Clause). Windows also links
inconshreveable/mousetrap v1.1.0 (Apache-2.0). Retain the copyright,
permission and disclaimer texts under `third_party/modules/github.com/`
in distributions. Apache patent and redistribution terms apply. These
dependencies impose no application source-disclosure requirement.

The module graph also includes go-md2man/v2 v2.0.6 (MIT) and blackfriday/v2
v2.1.0 (BSD-2-Clause) for upstream documentation generation. No command
imports that generator. The existing go.yaml.in/yaml/v3 version remains
v3.0.5. Recheck notices before distributing any of these tools.

## CI and development

The Firefox credential job uses the Ubuntu runner's browser and driver. The November 2026 runner supplied Firefox 160.0.1 and geckodriver 0.37.1. Each run records both versions. Firefox and geckodriver use MPL-2.0 with the third-party notices in their distributions. NSS certutil initializes the test profile's certificate database. Ubuntu's xdotool sends keyboard input on the disposable X display. These CI tools remain on the runner. See [Mozilla licensing](https://www.mozilla.org/foundation/licensing/), [geckodriver's license](https://github.com/mozilla/geckodriver/blob/master/LICENSE), and [xdotool's license](https://github.com/jordansissel/xdotool/blob/master/COPYRIGHT).

| Component | Exact version or revision | Terms and use |
| --- | --- | --- |
| actions/checkout | v7.0.1, `3d3c42e5aac5ba805825da76410c181273ba90b1` | MIT action, executed unmodified in CI; not bundled into MemberID. |
| actions/setup-go | v7.0.0, `b7ad1dad31e06c5925ef5d2fc7ad053ef454303e` | MIT action, executed unmodified in CI; not bundled into MemberID. |
| actions/upload-artifact | v7.0.2, `cf430e030ddbb5b0abf93d22962f4752f3646cd9` | MIT action; transfers the tested image within CI, not bundled into MemberID. |
| actions/download-artifact | v8.0.2, `9000827ccba6bdab643e8b6fd33ac0654aef8333` | MIT action; downloads the same run's image for publication, not bundled into MemberID. |
| Gitleaks | v8.30.1 | MIT CLI, executed unmodified locally and in CI; not bundled into MemberID. |
| Git and POSIX shell | Host or runner installation | Development tools, not copied or redistributed by MemberID. Git and GNU Bash have GPL terms governing their own distributions; invoking them does not incorporate their code into this executable. |

The container publication actions have a separate [resolved inventory and license provenance review](container-ci-components.md), including package archives missing their own notices. Their dependencies remain external CI tools.

The checkout and setup-go action releases' actual `LICENSE` and `.licenses/npm/` files were reviewed, including their bundled dependencies. The resolved action inventory is in [CI components](ci-components.md). It includes MIT, Apache-2.0, ISC, 0BSD, and Blue Oak Model License 1.0.0 material. These dependencies remain in the upstream action distributions and are not delivered to MemberID users.

Upstream records labelled `other` were inspected individually: the reviewed `@actions/http-client`, `balanced-match`, `brace-expansion`, and `concat-map` texts contain MIT grants. This is a finding about those exact bundled versions, not a blanket acceptance of unknown licenses. Blue Oak's notice/link obligation and patent grant apply to the reviewed minimatch package; Apache-2.0 notice and patent conditions apply to the reviewed Apache components. Preserve those terms if any action material is later redistributed.

CI downloads the exact Gitleaks Linux x64 archive and verifies SHA-256 `551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb`. The archive contains the binary, README, and upstream MIT license; those files remain together in the runner's tool directory. Its compiled dependency versions and inspected license families are recorded in [the scanner inventory](gitleaks-components.md), including the conditions for external-tool-only MPL-2.0 usage. Review changes to the scanner and its distribution before updating this pin.

The administration console now includes reviewed shadcn component source (including the Base Nova Sidebar, Sheet, and Tooltip), React, Base UI, Lucide icons, and generated local CSS/JavaScript. It uses system fonts. Exact frontend/toolchain versions, transitive packages, platform-specific optional packages, advisory assessments, and distribution boundaries are recorded in [the console inventory](web-components.md). Retained browser/source notices are in `third_party/web/NOTICES.txt` and accompany every distribution.

## Local Compose development

The local Compose build uses the official Node.js 26.13.1 and Go 1.27.4 images as build stages. They provide the reviewed toolchains and system dependencies. The Node.js release includes the [Node and bundled-components license file](https://github.com/nodejs/node/blob/v26.13.1/LICENSE). Build stages stay in their upstream distributions. The final local MemberID image contains the MemberID executable, embedded console build, and repository notices.

Caddy 2.11.9 is Apache-2.0. Existing Compose installations use the unmodified [official Caddy Alpine image](https://github.com/caddyserver/caddy-docker/tree/d322e6686bbce5622d98a04c84fadd43b5eb8c58/2.11/alpine), pinned by its multi-platform digest in Compose. The [Caddy license](https://github.com/caddyserver/caddy/blob/v2.11.9/LICENSE) and [image recipe license](https://github.com/caddyserver/caddy-docker/blob/d322e6686bbce5622d98a04c84fadd43b5eb8c58/LICENSE) were reviewed. The image's Alpine system packages include GPL, MIT, MPL, BSD, Apache, curl, and other upstream license terms. Setup mounts the image's CA trust bundle as local configuration rather than copying it into the MemberID image. The proxy image and trust bundle are pulled or extracted locally and are not redistributed by MemberID.

## PostgreSQL driver and tests

The runtime uses pgx v5.11.0 (MIT), selected from its upstream stable release. Its resolved runtime dependencies are pgpassfile v1.0.0 (MIT), pgservicefile v0.0.0-20240606120523-5a60cdf6a761 (MIT), puddle/v2 v2.2.3 (MIT), golang.org/x/sync v0.25.0 (BSD-3-Clause), and golang.org/x/text v0.44.0 (BSD-3-Clause). Exact module license texts and applicable Go patent grants were reviewed and retained under `third_party/modules/`. No dependency source is modified. Built distributions include these notices.

The module checksum file also records upstream dependency-test modules that are not linked into the executable. Checksum retention does not copy their source into MemberID. Reassess the inventory when adding dependencies or distributing additional tooling.

PostgreSQL 18 is a supported stable line, per [upstream's version table](https://www.postgresql.org/support/versioning/). Local development, integration, and recovery tests run a host-provided PostgreSQL 18 installation with its native utilities. The Firefox CI service uses the unmodified official image `postgres:18.6@sha256:bd5dfa494a5a259704365813dbfa5fa6b3e69be7348d43b547f540c730478583`. PostgreSQL runs as a separate process and is not linked into MemberID. Explicit database upgrades invoke an operator-installed PostgreSQL 18 `pg_dump`; recovery uses `pg_restore` and `psql`. Native acceptance selects clients from the host PostgreSQL 18 installation. They are not bundled with MemberID; the existing PostgreSQL distribution/license boundary applies. Its PostgreSQL, Debian packaging, and installed system-component notices remain in the upstream image. The image is also used unmodified for existing Compose installations and is not republished by this repository. PostgreSQL's own permissive license does not replace the separate BSD, MIT, Tcl, Artistic, GPL, LGPL, and other notices in its distribution. Redistributing a database or base image requires its own complete notice and source-offer review.

## OIDC provider and cryptography

The current protocol implementation uses upstream stable `github.com/zitadel/oidc/v3` v3.52.0 and `github.com/go-jose/go-jose/v4` v4.1.9. Both are Apache-2.0. The provider's `NOTICE` and go-jose's nested BSD-3-Clause `json/LICENSE` were inspected and retained with their root licenses. Dependency code is used unmodified; it is linked into the executable, not copied into application source.

The following additional resolved runtime modules were reviewed from their exact downloaded module contents. Their license texts are retained under `third_party/modules/` and included by the build script.

| Module | Version | License |
| --- | --- | --- |
| github.com/bmatcuk/doublestar/v4 | v4.10.4 | MIT |
| github.com/cespare/xxhash/v2 | v2.3.0 | MIT |
| github.com/go-chi/chi/v5 | v5.5.0 | MIT |
| github.com/go-logr/logr | v1.4.4 | Apache-2.0 |
| github.com/go-logr/stdr | v1.2.2 | Apache-2.0 |
| github.com/gorilla/securecookie | v1.1.2 | BSD-3-Clause |
| github.com/google/uuid | v1.6.0 | BSD-3-Clause |
| github.com/muhlemmer/gu | v0.3.1 | Unlicense |
| github.com/muhlemmer/httpforwarded | v0.1.0 | BSD-3-Clause |
| github.com/rs/cors | v1.11.1 | MIT |
| github.com/zitadel/schema | v1.3.2 | BSD-3-Clause |
| go.opentelemetry.io/auto/sdk | v1.2.1 | Apache-2.0 |
| go.opentelemetry.io/otel | v1.47.0 | Apache-2.0 |
| go.opentelemetry.io/otel/log | v1.47.0 | Apache-2.0 |
| go.opentelemetry.io/otel/metric | v1.47.0 | Apache-2.0 |
| go.opentelemetry.io/otel/trace | v1.47.0 | Apache-2.0 |
| golang.org/x/oauth2 | v0.38.0 | BSD-3-Clause |

The existing pgx, x/sync, and x/text versions above remain part of the executable. OpenTelemetry modules are kept on the current v1.47.0 stable line. No telemetry exporter or collector is configured by MemberID.

Apache-2.0 preservation, notice, modification-marking, and patent conditions apply to distributed material. MIT and BSD notice/disclaimer conditions also apply. The exact `gu` Unlicense text grants unrestricted public-domain use with a warranty disclaimer; retain it as provenance. These reviewed components impose no application source-disclosure or commercial-use restriction. Their terms do not determine the project's own license.

The resolved module graph also includes upstream test/tool-only modules: their actual license files, including nested material, were inspected. They use MIT, BSD, ISC, and Apache terms, remain unmodified in the module cache, and are not linked into the MemberID executable or shipped in a browser. A checksum entry is not a distribution of that module. Reassess this boundary if future tests import those modules directly or if additional tooling is packaged.

The console's relying-party import also adds checksum records for upstream tests using `github.com/jeremija/gosubmit` v0.2.8 (MIT) and `golang.org/x/net` v0.55.0 (BSD-3-Clause). Their exact module license files were reviewed; these packages are not imported by MemberID or distributed in its executable. Preserve their notices if that distribution boundary changes.

## DingTalk stream transport

The stream adapter links unmodified `github.com/coder/websocket` v1.8.15, the [upstream stable release](https://github.com/coder/websocket/releases/tag/v1.8.15) at revision `9c8faadccd1b679e811a79ce506f8a10237251ad`. The exact downloaded module and its `go.mod` were inspected: it requires Go 1.23 and adds no module dependencies. Its root `LICENSE.txt` is ISC, copyright 2025 Coder; no additional LICENSE, COPYING, NOTICE, or PATENTS files were present. The retained notice is under `third_party/modules/github.com/coder/websocket@v1.8.15/` and accompanies build output.

ISC permits use, modification, and redistribution, including commercial use, with its copyright and permission notice retained. It includes a warranty disclaimer and no application source-disclosure obligation. This library is linked into the server executable and used by local WebSocket tests; it is not delivered to browsers. The official DingTalk SDK was consulted as a protocol reference, without copying its implementation or adding it as a dependency. This review does not select MemberID's own license.

## SAML IdP and XML signatures

The restricted IdP links the unmodified upstream stable `github.com/crewjam/saml` v0.6.3 (BSD-2-Clause). The exact downloaded module, its Go 1.25 minimum, dependency manifests, and root/nested license inventory were reviewed. Request validation and XML signing use the maintained IdP implementation; MemberID does not implement its own XML signature algorithm.

| Additional linked module | Version | License |
| --- | --- | --- |
| github.com/beevik/etree | v1.8.1 | BSD-2-Clause |
| github.com/russellhaering/goxmldsig | v1.6.1 | Apache-2.0 |
| github.com/jonboulle/clockwork | v0.5.0 | Apache-2.0 |
| golang.org/x/crypto | v0.55.0 | BSD-3-Clause and Go patent grant |

Exact license texts and the applicable patent grant are retained under `third_party/modules/` and included in native/container distributions. No source modifications, browser assets, commercial-use restrictions, or application source-disclosure obligations are introduced. Preserve copyright/disclaimer text and Apache notice/patent terms when redistributing.

The resolved upstream test/helper graph additionally includes `github.com/golang-jwt/jwt/v5` v5.3.1 (MIT), `github.com/google/go-cmp` v0.7.0 (BSD-3-Clause), `gotest.tools/v3` v3.5.2 (Apache-2.0, including nested BSD-3-Clause difflib material), and `golang.org/x/net` v0.57.0 (BSD-3-Clause and Go patent grant). Their actual license files were reviewed; these modules are not linked by `cmd/memberid` or distributed. The `x/net` v0.57.0 checksums supersede the earlier v0.55.0 entries. Other previously inventoried runtime versions remain unchanged.

Security review identified [GO-2026-6909](https://pkg.go.dev/vuln/GO-2026-6909), an upstream SP assertion-parsing advisory with no fixed version listed at review. MemberID uses only the IdP side and does not call the affected `ServiceProvider.ParseResponse`, `ParseXMLResponse`, or `ParseXMLArtifactResponse` APIs. Its tests validate generated signatures directly before decoding typed data. This reachability distinction is not a claim that the module has no vulnerabilities; reassess before adding any SP/assertion-consumer functionality or updating the library.

## Independent SAML consumer test

The isolated `internal/interop/saml/package-lock.json` pins Node-SAML 5.2.0, the current stable npm release reviewed on 2026-11-16. It supports Node >=18 and is tested with the repository's Node.js 26.13.1 LTS. The consumer's direct XML packages match Node-SAML's supported dependency graph. Exact downloaded package manifests and all root/nested LICENSE/NOTICE/COPYING files were inspected before adoption; npm audit reported no advisories for this resolved fixture graph at review time.

| Package | Exact resolved version(s) | License |
| --- | --- | --- |
| `@node-saml/node-saml` | 5.2.0 | MIT |
| `@xmldom/xmldom` | 0.8.15 | MIT |
| `@xmldom/is-dom-node` | 1.0.1 | MIT |
| `xml-crypto` | 6.4.0 | MIT |
| `xpath` | 0.0.35, 0.0.33, 0.0.32 | MIT |
| `xml-encryption` | 3.1.0 | MIT |
| `xml2js` | 0.6.2 | MIT |
| `xmlbuilder` | 15.1.1, 11.0.1 | MIT |
| `escape-html` | 1.0.3 | MIT |
| `sax` | 1.6.1 | Blue Oak Model License 1.0.0 |
| `@types/node` | 26.6.6 | MIT |
| `@types/qs` | 6.15.1 | MIT |
| `@types/xml-encryption` | 1.2.4 | MIT |
| `@types/xml2js` | 0.4.14 | MIT |
| `undici-types` | 8.9.0 | MIT |

These 18 resolved package instances remain unmodified test tools, installed with lifecycle scripts disabled. They are neither linked into the Go executable nor included in console/browser assets, native packages, or runtime images. Upstream notices remain in `node_modules` beside the unmodified packages. MIT copyright and permission notices must accompany redistributed copies; Blue Oak requires its license text or link and grants contributor patent rights. There are no application source-disclosure or commercial-use restrictions. Reassess and retain the complete notices before changing this distribution boundary. The existing OpenSSL tool and pinned PostgreSQL image are used externally under the previously recorded terms. No additional image or application license is introduced.

## Static Admin Portal

The [lockfile](../portal/package-lock.json) records 127 resolved package
entries including nested and platform-specific packages. The [build check](../portal/notices.mjs)
pins that inventory by SHA-256 and checks installed runtime manifests,
versions and license files. Keep the resulting `NOTICES.txt` beside the
static assets. Review changed terms and browser output before updating
the pin.

The production graph uses MIT terms. It includes React and React DOM
19.3.1, Ant Design 6.7.4, openapi-fetch 0.17.0, the Ant Design component
and icon packages and their helpers. Preserve copyright, permission and
disclaimer text including both licenses where present. The is-mobile
5.0.0 README contains its full MIT grant. The @ant-design/icons-svg 4.6.0
archive omits the [upstream MIT file](https://github.com/ant-design/ant-design-icons/blob/7f2516ac91226d2b41f93b35cb5197c8d94f7189/LICENSE).
The build retains the identical license shipped in @ant-design/icons 6.3.4.
No external fonts or remote assets are required.

Build-only packages include TypeScript 6.0.3 and detect-libc 2.1.2
(Apache-2.0), Vite 8.3.8, Rolldown 1.2.19, its matching optional bindings,
@tybys/wasm-util 0.10.5, type declarations and other MIT tools, picocolors
1.1.1 (ISC), tslib 2.9.1 (0BSD), source-map-js 1.3.0 (BSD-3-Clause) and
Lightning CSS 1.33.0 with platform variants (MPL-2.0). See the
[shared toolchain review](web-components.md) for native binding and
bundled dependency terms. The build includes Vite's complete license file
for possible browser helpers. Build tools and native binaries stay out
of the distribution. Recheck patent, notice, non-endorsement and MPL
source obligations before changing that boundary.

## API contracts and Swagger UI

The [contract inventory](../contracts/reviewed.json) records the exact Go
tool and transport dependency versions, the reviewed [npm lock](../contracts/package-lock.json)
digest and hashes of the browser files and notices. Generation compares the
resolved Go packages with this inventory. The asset step checks the npm lock
and shipped files. Review upstream terms and changed transitive contents
before updating these values. Use the [contract workflow](api-contracts.md)
to reproduce both checks.

| Component | Version | Reviewed use and obligations |
| --- | --- | --- |
| [oapi-codegen](https://github.com/oapi-codegen/oapi-codegen/releases/tag/v2.9.0) and runtime | v2.9.0 and v1.10.0 | Apache-2.0. Go tool and generated transport tests. The tool stays on the build host |
| kin-openapi | v0.153.0 | MIT. OpenAPI document and union validation in tests |
| openapi-typescript and openapi-typescript-helpers | 7.13.0 and 0.1.0 | MIT. Generate TypeScript path types |
| TypeScript | 5.9.3 | Apache-2.0. Isolated build peer required by openapi-typescript 7.13.0 (`^5.x`). Retain the package's third-party notices. Use the existing portal compiler for consumer checks |
| openapi-fetch | 0.17.0 | MIT. Node HTTP test client. Include its copyright and permission notice before browser distribution |
| swagger-ui-dist | 5.36.0 | Apache-2.0 with embedded component terms below. Only the unmodified browser bundle and CSS are used |

Go module LICENSE, NOTICE and PATENTS files include MIT, BSD-3-Clause and
Apache-2.0 terms. Preserve the libyaml MIT portions in both YAML ports, the
jsonpointer and YAML notices and Go patent grants. Additional upstream test
and module metadata includes regexp2 v1.11.4, kr/text v0.2.0, go-jsoncommentstrip
v1.0.0, doublestar v1.1.1 and bom at 59b7046e48ad (MIT), gnuflag at
2ce1bb71843d and x/net v0.63.0 (BSD-3-Clause), go-openapi/testify v2.8.0 and
oapi-codegen/nullable v1.2.0 (Apache-2.0). The x/net checksums supersede
v0.57.0. The standalone management CLI and Admin Portal BFF link the generated
management client. Redistribute the unmodified oapi-codegen/runtime v1.10.0
(Apache-2.0) and go-jsonmerge/v2 v2.0.0 (MIT) license texts in
`third_party/modules/github.com/` with these binaries. Neither module includes
a separate NOTICE file. The CLI build checks both Linux and Windows notices.

The 37 locked npm packages include MIT, ISC, Apache-2.0 and Python-2.0
(argparse 2.0.1) terms. Choose MIT for type-fest 4.41.0. The actual
uri-js-replace 1.0.3 license is MIT No Attribution. For two tarballs with
no license file, the [Redocly](https://github.com/Redocly/redocly-cli/blob/bf632129902389409c4a4d2936300cd8e6c5e3c8/LICENSE.md)
and [change-case](https://github.com/blakeembrey/change-case/blob/8aaff31471c918d3eac2b40939c601bee37375dd/LICENSE)
release commits confirm MIT. Disable install scripts including @scarf/scarf
1.4.0. These build and test dependencies stay on the host with their notices.

Serve Swagger's complete LICENSE, SmartBear NOTICE and extracted JavaScript
license comments in `NOTICES.txt` alongside the assets. The bundle includes
React 18.3.1 and other MIT material, DOMPurify 3.4.17 (choose Apache-2.0)
and ieee754 (BSD-3-Clause). Retain the [full BSD text](../third_party/swagger-ui/ieee754-LICENSE.txt)
in addition to the bundle's short notice. Preserve copyright, permission and
disclaimer terms, non-endorsement conditions, applicable patent grants and
change notices if modifying Apache material. No source disclosure or
commercial-use restriction is introduced by this use.

## Native and container distributions

The distribution builder uses the existing Go 1.27.4 toolchain with cgo disabled. Native packages retain the complete reviewed `third_party/` directory. The Linux container copies that same statically linked executable and its notices into `FROM scratch`; no base operating-system image, libc, shell, package manager, or extra dependency is incorporated. The image retains notices under `/usr/share/memberid/third_party/` and build metadata under `/usr/share/memberid/BUILDINFO`.

Docker/BuildKit is an external build/runtime tool and is not copied into MemberID. The Dockerfile has no external frontend or base-image download. A CA bundle is a required operator-supplied runtime mount and is not copied into the image or native package. Its source, updates, and any redistribution obligations belong to the deployment's trust-store distribution. Reassess this inventory before bundling certificates, an operating-system layer, or other runtime material. No project license or public release is selected by these packaging commands.

## External GitLab acceptance fixture

The opt-in interoperability check runs unmodified `gitlab/gitlab-ce:19.5.5-ce.0` for Linux amd64, pinned to manifest `sha256:5f97f753bb3b990271c26670aa3f49fe5adf9c752ea783bf4b2c86d76b27ba4d`. The image release metadata, GitLab source license, `/opt/gitlab/LICENSE`, `/opt/gitlab/LICENSES/`, `/opt/gitlab/dependency_licenses.json`, and `/opt/gitlab/licenses/` component inventories were inspected. GitLab CE code is MIT, Linux-package source has Apache-2.0 terms, and documentation has separate Creative Commons terms. The entire image is not uniformly MIT licensed; see [GitLab's package licensing records](https://docs.gitlab.com/administration/package_information/licensing/).

The image retains bundled system, server, Ruby, JavaScript, font, and data notices. Its inventories include MIT, BSD, Apache-2.0, ISC, MPL-2.0, GPL, LGPL, Ruby/Artistic, EPL-2.0, SIL OFL, CC-BY, PostgreSQL, and other component-specific terms. The PDF gems' retained `COPYING` files permit Ruby terms or GPL alternatives. Generated metadata is not a blanket license grant: `syslog_protocol` 0.9.2 is labelled unknown in the image, while its [upstream README](https://github.com/eric/syslog_protocol) contains an MIT grant; the packaged gem omits that README. The embedded `inspec-core` 6.6.0 `Chef-EULA` file refers packaged RubyGems distributions to separate Progress Chef terms. The fixture neither invokes InSpec nor enables remote syslog. Those components are not adopted as MemberID dependencies, and their labels do not become an allowlist for future incorporation or redistribution.

This use is limited to an external, unmodified, disposable GitLab application reached through HTTP/OIDC. No GitLab code, assets, fonts, bundled libraries, or image layers are incorporated into MemberID source or distributions. This repository does not modify or republish the GitLab image. The normal upstream image retains its own notices and provides GitLab's browser assets only within the local test. MemberID's distributed executable and container remain the artifacts described above. Modification, incorporation, redistribution, or a new use of any bundled component requires a separate exact-version review, including missing notices, source-disclosure/source-offer duties, font and data attribution, patent conditions, and any separately licensed tooling. This fixture review does not choose MemberID's project license.
