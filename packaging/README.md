# MemberID distribution

MemberID is a self-hosted OpenID Connect provider with independent Member identities for each organization.

Verify trusted files with `sha256sum --check SHA256SUMS`. `BUILDINFO` identifies the selected version, target and toolchain. From this directory use `python3 -B packaging/components.py verify . VERSION`, appending the component name for a single-component build. Retain the original `release.json` for comparison with recovery files. Keep the `third_party/` notices with the programs.

Deploy from `components/NAME/`. Each program has the same name as its directory with an additional `.exe` on Windows. The static Admin Portal includes its own browser notices. The transitional launcher at the root of a full package is separate from the workstation CLI in `components/memberid/`.

Follow [distribution and deployment](docs/distribution.md) for native or container operation, and [operator setup](docs/operations.md) to initialize an empty PostgreSQL database, protect installation material, register clients, and configure an authentication provider. Existing databases and configuration are never initialized or replaced automatically.

The Linux package includes minimal Docker targets for the individual programs and a static file export. Mount separate protected configurations and a maintained CA trust bundle at runtime. The distribution contains no installation secrets, database, authentication bypass or external provider credentials.

MemberID's project license remains undecided. The included third-party notices describe their respective components; they do not assign a license to MemberID. Creating this directory or image does not publish a release.
