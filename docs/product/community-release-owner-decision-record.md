# Owner decision record for the community release

Status: **decided** · As of: 22 December 2026

This record lists the owner decisions behind the public release of the project
and the GitHub repository settings that make them effective. The files named in
the table are the binding source; this record only summarizes them. It is not
legal advice.

## Decisions

| No. | Topic | Decision | Binding file |
|---:|---|---|---|
| 1 | Publication | Open source on GitHub under the personal account `gemujekt`, repository `gemujekt/defender-xdr-rbac-studio`; first public release is 0.4.0 | `README.md`, `CHANGELOG.md` |
| 2 | Project license | Apache License 2.0; copyright line `2026 Defender XDR Access Assurance Workbench contributors` | `LICENSE`, `NOTICE`, `package.json` |
| 3 | Maintainer and release owner | Patrick Thoma (`@gemujekt`) is the sole maintainer, code owner and release owner | `.github/CODEOWNERS`, `Release-Owners:` in `GOVERNANCE.md` |
| 4 | Governance | Maintainer-led with public RFC issues; an explicitly documented solo-maintainer model. Four-eyes approvals become binding once a second maintainer is admitted | `GOVERNANCE.md` |
| 5 | Contribution model | Developer Certificate of Origin 1.1 (`Signed-off-by:`); no CLA | `Contribution-Model:` in `CONTRIBUTING.md` |
| 6 | Vulnerability reports | GitHub Private Vulnerability Reporting; no e-mail contact | `Security-Contact:` in `SECURITY.md` |
| 7 | Code of conduct | Contributor Covenant 2.1; reports reach the maintainer through GitHub's report function for repository content; moderation by the maintainer with a documented recusal rule; no e-mail contact | `Enforcement-Contact:` in `CODE_OF_CONDUCT.md` |
| 8 | Release artifacts | Built reproducibly with SHA-256 checksums, CycloneDX SBOM and a vulnerability statement (VEX); not signed and without provenance attestation | `SUPPLY-CHAIN.md`, `docs/deployment.md` |

`npm run release:check` verifies the machine-readable part of these decisions
(license identifier and text, the `Contribution-Model:`, `Security-Contact:`,
`Enforcement-Contact:` and `Release-Owners:` markers and an effective
`CODEOWNERS` rule) and passes. A project license other than `Apache-2.0` or
`MIT` would require a deliberate change to that check and its tests. The check
proves neither reachability of a channel nor repository permissions; those
follow from the repository settings below.

## Still open

- The acceptance run against a real tenant; see
  [`STATUS-ASSUMPTIONS-REFERENCES-AND-OPEN-ITEMS.md`](../STATUS-ASSUMPTIONS-REFERENCES-AND-OPEN-ITEMS.md).
- Publisher signature and provenance attestation of the release artifacts.
- Design-partner, time-to-first-insight and manual accessibility results in
  accordance with the [validation contract](design-partner-validation-protocol.md).

## GitHub repository settings

The files above only take effect once the matching repository settings exist in
`gemujekt/defender-xdr-rbac-studio`:

- **About:** description "Offline-first access assurance workbench that
  visualizes and reviews Microsoft Defender XDR Unified RBAC." (the
  `description` in `package.json`); topics `microsoft-defender`,
  `defender-xdr`, `rbac`, `unified-rbac`, `entra-id`, `security-tools`,
  `access-review` and `offline-first`.
- **Social preview:** upload `assets/social-preview.png`
  (Settings → General → Social preview).
- **Security:** enable Private Vulnerability Reporting (the channel named in
  `SECURITY.md` and in the issue chooser), Dependabot alerts and Dependabot
  security updates; `.github/dependabot.yml` already schedules version updates.
- **Reported content:** enable "Reported content" for the repository
  (Settings → Moderation options → Reported content), so that contributors can
  report content to the maintainer; `CODE_OF_CONDUCT.md` relies on this
  channel.
- **Branch ruleset for `main`:** require the jobs of the `CI` workflow as
  status checks and linear history, but not the `macOS` workflow, because GitHub
  does not always assign a macOS runner; block force pushes and
  deletion. Add a required pull request with review from code owners once a second maintainer
  exists: as the sole code owner, the maintainer cannot approve their own pull
  requests.
- **Tags:** protect `v*` tags so that a published tag cannot be moved or deleted,
  matching the immutable-release rule in `GOVERNANCE.md`.
- **DCO:** install a DCO check (for example the DCO GitHub App) so that commits
  without `Signed-off-by:` fail, as `CONTRIBUTING.md` requires.
- **Labels:** create the label `rfc`, which `GOVERNANCE.md` uses for RFC issues.
- **Pages:** set the source to GitHub Actions, so that the live demo workflow
  can deploy the released file.
- **Features:** issues on; wiki off (documentation lives in `docs/`).

After the settings exist, test the vulnerability and conduct reporting channels
once from an account other than the maintainer's, and confirm the DCO check with
one commit that lacks `Signed-off-by:`.
