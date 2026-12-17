# Changelog

All notable changes to this project are documented in this file. The structure
follows [Keep a Changelog]; released versions follow [Semantic Versioning].

## Unreleased

No changes yet.

## 0.4.1 – 2026-12-17

Maintenance release. The application behaves as in 0.4.0 except for the
Markdown export fix below.

### Fixed

- **Markdown report:** table cells now escape a backslash before the cell
  separator. A value such as `a\|b` could previously shift the following cells
  of its row.
- **Validation contract check (`npm run validation:check`):** the check of the
  package version no longer backtracks exponentially on a crafted pre-release
  string. The accepted versions are unchanged. The check only reads a local
  file and is not part of the browser application.
- **Delivery archive:** the ZIP is now byte-identical regardless of the time
  zone of the build machine. In 0.4.0 the archive built by GitHub and a local
  build had identical file contents but different ZIP timestamps and therefore
  different checksums.

### Project

- GitHub code scanning (CodeQL) is enabled for the repository; the first two
  fixes above come from its first run.

## 0.4.0 – 2026-12-08

First public release.

### What the release contains

- **Local application:** a single HTML file that runs offline in a current
  browser. It shows the access model, effective access with the path from person
  through group, assignment and role to the scope, the matrix of roles against
  all 35 Unified RBAC permissions, device scopes, the built-in Microsoft Entra
  roles with their Microsoft workload mappings, a relationship graph and a
  shared work list of findings.
- **Review and planning:** a protected editing mode with undo and redo, a change
  plan with scenario comparison and scope of impact, a restore plan as a trial
  run, named local versions and a local audit log. Nothing is applied in the
  tenant.
- **Data import:** project JSON, tenant data states, Microsoft Graph data
  packages and Defender portal or normalized CSV, each with a guided review,
  conflict decisions and a correction editor for faulty files.
- **Output:** evidence bundle (ZIP), JSON, CSV, XLSX, Markdown, HTML report, PDF
  print view, SVG, PNG and draw.io.
- **Community policy packs:** declarative review rules in plain JSON that
  execute no code, with three starter packs.
- **User manual:** built into the application and available as a standalone
  HTML document, together with a setup guide and a complete guide.

### Tooling

- **PowerShell exporter** (`Export-DefenderRbacSnapshot.ps1`): creates a data
  state of a tenant with a delegated, read-only sign-in.
- **Setup script** (`Initialize-DefenderRbacAccess.ps1`, optional): creates the
  read-only app registration that the exporter or the collection service signs
  in with. It shows its plan and asks before any change, supports `-WhatIf` and
  is undone with `-Remove`. It creates no client secret and no write permission,
  and it reuses an existing app registration only when nobody else owns it and
  it carries no foreign credential.
- **Collection service and local read service** (`npm run sync:tenant`,
  `npm run dev:live:connected`): read a tenant at fixed intervals for a single
  user on `127.0.0.1`.
- **Command-line tools:** import validation, data state diff and impact,
  signing and verification of data states and evidence bundles, restore plan,
  support bundle and an environment check (`npm run doctor`).
- **Microsoft Graph contract check** (`npm run graph:contract`): compares every
  Graph route, query option and field the tools use with Microsoft's published
  `$metadata` for v1.0 and beta.

### Security and supply chain

- Application, exporter, collection service and read service only read; they
  have no write path into Microsoft Defender, Entra ID or Microsoft Graph. The
  optional setup script creates one read-only app registration per mode and
  nothing else.
- The portable file makes no network connection (`connect-src 'none'`), loads
  nothing from a CDN and contains no telemetry.
- Release bundles are built reproducibly and contain checksums, a CycloneDX
  SBOM, the maintainer's vulnerability statement (VEX) with the recorded
  dependency audit (0 known vulnerabilities in 7 production dependencies on
  8 December 2026), `SECURITY.md`, `PRIVACY.md` and `SUPPLY-CHAIN.md`. They are
  not signed, and there is no provenance attestation.
- The live demo on GitHub Pages serves the released file unchanged, checked
  against the release checksums.

### Known limits

- The application is covered by automated tests against synthetic data. It has
  not yet been run against a real Microsoft tenant; exporter, setup script and
  collection service are tested against simulated tenants and Microsoft's
  published interface descriptions.
- 15 of the 35 Defender permissions have no Graph action string published by
  Microsoft. Such an action stays visible as an unmapped technical action and
  is marked for review.
- Defender role management uses Microsoft Graph beta endpoints, whose contract
  can change. A `condition` on a role assignment or role permission is not
  evaluated.
- Device group rules, rank, remediation level and access lists have no public
  read API and are added as portal CSV.
- No multi-user operation, no sign-in (OIDC), no hosted service. National
  clouds are not supported.
- Chromium runs the full browser suite; Firefox and WebKit run the core journey.
  Automated accessibility checks pass; manual screen reader, keyboard and touch
  acceptance has not been done.

The complete list is in the README section "What works today and what does not"
and in `docs/STATUS-ASSUMPTIONS-REFERENCES-AND-OPEN-ITEMS.md`.

[Keep a Changelog]: https://keepachangelog.com/en/1.1.0/
[Semantic Versioning]: https://semver.org/spec/v2.0.0.html
