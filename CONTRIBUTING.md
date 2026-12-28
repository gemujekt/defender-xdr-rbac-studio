# Contributing and development

## Contribution model

Contribution-Model: DCO-1.1

External contributions are accepted under the [Developer Certificate of Origin 1.1](https://developercertificate.org/).
Every commit must carry a `Signed-off-by:` line with a real name and a reachable
email address (`git commit -s`); with it you certify that you may submit the
contribution under the project's Apache-2.0 license. Contributions are accepted and
distributed under the [Apache License, Version 2.0](LICENSE). Contributions without
a sign-off are not merged; in exceptional cases, the maintainer decides after a
documented case-by-case review. Rules of conduct are in the
[Code of Conduct](CODE_OF_CONDUCT.md), security reports belong in the private
channel in [SECURITY.md](SECURITY.md), and the decision model is in
[GOVERNANCE.md](GOVERNANCE.md). Pull requests need a review by a code owner
listed in `.github/CODEOWNERS`; `npm run release:check` keeps public tags
fail-closed unless `.github/CODEOWNERS` and `GOVERNANCE.md` name a concrete owner.

## Local workflow

1. Create a short feature branch from `main`.
2. Change domain logic and interface separately where possible.
3. Install the dependencies reproducibly with `npm ci` and check the environment with `npm run doctor`.
4. Create the unversioned release artifacts with `npm run build`.
5. Run `npm run verify`; for interface changes also `npm run test:e2e`, and for changes to the PowerShell exporter or the setup script `npm run test:powershell`.
6. Secure your changes with a precise commit.

## Documentation

- Every label named in the documentation must appear verbatim in the interface
  (`src/presentation/index.template.html`, `src/application/ui-labels.mjs` or
  `src/application/contextual-help.mjs`). Every named npm script must exist in
  `package.json`, and every PowerShell parameter in the `param()` block of
  `Initialize-DefenderRbacAccess.ps1` or of
  `Export-DefenderRbacSnapshot.ps1`.
- Generated HTML documents are never edited by hand: `npm run guide:html` generates
  the complete guide, `npm run usage:html` the status and setup documents, and
  `npm run manual:html` the application manual from
  `src/application/manual-guide.mjs`. `npm run verify` checks that they are in sync
  and, with `npm run docs:baseline:check`, dates, evidence figures and superseded
  labels.
- Documentation and interface texts use American English.
- User-visible changes belong in the "Unreleased" section of `CHANGELOG.md`.

The application remains fully runnable as a standalone HTML file during the gradual modularization. Changes to the browser runtime are made in `src/presentation/index.template.html`; `index.html` and `dist/` are generated exclusively with `npm run build`. `npm run verify:reproducible` must stay green for build changes.

Browser domain logic is bundled through `src/app/browser-runtime.mjs`. Schema validators are precompiled at build time; the Content Security Policy must not be weakened by `unsafe-eval`, external scripts or network fallbacks.

## Commit convention

- `feat:` new feature
- `fix:` bug fix
- `refactor:` structural change without intended functional change
- `test:` test coverage
- `docs:` documentation
- `chore:` project and tooling maintenance

## Quality boundaries

- No tenant write permission in the live read-only connector.
- No tokens, secrets or certificates in the browser or repository.
- Preserve unknown Microsoft actions and raw source payloads losslessly. Service principals are the documented exception: they keep a fixed field list.
- Always stop snapshot schema errors before the semantic check; only complete, semantically valid runs that match the versioned source contract may be authoritative.
- Accept signed snapshots only against externally held public keys; never store private keys, secrets or certificates in the browser, fixtures or repository.
- Treat tenant drift and contract drift separately; apply set semantics only to arrays known exactly by collection and pointer, do not silently reorder unknown provider arrays, and never use partial runs as proof of deletion.
- Until a new, explicit architecture decision, restore code remains a pure planner without a network or write executor.
- Mark partial API failures as `partial`; never silently mix them with demo data.
- Paginate all dynamic lists completely and respect throttling.
- UI, exports and draw.io output must stay free of overflow with long real tenant values.
- Search, multi-select, dialog sizes and copy actions must meet the [binding UI and UX principles](docs/ui/interaction-and-layout-principles.md).
