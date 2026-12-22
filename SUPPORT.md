# Support

## Community support

This project is maintained by a single maintainer with community contributions,
without a guaranteed response or resolution time. Structured GitHub issue templates are available for reproducible
bugs and concrete feature proposals.

Before opening a new report, please proceed as follows:

1. Check `README.md`, the "Open items" section in
   `docs/STATUS-ASSUMPTIONS-REFERENCES-AND-OPEN-ITEMS.md` and existing issues.
2. Reproduce the problem with the current release or a named commit.
3. Prepare the smallest possible anonymized example, ideally with the practice data
   under `demo-data/` or the fixtures under `fixtures/`.
4. Fill in the matching issue template completely.

This repository does not replace Microsoft support and is not a channel for
incidents or changes in a production Microsoft tenant.

## Privacy and diagnostic data

Public issues, pull requests and attachments must not contain, in particular:

- access or refresh tokens, cookies and session data
- private keys, certificates, client secrets or connection strings
- real tenant, user, group, device or subscription IDs
- non-anonymized screenshots, exports, snapshots or audit data
- internal names, email addresses, domains or security policies

Use synthetic IDs and the existing fixtures to reproduce a problem. Treat
accidentally published data as compromised, and have affected credentials renewed
immediately by the responsible operator. For questions about a specific data state,
`npm run support:bundle` creates a support bundle without direct tenant
identifiers; unknown action values stay redacted in it by default.
The implemented local data behavior and its deletion limits are described in
[`PRIVACY.md`](PRIVACY.md).

## Security vulnerabilities

Security vulnerabilities must not be reported as a public issue. Report them
exclusively through GitHub Private Vulnerability Reporting, as described in
[SECURITY.md](SECURITY.md): open the **Security** tab of the repository and choose
**Report a vulnerability**. Do not disclose technical details publicly until you
receive a response.

## Scope of help

Helpful community requests contain the version or commit, environment, reproduction
steps, expected and actual behavior, and only sanitized diagnostic information:

- For startup and environment problems of the Node.js-based operating modes,
  `npm run doctor -- --json` in the source directory produces a report without
  paths, host names or tenant data.
- For a startup error card or the "Unexpected error" message, the "Diagnosis:" line
  shown there is sufficient.
- For direct retrieval errors, state the error code and HTTP status from
  **Technical details**; you can find the request ID shown there again in the
  terminal of the read service.
- For collection service errors, the result line "Run finished: …" with the detail
  lines below it is sufficient, after removing the tenant ID.
- For the PowerShell exporter and the setup script, state the command without IDs,
  the output of `$PSVersionTable.PSVersion`, the way you signed in and, with
  `-UseMgGraphSession`, the version of the module `Microsoft.Graph.Authentication`.
  Add the line "Snapshot export failed: …" and the lines below "These errors
  prevent the export:". Replace IDs, names and domains first.
- All command-line tools explain their options with
  `npm run <command> -- --help`.

General Microsoft licensing, tenant or product questions belong in the official
Microsoft support channels.
