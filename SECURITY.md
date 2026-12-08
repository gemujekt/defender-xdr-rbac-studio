# Security policy

Security-Contact: https://github.com/gemujekt/defender-xdr-rbac-studio/security/advisories/new

## Reporting vulnerabilities confidentially

Please report suspected vulnerabilities exclusively and privately through GitHub
Private Vulnerability Reporting: open the **Security** tab of the repository and
choose **Report a vulnerability**, or use the link above. Do not use public issues,
pull requests or discussions. If possible, describe the affected component,
reproduction steps, expected and actual impact, and an assessment of
exploitability. The report stays visible only to you and the maintainer until an
advisory is published.

## Response targets

The project has a single maintainer, so the following are best-effort targets,
not guarantees:

- Acknowledgment of receipt normally within three business days.
- Initial assessment (affected or not, severity, planned handling) normally
  within ten business days.
- Coordinated disclosure: standard embargo of 90 days from acknowledgment, or
  earlier by agreement with the reporter. For actively exploited vulnerabilities,
  the fix is expedited.
- On request, reporters are credited by name in the changelog or advisory; there is
  no bug bounty program.

## Supported versions

Only the current release state (currently the 0.4.x line) receives security fixes.
Older versions are not backported; upgrading to the current version is the intended
path.

## Scope

The reportable scope includes the browser application, the PowerShell exporter, the
Node collection service including token provider, transport and store, the local
read service (retrieval service), and the signing and checksum tools of this
repository. Out of scope are vulnerabilities in Microsoft services and APIs (please
report them directly to Microsoft) and misconfigurations of a self-operated hosting
environment. A reminder of the security model: the tools deliberately have no write
path into Microsoft Defender, Microsoft Entra or Microsoft Graph; reports that show
such a path are especially urgent.
