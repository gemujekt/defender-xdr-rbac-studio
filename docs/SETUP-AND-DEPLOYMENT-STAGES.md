# Setup and deployment stages: what you need to do to get the full value from the application

Updated: 24 December 2026  
Valid for: Defender XDR Access Assurance Workbench 0.4.3  
Audience: security and permission owners, internal audit, data protection, consultants and managed service providers  
Prior knowledge: no programming skills; stages 2 and 3 require tenant administration rights  
License: Apache-2.0

## 1. What this document answers

For the authoritative scope, assumptions, Microsoft references and open
acceptance work, also use the status document
`STATUS-ASSUMPTIONS-REFERENCES-AND-OPEN-ITEMS.md` (also included in the delivery
package as an HTML document).

Paths in this document follow the delivery package. If you cloned the repository
from GitHub or downloaded it as a ZIP instead, the root of your clone takes the
place of the `source/` directory: wherever this document says `source/`, it means
the folder that contains `Initialize-DefenderRbacAccess.ps1` and `package.json`.

This document answers four questions, in this order:

1. **What does the application do** and which questions does it answer for you?
2. **Which deployment stage** do you need for your purpose?
3. **What exactly do you have to do**, step by step, with the concrete commands and click paths?
4. **How do you recognize** that everything is running correctly?

The application is deliberately designed so that you can start small. To get started, you need neither a tenant nor an installation nor an approval. Each further deployment stage adds automation without making you discard what you have already learned: the assurance interface, the data format and the trust check remain identical across all stages.

If you are only looking for the fastest route to a first result, read chapter 5 and then chapter 9.

If you want to see your own tenant as quickly as possible, go straight to chapter 6.3: one setup script, one check and one export, about ten minutes in total.

## 2. What the application does for you

Microsoft Defender XDR spreads permissions across several systems: Defender roles with their technical actions, Entra directory roles, time-limited rights from Privileged Identity Management, and device groups that narrow the scope. The portal shows these building blocks separately. The question that ties them together remains unanswered.

The application answers exactly that question: **Who can do what, in which area, and why?**

This leads to the typical use cases:

| Occasion | What you do in the application | Result |
| --- | --- | --- |
| Recurring recertification of permissions | Review roles, assignments and effective access paths and record your decisions | a traceably documented review |
| Audit or internal review | Produce an evidence bundle with checksums and source references | supporting evidence for a review; not a compliance archive |
| Suspicion of excessive rights | Compare roles with their technical actions and trace access paths | a substantiated finding instead of a guess |
| Changes over time | Compare two data states | a documented list of deviations |
| Role model planning | Play through changes as a scenario | a decision basis without touching the tenant |
| Handover to consultants or auditors | Pass on a data state in pseudonymized form | controlled disclosure |

One limit applies in every deployment stage and is enforced technically: **the application has no way to write to Microsoft Defender, Microsoft Entra or Microsoft Graph.** It reads, reviews and documents. You continue to make changes to your tenant in the tools you already use.

## 3. The deployment stages at a glance

| Deployment stage | What you achieve with it | What you need | Setup effort | Data freshness |
| --- | --- | --- | --- | --- |
| **1 Try it out** | get to know and evaluate the complete interface using practice data | just a current browser | about 5 minutes | practice data with no tenant reference |
| **2 First real data state** | a genuine review of your tenant, evidence bundle, disclosure | PowerShell 7.4 and a read-only sign-in to the tenant | about 10 minutes with the setup script, 30 to 60 minutes by hand | state as of the respective export |
| **3 Continuous connection** | continuously current data without manual file handover | app registration with a certificate, Node.js 24.14.1 or newer, a workstation or server | about 20 minutes with the setup script, one to two hours by hand; plus the waiting time for consent if someone else grants it | refreshed every 15 minutes by default |

The project provides and maintains these three stages. Shared operation for a
team, with sign-in for several people, is not provided or maintained by the
project; the feature scope has been frozen since 7 November 2026 as a local,
single-user view. Chapter 8 is a reference note for readers who want to build
such an operation themselves.

The stages build on each other, but **no stage is mandatory on the way to the next one**. If you already know that you want continuous operation, you can skip stage 2. We still recommend it, because it lets you check the data scope and read permissions interactively once and look at your tenant data deliberately before you automate a service. Stage 2 uses a separate app with delegated permissions; it does not confirm the application permissions of stage 3.

The full analytical value is available from stage 2 onwards. Stage 3 adds no new review scope; it takes the recurring manual work off your hands and reports the deviation from the previous run. A long-term history builds up when you keep data states as files and compare them with `npm run snapshot:diff`.

## 4. Which deployment stage suits you

Work through the questions from top to bottom. The first answer that applies names your stage.

| Your situation | Your deployment stage |
| --- | --- |
| I want to see first whether the tool suits us, and I have no tenant access | Stage 1 |
| I run a review one to four times a year, for example for recertification or for an audit | Stage 2 |
| I want to be able to look at the current state at any time without exporting first | Stage 3 |
| I look after several tenants and compare them regularly | Stage 3 |
| Several people should work with the same data at the same time and sign in | Not provided by the project; see the reference note in chapter 8 |
| I am not allowed to install anything on this machine | Stage 1 or stage 2 |

A common and sensible route is: stage 1 today to get acquainted, stage 2 in the same week for the first real review, and stage 3 as soon as the review becomes routine.

## 5. Deployment stage 1: try it out in five minutes

### 5.1 What you achieve with it

You see the complete interface with all evaluations, based on a synthetic set of practice data. This is well suited to evaluating the tool, to training sessions and to preparing a review, without any real data being involved.

### 5.2 What you need

A current desktop browser. Nothing else: no installation, no sign-in, no internet connection.

Some browsers restrict local storage and signature verification (Web Crypto) for files opened directly (`file://`). If the header then shows **Session only · browser storage blocked** or **Session only · not saved permanently**, changes are lost when you close the tab. In that case, start the application in the `source/` directory with `npm run dev` and open `http://127.0.0.1:8765/`; this requires Node.js 24.14.1 or newer.

### 5.3 What you do

1. Unpack the delivery package.
2. Open the file `application/defender-xdr-rbac-studio.html` with a double click. On first start, the overview shows a notice about the demo model; **Import your own data** takes you straight to **Data import and output**.
3. Choose **Edit** in the header and confirm **Activate editing**.
4. Open **Data import and output** on the left. On narrow screens the area sits in the **More** menu under **Data and settings**. The **Read file** card sits at the top of the page. While editing is not yet active, it explains the way there and offers **Go to the “Edit” button**.
5. In the card, choose **Choose file** and, within it, the file `02-nordlicht-werke-valid-tenant-snapshot.json` from the folder `source/demo-data/`.
6. If **Prepare data import** appears, keep
   unknown actions unchanged as raw evidence for the practice run and choose
   **Apply corrections and continue**.
7. In **Review data import**, select **Create new local project from this file**, review the trust dimensions and choose **Apply to draft**.
8. Choose **Save** in the header. The dialog summarizes new, changed and removed objects; confirm with **Save changes**.

### 5.4 How you recognize that it is running

The header shows the practice tenant “Nordlicht Werke, live demo”, and the areas **Roles × permissions** and **Effective access** contain data. The file `source/demo-data/README.md` describes the further practice data states, among them a deliberately faulty case that lets you get to know the error handling.

### 5.5 Limits of this stage

The practice data is fictitious. It is meant for learning and is never a statement about your tenant. The header marks the Contoso demo data shown on first start with the context label `DEMO`; you recognize the Nordlicht practice data states by the tenant name “Nordlicht Werke, live demo” and the domain `nordlicht.example`.

## 6. Deployment stage 2: the first real data state

### 6.1 What you achieve with it

You review a data state from your real tenant. Through feature readiness
and the six trust dimensions, the application shows which evaluations are
reliable for that state; a partial or non-authoritative state remains
correspondingly limited. You can produce an evidence bundle, pass on a data
state in pseudonymized form and compare two verified data states.

### 6.2 What you need

- PowerShell 7.4 or newer. This is the separate `pwsh`, not the built-in
  “Windows PowerShell” 5.1; install it with `winget install Microsoft.PowerShell`
  and check the version with `$PSVersionTable.PSVersion`;
- the scripts. They are in the `source/` directory of the delivery package and
  in the root of a GitHub clone or ZIP download, not in the single HTML file of
  a release. A clone or ZIP download also contains the finished application as
  `index.html`. Node.js is not needed for this stage;
- an app registration in your tenant that carries three read permissions. The
  setup script in chapter 6.3 creates it for you; you need no prior knowledge of
  app registrations;
- for the setup script: the Azure CLI or the Microsoft Graph PowerShell module
  (one of the two is enough) and an account with the Entra role **Cloud
  Application Administrator** or higher;
- for the export itself: an account with access to the Defender permission
  management, usually the Entra role **Security Administrator**.

The three permissions are the delegated Microsoft Graph permissions
`RoleManagement.Read.Defender`, `Directory.Read.All` and
`RoleManagement.Read.Directory`. All of them are read-only. `Directory.Read.All`
and `RoleManagement.Read.Directory` are nevertheless far-reaching and should be
approved deliberately. The exporter accepts additional read-only permissions of
the app and lists them; a write permission aborts the run.

You do not have to look up the tenant ID: the setup script prints it. If you
need it beforehand, you find it in the Microsoft Entra admin center under
**Entra ID > Overview > Properties**.

### 6.3 What you do

Open PowerShell 7 in the folder that contains
`Initialize-DefenderRbacAccess.ps1` (`source/` in the delivery package, the
root of a clone). If you downloaded a ZIP on Windows, run
`Get-ChildItem -Recurse -Include *.ps1,*.psm1 | Unblock-File` there once; otherwise Windows refuses to
run the scripts as “not digitally signed”. The route has four steps, and each
one tells you the next command.

**Step 1: prepare the tenant, once.** Sign in with the tool you have, then let
the setup script show its plan:

```powershell
az login --allow-no-subscriptions
.\Initialize-DefenderRbacAccess.ps1 -WhatIf
```

Without the Azure CLI, skip the first line; the script then signs in through
the Microsoft Graph PowerShell module
(`Install-Module Microsoft.Graph.Authentication -Scope CurrentUser`). `-WhatIf`
reads the tenant name, lists what would be created and changes nothing. If the
plan names the right tenant, run it:

```powershell
.\Initialize-DefenderRbacAccess.ps1
```

The script asks once with the usual PowerShell confirmation prompt; answer
`Y`. It then creates exactly one app
registration, named “Defender RBAC Workbench - snapshot export (read-only)”,
with the three read permissions and the admin consent for them. It creates no
client secret and no write permission, and it does not touch any other object
in the tenant. At the end it prints the tenant ID, the application ID and the
two commands of the next steps with your values already filled in.

| If … | Then … |
| --- | --- |
| you may create the app but not grant consent | the script still finishes, names the portal page and the button **Grant admin consent**, and you forward that one line to an administrator; `-SkipAdminConsent` chooses this route from the start |
| you also want the device inventory (`Full` profile) | add `-IncludeDeviceInventory`; it adds the delegated permission `Machine.Read` of the **WindowsDefenderATP** API |
| groups with hidden membership are assigned | add `-IncludeHiddenMembership` |
| you want to undo the setup | `.\Initialize-DefenderRbacAccess.ps1 -Remove` deletes the app registration again; Microsoft Entra keeps it restorable for 30 days under **Deleted applications** |
| you prefer to click through the portal, or scripts that change the tenant are not allowed | follow chapter 7 of the full guide; the result is the same |

The setup script is the only part of the package that changes anything in a
tenant, and it is optional. It has been tested against a simulated tenant; a
complete run in a real tenant is not confirmed yet. `-WhatIf` and the confirmation
are there so that you see every change before it happens.

**Step 2: check the sign-in.** Copy the first command the setup script printed.
It has this form and reads nothing but the tenant name:

```powershell
./Export-DefenderRbacSnapshot.ps1 -TenantId <tenant-guid> -GraphClientId <application-client-guid> -WhatIfPermissions
```

The exporter shows a Microsoft address and a code. Open the address in your
browser, enter the code and sign in with the account that may read the
Defender permissions. The sign-in page names the app “Defender RBAC Workbench -
snapshot export (read-only)”. You have about 15 minutes for the sign-in.

**Step 3: create the data state.** Copy the second command. It asks for the
same sign-in once more and then reads the data:

```powershell
./Export-DefenderRbacSnapshot.ps1 -TenantId <tenant-guid> -GraphClientId <application-client-guid> -OutFile snapshot.json
```

**If your organization blocks device code sign-in**, the browser reports in step
2 or 3 that access is blocked. Then use a Microsoft Graph PowerShell session
instead, which signs in through your browser or the Windows account picker. It
replaces steps 1 to 3. Run both commands in the same PowerShell window:

```powershell
Connect-MgGraph -TenantId <tenant-guid> -Scopes RoleManagement.Read.Defender,Directory.Read.All,RoleManagement.Read.Directory -ContextScope Process
./Export-DefenderRbacSnapshot.ps1 -TenantId <tenant-guid> -UseMgGraphSession -OutFile snapshot.json
```

This needs the module `Microsoft.Graph.Authentication` and an administrator's
consent to the three read permissions for Microsoft's own Graph PowerShell app.
If the sign-in asks for administrator approval, a Cloud Application Administrator
or higher runs the same `Connect-MgGraph` command once and selects **Consent on
behalf of your organization**.
Chapter 8.1 of the full guide describes the details.

`./` and `.\` are interchangeable in PowerShell 7 on Windows. The file
contains names and role assignments from your tenant; save it in a folder that
only you can read.

If your tenant has no Microsoft Entra ID P2 or Microsoft Entra ID Governance
license, add `-ExcludePim`. Without this switch, the exporter writes a partial
snapshot in that case, with the PIM sources marked as unavailable.

**Step 4: look at your tenant.**

1. Open the application: `index.html` in the root of a clone or ZIP download, or
   the file `defender-xdr-rbac-studio.html` (in the delivery package under
   `application/`, otherwise from the latest release).
2. Open **Data import and output** on the left.
3. On the **Current data state** card, choose **Refresh data state** and select
   `snapshot.json`.
4. If **Prepare data import** appears first, for example because of a deleted
   account, choose **Apply corrections and continue**.
5. Confirm the dialog **Review data state update** with **Update data state**.

The application then shows your tenant as a read-only state. If you want to
use the state as the starting point of your own model instead, read it in
through **Read file** in edit mode as described in chapter 5.3. After a refresh,
the button in the header is called **Scenario** instead of **Edit**.

Technical note on file protection: before the exporter publishes the file, it
flushes it to disk and checks its content hash. On Linux and macOS it also
sets the file mode `0600`. On Windows the file inherits the access rights of
its folder, so choose a folder that is already protected.

### 6.4 How you recognize that it is running

- The script ends with exit code 0; after an error it ends with exit code 1 and writes no file.
- The file produced contains `"status": "complete"`. A partial snapshot (`"status": "partial"`) is created in three cases: an assignment refers to an account or group that no longer exists (the console lists it), the PIM license is missing under the default profile, or you explicitly set `-AllowPartial`. The application reports the resulting limitation for each feature.
- After **Refresh data state**, the header shows the context label `FILE DATA STATE`; after **Read file** in edit mode, it shows `LOCAL MODEL`.

### 6.5 Analysis profiles and useful extensions

| Profile | Content | Additional prerequisite |
| --- | --- | --- |
| `Core` | Defender roles, assignments, scopes and directly referenced assignment targets | none beyond the two Core permissions |
| `EffectiveAccess` | Core plus Entra roles, PIM and transitive group memberships | `RoleManagement.Read.Directory`; for PIM, an Entra ID P2 or Entra ID Governance license |
| `Full` | EffectiveAccess plus the device inventory from Microsoft Defender for Endpoint | a second device-code sign-in with `Machine.Read` (WindowsDefenderATP) or your own access token through `-MdeAccessToken` (always needed with `-UseMgGraphSession`) |

`EffectiveAccess` is the default. The following individual switches remain available for targeted runs:

| Switch | Effect | Additional permission |
| --- | --- | --- |
| `-IncludeGroupMembers` | resolves access paths through groups completely | none; for groups with hidden membership, additionally `Member.Read.Hidden` |
| `-IncludeEntraRoles` | adds the Entra directory roles | `RoleManagement.Read.Directory` |
| `-IncludePim` | adds time-limited rights from Privileged Identity Management | `RoleManagement.Read.Directory` and the PIM license |
| `-ExcludePim` | deliberately leaves PIM out of the default profile, for example without Entra ID P2 | none |
| `-IncludeMdeMachines` | adds devices and observed device groups | `Machine.Read` (delegated) or `Machine.Read.All` (application) of the WindowsDefenderATP API |
| `-DeviceGroupCsv <path>` | adds device groups recorded in the Defender portal as portal evidence; without it, their rank, rule, remediation level and access groups are shown as **Not in this data state** | none |
| `-MinimizePersonalData` | pseudonymizes personal values for disclosure | none |
| `-PseudonymizationSalt <byte[]>` | only with `-MinimizePersonalData`: a secret salt (at least 16 bytes) for reproducible pseudonyms that cannot be correlated across exports; keep it separate from the data state | none |
| `-AllowPartial` | writes an explicitly non-authoritative recovery snapshot after a source failure; mandatory for national clouds, not needed for assignments without a directory object | none |

The complete description of all switches and special cases is in chapters 10 to 14 of the full guide.

### 6.6 Limits of this stage

The data state is a snapshot in time. It ages, and after 24 hours the application visibly marks it as no longer fresh. For a renewed review you repeat the export. It is exactly this manual work that the next stage takes off your hands.

## 7. Deployment stage 3: continuously current data at your workstation

### 7.1 What you achieve with it

A collection service fetches the data on its own, every 15 minutes by default, and stores it in a persistent store. The application shows the current state at the click of a button, without any export or file handover on your part. For each tenant, the store keeps the latest and the last complete state together with the deviation from the previous run; older revisions are cleaned up. Several tenants can be looked after side by side.

### 7.2 What you need

- the understanding of the data gained in deployment stage 2;
- your own app registration in Microsoft Entra with application permissions, granted admin consent and a certificate as the credential. The setup script in chapter 7.3 creates all three; PowerShell 7.4 is needed for it once;
- Node.js 24.14.1 or newer on the machine that runs the service;
- network access to `https://login.microsoftonline.com` and `https://graph.microsoft.com`, and for device data additionally to `https://api.security.microsoft.com`.

The collection service supports only the global Microsoft cloud.

### 7.3 What has to be set up in the tenant

**The short route: the setup script.** On the machine that will run the
collection service, in the folder that contains
`Initialize-DefenderRbacAccess.ps1` (`source/` in the delivery package, the root
of a clone):

```powershell
az login --allow-no-subscriptions
.\Initialize-DefenderRbacAccess.ps1 -Mode CollectionService -WhatIf
.\Initialize-DefenderRbacAccess.ps1 -Mode CollectionService
```

The script shows its plan, asks once and then does four things: it creates the
app registration “Defender RBAC Workbench - collection service (read-only)”,
assigns the application permissions `RoleManagement.Read.Defender`,
`Directory.Read.All` and `RoleManagement.Read.Directory`, grants the admin
consent and creates a certificate. The private key is generated on this
machine and written to `.defender-rbac-studio/collection-service-<tenant-id>.pem`
in your home directory, readable only by you; only the public part is uploaded.
At the end the script prints the complete `npm run sync:tenant` command for
chapter 7.4.

- The account needs the Entra role **Privileged Role Administrator** or
  **Global Administrator**, because only these may grant application permissions
  of Microsoft Graph. With a lesser role the script creates everything else and
  names the portal page on which an administrator grants the consent.
- `-IncludeDeviceInventory` adds `Machine.Read.All` of the **WindowsDefenderATP**
  API, `-IncludeHiddenMembership` adds `Member.Read.Hidden`.
- `-CertificateDirectory <path>` chooses another location for the PEM file.
  Run the script on the machine that runs the service, so that the key never
  has to be copied.
- The certificate is valid for one year. `-RenewCertificate` creates a new one
  and replaces the old one in the tenant and on disk; note the expiry date the
  script prints.
- `.\Initialize-DefenderRbacAccess.ps1 -Mode CollectionService -Remove` deletes
  this app registration again. Delete the PEM file yourself afterwards; it is
  useless then. The exporter app from stage 2 is a separate registration and
  is removed with `-Remove` alone.

An *application permission* lets the service read on its own, without a
signed-in person; that is why it needs the certificate and the higher role for
consent.

**The manual route.** The complete, click-by-click instructions are in
**chapter 16 of the full guide**. In short:

1. In the Microsoft Entra admin center, under **Entra ID > App registrations**, choose **New registration** and create a single-tenant registration without a redirect URI.
2. Under **API permissions**, add application permissions only: `RoleManagement.Read.Defender` and `Directory.Read.All` always, `RoleManagement.Read.Directory` for Entra roles and Privileged Identity Management, optionally `Member.Read.Hidden` for groups with hidden membership. For device data, choose the **WindowsDefenderATP** API under **APIs my organization uses** and add `Machine.Read.All` there.
3. Grant the admin consent so that every permission is shown as granted.
4. Under **Certificates & secrets**, upload the public certificate. The collection service expects a PEM file with the private RSA key and the matching certificate; store it protected and outside the package and restrict its file permissions to the service account.
5. Note down the application (client) ID and the directory (tenant) ID.

### 7.4 What you do on the machine

The route has five steps: install the dependencies, check the machine, run one
trial collection, start the application, and then switch to continuous
operation.

**Step 1: install the dependencies.** Once, in the same folder as above; this
needs Node.js 24.14.1 or newer:

```bash
npm ci
```

**Step 2: check the machine.** The run changes nothing and contacts no tenant; for
every item it names the affected command and the remedy:

```bash
npm run doctor
```

As long as an `ERROR` line is shown, one of the following commands will
fail on this machine. `NOTICE` lines about PowerShell, Poppler,
Playwright or Git only concern optional tools and may stay open for this stage.

**Step 3: one trial run.** If you used the setup script, copy the command it
printed; otherwise use the values you noted down:

```bash
npm run sync:tenant -- --tenant-id 00000000-0000-0000-0000-000000000000 --client-id 11111111-1111-1111-1111-111111111111 --certificate-file /secure/path/collector.pem --include-entra-roles --include-pim --once
```

`--include-entra-roles` and `--include-pim` give the same scope as the default
export of stage 2. Without Microsoft Entra ID P2, leave out `--include-pim`.
`--once` collects exactly once and ends.

At startup, the collection service checks the certificate file: it must contain
an RSA key and the matching, currently valid certificate. Otherwise it stops
with an error message and exit code 2 before it contacts Microsoft. Sign-in uses
a PS256-signed client assertion. It requests tokens for Defender for Endpoint
for the resource `https://api.securitycenter.microsoft.com`; the device list
itself is read from `https://api.security.microsoft.com/api/machines`.

The most important options; `npm run sync:tenant -- --help` lists all of them:

| Option | Meaning | Default |
| --- | --- | --- |
| `--include-entra-roles`, `--include-pim`, `--include-mde-machines` | extend the scope beyond Defender RBAC, assignment targets and group memberships | off |
| `--store-dir <directory>` | persistent store | `var/live-store` |
| `--once` | run exactly once and exit | off |
| `--force` | skip the due check and collect immediately | off |
| `--poll-interval-ms <n>` | interval between complete runs | 900000 (15 minutes) |
| `--partial-retry-ms <n>` | first retry after a partial run | 60000 (1 minute) |
| `--max-run-duration-ms <n>` | maximum duration of one run | 480000 (8 minutes) |
| `--max-age-ms <n>` | maximum age of a data state for the trust assessment | 86400000 (24 hours) |
| `--transport-timeout-ms <n>` | time limit per HTTP request or page | 60000 (1 minute) |

For continuous operation (step 5, after you have seen the first state in the application), run the same command without `--once` and leave it running in a second terminal, or schedule it with `--once` every 15 minutes via the Windows task scheduler, `launchd` or `cron`. The exit code is 0 when a run was performed or was not yet due, 1 for a failed run and 2 for an invocation or configuration error.

This is how the service behaves when something goes wrong:

- It retries transient errors (HTTP 429, 503 and 504, network interruptions, timeouts) page by page with up to four attempts per page and honors the waiting time from `Retry-After`.
- A failed run is recorded in the store with its cause, the number of consecutive failures and the next attempt. The interval starts at 30 seconds and doubles up to at most one hour.
- If only part of the sources is missing, for example a single Defender list or the device inventory because of a missing permission, it publishes a partial state without deletion authority and names the incomplete sources. If the cause stays the same, the retry interval doubles up to the poll interval.
- A tenant without role assignments yields a valid, complete data state; so does an empty device inventory.
- A data state counts as fresh until the poll interval plus the maximum run duration plus 5 minutes after its capture, which is 28 minutes with the default values.

**Step 4: start the application** together with the retrieval service, the
local, read-only service that hands the collected states to the browser:

```bash
npm run dev:live:connected
```

Then open `http://127.0.0.1:8765/` in the browser, open **Data import and output**, choose **Open tenant overview**, then your tenant, and apply the state through the guided review.

**Step 5: continuous operation.** Start the collection service without
`--once` as described under step 3. The application keeps running; **Retrieve
current data** fetches each new state.

### 7.5 How you recognize that it is running

- The trial run first prints a start line following the pattern `Collection service started: tenant …, store …, sign-in by certificate, scope: …` and ends with a line following this pattern: `Run finished: status=published outcome=complete revision=1 freshness=fresh`. Below it, one line per source follows, such as `Source defender-rbac: complete · 3 pages · 0 retries`.
- On the card **Read-only data retrieval and tenant overview**, the label **Protected read call prepared** is shown. If it says **Hosted operation only** there, the application was opened as a file instead of through the address displayed.
- The tenant overview shows, for each tenant, the status of the latest data state, its capture time and the last collection run.
- After the state has been applied, the header shows the context label `DIRECT RETRIEVAL · READ ONLY` together with the status and age of the data state.
- You fetch new states later with **Retrieve current data**. If the service has no new state, the application reports **No new data state**.

### 7.6 Limits of this stage

The retrieval service is bound to `127.0.0.1` and issues a fixed local session without sign-in. This is intended for a single workstation and explicitly not for a shared server. Applying a new state deliberately remains a confirmed decision: the application never brings new data into your working state without your knowledge.

## 8. Reference only: shared operation in a team

This chapter is a reference note, not a deployment stage. The project does not
provide or maintain shared, multi-user operation, and it is not planned: the
feature scope has been frozen since 7 November 2026 as a local, single-user
view. The following describes what an operator would have to build and
operate on their own responsibility.

### 8.1 What it would achieve

Several people use a shared address to work with the same current data. Each person signs in with their organizational account and sees only the tenants they are authorized for.

### 8.2 What the package contains as reference code

- the collection service and the persistent store from deployment stage 3, reusable unchanged;
- the retrieval service with a fixed, strictly read-only interface and built-in tenant separation;
- the complete reference architecture with all requirements for session handling, protection and separation.

### 8.3 What you would have to provide and operate yourself

- a reverse proxy with TLS that delivers the application and the read interface under **the same address**;
- an upstream sign-in at this reverse proxy, usually via OpenID Connect against Microsoft Entra;
- the mapping of which signed-in person may see which tenants;
- operation, backup and logging of the server.

These building blocks are not part of the package and are not tested by the project. The requirements for them are in `documentation/read-only-tenant-reference-architecture.md` (in the repository: `docs/connectors/read-only-tenant.md`).

### 8.4 An important assurance in all stages

The browser never receives Microsoft access tokens. The certificate and the credentials stay exclusively with the collection service on the server. This separation is part of the architecture and cannot be switched off.

## 9. How you work with the application

Once data is loaded, operation is identical across all deployment stages. The following workflows cover the core of the review work.

### 9.1 Assess what a role permits

Open **Roles × permissions**. The matrix shows, for every role, the technical actions actually contained in it, abbreviated as `R` (read), `M` (manage) and `R+M`. Unknown actions are not guessed; they are visibly marked as unknown and preserved in their original form. This lets you spot roles that are too broadly defined without relying on names.

### 9.2 Trace an access path

Open **Effective access**. Choose a person or a group. The application shows through which assignment and through which membership the access arises and in which scope it takes effect. If the membership evidence is missing, the application says so explicitly instead of asserting a path.

### 9.3 Check the scope

Open **Device scopes**. You see which device scopes (device groups in the Defender portal) are used in assignments; a scope without a restricting access group carries the label **No access group**. Note the documented limit: the rules behind a device group have no public retrieval path and therefore remain portal evidence.

### 9.4 Document changes over time

Compare two data states of the same tenant:

```bash
npm run snapshot:diff -- --before old.json --after new.json --expected-tenant-id <tenant-guid>
```

You receive a documented list of the differences. With `--expected-tenant-id`, the comparison stops if either data state belongs to a different tenant. Where the coverage was incomplete, the application reports an observation gap and does not claim a deletion.

### 9.5 Produce auditable proof

Through **Data import and output**, you produce an evidence bundle with checksums and source references, optionally with a signature. Record your review decisions in the application beforehand so that they appear in the proof.

### 9.6 Plan a change without touching the tenant

In the area **Change plan** you play through adjustments as a scenario. A scenario is always a separate local copy and never takes effect on your tenant; the plan states this with the notice **No changes in the tenant**. The header marks this state as `SCENARIO`.

### 9.7 Secure interim states

The area **Versions and audit log** creates named restore points with **Save version** and keeps up to ten versions within at most 32 MiB. Also export important states as files, because browser storage is not a backup.

## 10. Who in the organization contributes what

| Task | Who is usually responsible | In which deployment stage it is needed |
| --- | --- | --- |
| Evaluate the tool and carry out the review | security and permission owners, internal audit | from stage 1 |
| Run the setup script for the exporter (app registration and consent for delegated permissions) | Cloud Application Administrator or higher | Stage 2 |
| Perform the read-only sign-in to the tenant | Security Administrator | Stage 2 |
| Run the setup script for the collection service, or create the app registration by hand | Entra administration | Stage 3 |
| Grant the admin consent for application permissions | Global Administrator or Privileged Role Administrator | Stage 3 |
| Safeguard the certificate file and plan its renewal | IT security or operations | Stage 3 |
| Plan and monitor the collection service | IT operations | Stage 3 |
| Reverse proxy, sign-in and server operation | IT operations and identity management | only for shared operation, which the project does not provide (chapter 8) |
| Approval for processing personal data | data protection | from stage 2 |

Allow lead time for the admin consent: in practice, it is the slowest step, and if it is late, it blocks the entire setup. If one person holds the required role, the setup script does all of the tenant work in one run; if not, `-SkipAdminConsent` separates the two tasks cleanly and prints the one line the administrator needs.

## 11. Quick help with start-up problems

For every start-up problem in the Node.js-based stage 3, begin with
`npm run doctor` in the `source/` directory. The diagnosis runs without network access, changes nothing
and names the affected command and the remedy for every finding. For a support
request, attach the output of `npm run doctor -- --json`.

| Observation | Likely cause | What helps |
| --- | --- | --- |
| `npm run doctor` reports an `ERROR` | Node.js too old, npm missing, `npm ci` not run, `var/` not writable, or a build artifact exceeds the size budget | apply the remedy named in that line and repeat the diagnosis |
| Instead of the application, the card **The application could not be started** appears | the browser cannot execute the runtime, or the file was transferred incompletely | reload the page; use a current browser (Chrome, Edge, Firefox or Safari); verify the file against `RELEASE-SHA256SUMS`; copy the **Diagnosis:** line into a GitHub issue |
| The notice **Unexpected error** appears at the bottom right with a diagnosis line | an operating step aborted with an unhandled exception | repeat the step; if the message persists, reload the page and copy the diagnosis line into a GitHub issue; saved states are not affected |
| The header shows **Session only · browser storage blocked** | the browser denies storage for this page, for example for a file opened directly or with blocked site data | open the application through `npm run dev` and `http://127.0.0.1:8765/` or allow site data for the address; until then, export states as JSON files |
| `npm run dev` or `npm run dev:live` does not start; the message reports port `8765` as in use | another process uses the preview port | stop that process or choose another port: for `npm run dev`, `npm run build && node scripts/serve-static.mjs --port 8766 --root .`; for stage 3, `npm run build && node scripts/serve-live-readonly.mjs --port 8766 --root . --store-dir var/live-store`; then open `http://127.0.0.1:8766/` |
| The card shows **Hosted operation only** | the application was opened as a file | use the address `http://127.0.0.1:8765/` displayed in the terminal |
| The card reports **No retrieval service at this address** | the application was started with `npm run dev`, without the retrieval service | use `npm run dev:live` or `npm run dev:live:connected` |
| The setup script stops with `No sign-in tool was found` | neither the Azure CLI nor the Microsoft Graph PowerShell module is installed | install one of the two as the message describes, or open Azure Cloud Shell, which has the Azure CLI already signed in |
| The setup script reports `The Azure CLI has no usable sign-in for Microsoft Graph` | not signed in, or signed in to another tenant | run the `az login` line from the message; `--allow-no-subscriptions` matters for tenants without an Azure subscription |
| The setup script ends with `Almost done. One step is left for an administrator` | your account may create the app registration but not grant consent | forward the printed portal address; after **Grant admin consent**, continue with the printed commands |
| The setup script reports that an app registration of the same name is `left untouched` | an app with this name exists that the script did not create | choose another name with `-DisplayName`; the script never changes foreign app registrations |
| The setup script reports that the app registration is `not safe to reuse` | on a repeated run, the app has an owner other than your account, a client secret, a federated credential or an unexpected certificate; any of these would let someone else sign in as the app | review **Owners** and **Certificates & secrets** in the Microsoft Entra admin center and remove what you do not recognize, or delete the app registration, or choose another name with `-DisplayName`; nothing was changed |
| PowerShell reports that the script `cannot be loaded` because it `is not digitally signed` | the file came from a ZIP download and carries the Windows mark for downloaded files | run `Get-ChildItem -Recurse -Include *.ps1,*.psm1 \| Unblock-File` in the folder once, or clone the repository with git |
| PowerShell reports that the script requires version 7.4 | the built-in Windows PowerShell 5.1 or an older PowerShell 7 is in use | install PowerShell 7 with `winget install Microsoft.PowerShell` and start `pwsh` |
| The export stops with `Microsoft identity returned an unsafe device verification URI` | up to version 0.4.1, the exporter did not know the Microsoft address `login.microsoft.com` | get the current scripts; if the message of 0.4.2 or later names another host, do not open the address and report the host name in a GitHub issue |
| The browser reports that access is blocked, or the sign-in is rejected with a number such as `AADSTS53003` | Conditional Access blocks device code sign-in | sign in with `Connect-MgGraph` and use `-UseMgGraphSession` (chapter 6.3) |
| The export stops with `graph.principal-not-found` and `No file was written` | up to version 0.4.1, one assignment without a directory object prevented the file | get the current scripts; the file is then written and the console lists the assignment |
| Device-code sign-in or the tenant probe reports a missing permission | public-client flow, delegated consent or the required role is missing; app, tenant and cloud may not match; a consent granted seconds ago may not have arrived yet | wait a minute and repeat `-WhatIfPermissions`; if it persists, run the setup script again (it repairs its own app registration) or check app registration and consent in the portal |
| The data state has the status `partial` | an assignment refers to an account or group that no longer exists, the PIM license is missing under the default profile, or the export was explicitly continued with `-AllowPartial` although a source was not retrievable or not approved | read feature readiness and source notes in the application; check the listed assignments in the portal; without a PIM license, repeat with `-ExcludePim`; do not treat the partial snapshot as a full analysis |
| The collection service reports `status=published outcome=partial`, and a source line shows `forbidden` | an application permission is missing or the consent was not granted | work through chapter 16.3 of the full guide again; the error line below the source names the required permission |
| The collection service reports `status=failed` with an `error=` code | the sign-in was rejected, all Defender lists are blocked, the run duration was exceeded or the store was unavailable | read the `Message:` and `Cause:` lines; for a rejected sign-in they name the Microsoft error code (`AADSTS…`) and the remedy; the next attempt follows automatically at a growing interval |
| The collection service stops immediately with `Error:` and exit code 2 | an option is unknown, duplicated or out of range, or the certificate file does not fit | follow the message; `npm run sync:tenant -- --help` lists all options |
| The collection service reports `status=not-due` | the last state is still fresh enough | normal; force it immediately with `--force` |
| The application shows the state as no longer fresh | the data state is older than 24 hours | export again or move to stage 3 |
| The import is rejected with `content-hash.mismatch` | the file was exported with version 0.4.0 or 0.4.1, which calculate a wrong checksum for some characters, or it was modified after the export | get the current scripts and export again; do not edit the file |
| The import reports that the file or project is too large | more than 32 MB, 1,000,000 data values or 20,000 assignment targets and group members | export again with `-AnalysisProfile Core`, which leaves group members out; add `-IncludeEntraRoles` and `-IncludePim` if needed |

Chapter 24 of the full guide lists the error patterns in detail with cause and solution.

## 12. Which document answers which question

| Your question | Document |
| --- | --- |
| How do I get the application running, and which deployment stage fits? | this document, `SETUP-AND-DEPLOYMENT-STAGES.html` |
| What is implemented and tested, and what is still open? | `STATUS-ASSUMPTIONS-REFERENCES-AND-OPEN-ITEMS.html` |
| How do I create a data state and work through it completely? | `GUIDE-SNAPSHOT-AND-APPLICATION.html`, 28 chapters |
| How do I check the package for integrity? | `GUIDE-SNAPSHOT-AND-APPLICATION.html`, chapter 4 |
| How do I operate a particular area of the application? | `APPLICATION-MANUAL.html` and the built-in help |
| How is the live connection built technically? | `read-only-tenant-reference-architecture.md` (in the repository: `docs/connectors/read-only-tenant.md`) |
| What exactly does the exporter retrieve, and which data format does it produce? | `export-defender-rbac-snapshot.md` (in the repository: `docs/connectors/export-defender-rbac-snapshot.md`) |
