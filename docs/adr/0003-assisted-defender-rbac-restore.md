# ADR 0003: Signed backup and assisted Defender RBAC restore

- Status: Accepted
- Date: 2026-07-17

## Context

Defender Unified RBAC exposes role definitions, assignments, and custom app scopes read-only through Microsoft Graph beta. Create and delete are documented for custom roles and assignments; a Defender-specific PATCH contract is missing. Custom app scopes can be read for Defender, but currently cannot be written through the documented create endpoint.

A backup must therefore be neither an unvalidated JSON file nor a plain copy of the SPA data. An automatic "restore" button would also be risky: delete/create can change IDs, temporarily interrupt dependent assignments, and leave an incomplete state after a partial failure.

## Decision

1. Restore target states are versioned tenant snapshots with successful schema and semantic validation and collection authority.
2. A manual backup state is bound to an externally held trust key using RFC 8785, domain-separated SHA-256, and Ed25519. The key is not embedded in the envelope.
3. Runtime changes are registered through snapshot polling. Tenant values, Microsoft payload shape, collector, and local schema remain separate drift classes. The source contract, hash, and persistent high-water mark are checked before the diff.
4. Partial, older, or invalid runs create no deletion authority and do not replace the last complete state. Optional signature artifacts are verified externally before the atomic publication and bound exactly to the candidate.
5. The first restore milestone is exclusively a deterministic dry run without an HTTP or write executor.
6. The restore subject is limited to roles with an explicit `isBuiltIn: false` and their assignments. Built-ins, unclear role types, missing principals, and custom app scopes that cannot be restored block the plan.
7. Changes are modeled conservatively as a delete/create chain with a symbolic new role ID and explicit dependencies.
8. Backup and current state must carry the same normalizer version and bind their contract fingerprint independently to a trusted target value from the deployment configuration. Unknown role or assignment fields, incomplete scope evidence, and a current state that is unsuitable in time block fail-closed.
9. Writeback is not pursued (scope frozen). It would require a new architecture decision and a separate write identity, capability probes, approvals, read-back, audit, resume, and recovery.

## Consequences

- Backups can be verified for tampering and tenant binding as long as the historical public key is retained.
- Microsoft contract changes become visible without being misclassified as tenant configuration.
- The plan can show reliably what is technically possible or blocked, but it does not modify any tenant.
- Custom app scope drift can currently be detected but not fixed automatically.
- Recreate steps remain inherently prone to interruption and require human approval before any later execution.
