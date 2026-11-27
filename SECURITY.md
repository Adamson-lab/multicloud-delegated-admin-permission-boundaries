# Security Policy: Zero-Trust Delegated IAM & Escalation Containment

## Reporting a Vulnerability
Report security or privilege-escalation bypass vulnerabilities privately to **Favour Ikeoluwa Adamson** (`favouradamson803@gmail.com`).

## Core IAM Security Invariants
1. **Non-Overridable Set-Intersection Ceiling:** `EffectiveAccess = (IdentityPolicy INTERSECT PermissionBoundary) MINUS OrgDeny`.
2. **Recursive Child-Role Propagation:** Every delegated role-creation API call must attach the exact parent Permission Boundary.
3. **Zero Standing Privilege (ZSP):** Human production admin sessions require dual-approver Separation-of-Duties Quorum JIT with `TTL <= 30m`.
