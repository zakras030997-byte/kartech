# Security policy

## Authorized use only

Kartech is a tool for **authorized** security testing. You may use it only against systems
for which you have explicit written permission (your own assets, a bug-bounty programme whose
scope covers the target, or a client engagement). The consent registry (`targets_store`) exists to
make that permission a first-class, audited fact — not to be bypassed. The maintainers do not
support or condone unauthorized access, credential abuse or attacking third parties.

## Reporting a vulnerability

Please do not open a public issue for security problems. Use GitHub *Private vulnerability
reporting* (Security tab → Report a vulnerability) or the contact listed in `NOTICE.md`.
You can expect an initial response within 7 days. Safe-harbour: we will not pursue action
against researchers who make a good-faith, scoped report and avoid privacy violations.

## Design guarantees (and non-guarantees)

- Every tool call is decided by `policy_engine` **before** any network activity; a failure of the
  policy engine results in **deny** (fail-closed).
- Targets require recorded consent and an unexpired term; public networks without a basis are
  rejected; `self_guard` always blocks cloud metadata and the operator's own addresses.
- Audit records never contain secret values (`audit_sink.redact`).
- Not a sandbox: tools run with the privileges of the host process. Run the gateway in a container
  with a read-only root and dropped capabilities if you do not fully trust the agents using it.
