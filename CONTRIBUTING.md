# Contributing

Thanks for considering a contribution.

- **Scope.** Platform, reconnaissance, CVE analytics, policy and reporting only. We do not accept
  exploit modules, credential brute-forcing or anything whose primary purpose is unauthorised access.
- **Policy first.** New tools must go through the PDP, declare their mode in `policy_engine.py`
  and the tier profiles, accept only whitelisted arguments, and be covered by tests proving that
  targets without consent are rejected before any network activity.
- **Tests.** `bash scripts/check.sh` must pass (standard library only, Python 3.11+). Add tests for
  every behaviour change.
- **No deployment identifiers.** No real addresses, hostnames, tokens or customer names in code,
  tests or docs — use TEST-NET ranges (`203.0.113.0/24`, `198.51.100.0/24`, `192.0.2.0/24`).
- **Commits.** Small, explained, in Russian or English. By contributing you agree that your
  contribution is licensed under AGPL-3.0.
