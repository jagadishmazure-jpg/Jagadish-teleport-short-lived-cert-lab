# Teleport Short-Lived Certificate Lab

By Aventure Cloud.

> **Fictional, offline simulation.** Every user, host, credential, and
> resource here is invented. This lab simulates one idea inspired by
> identity-based infrastructure access (the problem space Teleport works
> in). It is **not** Teleport, does not use Teleport code or APIs, does not
> connect to any real system, and is **not production software**. Nothing
> is deployed.

## Recruiter summary

Instead of permanent SSH keys, a person gets a certificate that lives for hours and then dies on its own. This lab simulates a tiny certificate authority that issues capped-TTL certificates and verifies them fail-closed: expired, revoked, tampered, not-yet-valid, wrong-role, and absent certificates are all denied.

Proof from a real local run: **20 tests pass**, the demo exits 0, and the
evaluation gate prints `EVALUATION GATE: PASS`. These are regression
checks on synthetic scenarios, not real-world performance or security
claims.

## How it works

1. `CertAuthority.issue` validates subject, roles, and TTL against a hard cap, then stamps issued/expiry times and a fingerprint.
2. `verify` re-checks fingerprint, revocation, validity window, and required role at use time; any failure denies with a named reason.
3. `renew` only works while the old certificate is still valid and revokes the old serial, so renewal is also rotation.

## Security gates tested (bypass / reject / absent)

- Expired certificate denied, including exactly at the expiry second (boundary is deny).
- Absent certificate (None) denied; there is no anonymous fallback.
- Tampered expiry or subject breaks the fingerprint and is denied (bypass attempt).
- Revoked serial denied even inside its validity window.
- TTL above the cap, zero/negative TTL, empty subject, and empty roles are rejected at issue time.
- Renewing an expired or revoked certificate is refused; renewal revokes the old serial.

Every gate is tested three ways where it applies: the allowed path, a
rejected path, an absent/missing input path, and a bypass attempt (for
example tampering, casing tricks, self-approval, or a claimed approval
flag that the code deliberately ignores).

## How to run

Offline, Python standard library only, no network, no deployment:

```bash
python3 -m pytest -q                 # 20 tests
python3 scripts/demo.py              # end-to-end fictional scenario
python3 scripts/evaluation_gate.py   # prints EVALUATION GATE: PASS
```

Requires Python 3.11+ and pytest for the tests. The lab code itself has
zero third-party dependencies.

## Honest limits

- Simulation, not production: in-memory state only, no persistence, no
  network, no real cryptography, no real identity provider.
- The fingerprint is a plain SHA-256 over fields with a simulation label, not real X.509/SSH certificate cryptography or signing.
- A green test suite here proves the simulated rules behave as written;
  it does not prove any real deployment is secure.

## Built vs planned

| Item | Status |
| --- | --- |
| Simulated core logic with fail-closed gates | Built |
| 20 tests (allowed / reject / absent / bypass) | Built |
| Demo script and evaluation gate script | Built |
| Real Teleport / IdP / cloud integration | Planned, not built |
| Persistence, networking, production hardening | Planned, not built |
