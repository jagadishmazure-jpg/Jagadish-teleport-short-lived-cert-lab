"""Short-lived certificate simulation. By Aventure Cloud.

Fictional, offline, stdlib only. The fingerprint is a teaching stand-in
for a signature, not real certificate cryptography.
"""
import hashlib
from dataclasses import dataclass

MAX_TTL_SECONDS = 8 * 3600


@dataclass(frozen=True)
class Certificate:
    serial: int
    subject: str
    roles: tuple
    issued_at: int
    expires_at: int
    fingerprint: str


@dataclass(frozen=True)
class Decision:
    allowed: bool
    reason: str


class CertAuthority:
    def __init__(self, issuer: str = "fictional-ca", max_ttl: int = MAX_TTL_SECONDS):
        if max_ttl <= 0:
            raise ValueError("max_ttl must be positive")
        self.issuer = issuer
        self.max_ttl = max_ttl
        self._next_serial = 1
        self._revoked = set()
        self._issued = {}

    def _fingerprint(self, serial, subject, roles, issued_at, expires_at) -> str:
        raw = "|".join([
            self.issuer, str(serial), subject, ",".join(roles),
            str(issued_at), str(expires_at), "simulation-only-not-a-signature",
        ])
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()

    def issue(self, subject, roles, ttl_seconds: int, now: int) -> Certificate:
        if not subject or not str(subject).strip():
            raise ValueError("subject is required")
        clean_roles = tuple(r.strip() for r in (roles or []) if r and str(r).strip())
        if not clean_roles:
            raise ValueError("at least one role is required")
        if ttl_seconds <= 0:
            raise ValueError("ttl_seconds must be positive")
        if ttl_seconds > self.max_ttl:
            raise ValueError("ttl_seconds exceeds the short-lived cap")
        if now < 0:
            raise ValueError("now cannot be negative")
        serial = self._next_serial
        self._next_serial += 1
        expires_at = now + ttl_seconds
        cert = Certificate(
            serial=serial, subject=str(subject).strip(), roles=clean_roles,
            issued_at=now, expires_at=expires_at,
            fingerprint=self._fingerprint(serial, str(subject).strip(),
                                          clean_roles, now, expires_at),
        )
        self._issued[serial] = cert
        return cert

    def verify(self, cert, now: int, required_role: str | None = None) -> Decision:
        if cert is None:
            return Decision(False, "absent_certificate")
        expected = self._fingerprint(cert.serial, cert.subject, cert.roles,
                                     cert.issued_at, cert.expires_at)
        if expected != cert.fingerprint:
            return Decision(False, "tampered_certificate")
        if cert.serial in self._revoked:
            return Decision(False, "revoked_certificate")
        if now < cert.issued_at:
            return Decision(False, "not_yet_valid")
        if now >= cert.expires_at:
            return Decision(False, "expired_certificate")
        if required_role is not None and required_role not in cert.roles:
            return Decision(False, "missing_required_role")
        return Decision(True, "allowed")

    def revoke(self, serial: int) -> bool:
        if serial not in self._issued or serial in self._revoked:
            return False
        self._revoked.add(serial)
        return True

    def renew(self, cert, ttl_seconds: int, now: int) -> Certificate:
        verdict = self.verify(cert, now)
        if not verdict.allowed:
            raise PermissionError(f"cannot renew: {verdict.reason}")
        fresh = self.issue(cert.subject, cert.roles, ttl_seconds, now)
        self.revoke(cert.serial)
        return fresh

    @staticmethod
    def remaining_seconds(cert, now: int) -> int:
        if cert is None:
            return 0
        return max(0, cert.expires_at - now)


def run_demo() -> dict:
    ca = CertAuthority()
    cert = ca.issue("priya", ["dev", "staging"], ttl_seconds=3600, now=1000)
    return {
        "serial": cert.serial,
        "subject": cert.subject,
        "ttl_seconds": cert.expires_at - cert.issued_at,
        "verify_inside_window": ca.verify(cert, now=2000, required_role="dev").reason,
        "verify_after_expiry": ca.verify(cert, now=9999).reason,
        "verify_absent": ca.verify(None, now=2000).reason,
    }


def run_evaluation() -> list:
    from dataclasses import replace

    ca = CertAuthority()
    cert = ca.issue("priya", ["dev"], ttl_seconds=3600, now=1000)
    forged = replace(cert, expires_at=cert.expires_at + 86400)
    checks = [
        ("valid cert allowed", ca.verify(cert, 2000).allowed),
        ("expired cert denied", not ca.verify(cert, 4600).allowed),
        ("absent cert denied", not ca.verify(None, 2000).allowed),
        ("tampered expiry denied", ca.verify(forged, 2000).reason == "tampered_certificate"),
        ("wrong role denied", not ca.verify(cert, 2000, required_role="prod-admin").allowed),
    ]
    ca.revoke(cert.serial)
    checks.append(("revoked cert denied", not ca.verify(cert, 2000).allowed))
    try:
        ca.issue("priya", ["dev"], ttl_seconds=MAX_TTL_SECONDS + 1, now=1000)
        checks.append(("over-cap ttl rejected", False))
    except ValueError:
        checks.append(("over-cap ttl rejected", True))
    return checks
