from dataclasses import replace

import pytest

from short_lived_cert.core import (
    MAX_TTL_SECONDS, CertAuthority, run_demo, run_evaluation,
)


def make_ca():
    ca = CertAuthority()
    cert = ca.issue("priya", ["dev", "staging"], ttl_seconds=3600, now=1000)
    return ca, cert


def test_valid_certificate_allowed():
    ca, cert = make_ca()
    assert ca.verify(cert, now=2000).allowed


def test_expired_certificate_denied():
    ca, cert = make_ca()
    verdict = ca.verify(cert, now=9999)
    assert not verdict.allowed and verdict.reason == "expired_certificate"


def test_expiry_boundary_second_denied():
    ca, cert = make_ca()
    assert not ca.verify(cert, now=cert.expires_at).allowed
    assert ca.verify(cert, now=cert.expires_at - 1).allowed


def test_absent_certificate_denied():
    ca, _ = make_ca()
    verdict = ca.verify(None, now=2000)
    assert not verdict.allowed and verdict.reason == "absent_certificate"


def test_not_yet_valid_denied():
    ca, cert = make_ca()
    assert ca.verify(cert, now=500).reason == "not_yet_valid"


def test_tampered_expiry_denied_bypass():
    ca, cert = make_ca()
    forged = replace(cert, expires_at=cert.expires_at + 86400)
    assert ca.verify(forged, now=2000).reason == "tampered_certificate"


def test_tampered_subject_denied_bypass():
    ca, cert = make_ca()
    forged = replace(cert, subject="mallory")
    assert not ca.verify(forged, now=2000).allowed


def test_tampered_roles_denied_bypass():
    ca, cert = make_ca()
    forged = replace(cert, roles=("dev", "prod-admin"))
    assert not ca.verify(forged, now=2000, required_role="prod-admin").allowed


def test_revoked_certificate_denied():
    ca, cert = make_ca()
    assert ca.revoke(cert.serial) is True
    assert ca.verify(cert, now=2000).reason == "revoked_certificate"


def test_revoke_unknown_or_twice_returns_false():
    ca, cert = make_ca()
    assert ca.revoke(9999) is False
    ca.revoke(cert.serial)
    assert ca.revoke(cert.serial) is False


def test_missing_required_role_denied():
    ca, cert = make_ca()
    assert ca.verify(cert, now=2000, required_role="prod-admin").reason == (
        "missing_required_role")


def test_required_role_present_allowed():
    ca, cert = make_ca()
    assert ca.verify(cert, now=2000, required_role="staging").allowed


def test_ttl_over_cap_rejected():
    ca = CertAuthority()
    with pytest.raises(ValueError):
        ca.issue("priya", ["dev"], ttl_seconds=MAX_TTL_SECONDS + 1, now=0)


def test_zero_and_negative_ttl_rejected():
    ca = CertAuthority()
    with pytest.raises(ValueError):
        ca.issue("priya", ["dev"], ttl_seconds=0, now=0)
    with pytest.raises(ValueError):
        ca.issue("priya", ["dev"], ttl_seconds=-5, now=0)


def test_empty_subject_rejected():
    ca = CertAuthority()
    with pytest.raises(ValueError):
        ca.issue("  ", ["dev"], ttl_seconds=60, now=0)


def test_empty_roles_rejected():
    ca = CertAuthority()
    with pytest.raises(ValueError):
        ca.issue("priya", [], ttl_seconds=60, now=0)
    with pytest.raises(ValueError):
        ca.issue("priya", None, ttl_seconds=60, now=0)


def test_serials_are_unique_and_increasing():
    ca = CertAuthority()
    a = ca.issue("a", ["dev"], 60, now=0)
    b = ca.issue("b", ["dev"], 60, now=0)
    assert b.serial == a.serial + 1


def test_renew_inside_window_rotates_and_revokes_old():
    ca, cert = make_ca()
    fresh = ca.renew(cert, ttl_seconds=3600, now=2000)
    assert fresh.serial != cert.serial
    assert ca.verify(fresh, now=2500).allowed
    assert not ca.verify(cert, now=2500).allowed


def test_renew_expired_or_revoked_refused():
    ca, cert = make_ca()
    with pytest.raises(PermissionError):
        ca.renew(cert, ttl_seconds=3600, now=9999)
    ca2, cert2 = make_ca()
    ca2.revoke(cert2.serial)
    with pytest.raises(PermissionError):
        ca2.renew(cert2, ttl_seconds=3600, now=2000)
    with pytest.raises(PermissionError):
        ca2.renew(None, ttl_seconds=3600, now=2000)


def test_remaining_seconds_and_demo_and_gate():
    ca, cert = make_ca()
    assert ca.remaining_seconds(cert, now=1000) == 3600
    assert ca.remaining_seconds(cert, now=9999) == 0
    assert ca.remaining_seconds(None, now=1000) == 0
    assert run_demo()["verify_after_expiry"] == "expired_certificate"
    assert all(ok for _, ok in run_evaluation())
