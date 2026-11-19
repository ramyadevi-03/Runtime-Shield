from datetime import datetime, timedelta, timezone

import pytest

from app.storage.lease_repository import LeaseRepository


def make_repo(tmp_path, **kwargs):
    return LeaseRepository(str(tmp_path / "leases.db"), claim_ttl_seconds=30, **kwargs)


def lease_row(lease_id="lease-1", **overrides):
    now = datetime.now(timezone.utc)
    row = {
        "id": lease_id,
        "agent": "demo-agent",
        "workload": "agent-runtime",
        "alias": "github-production",
        "tool": "github.read_repository",
        "operation": "repository:read",
        "resource": "runtime-shield",
        "manifest_hash": "sha256:" + "a" * 64,
        "delegation_id": None,
        "decision_ref": "decision-1",
        "created": now.isoformat(),
        "expires": (now + timedelta(seconds=60)).isoformat(),
        "max_uses": 1,
        "uses": 0,
        "status": "active",
        "audience": "agent-runtime",
    }
    row.update(overrides)
    return row


def test_single_use_lease_cannot_be_redeemed_twice(tmp_path):
    repo = make_repo(tmp_path)
    repo.create(lease_row())
    _, claim, reason = repo.claim("lease-1", "agent-runtime")
    assert reason == "ok"
    assert repo.finalize("lease-1", claim) is True
    _, claim2, reason2 = repo.claim("lease-1", "agent-runtime")
    assert reason2 in ("used", "inactive")
    assert claim2 is None


def test_max_uses_allows_exactly_two(tmp_path):
    repo = make_repo(tmp_path)
    repo.create(lease_row(max_uses=2))
    for expected in (1, 2):
        _, claim, reason = repo.claim("lease-1", "agent-runtime")
        assert reason == "ok"
        assert repo.finalize("lease-1", claim) is True
        assert repo.get("lease-1")["uses"] == expected
    _, _, reason = repo.claim("lease-1", "agent-runtime")
    assert reason in ("used", "inactive")


def test_audience_must_match_workload(tmp_path):
    repo = make_repo(tmp_path)
    repo.create(lease_row())
    _, claim, reason = repo.claim("lease-1", "different-workload")
    assert reason == "audience"
    assert claim is None


def test_expired_lease_is_rejected(tmp_path):
    repo = make_repo(tmp_path)
    past = (datetime.now(timezone.utc) - timedelta(seconds=1)).isoformat()
    repo.create(lease_row(expires=past))
    _, _, reason = repo.claim("lease-1", "agent-runtime")
    assert reason == "expired"
    assert repo.get("lease-1")["status"] == "expired"


def test_revoked_lease_is_rejected(tmp_path):
    repo = make_repo(tmp_path)
    repo.create(lease_row())
    assert repo.revoke("lease-1") == "revoked"
    _, _, reason = repo.claim("lease-1", "agent-runtime")
    assert reason == "inactive"


def test_released_claim_does_not_consume_use(tmp_path):
    repo = make_repo(tmp_path)
    repo.create(lease_row())
    _, claim, reason = repo.claim("lease-1", "agent-runtime")
    assert reason == "ok"
    repo.release("lease-1", claim)
    assert repo.get("lease-1")["uses"] == 0
    _, claim2, reason2 = repo.claim("lease-1", "agent-runtime")
    assert reason2 == "ok"
    assert repo.finalize("lease-1", claim2) is True


def test_missing_lease_is_reported(tmp_path):
    repo = make_repo(tmp_path)
    _, _, reason = repo.claim("missing", "agent-runtime")
    assert reason == "missing"
    with pytest.raises(ValueError):
        LeaseRepository(str(tmp_path / "bad.db"), claim_ttl_seconds=0)
