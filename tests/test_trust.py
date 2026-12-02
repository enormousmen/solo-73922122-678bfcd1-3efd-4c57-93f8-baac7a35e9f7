"""Unit tests for the mutable trust-group registry and persistence."""

from __future__ import annotations

import pytest

from drill.trust import TrustRegistry


def test_seed_three_builtin_groups(tmp_path):
    reg = TrustRegistry(tmp_path / "state")
    groups = {g["id"]: g for g in reg.list_groups()}
    assert set(groups) == {"old-only", "new-only", "both"}
    assert groups["old-only"]["trusted_roots"] == ["old"]
    assert groups["new-only"]["trusted_roots"] == ["new"]
    assert groups["both"]["trusted_roots"] == ["old", "new"]
    assert all(g["registered"] for g in groups.values())


def test_trust_update_normalizes_and_persists(tmp_path):
    state = tmp_path / "state"
    reg = TrustRegistry(state)
    updated = reg.update_trust("old-only", ["new", "old", "old"])
    assert updated["trusted_roots"] == ["old", "new"]  # stable order + dedupe

    # A fresh registry reads the persisted configuration.
    reg2 = TrustRegistry(state)
    assert reg2.get("old-only")["trusted_roots"] == ["old", "new"]

    with pytest.raises(ValueError):
        reg.update_trust("both", ["old", "evil-root"])

    with pytest.raises(KeyError):
        reg.update_trust("ghost", ["old"])


def test_registration_toggle_and_custom_groups(tmp_path):
    reg = TrustRegistry(tmp_path / "state")
    reg.set_registered("new-only", False)
    registered = {g["id"] for g in reg.registered_groups()}
    assert "new-only" not in registered
    assert "old-only" in registered

    custom = reg.add_group(name="POS", roots=["old"], gid="pos-1", description="stores")
    assert custom["id"] == "pos-1" and custom["builtin"] is False
    with pytest.raises(ValueError):
        reg.add_group(name="dup", roots=["old"], gid="pos-1")

    reg.delete_group("pos-1")
    with pytest.raises(KeyError):
        reg.get("pos-1")

    with pytest.raises(ValueError):
        reg.delete_group("old-only")  # built-ins are protected

    reset = reg.reset_all()
    assert {g["id"] for g in reset} == {"old-only", "new-only", "both"}
    assert reg.get("old-only")["trusted_roots"] == ["old"]
    assert reg.get("new-only")["registered"] is True


def test_corrupt_state_falls_back_to_seed(tmp_path):
    state = tmp_path / "state"
    state.mkdir(parents=True)
    (state / "trust-state.json").write_text("{not json", encoding="utf-8")
    reg = TrustRegistry(state)
    assert len(reg.list_groups()) == 3
