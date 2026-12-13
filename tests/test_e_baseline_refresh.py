"""Real temporary files, publication faults and day changes; no cloud calls."""

import copy
import hashlib
import json
import os
import time
from datetime import timedelta

import pytest
from test_e_preparation import preparation

from deploy.p8 import baseline_refresh as module
from deploy.p8.baseline_refresh import ACTIVE, Refresh
from deploy.p8.conditions import current_day
from deploy.p8.prepare import build_contracts, refresh_primary_contract
from deploy.p8.staging import inventory_action, inventory_rows_query


def documents():
    inventory, observed = preparation()
    old = build_contracts(inventory, observed)["contracts"]["db-primary"]
    old["baseline"]["service_date"] = (current_day() - timedelta(days=1)).isoformat()
    baseline = copy.deepcopy(observed["baseline"])
    baseline["snapshot_sha256"] = hashlib.sha256(b"new ciphertext").hexdigest()
    receipt = dict(observed["restore"], snapshot_sha256=baseline["snapshot_sha256"])
    new = refresh_primary_contract(old, baseline, receipt)
    return old, new, receipt


def setup(tmp_path):
    old, new, receipt = documents()
    for name, absolute in ACTIVE.items():
        path = tmp_path / absolute.lstrip("/")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(
            json.dumps(old).encode()
            if name == "e-approved.json"
            else b"old " + name.encode()
        )
        path.chmod(0o600)
    payload = {name: b"new " + name.encode() for name in ACTIVE}
    payload["database.cms"] = b"new ciphertext"
    payload["e-approved.json"] = json.dumps(new).encode()
    r = Refresh(tmp_path, "e-refresh-20261211t010000z")
    r.begin(current_day().isoformat(), time.time() + 600)
    return r, payload, receipt


def test_publication_preserves_old_files_and_keeps_key_copies_only_in_ram(tmp_path):
    r, payload, receipt = setup(tmp_path)
    original = r.fingerprints(r.active)
    r.stage(payload, receipt)
    seen = []

    def verify(paths):
        assert paths["database.cms"].read_bytes() == b"new ciphertext"
        seen.append(dict(paths))

    r.publish(verify)
    assert len(seen) == 2 and r.load()["phase"] == "verified"
    assert r.fingerprints(r.paths(".before")) == original
    assert r.paths(".before")["recipient.key"].is_relative_to(tmp_path / "run")
    assert r.paths(".candidate")["recipient.key"].is_relative_to(tmp_path / "run")
    assert not any(
        b"old recipient.key" in p.read_bytes() or b"new recipient.key" in p.read_bytes()
        for p in r.base.rglob("*")
        if p.is_file()
    )
    r.finish()
    assert r.load()["phase"] == "complete"
    assert r.active["recipient.key"].read_bytes() == payload["recipient.key"]
    assert not r.paths(".before")["recipient.key"].exists()
    assert not r.paths(".candidate")["recipient.key"].exists()
    with pytest.raises(ValueError):
        r.publish(verify)


@pytest.mark.parametrize("failure_after", [0, 1, 2, 3])
def test_interrupted_publish_never_automatically_rolls_back_or_retries(
    tmp_path, monkeypatch, failure_after
):
    r, payload, receipt = setup(tmp_path)
    original = r.fingerprints(r.active)
    r.stage(payload, receipt)
    real = r.replace
    calls = 0

    def fault(target, source):
        nonlocal calls
        if calls == failure_after:
            raise OSError("injected publication failure")
        calls += 1
        real(target, source)

    monkeypatch.setattr(r, "replace", fault)
    with pytest.raises(OSError):
        r.publish(lambda _: None)
    assert calls == failure_after and r.load()["phase"] == "publishing"
    interrupted = r.fingerprints(r.active)
    with pytest.raises(ValueError):
        r.publish(lambda _: None)
    assert r.fingerprints(r.active) == interrupted
    monkeypatch.setattr(r, "replace", real)
    r.rollback(lambda _: None)
    assert r.fingerprints(r.active) == original and r.load()["phase"] == "rolled-back"


@pytest.mark.parametrize(
    "kind",
    [
        "expired",
        "midnight",
        "active_changed",
        "candidate_changed",
        "verification_failed",
        "journal_failed",
    ],
)
def test_prepublication_failures_leave_all_active_files_unchanged(
    tmp_path, monkeypatch, kind
):
    r, payload, receipt = setup(tmp_path)
    r.stage(payload, receipt)
    if kind == "expired":
        monkeypatch.setattr(module.time, "time", lambda: r.load()["expires_epoch"] + 1)
    elif kind == "midnight":
        tomorrow = current_day() + timedelta(days=1)
        monkeypatch.setattr(module, "current_day", lambda: tomorrow)
    elif kind == "active_changed":
        r.active["database.cms"].write_bytes(b"external active change")
    elif kind == "candidate_changed":
        r.paths(".candidate")["recipient.key"].write_bytes(b"changed candidate key")
    elif kind == "journal_failed":
        monkeypatch.setattr(
            module, "save", lambda *args: (_ for _ in ()).throw(OSError("disk full"))
        )
    before = r.fingerprints(r.active)

    def verify(_):
        if kind == "verification_failed":
            raise ValueError("Wrong recipient")

    with pytest.raises((ValueError, OSError)):
        r.publish(verify)
    assert r.fingerprints(r.active) == before


def test_external_mutation_prevents_rollback(tmp_path):
    r, payload, receipt = setup(tmp_path)
    r.stage(payload, receipt)
    r.publish(lambda _: None)
    r.active["recipient.crt"].write_bytes(b"external configuration")
    before = r.fingerprints(r.active)
    with pytest.raises(ValueError):
        r.rollback(lambda _: None)
    assert r.fingerprints(r.active) == before


@pytest.mark.parametrize(
    "kind",
    [
        "old_day",
        "wrong_schema",
        "wrong_profile",
        "bad_receipt",
        "changed_edge",
        "disk_key",
        "cipher_mismatch",
        "missing_key",
    ],
)
def test_stage_rejects_mixed_candidate_without_changing_active(tmp_path, kind):
    r, payload, receipt = setup(tmp_path)
    contract = json.loads(payload["e-approved.json"])
    if kind == "old_day":
        contract["baseline"]["service_date"] = (
            current_day() - timedelta(days=1)
        ).isoformat()
    elif kind == "wrong_schema":
        contract["baseline"]["schema_sha256"] = "0" * 64
    elif kind == "wrong_profile":
        contract["baseline"]["profile"] = "work"
    elif kind == "bad_receipt":
        receipt["passed"] = False
    elif kind == "changed_edge":
        contract["edge_ips"][0] = "10.0.0.99"
    elif kind == "disk_key":
        contract["restore_key_path"] = "/etc/secret.key"
    elif kind == "cipher_mismatch":
        payload["database.cms"] = b"other ciphertext"
    elif kind == "missing_key":
        del payload["recipient.key"]
    payload["e-approved.json"] = json.dumps(contract).encode()
    before = r.fingerprints(r.active)
    with pytest.raises(ValueError):
        r.stage(payload, receipt)
    assert r.fingerprints(r.active) == before


def test_repeated_begin_and_stage_are_rejected(tmp_path):
    r, payload, receipt = setup(tmp_path)
    with pytest.raises(ValueError):
        r.begin(current_day().isoformat(), time.time() + 600)
    r.stage(payload, receipt)
    with pytest.raises(ValueError):
        r.stage(payload, receipt)


@pytest.mark.skipif(os.name == "nt", reason="POSIX file-mode check runs in Linux suite")
def test_insecure_active_key_is_rejected(tmp_path):
    r, _, _ = setup(tmp_path)
    r.active["recipient.key"].chmod(0o644)
    with pytest.raises(ValueError):
        r.fingerprints(r.active)


def test_day_classifier_reuses_only_exact_unconsumed_rows():
    rows = [f"{i}\t100000\t100000\t00:00:00\t24:00:00" for i in range(1, 6)]
    day = current_day().isoformat()
    assert inventory_action(day, rows, []) == "insert"
    assert inventory_action(day, rows, rows) == "reuse"
    for wrong in (
        rows[:2],
        rows[::-1],
        rows + [rows[0]],
        [rows[0].replace("\t100000\t00", "\t99999\t00"), *rows[1:]],
    ):
        with pytest.raises(ValueError):
            inventory_action(day, rows, wrong)
    with pytest.raises(ValueError):
        inventory_action((current_day() - timedelta(days=1)).isoformat(), rows, [])
    assert "campus_meals_bench" in inventory_rows_query(day)
    assert "SELECT" in inventory_rows_query(day, expected=True)


def test_historical_contract_remains_unchanged():
    old, new, receipt = documents()
    preserved = copy.deepcopy(old)
    assert refresh_primary_contract(old, new["baseline"], receipt) == new
    assert old == preserved
    with pytest.raises(ValueError):
        refresh_primary_contract(new, new["baseline"], receipt)
