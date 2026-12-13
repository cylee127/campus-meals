"""Review, fail-stop and recovery checks for the three-node timing overlay."""

import json
from dataclasses import replace
from uuid import uuid4

import pytest

from deploy.p8 import timing_transition as flow
from deploy.p8.conditions import operation_lock
from deploy.p8.timing_guest import State, compose, overlay
from deploy.p8.timing_manifest import (
    APPS,
    BENCHMARK,
    Approval,
    Image,
    Pin,
    Plan,
    Refused,
    digest,
)
from deploy.remote.core import RemoteUncertain


class Fake:
    def __init__(self, path):
        self.lock_path = path / "shared.lock"
        self.now = 1000
        self.work = digest("work")
        self.bench = digest("benchmark")
        self.plan = Plan(
            "p9-" + uuid4().hex[:16],
            Image("p4-" + "a" * 16, "sha256:" + "1" * 64),
            Image("p4-" + "b" * 16, "sha256:" + "2" * 64),
            tuple(Pin(n, str(uuid4()), digest(n)) for n in APPS),
            tuple(str(uuid4()) for _ in range(6)),
            self.work,
            990,
            1080,
            2,
            1300,
            1000,
            100,
        )
        self.approval = Approval(self.plan.fingerprint(), True)
        self.states = {
            p.role: State(
                p.vm_id, p.role, BENCHMARK, self.plan.original, p.settings, {}, True
            )
            for p in self.plan.pins
        }
        self.blocked = False
        self.drained = False
        self.images = True
        self.usage = (0, 0)
        self.changes = []
        self.opens = []
        self.failure = None
        self.reject = None
        self.resume_error = False

    def controller(self):
        return flow.Controller(self, self.plan, self.approval, lambda: self.now)

    def inspect(self, role):
        return self.states[role]

    def work_digest(self):
        return self.work

    def benchmark_digest(self):
        return self.bench

    def counts(self):
        return self.usage

    def images_present(self, role, images):
        return self.images

    def block(self):
        self.blocked = True

    def drain(self):
        self.drained = self.blocked

    def blocked_and_idle(self):
        return self.blocked and self.drained

    def resume(self):
        if self.resume_error:
            raise ConnectionError()
        self.opens.append(tuple(self.states.values()))
        self.blocked = self.drained = False

    def ready(self, role):
        if self.reject == role:
            self.reject = None
            raise RuntimeError("not ready")
        assert self.states[role].ready

    def replace_web(self, role, mode):
        assert self.blocked_and_idle()
        self.changes.append((role, mode))
        if self.failure == (role, mode, "before"):
            raise RuntimeError("precondition")
        self.states[role] = replace(
            self.states[role],
            image=self.plan.image(mode),
            timing=self.plan.timing(mode),
        )
        if self.failure == (role, mode, "after"):
            raise RemoteUncertain("lost receipt")
        if self.failure == (role, mode, "crash"):
            raise KeyboardInterrupt()


@pytest.fixture
def f(tmp_path):
    return Fake(tmp_path)


def test_full_sequence_and_idempotent_return(f):
    for mode in ("off", "on", "original", "original"):
        f.controller().transition(mode)
    assert f.changes == [(r, m) for m in ("off", "on") for r in APPS] + [
        (r, "original") for r in reversed(APPS)
    ]
    assert len(f.opens) == 3
    assert all(
        len({(x.image, digest(x.timing)) for x in group}) == 1 for group in f.opens
    )
    assert not f.blocked
    with pytest.raises(Refused):
        f.controller().transition("off")


@pytest.mark.parametrize(
    "case",
    [
        "disabled",
        "expired",
        "past_start",
        "unbound",
        "changed_run",
        "wrong_host",
        "wrong_role",
        "work_profile",
        "drift",
        "wrong_image",
        "missing_image",
        "timing",
        "unready",
        "excess_orders",
        "excess_http",
        "work_data",
        "unreviewed",
        "expired_during",
    ],
)
def test_before_mutation(f, case):
    r = APPS[1]
    fields = {
        "wrong_host": {"vm_id": f.plan.protected[0]},
        "wrong_role": {"role": "ops-01"},
        "work_profile": {"database": "campus_meals"},
        "drift": {"settings": digest("different")},
        "wrong_image": {"image": f.plan.candidate},
        "timing": {"timing": {"ORDER_TIMING": "1"}},
        "unready": {"ready": False},
    }
    if case in fields:
        f.states[r] = replace(f.states[r], **fields[case])
    elif case == "disabled":
        f.approval = Approval()
    elif case == "expired":
        f.now = 1300
    elif case == "past_start":
        f.now = 1080
    elif case == "unbound":
        f.approval = Approval("0" * 64, True)
    elif case == "changed_run":
        f.plan = replace(f.plan, run="p9-" + "0" * 16)
    elif case == "missing_image":
        f.images = False
    elif case == "excess_orders":
        f.usage = (110, 101)
    elif case == "excess_http":
        f.usage = (1001, 90)
    elif case == "work_data":
        f.work = digest("other")
    elif case == "unreviewed":
        f.plan = replace(f.plan, minutes=1)
    elif case == "expired_during":
        f.drain = lambda: (setattr(f, "drained", True), setattr(f, "now", 1081))
    with pytest.raises(Refused):
        f.controller().transition("off")
    assert not f.changes


@pytest.mark.parametrize("role", APPS)
@pytest.mark.parametrize("event", ["before", "after", "crash", "health"])
def test_reconcile(f, event, role):
    f.failure = (role, "off", event)
    if event == "health":
        f.reject = role
    with pytest.raises(
        {"crash": KeyboardInterrupt, "after": flow.Stop}.get(event, RuntimeError)
    ):
        f.controller().transition("off")
    if event in ("after", "crash"):
        assert f.blocked and not f.opens
        with pytest.raises(Refused):
            f.controller().transition("off")
    f.controller().transition("original")
    changed = [
        r for r, m in f.changes if m == "off" and not (r == role and event == "before")
    ]
    assert [r for r, m in f.changes if m == "original"] == changed[::-1]
    assert len(f.opens) == 1 and not f.blocked


def test_resume_after_restore_interruption(f):
    f.controller().transition("off")
    f.failure = (APPS[-1], "original", "after")
    with pytest.raises(RemoteUncertain):
        f.controller().transition("original")
    assert f.blocked
    f.controller().transition("original")
    assert len(f.changes) == 6 and not f.blocked


def test_journal_failure(f, monkeypatch):
    write = flow.write_journal

    def fail(path, data):
        if data["phase"] == "ready_off":
            raise OSError()
        write(path, data)

    monkeypatch.setattr(flow, "write_journal", fail)
    with pytest.raises(flow.Stop):
        f.controller().transition("off")
    assert f.blocked and len(f.changes) == 1
    f.controller().transition("original")
    assert len(f.changes) == 2


def test_lost_ingress_reply(f):
    f.resume_error = True
    with pytest.raises(flow.Stop):
        f.controller().transition("off")
    assert f.blocked
    f.resume_error = False
    f.controller().transition("original")
    assert not f.blocked


def test_drift_in_ledger(f):
    old = f.replace_web

    def write(r, m):
        old(r, m)
        f.bench = digest("tampered")

    f.replace_web = write
    with pytest.raises(Refused):
        f.controller().transition("off")
    assert f.blocked and not f.opens
    with pytest.raises(Refused):
        f.controller().transition("original")


def test_concurrent_or_unreviewed_reentry(f):
    with operation_lock(f.lock_path), pytest.raises(FileExistsError):
        f.controller().transition("off")
    with pytest.raises(Refused):
        f.controller().transition("on")
    f.controller().transition("off")
    f.plan = replace(f.plan, minutes=1)
    f.approval = Approval(f.plan.fingerprint(), True)
    with pytest.raises(Refused):
        f.controller().transition("on")


@pytest.mark.parametrize(
    "key,value",
    [
        ("minutes", 0),
        ("minutes", True),
        ("profile", "campus_meals"),
        ("actions", ("reset",)),
        ("template", "0" * 64),
        ("start", 1081),
        ("expires", 1200),
        ("order_limit", 28801),
        ("http_limit", 146003),
    ],
)
def test_manifest(f, key, value):
    with pytest.raises(Refused):
        replace(f.plan, **{key: value}).verify()


def test_protected_host_or_wrong_order(f):
    with pytest.raises(Refused):
        replace(f.plan, pins=f.plan.pins[::-1]).verify()
    with pytest.raises(Refused):
        replace(
            f.plan, protected=(*f.plan.protected[1:], f.plan.pins[0].vm_id)
        ).verify()
    with pytest.raises(Refused):
        f.controller().guest.state("db-primary")


def test_template_changes_rejected(f, tmp_path):
    file = tmp_path / "invalid.yaml"
    file.write_text(json.dumps({"services": {"db": {}}}))
    with pytest.raises(Refused):
        overlay(f.plan, "off", file)
    r = APPS[0]
    env = dict(
        APP_NODE=r,
        APP_VERSION=f.plan.original.version,
        DB_NAME="campus_meals",
        DB_USER="meals_bench",
    )
    base = {
        "services": {
            "web": dict(
                image=f.plan.original.image_id, pull_policy="never", environment=env
            )
        }
    }
    with pytest.raises(Refused):
        compose(f.plan, r, "original", base, file)
    env["DB_NAME"] = BENCHMARK
    assert compose(f.plan, r, "original", base, file) == base
    env["ORDER_TIMING"] = "0"
    with pytest.raises(Refused):
        compose(f.plan, r, "original", base, file)


@pytest.mark.parametrize("case", ["unknown", "host", "digest", "link"])
def test_corrupt_recovery_record(f, case):
    f.controller().transition("off")
    path = f.controller().path
    d = json.loads(path.read_text())
    if case == "unknown":
        d["phase"] = d["events"][-1][0] = "force_resume"
    elif case == "host":
        d["events"][2][1] = "ops-01"
    elif case == "digest":
        d["baseline"] = "invalid"
    else:
        path.with_suffix(".alias").hardlink_to(path)
    if case != "link":
        path.write_text(json.dumps(d))
    with pytest.raises(Refused):
        f.controller().transition("on")
    assert len(f.changes) == 3


def test_budget_and_window_do_not_prevent_authorized_recovery(f):
    f.controller().transition("off")
    f.now = f.plan.start
    f.usage = (1001, 102)
    with pytest.raises(Refused):
        f.controller().transition("on")
    f.controller().transition("original")
    assert not f.blocked and len(f.changes) == 6


def test_expired_recovery_or_guest_shortcut_is_denied(f):
    guest = f.controller().guest
    with pytest.raises(Refused):
        guest.change(APPS[0], "original", "off")
    f.controller().transition("off")
    f.now = f.plan.expires
    with pytest.raises(Refused):
        f.controller().transition("original")
    assert len(f.changes) == 3
