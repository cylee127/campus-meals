import ipaddress
import json
import subprocess
import sys
from pathlib import Path
from uuid import uuid4

import pytest

from deploy.p8.alignment_guest import LinuxActions, app_sockets_idle
from deploy.p8.growth import APPS, EDGES, HOSTS, SCHEMAS, Growth, check_images
from deploy.remote.core import RemoteError

G = Growth(ipaddress.IPv4Network("10.2.3.0/24"))
POOL = """    upstream meals_apps {
        zone app_pool 64k;
        server 10.2.3.11:15050 max_fails=2 fail_timeout=5s;
        server 10.2.3.12:15050 max_fails=2 fail_timeout=5s;
        keepalive 8;
    }
"""
LISTEN = "LISTEN 0 2048 10.2.3.13:15050 0.0.0.0:*"


def test_exact_identities_and_new_node_only(tmp_path):
    ids = {r: str(uuid4()) for r in HOSTS}
    records = {
        r: dict(name="campus-meals-" + r, id=ids[r], private_ip=G.ip(r)) for r in ids
    }
    G.verify_inventory(records, ids)
    folder = tmp_path / ".local/p4"
    folder.mkdir(parents=True)
    (folder / "db-primary.env").write_text("keep")
    subprocess.run(
        [
            sys.executable,
            str(Path("deploy/p4/prepare.py").resolve()),
            "p4-0123456789abcdef",
            "--app-03-only",
        ],
        cwd=tmp_path,
        input=json.dumps(records),
        text=True,
        check=True,
    )
    assert sorted(p.name for p in folder.iterdir()) == ["app-03.env", "db-primary.env"]
    assert "NODE_IP=10.2.3.13\n" in (folder / "app-03.env").read_text()
    assert (folder / "db-primary.env").read_text() == "keep"
    records["app-03"]["id"] = ids["ops-01"]
    with pytest.raises(ValueError):
        G.verify_inventory(records, ids)


def test_new_backend_preserves_existing_bytes_and_refuses_stale_rollback():
    saved = POOL + "# TLS settings\n"
    change = G.ingress(saved)
    assert (
        change.select(saved).replace(
            "        server 10.2.3.13:15050 max_fails=2 fail_timeout=5s;\n", ""
        )
        == saved
    )
    assert change.select(change.after, rollback=True) == saved
    with pytest.raises(ValueError):
        change.select(change.after + "# drift", rollback=True)
    with pytest.raises(ValueError):
        G.ingress(change.after)


@pytest.mark.parametrize("edit", ["down", "weight=2", "max_fails=5"])
def test_unexpected_upstream_rejected(edit):
    with pytest.raises(ValueError):
        G.ingress(POOL.replace("max_fails=2", edit, 1))


def test_separate_exporter_without_changing_ingress_count():
    text = Path("deploy/p6/prometheus.yml.in").read_text()
    for marker, role in zip(
        ["EDGE1", "EDGE2", "PRIMARY", "REPLICA", "OPS"],
        [*EDGES, "db-primary", "db-replica", "ops-01"],
        strict=True,
    ):
        text = text.replace("@" + marker + "@", G.ip(role))
    result = G.monitoring(text)
    assert result.after.startswith(text) and result.after.count("targets:") == 6
    assert "10.2.3.13:9100" in result.after
    assert result.select(result.after, rollback=True) == text
    with pytest.raises(ValueError):
        result.select(result.after + "# drift", rollback=True)
    with pytest.raises(ValueError):
        G.monitoring(result.after)
    up = dict.fromkeys(set(HOSTS) - {"loadgen-01", "app-03"}, 1)
    G.validate_targets(up, growth=False)
    with pytest.raises(ValueError):
        G.validate_targets(up, growth=True)
    G.validate_targets({**up, "app-03": 1}, growth=True)
    with pytest.raises(ValueError):
        G.validate_targets({**up, "app-03": 0}, growth=True)


def scrape(role):
    endpoint = f"{G.ip(role)}:9100"
    return {
        "labels": {"job": "campus", "node": role, "instance": endpoint},
        "scrapeUrl": f"http://{endpoint}/metrics",
        "health": "up",
        "lastError": "",
    }


def test_scrape_growth_and_shrink_require_the_exact_nodes():
    base = [scrape(r) for r in HOSTS if r not in {"loadgen-01", "app-03"}]
    expanded = [*base, scrape("app-03")]
    G.validate_scrapes(expanded[::-1], growth=True)
    G.validate_scrapes(base, growth=False)
    for bad in (
        base,
        [*base, base[0]],
        [*expanded, base[0]],
        [*base, scrape("loadgen-01")],
    ):
        with pytest.raises(ValueError):
            G.validate_scrapes(bad, growth=True)
    with pytest.raises(ValueError):
        G.validate_scrapes(expanded, growth=False)


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("health", "down"),
        ("lastError", "timeout"),
        ("scrapeUrl", "http://10.2.3.11:9100/metrics"),
        ("instance", "10.2.3.11:9100"),
        ("job", "other"),
        ("node", "unknown"),
    ],
)
def test_scrape_checks_live_address_and_health(key, value):
    rows = [scrape(r) for r in HOSTS if r != "loadgen-01"]
    target = next(t for t in rows if t["labels"]["node"] == "app-03")
    (target["labels"] if key in target["labels"] else target)[key] = value
    with pytest.raises(ValueError):
        G.validate_scrapes(rows, growth=True)


def test_no_wildcard_db_or_existing_account():
    pairs = {(user, G.ip(role)) for user in SCHEMAS for role in EDGES}
    grants = G.grants(pairs)
    assert len(grants) == 2
    assert all(g.endswith("@'10.2.3.13';") for g in grants)
    assert r"`campus\_meals`.*" in grants[0]
    assert r"`campus\_meals\_bench`.*" in grants[1]
    with pytest.raises(ValueError):
        G.grants(set())
    with pytest.raises(ValueError):
        G.grants(pairs | {("unexpected", G.ip("app-03"))})


def test_primary_firewall_adds_only_new_source():
    old = "ROLE=db-primary\nNODE_IP=10.2.3.21\nEDGE1_IP=10.2.3.11\nEDGE2_IP=10.2.3.12\nOPS_IP=10.2.3.31\nREPLICA_IP=10.2.3.22\nAPP3_IP=\n"
    change = G.primary_firewall(old)
    assert change.after == old.replace("APP3_IP=", "APP3_IP=10.2.3.13")
    with pytest.raises(ValueError):
        G.primary_firewall(change.after)


def test_image_drift():
    expected = tuple("sha256:" + c * 64 for c in "ab")
    images = dict.fromkeys(APPS, expected)
    check_images(images, expected)
    with pytest.raises(ValueError):
        check_images({**images, "app-03": expected[::-1]}, expected)


@pytest.mark.parametrize("state", ["ESTAB", "SYN-RECV", "CLOSE-WAIT", "FIN-WAIT-1"])
def test_active_connections_block_switch(state):
    assert not app_sockets_idle(
        [LISTEN, LISTEN.replace("LISTEN", state)], G.ip("app-03")
    )


def test_pending_and_unknown_listener():
    ip = G.ip("app-03")
    assert not app_sockets_idle([LISTEN.replace("0 2048", "2 2048")], ip)
    assert not app_sockets_idle([], ip)
    with pytest.raises(RemoteError):
        app_sockets_idle([LISTEN], "10.2.3.11")
    assert app_sockets_idle([LISTEN, LISTEN.replace("LISTEN", "TIME-WAIT")], ip)


def test_wait_for_three_quiet_observations(monkeypatch):
    from types import SimpleNamespace
    from unittest.mock import Mock

    monkeypatch.setattr("deploy.p8.alignment_guest.time.sleep", lambda _: None)
    fake = Mock(
        role="app-03",
        context=SimpleNamespace(inventory_identity={"ip": G.ip("app-03")}),
    )
    fake.snapshot.return_value = {"profile": "work"}
    fake.state.return_value = {}
    fake.command.side_effect = [
        LISTEN,
        LISTEN.replace("0 2048", "3 2048"),
        LISTEN,
        LISTEN,
        LISTEN,
    ]
    assert LinuxActions.drain_app(fake) == {"idle": True}
    assert fake.command.call_count == 5
    fake.save.assert_called_once_with({"drained": True})
