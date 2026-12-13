from pathlib import Path

import pytest

from deploy.p5.release_ingress import drain_config, restore_config, upstream_members

IPS = ("10.42.0.11", "10.42.0.12")


def configuration(*, third: bool = False) -> str:
    template = (
        Path(__file__).resolve().parents[1] / "deploy/p5/nginx.conf.in"
    ).read_text(encoding="utf-8")
    for token, value in {
        "@EDGE1@": IPS[0],
        "@EDGE2@": IPS[1],
        "@NODE@": "local-fixture",
        "@ASSET@": "fixture",
        "@EXTRA_SERVER@": "server 10.42.0.13:15050 max_fails=2 fail_timeout=5s;"
        if third
        else "",
    }.items():
        template = template.replace(token, value)
    return template


@pytest.mark.parametrize("target", IPS)
def test_only_selected_app_is_drained_and_exact_snapshot_is_restored(
    target: str,
) -> None:
    original = configuration()
    drained = drain_config(original, target, IPS)
    assert (
        drained.replace(
            f"server {target}:15050 max_fails=2 fail_timeout=5s down;",
            f"server {target}:15050 max_fails=2 fail_timeout=5s;",
        )
        == original
    )
    assert upstream_members(drained, IPS) == {ip: ip != target for ip in IPS}
    assert restore_config(drained, original, target, IPS) == original
    assert 'return 200 \'{"status":"ok","component":"nginx"}\';' in drained
    assert "proxy_next_upstream error timeout http_502 http_503 http_504;" in drained


def test_three_app_pool_keeps_both_other_apps_enabled() -> None:
    original = configuration(third=True)
    allowed = (*IPS, "10.42.0.13")
    assert upstream_members(drain_config(original, allowed[2], allowed), allowed) == {
        IPS[0]: True,
        IPS[1]: True,
        allowed[2]: False,
    }


def test_line_endings_and_comments_are_restored_without_normalization() -> None:
    original = configuration().replace("fail_timeout=5s;", "fail_timeout=5s; # keep me")
    original = original.replace("\n", "\r\n")
    drained = drain_config(original, IPS[0], IPS)
    assert "down; # keep me\r\n" in drained
    assert restore_config(drained, original, IPS[0], IPS) == original


def test_draining_the_only_remaining_enabled_app_is_refused() -> None:
    drained = drain_config(configuration(), IPS[0], IPS)
    with pytest.raises(ValueError, match="last configured"):
        drain_config(drained, IPS[1], IPS)


def test_already_drained_app_is_not_treated_as_a_new_owned_change() -> None:
    drained = drain_config(configuration(), IPS[0], IPS)
    with pytest.raises(ValueError, match="enabled approved"):
        drain_config(drained, IPS[0], IPS)


def test_restore_refuses_unrelated_concurrent_configuration_change() -> None:
    original = configuration()
    drained = drain_config(original, IPS[0], IPS)
    changed = drained.replace("worker_processes 1;", "worker_processes 2;")
    with pytest.raises(ValueError, match="changed after"):
        restore_config(changed, original, IPS[0], IPS)


@pytest.mark.parametrize(
    "old,new",
    [
        (f"server {IPS[0]}:15050", f"server {IPS[1]}:15050"),
        (f"server {IPS[0]}:15050", "server 10.42.0.99:15050"),
        (f"server {IPS[0]}:15050", f"server {IPS[0]}:15051"),
        (f"server {IPS[0]}:15050", "server app-01:15050"),
        ("max_fails=2", "max_fails=2 max_fails=3"),
        ("fail_timeout=5s", "fail_timeout=5s backup"),
        ("keepalive 8;", "include /tmp/extra-servers.conf;"),
        ("keepalive 8;", "keepalive 8;\n        keepalive 8;"),
        ("zone app_pool 64k;", "zone app_pool 64k;\n        zone app_pool 64k;"),
        ("upstream meals_apps {", "upstream meals_apps { server 10.42.0.99:15050;"),
    ],
)
def test_unrecognized_or_ambiguous_pool_is_rejected(old: str, new: str) -> None:
    with pytest.raises(ValueError):
        drain_config(configuration().replace(old, new), IPS[0], IPS)


def test_duplicate_project_upstream_is_rejected() -> None:
    with pytest.raises(ValueError, match="Exactly one"):
        drain_config(configuration() + "\nupstream meals_apps {\n}\n", IPS[0], IPS)


@pytest.mark.parametrize(
    "allowed",
    [(), (IPS[0],), (IPS[0], IPS[0]), (IPS[0], "8.8.8.8"), (IPS[0], "10.42.00.12")],
)
def test_only_canonical_unique_project_ipv4_allowlist_is_accepted(
    allowed: tuple[str, ...],
) -> None:
    with pytest.raises(ValueError):
        drain_config(configuration(), IPS[0], allowed)


def test_target_outside_approved_pool_is_refused() -> None:
    with pytest.raises(ValueError, match="enabled approved"):
        drain_config(configuration(), "10.42.0.99", IPS)


def test_allowlist_must_match_every_configured_app() -> None:
    with pytest.raises(ValueError):
        drain_config(configuration(third=True), IPS[0], IPS)


def test_upstream_drain_does_not_claim_runtime_health() -> None:
    # This function describes configuration only; the controller must make
    # direct readiness checks and wait for old worker exits before replacement.
    assert upstream_members(configuration(), IPS) == {ip: True for ip in IPS}
