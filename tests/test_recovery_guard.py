"""Reject recovery inputs that could reach live storage or expose credentials."""

import copy
import tarfile

import pytest

from deploy.maintenance.recovery_guard import (
    RecoveryGateError,
    archive_members,
    isolated_container,
    receiver_file,
    stopped_observability,
)

RUN = "restore-20261206T092428Z"
NAME = f"cm-verify-db-{RUN}"


@pytest.mark.parametrize(
    "name", ["work.cms", "benchmark.cms", "ops.cms", "observe-images.tar"]
)
def test_reviewed_encrypted_files_have_bounded_limits(name: str) -> None:
    assert 0 < receiver_file(name) <= 2 * 1024**3


@pytest.mark.parametrize(
    "name",
    [
        "../ops.cms",
        "/ops.cms",
        "private.key",
        "source.cnf",
        "work.sql",
        "ops.cms\n",
        "work.cms/",
        "",
    ],
)
def test_receiver_refuses_plaintext_and_traversal(name: str) -> None:
    with pytest.raises(RecoveryGateError):
        receiver_file(name)


def member(name: str = "volumes/grafana/grafana.db") -> tarfile.TarInfo:
    item = tarfile.TarInfo(name)
    item.size = 17
    item.mode = 0o600
    return item


def test_regular_archive_preserves_file_metadata() -> None:
    item = member()
    item.uid = 472
    assert archive_members([item]) == [item]
    assert item.uid == 472


@pytest.mark.parametrize(
    "name", ["/etc/shadow", "../shadow", "a/../../shadow", "a//b", "./a", "a\\b", ""]
)
def test_archive_refuses_noncanonical_paths(name: str) -> None:
    with pytest.raises(RecoveryGateError):
        archive_members([member(name)])


@pytest.mark.parametrize(
    "kind",
    [
        tarfile.SYMTYPE,
        tarfile.LNKTYPE,
        tarfile.CHRTYPE,
        tarfile.BLKTYPE,
        tarfile.FIFOTYPE,
    ],
)
def test_archive_refuses_links_and_devices(kind: bytes) -> None:
    item = member()
    item.type = kind
    with pytest.raises(RecoveryGateError):
        archive_members([item])


@pytest.mark.parametrize(
    "size,mode", [(-1, 0o600), (1024**3 + 1, 0o600), (1, 0o4600), (1, 0o2600)]
)
def test_archive_refuses_unbounded_size_and_special_permissions(
    size: int, mode: int
) -> None:
    item = member()
    item.size, item.mode = size, mode
    with pytest.raises(RecoveryGateError):
        archive_members([item])


def test_duplicate_and_empty_archives_are_refused() -> None:
    for items in ([], [member(), member()]):
        with pytest.raises(RecoveryGateError):
            archive_members(items)


def inspection() -> dict:
    return {
        "Name": "/" + NAME,
        "Config": {"Labels": {"campus-meals.recovery-run": RUN}},
        "HostConfig": {
            "NetworkMode": "none",
            "Privileged": False,
            "ReadonlyRootfs": True,
            "PortBindings": {},
            "PidMode": "",
            "IpcMode": "private",
            "CapAdd": None,
            "Memory": 1024**3,
            "NanoCpus": 1_000_000_000,
            "RestartPolicy": {"Name": "no"},
        },
        "Mounts": [{"Type": "tmpfs", "Destination": "/var/lib/mysql"}],
    }


def test_isolated_ram_container_passes() -> None:
    isolated_container(inspection(), RUN, NAME, set())


@pytest.mark.parametrize(
    "field,value",
    [
        ("NetworkMode", "host"),
        ("Privileged", True),
        ("ReadonlyRootfs", False),
        ("PortBindings", {"3306/tcp": []}),
        ("PidMode", "host"),
        ("IpcMode", "host"),
        ("CapAdd", ["SYS_ADMIN"]),
        ("Memory", 0),
        ("Memory", 2 * 1024**3),
        ("Memory", True),
        ("NanoCpus", 0),
        ("NanoCpus", 2_000_000_000),
        ("RestartPolicy", {"Name": "always"}),
    ],
)
def test_isolation_rejects_host_access_and_unbounded_resources(
    field: str, value: object
) -> None:
    item = inspection()
    item["HostConfig"][field] = value
    with pytest.raises(RecoveryGateError):
        isolated_container(item, RUN, NAME, set())


@pytest.mark.parametrize(
    "mount",
    [
        {"Type": "volume", "Name": "campus-meals-replica-data"},
        {"Type": "bind", "Source": "/var/run/docker.sock"},
        {"Type": "bind", "Source": "/var/lib/docker/volumes/campus-meals-replica-data"},
    ],
)
def test_live_volume_and_unreviewed_binds_are_refused(mount: dict) -> None:
    item = inspection()
    item["Mounts"].append(mount)
    with pytest.raises(RecoveryGateError):
        isolated_container(item, RUN, NAME, set())


def test_wrong_identity_and_missing_bind_are_refused() -> None:
    original = inspection()
    changed = copy.deepcopy(original)
    changed["Config"]["Labels"]["campus-meals.recovery-run"] = "another-run"
    for item, run, name, binds in [
        (changed, RUN, NAME, set()),
        (original, RUN, "campus-meals-replica", set()),
        (original, "../bad", NAME, set()),
        (original, RUN, NAME, {"/reviewed/missing"}),
    ]:
        with pytest.raises(RecoveryGateError):
            isolated_container(item, run, name, binds)


@pytest.mark.parametrize(
    "active,result,code", [("inactive", "success", "0"), ("failed", "exit-code", "130")]
)
def test_explicit_clean_stop_accepts_compose_interrupt(
    active: str, result: str, code: str
) -> None:
    stopped_observability(
        {"ActiveState": active, "Result": result, "ExecMainStatus": code},
        [{"Running": False, "OOMKilled": False, "ExitCode": 0}] * 2,
        stop_command_succeeded=True,
    )


@pytest.mark.parametrize(
    "change", ["running", "oom", "exit", "missing", "unrequested", "unit_failure"]
)
def test_unclean_or_unrequested_stop_is_refused(change: str) -> None:
    unit = {"ActiveState": "failed", "Result": "exit-code", "ExecMainStatus": "130"}
    containers = [
        {"Running": False, "OOMKilled": False, "ExitCode": 0} for _ in range(2)
    ]
    if change == "running":
        containers[0]["Running"] = True
    if change == "oom":
        containers[0]["OOMKilled"] = True
    if change == "exit":
        containers[0]["ExitCode"] = 137
    if change == "missing":
        containers.pop()
    if change == "unit_failure":
        unit["ExecMainStatus"] = "1"
    with pytest.raises(RecoveryGateError):
        stopped_observability(
            unit, containers, stop_command_succeeded=change != "unrequested"
        )
