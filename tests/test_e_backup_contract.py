"""Exercise backup input rejection before any SQL or remote command is allowed."""

import gzip
import hashlib
import os
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
pytestmark = pytest.mark.skipif(
    sys.platform == "win32", reason="Linux shell contracts run in the checks image."
)


@pytest.fixture
def guarded_commands(tmp_path: Path) -> tuple[dict[str, str], Path]:
    tools = tmp_path / "bin"
    tools.mkdir()
    marker = tmp_path / "forbidden-command"
    for name in ("mariadb", "mariadb-dump", "ssh", "docker"):
        path = tools / name
        path.write_text(
            '#!/bin/sh\nprintf "%s\\n" "$0" >> "$FORBIDDEN_MARKER"\nexit 99\n',
            encoding="utf-8",
        )
        path.chmod(0o755)
    # This is deliberately a transport stub. Real CMS authentication is covered
    # by the separate MariaDB integration fixture using the actual openssl tool.
    decrypt = tools / "openssl"
    decrypt.write_text('#!/bin/sh\ncat "$FIXTURE_GZIP"\n', encoding="utf-8")
    decrypt.chmod(0o755)
    environment = {
        **os.environ,
        "PATH": str(tools) + os.pathsep + os.environ["PATH"],
        "FORBIDDEN_MARKER": str(marker),
    }
    return environment, marker


def run(script: str, args: list[str], environment: dict[str, str]) -> int:
    return subprocess.run(
        ["/bin/bash", str(REPO / script), *args],
        env=environment,
        capture_output=True,
        timeout=10,
        check=False,
    ).returncode


@pytest.mark.parametrize(
    ("script", "args"),
    [
        ("deploy/p7/backup.sh", ["cnf", "crt", ".", "campus_meals"]),
        ("deploy/p7/backup.sh", ["cnf", "crt", ".", "work;DROP DATABASE x"]),
        ("deploy/p7/backup.sh", ["cnf", "crt", ".", "benchmark", "../revision"]),
        ("deploy/p7/bootstrap-replica.sh", ["cnf", "admin", "source", "secret", "all"]),
        ("deploy/p7/ops-backup.sh", ["all"]),
        ("deploy/p7/deploy-replica.sh", ["cnf", "all"]),
        ("deploy/p7/install-backup.sh", ["cnf", "crt", "all"]),
        ("deploy/p7/install-backup.sh", ["cnf", "old-uuid", "crt", "work"]),
    ],
)
def test_invalid_profile_cannot_reach_database_or_remote_commands(
    guarded_commands: tuple[dict[str, str], Path], script: str, args: list[str]
) -> None:
    environment, marker = guarded_commands
    assert run(script, args, environment) != 0
    assert not marker.exists()


def test_backup_installation_stops_before_accounts_when_storage_is_rejected(
    tmp_path: Path,
) -> None:
    calls = tmp_path / "ssh-calls"
    shell_environment = tmp_path / "shell-environment"
    shell_environment.write_text(
        'ssh() { printf "%s\\n" "$*" >> "$SSH_MARKER"; return 31; }\n',
        encoding="utf-8",
    )
    config = tmp_path / "fixture-ssh-config"
    certificate = tmp_path / "fixture-recipient.crt"
    config.write_text("fixture-only\n", encoding="utf-8")
    certificate.write_text("fixture-only\n", encoding="utf-8")
    environment = {
        **os.environ,
        "BASH_ENV": str(shell_environment),
        "SSH_MARKER": str(calls),
    }
    result = subprocess.run(
        [
            "/bin/bash",
            str(REPO / "deploy/p7/install-backup.sh"),
            str(config),
            str(certificate),
            "benchmark",
        ],
        cwd=REPO,
        env=environment,
        capture_output=True,
        timeout=10,
        check=False,
    )
    assert result.returncode == 31
    assert calls.read_text(encoding="utf-8").splitlines() == [
        f"-o BatchMode=yes -F {config} ops-01 sudo python3 - root"
    ]


@pytest.fixture
def ops_backup_fixture(tmp_path: Path) -> tuple[Path, dict[str, str], Path, Path]:
    """Run the real backup controller with private paths and inert command spies."""
    tools = tmp_path / "bin"
    tools.mkdir()
    runtime = tmp_path / "runtime"
    runtime.mkdir()
    data = tmp_path / "data"
    metrics = tmp_path / "metrics"
    metrics.mkdir()
    marker = tmp_path / "docker-calls"
    for name, source in {
        "hostname": "#!/bin/sh\nprintf 'campus-meals-ops-01\\n'\n",
        "docker": (
            "#!/bin/sh\n"
            '[ -z "${DOCKER_HOST+x}${DOCKER_CONTEXT+x}${DOCKER_TLS+x}'
            '${DOCKER_TLS_VERIFY+x}${DOCKER_CERT_PATH+x}" ] || exit 91\n'
            'printf "%s\\n" "$*" >> "$DOCKER_MARKER"\nexit "$DOCKER_EXIT"\n'
        ),
    }.items():
        executable = tools / name
        executable.write_text(source, encoding="utf-8")
        executable.chmod(0o755)
    (runtime / "check-volume.sh").write_text(
        '#!/bin/bash\n[[ "$1" == root ]] || exit 90\nexit "$STORAGE_EXIT"\n',
        encoding="utf-8",
    )
    source = (REPO / "deploy/p7/ops-backup.sh").read_text(encoding="utf-8")
    for original, replacement in {
        "/srv/campus-meals-data": str(data),
        "/opt/campus-meals/p7": str(runtime),
        "/etc/campus-meals/p7": str(tmp_path / "settings"),
        "/var/lib/campus-meals-textfile": str(metrics),
    }.items():
        source = source.replace(original, replacement)
    script = runtime / "ops-backup.sh"
    script.write_text(source, encoding="utf-8")
    environment = {
        **os.environ,
        "PATH": str(tools) + os.pathsep + os.environ["PATH"],
        "DOCKER_MARKER": str(marker),
        "DOCKER_EXIT": "0",
        "STORAGE_EXIT": "0",
        "DOCKER_HOST": "tcp://unrelated.invalid:2376",
        "DOCKER_CONTEXT": "unrelated-project",
        "DOCKER_TLS": "1",
        "DOCKER_TLS_VERIFY": "1",
        "DOCKER_CERT_PATH": "/unrelated-private-settings",
    }
    return script, environment, data, metrics


def test_ops_backup_storage_failure_cannot_create_paths_or_run_dump(
    ops_backup_fixture: tuple[Path, dict[str, str], Path, Path],
) -> None:
    script, environment, data, metrics = ops_backup_fixture
    environment["STORAGE_EXIT"] = "23"
    result = subprocess.run(
        ["/bin/bash", str(script), "work"],
        env=environment,
        capture_output=True,
        timeout=10,
        check=False,
    )
    assert result.returncode == 23
    assert not data.exists()
    assert not Path(environment["DOCKER_MARKER"]).exists()
    assert not list(metrics.iterdir())


@pytest.mark.parametrize("profile", ["work", "benchmark"])
@pytest.mark.parametrize("dump_status", [0, 42])
def test_ops_backup_updates_only_successful_profile_metric(
    ops_backup_fixture: tuple[Path, dict[str, str], Path, Path],
    profile: str,
    dump_status: int,
) -> None:
    script, environment, data, metrics = ops_backup_fixture
    environment["DOCKER_EXIT"] = str(dump_status)
    metric_name = "backup.prom" if profile == "work" else "backup-benchmark.prom"
    other_name = "backup-benchmark.prom" if profile == "work" else "backup.prom"
    prior = "previous-success 123\n"
    (metrics / metric_name).write_text(prior, encoding="utf-8")
    (metrics / other_name).write_text(prior, encoding="utf-8")
    result = subprocess.run(
        ["/bin/bash", str(script), profile],
        env=environment,
        capture_output=True,
        timeout=10,
        check=False,
    )
    assert result.returncode == dump_status
    assert (data.stat().st_mode & 0o777) == 0o700
    assert ((data / "backups").stat().st_mode & 0o777) == 0o700
    calls = Path(environment["DOCKER_MARKER"]).read_text(encoding="utf-8")
    assert calls.startswith("--host=unix:///var/run/docker.sock run ")
    assert calls.endswith(f" /archives {profile}\n")
    assert (metrics / other_name).read_text(encoding="utf-8") == prior
    current = (metrics / metric_name).read_text(encoding="utf-8")
    if dump_status:
        assert current == prior
    else:
        prefix = "campus_meals_" + ("benchmark_" if profile == "benchmark" else "")
        name, stamp = current.split()
        assert name == prefix + "backup_snapshot_started_seconds"
        assert int(stamp) > 123
    assert sorted(path.name for path in metrics.iterdir()) == [
        "backup-benchmark.prom",
        "backup.prom",
    ]


def snapshot(tmp_path: Path, *, profile: str = "work") -> Path:
    directory = tmp_path / "snapshot"
    directory.mkdir()
    database = "campus_meals" if profile == "work" else "campus_meals_bench"
    (directory / "database.cms").write_bytes(b"transport-stub-ciphertext")
    (directory / "interval.txt").write_text(
        "dump_started_utc=20261203T000000Z\ndump_finished_utc=20261203T000001Z\n",
        encoding="utf-8",
    )
    (directory / "metadata.txt").write_text(
        f"format=2\nprofile={profile}\nsource_database={database}\n"
        f"schema_sha256={'a' * 64}\ndataset_revision=unversioned\ntable_count=8\n",
        encoding="utf-8",
    )
    checksums(directory)
    return directory


def checksums(directory: Path) -> None:
    files = ["database.cms", "interval.txt"]
    if (directory / "metadata.txt").exists():
        files.append("metadata.txt")
    (directory / "SHA256SUMS").write_text(
        "".join(
            hashlib.sha256((directory / name).read_bytes()).hexdigest() + f"  {name}\n"
            for name in files
        ),
        encoding="utf-8",
    )


@pytest.mark.parametrize(
    "target", ["campus_meals", "campus_meals_bench", "mysql", "x;DROP x"]
)
def test_restore_never_accepts_a_live_or_arbitrary_schema(
    tmp_path: Path, guarded_commands: tuple[dict[str, str], Path], target: str
) -> None:
    environment, marker = guarded_commands
    directory = snapshot(tmp_path)
    assert (
        run(
            "recovery/restore-isolated.sh",
            ["cnf", str(directory), "crt", "key", target, "work"],
            environment,
        )
        != 0
    )
    assert not marker.exists()


@pytest.mark.parametrize(
    "damage", ["wrong-profile", "bad-checksum", "duplicate-key", "legacy-implicit"]
)
def test_untrusted_archive_is_rejected_before_database_creation(
    tmp_path: Path, guarded_commands: tuple[dict[str, str], Path], damage: str
) -> None:
    environment, marker = guarded_commands
    directory = snapshot(tmp_path)
    profile = "benchmark" if damage == "wrong-profile" else "work"
    if damage == "bad-checksum":
        (directory / "database.cms").write_bytes(b"damaged")
    elif damage == "duplicate-key":
        with (directory / "metadata.txt").open("a", encoding="utf-8") as stream:
            stream.write("profile=benchmark\n")
        checksums(directory)
    elif damage == "legacy-implicit":
        (directory / "metadata.txt").unlink()
        checksums(directory)
    assert (
        run(
            "recovery/restore-isolated.sh",
            ["cnf", str(directory), "crt", "key", "campus_meals_restore_test", profile],
            environment,
        )
        != 0
    )
    assert not marker.exists()


@pytest.mark.parametrize("bypass", ["relabel", "legacy"])
def test_external_metadata_cannot_relabel_the_authenticated_payload(
    tmp_path: Path, guarded_commands: tuple[dict[str, str], Path], bypass: str
) -> None:
    environment, marker = guarded_commands
    directory = snapshot(tmp_path, profile="benchmark")
    payload = tmp_path / "payload.gz"
    payload.write_bytes(
        gzip.compress(
            (
                "-- CAMPUS_BACKUP_PROFILE:work\n"
                "-- CAMPUS_BACKUP_DATABASE:campus_meals\n"
                f"-- CAMPUS_BACKUP_SCHEMA_SHA256:{'a' * 64}\n"
                "-- CAMPUS_BACKUP_REVISION:unversioned\nSELECT 1;\n"
            ).encode()
        )
    )
    environment["FIXTURE_GZIP"] = str(payload)
    profile = "benchmark"
    if bypass == "legacy":
        (directory / "metadata.txt").unlink()
        checksums(directory)
        profile = "legacy-work"
    assert (
        run(
            "recovery/restore-isolated.sh",
            ["cnf", str(directory), "crt", "key", "campus_meals_restore_test", profile],
            environment,
        )
        != 0
    )
    assert not marker.exists()


USAGE = "GRANT USAGE ON *.* TO `fixture`@`localhost` IDENTIFIED BY PASSWORD '*PRIVATE_FIXTURE_HASH'"
WORK_READ = (
    r"GRANT SELECT, SHOW VIEW, TRIGGER ON `campus\_meals`.* TO `fixture`@`localhost`"
)
BENCH_READ = r"GRANT SELECT, SHOW VIEW, TRIGGER ON `campus\_meals\_bench`.* TO `fixture`@`localhost`"
BENCH_DML = r"GRANT SELECT, INSERT, UPDATE, DELETE ON `campus\_meals\_bench`.* TO `fixture`@`localhost`"
SEED_GLOBAL = "GRANT RELOAD, BINLOG MONITOR ON *.* TO `fixture`@`localhost`"


@pytest.mark.parametrize(
    ("kind", "grants", "accepted"),
    [
        ("backup-work", [USAGE, WORK_READ], True),
        ("backup-benchmark", [USAGE, BENCH_READ], True),
        ("app-benchmark", [USAGE, BENCH_DML], True),
        ("seed-work", [SEED_GLOBAL, WORK_READ], True),
        ("seed-aligned", [SEED_GLOBAL, WORK_READ, BENCH_READ], True),
        (
            "replication",
            ["GRANT REPLICATION SLAVE ON *.* TO `fixture`@`localhost`"],
            True,
        ),
        ("backup-work", [USAGE], True),
        ("seed-aligned", [USAGE], True),
        ("backup-work", [], False),
        (
            "backup-work",
            ["GRANT SELECT ON *.* TO `fixture`@`localhost`", WORK_READ],
            False,
        ),
        (
            "backup-work",
            ["GRANT ALL PRIVILEGES ON *.* TO `fixture`@`localhost`"],
            False,
        ),
        ("backup-work", [USAGE, WORK_READ.replace(r"\_", "_")], False),
        ("backup-work", [USAGE, BENCH_READ], False),
        ("backup-benchmark", [USAGE, WORK_READ], False),
        ("backup-benchmark", [USAGE, BENCH_DML], False),
        ("app-benchmark", [USAGE, BENCH_READ], False),
        ("backup-work", [USAGE, WORK_READ + " WITH GRANT OPTION"], False),
        (
            "backup-work",
            [USAGE, "GRANT SELECT ON `other`.`t` TO `fixture`@`localhost`"],
            False,
        ),
        (
            "backup-work",
            [USAGE, "GRANT SELECT (`secret`) ON `other`.`t` TO `fixture`@`localhost`"],
            False,
        ),
        (
            "backup-work",
            [USAGE, "GRANT `administrator` TO `fixture`@`localhost`"],
            False,
        ),
        (
            "backup-work",
            [USAGE, "GRANT PROXY ON ''@'localhost' TO `fixture`@`localhost`"],
            False,
        ),
        ("seed-work", [SEED_GLOBAL, BENCH_READ], False),
        ("replication", [SEED_GLOBAL], False),
        ("seed-aligned", [SEED_GLOBAL.replace("RELOAD", "SUPER")], False),
    ],
)
def test_existing_account_privileges_are_a_strict_allowlist(
    kind: str, grants: list[str], accepted: bool
) -> None:
    result = subprocess.run(
        [
            "/bin/bash",
            "-c",
            'source "$1"; account_grants_safe "$2"',
            "private-grant-check",
            str(REPO / "deploy/p7/account-grants.sh"),
            kind,
        ],
        input="\n".join(grants) + "\n",
        text=True,
        capture_output=True,
        timeout=10,
        check=False,
    )
    assert (result.returncode == 0) is accepted
    assert result.stdout == result.stderr == ""
