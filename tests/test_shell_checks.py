"""A later shell syntax error must stop a gate before it performs any work."""

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
GATES = (
    "check-ab.sh",
    "check-abc.sh",
    "check-abcd.sh",
    "check-abcde.sh",
    "check-remote-local.sh",
)
SOURCE_GROUPS = (
    "scripts",
    "deploy/p4",
    "deploy/p5",
    "deploy/p6",
    "deploy/p7",
    "deploy/p7/vip",
    "deploy/p8",
    "recovery",
    "terraform/templates",
)
pytestmark = pytest.mark.skipif(
    sys.platform == "win32", reason="Linux shell contracts run in the checks image."
)


@pytest.fixture
def shell_tree(tmp_path: Path) -> tuple[Path, dict[str, str], Path]:
    """The real gates parse copies; every possible downstream action is a stub."""
    root = tmp_path / "source copy with spaces"
    marker = tmp_path / "action-started"
    stub = '#!/bin/bash\nprintf "action\\n" >> "$ACTION_MARKER"\nexit 0\n'
    for group in SOURCE_GROUPS:
        folder = root / group
        folder.mkdir(parents=True, exist_ok=True)
        sources = list((REPO / group).glob("*.sh"))
        assert sources, f"Missing public shell sources for {group}"
        for source in sources:
            (folder / source.name).write_text(stub, encoding="utf-8")
    for name in (*GATES, "check-shell.sh"):
        shutil.copyfile(REPO / "scripts" / name, root / "scripts" / name)
    environment = {**os.environ, "ACTION_MARKER": str(marker)}
    return root, environment, marker


def run(
    root: Path, environment: dict[str, str], script: str, *args: str
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["/bin/bash", str(root / "scripts" / script), *args],
        cwd=root.parent,
        env=environment,
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )


def test_later_syntax_error_is_rejected_without_execution(
    shell_tree: tuple[Path, dict[str, str], Path],
) -> None:
    root, environment, marker = shell_tree
    first = root / "first valid.sh"
    second = root / "second invalid.sh"
    first.write_text('printf "executed\\n" >> "$ACTION_MARKER"\n', encoding="utf-8")
    second.write_text("if true; then\n", encoding="utf-8")
    # Bash treats the second name as an argument, reproducing the original gap.
    legacy = subprocess.run(
        ["/bin/bash", "-n", str(first), str(second)],
        capture_output=True,
        timeout=5,
        check=False,
    )
    assert legacy.returncode == 0
    result = run(root, environment, "check-shell.sh", str(first), str(second))
    assert result.returncode != 0
    assert "second invalid.sh" in result.stderr
    assert "shell_syntax=PASS" not in result.stdout
    assert not marker.exists()


def test_successful_parse_does_not_run_shell_bodies(
    shell_tree: tuple[Path, dict[str, str], Path],
) -> None:
    root, environment, marker = shell_tree
    result = run(root, environment, "check-shell.sh")
    assert result.returncode == 0, result.stderr
    assert "shell_syntax=PASS" in result.stdout
    assert not marker.exists()


def test_missing_later_file_is_not_silently_skipped(
    shell_tree: tuple[Path, dict[str, str], Path],
) -> None:
    root, environment, marker = shell_tree
    result = run(
        root,
        environment,
        "check-shell.sh",
        "scripts/local.sh",
        "scripts/missing.sh",
    )
    assert result.returncode == 2
    assert "missing or unreadable" in result.stderr
    assert not marker.exists()


def test_missing_source_group_fails_even_with_inherited_nullglob(
    shell_tree: tuple[Path, dict[str, str], Path],
) -> None:
    root, environment, marker = shell_tree
    for source in (root / "terraform/templates").glob("*.sh"):
        source.unlink()
    environment["BASHOPTS"] = "nullglob"
    result = run(root, environment, "check-shell.sh")
    assert result.returncode == 2
    assert "terraform/templates/*.sh" in result.stderr
    assert not marker.exists()


def test_inherited_globignore_cannot_hide_a_broken_source(
    shell_tree: tuple[Path, dict[str, str], Path],
) -> None:
    root, environment, marker = shell_tree
    (root / "deploy/p4/release.sh").write_text("if true; then\n", encoding="utf-8")
    environment["GLOBIGNORE"] = "*release.sh"
    result = run(root, environment, "check-shell.sh")
    assert result.returncode != 0
    assert "release.sh" in result.stderr
    assert not marker.exists()


@pytest.mark.parametrize("gate", GATES)
def test_every_gate_stops_before_actions_on_later_source_error(
    shell_tree: tuple[Path, dict[str, str], Path], gate: str
) -> None:
    root, environment, marker = shell_tree
    (root / "deploy/p4/release.sh").write_text("if true; then\n", encoding="utf-8")
    result = run(root, environment, gate)
    assert result.returncode != 0
    assert "release.sh" in result.stderr
    assert not marker.exists()


@pytest.mark.parametrize("group", SOURCE_GROUPS)
def test_all_public_source_groups_are_checked_before_actions(
    shell_tree: tuple[Path, dict[str, str], Path], group: str
) -> None:
    root, environment, marker = shell_tree
    bad = root / group / "zz-invalid.sh"
    bad.write_text("if true; then\n", encoding="utf-8")
    result = run(root, environment, "check-abcde.sh")
    assert result.returncode != 0
    assert "zz-invalid.sh" in result.stderr
    assert not marker.exists()
