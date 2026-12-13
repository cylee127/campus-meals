"""Only a new public source copy may enter the offline mock verification path."""

import importlib.util
import json
from pathlib import Path
from types import ModuleType

import pytest


@pytest.fixture
def helper() -> ModuleType:
    path = Path(__file__).resolve().parents[1] / "scripts/prepare-infra-check.py"
    spec = importlib.util.spec_from_file_location("infra_check_preparation", path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def source(tmp_path: Path, helper: ModuleType) -> Path:
    root = tmp_path / "repo/terraform"
    for name in helper.SOURCE_FILES:
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("", encoding="utf-8")
    (root / "versions.tf").write_text(
        'terraform { backend "local" {} }\nprovider "cloudstack" {}\n'
        'resource "cloudstack_network" "project" {}\n'
    )
    (root / "tests/p3.tftest.hcl").write_text(
        'mock_provider "cloudstack" { override_during = plan }\n'
        'variables { api_key = "mock-api-key" secret_key = "mock-secret-key" }\n'
        'run "normal" { command = plan }\n'
    )
    (root.parent / ".local/p3-tools/mirror").mkdir(parents=True)
    return root


def prepare(helper: ModuleType, source: Path) -> dict[str, object]:
    result: dict[str, object] = helper.prepare(
        source,
        source.parent / ".local/check",
        source.parent / ".local/p3-tools/mirror",
    )
    return result


def test_does_not_read_or_copy_real_inputs(
    source: Path, helper: ModuleType, monkeypatch: pytest.MonkeyPatch
) -> None:
    forbidden = {
        source / "terraform.tfvars",
        source / ".state/campus-meals-p3.tfstate",
        source / "saved.tfplan",
        source / ".local/access.tfvars.json",
    }
    for path in forbidden:
        path.parent.mkdir(exist_ok=True)
        path.write_text("private-value-must-not-be-read")
    read = Path.read_bytes

    def guarded(path: Path) -> bytes:
        assert path not in forbidden
        return read(path)

    monkeypatch.setattr(Path, "read_bytes", guarded)
    result = prepare(helper, source)
    assert result["real_inputs_copied"] == 0
    copied = source.parent / ".local/check/source"
    assert {
        path.relative_to(copied).as_posix()
        for path in copied.rglob("*")
        if path.is_file()
    } == set(helper.SOURCE_FILES)
    verified = helper.verify(source, source.parent / ".local/check")
    assert verified["original_and_copy_unchanged"]


@pytest.mark.parametrize(
    "change",
    [
        'provider "cloudstack" {}',
        "providers = {cloudstack = cloudstack.real}",
        'module { source = "../live" }',
        'run "danger" { command = apply }',
    ],
)
def test_refuses_real_provider_or_apply_before_creating_copy(
    source: Path, helper: ModuleType, change: str
) -> None:
    test = source / "tests/p3.tftest.hcl"
    test.write_text(test.read_text() + change)
    with pytest.raises(ValueError):
        prepare(helper, source)
    assert not (source.parent / ".local/check").exists()


@pytest.mark.parametrize(
    "change",
    [
        'provider "external" {}',
        'data "external" "run" {}',
        'provisioner "local-exec" {}',
        'module "live" { source = "../existing" }',
        'provider "cloudstack" { alias = "live" }',
    ],
)
def test_refuses_new_execution_scopes(
    source: Path, helper: ModuleType, change: str
) -> None:
    config = source / "versions.tf"
    config.write_text(config.read_text() + change)
    with pytest.raises(ValueError):
        prepare(helper, source)
    assert not (source.parent / ".local/check").exists()


def test_missing_mock_and_extra_test_are_rejected(
    source: Path, helper: ModuleType
) -> None:
    test = source / "tests/p3.tftest.hcl"
    original = test.read_text()
    test.write_text(
        original.replace('mock_provider "cloudstack"', 'mock_provider "other"')
    )
    with pytest.raises(ValueError):
        prepare(helper, source)
    test.write_text(original)
    (source / "tests/another.tftest.hcl").write_text('run "live" { command = plan }')
    with pytest.raises(ValueError):
        prepare(helper, source)


def test_preserves_existing_output_and_checks_source_drift(
    source: Path, helper: ModuleType
) -> None:
    prepare(helper, source)
    manifest = source.parent / ".local/check/source-manifest.json"
    before = manifest.read_bytes()
    with pytest.raises(ValueError):
        prepare(helper, source)
    assert manifest.read_bytes() == before
    (source / "network.tf").write_text("# changed source")
    with pytest.raises(ValueError):
        helper.verify(source, source.parent / ".local/check")


def test_rejects_output_outside_project_private_directory(
    source: Path, helper: ModuleType
) -> None:
    with pytest.raises(ValueError):
        helper.prepare(
            source,
            source.parent / "public-check",
            source.parent / ".local/p3-tools/mirror",
        )
    assert not (source.parent / "public-check").exists()


def test_manifest_contains_hashes_and_only_synthetic_identity(
    source: Path, helper: ModuleType
) -> None:
    result = prepare(helper, source)
    assert result["mock_runs"] == ["normal"]
    assert result["endpoint_override"] == "http://127.0.0.1:9/client/api"
    assert "private-value" not in json.dumps(result)


def test_extra_source_after_preparation_is_rejected(
    source: Path, helper: ModuleType
) -> None:
    prepare(helper, source)
    (source / "extra.tf").write_text("# introduced after preparation")
    with pytest.raises(ValueError):
        helper.verify(source, source.parent / ".local/check")


@pytest.mark.parametrize(
    "summary", ["Success! 0 passed, 0 failed.", "Success! 1 passed, 1 failed.", ""]
)
def test_success_exit_with_missing_or_failing_mock_runs_is_rejected(
    source: Path, helper: ModuleType, summary: str
) -> None:
    prepare(helper, source)
    output = source.parent / ".local/check"
    names = [
        "terraform-version",
        "tflint-version",
        "fmt",
        "init",
        "validate",
        "tflint",
        "mock-tests",
        "source-nat-tests",
    ]
    (output / "step-exits.tsv").write_text("".join(name + "\t0\n" for name in names))
    (output / "terraform-version.log").write_text('{"terraform_version":"1.13.5"}')
    (output / "tflint-version.log").write_text("TFLint version 0.59.1\n")
    (output / "mock-tests.log").write_text(summary)
    with pytest.raises(ValueError):
        helper.verify_results(output)
    (output / "mock-tests.log").write_text("Success! 1 passed, 0 failed.")
    (output / "source-nat-tests.log").write_text("Ran 4 tests in 0.001s\n\nOK\n")
    assert helper.verify_results(output)["mock_tests_passed"] == 1
