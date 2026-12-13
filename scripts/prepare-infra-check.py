"""Prepare an allowlisted, credential-free source copy for mock-only checks."""

import argparse
import hashlib
import json
import re
from pathlib import Path
from typing import Any

ROOT_FILES = (
    "access.tf",
    "access-variables.tf",
    "credentials.tf",
    "instances.tf",
    "network.tf",
    "ntp.tf",
    "outputs.tf",
    "profiles.tf",
    "variables.tf",
    "versions.tf",
    ".terraform.lock.hcl",
    "terraform.tfvars.example",
    "p3.tfvars.json.example",
)
SOURCE_FILES = ROOT_FILES + (
    "templates/mount-ops-data.sh",
    "tests/p3.tftest.hcl",
    "scripts/verify_source_nat.py",
    "scripts/test_verify_source_nat.py",
    "scripts/project_ssh_config.py",
)


def direct_path(path: Path) -> Path:
    for item in (path, *path.parents):
        if item.is_symlink() or item.is_junction():
            raise ValueError("Check paths cannot traverse links or junctions.")
    return path.resolve()


def hash_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def reviewed_mock_sources(contents: dict[str, bytes]) -> list[str]:
    """Conservatively reject extensions beyond the reviewed local mock suite.

    This is a scope check, not a general HCL parser or an untrusted-code sandbox.
    Terraform still parses and validates the copied configuration itself.
    """
    definitions = "\n".join(
        data.decode("utf-8") for name, data in contents.items() if name.endswith(".tf")
    )
    test = contents["tests/p3.tftest.hcl"].decode("utf-8")
    if re.findall(r'\bmock_provider\s+"([^"]+)"\s*\{', test) != ["cloudstack"]:
        raise ValueError("Exactly the reviewed CloudStack mock provider is required.")
    if re.search(r'\bprovider\s+"', test):
        raise ValueError("Test-local real provider configurations are not allowed.")
    for source in (definitions, test):
        if re.search(r"\b(alias|providers)\s*=", source) or re.search(
            r'\b(module|provisioner|import|removed|cloud)\s*(?:"|\{)', source
        ):
            raise ValueError(
                "Review new provider mappings, modules or side effects first."
            )
    if re.findall(r'\bprovider\s+"([^"]+)"\s*\{', definitions) != ["cloudstack"]:
        raise ValueError(
            "Only the reviewed CloudStack provider configuration is allowed."
        )
    if re.findall(r'\bbackend\s+"([^"]+)"', definitions) != ["local"]:
        raise ValueError("Only the reviewed local backend declaration is allowed.")
    kinds = re.findall(r'\b(?:resource|data)\s+"([^"]+)"', definitions)
    if not kinds or any(not kind.startswith("cloudstack_") for kind in kinds):
        raise ValueError(
            "Every external data/resource type must use the mocked provider."
        )
    names = re.findall(r'\brun\s+"([^"]+)"\s*\{', test)
    commands = re.findall(r"\bcommand\s*=\s*(\w+)", test)
    if not names or len(names) != len(set(names)) or commands != ["plan"] * len(names):
        raise ValueError("Each reviewed mock run must explicitly use command = plan.")
    overrides = re.findall(r"\boverride_during\s*=\s*(\w+)", test)
    if not overrides or any(value != "plan" for value in overrides):
        raise ValueError("Mock overrides must take effect during the synthetic plan.")
    for key, expected in (
        ("api_key", "mock-api-key"),
        ("secret_key", "mock-secret-key"),
    ):
        if not re.search(rf'\b{key}\s*=\s*"{expected}"', test):
            raise ValueError("The mock suite must declare its synthetic credentials.")
    return names


def prepare(source: Path, destination: Path, mirror: Path) -> dict[str, Any]:
    source = direct_path(source)
    destination = direct_path(destination)
    mirror = direct_path(mirror)
    permitted = direct_path(source.parent / ".local")
    if not destination.is_relative_to(permitted) or destination == permitted:
        raise ValueError(
            "Use a new check directory below this project's .local folder."
        )
    if destination.exists():
        raise ValueError("Preserve previous check results; choose a new directory.")
    actual_tf = {path.name for path in source.glob("*.tf")}
    if actual_tf != {name for name in ROOT_FILES if name.endswith(".tf")}:
        raise ValueError("Terraform root source files changed; review the allowlist.")
    if {path.name for path in (source / "tests").glob("*.tftest.hcl")} != {
        "p3.tftest.hcl"
    }:
        raise ValueError("Review any added Terraform test file before execution.")
    contents: dict[str, bytes] = {}
    for name in SOURCE_FILES:
        path = direct_path(source / name)
        if not path.is_relative_to(source) or not path.is_file():
            raise ValueError("A required public source file is missing or redirected.")
        contents[name] = path.read_bytes()
    runs = reviewed_mock_sources(contents)
    if not mirror.is_dir():
        raise ValueError("A local provider mirror is required; no registry fallback.")
    destination.mkdir(parents=True, exist_ok=False)
    copied = destination / "source"
    for name, data in contents.items():
        target = copied / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
    mirror_text = json.dumps(mirror.as_posix(), ensure_ascii=False)
    (destination / "offline.tfrc").write_text(
        "disable_checkpoint = true\nprovider_installation {\n"
        "  filesystem_mirror {\n"
        f"    path = {mirror_text}\n"
        '    include = ["registry.terraform.io/cloudstack/cloudstack"]\n'
        "  }\n}\n",
        encoding="utf-8",
        newline="\n",
    )
    (destination / "tflint.hcl").write_text("", encoding="utf-8")
    result: dict[str, Any] = {
        "source_files": {name: hash_bytes(data) for name, data in contents.items()},
        "mock_runs": runs,
        "real_inputs_copied": 0,
        "real_cloud_plan_commands": 0,
        "provider": "mock cloudstack",
        "endpoint_override": "http://127.0.0.1:9/client/api",
    }
    (destination / "source-manifest.json").write_text(
        json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    return result


def verify(source: Path, destination: Path) -> dict[str, Any]:
    source = direct_path(source)
    destination = direct_path(destination)
    result: dict[str, Any] = json.loads(
        (destination / "source-manifest.json").read_text(encoding="utf-8")
    )
    for base in (source, destination / "source"):
        if {path.name for path in base.glob("*.tf")} != {
            name for name in ROOT_FILES if name.endswith(".tf")
        } or {path.name for path in (base / "tests").glob("*.tftest.hcl")} != {
            "p3.tftest.hcl"
        }:
            raise ValueError("The checked source set changed during validation.")
    for name, expected in result["source_files"].items():
        for base in (source, destination / "source"):
            if hash_bytes(direct_path(base / name).read_bytes()) != expected:
                raise ValueError("A checked source file changed during validation.")
    forbidden = [
        path
        for path in (destination / "source").rglob("*")
        if path.is_file()
        and (
            path.name.endswith((".tfvars", ".tfvars.json", ".tfstate", ".tfplan"))
            or path.name.startswith("terraform.tfstate")
        )
    ]
    if forbidden:
        raise ValueError("A real-input or state file appeared in the check copy.")
    return {
        "source_hash_matches": len(result["source_files"]),
        "original_and_copy_unchanged": True,
        "real_input_or_state_files": 0,
        "mock_runs": len(result["mock_runs"]),
    }


def verify_results(destination: Path) -> dict[str, Any]:
    destination = direct_path(destination)
    manifest = json.loads(
        (destination / "source-manifest.json").read_text(encoding="utf-8")
    )
    expected = [
        "terraform-version",
        "tflint-version",
        "fmt",
        "init",
        "validate",
        "tflint",
        "mock-tests",
        "source-nat-tests",
    ]
    steps = [
        line.split("\t")
        for line in (destination / "step-exits.tsv").read_text().splitlines()
    ]
    if steps != [[name, "0"] for name in expected]:
        raise ValueError(
            "Every required check must actually finish with exit code zero."
        )
    version = json.loads((destination / "terraform-version.log").read_text())
    if version["terraform_version"] != "1.13.5" or not (
        destination / "tflint-version.log"
    ).read_text().startswith("TFLint version 0.59.1\n"):
        raise ValueError("Use the reviewed Terraform and TFLint versions.")
    test = (destination / "mock-tests.log").read_text()
    summary = re.search(r"Success! (\d+) passed, (\d+) failed\.", test)
    count = len(manifest["mock_runs"])
    if summary is None or tuple(map(int, summary.groups())) != (count, 0) or count == 0:
        raise ValueError(
            "All expected mock runs must execute; zero selected tests is not a pass."
        )
    nat = (destination / "source-nat-tests.log").read_text()
    if re.search(r"Ran 4 tests in", nat) is None or not nat.rstrip().endswith("OK"):
        raise ValueError("The four synthetic Source NAT tests must execute.")
    return {
        "steps": dict(steps),
        "mock_tests_passed": count,
        "source_nat_tests_passed": 4,
        "real_cloud_plan_commands": 0,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--mirror", type=Path)
    parser.add_argument("--verify", action="store_true")
    parser.add_argument("--verify-results", action="store_true")
    args = parser.parse_args()
    if args.verify_results:
        result = verify_results(args.output)
    elif args.verify:
        result = verify(args.source, args.output)
    else:
        if args.mirror is None:
            parser.error("--mirror is required for preparation")
        result = prepare(args.source, args.output, args.mirror)
    print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
