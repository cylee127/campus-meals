import json
import subprocess
import sys
from pathlib import Path
from uuid import uuid4


def test_profile_changes_keep_base_nodes_and_credentials(tmp_path: Path) -> None:
    roles = ["edge-app-01", "edge-app-02", "db-primary", "db-replica", "ops-01"]
    inventory = {
        role: {
            "name": f"campus-meals-{role}",
            "id": str(uuid4()),
            "private_ip": f"10.2.3.{i}",
        }
        for i, role in enumerate([*roles, "app-03", "loadgen-01"], start=10)
    }
    script = Path(__file__).with_name("prepare.py").resolve()

    def generate(selected: list[str]) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(script), "p4-0123456789abcdef"],
            cwd=tmp_path,
            input=json.dumps({role: inventory[role] for role in selected}),
            text=True,
            capture_output=True,
            check=False,
        )

    assert generate(roles).returncode == 0
    target = tmp_path / ".local/p4"
    runtime = (target / "runtime-db").read_bytes()
    assert not (target / "app-03.env").exists()
    assert generate([*roles, "app-03", "loadgen-01"]).returncode == 0
    assert "ROLE=app-03" in (target / "app-03.env").read_text()
    assert not (target / "loadgen-01.env").exists()
    assert generate(roles).returncode == 0
    assert not (target / "app-03.env").exists()
    assert (target / "runtime-db").read_bytes() == runtime
    inventory["db-primary"]["name"] = "unrelated-db-primary"
    assert generate(roles).returncode != 0
