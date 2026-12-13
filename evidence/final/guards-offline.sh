#!/usr/bin/env bash
# Only the archived tests are exercised. No live role is authorized by this script.
set -euo pipefail
[[ "$#" == 0 ]]
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")/../.."
mounts=()
for suite in day-prep w3-install s1-live
do
    folder="evidence/${suite}-20261211/tools"
    [[ -d "$folder" && ! -L "$folder" ]]
    dir=$(cygpath -am "$folder")
    mounts+=(--mount "type=bind,source=$dir,target=/inspect/$folder,readonly")
done
docker --context desktop-linux run --rm --pull=never --network none --read-only \
  --tmpfs /tmp:rw,nosuid,nodev,mode=0700,size=192m --tmpfs /run:rw,nosuid,nodev,mode=0700,size=16m \
  --tmpfs /etc/campus-meals:rw,nosuid,nodev,mode=0700,size=1m \
  --cap-drop ALL --cap-add CHOWN --cap-add FOWNER --cap-add DAC_OVERRIDE --security-opt=no-new-privileges \
  "${mounts[@]}" -w /srv -i \
  campus-meals-v22-checks:local python -B - <<'HARNESS'
import json, pathlib, shutil, sys
import pytest

base = pathlib.Path("/inspect")
assert pathlib.Path.cwd() == pathlib.Path("/srv") and not pathlib.Path(".local").exists()
sys.path.insert(0, "/srv/tests")
from test_remote_core import inventory_document

scratch = pathlib.Path("/tmp/verification")
work = scratch / "offline" / "s1"
work.mkdir(parents=True)
for name in ("s1-live", "day-prep", "w3-install"):
    src = base / "evidence" / (name + "-20261211") / "tools"
    to = work / "tools" if name == "s1-live" else scratch / name
    shutil.copytree(src, to)
for f in (work / "tools").glob("*.py"):
    if not f.name.startswith("test_"):
        shutil.copyfile(f, work / f.name)
(work / "inventory.json").write_text(json.dumps(inventory_document()))
binding = dict(base_run="offline", expires_epoch=0, service_date="2000-01-01", baseline={})
(work / "binding.json").write_text(json.dumps(binding))
import datetime as clock
from types import SimpleNamespace


class TestDay(clock.datetime):
    @classmethod
    def now(cls, tz=None):
        return cls(2026, 12, 11, 8, tzinfo=clock.timezone.utc).astimezone(tz)


class IsolatedDate:
    calls = 0
    rejected = False

    @pytest.fixture(autouse=True)
    def clock_only_in_scope_unit_tests(self, request, monkeypatch):
        if request.module.__name__ != "test_s1_guards":
            return
        if request.node.originalname not in {
            "test_current_scope_is_valid",
            "test_request_rejects_wrong_scope_or_expiry",
        }:
            return
        suite = request.module
        if not self.calls:
            # Verify the real date is rejected first. No host clock or credentials.
            day = clock.datetime.now(clock.timezone(clock.timedelta(hours=9))).date()
            assert day > clock.date(2026, 12, 11)
            with pytest.raises(AssertionError):
                suite.guest.validate_request(suite.request())
            self.rejected = True
        self.calls += 1
        test_date = SimpleNamespace(datetime=TestDay, timezone=clock.timezone, timedelta=clock.timedelta)
        monkeypatch.setattr(suite, "dt", test_date)
        monkeypatch.setattr(suite.guest, "dt", test_date)


plugin = IsolatedDate()
code = pytest.main(["-q", "--tb=short", "-p", "no:cacheprovider", str(scratch)], plugins=[plugin])
assert plugin.calls == 7 and plugin.rejected
print("CURRENT_DAY_REJECTED; HISTORICAL_CLOCK_IN_7_ISOLATED_UNIT_TESTS")
sys.exit(code)
HARNESS
