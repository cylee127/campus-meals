"""Compare two local images only, on a disposable internal Docker network.

No cloud variables, host networking, published ports, or operator credentials.
The load client runs inside the isolated project. Its results are not cloud SLOs.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import time
from pathlib import Path
from typing import Any

from deploy.p8.timing_fixture import NGINX, SEED, Fixture, docker
from deploy.p8.timing_manifest import APPS, Image, require

ROOT = Path(__file__).resolve().parents[1]
CASES = {
    "smoke": (10, 1, 1),
    "reference": (100, 2, 10),
    "after-1": (100, 2, 10),
    "after-2": (100, 2, 10),
    "after-3": (100, 2, 30),
    **{f"peak-{rate}": (rate, 2, 5) for rate in (10, 25, 50, 100)},
    **{f"confirm-{rate}": (rate, 2, 10) for rate in (10, 25, 50, 100)},
}
FILES = (
    "__init__.py",
    "load.py",
    "http_deadline.py",
    "endpoint.py",
    "formal.py",
    "seed_benchmark.py",
)


def save(file: Path, value: Any) -> None:
    with file.open("x", encoding="utf8", newline="\n") as f:
        json.dump(value, f, allow_nan=False, sort_keys=True, indent=2)
        f.write("\n")


def highest(results: dict[int, dict[str, Any]]) -> int | None:
    require(set(results) == {10, 25, 50, 100})
    good = [
        rate
        for rate, run in results.items()
        if run.get("verified") is True
        and run.get("rate") == rate
        and run.get("case") == f"peak-{rate}"
        and run.get("ledger_match") is True
        and run.get("inventory_mismatches") == 0
        and run.get("work_rows_unchanged") is True
        and run.get("minutes") == 5
        and run.get("environment") == "local-internal"
        and all(
            run[phase]["valid_offered_load"] is True
            for phase in ("warmup", "measurement")
        )
        and run["measurement"]["latency_error_targets_met"] is True
    ]
    return max(good, default=None)


def settings(case: str, folder: Path) -> tuple[int, int, int]:
    if case not in CASES:
        raise ValueError("Unknown local comparison condition")
    rate, warm, minutes = CASES[case]
    if case.startswith("confirm-"):
        peak = {
            rate: json.loads((folder / f"peak-{rate}" / "result.json").read_bytes())
            for rate in (10, 25, 50, 100)
        }
        require(highest(peak) == rate)
    return rate, warm, minutes


# Only these fixed client sources run inside the ephemeral client container.
CLIENT = """
from pathlib import Path
import json, os, socket, sys, ssl
sys.path.insert(0,'/tmp/local')
from app.db import transaction,now_kst
from scenarios import load,formal
def sql_count():
    with transaction() as c:
        c.execute("SHOW SESSION STATUS LIKE 'Connections'")
        return int(c.fetchone()['Value'])
def save(path,data):
    with Path(path).open('x') as out:
        json.dump(data,out,allow_nan=False)
addr=socket.gethostbyname('front1')
assert addr==expected and os.environ['DB_NAME']=='campus_meals_bench'
target=load.Target(443,ssl.create_default_context(cafile='/tmp/root.crt'),addr)
d=now_kst().date().isoformat()
assert d==day
status,data,_=target.request('GET','/api/inventory')
assert status==200
stock=formal.select_stock(data,d,100000)
students=[load.login(target,'load-%04d'%i,os.environ['STUDENT']) for i in range(rate*10)]
save('/tmp/login.json',{'students':len(students)})
out={}
for phase,duration in [('warmup',warm),('measurement',minutes)]:
    assert day==now_kst().date().isoformat()
    n=sql_count()
    folder=Path('/tmp')/phase
    folder.mkdir()
    summary=load.measure(target,students,stock,duration,rate,731,folder)
    summary['db_connect_delta']=sql_count()-n
    out[phase]=summary
    save(folder/'summary.json',summary)
    if not summary['valid_offered_load']:
        break
save('/tmp/closed.json',out)
"""


def runner_files() -> str:
    sources = {
        name: (ROOT / "scenarios" / name).read_text(encoding="utf8") for name in FILES
    }
    selection = (ROOT / "app/data/active-corners.json").read_text(encoding="utf8")
    return f"""
import sys,os
from pathlib import Path
p=Path('/tmp/local')
(p/'scenarios').mkdir(parents=True)
(p/'app/data').mkdir(parents=True)
(p/'app/data/active-corners.json').write_text({selection!r})
for name,data in {sources!r}.items():
    (p/'scenarios'/name).write_text(data)
sys.path.insert(0,str(p))
from scenarios.seed_benchmark import prepare
prepare(os.environ['STUDENT'])
"""


def root_path(folder: Path) -> Path:
    allowed = ROOT / ".local"
    require(
        allowed.is_dir() and not allowed.is_symlink() and allowed.resolve() == allowed
    )
    output = folder.resolve()
    require(output.is_relative_to(allowed) and output != allowed)
    return output


def tls_pair(f: Fixture) -> None:
    # Disposable leaf, valid only on this network. No file on the PC.
    docker(
        "exec",
        f.name("client"),
        "openssl",
        "req",
        "-x509",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-subj",
        "/CN=campus-meals.test",
        "-addext",
        "subjectAltName=DNS:campus-meals.test",
        "-keyout",
        "/tmp/tls.key",
        "-out",
        "/tmp/root.crt",
        "-days",
        "1",
    )
    for name in ("tls.key", "root.crt"):
        docker(
            "exec",
            "-i",
            f.name("front1"),
            "sh",
            "-ec",
            "umask 077; cat >/tmp/" + name,
            data=docker("exec", f.name("client"), "cat", "/tmp/" + name),
        )
    docker("exec", f.name("front1"), "touch", "/tmp/ready")


def prepare(f: Fixture, image: Image) -> str:
    require(f.images_present(APPS[0], (f.old, f.new)))
    services = f.models["base"]["services"]
    services["client"].update(
        image=f.new.image_id, command=["python", "-c", "import time;time.sleep(3600)"]
    )
    front = services["front1"]
    conf = NGINX.replace(
        "listen 80;",
        "listen 443 ssl; ssl_certificate /tmp/root.crt; ssl_certificate_key /tmp/tls.key;",
    )
    front["tmpfs"] = ["/tmp"]
    front["command"] = [
        "sh",
        "-ec",
        "while [ ! -f /tmp/ready ]; do sleep 1; done; cat >/etc/nginx/nginx.conf <<'EOF'\n"
        + conf
        + "EOF\nexec nginx -g 'daemon off;'",
    ]
    f.apply("base", f.models["base"])
    network = json.loads(docker("network", "inspect", f.net))[0]
    require(
        network["Internal"] is True
        and network["Labels"]["com.docker.compose.project"] == f.name("base")
    )
    for role in services:
        f.current(role)
    f.isolated = True
    for _ in range(60):
        try:
            docker(
                "exec",
                f.name("db"),
                "healthcheck.sh",
                "--connect",
                "--innodb_initialized",
            )
            break
        except RuntimeError:
            time.sleep(1)
    else:
        raise RuntimeError("Fixture database startup failed")
    f.sql(
        "CREATE DATABASE campus_meals; GRANT ALL ON campus_meals.* TO 'meals_bench'@'%';"
    )
    f.client(SEED.replace("('campus_meals','campus_meals_bench')", "('campus_meals',)"))
    f.sql("REVOKE ALL PRIVILEGES ON campus_meals.* FROM 'meals_bench'@'%';")
    f.client(runner_files())
    for role in APPS:
        web = f.models[role]["services"]["web"]
        web["image"] = image.image_id
        web["environment"]["APP_VERSION"] = image.version
        web["environment"]["SESSION_COOKIE_SECURE"] = "1"
        f.apply(role, f.models[role])
        require(f.current(role)["Image"] == image.image_id)
    tls_pair(f)
    require(f.probe(("front2",), 200, attempts=30))
    address = str(
        f.current("front1")["NetworkSettings"]["Networks"][f.net]["IPAddress"]
    )
    members = json.loads(docker("network", "inspect", f.net))[0]["Containers"]
    require(
        {v["Name"] for v in members.values()} == {f.name(x) for x in (*APPS, *services)}
    )
    return address


def ledger(f: Fixture) -> list[int]:
    q = """SELECT (SELECT COUNT(*) FROM orders),(SELECT COUNT(*) FROM idempotency_requests),
     (SELECT COUNT(*) FROM order_events),(SELECT COUNT(*) FROM sessions),
     (SELECT COUNT(*) FROM daily_inventory i LEFT JOIN
         (SELECT inventory_id,SUM(quantity) sold FROM orders WHERE status<>'CANCELLED' GROUP BY inventory_id) o
         ON o.inventory_id=i.id WHERE i.remaining<0 OR i.supply<>i.remaining+COALESCE(o.sold,0)),
     (SELECT COUNT(*) FROM orders o JOIN idempotency_requests k ON k.order_id=o.id
       AND k.inventory_id=o.inventory_id AND k.user_id=o.user_id AND k.quantity=o.quantity
       JOIN order_events e ON e.order_id=o.id AND e.status='PLACED' WHERE o.status='PLACED');"""
    return [int(x) for x in f.sql(q).split()]


def collect(
    f: Fixture, path: Path, rate: int, seconds: int, phase: str, summary: dict[str, Any]
) -> set[int]:
    from scenarios import formal, load

    require(phase in ("warmup", "measurement"))
    content = docker(
        "exec", f.name("client"), "cat", "/tmp/" + phase + "/samples.jsonl", timeout=100
    )
    base = path / phase
    base.mkdir()
    with (base / "samples.jsonl").open("xb") as out:
        out.write(content.encode())
    save(base / "summary.json", summary)
    if not summary["valid_offered_load"]:
        raise ValueError("Invalid load. The failed samples have been preserved.")
    rows = [json.loads(line) for line in content.splitlines()]
    require(len(rows) == rate * seconds)
    order_ids = set()
    schedule = [
        load.actions(rate * 10, 731 + minute) for minute in range(seconds // 60)
    ]
    seen = set()
    for row in rows:
        idx = row["request_index"]
        require(type(idx) is int and 0 <= idx < seconds * rate and idx not in seen)
        seen.add(idx)
        minute, slot = divmod(idx, 60 * rate)
        user, verb = schedule[minute][slot]
        formal._validate_growth_row(row, user, verb, idx / rate, rate)
        if verb == "order" and row["ok"]:
            require(type(row["order_id"]) is int and row["order_id"] not in order_ids)
            order_ids.add(row["order_id"])
    recalc = load.summarize(rows, 10 * rate, seconds // 60, rate)
    require(all(summary[k] == v for k, v in json.loads(json.dumps(recalc)).items()))
    summary["samples_sha256"] = hashlib.sha256(content.encode()).hexdigest()
    summary["accepted"] = len(order_ids)
    return order_ids


def compare(case: str, folder: Path, old: Image, new: Image) -> None:
    from datetime import datetime, timedelta

    from scenarios.formal import KST

    rate, warm, minutes = settings(case, folder)
    if case.startswith("confirm-"):
        for rung in (10, 25, 50, 100):
            base = folder / f"peak-{rung}"
            run = json.loads((base / "result.json").read_bytes())
            require(run["version"] == new.version and run["verified"] is True)
            for phase in ("warmup", "measurement"):
                samples = (base / phase / "samples.jsonl").read_bytes()
                require(
                    hashlib.sha256(samples).hexdigest() == run[phase]["samples_sha256"]
                )
    now = datetime.now(KST)
    require((now + timedelta(minutes=warm + minutes + 7)).date() == now.date())
    path = folder / case
    path.mkdir()
    image = old if case == "reference" else new
    f = Fixture(path, old, new)
    result: dict[str, Any] = dict(
        environment="local-internal",
        case=case,
        rate=rate,
        users=rate * 10,
        minutes=minutes,
        version=image.version,
        started=now.isoformat(),
        verified=False,
    )
    save(path / "intent.json", result)
    try:
        addr = prepare(f, image)
        before = f.work_digest()
        require(ledger(f) == [100000, 100000, 400000, 0, 0, 0])
        print("local_ready", case, "three apps, TLS, 100000 orders", flush=True)
        data = (
            f"rate={rate};warm={warm};minutes={minutes};day={str(now.date())!r};expected={addr!r}\n"
            + CLIENT
        )
        docker(
            "exec",
            "-i",
            f.name("client"),
            "python",
            "-",
            data=data,
            timeout=(warm + minutes) * 60 + 360,
        )
        summaries = json.loads(
            docker("exec", f.name("client"), "cat", "/tmp/closed.json")
        )
        ids: set[int] = set()
        for phase, length in (("warmup", warm), ("measurement", minutes)):
            info = summaries[phase]
            valid_ids = collect(f, path, rate, length * 60, phase, info)
            require(not (ids & valid_ids))
            ids.update(valid_ids)
            result[phase] = info
        committed = {
            int(n) for n in f.sql("SELECT id FROM orders WHERE status='PLACED'").split()
        }
        count = len(ids)
        state = ledger(f)
        require(
            ids == committed
            and state
            == [100000 + count, 100000 + count, 400000 + count, 10 * rate, 0, count]
        )
        require(f.work_digest() == before)
        result.update(
            ledger_match=True,
            committed=count,
            inventory_mismatches=0,
            work_rows_unchanged=True,
            verified=True,
        )
    finally:
        f.cleanup()
        save(
            path / "closed.json",
            {"removed": True, "finished": datetime.now(KST).isoformat()},
        )
    save(path / "result.json", result)
    print("verified", case, result["measurement"]["successful_p95_ms"], count)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--case", required=True, choices=sorted(CASES))
    parser.add_argument("--versions", required=True, type=Path)
    parser.add_argument("--folder", required=True, type=Path)
    args = parser.parse_args()
    versions = json.loads(root_path(args.versions).read_bytes())
    require(versions.get("remote_enabled") is False)
    old = Image(versions["current"], versions["rollback_image"])
    new = Image(versions["candidate"], versions["candidate_image"])
    old.verify()
    new.verify()
    require(old.image_id != new.image_id and old.version != new.version)
    folder = root_path(args.folder)
    folder.mkdir(parents=True, exist_ok=True)
    compare(args.case, folder, old, new)


if __name__ == "__main__":
    main()
