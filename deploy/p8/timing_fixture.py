"""Disposable Docker Desktop rehearsal. No SSH, bind mounts or published ports."""

import argparse
import hashlib
import json
import os
import secrets
import subprocess
import time
from pathlib import Path
from typing import Any
from uuid import uuid4

from app.order_timing import Schedule
from deploy.p8.timing_guest import State, compose
from deploy.p8.timing_manifest import (
    APPS,
    BENCHMARK,
    Approval,
    Image,
    Mode,
    Pin,
    Plan,
    digest,
    require,
)
from deploy.p8.timing_transition import Controller
from scenarios.timing_report import aggregate

Model = dict[str, Any]
GATES = ("front1", "front2")
TEMPLATE = Path(__file__).with_name("timing_override.yaml")
NGINX = """events {}
http {
 access_log off;
 resolver 127.0.0.11 valid=1s ipv6=off;
 upstream apps {
 zone nodes 64k;
 server edge-app-01:5000 resolve;
 server edge-app-02:5000 resolve;
 server app-03:5000 resolve;
 }
 server { listen 80;
 location / { if (-f /tmp/closed) { return 503; } proxy_pass http://apps; }
 }
}
"""
SEED = """
import os,secrets
from app import create_app
from app.db import now_kst
from app.seed import seed
for name in ('campus_meals','campus_meals_bench'):
    with create_app({'DB_NAME':name}).app_context():
        seed(now_kst().date(),os.environ['STUDENT'],secrets.token_hex(20))
"""
CLIENT = """
import json,os,secrets,urllib.request as u
from pathlib import Path
os.umask(0o077)
store=Path('/tmp/session')
def request(host,path,status=200,body=None,headers=None):
    payload=None if body is None else json.dumps(body).encode()
    req=u.Request('http://'+host+'/api/'+path,data=payload,headers={'Content-Type':'application/json',**(headers or {})})
    with u.urlopen(req,timeout=4) as response:
        assert response.status==status
        return json.load(response),response.headers.get('Set-Cookie','').split(';')[0]
if not store.exists():
    login,cookie=request('front1','session',body={'username':'student','password':os.environ['STUDENT']})
    stock,_=request('front2','inventory')
    row=next(x for x in stock['inventory'] if x['is_available'] and x['price_won']>0 and x['remaining']>0)
    session={'headers':{'X-CSRF-Token':login['csrf_token'],'Cookie':cookie},'inventory':row['id'],'orders':[]}
else:
    session=json.loads(store.read_text())
headers=session['headers']
for idx in session['orders']:
    assert request('front2','orders/'+str(idx),headers=headers)[0]['order']['id']==idx
if create:
    for role in ('app-03','edge-app-02','edge-app-01'):
        token={**headers,'Idempotency-Key':secrets.token_hex(22)}
        body={'inventory_id':session['inventory'],'quantity':1}
        first=request(role+':5000','orders',201,body,token)[0]['order']['id']
        again=request('front1','orders',200,body,token)[0]['order']['id']
        assert first==again and first not in session['orders']
        session['orders'].append(first)
    store.write_text(json.dumps(session))
print(len(session['orders']))
"""

LEDGER = """SELECT
(SELECT COUNT(*) FROM orders),
(SELECT COUNT(*) FROM idempotency_requests),
(SELECT COUNT(*) FROM order_events),
(SELECT SUM(supply-remaining) FROM daily_inventory),
(SELECT COUNT(*) FROM orders o
JOIN idempotency_requests i ON i.order_id=o.id AND i.inventory_id=o.inventory_id AND i.quantity=o.quantity
JOIN order_events e ON e.order_id=o.id AND e.status='PLACED'),
(SELECT COUNT(*) FROM daily_inventory d WHERE supply-remaining <>
(SELECT COALESCE(SUM(quantity),0) FROM orders WHERE inventory_id=d.id)),
(SELECT COUNT(*) FROM sessions);"""


def docker(*args: str, data: str = "", timeout: int = 60) -> str:
    env = {
        k: v for k, v in os.environ.items() if not k.startswith(("COMPOSE_", "DOCKER_"))
    }
    env["COMPOSE_DISABLE_ENV_FILE"] = "1"
    p = subprocess.run(
        ["docker", "--context", "desktop-linux", *args],
        input=data.encode(),
        capture_output=True,
        env=env,
        timeout=timeout,
    )
    if p.returncode:
        raise RuntimeError(f"Isolated Docker {args[0]} failed ({p.returncode})")
    return (p.stdout + p.stderr if args[0] == "logs" else p.stdout).decode()


def pause_until(deadline: int) -> None:
    time.sleep(max(0, deadline - time.time()))


class Fixture:
    def __init__(self, path: Path, old: Image, new: Image):
        self.lock_path = path / "transition.lock"
        self.old, self.new = old, new
        old.verify()
        new.verify()
        self.prefix = "cm-timing-" + uuid4().hex[:16]
        self.net = self.prefix + "-net"
        self.ids = {r: str(uuid4()) for r in APPS}
        self.models: dict[str, Model] = {}
        self.plan: Plan
        self.sequence: list[list[str]] = []
        self.posts = 0
        self.isolated = False
        self.closed = False
        self.identity: dict[str, str] = {}
        self.make_models()

    def make_models(self) -> None:
        pwd = secrets.token_hex(24)
        db = dict(
            DB_HOST="db", DB_USER="meals_bench", DB_PASSWORD=pwd, DB_NAME=BENCHMARK
        )
        support: Model = {
            "db": dict(
                image="mariadb:11.4.8",
                environment=dict(
                    MARIADB_DATABASE=BENCHMARK,
                    MARIADB_USER="meals_bench",
                    MARIADB_PASSWORD=pwd,
                    MARIADB_ROOT_PASSWORD=secrets.token_hex(24),
                ),
                tmpfs=["/var/lib/mysql"],
            ),
            "client": dict(
                image=self.old.image_id,
                environment=dict(**db, STUDENT=secrets.token_hex(24)),
                command=["python", "-c", "import time;time.sleep(1800)"],
                tmpfs=["/tmp"],
            ),
        }
        for gate in GATES:
            support[gate] = dict(
                image="nginx:1.28-alpine",
                command=[
                    "sh",
                    "-ec",
                    "for node in app-03 edge-app-02 edge-app-01; do until wget -q -O /dev/null http://$$node:5000/readyz; do sleep 1; done; done; "
                    "cat >/etc/nginx/nginx.conf <<'EOF'\n"
                    + NGINX
                    + "EOF\nexec nginx -g 'daemon off;'",
                ],
            )
        for role in APPS:
            cache = "cache-" + role
            support[cache] = dict(image="redis:7.4.7-alpine", tmpfs=["/data"])
            env = dict(
                **db,
                APP_VERSION=self.old.version,
                APP_NODE=role,
                REDIS_URL="redis://" + cache + ":6379/0",
                SESSION_COOKIE_SECURE="0",
            )
            web = dict(
                container_name=self.name(role),
                image=self.old.image_id,
                pull_policy="never",
                networks={"default": {"aliases": [role]}},
                environment=env,
                read_only=True,
                tmpfs=["/tmp"],
                cap_drop=["ALL"],
                security_opt=["no-new-privileges:true"],
            )
            self.models[role] = dict(
                services={"web": web},
                networks={"default": dict(external=True, name=self.net)},
            )
        for role, service in support.items():
            service.update(container_name=self.name(role), pull_policy="never")
        self.models["base"] = dict(
            services=support, networks={"default": dict(name=self.net, internal=True)}
        )

    def name(self, role: str) -> str:
        return self.prefix + "-" + role

    def apply(self, role: str, model: Model, *, remove: bool = False) -> None:
        require(role in self.models)
        args = (
            ["down", "--volumes"]
            if remove
            else ["up", "-d", "--no-build", "--pull", "never"]
        )
        if role != "base" and not remove:
            args += ["--no-deps", "--force-recreate", "web"]
        docker(
            "compose", "-p", self.name(role), "-f", "-", *args, data=json.dumps(model)
        )

    def current(self, role: str) -> Model:
        details: Model = json.loads(docker("inspect", self.name(role)))[0]
        expected = self.name(role if role in APPS else "base")
        require(details["Config"]["Labels"]["com.docker.compose.project"] == expected)
        require(
            set(details["NetworkSettings"]["Networks"]) == {self.net}
            and not details["HostConfig"]["PortBindings"]
        )
        require(details["State"]["Running"] is True)
        return details

    def client(self, source: str) -> str:
        return docker("exec", "-i", self.name("client"), "python", "-", data=source)

    def sql(self, source: str) -> str:
        return docker(
            "exec",
            "-i",
            self.name("db"),
            "sh",
            "-ec",
            'export MYSQL_PWD="$MARIADB_ROOT_PASSWORD"; exec mariadb -uroot -BN campus_meals_bench',
            data=source,
        )

    def snapshot(self, name: str) -> str:
        require(name in (BENCHMARK, "campus_meals"))
        data = docker(
            "exec",
            self.name("db"),
            "sh",
            "-ec",
            'export MYSQL_PWD="$MARIADB_ROOT_PASSWORD"; exec mariadb-dump -uroot --no-create-info --skip-comments --skip-extended-insert --order-by-primary --single-transaction --skip-lock-tables '
            + name,
        )
        require("INSERT INTO" in data)
        return hashlib.sha256(data.encode()).hexdigest()

    def work_digest(self) -> str:
        return self.snapshot("campus_meals")

    def benchmark_digest(self) -> str:
        return self.snapshot(BENCHMARK)

    def counts(self) -> tuple[int, int]:
        return (self.posts * 2 + 30, self.posts)

    def probe(self, hosts: tuple[str, ...], code: int, *, attempts: int = 1) -> bool:
        source = (
            f"hosts={hosts!r}\nexpected={code}\nattempts={attempts}\n"
            + """
import time,urllib.request,urllib.error
for _ in range(attempts):
    codes=[]
    for host in hosts:
        try:
            with urllib.request.urlopen('http://'+host+'/readyz',timeout=2) as r: codes.append(r.status)
        except urllib.error.HTTPError as exc: codes.append(exc.code)
        except OSError: codes.append(0)
    if codes==[expected]*len(hosts):
        print('ready')
        break
    time.sleep(0.3)
"""
        )
        return self.client(source).strip() == "ready"

    def block(self) -> None:
        for r in GATES:
            docker("exec", self.name(r), "touch", "/tmp/closed")
        self.closed = True

    def drain(self) -> None:
        # One synchronous client, no parallel jobs or external network clients.
        require(self.closed and self.probe(GATES, 503))

    def blocked_and_idle(self) -> bool:
        return self.isolated and self.closed and self.probe(GATES, 503)

    def resume(self) -> None:
        require(self.blocked_and_idle())
        for r in GATES:
            docker("exec", self.name(r), "rm", "-f", "/tmp/closed")
        self.closed = False
        require(self.probe(GATES, 200, attempts=25))

    def images_present(self, role: str, images: tuple[Image, ...]) -> bool:
        require(role in APPS and all(x in (self.old, self.new) for x in images))
        return docker(
            "image", "inspect", "--format", "{{.Id}}", *(x.image_id for x in images)
        ).splitlines() == [x.image_id for x in images]

    def inspect(self, role: str) -> State:
        require(role in APPS)
        details = self.current(role)
        config = details["Config"]
        env = dict(line.split("=", 1) for line in config["Env"])
        timing = {k: env.pop(k) for k in list(env) if k.startswith("ORDER_TIMING")}
        version = env.pop("APP_VERSION")
        settings = digest(
            [
                env,
                config["Cmd"],
                config["Entrypoint"],
                config["User"],
                details["Mounts"],
                details["HostConfig"]["ReadonlyRootfs"],
            ]
        )
        return State(
            self.ids[role],
            env["APP_NODE"],
            env["DB_NAME"],
            Image(version, details["Image"]),
            settings,
            timing,
            self.probe((role + ":5000",), 200),
        )

    def ready(self, role: str) -> None:
        require(role in APPS and self.probe((role + ":5000",), 200, attempts=40))

    def replace_web(self, role: str, mode: Mode) -> None:
        require(role in APPS and self.blocked_and_idle())
        before = self.current(role)["Id"]
        self.apply(role, compose(self.plan, role, mode, self.models[role], TEMPLATE))
        require(self.current(role)["Id"] != before)
        self.sequence.append([role, mode])

    def orders(self, create: bool) -> None:
        if create:
            self.posts += 3
        count = int(self.client(f"create={create}\n" + CLIENT))
        require(count == self.posts)
        require(list(map(int, self.sql(LEDGER).split())) == [count] * 5 + [0, 1])

    def reports(self) -> list[str]:
        marker = "campus_order_timing "
        return [
            line.split(marker, 1)[1]
            for r in APPS
            for line in docker("logs", self.name(r)).splitlines()
            if marker in line
        ]

    def start(self) -> None:
        require(self.images_present(APPS[0], (self.old, self.new)))
        self.apply("base", self.models["base"])
        network = json.loads(docker("network", "inspect", self.net))[0]
        require(
            network["Internal"] is True
            and network["Labels"]["com.docker.compose.project"] == self.name("base")
        )
        self.isolated = True
        for _ in range(60):
            try:
                docker(
                    "exec",
                    self.name("db"),
                    "healthcheck.sh",
                    "--connect",
                    "--innodb_initialized",
                )
                break
            except RuntimeError:
                time.sleep(1)
        else:
            raise RuntimeError("Fixture database was unavailable")
        self.sql(
            "CREATE DATABASE campus_meals; GRANT ALL ON campus_meals.* TO 'meals_bench'@'%';"
        )
        self.client(SEED)
        self.sql("REVOKE ALL PRIVILEGES ON campus_meals.* FROM 'meals_bench'@'%';")
        for role in APPS:
            self.apply(role, self.models[role])
            self.ready(role)
        require(self.probe(GATES, 200, attempts=20))
        self.identity = {
            r: self.current(r)["Id"] for r in self.models["base"]["services"]
        }

    def run(self) -> Model:
        self.start()
        pins = tuple(Pin(r, self.ids[r], self.inspect(r).settings) for r in APPS)
        now = int(time.time())
        start = (now + 160) // 60 * 60
        self.plan = Plan(
            "p9-" + uuid4().hex[:16],
            self.old,
            self.new,
            pins,
            tuple(str(uuid4()) for _ in range(6)),
            self.work_digest(),
            now,
            start,
            1,
            start + 600,
            100,
            6,
        )
        plan = self.plan
        active = Approval(plan.fingerprint(), True)
        print("fixture_ready", flush=True)
        Controller(self, plan, active).transition("off")
        self.orders(True)
        require(not self.reports())
        off = self.benchmark_digest()
        print("off_ledger_verified", flush=True)
        Controller(self, plan, active).transition("on")
        require(self.benchmark_digest() == off and time.time() < start)
        pause_until(start + 1)
        self.orders(True)
        on = self.benchmark_digest()
        print("on_ledger_verified", flush=True)
        pause_until(start + 65)
        lines = self.reports()
        result = aggregate(
            lines, Schedule(plan.run, plan.candidate.version, start, 1), self.posts - 3
        )
        require(result["outcomes"]["replayed"] == 3 and result["workers"] == 6)
        if result["schema"] == "order_timing_summary_v3":
            require(result["created_connections"] == {"opened": 3, "reused": 3})
        Controller(self, plan, active).transition("original")
        require(
            self.sequence
            == [[r, m] for m in ("off", "on") for r in APPS]
            + [[r, "original"] for r in reversed(APPS)]
        )
        self.orders(False)
        require(
            self.benchmark_digest() == on and self.work_digest() == plan.work_digest
        )
        require(self.identity == {r: self.current(r)["Id"] for r in self.identity})
        require(not self.reports() and not self.closed)
        return dict(
            status="PASS",
            sequence=self.sequence,
            unchanged_support=len(self.identity),
            original=self.old.version,
            candidate=self.new.version,
            off_records=0,
            on_records=len(lines),
            created_connections=result.get("created_connections"),
            on_workers=result["workers"],
            stages=len(result["created"]),
            sql_calls=sum(result["sql_calls"].values()),
            on_created=result["outcomes"]["created"],
            on_replays=result["outcomes"]["replayed"],
            total_created=self.posts,
            total_replays=self.posts,
            orders=self.posts,
            events=self.posts,
            idempotency=self.posts,
            stock_used=self.posts,
            inventory_mismatches=0,
            session_reused=True,
            work_tables_unchanged=True,
            benchmark_preserved_across_each_change=True,
            restored=True,
        )

    def cleanup(self) -> None:
        errors = []
        for role, base in self.models.items():
            try:
                self.apply(role, base, remove=True)
            except Exception:
                errors.append(role)
        require(not errors)
        for category in ("container", "network", "volume"):
            require(
                not docker(
                    category,
                    "ls",
                    "-aq" if category == "container" else "-q",
                    "--filter",
                    "name=" + self.prefix,
                ).strip()
            )


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--versions", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    private = (Path(__file__).resolve().parents[2] / ".local").resolve()
    require(
        args.output.resolve().is_relative_to(private)
        and args.versions.resolve().is_relative_to(private)
    )
    v = json.loads(args.versions.read_text(encoding="utf8"))
    args.output.mkdir()
    fixture = Fixture(
        args.output,
        Image(v["current"], v["rollback_image"]),
        Image(v["candidate"], v["candidate_image"]),
    )
    try:
        report = fixture.run()
    finally:
        fixture.cleanup()
    report["removed"] = True
    with (args.output / "result.json").open("x", encoding="utf8") as stream:
        json.dump(report, stream, indent=2)
    print("isolated_timing_roundtrip=PASS")


if __name__ == "__main__":
    main()
