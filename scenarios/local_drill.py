"""Rehearse a rolling upstream change and a snapshot-only restore locally.

Uses only randomly named Docker Desktop projects on an internal network. No
production address, source volume, service password or cloud transport is used.
"""

import argparse
import json
import re
import secrets
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from deploy.p8.timing_fixture import GATES, NGINX, SEED, Fixture, docker
from deploy.p8.timing_manifest import APPS, BENCHMARK, Image, require

ROOT = Path(__file__).resolve().parents[1]
RESTORED = "campus_meals_restore_drill"
Record = dict[str, Any]
FIXTURE = Path(__file__).with_name("local_drill_client.py")


def validate_routes(row: Record, count: int) -> None:
    expected = set(APPS if count == 3 else APPS[1:])
    require(count in (2, 3) and set(row) == set(GATES))
    for hits in row.values():
        require(isinstance(hits, dict) and set(hits) == expected)
        require(
            all(type(v) is int and v > 0 for v in hits.values())
            and sum(hits.values()) == 60
        )


def validate_ids(ids: list[int], n: int) -> None:
    require(
        len(ids) == n
        and len(set(ids)) == n
        and all(type(x) is int and x > 0 for x in ids)
    )


def audit(doc: Record) -> None:
    require(doc["scope"] == "internal-docker" and doc["cleanup"] is True)
    require(
        doc["cloud_mutations"] == 0
        and doc["preserved_source"] is True
        and doc["work_unchanged"] is True
    )
    require(doc["primary_replica_match"] is True and doc["violations"] == 0)
    require(doc["source_rows"] == 66 and doc["work_rows"] == 66)
    require(len(doc["routes"]) == 3 and len(doc["transitions"]) == 2)
    for n, hits in zip((3, 2, 3), doc["routes"], strict=True):
        validate_routes(hits, n)
    for watch in doc["transitions"]:
        require(set(watch) == set(GATES) and min(watch.values()) > 1)
    windows = doc["readiness"]
    require(isinstance(windows, list) and len(windows) >= 2)
    for slot, window in enumerate(windows):
        require(set(window) == set(GATES))
        for hits in window.values():
            require(
                set(hits) <= {*APPS, "unready"}
                and all(type(v) is int and v > 0 for v in hits.values())
                and sum(hits.values()) == 12
            )
            if slot >= len(windows) - 2:
                require(set(hits) == set(APPS))
    before, tail, after = (doc[k]["accepted"] for k in ("seed", "after", "recover"))
    validate_ids(before, 10)
    validate_ids(tail, 2)
    validate_ids(after, 10)
    validate_ids(before + tail + after, 22)
    require(sorted(before) == doc["restored_ids"] and sorted(tail) == doc["omitted"])
    require(sorted(before + after) == doc["final_ids"])
    require(doc["db_counts"] == [20, 20, 50, 5, 15])
    require(doc["source_counts"] == [12, 12, 34, 5, 7])
    require(doc["seed"]["collected"] == doc["seed"]["cancelled"] == 5)
    require(
        doc["seed"]["replays"] == 10
        and doc["after"]["cancelled"] == doc["after"]["replays"] == 2
    )
    names = json.loads((ROOT / "app/data/active-corners.json").read_bytes())[
        "active_corners"
    ]
    require(
        len(doc["seed"]["corners"]) == 5 and set(doc["seed"]["corners"]) == set(names)
    )
    require(max(before) < min(tail) and max(tail) < min(after))
    require(doc["recover"]["replays"] == doc["recover"]["cancelled"] == 10)
    times = doc["elapsed_ms"]
    ordered = [
        times[k]
        for k in (
            "snapshot_start",
            "snapshot_finish",
            "impact",
            "both_blocked",
            "restored",
            "replication",
            "reopened",
            "checked",
            "backup_verified",
        )
    ]
    require(
        all(type(v) is int and v > 0 for v in ordered) and ordered == sorted(ordered)
    )
    require(0 < doc["rpo_ms"] == times["impact"] - times["snapshot_start"])
    require(0 < doc["rto_ms"] == times["checked"] - times["impact"])
    require(doc["missing_orders"] == len(tail))
    require(doc["post_backup_verified"] is True and doc["first_digest_matches"] is True)
    require(doc["source_detached"] is True and doc["replica_io_sql"] is True)


class Local(Fixture):
    """Local DB names, roles and image family are fixed by this module."""

    def make_models(self) -> None:
        super().make_models()
        support = self.models["base"]["services"]
        support["client"]["environment"]["STAFF"] = secrets.token_hex(24)
        for role, number in (("rescue", 71), ("standby", 72)):
            command = [f"--server-id={number}", "--binlog-format=ROW"]
            if role == "rescue":
                command.append("--log-bin=drill-bin")
            else:
                command.extend(["--read-only=ON", "--relay-log=restore-relay"])
            support[role] = dict(
                image="mariadb:11.4.8",
                pull_policy="never",
                container_name=self.name(role),
                tmpfs=["/var/lib/mysql", "/tmp"],
                environment=dict(MARIADB_ROOT_PASSWORD=secrets.token_hex(24)),
                command=command,
            )
        self.times: dict[str, int] = {}
        self.origin = time.monotonic_ns()

    def stamp(self, key: str) -> None:
        require(key not in self.times)
        self.times[key] = (time.monotonic_ns() - self.origin) // 1_000_000
        print("local", key, self.times[key], flush=True)

    def client(self, source: str) -> str:
        if source == SEED:
            require(source.count("secrets.token_hex(20)") == 1)
            source = source.replace("secrets.token_hex(20)", "os.environ['STAFF']")
        return super().client(source)

    def exercise(self, kind: str) -> Record:
        require(kind in ("seed", "watch", "sample", "after", "ready", "recover"))
        code = f"import sys\nsys.argv=['local',{kind!r}]\n" + FIXTURE.read_text(
            encoding="utf8"
        )
        data: Record = json.loads(self.client(code))
        if "failure" in data:
            require(re.fullmatch(r"[A-Za-z]{1,48}", data["failure"]) is not None)
            require(
                all(type(n) is int for n in data["lines"]) and type(data["http"]) is int
            )
            raise RuntimeError(
                f"{kind} {data['failure']} status={data['http']} lines={data['lines']}"
            )
        return data

    def shell(self, role: str, script: str) -> str:
        require(self.isolated and role in ("db", "standby", "rescue", "client", *GATES))
        return docker(
            "exec",
            "-i",
            self.name(role),
            "bash" if role not in GATES and role != "client" else "sh",
            "-es",
            data="umask 077\n" + script + "\n",
        ).strip()

    def query(self, role: str, sql: str) -> str:
        require(role in ("db", "rescue", "standby"))
        return docker(
            "exec",
            "-i",
            self.name(role),
            "sh",
            "-ec",
            'export MYSQL_PWD="$MARIADB_ROOT_PASSWORD"; exec mariadb -uroot -NB',
            data=sql + "\n",
        ).strip()

    def active(self, role: str) -> str:
        support = self.models["base"]["services"]
        return str(support[role]["environment"]["MARIADB_ROOT_PASSWORD"])

    def prepare(self) -> None:
        for role in ("rescue", "standby"):
            self.shell(
                role,
                """for i in {1..60}; do
if healthcheck.sh --connect --innodb_initialized >/dev/null 2>&1; then exit 0; fi
sleep 1
done
exit 1""",
            )
        for name in [
            "deploy/p7/backup.sh",
            "recovery/restore-isolated.sh",
            "recovery/verify-ledger.sql",
            "recovery/ledger-digest.sh",
        ]:
            p = ROOT / name
            require(p.resolve() == p and p.is_file())
            dest = "/tmp/" + p.name
            docker(
                "exec",
                "-i",
                self.name("rescue"),
                "sh",
                "-ec",
                "umask 077; cat > " + dest,
                data=p.read_text(encoding="utf8"),
            )
        self.shell(
            "rescue",
            """cd /tmp
mkdir backups
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=local -keyout recipient.key -out recipient.crt >/dev/null 2>&1""",
        )
        for role in ("db", "rescue", "standby"):
            self.shell(
                "rescue",
                f"cat >/tmp/{role}.cnf <<'END'\n[client]\nhost={role}\nuser=root\npassword={self.active(role)}\nEND",
            )

    def reload(self, count: int) -> Record:
        require(count in (2, 3))
        control = (
            NGINX if count == 3 else NGINX.replace(" server app-03:5000 resolve;\n", "")
        )
        require(
            control.count(":5000 resolve;") == count
            and control.count("location / {") == 1
        )
        if count == 3:
            control = control.replace(
                "location / {",
                "location = /__drill_ready { proxy_pass http://apps/readyz; } location / {",
            )
        self.shell("client", "rm -f /tmp/drill-started /tmp/drill-stop")
        with ThreadPoolExecutor(max_workers=1) as pool:
            worker = pool.submit(self.exercise, "watch")
            try:
                self.shell(
                    "client",
                    "for i in $(seq 1 100); do if test -e /tmp/drill-started; then exit 0; fi; sleep .1; done; exit 1",
                )
                for front in GATES:
                    self.shell(
                        front,
                        "cat > /tmp/next.conf <<'DONE'\n"
                        + control
                        + "DONE\n"
                        + """
nginx -t -c /tmp/next.conf
master=$(cat /var/run/nginx.pid)
old=$(cat /proc/$master/task/$master/children)
test -n "$old"
cp /tmp/next.conf /etc/nginx/nginx.conf
nginx -s reload
for i in $(seq 1 100); do
  seen=0
  for pid in $old; do if test -e /proc/$pid; then seen=1; fi; done
  if test "$seen" = 0; then exit 0; fi
  sleep .1
done
exit 1""",
                    )
                require(self.probe(GATES, 200))
            finally:
                self.shell("client", "touch /tmp/drill-stop")
            return worker.result(timeout=12)

    def backup(self, where: str, db: str) -> str:
        require((where, db) in (("db", BENCHMARK), ("rescue", RESTORED)))
        if where == "db":
            token = secrets.token_hex(24)
            self.query(
                where,
                f"CREATE USER 'reader'@'%' IDENTIFIED BY '{token}'; GRANT SELECT,SHOW VIEW,TRIGGER ON {BENCHMARK}.* TO 'reader'@'%';",
            )
            self.shell(
                "rescue",
                f"cat >/tmp/source.cnf <<'END'\n[client]\nhost=db\nuser=reader\npassword={token}\nEND",
            )
            self.stamp("snapshot_start")
            snap = self.shell(
                "rescue",
                "cd /tmp; bash backup.sh /tmp/source.cnf recipient.crt backups benchmark",
            )
            self.stamp("snapshot_finish")
            require(
                re.fullmatch(r"snapshot-[0-9]{8}T[0-9]{6}Z-[A-Za-z0-9]{6}", snap)
                is not None
            )
            self.query(where, "DROP USER 'reader'@'%';")
            return snap
        # This restore-only schema has a different name. Verify a new encrypted
        # dump directly, without relabelling it as an operational P7 backup.
        self.shell(
            "rescue",
            f"""set -o pipefail
cd /tmp
mariadb-dump --defaults-extra-file=rescue.cnf --single-transaction --skip-comments --no-tablespaces {RESTORED} | gzip -c | openssl cms -encrypt -binary -stream -aes-256-gcm -outform DER -recip recipient.crt -out recheck.cms
test -s recheck.cms
openssl cms -decrypt -binary -inform DER -in recheck.cms -recip recipient.crt -inkey recipient.key | gzip -t""",
        )
        return "verified"

    def ledger(self, role: str, db: str) -> str:
        require(
            (role, db)
            in (("db", BENCHMARK), ("rescue", RESTORED), ("standby", RESTORED))
        )
        result = self.shell(
            "rescue", f"cd /tmp; bash ledger-digest.sh /tmp/{role}.cnf {db}"
        )
        require(
            re.fullmatch("ordered_table_rows_sha256=[a-f0-9]{64}", result) is not None
        )
        return result

    def validate(self, role: str, db: str) -> tuple[list[int], list[int]]:
        require(
            (role, db)
            in (("db", BENCHMARK), ("rescue", RESTORED), ("standby", RESTORED))
        )
        use = f"USE {db};\n"
        checks = (ROOT / "recovery/verify-ledger.sql").read_text(encoding="utf8")
        require(self.query(role, use + checks) == "0")
        ids = [
            int(n)
            for n in self.query(
                role, use + "SELECT id FROM orders ORDER BY id;"
            ).split()
        ]
        counts = self.query(
            role,
            use
            + """SELECT
        (SELECT COUNT(*) FROM orders), (SELECT COUNT(*) FROM idempotency_requests),
        (SELECT COUNT(*) FROM order_events), (SELECT COUNT(*) FROM orders WHERE status='PICKED_UP'),
        (SELECT COUNT(*) FROM orders WHERE status='CANCELLED');""",
        )
        return ids, [int(v) for v in counts.split()]

    def restore(self, snap: str) -> None:
        require(self.blocked_and_idle())
        require(
            re.fullmatch(r"snapshot-[0-9]{8}T[0-9]{6}Z-[A-Za-z0-9]{6}", snap)
            is not None
        )
        for role in ("rescue", "standby"):
            result = self.shell(
                "rescue",
                f"cd /tmp; bash restore-isolated.sh /tmp/{role}.cnf backups/benchmark/{snap} recipient.crt recipient.key {RESTORED} benchmark",
            )
            require("Invariant violations: 0." in result)

    def coordinate(self) -> tuple[str, int]:
        coords = self.query("rescue", "SHOW MASTER STATUS;").split()
        require(re.fullmatch(r"drill-bin[.][0-9]+", coords[0]) is not None)
        return coords[0], int(coords[1])

    def follow(self, first_unused: int) -> None:
        require(self.blocked_and_idle())
        # Reserve the IDs already acknowledged after the snapshot.
        secret = secrets.token_hex(24)
        web = self.models[APPS[0]]["services"]["web"]["environment"]
        app_pw = web["DB_PASSWORD"]
        self.query(
            "rescue",
            f"""CREATE USER 'follower'@'%' IDENTIFIED BY '{secret}';
GRANT REPLICATION SLAVE ON *.* TO 'follower'@'%';
CREATE USER 'meals_bench'@'%' IDENTIFIED BY '{app_pw}';
GRANT SELECT,INSERT,UPDATE,DELETE ON {RESTORED}.* TO 'meals_bench'@'%';""",
        )
        name, pos = self.coordinate()
        self.query(
            "standby",
            f"""CHANGE MASTER TO MASTER_HOST='rescue', MASTER_PORT=3306,
MASTER_USER='follower', MASTER_PASSWORD='{secret}', MASTER_LOG_FILE='{name}', MASTER_LOG_POS={pos}, MASTER_CONNECT_RETRY=1;
START SLAVE;""",
        )
        self.query(
            "rescue", f"ALTER TABLE {RESTORED}.orders AUTO_INCREMENT={first_unused};"
        )
        self.sync()

    def sync(self) -> None:
        name, pos = self.coordinate()
        waited = self.query("standby", f"SELECT MASTER_POS_WAIT('{name}',{pos},25);")
        require(waited.isdigit())
        require(self.query("standby", "SELECT @@GLOBAL.read_only;") == "1")
        # --skip-column-names would discard the field names of vertical output.
        status = docker(
            "exec",
            self.name("standby"),
            "sh",
            "-ec",
            'export MYSQL_PWD="$MARIADB_ROOT_PASSWORD"; exec mariadb -uroot --vertical -e "SHOW SLAVE STATUS"',
        )
        fields = {
            k.strip(): v.strip()
            for k, sep, v in (line.partition(":") for line in status.splitlines())
            if sep
        }
        required = {
            "Master_Host": "rescue",
            "Slave_IO_Running": "Yes",
            "Slave_SQL_Running": "Yes",
            "Last_IO_Errno": "0",
            "Last_SQL_Errno": "0",
        }
        mismatches = sorted(k for k, v in required.items() if fields.get(k) != v)
        if mismatches:
            raise RuntimeError(
                "Unexpected replication fields: " + ", ".join(mismatches)
            )
        require(self.ledger("rescue", RESTORED) == self.ledger("standby", RESTORED))

    def rehearse(self) -> Record:
        launch = datetime.now(UTC)
        self.start()
        self.prepare()
        view_count = self.query(
            "standby",
            "SELECT COUNT(*) FROM information_schema.TABLES WHERE TABLE_SCHEMA='information_schema' AND TABLE_NAME='SLAVE_STATUS';",
        )
        print("status_view_count", int(view_count), flush=True)
        work = self.work_digest()
        base_ids = {r: self.current(r)["Id"] for r in (*APPS, *GATES)}
        days = {}
        for key, db in (("source", BENCHMARK), ("work", "campus_meals")):
            days[key] = int(
                self.query(
                    "db",
                    f"SELECT COUNT(*) FROM {db}.daily_inventory WHERE service_date=DATE(UTC_TIMESTAMP()+INTERVAL 9 HOUR);",
                )
            )
            require(days[key] == 66)
        seed = self.exercise("seed")
        self.stamp("orders_placed")
        samples = [self.exercise("sample")]
        changes = []
        for count in (2, 3):
            changes.append(self.reload(count))
            sample = self.exercise("sample")
            validate_routes(sample, count)
            samples.append(sample)
            self.stamp(f"backends_{count}")
        require(all(self.current(r)["Id"] == uid for r, uid in base_ids.items()))
        digest = self.ledger("db", BENCHMARK)
        snap = self.backup("db", BENCHMARK)
        require(self.ledger("db", BENCHMARK) == digest)
        tail = self.exercise("after")
        ids, source_counts = self.validate("db", BENCHMARK)
        require(ids == sorted(seed["accepted"] + tail["accepted"]))
        unchanged = self.ledger("db", BENCHMARK)
        source_id = self.current("db")["Id"]
        require(source_id == self.identity["db"] and self.work_digest() == work)
        self.stamp("impact")
        self.block()
        self.drain()
        docker("network", "disconnect", self.net, source_id)
        try:
            require(
                source_id
                not in json.loads(docker("network", "inspect", self.net))[0][
                    "Containers"
                ]
            )
            self.stamp("both_blocked")
            self.restore(snap)
            restored, counts = self.validate("rescue", RESTORED)
            require(
                counts == [10, 10, 30, 5, 5] and restored == sorted(seed["accepted"])
            )
            require(
                self.ledger("rescue", RESTORED)
                == digest
                == self.ledger("standby", RESTORED)
            )
            self.stamp("restored")
            self.follow(max(ids) + 1)
            self.stamp("replication")
            for role in APPS:
                cfg = self.models[role]
                cfg["services"]["web"]["environment"].update(
                    DB_HOST="rescue", DB_NAME=RESTORED
                )
                self.apply(role, cfg)
                self.ready(role)
            require(self.blocked_and_idle())
            windows = self.exercise("ready")["windows"]
            self.resume()
            self.stamp("reopened")
            after = self.exercise("recover")
            self.sync()
            final, db_counts = self.validate("rescue", RESTORED)
            require(self.validate("standby", RESTORED) == (final, db_counts))
            require(final == sorted(restored + after["accepted"]))
            require(db_counts == [20, 20, 50, 5, 15])
            self.stamp("checked")
            require(self.backup("rescue", RESTORED) == "verified")
            self.stamp("backup_verified")
        finally:
            docker("network", "connect", "--alias", "db", self.net, source_id)
        require(
            self.work_digest() == work and self.ledger("db", BENCHMARK) == unchanged
        )
        return dict(
            scope="internal-docker",
            cloud_mutations=0,
            version=self.old.version,
            utc_start=launch.isoformat(),
            utc_end=datetime.now(UTC).isoformat(),
            elapsed_ms=self.times,
            source_rows=days["source"],
            work_rows=days["work"],
            seed=seed,
            routes=samples,
            transitions=changes,
            readiness=windows,
            after=tail,
            recover=after,
            restored_ids=restored,
            omitted=sorted(set(ids) - set(restored)),
            final_ids=final,
            db_counts=db_counts,
            source_counts=source_counts,
            violations=0,
            missing_orders=len(set(ids) - set(restored)),
            rpo_ms=self.times["impact"] - self.times["snapshot_start"],
            rto_ms=self.times["checked"] - self.times["impact"],
            work_unchanged=True,
            preserved_source=True,
            primary_replica_match=True,
            post_backup_verified=True,
            first_digest_matches=True,
            source_detached=True,
            replica_io_sql=True,
        )


def main() -> None:
    from deploy.p4.release_manifest import source_manifest

    parser = argparse.ArgumentParser()
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--output", type=Path)
    action.add_argument("--verify", type=Path)
    args = parser.parse_args()
    if args.verify is not None:
        require(__debug__)
        saved = json.loads(args.verify.read_bytes())
        audit(saved)
        require(saved["version"] == source_manifest(ROOT)["version"])
        print(
            "Verified local order ledger, route counts, RPO and RTO",
            saved["rpo_ms"],
            saved["rto_ms"],
        )
        return
    target = args.output.resolve()
    require(
        __debug__
        and (ROOT / ".local").resolve() == ROOT / ".local"
        and target.parent == ROOT / ".local"
        and re.fullmatch(r"rehearsal-[a-z0-9-]{1,40}", target.name) is not None
    )
    require(not target.exists())
    version = source_manifest(ROOT)["version"]
    image_id = docker(
        "image", "inspect", "--format", "{{.Id}}", "campus-meals-p9-review:" + version
    ).strip()
    image = Image(version, image_id)
    target.mkdir(mode=0o700)
    case = Local(target, image, image)
    try:
        observed = case.rehearse()
    finally:
        case.cleanup()
    observed["cleanup"] = True
    audit(observed)
    with (target / "result.json").open("x", encoding="utf8", newline="\n") as out:
        json.dump(observed, out, ensure_ascii=False, indent=2, allow_nan=False)
        out.write("\n")
    print("isolated_rotation_recovery=PASS")


if __name__ == "__main__":
    main()
