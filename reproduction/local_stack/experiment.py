"""Exercise the real service and restore only into a clean second Terraform generation."""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import sys
import time
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING or __package__:
    from reproduction.local_stack.lifecycle import (
        HOME,
        Lab,
        Record,
        digest,
        docker,
        invoke,
        read,
        safe,
        save,
        utc,
    )
else:
    from lifecycle import (
        HOME,
        Lab,
        Record,
        digest,
        docker,
        invoke,
        read,
        safe,
        save,
        utc,
    )

DBS = ("campus_meals", "campus_meals_bench")


def probe(lab: Lab, phase: str, *args: str) -> Record:
    identifier = lab.inspect("probe")["Id"]
    output = docker(
        "exec",
        "-i",
        identifier,
        "python",
        "-B",
        "-",
        phase,
        *args,
        data=(HOME / "guest.py").read_bytes(),
    )
    return dict(json.loads(output))


def sql(lab: Lab, role: str, query: bytes) -> bytes:
    assert role in ("writer", "follower")
    identifier = lab.inspect(role)["Id"]
    return docker(
        "exec",
        "-i",
        identifier,
        "mariadb",
        "--defaults-extra-file=/run/db/options",
        "-NB",
        data=query,
    )


def ready(lab: Lab) -> None:
    lab.verify(True)
    for role in ("writer", "follower"):
        for _ in range(50):
            try:
                tables = sql(
                    lab,
                    role,
                    b"SELECT COUNT(*) FROM information_schema.tables WHERE table_schema IN ('campus_meals','campus_meals_bench');",
                )
            except RuntimeError:
                time.sleep(1)
                continue
            assert int(tables) == 0
            break
        else:
            raise TimeoutError("fresh database unavailable")


def mac(folder: Path, blob: bytes) -> bytes:
    return hmac.new((folder / "integrity").read_bytes(), blob, hashlib.sha256).digest()


def decrypt(lab: Lab, blob: bytes) -> bytes:
    keys = lab.d / "keys"
    if not hmac.compare_digest(
        mac(keys, blob), (lab.d / "archive" / "tag").read_bytes()
    ):
        raise ValueError("modified archive")
    return invoke(
        "openssl",
        "cms",
        "-decrypt",
        "-binary",
        "-inform",
        "DER",
        "-recip",
        str(keys / "public.crt"),
        "-inkey",
        str(keys / "private.key"),
        data=blob,
    )


def backup(lab: Lab) -> Record:
    keys, archive = lab.d / "keys", lab.d / "archive"
    keys.mkdir(mode=0o700)
    archive.mkdir(mode=0o700)
    (keys / "integrity").write_bytes(secrets.token_bytes(32))
    invoke(
        "openssl",
        "req",
        "-x509",
        "-newkey",
        "rsa:3072",
        "-nodes",
        "-days",
        "2",
        "-subj",
        "/CN=LocalRehearsal",
        "-keyout",
        str(keys / "private.key"),
        "-out",
        str(keys / "public.crt"),
    )
    writer = lab.inspect("writer")["Id"]
    before = probe(lab, "compare")
    start = time.monotonic()
    dump = docker(
        "exec",
        writer,
        "mariadb-dump",
        "--defaults-extra-file=/run/db/options",
        "--default-character-set=utf8mb4",
        "--single-transaction",
        "--hex-blob",
        "--skip-lock-tables",
        "--databases",
        *DBS,
    )
    assert dump.count(b"CREATE TABLE ") == 16 and all(
        b"USE " + bytes([96]) + name.encode() + bytes([96]) in dump for name in DBS
    )
    blob = invoke(
        "openssl",
        "cms",
        "-encrypt",
        "-binary",
        "-aes-256-cbc",
        "-outform",
        "DER",
        str(keys / "public.crt"),
        data=dump,
    )
    (archive / "tag").write_bytes(mac(keys, blob))
    (archive / "snapshot.cms").write_bytes(blob)
    assert decrypt(lab, (archive / "snapshot.cms").read_bytes()) == dump
    try:
        decrypt(lab, blob[:-1] + bytes([blob[-1] ^ 1]))
    except ValueError:
        pass
    else:
        raise RuntimeError("invalid archive accepted")
    assert before == probe(lab, "compare")
    return dict(
        sha256=digest(blob),
        bytes=len(blob),
        checked_plaintext=True,
        tamper_blocked=True,
        unchanged=True,
        backup_s=round(time.monotonic() - start, 3),
        ledger=before,
        utc=utc(),
    )


def restore(lab: Lab) -> Record:
    assert (lab.d / "1-delete-done.json").exists()
    prior = read(lab.d / "1-verified.json")
    blob = (lab.d / "archive/snapshot.cms").read_bytes()
    assert digest(blob) == prior["archive"]["sha256"]
    start = time.monotonic()
    dump = decrypt(lab, blob)
    for role in ("writer", "follower"):
        assert (
            int(
                sql(
                    lab,
                    role,
                    b"SELECT COUNT(*) FROM information_schema.tables WHERE table_schema IN ('campus_meals','campus_meals_bench');",
                )
            )
            == 0
        )
    for role in ("writer", "follower"):
        sql(lab, role, dump)
    restored = probe(lab, "connect")
    assert restored == prior["archive"]["ledger"] == prior["workflow"]["ledger"]
    completed = time.monotonic()
    result = probe(lab, "second")
    assert result["ledger"][DBS[1]] == restored[DBS[1]]
    return dict(
        restore_into_two_s=round(completed - start, 3),
        restore_through_workflow_s=round(time.monotonic() - start, 3),
        verified_tables=16,
        restored=restored,
        workflow=result,
        utc=utc(),
    )


def main() -> None:
    if not __debug__:
        raise RuntimeError("checks must be enabled")
    lab = Lab(sys.argv[1])
    phase = sys.argv[2]
    lab.check()
    if phase == "first":
        ready(lab)
        save(lab.d / "seed.json", probe(lab, "seed"))
        save(lab.d / "first.json", probe(lab, "first"))
        phase = "archive"
    if phase == "archive":
        lab.verify(True)
        assert (lab.d / "1-create-done.json").is_file()
        flow = read(lab.d / "first.json")
        assert flow["ledger"] == probe(lab, "compare")
        proof = backup(lab)
        assert flow["ledger"] == proof["ledger"]
        save(lab.d / "1-verified.json", dict(workflow=flow, archive=proof, utc=utc()))
        print(
            "first generation verified; 2 databases, 16 tables, encrypted backup and tamper check"
        )
    elif phase == "second":
        ready(lab)
        proof = restore(lab)
        save(lab.d / "2-restore.json", proof)
        print(
            "second generation verified",
            proof["restore_into_two_s"],
            "s",
            proof["workflow"]["states"],
        )
    else:
        raise ValueError("expected first, archive or second")


if __name__ == "__main__":
    safe(main)
