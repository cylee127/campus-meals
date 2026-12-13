"""Immutable scope for a three-node benchmark-only diagnostic release."""

import hashlib
import json
import re
from dataclasses import asdict, dataclass
from typing import Literal
from uuid import UUID

APPS = ("app-03", "edge-app-02", "edge-app-01")
Mode = Literal["original", "off", "on"]
STEPS = ("off", "on", "original")
BENCHMARK = "campus_meals_bench"
ACTIONS = ("inspect", "block", "drain", "replace_web", "ready", "resume", "restore_web")
HASH = re.compile(r"[a-f0-9]{64}")
TEMPLATE_HASH = "0a41efd35195ce25257cafe88018f54aad41767fb42e866676252bfe4d755c8f"


class Refused(ValueError):
    """Refuse an unreviewed or inconsistent operation."""


def require(ok: bool) -> None:
    if not ok:
        raise Refused("Timing scope, identity or safety condition mismatch.")


def digest(value: object) -> str:
    return hashlib.sha256(
        json.dumps(
            value, sort_keys=True, separators=(",", ":"), allow_nan=False
        ).encode()
    ).hexdigest()


@dataclass(frozen=True)
class Image:
    version: str
    image_id: str

    def verify(self) -> None:
        require(re.fullmatch(r"p4-[0-9a-f]{16}", self.version) is not None)
        require(re.fullmatch(r"sha256:[0-9a-f]{64}", self.image_id) is not None)


@dataclass(frozen=True)
class Pin:
    role: str
    vm_id: str
    settings: str


@dataclass(frozen=True)
class Plan:
    run: str
    original: Image
    candidate: Image
    pins: tuple[Pin, ...]
    protected: tuple[str, ...]
    work_digest: str
    valid_from: int
    start: int
    minutes: int
    expires: int
    http_limit: int
    order_limit: int
    profile: str = BENCHMARK
    actions: tuple[str, ...] = ACTIONS
    template: str = TEMPLATE_HASH

    def verify(self) -> None:
        require(re.fullmatch(r"p9-[a-f0-9]{16}", self.run) is not None)
        require(
            self.profile == BENCHMARK
            and self.actions == ACTIONS
            and self.template == TEMPLATE_HASH
        )
        self.original.verify()
        self.candidate.verify()
        require(
            self.original.version != self.candidate.version
            and self.original.image_id != self.candidate.image_id
        )
        require(tuple(p.role for p in self.pins) == APPS)
        ids = (*self.protected, *(p.vm_id for p in self.pins))
        require(len(set(ids)) == len(ids) == 9)
        for value in ids:
            require(str(UUID(value)) == value and UUID(value).int != 0)
        for val in (self.work_digest, *(p.settings for p in self.pins)):
            require(HASH.fullmatch(val) is not None)
        require(
            all(
                type(v) is int
                for v in (
                    self.valid_from,
                    self.start,
                    self.minutes,
                    self.expires,
                    self.http_limit,
                    self.order_limit,
                )
            )
        )
        require(
            0 < self.valid_from < self.start
            and self.start % 60 == 0
            and 1 <= self.minutes <= 30
        )
        require(self.start + 60 * self.minutes < self.expires <= self.valid_from + 7200)
        require(
            0 <= self.order_limit <= 28800
            and self.order_limit <= self.http_limit <= 146002
        )

    def fingerprint(self) -> str:
        self.verify()
        return digest(asdict(self))

    def image(self, mode: Mode) -> Image:
        require(mode in STEPS)
        return self.original if mode == "original" else self.candidate

    def timing(self, mode: Mode) -> dict[str, str]:
        if mode == "original":
            return {}
        require(mode in ("off", "on"))
        return {
            "ORDER_TIMING": "1" if mode == "on" else "0",
            "ORDER_TIMING_RUN": self.run,
            "ORDER_TIMING_FROM": str(self.start),
            "ORDER_TIMING_MINUTES": str(self.minutes),
        }


@dataclass(frozen=True)
class Approval:
    """Supplied independently by the trusted controller, never parsed from the plan."""

    reviewed_sha256: str = ""
    enabled: bool = False

    def check(self, plan: Plan, now: float, mode: Mode) -> None:
        require(self.enabled is True and plan.fingerprint() == self.reviewed_sha256)
        require(plan.valid_from <= now < plan.expires and mode in STEPS)
        if mode != "original":
            require(now < plan.start)
