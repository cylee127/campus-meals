"""Guest-side policy for an already selected E benchmark profile.

The only mutable service is web. Provide the reviewed base and resolved image
identities from the existing host adapter. No shell, SSH or cloud command API.
"""

import json
from collections.abc import Callable
from copy import deepcopy
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
from typing import Any, Protocol

from deploy.p8.timing_manifest import (
    APPS,
    BENCHMARK,
    TEMPLATE_HASH,
    Approval,
    Image,
    Mode,
    Plan,
    Refused,
    require,
)


@dataclass(frozen=True)
class State:
    vm_id: str
    role: str
    database: str
    image: Image
    settings: str
    timing: dict[str, str]
    ready: bool


def identify(plan: Plan, role: str, state: State) -> Mode:
    require(role in APPS)
    pin = plan.pins[APPS.index(role)]
    require(state.vm_id == pin.vm_id and state.role == pin.role == role)
    require(state.vm_id not in plan.protected and state.settings == pin.settings)
    require(state.database == BENCHMARK)
    modes: tuple[Mode, ...] = ("original", "off", "on")
    for kind in modes:
        if state.image == plan.image(kind) and state.timing == plan.timing(kind):
            return kind
    raise Refused("Unexpected image or timing values")


def overlay(plan: Plan, mode: Mode, template: Path) -> dict[str, Any]:
    """Resolve only the six scalar placeholders in the pinned JSON subset of YAML."""
    plan.verify()
    if mode == "original":
        return {}
    text = template.read_text(encoding="utf8")
    require(sha256(text.encode()).hexdigest() == TEMPLATE_HASH)
    env = plan.timing(mode)
    values = {
        "IMAGE": plan.candidate.image_id,
        "VERSION": plan.candidate.version,
        "ENABLED": env["ORDER_TIMING"],
        "RUN": plan.run,
        "FROM": str(plan.start),
        "MINUTES": str(plan.minutes),
    }
    for key, value in values.items():
        text = text.replace("$" + "{TIMING_" + key + ":?}", value)
    result: dict[str, Any] = json.loads(text)
    require(
        result
        == {
            "services": {
                "web": {
                    "image": plan.candidate.image_id,
                    "environment": {"APP_VERSION": plan.candidate.version, **env},
                }
            }
        }
    )
    return result


def compose(
    plan: Plan, role: str, mode: Mode, base: dict[str, Any], template: Path
) -> dict[str, Any]:
    """Use the reviewed benchmark model only and preserve all non-web settings."""
    plan.verify()
    require(role in APPS)
    model = deepcopy(base)
    service = model["services"]["web"]
    env = service["environment"]
    require(
        service["image"] == plan.original.image_id and service["pull_policy"] == "never"
    )
    require(env["APP_VERSION"] == plan.original.version and env["APP_NODE"] == role)
    require(env["DB_NAME"] == BENCHMARK and env["DB_USER"] == "meals_bench")
    require(not any(k.startswith("ORDER_TIMING") for k in env))
    if mode != "original":
        extra = overlay(plan, mode, template)["services"]["web"]
        service["image"] = extra["image"]
        env.update(extra["environment"])
    return model


class Port(Protocol):
    """Trusted, independently bound transport. No caller-supplied host or command."""

    def inspect(self, role: str) -> State: ...
    def images_present(self, role: str, images: tuple[Image, ...]) -> bool: ...
    def blocked_and_idle(self) -> bool: ...
    def replace_web(self, role: str, mode: Mode) -> None: ...
    def ready(self, role: str) -> None: ...


@dataclass(frozen=True)
class Guest:
    plan: Plan
    approval: Approval
    adapter: Port
    clock: Callable[[], float]

    def state(self, role: str, *, ready: bool = True) -> Mode:
        require(role in APPS)
        snap = self.adapter.inspect(role)
        result = identify(self.plan, role, snap)
        require(not ready or snap.ready is True)
        return result

    def images(self, role: str, target: Mode) -> None:
        require(role in APPS)
        pair = (
            (self.plan.original,)
            if target == "original"
            else (self.plan.original, self.plan.candidate)
        )
        require(self.adapter.images_present(role, pair))

    def change(self, role: str, source: Mode, target: Mode) -> None:
        self.approval.check(self.plan, self.clock(), target)
        require(role in APPS and self.adapter.blocked_and_idle())
        self.images(role, target)
        require(self.state(role, ready=target != "original") == source)
        require(
            (source, target)
            in (
                ("original", "off"),
                ("off", "on"),
                ("off", "original"),
                ("on", "original"),
            )
        )
        self.approval.check(self.plan, self.clock(), target)
        self.adapter.replace_web(role, target)
        self.adapter.ready(role)
        require(self.state(role) == target)
