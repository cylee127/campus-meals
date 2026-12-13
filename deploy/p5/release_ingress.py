"""Fail-closed edits of the project's static Nginx application upstream.

This module never contacts an ingress or writes a configuration. The release
controller must validate both candidate configurations with Nginx, check the
remaining apps directly, and wait for old workers to finish after each reload.
"""

import ipaddress
import re
from collections.abc import Sequence
from dataclasses import dataclass

_HEADER = re.compile(r"^[ \t]*upstream[ \t]+meals_apps[ \t]*\{[ \t]*(?:\r?\n)?$")
_END = re.compile(r"^[ \t]*\}[ \t]*(?:\r?\n)?$")
_SERVER = re.compile(
    r"^(?P<indent>[ \t]*)server[ \t]+(?P<ip>[0-9.]+):15050"
    r"(?P<options>(?:[ \t]+[^\s;#{}]+)*)[ \t]*;(?P<tail>[ \t]*(?:#[^\r\n]*)?)(?P<newline>\r?\n)?$"
)
_ZONE = re.compile(r"[ \t]*zone[ \t]+app_pool[ \t]+[1-9][0-9]*[kKmM]?[ \t]*;[ \t]*")
_KEEPALIVE = re.compile(r"[ \t]*keepalive[ \t]+[1-9][0-9]*[ \t]*;[ \t]*")


@dataclass(frozen=True)
class _Member:
    line: int
    address: str
    down: bool


def _addresses(allowed_ips: Sequence[str]) -> set[str]:
    if isinstance(allowed_ips, str):
        raise ValueError("Supply a sequence of project IPv4 addresses.")
    result: set[str] = set()
    for value in allowed_ips:
        try:
            address = ipaddress.IPv4Address(value)
        except (ValueError, TypeError) as error:
            raise ValueError(
                "Only explicit project IPv4 addresses are allowed."
            ) from error
        if str(address) != value or not address.is_private or value in result:
            raise ValueError(
                "Project IPv4 addresses must be private, canonical and unique."
            )
        result.add(value)
    if len(result) not in (2, 3):
        raise ValueError(
            "The application pool must contain two or three approved apps."
        )
    return result


def _parse(config: str, allowed_ips: Sequence[str]) -> tuple[list[str], list[_Member]]:
    allowed = _addresses(allowed_ips)
    if "\x00" in config or "\r" in config.replace("\r\n", ""):
        raise ValueError("Invalid configuration text.")
    lines = config.splitlines(keepends=True)
    headers = [number for number, line in enumerate(lines) if _HEADER.fullmatch(line)]
    # Refuse an alternate spelling or a hidden second block instead of guessing.
    declarations = re.findall(r"\bupstream\s+meals_apps\b", config)
    if len(headers) != 1 or len(declarations) != 1:
        raise ValueError("Exactly one project application upstream is required.")
    first = headers[0] + 1
    last = next((i for i in range(first, len(lines)) if _END.fullmatch(lines[i])), None)
    if last is None:
        raise ValueError("The project upstream is not terminated.")
    members: list[_Member] = []
    zones = 0
    keepalives = 0
    for number in range(first, last):
        line = lines[number]
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        matched = _SERVER.fullmatch(line)
        if matched is not None:
            address = matched["ip"]
            if address not in allowed or any(row.address == address for row in members):
                raise ValueError("Unknown or duplicate application endpoint.")
            options = matched["options"].split()
            kinds: set[str] = set()
            for option in options:
                if option == "down":
                    kind = "down"
                elif re.fullmatch(r"max_fails=[0-9]+", option):
                    kind = "max_fails"
                elif re.fullmatch(r"fail_timeout=[1-9][0-9]*[smh]?", option):
                    kind = "fail_timeout"
                else:
                    raise ValueError("Unsupported application server option.")
                if kind in kinds:
                    raise ValueError("Duplicate application server option.")
                kinds.add(kind)
            members.append(_Member(number, address, "down" in kinds))
        elif _ZONE.fullmatch(stripped):
            zones += 1
        elif _KEEPALIVE.fullmatch(stripped):
            keepalives += 1
        else:
            raise ValueError(
                "Unexpected directive in the project application upstream."
            )
    if {row.address for row in members} != allowed or zones > 1 or keepalives > 1:
        raise ValueError(
            "The configured pool does not match the approved application pool."
        )
    return lines, members


def upstream_members(config: str, allowed_ips: Sequence[str]) -> dict[str, bool]:
    """Map each approved address to whether its configured server is enabled."""
    _, members = _parse(config, allowed_ips)
    return {row.address: not row.down for row in members}


def drain_config(config: str, target_ip: str, allowed_ips: Sequence[str]) -> str:
    """Disable exactly one enabled app, preserving all unrelated bytes."""
    lines, members = _parse(config, allowed_ips)
    targets = [row for row in members if row.address == target_ip]
    if len(targets) != 1 or targets[0].down:
        raise ValueError("The target must be one enabled approved application.")
    if not any(row.address != target_ip and not row.down for row in members):
        raise ValueError("Draining the last configured application is prohibited.")
    target = targets[0]
    line = lines[target.line]
    semicolon = line.index(";")
    lines[target.line] = line[:semicolon].rstrip(" \t") + " down" + line[semicolon:]
    result = "".join(lines)
    expected = {
        row.address: not row.down and row.address != target_ip for row in members
    }
    if upstream_members(result, allowed_ips) != expected:
        raise ValueError("The drain candidate did not preserve the intended pool.")
    return result


def restore_config(
    current: str, previous: str, target_ip: str, allowed_ips: Sequence[str]
) -> str:
    """Restore the exact snapshot only when the current config is our drain edit."""
    expected = drain_config(previous, target_ip, allowed_ips)
    if current != expected:
        raise ValueError(
            "Ingress configuration changed after draining; refuse to overwrite it."
        )
    return previous
