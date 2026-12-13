"""Build reversible S2 candidates without contacting a guest or issuing SQL."""

import ipaddress
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from uuid import UUID

from deploy.p5.release_ingress import upstream_members

HOSTS = {
    "edge-app-01": 11,
    "edge-app-02": 12,
    "app-03": 13,
    "db-primary": 21,
    "db-replica": 22,
    "ops-01": 31,
    "loadgen-01": 41,
}
EDGES = ("edge-app-01", "edge-app-02")
APPS = (*EDGES, "app-03")
SCHEMAS = {"meals_runtime": "campus_meals", "meals_bench": "campus_meals_bench"}


@dataclass(frozen=True)
class Change:
    before: str
    after: str

    def select(self, current: str, *, rollback: bool = False) -> str:
        original, candidate = (
            (self.after, self.before) if rollback else (self.before, self.after)
        )
        if current != original:
            raise ValueError("Configuration drift. Preserve the original and stop.")
        return candidate


@dataclass(frozen=True)
class Growth:
    """The existing seven-VM project, including the separate load generator."""

    network: ipaddress.IPv4Network

    def __post_init__(self) -> None:
        if self.network.prefixlen != 24 or not any(
            self.network.subnet_of(ipaddress.IPv4Network(x))
            for x in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
        ):
            raise ValueError("A reviewed private /24 is required.")

    def ip(self, role: str) -> str:
        return str(self.network[HOSTS[role]])

    def verify_inventory(
        self, records: Mapping[str, Mapping[str, str]], expected: Mapping[str, str]
    ) -> None:
        if (
            set(records) != set(HOSTS)
            or set(expected) != set(HOSTS)
            or len(set(expected.values())) != 7
        ):
            raise ValueError("Expected the seven distinct project VM identities.")
        for role, row in records.items():
            identity = str(UUID(expected[role]))
            if (
                row["id"] != identity
                or row["name"] != "campus-meals-" + role
                or row["private_ip"] != self.ip(role)
            ):
                raise ValueError("Inventory does not match the approved project.")

    def ingress(self, original: str) -> Change:
        pair = [self.ip(role) for role in EDGES]
        new = self.ip("app-03")
        if not all(upstream_members(original, pair).values()) or new + ":" in original:
            raise ValueError("Expected two active upstreams only.")
        directive = ":15050 max_fails=2 fail_timeout=5s;"
        for ip in pair:
            if original.count("server " + ip + directive) != 1:
                raise ValueError("Unexpected passive health settings.")
        match = re.search(
            r"(?m)^([ \t]*)server " + re.escape(pair[1] + directive) + r"(\r?\n)",
            original,
        )
        if not match:
            raise ValueError("Cannot identify the insertion point.")
        line = match[1] + "server " + new + directive + match[2]
        candidate = original[: match.end()] + line + original[match.end() :]
        if not all(upstream_members(candidate, [*pair, new]).values()):
            raise ValueError("Unexpected expanded pool.")
        return Change(original, candidate)

    def monitoring(self, original: str) -> Change:
        roles = (*EDGES, "db-primary", "db-replica", "ops-01")

        def target(role: str) -> str:
            return f'      - targets: ["{self.ip(role)}:9100"]\n        labels: {{node: {role}}}\n'

        suffix = "    static_configs:\n" + "".join(map(target, roles))
        if (
            original.count("job_name: campus") != 1
            or original.count("targets:") != 5
            or not original.endswith(suffix)
            or "app-03" in original
        ):
            raise ValueError("Unexpected scrape list. Do not replace the live job.")
        return Change(original, original + target("app-03"))

    def primary_firewall(self, original: str) -> Change:
        """Only add the new source to the existing P4 host firewall input."""
        expected = {
            "ROLE": "db-primary",
            "NODE_IP": self.ip("db-primary"),
            "EDGE1_IP": self.ip(EDGES[0]),
            "EDGE2_IP": self.ip(EDGES[1]),
            "OPS_IP": self.ip("ops-01"),
            "REPLICA_IP": self.ip("db-replica"),
            "APP3_IP": "",
        }
        fields = original.splitlines()
        for k, v in expected.items():
            if [line for line in fields if line.startswith(k + "=")] != [k + "=" + v]:
                raise ValueError("Unexpected primary firewall inputs.")
        return Change(
            original,
            re.sub(r"(?m)^APP3_IP=$", "APP3_IP=" + self.ip("app-03"), original),
        )

    def grants(self, existing: set[tuple[str, str]]) -> tuple[str, ...]:
        """Run only after creating the two new principals on the primary.

        The caller must capture existing before provisioning. No global grants,
        password handling, schema creation or writes to application tables.
        """
        host = self.ip("app-03")
        if any(address == host for _, address in existing):
            raise ValueError("Review pre-existing accounts at this address.")
        if any(
            (user, self.ip(role)) not in existing for role in EDGES for user in SCHEMAS
        ):
            raise ValueError("The two-application baseline is incomplete.")
        statements = []
        for user, schema in SCHEMAS.items():
            database = schema.replace("_", r"\_")
            statements.append(
                f"GRANT SELECT, INSERT, UPDATE, DELETE ON `{database}`.* TO '{user}'@'{host}';"
            )
        return tuple(statements)

    def validate_scrapes(
        self, targets: Sequence[Mapping[str, object]], *, growth: bool
    ) -> None:
        """Validate live campus targets before reducing them to one value per node."""
        up: dict[str, int] = {}
        for target in targets:
            labels = target.get("labels")
            if not isinstance(labels, Mapping) or labels.get("job") != "campus":
                raise ValueError("Unexpected scrape job.")
            role = labels.get("node")
            if not isinstance(role, str) or role not in HOSTS or role in up:
                raise ValueError("Unknown or duplicate scrape node.")
            endpoint = f"{self.ip(role)}:9100"
            if (
                labels.get("instance") != endpoint
                or target.get("scrapeUrl") != f"http://{endpoint}/metrics"
                or target.get("health") != "up"
                or target.get("lastError") != ""
            ):
                raise ValueError("Unexpected or unhealthy node exporter.")
            up[role] = 1
        self.validate_targets(up, growth=growth)

    def validate_targets(self, up: Mapping[str, int], *, growth: bool) -> None:
        expected = set(HOSTS) - {"loadgen-01"}
        if not growth:
            expected.remove("app-03")
        if set(up) != expected or not all(value == 1 for value in up.values()):
            raise ValueError("Incomplete node coverage.")


def check_images(
    images: Mapping[str, tuple[str, str]], expected: tuple[str, str]
) -> None:
    if (
        set(images) != set(APPS)
        or len(set(expected)) != 2
        or not all(re.fullmatch(r"sha256:[0-9a-f]{64}", s) for s in expected)
        or any(pair != expected for pair in images.values())
    ):
        raise ValueError("Pin both web and Redis to the approved two-edge image IDs.")
