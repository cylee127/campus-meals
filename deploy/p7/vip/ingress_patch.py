"""Prepare only the reviewed local Nginx health change; never reload a service."""

LOCAL_OLD = """    server {
        listen 127.0.0.1:18081;
        access_log off;
        location = /readyz { proxy_pass http://meals_apps/readyz; }
        location / { return 404; }
    }"""
LOCAL_NEW = LOCAL_OLD.replace(
    "        location = /readyz",
    """        location = /ingress-healthz {
            default_type application/json;
            return 200 '{"status":"ok","component":"nginx"}';
        }
        location = /readyz""",
)
PUBLIC_ANCHOR = "        server_name campus-meals.test;\n"
PUBLIC_DENIAL = """        location = /ingress-healthz { return 404; }
        location ^~ /ingress-healthz/ { return 404; }
"""


def public_block(text: str) -> str:
    opening = "    server {\n        listen 443 ssl;\n" + PUBLIC_ANCHOR
    if text.count(opening) != 1:
        raise ValueError("Expected the reviewed TLS server opening.")
    start = text.index(opening)
    depth = 0
    quote = ""
    escaped = False
    comment = False
    for index in range(start, len(text)):
        char = text[index]
        if comment:
            comment = char != "\n"
        elif escaped:
            escaped = False
        elif char == "\\":
            escaped = True
        elif quote:
            if char == quote:
                quote = ""
        elif char in ("'", '"'):
            quote = char
        elif char == "#":
            comment = True
        elif char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                return text[start : index + 1]
    raise ValueError("Unclosed TLS server block.")


def candidate(original: str) -> str:
    """Fail closed for unfamiliar layouts; preserve upstreams, TLS and all other bytes."""
    if original.count(LOCAL_OLD) + original.count(LOCAL_NEW) != 1:
        raise ValueError("Expected exactly one reviewed loopback server block.")
    if original.count(PUBLIC_ANCHOR) != 1:
        raise ValueError("Expected exactly one project TLS virtual host.")
    if PUBLIC_DENIAL in original and PUBLIC_DENIAL not in public_block(original):
        raise ValueError("Public health denial must be in the project TLS server.")
    public_block(original)
    expected_health_mentions = (1 if LOCAL_NEW in original else 0) + (
        2 if PUBLIC_DENIAL in original else 0
    )
    if original.count("/ingress-healthz") != expected_health_mentions:
        raise ValueError("Unexpected or partially configured health locations.")
    updated = original.replace(LOCAL_OLD, LOCAL_NEW)
    if PUBLIC_DENIAL not in updated:
        updated = updated.replace(PUBLIC_ANCHOR, PUBLIC_ANCHOR + PUBLIC_DENIAL)
    return updated
