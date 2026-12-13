import os
from hashlib import sha256
from pathlib import Path
from typing import Any

from flask import Flask, Response, jsonify
from werkzeug.middleware.proxy_fix import ProxyFix

from . import order_timing
from .catalog import load_corners, validate_corners


def create_app(config: dict[str, Any] | None = None) -> Flask:
    app = Flask(__name__)
    app.config.from_mapping(
        STYLESHEET="meals.css",
        REDIS_URL=os.environ.get("REDIS_URL"),
        SESSION_COOKIE_SECURE=os.environ.get("SESSION_COOKIE_SECURE", "1").lower()
        not in {"0", "false", "no"},
        MAX_CONTENT_LENGTH=32 * 1024,
    )
    if config is not None:
        app.config.update(config)
    if os.environ.get("TRUST_EDGE_PROXY") == "1":
        # The private service port accepts only the two managed edge proxies.
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=0, x_proto=1)  # type: ignore[method-assign]
        css = Path(__file__).with_name("static") / "meals.css"
        fingerprint = sha256(css.read_bytes()).hexdigest()[:12]
        app.config["STYLESHEET"] = f"meals.{fingerprint}.css"
    if "ACTIVE_CORNERS" in app.config:
        app.config["ACTIVE_CORNERS"] = validate_corners(app.config["ACTIVE_CORNERS"])
    else:
        app.config["ACTIVE_CORNERS"] = load_corners()

    from .routes import bp, configure_catalog_cache

    configure_catalog_cache(app)
    order_timing.configure(app)
    app.register_blueprint(bp)

    @app.after_request
    def identify_release(response: Response) -> Response:
        response.headers["X-App-Version"] = os.environ.get("APP_VERSION", "local")
        response.headers["X-App-Node"] = os.environ.get("APP_NODE", "local")
        return response

    @app.get("/healthz")
    def healthz() -> Response:
        return jsonify(status="ok")

    return app
