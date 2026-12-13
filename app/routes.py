from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
from contextlib import closing
from datetime import UTC, date, datetime, timedelta
from time import monotonic
from typing import Any

from flask import (
    Blueprint,
    Flask,
    Response,
    current_app,
    g,
    jsonify,
    make_response,
    redirect,
    render_template,
    request,
    url_for,
)
from pymysql.err import InterfaceError, OperationalError
from redis import Redis
from redis.backoff import NoBackoff
from redis.exceptions import RedisError
from redis.retry import Retry
from werkzeug.security import check_password_hash

from . import order_timing, orders
from .catalog import active_corners
from .db import KST, OrderConnection, now_kst, transaction

bp = Blueprint("meals", __name__)
COOKIE = "meal_session"
LOGIN_COOKIE = "meal_login_csrf"
SESSION_HOURS = 12
CATALOG_TTL = 2.0
STATUS_NAMES = {
    "PLACED": "접수",
    "PREPARING": "조리 중",
    "READY": "수령 대기",
    "PICKED_UP": "수령 완료",
    "CANCELLED": "취소",
}
NEXT_ACTION = {"PLACED": "조리 시작", "PREPARING": "준비 완료", "READY": "수령 처리"}


def configure_catalog_cache(app: Flask) -> None:
    if url := app.config.get("REDIS_URL"):
        app.extensions["catalog_redis"] = Redis.from_url(
            url,
            decode_responses=True,
            socket_connect_timeout=0.15,
            socket_timeout=0.15,
            retry=Retry(NoBackoff(), 0),
        )


def cache_key() -> str:
    database = current_app.config.get("DB_NAME") or os.environ.get("DB_NAME", "")
    scope = hashlib.sha256("\n".join(sorted(active_corners())).encode()).hexdigest()
    return f"campus-meals:{database}:public-menu:v2:{scope}"


def public_catalog() -> tuple[list[dict[str, Any]], str]:
    cache = current_app.extensions.get("catalog_redis")
    if cache is None:
        return orders.list_menus(), "BYPASS"
    try:
        stored = cache.get(cache_key())
        if isinstance(stored, str):
            data = json.loads(stored)
            if isinstance(data, list) and all(isinstance(row, dict) for row in data):
                return data, "HIT"
    except (RedisError, ValueError):
        return orders.list_menus(), "BYPASS"
    started = monotonic()
    menus = orders.list_menus()
    serialized = json.dumps(menus, ensure_ascii=False)
    ttl_ms = int((CATALOG_TTL - (monotonic() - started)) * 1000)
    if ttl_ms > 0:
        try:
            cache.set(cache_key(), serialized, px=ttl_ms)
        except RedisError:
            return menus, "BYPASS"
    return menus, "MISS"


def invalidate_catalog() -> None:
    cache = current_app.extensions.get("catalog_redis")
    if cache is not None:
        try:
            cache.delete(cache_key())
        except RedisError:
            pass  # Each cached menu also expires within the two-second TTL.


def session_digest(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def current_user(*, order_db: OrderConnection | None = None) -> dict[str, Any] | None:
    if "meal_user" not in g:
        token = request.cookies.get(COOKIE, "")
        user = None
        if token and len(token) <= 128:
            with transaction(order_db=order_db) as cur:
                order_timing.execute(
                    cur,
                    "session_read",
                    "SELECT u.id, u.username, u.role, s.csrf_token "
                    "FROM sessions s JOIN users u ON u.id = s.user_id "
                    "WHERE s.token_hash = %s AND s.expires_at > UTC_TIMESTAMP()",
                    (session_digest(token),),
                )
                user = cur.fetchone()
        g.meal_user = user
    user_data: dict[str, Any] | None = g.meal_user
    return user_data


def require_user(
    role: str | None = None, *, order_db: OrderConnection | None = None
) -> dict[str, Any]:
    user = current_user(order_db=order_db)
    if user is None:
        raise orders.DomainError("로그인이 필요합니다.", 401)
    if role is not None and user["role"] != role:
        raise orders.DomainError("이 작업을 수행할 권한이 없습니다.", 403)
    if request.method not in {"GET", "HEAD", "OPTIONS"}:
        given = request.headers.get("X-CSRF-Token") or request.form.get(
            "csrf_token", ""
        )
        if not hmac.compare_digest(given.encode(), str(user["csrf_token"]).encode()):
            raise orders.DomainError("화면을 새로 고친 뒤 다시 시도해 주세요.", 403)
    return user


def payload() -> dict[str, Any]:
    if not request.path.startswith("/api/"):
        return request.form.to_dict()
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        raise orders.DomainError("JSON 객체로 요청해 주세요.", 400)
    return data


def integer(data: dict[str, Any], key: str) -> int:
    value = data.get(key)
    if not request.is_json and isinstance(value, str):
        try:
            return int(value)
        except ValueError:
            pass
    if type(value) is not int:
        raise orders.DomainError(f"{key}에 정수가 필요합니다.", 400)
    return value


def result(
    target: str, content: dict[str, Any], status: int = 200, **params: Any
) -> Response:
    if request.path.startswith("/api/"):
        response = jsonify(content)
        response.status_code = status
        return response
    return make_response(redirect(url_for(target, **params), code=303))


@bp.after_app_request
def cache_policy(response: Response) -> Response:
    if request.endpoint != "static":
        response.headers["Cache-Control"] = "no-store"
    return response


@bp.app_errorhandler(orders.DomainError)
def domain_error(error: orders.DomainError) -> tuple[Response | str, int]:
    if request.path.startswith("/api/"):
        return jsonify(error=error.message), error.status
    if error.status == 401:
        return make_response(redirect(url_for(".login_page"))), 302
    return render_template("error.html", message=error.message), error.status


@bp.app_errorhandler(InterfaceError)
@bp.app_errorhandler(OperationalError)
def database_error(error: Exception) -> tuple[Response | str, int]:
    message = "데이터베이스 연결을 확인하고 다시 시도해 주세요."
    if request.path.startswith("/api/") or request.path == "/readyz":
        return jsonify(error=message), 503
    return render_template("error.html", message=message), 503


@bp.app_context_processor
def template_context() -> dict[str, Any]:
    return {
        "user": g.get("meal_user"),
        "status_names": STATUS_NAMES,
        "next_status": orders.NEXT_STATUS,
        "next_action": NEXT_ACTION,
    }


@bp.app_template_filter("kst")
def format_kst(value: Any) -> str:
    if isinstance(value, str):
        original = value
        try:
            value = datetime.fromisoformat(value)
        except ValueError:
            return original
    if not isinstance(value, datetime):
        return ""
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    return str(value.astimezone(KST).strftime("%m.%d %H:%M"))


@bp.get("/readyz")
def readiness() -> tuple[Response, int]:
    required = {
        "users",
        "sessions",
        "restaurants",
        "menus",
        "daily_inventory",
        "orders",
        "idempotency_requests",
        "order_events",
    }
    with transaction() as cur:
        cur.execute(
            "SELECT table_name AS name FROM information_schema.tables "
            "WHERE table_schema = DATABASE()"
        )
        found = {row["name"] for row in cur.fetchall()}
    ready = required <= found
    return jsonify(status="ready" if ready else "initializing"), 200 if ready else 503


@bp.get("/login")
def login_page() -> Response:
    if user := current_user():
        return make_response(
            redirect(url_for(".staff_orders" if user["role"] == "STAFF" else ".home"))
        )
    token = secrets.token_urlsafe(32)
    response = make_response(render_template("login.html", login_token=token))
    response.set_cookie(
        LOGIN_COOKIE,
        token,
        max_age=600,
        httponly=True,
        secure=current_app.config["SESSION_COOKIE_SECURE"],
        samesite="Strict",
    )
    return response


@bp.post("/login")
@bp.post("/api/session", endpoint="api_login")
def login() -> Response:
    origin = request.headers.get("Origin")
    if origin and origin != request.host_url.rstrip("/"):
        raise orders.DomainError("다른 사이트에서 보낸 로그인 요청입니다.", 403)
    data = payload()
    if not request.is_json:
        cookie = request.cookies.get(LOGIN_COOKIE, "")
        if not cookie or not hmac.compare_digest(
            cookie.encode(), str(data.get("login_token", "")).encode()
        ):
            raise orders.DomainError("로그인 화면을 다시 열어 주세요.", 403)
    name, password = data.get("username"), data.get("password")
    if not isinstance(name, str) or not isinstance(password, str):
        raise orders.DomainError("계정명과 비밀번호를 입력해 주세요.", 400)
    with transaction() as cur:
        cur.execute(
            "SELECT id,username,role,password_hash FROM users WHERE username=%s",
            (name,),
        )
        user = cur.fetchone()
        if not user or not check_password_hash(user["password_hash"], password):
            if not request.path.startswith("/api/"):
                return make_response(
                    render_template(
                        "login.html",
                        login_token=request.cookies.get(LOGIN_COOKIE, ""),
                        error="계정명 또는 비밀번호를 확인해 주세요.",
                    ),
                    401,
                )
            raise orders.DomainError("계정명 또는 비밀번호를 확인해 주세요.", 401)
        token, csrf = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
        old = request.cookies.get(COOKIE)
        if old:
            cur.execute(
                "DELETE FROM sessions WHERE token_hash=%s", (session_digest(old),)
            )
        cur.execute(
            "INSERT INTO sessions(token_hash,user_id,csrf_token,expires_at) "
            "VALUES (%s,%s,%s,TIMESTAMPADD(HOUR,%s,UTC_TIMESTAMP()))",
            (session_digest(token), user["id"], csrf, SESSION_HOURS),
        )
    user_view = {key: user[key] for key in ("id", "username", "role")}
    response = result(
        ".staff_orders" if user["role"] == "STAFF" else ".home",
        {"user": user_view, "csrf_token": csrf},
    )
    secure = current_app.config["SESSION_COOKIE_SECURE"]
    response.set_cookie(
        COOKIE,
        token,
        max_age=SESSION_HOURS * 3600,
        secure=secure,
        httponly=True,
        samesite="Lax",
    )
    response.delete_cookie(
        LOGIN_COOKIE, secure=secure, httponly=True, samesite="Strict"
    )
    return response


@bp.post("/logout")
@bp.delete("/api/session", endpoint="api_logout")
def logout() -> Response:
    require_user()
    with transaction() as cur:
        cur.execute(
            "DELETE FROM sessions WHERE token_hash=%s",
            (session_digest(request.cookies[COOKIE]),),
        )
    response = result(".home", {"logged_out": True})
    response.delete_cookie(
        COOKIE,
        secure=current_app.config["SESSION_COOKIE_SECURE"],
        httponly=True,
        samesite="Lax",
    )
    return response


@bp.get("/api/menus")
def api_menus() -> Response:
    menus, cache_state = public_catalog()
    response = jsonify(menus=menus)
    response.headers["X-Menu-Cache"] = cache_state
    return response


@bp.get("/api/inventory")
def api_inventory() -> Response:
    return jsonify(inventory=orders.list_inventory(now_kst().date()))


def menu_selection(
    menus: list[dict[str, Any]],
) -> tuple[dict[int, str], int | None, list[dict[str, Any]]]:
    places = {row["restaurant_id"]: row["restaurant_name"] for row in menus}
    selected = request.args.get("restaurant", type=int)
    if selected is None:
        selected = next(iter(places), None)
    if selected is not None and selected not in places:
        raise orders.DomainError("등록되지 않은 식당입니다.", 404)
    return places, selected, [row for row in menus if row["restaurant_id"] == selected]


@bp.get("/")
def home() -> str:
    current_user()
    menu, _ = public_catalog()
    places, selected, items = menu_selection(menu)
    today = now_kst()
    inventory = {row["menu_id"]: row for row in orders.list_inventory(today.date())}
    return render_template(
        "menu.html",
        places=places,
        selected=selected,
        items=items,
        inventory=inventory,
        business_date=today.date(),
        clock=today.strftime("%H:%M:%S"),
        order_keys={row["id"]: secrets.token_urlsafe(24) for row in items},
    )


@bp.post("/orders")
@bp.post("/api/orders", endpoint="api_place_order")
@order_timing.measure_submit
def submit_order() -> Response:
    with closing(OrderConnection()) as order_db:
        return _submit_order(order_db)


def _submit_order(order_db: OrderConnection) -> Response:
    with order_timing.phase("auth"):
        user = require_user("STUDENT", order_db=order_db)
    data = payload()
    key = request.headers.get("Idempotency-Key") or data.get("request_key")
    if not isinstance(key, str):
        raise orders.DomainError("주문 요청 키가 필요합니다.", 400)
    with order_timing.phase("write"):
        order, created = orders.place_order(
            user["id"],
            integer(data, "inventory_id"),
            integer(data, "quantity"),
            key,
            order_db=order_db,
        )
    with order_timing.phase("response"):
        return result(".my_orders", {"order": order}, 201 if created else 200)


@bp.get("/orders")
@bp.get("/api/orders", endpoint="api_my_orders")
def my_orders() -> Response | str:
    user = require_user("STUDENT")
    rows = orders.list_orders(user["id"], user["role"])
    if request.path.startswith("/api/"):
        return jsonify(orders=rows)
    return render_template("orders.html", items=rows, staff=False)


@bp.get("/api/orders/<int:order_id>")
def order_detail(order_id: int) -> Response:
    user = require_user("STUDENT")
    return jsonify(order=orders.get_order(order_id, user["id"], user["role"]))


@bp.post("/orders/<int:order_id>/cancel")
@bp.post("/api/orders/<int:order_id>/cancel", endpoint="api_cancel")
def cancel_order(order_id: int) -> Response:
    user = require_user("STUDENT")
    order = orders.change_status(order_id, "CANCELLED", user["id"], user["role"])
    return result(".my_orders", {"order": order})


@bp.get("/staff")
@bp.get("/api/staff/orders", endpoint="api_staff_orders")
def staff_orders() -> Response | str:
    user = require_user("STAFF")
    rows = orders.list_orders(user["id"], user["role"])
    if request.path.startswith("/api/"):
        return jsonify(orders=rows)
    return render_template("orders.html", items=rows, staff=True)


@bp.post("/staff/orders/<int:order_id>/status")
@bp.post("/api/staff/orders/<int:order_id>/status", endpoint="api_staff_status")
def staff_status(order_id: int) -> Response:
    user = require_user("STAFF")
    target = payload().get("status")
    if not isinstance(target, str) or target not in orders.NEXT_STATUS.values():
        raise orders.DomainError(
            "조리 중, 수령 대기, 수령 완료 중 하나를 선택해 주세요.", 400
        )
    order = orders.change_status(order_id, target, user["id"], user["role"])
    return result(".staff_orders", {"order": order})


@bp.get("/staff/menus")
def staff_menus() -> str:
    require_user("STAFF")
    places, selected, items = menu_selection(orders.list_menus())
    today = now_kst().date()
    return render_template(
        "manage.html",
        places=places,
        selected=selected,
        items=items,
        tomorrow=today + timedelta(days=1),
    )


@bp.post("/staff/menus/<int:menu_id>")
@bp.patch("/api/staff/menus/<int:menu_id>", endpoint="api_update_menu")
def staff_update_menu(menu_id: int) -> Response:
    require_user("STAFF")
    data = payload()
    available = data.get("is_available")
    if not request.is_json and available in ("0", "1"):
        available = available == "1"
    description = data.get("description")
    if type(available) is not bool or not isinstance(description, str):
        raise orders.DomainError("메뉴 설명과 판매 상태를 입력해 주세요.", 400)
    menu = orders.update_menu(
        menu_id, description, integer(data, "price_won"), available
    )
    invalidate_catalog()
    return result(".staff_menus", {"menu": menu}, restaurant=menu["restaurant_id"])


@bp.post("/staff/menus/<int:menu_id>/inventory")
@bp.put("/api/staff/menus/<int:menu_id>/inventory", endpoint="api_daily_supply")
def staff_set_supply(menu_id: int) -> Response:
    require_user("STAFF")
    data = payload()
    try:
        service_date = date.fromisoformat(str(data.get("service_date", "")))
    except ValueError as exc:
        raise orders.DomainError(
            "영업일을 연-월-일 형식으로 입력해 주세요.", 400
        ) from exc
    inv = orders.set_supply(menu_id, service_date, integer(data, "supply"))
    return result(".staff_menus", {"inventory": inv}, restaurant=inv["restaurant_id"])
