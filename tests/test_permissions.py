"""Default deny and one permission per route: walks the routes the app serves, so a new route is covered."""
import re

import pytest
from fastapi.routing import APIRoute

from app.core.permissions import ALL, CATALOGUE, SYSTEM_ROLES, Permission, effective_permissions
from app.main import AGENT_ROUTERS, API_ROUTERS, PUBLIC_ROUTERS

# Signed-in routes any staff member may call (their own account), without a permission.
SELF_SERVICE = {("GET", "/auth/me"), ("POST", "/auth/change-password")}
PUBLIC = {("POST", "/auth/login"), ("POST", "/auth/totp"), ("POST", "/auth/refresh"), ("POST", "/auth/logout")}
# Called by ADPI installs, not staff: each proves itself with a one-time code or its signature (ADR-005).
AGENT = {("POST", "/agent/enroll"), ("POST", "/agent/feeds"), ("POST", "/agent/check-in")}


def _permissions(route: APIRoute) -> list:
    found, stack = [], [route.dependant]
    while stack:
        dependant = stack.pop()
        permission = getattr(dependant.call, "permission", None)
        if permission is not None:
            found.append(permission)
        stack.extend(dependant.dependencies)
    return found


def _routes(routers):
    for router in routers:
        for route in router.routes:
            if isinstance(route, APIRoute):
                for method in route.methods:
                    yield method, route.path, route


def test_public_routes_are_only_the_sign_in_steps_refresh_and_logout():
    assert {(method, path) for method, path, _ in _routes(PUBLIC_ROUTERS)} == PUBLIC


def test_agent_routes_are_only_enroll_feeds_and_check_in():
    assert {(method, path) for method, path, _ in _routes(AGENT_ROUTERS)} == AGENT


def test_every_signed_in_route_names_exactly_one_permission():
    problems = [f"{method} {path}: {len(_permissions(route))}" for method, path, route in _routes(API_ROUTERS)
                if (method, path) not in SELF_SERVICE and len(_permissions(route)) != 1]
    assert not problems, "Every route must use require_permission once:\n" + "\n".join(problems)


def test_the_super_admin_holds_every_permission():
    super_admin = next(spec for spec in SYSTEM_ROLES if spec.key == "super_admin")
    assert effective_permissions(super_admin.permissions) == frozenset(Permission)


def test_the_catalogue_lists_every_permission_once():
    assert sorted(str(entry.key) for entry in CATALOGUE) == sorted(str(key) for key in Permission)


def test_no_role_but_super_admin_holds_the_wildcard():
    assert [spec.key for spec in SYSTEM_ROLES if ALL in spec.permissions] == ["super_admin"]


def test_only_super_admin_may_open_feeds():
    holders = [spec.key for spec in SYSTEM_ROLES if Permission.FEEDS_DECRYPT in effective_permissions(spec.permissions)]
    assert holders == ["super_admin"]


@pytest.mark.parametrize("method, path", sorted({(m, p) for m, p, _ in _routes(API_ROUTERS)}))
def test_every_signed_in_route_refuses_a_caller_without_a_token(client, method, path):
    url = "/api/v1" + re.sub(r"\{[^}]+\}", "1", path)
    response = client.request(method, url, json={})
    assert response.status_code == 401, f"{method} {path} answered {response.status_code}"


def test_a_forged_token_is_refused(client, auth):
    header, payload, _ = auth["Authorization"].removeprefix("Bearer ").split(".")
    forged = {"Authorization": f"Bearer {header}.{payload}.AAAA"}
    assert client.get("/api/v1/customers", headers=forged).status_code == 401


def test_answers_carry_security_headers(client):
    headers = client.get("/health").headers
    assert headers["x-content-type-options"] == "nosniff" and headers["cache-control"] == "no-store"
    assert headers["x-frame-options"] == "DENY"
