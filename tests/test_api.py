"""Authentication and role tests against the HTTP API."""
from __future__ import annotations
import copy

import pytest
from fastapi.testclient import TestClient

import tools.mock_db_tool as db
from harness.auth import hash_token, load_principals
from harness.main import app

WRITE = {
    "user_input": "Update the order record",
    "requested_tools": [{
        "tool_name": "db_write",
        "parameters": {"table": "orders", "record_id": "o-001", "data": {"status": "shipped"}},
    }],
}


def _as(name: str) -> dict:
    return {"Authorization": f"Bearer {name}-token"}


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setattr(db, "_db", copy.deepcopy(db._db))
    monkeypatch.setenv("HARNESS_TOKENS", ",".join(
        f"{name}:{roles}:{hash_token(name + '-token')}"
        for name, roles in [
            ("agent", "caller"), ("jane", "approver"), ("sam", "auditor"), ("both", "caller+approver"),
        ]
    ))
    with TestClient(app) as c:
        yield c


ENDPOINTS = [
    ("POST", "/run", WRITE),
    ("GET", "/tools", None),
    ("GET", "/approvals/pending", None),
    ("POST", "/approvals/x/decide", {"approved": True}),
    ("GET", "/audit/recent", None),
    ("GET", "/audit/trace/x", None),
    ("GET", "/audit/verify", None),
]


@pytest.mark.parametrize("method, path, body", ENDPOINTS)
def test_no_token_and_wrong_token_are_refused(client, method, path, body):
    assert client.request(method, path, json=body).status_code == 401
    assert client.request(method, path, json=body, headers=_as("stranger")).status_code == 401


@pytest.mark.parametrize("method, path, body", ENDPOINTS)
def test_no_tokens_configured_refuses_everyone(client, monkeypatch, method, path, body):
    monkeypatch.setenv("HARNESS_TOKENS", "")
    assert client.request(method, path, json=body, headers=_as("jane")).status_code == 401


def test_every_route_except_health_needs_a_token(client):
    covered = {(m, p.replace("/x", "/{}")) for m, p, _ in ENDPOINTS}
    actual = set()
    for path, operations in client.get("/openapi.json").json()["paths"].items():
        for method in operations:
            actual.add((method.upper(), path.split("{")[0] + "{}" + path.split("}")[1] if "{" in path else path))
    assert actual - covered == {("GET", "/health")}


def test_roles_are_separate(client):
    assert client.get("/approvals/pending", headers=_as("agent")).status_code == 403
    assert client.get("/audit/recent", headers=_as("jane")).status_code == 403
    assert client.post("/run", json=WRITE, headers=_as("sam")).status_code == 403


def test_approve_runs_the_held_call_and_names_the_token_holder(client):
    call = client.post("/run", json=WRITE, headers=_as("agent")).json()["turn"]["tool_calls"][0]
    assert call["approval_status"] == "pending"
    url = f"/approvals/{call['approval_request_id']}/decide"

    forged = client.post(url, json={"approved": True, "decided_by": "ciso"}, headers=_as("jane"))
    assert forged.status_code == 422

    done = client.post(url, json={"approved": True}, headers=_as("jane")).json()
    assert done["decided_by"] == "jane" and done["tool_call"]["error"] is None
    assert db._db["orders"]["o-001"]["status"] == "shipped"
    assert client.post(url, json={"approved": True}, headers=_as("jane")).status_code == 404
    assert client.get("/audit/verify", headers=_as("sam")).json()["valid"] is True


def test_denied_call_does_not_run(client):
    call = client.post("/run", json=WRITE, headers=_as("agent")).json()["turn"]["tool_calls"][0]
    url = f"/approvals/{call['approval_request_id']}/decide"
    assert client.post(url, json={"approved": False}, headers=_as("jane")).json()["tool_call"] is None
    assert db._db["orders"]["o-001"]["status"] == "completed"


def test_holding_both_roles_does_not_allow_self_approval(client):
    call = client.post("/run", json=WRITE, headers=_as("both")).json()["turn"]["tool_calls"][0]
    url = f"/approvals/{call['approval_request_id']}/decide"
    assert client.post(url, json={"approved": True}, headers=_as("both")).status_code == 403


def test_caller_cannot_choose_the_trace_id(client):
    body = {"user_input": "hello", "trace_id": "someone-elses-trace"}
    assert client.post("/run", json=body, headers=_as("agent")).status_code == 422


@pytest.mark.parametrize("raw", ["jane", "jane:approver:nothash", "jane:root:" + "a" * 64])
def test_malformed_token_config_raises(raw):
    with pytest.raises(ValueError):
        load_principals(raw)
