import time
import pytest
from fastapi.testclient import TestClient

from app.main import create_app
from app.security import create_access_token, decode_access_token, hash_password, verify_password


@pytest.fixture
def client(tmp_path):
    db_file = str(tmp_path / "test_gateway.db")
    app = create_app(db_path=db_file, max_requests=10, window_seconds=60, jwt_secret="test-secret-123")
    return TestClient(app)


def _register_and_login(client: TestClient, email: str = "alice@example.com", password: str = "SecurePass1"):
    r1 = client.post("/auth/register", json={"email": email, "full_name": "Alice Dev", "password": password})
    assert r1.status_code == 201
    r2 = client.post("/auth/login", json={"email": email, "password": password})
    assert r2.status_code == 200
    return r2.json()["access_token"]


def test_health_endpoint_and_security_headers(client):
    res = client.get("/health")
    assert res.status_code == 200
    assert res.json()["status"] == "ok"
    assert res.headers["X-Content-Type-Options"] == "nosniff"
    assert res.headers["X-Frame-Options"] == "DENY"
    assert res.headers["Referrer-Policy"] == "no-referrer"
    assert "X-Request-ID" in res.headers


def test_password_hashing_and_constant_time_verify():
    h1 = hash_password("MyPass123")
    h2 = hash_password("MyPass123")
    assert h1 != h2  # unique random salt
    assert "MyPass123" not in h1
    assert verify_password("MyPass123", h1) is True
    assert verify_password("WrongPass123", h1) is False


def test_jwt_create_and_decode_valid():
    token = create_access_token("user@example.com", role="admin", expires_in_seconds=60, secret="s1")
    payload = decode_access_token(token, secret="s1")
    assert payload["sub"] == "user@example.com"
    assert payload["role"] == "admin"


def test_jwt_rejects_tampered_signature():
    token = create_access_token("user@example.com", secret="s1")
    tampered = token[:-4] + "AAAA"
    with pytest.raises(ValueError, match="Invalid token signature"):
        decode_access_token(tampered, secret="s1")


def test_jwt_rejects_expired_token():
    token = create_access_token("user@example.com", expires_in_seconds=-5, secret="s1")
    with pytest.raises(ValueError, match="expired"):
        decode_access_token(token, secret="s1")


def test_register_success_and_duplicate_conflict(client):
    payload = {"email": "bob@example.com", "full_name": "Bob Engineer", "password": "Password1"}
    r1 = client.post("/auth/register", json=payload)
    assert r1.status_code == 201
    r2 = client.post("/auth/register", json=payload)
    assert r2.status_code == 409


def test_register_rejects_weak_password(client):
    res = client.post("/auth/register", json={"email": "weak@example.com", "full_name": "Weak User", "password": "alllowercase"})
    assert res.status_code == 422


def test_register_rejects_invalid_email(client):
    res = client.post("/auth/register", json={"email": "not-an-email", "full_name": "Bad Email", "password": "Password1"})
    assert res.status_code == 422


def test_register_rejects_script_injection_in_name(client):
    res = client.post("/auth/register", json={"email": "xss@example.com", "full_name": "<script>alert(1)</script>", "password": "Password1"})
    assert res.status_code == 422


def test_login_invalid_credentials_returns_401(client):
    client.post("/auth/register", json={"email": "carol@example.com", "full_name": "Carol", "password": "Password1"})
    res = client.post("/auth/login", json={"email": "carol@example.com", "password": "WrongPassword1"})
    assert res.status_code == 401


def test_protected_endpoint_requires_bearer_token(client):
    res = client.post("/api/v1/protected/echo", json={"message": "hello"})
    assert res.status_code == 401


def test_protected_endpoint_rejects_malformed_token(client):
    res = client.post(
        "/api/v1/protected/echo",
        json={"message": "hello"},
        headers={"Authorization": "Bearer not.a.valid.jwt"},
    )
    assert res.status_code == 401


def test_protected_endpoint_succeeds_with_valid_token(client):
    token = _register_and_login(client)
    res = client.post(
        "/api/v1/protected/echo",
        json={"message": "network check ok", "category": "ops"},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert res.status_code == 200
    body = res.json()
    assert body["authenticated_as"] == "alice@example.com"
    assert body["message"] == "network check ok"


def test_protected_endpoint_rejects_unsafe_payload(client):
    token = _register_and_login(client)
    res = client.post(
        "/api/v1/protected/echo",
        json={"message": "hello; DROP TABLE users"},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert res.status_code == 422


def test_protected_endpoint_rejects_oversized_payload(client):
    token = _register_and_login(client)
    res = client.post(
        "/api/v1/protected/echo",
        json={"message": "A" * 600},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert res.status_code == 422


def test_rate_limiter_enforces_429_and_retry_after(tmp_path):
    app = create_app(db_path=str(tmp_path / "rl.db"), max_requests=3, window_seconds=60, jwt_secret="rl-secret")
    c = TestClient(app)
    headers = {"X-Forwarded-For": "10.0.0.5"}
    for _ in range(3):
        r = c.post("/auth/login", json={"email": "none@example.com", "password": "x"}, headers=headers)
        assert r.status_code == 401
    blocked = c.post("/auth/login", json={"email": "none@example.com", "password": "x"}, headers=headers)
    assert blocked.status_code == 429
    assert int(blocked.headers["Retry-After"]) >= 1
    assert blocked.headers["X-RateLimit-Remaining"] == "0"


def test_rate_limiter_isolates_different_client_ips(tmp_path):
    app = create_app(db_path=str(tmp_path / "rl_iso.db"), max_requests=2, window_seconds=60, jwt_secret="rl-secret")
    c = TestClient(app)
    for _ in range(2):
        c.post("/auth/login", json={"email": "a@b.com", "password": "x"}, headers={"X-Forwarded-For": "10.0.0.1"})
    blocked = c.post("/auth/login", json={"email": "a@b.com", "password": "x"}, headers={"X-Forwarded-For": "10.0.0.1"})
    assert blocked.status_code == 429

    other_ip = c.post("/auth/login", json={"email": "a@b.com", "password": "x"}, headers={"X-Forwarded-For": "10.0.0.2"})
    assert other_ip.status_code == 401  # allowed through rate limiter


def test_audit_logs_record_requests_and_filter_by_status(client):
    token = _register_and_login(client)
    client.post("/api/v1/protected/echo", json={"message": "audit test"})  # 401
    res = client.get("/api/v1/audit-logs?status_code=401", headers={"Authorization": f"Bearer {token}"})
    assert res.status_code == 200
    logs = res.json()["logs"]
    assert len(logs) >= 1
    assert all(log["status_code"] == 401 for log in logs)


def test_metrics_endpoint_reports_counts(client):
    token = _register_and_login(client)
    client.post("/api/v1/protected/echo", json={"message": "unauth"})  # 401
    res = client.get("/api/v1/metrics", headers={"Authorization": f"Bearer {token}"})
    assert res.status_code == 200
    data = res.json()
    assert data["registered_users"] == 1
    assert data["unauthorized_requests"] >= 1
    assert data["total_requests"] >= 3


def test_health_endpoint_bypasses_rate_limit(tmp_path):
    app = create_app(db_path=str(tmp_path / "health.db"), max_requests=1, window_seconds=60)
    c = TestClient(app)
    for _ in range(5):
        assert c.get("/health").status_code == 200
