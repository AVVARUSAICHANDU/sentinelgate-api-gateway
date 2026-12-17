# SentinelGate — Secure API Gateway & Rate Limiter

A lightweight Python/FastAPI API gateway built to demonstrate secure coding fundamentals: PBKDF2-HMAC-SHA256 password hashing, HS256 JWT authentication, sliding-window per-IP rate limiting, strict Pydantic input validation, HTTP security headers, and persistent SQLite request audit logging.

## Key Features
- **Authentication & Privacy:** Salted PBKDF2-HMAC-SHA256 password hashing (100,000 iterations), constant-time hash comparison, and signed HS256 JWT tokens with expiration checks.
- **Sliding-Window Rate Limiting:** Thread-safe per-IP request throttling returning `429 Too Many Requests` with `Retry-After` and `X-RateLimit-*` headers.
- **Input Validation & Security Headers:** Strict Pydantic schemas rejecting weak passwords, malformed emails, oversized payloads, and XSS/SQLi patterns; automatic `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, and `Cache-Control` headers.
- **Audit Trail & Metrics:** Every request is logged with a unique `X-Request-ID`, client IP, status code, latency, and authenticated subject using parameterized SQLite queries.

## Quick Start (Local)
```bash
pip install -r requirements.txt
uvicorn app.main:app --reload
```
Open Swagger UI at `http://localhost:8000/docs`.

## Run with Docker
```bash
docker compose up --build
```

## Run Automated Tests
```bash
pytest -v
```
