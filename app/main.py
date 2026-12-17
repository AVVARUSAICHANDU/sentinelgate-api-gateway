import os
import re
import sqlite3
import time
import uuid
from typing import Optional

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field, field_validator

from app.database import GatewayDatabase
from app.rate_limiter import SlidingWindowRateLimiter
from app.security import (
    DEFAULT_SECRET,
    create_access_token,
    decode_access_token,
    hash_password,
    verify_password,
)


EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")
DANGEROUS_PATTERN = re.compile(r"(<script|</script|javascript:|onerror=|onload=|--|;\s*drop\s+table)", re.IGNORECASE)


class RegisterRequest(BaseModel):
    email: str = Field(..., min_length=5, max_length=120)
    full_name: str = Field(..., min_length=2, max_length=80)
    password: str = Field(..., min_length=8, max_length=128)

    @field_validator("email")
    @classmethod
    def validate_email(cls, v: str) -> str:
        cleaned = v.strip().lower()
        if not EMAIL_RE.match(cleaned):
            raise ValueError("Invalid email format")
        return cleaned

    @field_validator("full_name")
    @classmethod
    def validate_name(cls, v: str) -> str:
        cleaned = v.strip()
        if DANGEROUS_PATTERN.search(cleaned):
            raise ValueError("Disallowed characters in full_name")
        return cleaned

    @field_validator("password")
    @classmethod
    def validate_password(cls, v: str) -> str:
        has_upper = any(c.isupper() for c in v)
        has_lower = any(c.islower() for c in v)
        has_digit = any(c.isdigit() for c in v)
        if not (has_upper and has_lower and has_digit):
            raise ValueError("Password must contain uppercase, lowercase, and a digit")
        return v


class LoginRequest(BaseModel):
    email: str = Field(..., min_length=5, max_length=120)
    password: str = Field(..., min_length=1, max_length=128)


class EchoPayload(BaseModel):
    message: str = Field(..., min_length=1, max_length=500)
    category: str = Field(default="general", min_length=2, max_length=32)

    @field_validator("message", "category")
    @classmethod
    def reject_unsafe_content(cls, v: str) -> str:
        cleaned = v.strip()
        if not cleaned:
            raise ValueError("Field cannot be blank")
        if DANGEROUS_PATTERN.search(cleaned):
            raise ValueError("Input rejected by security filter")
        return cleaned


def create_app(
    db_path: Optional[str] = None,
    max_requests: Optional[int] = None,
    window_seconds: Optional[int] = None,
    jwt_secret: Optional[str] = None,
) -> FastAPI:
    app = FastAPI(
        title="SentinelGate — Secure API Gateway & Rate Limiter",
        version="1.0.0",
        description="Lightweight API gateway enforcing JWT auth, sliding-window rate limiting, input validation, security headers, and audit logging.",
    )

    db = GatewayDatabase(db_path=db_path)
    limiter = SlidingWindowRateLimiter(
        max_requests=max_requests or int(os.getenv("SENTINELGATE_RATE_LIMIT", "30")),
        window_seconds=window_seconds or int(os.getenv("SENTINELGATE_WINDOW_SEC", "60")),
    )
    secret = jwt_secret or DEFAULT_SECRET

    app.state.db = db
    app.state.limiter = limiter
    app.state.jwt_secret = secret

    @app.middleware("http")
    async def security_and_audit_middleware(request: Request, call_next):
        request_id = str(uuid.uuid4())[:8]
        start = time.perf_counter()
        client_ip = request.headers.get("X-Forwarded-For", "").split(",")[0].strip() or (
            request.client.host if request.client else "unknown"
        )

        # Skip rate limiting only for liveness check
        if request.url.path != "/health":
            rl = limiter.check(client_ip)
            if not rl.allowed:
                latency_ms = (time.perf_counter() - start) * 1000.0
                db.record_audit_log(
                    request_id=request_id,
                    client_ip=client_ip,
                    method=request.method,
                    path=request.url.path,
                    status_code=429,
                    latency_ms=latency_ms,
                    subject=None,
                )
                return JSONResponse(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    content={"detail": "Rate limit exceeded. Try again later.", "request_id": request_id},
                    headers={
                        "Retry-After": str(rl.retry_after),
                        "X-RateLimit-Limit": str(rl.limit),
                        "X-RateLimit-Remaining": "0",
                        "X-Request-ID": request_id,
                        "X-Content-Type-Options": "nosniff",
                        "X-Frame-Options": "DENY",
                    },
                )
        else:
            rl = None

        request.state.subject = None
        response = await call_next(request)
        latency_ms = (time.perf_counter() - start) * 1000.0

        # Attach standard security & tracing headers
        response.headers["X-Request-ID"] = request_id
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cache-Control"] = "no-store"
        if rl is not None:
            response.headers["X-RateLimit-Limit"] = str(rl.limit)
            response.headers["X-RateLimit-Remaining"] = str(rl.remaining)

        db.record_audit_log(
            request_id=request_id,
            client_ip=client_ip,
            method=request.method,
            path=request.url.path,
            status_code=response.status_code,
            latency_ms=latency_ms,
            subject=getattr(request.state, "subject", None),
        )
        return response

    def get_current_user(request: Request, authorization: Optional[str] = Header(default=None)):
        if not authorization or not authorization.startswith("Bearer "):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Missing or invalid Authorization header",
            )
        token = authorization.split(" ", 1)[1].strip()
        try:
            payload = decode_access_token(token, secret=secret)
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail=str(exc),
            ) from exc
        request.state.subject = payload["sub"]
        return payload

    @app.get("/health")
    def health():
        return {"status": "ok", "service": "sentinelgate-api-gateway"}

    @app.post("/auth/register", status_code=status.HTTP_201_CREATED)
    def register(body: RegisterRequest):
        pw_hash = hash_password(body.password)
        try:
            user_id = db.create_user(body.email, body.full_name, pw_hash)
        except sqlite3.IntegrityError:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="An account with this email already exists",
            )
        return {"id": user_id, "email": body.email, "full_name": body.full_name}

    @app.post("/auth/login")
    def login(body: LoginRequest):
        user = db.get_user_by_email(body.email)
        if not user or not verify_password(body.password, user["password_hash"]):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid email or password",
            )
        token = create_access_token(subject=user["email"], role=user["role"], secret=secret)
        return {"access_token": token, "token_type": "bearer"}

    @app.post("/api/v1/protected/echo")
    def protected_echo(payload: EchoPayload, user=Depends(get_current_user)):
        return {
            "authenticated_as": user["sub"],
            "category": payload.category,
            "message": payload.message,
        }

    @app.get("/api/v1/audit-logs")
    def audit_logs(
        limit: int = Query(default=25, ge=1, le=200),
        status_code: Optional[int] = Query(default=None, ge=100, le=599),
        user=Depends(get_current_user),
    ):
        return {
            "requested_by": user["sub"],
            "logs": db.list_audit_logs(limit=limit, status_code=status_code),
        }

    @app.get("/api/v1/metrics")
    def metrics(user=Depends(get_current_user)):
        return db.get_metrics()

    return app


app = create_app()
