"""FastAPI application wiring.

Routes:
  * ``GET  /health``   — liveness probe used by the demo and load balancers.
  * ``POST /register`` — unsigned: associate an email with a public key.
  * ``POST /verify``   — unsigned: complete (mocked) email verification.
  * ``POST /vault``    — the signed envelope; dispatches on ``payload.type``
                         to ``store`` or ``retrieve``.

A single authenticated endpoint (rather than REST verbs) mirrors the spec's
envelope-wraps-a-typed-payload shape and keeps the signed-request path in one
place.

The data handlers are plain ``def`` (not ``async def``) on purpose: they do
blocking SQLite I/O, so FastAPI runs them in its worker thread pool and the
single event loop stays free (``/health`` keeps answering even under load). The
storage lock then provides real mutual exclusion between those worker threads.
"""

from __future__ import annotations

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from .. import protocol as P
from .errors import ApiError
from .models import Envelope, RegisterRequest, VerifyRequest
from .service import VaultService
from .storage import Storage

DEFAULT_DB_PATH = "vaultbackup.db"


def create_app(db_path: str = DEFAULT_DB_PATH) -> FastAPI:
    """Application factory so tests can inject a throwaway database path."""
    app = FastAPI(title="Secure Password Vault Backup API", version="1.0.0")
    storage = Storage(db_path)
    service = VaultService(storage)

    app.state.storage = storage
    app.state.service = service

    # ----- cross-cutting: reject oversized bodies before they are parsed ----- #
    @app.middleware("http")
    async def _limit_body_size(request: Request, call_next):
        length = request.headers.get("content-length")
        if length is not None and length.isdigit() and int(length) > P.MAX_REQUEST_BYTES:
            return JSONResponse(
                status_code=413,
                content={
                    "error": {
                        "code": "payload_too_large",
                        "message": f"request body exceeds {P.MAX_REQUEST_BYTES} bytes",
                    }
                },
            )
        return await call_next(request)

    # ----- uniform error envelope for every failure path -------------------- #
    @app.exception_handler(ApiError)
    async def _api_error_handler(_: Request, exc: ApiError) -> JSONResponse:
        return JSONResponse(status_code=exc.status, content=exc.to_dict())

    @app.exception_handler(RequestValidationError)
    async def _validation_handler(_: Request, __: RequestValidationError) -> JSONResponse:
        # Normalise pydantic's 422 {"detail": [...]} into our {"error": {...}}
        # shape (and avoid echoing the submitted input back to the caller).
        return JSONResponse(
            status_code=422,
            content={
                "error": {"code": "invalid_request", "message": "request validation failed"}
            },
        )

    # ----- routes ----------------------------------------------------------- #
    @app.get("/health")
    async def health() -> dict:
        return {"status": "ok"}

    @app.post("/register")
    def register(req: RegisterRequest) -> dict:
        return service.register(req.email, req.public_key, req.key_algorithm)

    @app.post("/verify")
    def verify(req: VerifyRequest) -> dict:
        return service.verify(req.email, req.token)

    @app.post("/vault")
    def vault(env: Envelope) -> dict:
        return service.handle_envelope(env)

    return app
