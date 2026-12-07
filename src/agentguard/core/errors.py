"""API exception types and handlers."""

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse


class GuardBlocked(Exception):
    """Raised when enforce mode blocks unsafe content."""

    def __init__(self, code: str, message: str, details: dict[str, object] | None = None) -> None:
        self.code, self.message, self.details = code, message, details or {}


def install_error_handlers(app: FastAPI) -> None:
    """Install stable, non-leaking error responses."""

    @app.exception_handler(GuardBlocked)
    async def blocked_handler(_: Request, exc: GuardBlocked) -> JSONResponse:
        return JSONResponse(status_code=403, content={"error": {"code": exc.code, "message": exc.message, "details": exc.details}})

    @app.exception_handler(RequestValidationError)
    async def validation_handler(_: Request, exc: RequestValidationError) -> JSONResponse:
        return JSONResponse(status_code=422, content={"error": {"code": "validation_error", "message": "Request validation failed", "details": exc.errors()}})

    @app.exception_handler(HTTPException)
    async def http_handler(_: Request, exc: HTTPException) -> JSONResponse:
        detail = exc.detail if isinstance(exc.detail, dict) else {"message": str(exc.detail)}
        code = str(detail.pop("code", "http_error"))
        message = str(detail.pop("message", "Request failed"))
        return JSONResponse(status_code=exc.status_code, content={"error": {"code": code, "message": message, "details": detail}}, headers=exc.headers)
