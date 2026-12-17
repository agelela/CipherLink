"""HTTP API of the Certificate Authority."""

import base64
import binascii
from pathlib import Path

from fastapi import FastAPI
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel, ConfigDict, Field

from ..errors import AppError, install_error_handlers
from .authority import CertificateAuthority

STATIC = Path(__file__).parent / "static"


class EnrollRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")  # e.g. a stray "private_key" field is refused

    csr: str = Field(min_length=1, max_length=20_000)
    proof: str = Field(pattern=r"^[0-9a-f]{64}$")


class RenewRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    csr: str = Field(min_length=1, max_length=20_000)
    certificate: str = Field(min_length=1, max_length=20_000)
    timestamp: int
    signature: str = Field(min_length=1, max_length=2_000)


def create_app(ca: CertificateAuthority) -> FastAPI:
    app = FastAPI(title="SecureMsg Certificate Authority", version="1.0.0")
    install_error_handlers(app)

    # Handlers are plain `def`: FastAPI runs them in a thread pool, so RSA work
    # does not block the event loop.

    @app.get("/health")
    def health():
        return {"status": "ok", "service": "ca"}

    @app.post("/enroll")
    def enroll(body: EnrollRequest):
        certificate, created = ca.enroll(body.csr, body.proof)
        return JSONResponse({"certificate": certificate}, status_code=201 if created else 200)

    @app.post("/renew")
    def renew(body: RenewRequest):
        try:
            signature = base64.b64decode(body.signature, validate=True)
        except binascii.Error:
            raise AppError(400, "malformed_request", "signature is not valid base64") from None
        renewed = ca.renew(body.csr, body.certificate, body.timestamp, signature)
        return JSONResponse({"certificate": renewed}, status_code=201)

    @app.get("/certificates/{identity}")
    def get_certificate(identity: str):
        return {"identity": identity, "certificate": ca.get_certificate(identity)}

    @app.get("/status")
    def status():
        return ca.status()

    @app.get("/", include_in_schema=False)
    def status_page():
        return FileResponse(STATIC / "index.html")

    return app
