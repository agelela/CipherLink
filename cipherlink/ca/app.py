"""HTTP API of the Certificate Authority."""

import base64
import binascii
import threading
import time
from pathlib import Path

from fastapi import Depends, FastAPI, Request
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel, ConfigDict, Field

from .. import storage
from ..errors import AppError, install_error_handlers
from ..identity_admin import add_identity, remove_identity
from .authority import CertificateAuthority

STATIC = Path(__file__).parent / "static"
LOOPBACK_CLIENTS = {"127.0.0.1", "::1"}
LOOPBACK_HOSTNAMES = {"127.0.0.1", "localhost", "::1"}


class IdentityRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    identity: str = Field(pattern=r"^[a-z0-9][a-z0-9_-]{0,31}$")


def local_admin_only(request: Request) -> None:
    """Restrict CA identity changes to this computer and protect them from cross-site forms."""
    client = request.client.host if request.client else None
    if client not in LOOPBACK_CLIENTS or request.url.hostname not in LOOPBACK_HOSTNAMES:
        raise AppError(403, "local_only", "identity administration is only available locally")
    if request.headers.get("x-cipherlink-ui") != "1":
        raise AppError(403, "local_only", "missing GUI request header")


def _start_instance_service(app: FastAPI, identity: str, port: int) -> str:
    """Start a new local instance and wait for its first certificate enrollment."""
    import httpx
    import uvicorn

    from ..instance.app import create_app as create_instance_app

    instance_app = create_instance_app(app.state.data_directory / identity)
    server = uvicorn.Server(
        uvicorn.Config(
            instance_app,
            host="127.0.0.1",
            port=port,
            log_level="warning",
            access_log=False,
        )
    )
    thread = threading.Thread(target=server.run, name=f"cipherlink-{identity}", daemon=True)
    thread.start()

    url = f"http://127.0.0.1:{port}"
    deadline = time.monotonic() + 45
    with httpx.Client(timeout=1.0, trust_env=False) as client:
        while time.monotonic() < deadline:
            if not thread.is_alive():
                break
            try:
                health = client.get(url + "/health")
                certificate = client.get(url + "/certificate/status")
                if (
                    health.status_code == 200
                    and health.json().get("identity") == identity
                    and certificate.status_code == 200
                    and certificate.json().get("state") == "valid"
                ):
                    app.state.managed_instances[identity] = {
                        "server": server,
                        "thread": thread,
                        "url": url,
                    }
                    return url
            except (httpx.HTTPError, ValueError):
                pass
            time.sleep(0.1)

    server.should_exit = True
    thread.join(timeout=5)
    raise RuntimeError(f"instance '{identity}' did not start and enroll within 45 seconds")


def _stop_managed_instance(app: FastAPI, identity: str) -> None:
    managed = app.state.managed_instances.get(identity)
    if managed is None:
        return
    managed["server"].should_exit = True
    managed["thread"].join(timeout=5)
    if managed["thread"].is_alive():
        raise RuntimeError(f"instance '{identity}' did not stop")
    app.state.managed_instances.pop(identity, None)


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
    app = FastAPI(title="CipherLink Certificate Authority", version="1.0.0")
    app.state.data_directory = ca.directory.parent
    app.state.managed_instances = {}
    app.state.identity_admin_lock = threading.Lock()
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

    @app.post("/admin/identities", status_code=201, dependencies=[Depends(local_admin_only)])
    def create_identity(body: IdentityRequest):
        if body.identity == "ca":
            raise AppError(400, "invalid_identity", "'ca' is reserved")
        try:
            with app.state.identity_admin_lock:
                port = add_identity(ca.directory.parent, body.identity, ca)
                try:
                    url = _start_instance_service(app, body.identity, port)
                except Exception:
                    remove_identity(ca.directory.parent, body.identity, ca)
                    raise
        except ValueError as exc:
            raise AppError(409, "identity_management_failed", str(exc)) from None
        except (storage.StorageError, OSError) as exc:
            raise AppError(500, "identity_management_failed", str(exc)) from None
        except RuntimeError as exc:
            raise AppError(503, "instance_start_failed", str(exc)) from None
        return {"identity": body.identity, "port": port, "url": url}

    @app.delete("/admin/identities/{identity}", dependencies=[Depends(local_admin_only)])
    def delete_identity(identity: str):
        if identity == "ca":
            raise AppError(400, "invalid_identity", "'ca' is reserved")
        try:
            with app.state.identity_admin_lock:
                remove_identity(ca.directory.parent, identity, ca)
                _stop_managed_instance(app, identity)
        except ValueError as exc:
            raise AppError(409, "identity_management_failed", str(exc)) from None
        except (storage.StorageError, OSError) as exc:
            raise AppError(500, "identity_management_failed", str(exc)) from None
        except RuntimeError as exc:
            raise AppError(503, "instance_stop_failed", str(exc)) from None
        return {"identity": identity, "status": "removed"}

    @app.get("/", include_in_schema=False)
    def status_page():
        return FileResponse(STATIC / "index.html")

    return app
