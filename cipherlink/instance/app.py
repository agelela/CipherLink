"""HTTP API of a messaging instance: peer-facing routes plus the local GUI."""

import logging
import threading
from contextlib import asynccontextmanager
from dataclasses import replace
from pathlib import Path

import httpx
from fastapi import APIRouter, Depends, FastAPI, Request
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field

from .. import storage
from ..errors import AppError, install_error_handlers
from .identity import Activity, Config, Identity
from .messaging import MAX_MESSAGE_CHARS, Messenger

log = logging.getLogger("cipherlink.instance")
STATIC = Path(__file__).parent / "static"
LOOPBACK_CLIENTS = {"127.0.0.1", "::1"}
LOOPBACK_HOSTNAMES = {"127.0.0.1", "localhost", "::1"}


class Handshake(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    version: int = Field(ge=1, le=1)
    session_id: str = Field(pattern=r"^[0-9a-f]{32}$")
    sender: str = Field(pattern=r"^[a-z0-9][a-z0-9_-]{0,31}$")
    recipient: str = Field(pattern=r"^[a-z0-9][a-z0-9_-]{0,31}$")
    timestamp: int
    sender_fingerprint: str = Field(pattern=r"^[0-9a-f]{64}$")
    recipient_fingerprint: str = Field(pattern=r"^[0-9a-f]{64}$")
    encrypted_key: str = Field(min_length=1, max_length=2_000)
    signature: str = Field(min_length=1, max_length=2_000)


class EncryptedMessage(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    version: int = Field(ge=1, le=1)
    session_id: str = Field(pattern=r"^[0-9a-f]{32}$")
    sender: str = Field(pattern=r"^[a-z0-9][a-z0-9_-]{0,31}$")
    recipient: str = Field(pattern=r"^[a-z0-9][a-z0-9_-]{0,31}$")
    seq: int = Field(ge=1)
    iv: str = Field(min_length=1, max_length=64)
    ciphertext: str = Field(min_length=1, max_length=100_000)
    tag: str = Field(min_length=1, max_length=128)


class SendRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    recipient: str = Field(min_length=1, max_length=32)
    text: str = Field(min_length=1, max_length=MAX_MESSAGE_CHARS)


class PeerRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    peer: str = Field(min_length=1, max_length=32)


def local_only(request: Request) -> None:
    """Guard for the GUI's API, which can read plaintext and send as this identity."""
    client = request.client.host if request.client else None
    if client not in LOOPBACK_CLIENTS or request.url.hostname not in LOOPBACK_HOSTNAMES:
        raise AppError(403, "local_only", "this interface is only available on this computer")
    # A custom header cannot be added by a cross-site form, which blocks CSRF.
    if request.method != "GET" and request.headers.get("x-cipherlink-ui") != "1":
        raise AppError(403, "local_only", "missing GUI request header")


def create_app(directory: Path, http=None, initialize_on_startup: bool = True) -> FastAPI:
    directory = Path(directory)
    config = Config.load(directory / "config.json")
    http = http or httpx.Client(timeout=httpx.Timeout(10.0, connect=3.0), trust_env=False)
    activity = Activity()
    identity = Identity(directory, config, http, activity)
    messenger = Messenger(identity, http, activity)
    config_lock = threading.Lock()
    identity_removed = False

    def refresh_peer_config() -> bool:
        """Reload the local peer list after CA-side identity changes."""
        nonlocal config, identity_removed
        with config_lock:
            if identity_removed:
                return False
            config_path = directory / "config.json"
            if not config_path.is_file():
                identity_removed = True
                for peer in config.peers:
                    messenger.forget_peer(peer)
                activity.add("This identity was removed from the Certificate Authority", "warn")
                return False

            updated = Config.load(config_path)
            if (
                updated.identity != config.identity
                or updated.host != config.host
                or updated.port != config.port
                or updated.ca_url != config.ca_url
                or updated.enrollment_token != config.enrollment_token
                or updated.session_lifetime != config.session_lifetime
            ):
                identity_removed = True
                for peer in config.peers:
                    messenger.forget_peer(peer)
                activity.add("This identity's local configuration was replaced", "warn")
                return False

            changed_peers = {
                peer
                for peer, url in config.peers.items()
                if updated.peers.get(peer) != url
            }
            if updated.peers != config.peers:
                config = replace(config, peers=updated.peers)
                identity.config = config
                messenger.config = config
                for peer in changed_peers:
                    messenger.forget_peer(peer)
                activity.add("Recipient list updated from the local identity configuration")
            return True

    def initialize() -> None:
        """Startup check: generate keys if needed, then enroll or renew if needed."""
        try:
            identity.ensure_certificate()
        except AppError as exc:
            activity.add(f"Initialization incomplete: {exc.message}", "error")
        except storage.StorageError as exc:
            activity.add(f"Initialization failed: {exc}", "error")

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        if initialize_on_startup:
            threading.Thread(target=initialize, daemon=True).start()
        yield

    app = FastAPI(
        title=f"CipherLink instance: {config.identity}", version="1.0.0", lifespan=lifespan
    )
    app.state.identity, app.state.messenger, app.state.initialize = identity, messenger, initialize
    install_error_handlers(app)

    @app.exception_handler(storage.StorageError)
    async def storage_error(request: Request, exc: storage.StorageError):
        return JSONResponse(
            {"error": {"code": "local_storage_error", "message": "local data is unreadable"}},
            status_code=500,
        )

    # --- routes used by peers ------------------------------------------------------------

    @app.get("/health")
    def health():
        if not refresh_peer_config():
            raise AppError(410, "identity_removed", "this identity has been removed")
        return {"status": "ok", "service": "instance", "identity": config.identity}

    @app.get("/identity")
    def get_identity():
        if not refresh_peer_config():
            raise AppError(410, "identity_removed", "this identity has been removed")
        return {"identity": config.identity}

    @app.get("/certificate/status")
    def certificate_status():
        if not refresh_peer_config():
            raise AppError(410, "identity_removed", "this identity has been removed")
        return identity.status()

    @app.post("/handshake", status_code=201)
    def handshake(body: Handshake):
        if not refresh_peer_config():
            raise AppError(410, "identity_removed", "this identity has been removed")
        return messenger.accept_handshake(body.model_dump())

    @app.post("/messages", status_code=201)
    def messages(body: EncryptedMessage):
        if not refresh_peer_config():
            raise AppError(410, "identity_removed", "this identity has been removed")
        return messenger.accept_message(body.model_dump())

    # --- routes used by this instance's own GUI -------------------------------------------

    ui = APIRouter(prefix="/ui/api", dependencies=[Depends(local_only)], include_in_schema=False)

    def reachable(url: str) -> bool:
        try:
            return http.request("GET", url + "/health", timeout=1.0).status_code == 200
        except httpx.HTTPError:
            return False

    @ui.get("/state")
    def state():
        active = refresh_peer_config()
        sessions = messenger.sessions()
        return {
            "identity": config.identity,
            "identity_removed": not active,
            "endpoint": f"http://{config.host}:{config.port}",
            "ca": {"url": config.ca_url, "online": reachable(config.ca_url)},
            "certificate": identity.status(),
            "peers": [
                {
                    "identity": peer,
                    "url": url,
                    "online": reachable(url),
                    "session_expires_at": sessions.get(peer),
                }
                for peer, url in (config.peers.items() if active else [])
            ],
            "messages": messenger.history(),
            "activity": activity.list(),
        }

    @ui.post("/send", status_code=201)
    def send(body: SendRequest):
        if not refresh_peer_config():
            raise AppError(410, "identity_removed", "this identity has been removed")
        return messenger.send(body.recipient, body.text)

    @ui.post("/renew")
    def renew():
        if not refresh_peer_config():
            raise AppError(410, "identity_removed", "this identity has been removed")
        identity.renew_now()
        return identity.status()

    @ui.post("/verify")
    def verify(body: PeerRequest):
        if not refresh_peer_config():
            raise AppError(410, "identity_removed", "this identity has been removed")
        return identity.fetch_peer_certificate(body.peer).to_public_dict()

    @ui.post("/end-session")
    def end_session(body: PeerRequest):
        if not refresh_peer_config():
            raise AppError(410, "identity_removed", "this identity has been removed")
        messenger.end_session(body.peer)
        return {"status": "ok"}

    app.include_router(ui)
    app.mount("/static", StaticFiles(directory=STATIC, check_dir=False), name="static")

    @app.get("/", include_in_schema=False, dependencies=[Depends(local_only)])
    def index():
        return FileResponse(STATIC / "index.html")

    return app
