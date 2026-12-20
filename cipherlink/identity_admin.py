"""Local administration of identities provisioned under one CipherLink data directory."""

import shutil
import socket
from pathlib import Path

from . import storage
from .ca.authority import CertificateAuthority
from .pki import certificates as pki

MARKER = ".cipherlink-data"


def _state(
    data: Path, ca: CertificateAuthority | None = None
) -> tuple[CertificateAuthority, dict, dict[str, dict]]:
    data = Path(data)
    if not (data / MARKER).is_file():
        raise ValueError(
            "identity management requires a data folder created by `cipherlink setup`"
        )
    ca_directory = data / "ca"
    if not (ca_directory / "ca.key").is_file():
        raise ValueError("no CA found. Run `cipherlink setup` first")

    ca = ca or CertificateAuthority(ca_directory)
    registry = storage.read_json(ca_directory / "registry.json")
    configs: dict[str, dict] = {}
    for identity in registry:
        if not pki.valid_identity(identity) or identity == "ca":
            raise ValueError(f"the CA registry contains an invalid identity: {identity!r}")
        directory = data / identity
        if directory.is_symlink():
            raise ValueError(f"identity directory for '{identity}' must not be a symbolic link")
        config_path = directory / "config.json"
        if not config_path.is_file():
            raise ValueError(f"configuration for registered identity '{identity}' is missing")
        config = storage.read_json(config_path)
        if config.get("identity") != identity:
            raise ValueError(f"configuration in '{identity}' does not match its directory name")
        try:
            config["port"] = int(config["port"])
            config["peers"] = dict(config["peers"])
        except (KeyError, TypeError, ValueError):
            raise ValueError(
                f"configuration for '{identity}' has missing or invalid fields"
            ) from None
        configs[identity] = config
    return ca, registry, configs


def _available_port(used: set[int], start: int) -> int:
    for port in range(max(start, 1), 65536):
        if port in used:
            continue
        with socket.socket() as probe:
            try:
                probe.bind(("127.0.0.1", port))
            except OSError:
                continue
            return port
    raise ValueError("no available local port remains for another instance")


def add_identity(
    data: Path, identity: str, ca: CertificateAuthority | None = None
) -> int:
    """Register and provision an identity; return its local HTTP port."""
    data = Path(data)
    if not pki.valid_identity(identity) or identity == "ca":
        raise ValueError(
            "identity must be lowercase letters, digits, '-' or '_', and cannot be 'ca'"
        )
    ca, registry, configs = _state(data, ca)
    if identity in registry:
        raise ValueError(f"'{identity}' is already registered")

    directory = data / identity
    if directory.exists() or directory.is_symlink():
        raise ValueError(
            f"'{directory}' already exists; move it aside before reusing this identity name"
        )

    ca_config = storage.read_json(data / "ca" / "config.json")
    ports = [config["port"] for config in configs.values()]
    port = _available_port(set(ports), max(ports, default=8000) + 1)
    ca_host = str(ca_config.get("host", "127.0.0.1"))
    if ca_host in {"0.0.0.0", "::"}:
        ca_host = "127.0.0.1"
    ca_url = f"http://{ca_host}:{int(ca_config['port'])}"
    new_url = f"http://127.0.0.1:{port}"

    token = ca.register_identity(identity)
    updated: list[tuple[Path, dict]] = []
    try:
        directory.mkdir()
        storage.write_text(directory / "trusted_ca.crt", ca.certificate)
        new_config = {
            "identity": identity,
            "host": "127.0.0.1",
            "port": port,
            "ca_url": ca_url,
            "peers": {
                peer: f"http://127.0.0.1:{config['port']}"
                for peer, config in configs.items()
            },
            "enrollment_token": token,
            "session_lifetime": 600,
        }
        storage.write_json(directory / "config.json", new_config, secret=True)

        for peer, config in configs.items():
            config_path = data / peer / "config.json"
            old_config = storage.read_json(config_path)
            updated.append((config_path, old_config))
            config["peers"][identity] = new_url
            storage.write_json(config_path, config, secret=True)
    except Exception:
        for path, old_config in updated:
            try:
                storage.write_json(path, old_config, secret=True)
            except OSError:
                pass
        try:
            ca.unregister_identity(identity)
        except Exception:
            pass
        if directory.exists() and not directory.is_symlink():
            shutil.rmtree(directory, ignore_errors=True)
        raise

    return port


def remove_identity(
    data: Path, identity: str, ca: CertificateAuthority | None = None
) -> None:
    """Unregister an identity, remove its peer entries, and delete its local key material."""
    data = Path(data)
    if not pki.valid_identity(identity) or identity == "ca":
        raise ValueError(
            "identity must be lowercase letters, digits, '-' or '_', and cannot be 'ca'"
        )
    ca, registry, configs = _state(data, ca)
    if identity not in registry:
        raise ValueError(f"'{identity}' is not registered")

    directory = data / identity
    if directory.is_symlink():
        raise ValueError(f"refusing to remove symbolic-link identity directory '{directory}'")
    if directory.exists() and directory.resolve().parent != data.resolve():
        raise ValueError(f"refusing to remove identity data outside '{data}'")

    updated: list[tuple[Path, dict]] = []
    try:
        for peer, config in configs.items():
            if peer == identity:
                continue
            config_path = data / peer / "config.json"
            old_config = storage.read_json(config_path)
            updated.append((config_path, old_config))
            config["peers"].pop(identity, None)
            storage.write_json(config_path, config, secret=True)
        ca.unregister_identity(identity)
    except Exception:
        for path, old_config in updated:
            try:
                storage.write_json(path, old_config, secret=True)
            except OSError:
                pass
        raise

    if directory.exists():
        shutil.rmtree(directory)
    backup = data / "ca" / f"registry.{identity}.backup.json"
    if backup.exists():
        backup.unlink()
