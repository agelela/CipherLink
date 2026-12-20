"""Command line entry point for setup, identity management, CA, instance and demo commands."""

import argparse
import logging
import shutil
import sys
from pathlib import Path

from . import storage
from .ca.authority import DEFAULT_VALIDITY_SECONDS, CertificateAuthority
from .identity_admin import add_identity, remove_identity
from .pki import certificates as pki

DEFAULT_DATA = Path("data")
MARKER = ".cipherlink-data"  # lets `setup --force` refuse to delete a folder it did not create


def cmd_setup(args) -> int:
    data = Path(args.data)
    if data.exists() and any(data.iterdir()):
        if not args.force:
            print(f"'{data}' already exists. Use --force to delete it and start over.")
            return 1
        if not (data / MARKER).exists():
            print(f"'{data}' was not created by this tool; refusing to delete it.")
            return 1
        shutil.rmtree(data)
    data.mkdir(parents=True, exist_ok=True)
    (data / MARKER).write_text("created by `cipherlink setup`\n")

    print("Generating the CA key pair (RSA-2048, from scratch; this can take a few seconds) ...")
    ca = CertificateAuthority.initialize(data / "ca")
    storage.write_json(data / "ca" / "config.json", {"host": "127.0.0.1", "port": args.ca_port})
    root_info = pki.read_unverified(ca.certificate)

    names = args.identities
    ports = {name: args.first_port + i for i, name in enumerate(names)}
    for name in names:
        token = ca.register_identity(name)
        directory = data / name
        # Out-of-band trust provisioning: the root certificate is copied in here, once.
        # Instances never download it from the network.
        storage.write_text(directory / "trusted_ca.crt", ca.certificate)
        storage.write_json(
            directory / "config.json",
            {
                "identity": name,
                "host": "127.0.0.1",
                "port": ports[name],
                "ca_url": f"http://127.0.0.1:{args.ca_port}",
                "peers": {p: f"http://127.0.0.1:{ports[p]}" for p in names if p != name},
                "enrollment_token": token,
                "session_lifetime": 600,
            },
            secret=True,
        )
    print(f"\nCA root certificate fingerprint (SHA-256): {root_info.fingerprint}")
    print(f"Provisioned into: {', '.join(str(data / n) for n in names)}\n")
    print("Start each of these in its own terminal:")
    print(f"  uv run cipherlink ca                 -> http://127.0.0.1:{args.ca_port}")
    for name in names:
        print(f"  uv run cipherlink instance {name:<8} -> http://127.0.0.1:{ports[name]}")
    return 0


def cmd_identity_add(args) -> int:
    port = add_identity(Path(args.data), args.name)
    print(
        f"Added '{args.name}' on port {port}. "
        "Its key and certificate will be created at first start."
    )
    return 0


def cmd_identity_remove(args) -> int:
    remove_identity(Path(args.data), args.name)
    print(
        f"Removed '{args.name}' from the CA and deleted its local key, certificate, "
        "and configuration."
    )
    print("Running instances reload their recipient lists automatically.")
    return 0


def _serve(app, host: str, port: int) -> int:
    import uvicorn

    uvicorn.run(app, host=host, port=port, log_level="info")
    return 0


def cmd_ca(args) -> int:
    from .ca.app import create_app

    directory = Path(args.data) / "ca"
    if not (directory / "ca.key").exists():
        print("No CA found. Run `cipherlink setup` first.")
        return 1
    ca = CertificateAuthority(directory, validity_seconds=args.validity)
    config = storage.read_json(directory / "config.json")
    print(f"CA starting; certificates will be valid for {args.validity} seconds")
    return _serve(create_app(ca), config["host"], config["port"])


def cmd_instance(args) -> int:
    from .instance.app import create_app
    from .instance.identity import Config

    directory = Path(args.data) / args.name
    if not (directory / "config.json").exists():
        print(f"No instance '{args.name}'. Run `cipherlink setup` first.")
        return 1
    config = Config.load(directory / "config.json")
    return _serve(create_app(directory), config.host, config.port)


def corrupt_signature(certificate_pem: str) -> str:
    """Alter one character inside the CA's signature, the last 256 bytes of the certificate.

    The certificate still parses, but its signature no longer verifies, which is the
    "forged or altered certificate" case. Changing anything earlier could instead break
    the encoding, which would demonstrate a different failure.
    """
    lines = certificate_pem.splitlines()
    # The last line is the END marker; the line before it is shorter and may hold padding.
    # Three lines from the end is always whole base64 lines inside the signature.
    index = len(lines) - 3
    line = lines[index]
    lines[index] = line[:10] + ("A" if line[10] != "A" else "B") + line[11:]
    return "\n".join(lines) + "\n"


def cmd_demo(args) -> int:
    """Helpers that make the failure cases demonstrable. They edit only the CA's records."""
    path = Path(args.data) / "ca" / "registry.json"
    backup = Path(args.data) / "ca" / f"registry.{args.name}.backup.json"
    registry = storage.read_json(path)
    record = registry.get(args.name)
    if args.action == "tamper":
        if not record or not record["certificate"]:
            print(f"'{args.name}' has no certificate at the CA.")
            return 1
        storage.write_json(backup, {"certificate": record["certificate"]})
        record["certificate"] = corrupt_signature(record["certificate"])
        print(f"The CA's stored certificate for '{args.name}' now has an altered signature.")
        print(f"Undo with: uv run cipherlink demo restore {args.name}")
    else:
        if not backup.exists():
            print("Nothing to restore.")
            return 1
        record["certificate"] = storage.read_json(backup)["certificate"]
        backup.unlink()
        print(f"Restored the original certificate for '{args.name}'.")
    storage.write_json(path, registry, secret=True)
    return 0


def main(argv: list[str] | None = None) -> int:
    logging.basicConfig(
        level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s"
    )
    parser = argparse.ArgumentParser(prog="cipherlink", description=__doc__)
    parser.add_argument("--data", default=str(DEFAULT_DATA), help="data folder (default: ./data)")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("setup", help="create the CA and provision two or more instances")
    p.add_argument("--force", action="store_true", help="delete existing data and start over")
    p.add_argument("--identities", nargs="+", default=["ahmad", "martin"], metavar="NAME")
    p.add_argument("--ca-port", type=int, default=8000)
    p.add_argument("--first-port", type=int, default=8001)
    p.set_defaults(func=cmd_setup)

    p = sub.add_parser("ca", help="run the Certificate Authority")
    p.add_argument(
        "--validity",
        type=int,
        default=DEFAULT_VALIDITY_SECONDS,
        help="lifetime of issued certificates in seconds (use e.g. 120 to demo expiry)",
    )
    p.set_defaults(func=cmd_ca)

    p = sub.add_parser("instance", help="run a messaging instance")
    p.add_argument("name")
    p.set_defaults(func=cmd_instance)

    identity_parser = sub.add_parser(
        "identity", help="add or remove a local messaging identity"
    )
    identity_sub = identity_parser.add_subparsers(dest="identity_action", required=True)
    p = identity_sub.add_parser("add", help="authorize and provision a new identity")
    p.add_argument("name")
    p.set_defaults(func=cmd_identity_add)
    p = identity_sub.add_parser("remove", help="remove an identity and its local keys")
    p.add_argument("name")
    p.set_defaults(func=cmd_identity_remove)

    p = sub.add_parser("demo", help="break or repair a certificate at the CA, for demonstrations")
    p.add_argument("action", choices=["tamper", "restore"])
    p.add_argument("name")
    p.set_defaults(func=cmd_demo)

    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except (storage.StorageError, ValueError, OSError) as exc:
        print(f"error: {exc}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
