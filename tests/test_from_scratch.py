"""Guards the project's central claim: the cryptography is implemented here, not imported.

These tests read the source code itself, so the claim cannot silently stop being true.
"""

import ast
from pathlib import Path

import pytest

PACKAGE = Path(__file__).parent.parent / "cipherlink"
SOURCES = sorted(PACKAGE.rglob("*.py"))

# Anything that could perform AES, RSA, hashing, MACs or signatures for us.
FORBIDDEN_MODULES = {
    "hashlib", "hmac", "ssl", "cryptography", "Crypto", "Cryptodome", "nacl", "OpenSSL",
    "rsa", "pyaes", "pycryptodome", "ecdsa", "passlib", "bcrypt", "scrypt", "tink",
}  # fmt: skip


def imported_modules(path: Path) -> set[str]:
    modules = set()
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            modules |= {alias.name.split(".")[0] for alias in node.names}
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            modules.add(node.module.split(".")[0])
    return modules


def test_sources_were_found():
    assert len(SOURCES) > 15


@pytest.mark.parametrize("path", SOURCES, ids=lambda p: str(p.relative_to(PACKAGE)))
def test_application_imports_no_cryptographic_library(path):
    assert imported_modules(path).isdisjoint(FORBIDDEN_MODULES)


@pytest.mark.parametrize("path", SOURCES, ids=lambda p: str(p.relative_to(PACKAGE)))
def test_no_builtin_modular_exponentiation_or_weak_randomness(path):
    tree = ast.parse(path.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            # pow(a, b, m) would hand RSA's core operation to the interpreter.
            assert not (node.func.id == "pow" and len(node.args) == 3), f"{path.name}:{node.lineno}"
    assert "random" not in imported_modules(path)  # `secrets` only: random is not secure


def test_asn1crypto_is_used_only_for_encoding():
    # It is permitted by the project document for X.509/CSR encoding. It must stay confined
    # to the module that builds and parses certificates, and never touch key material.
    users = [p for p in SOURCES if "asn1crypto" in imported_modules(p)]
    assert [p.name for p in users] == ["certificates.py"]


def test_crypto_core_depends_only_on_the_standard_library():
    allowed = {"secrets", "struct", "dataclasses"}
    for path in (PACKAGE / "crypto_core").glob("*.py"):
        outside = {m for m in imported_modules(path) if m not in allowed}
        assert not outside, f"{path.name} imports {outside}"
