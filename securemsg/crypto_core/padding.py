"""PKCS#7 padding (RFC 5652, section 6.3)."""


class PaddingError(ValueError):
    pass


def pad(data: bytes, block_size: int = 16) -> bytes:
    """Append n bytes of value n. A full block is added if data is already aligned."""
    n = block_size - len(data) % block_size
    return data + bytes([n]) * n


def unpad(data: bytes, block_size: int = 16) -> bytes:
    if not data or len(data) % block_size:
        raise PaddingError("invalid padded length")
    n = data[-1]
    if not 1 <= n <= block_size or data[-n:] != bytes([n]) * n:
        raise PaddingError("invalid padding bytes")
    return data[:-n]
