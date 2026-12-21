BLOCK_SIZE = 16
KEY_SIZE = 16
ROUNDS = 10


def gf_mul(a: int, b: int) -> int:
    product = 0
    while b:
        if b & 1:
            product ^= a
        a <<= 1
        if a & 0x100:
            a ^= 0x11B
        b >>= 1
    return product


def _build_sboxes() -> tuple[bytes, bytes]:
    inverse = [0] * 256
    for x in range(1, 256):
        for y in range(1, 256):
            if gf_mul(x, y) == 1:
                inverse[x] = y
                break
    sbox, inv_sbox = bytearray(256), bytearray(256)
    for x in range(256):
        b = inverse[x]
        s = b
        for shift in range(1, 5):
            s ^= ((b << shift) | (b >> (8 - shift))) & 0xFF
        s ^= 0x63
        sbox[x] = s
        inv_sbox[s] = x
    return bytes(sbox), bytes(inv_sbox)


SBOX, INV_SBOX = _build_sboxes()

_MUL = {c: bytes(gf_mul(x, c) for x in range(256)) for c in (2, 3, 9, 11, 13, 14)}

RCON = (0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36)


def expand_key(key: bytes) -> list[bytes]:
    if len(key) != KEY_SIZE:
        raise ValueError("AES-128 requires a 16-byte key")
    words = [list(key[i : i + 4]) for i in range(0, 16, 4)]
    for i in range(4, 4 * (ROUNDS + 1)):
        temp = list(words[i - 1])
        if i % 4 == 0:
            temp = temp[1:] + temp[:1]
            temp = [SBOX[b] for b in temp]
            temp[0] ^= RCON[i // 4 - 1]
        words.append([a ^ b for a, b in zip(words[i - 4], temp, strict=True)])
    return [bytes(sum(words[r : r + 4], [])) for r in range(0, len(words), 4)]


def sub_bytes(state: list[int]) -> list[int]:
    return [SBOX[b] for b in state]


def inv_sub_bytes(state: list[int]) -> list[int]:
    return [INV_SBOX[b] for b in state]


def shift_rows(state: list[int]) -> list[int]:
    return [state[(i + 4 * (i % 4)) % 16] for i in range(16)]


def inv_shift_rows(state: list[int]) -> list[int]:
    return [state[(i - 4 * (i % 4)) % 16] for i in range(16)]


def mix_columns(state: list[int]) -> list[int]:
    m2, m3 = _MUL[2], _MUL[3]
    out = []
    for c in range(0, 16, 4):
        a, b, d, e = state[c : c + 4]
        out += [
            m2[a] ^ m3[b] ^ d ^ e,
            a ^ m2[b] ^ m3[d] ^ e,
            a ^ b ^ m2[d] ^ m3[e],
            m3[a] ^ b ^ d ^ m2[e],
        ]
    return out


def inv_mix_columns(state: list[int]) -> list[int]:
    m9, m11, m13, m14 = _MUL[9], _MUL[11], _MUL[13], _MUL[14]
    out = []
    for c in range(0, 16, 4):
        a, b, d, e = state[c : c + 4]
        out += [
            m14[a] ^ m11[b] ^ m13[d] ^ m9[e],
            m9[a] ^ m14[b] ^ m11[d] ^ m13[e],
            m13[a] ^ m9[b] ^ m14[d] ^ m11[e],
            m11[a] ^ m13[b] ^ m9[d] ^ m14[e],
        ]
    return out


def add_round_key(state: list[int], round_key: bytes) -> list[int]:
    return [s ^ k for s, k in zip(state, round_key, strict=True)]


def encrypt_block(block: bytes, round_keys: list[bytes]) -> bytes:
    if len(block) != BLOCK_SIZE:
        raise ValueError("AES block must be 16 bytes")
    state = add_round_key(list(block), round_keys[0])
    for r in range(1, ROUNDS):
        state = add_round_key(mix_columns(shift_rows(sub_bytes(state))), round_keys[r])
    state = add_round_key(shift_rows(sub_bytes(state)), round_keys[ROUNDS])
    return bytes(state)


def decrypt_block(block: bytes, round_keys: list[bytes]) -> bytes:
    if len(block) != BLOCK_SIZE:
        raise ValueError("AES block must be 16 bytes")
    state = add_round_key(list(block), round_keys[ROUNDS])
    for r in range(ROUNDS - 1, 0, -1):
        state = inv_mix_columns(add_round_key(inv_sub_bytes(inv_shift_rows(state)), round_keys[r]))
    state = add_round_key(inv_sub_bytes(inv_shift_rows(state)), round_keys[0])
    return bytes(state)


def cbc_encrypt(plaintext: bytes, key: bytes, iv: bytes) -> bytes:
    if len(iv) != BLOCK_SIZE or len(plaintext) % BLOCK_SIZE:
        raise ValueError("invalid IV or unpadded plaintext")
    round_keys = expand_key(key)
    out, previous = bytearray(), iv
    for i in range(0, len(plaintext), BLOCK_SIZE):
        mixed = bytes(p ^ c for p, c in zip(plaintext[i : i + 16], previous, strict=True))
        previous = encrypt_block(mixed, round_keys)
        out += previous
    return bytes(out)


def cbc_decrypt(ciphertext: bytes, key: bytes, iv: bytes) -> bytes:
    if len(iv) != BLOCK_SIZE or not ciphertext or len(ciphertext) % BLOCK_SIZE:
        raise ValueError("invalid IV or ciphertext length")
    round_keys = expand_key(key)
    out, previous = bytearray(), iv
    for i in range(0, len(ciphertext), BLOCK_SIZE):
        block = ciphertext[i : i + BLOCK_SIZE]
        out += bytes(p ^ c for p, c in zip(decrypt_block(block, round_keys), previous, strict=True))
        previous = block
    return bytes(out)
