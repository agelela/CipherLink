"""Replay and forge messages against a running instance, to demonstrate integrity protection.

Usage:  uv run python scripts/attack_demo.py [martin_port]

It reads the last encrypted message that the instance received (the exact bytes that crossed
the network; this needs no keys), then:
  1. sends it again               -> expect 409 replay_detected
  2. alters the tag and sequence  -> expect 401 integrity_failure
  3. alters one ciphertext byte   -> expect 401 integrity_failure
Nothing here has any key. It can only do what a network attacker could do.
"""

import base64
import sys

import httpx


def main() -> int:
    port = sys.argv[1] if len(sys.argv) > 1 else "8002"
    base = f"http://127.0.0.1:{port}"
    client = httpx.Client(timeout=10, trust_env=False)

    try:
        state = client.get(base + "/ui/api/state").json()
    except httpx.HTTPError:
        print(f"Cannot reach an instance at {base}. Start it first (see the README).")
        return 1
    received = [m for m in state["messages"] if m["direction"] == "received"]
    if not received:
        print("The instance has not received a message yet. Send one first.")
        return 1
    genuine = received[-1]["wire"]

    ciphertext = bytearray(base64.b64decode(genuine["ciphertext"]))
    ciphertext[0] ^= 1
    attacks = {
        "1. replay of a genuine message": genuine,
        "2. forged tag and sequence number": genuine | {"seq": 99, "tag": "A" * 43 + "="},
        "3. one flipped ciphertext bit": genuine
        | {"ciphertext": base64.b64encode(ciphertext).decode()},
    }
    for name, payload in attacks.items():
        response = client.post(base + "/messages", json=payload)
        error = response.json().get("error", {})
        print(f"{name:<36} -> HTTP {response.status_code} {error.get('code', '')}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
