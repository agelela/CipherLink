"""The command line helpers: setup, safety checks, and the demo tamper tool."""

import pytest

from cipherlink import cli, storage
from cipherlink.pki import certificates as pki


def test_tamper_always_breaks_the_signature_and_nothing_else(ca_key, rsa_key):
    # Many certificates with different serials and lengths: the result must never vary.
    root = pki.create_root_certificate("Test Root CA", ca_key)
    for name in ["a", "martin", "ahmad", "x" * 30, "node-1", "n_2"] * 4:
        genuine = pki.issue_certificate(name, rsa_key.public_key, root, ca_key, 3600)
        pki.verify_certificate(genuine, root, name)
        with pytest.raises(pki.InvalidSignature):
            pki.verify_certificate(cli.corrupt_signature(genuine), root, name)


def test_setup_creates_ca_and_provisions_trust(tmp_path, capsys):
    data = tmp_path / "data"
    assert cli.main(["--data", str(data), "setup", "--identities", "ann", "ben", "cy"]) == 0
    root = (data / "ca" / "ca.crt").read_text()
    for name in ("ann", "ben", "cy"):
        assert (data / name / "trusted_ca.crt").read_text() == root  # provisioned out of band
        config = storage.read_json(data / name / "config.json")
        assert config["identity"] == name and len(config["peers"]) == 2
        assert not (data / name / "private.key").exists()  # endpoints generate their own, later
    assert pki.read_unverified(root).fingerprint in capsys.readouterr().out


def test_setup_refuses_to_overwrite_without_force(tmp_path):
    data = tmp_path / "data"
    assert cli.main(["--data", str(data), "setup", "--identities", "ann", "ben"]) == 0
    assert cli.main(["--data", str(data), "setup", "--identities", "ann", "ben"]) == 1
    assert (data / "ca" / "ca.key").exists()


def test_setup_force_refuses_a_folder_it_did_not_create(tmp_path):
    precious = tmp_path / "my-documents"
    precious.mkdir()
    (precious / "thesis.txt").write_text("do not delete")
    assert cli.main(["--data", str(precious), "setup", "--force"]) == 1
    assert (precious / "thesis.txt").read_text() == "do not delete"


def test_commands_without_setup_fail_cleanly(tmp_path, capsys):
    assert cli.main(["--data", str(tmp_path), "ca"]) == 1
    assert cli.main(["--data", str(tmp_path), "instance", "ahmad"]) == 1
    assert "setup" in capsys.readouterr().out
