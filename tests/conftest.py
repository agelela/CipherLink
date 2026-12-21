import pytest

from cipherlink.crypto_core import rsa


@pytest.fixture(scope="session")
def rsa_key():
    return rsa.generate_keypair()


@pytest.fixture(scope="session")
def other_rsa_key():
    return rsa.generate_keypair()


@pytest.fixture(scope="session")
def ca_key():
    return rsa.generate_keypair()
