import pytest

from cipherlink.crypto_core import rsa


# RSA-2048 key generation is the slow part of the suite, so keys are shared per test run.
@pytest.fixture(scope="session")
def rsa_key():
    return rsa.generate_keypair()


@pytest.fixture(scope="session")
def other_rsa_key():
    return rsa.generate_keypair()


@pytest.fixture(scope="session")
def ca_key():
    return rsa.generate_keypair()
