"""Tests for ML-DSA support in the command-line tools."""

import base64
import json
import os
import shutil
import subprocess  # nosec
import sys

import pytest

# Allow tests to be run from within the project base.
if os.path.exists("src"):
    sys.path.append("src")
if os.path.exists("../src"):
    sys.path.append("../src")

from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import serialization

import scitokens
from scitokens.tools import admin_create_key, verify_token
from scitokens.utils import algorithms
from scitokens.utils.errors import UnsupportedKeyException

MLDSA_ALGS = list(algorithms.MLDSA_PARAMS)
PUB_LEN = {alg: params[0] for alg, params in algorithms.MLDSA_PARAMS.items()}
SEED_ONLY_PKCS8_LEN = 54  # DER length of a seed-only ML-DSA PKCS#8 key


def b64url_decode(data):
    return base64.urlsafe_b64decode(data + "=" * (-len(data) % 4))


def run_tool(module, *args, check=True):
    env = dict(os.environ)
    env["PYTHONPATH"] = os.pathsep.join(sys.path)
    proc = subprocess.run([sys.executable, "-m", module] + list(args),
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)  # nosec
    if check:
        assert proc.returncode == 0, proc.stderr.decode()
    return proc


def create_key(*args, check=True):
    return run_tool("scitokens.tools.admin_create_key", *args, check=check)


def pem_der_len(pem):
    body = b"".join(line for line in pem.splitlines() if line and not line.startswith(b"-----"))
    return len(base64.b64decode(body))


@pytest.mark.mldsa
@pytest.mark.parametrize("alg", MLDSA_ALGS)
def test_create_jwks_public(alg):
    out = create_key("--create-keys", "--alg", alg, "--jwks-public").stdout
    keys = json.loads(out)["keys"]
    assert len(keys) == 1
    jwk = keys[0]
    assert set(jwk) == {"alg", "kty", "use", "kid", "pub"}
    assert jwk["kty"] == "AKP" and jwk["alg"] == alg and jwk["use"] == "sig"
    # New ML-DSA keys use the full RFC 7638 thumbprint as their kid
    assert jwk["kid"] == algorithms.akp_jwk_thumbprint(alg, b64url_decode(jwk["pub"]))
    assert len(b64url_decode(jwk["pub"])) == PUB_LEN[alg]
    # A public JWK from the tool loads as an issuer key
    key = algorithms.public_key_from_akp_jwk(jwk)
    assert algorithms.algorithm_for_public_key(key) == alg


@pytest.mark.mldsa
def test_create_jwks_private():
    jwk = json.loads(create_key("--create-keys", "--alg", "ML-DSA-44", "--jwks-private").stdout)["keys"][0]
    assert set(jwk) == {"alg", "kty", "use", "kid", "pub", "priv"}
    assert len(b64url_decode(jwk["priv"])) == 32
    key = algorithms.MLDSAAlgorithm("ML-DSA-44").from_jwk(jwk)
    assert key.private_bytes_raw() == b64url_decode(jwk["priv"])
    # The issuer path refuses a JWK that carries a private key
    with pytest.raises(UnsupportedKeyException):
        algorithms.public_key_from_akp_jwk(jwk)


@pytest.mark.mldsa
@pytest.mark.parametrize("alg", MLDSA_ALGS)
def test_pem_private_is_seed_only_pkcs8(alg, tmp_path):
    pem = create_key("--create-keys", "--alg", alg, "--pem-private").stdout
    assert pem.startswith(b"-----BEGIN PRIVATE KEY-----")
    assert pem_der_len(pem) == SEED_ONLY_PKCS8_LEN
    key = serialization.load_pem_private_key(pem, password=None, backend=default_backend())
    assert algorithms.algorithm_for_private_key(key) == alg

    # Feeding the PEM back in, without --alg, gives the same JWKs
    keyfile = tmp_path / "key.pem"
    keyfile.write_bytes(pem)
    public_jwk = json.loads(create_key("--private-keyfile", str(keyfile), "--jwks-public").stdout)["keys"][0]
    private_jwk = json.loads(create_key("--private-keyfile", str(keyfile), "--jwks-private").stdout)["keys"][0]
    impl = algorithms.MLDSAAlgorithm(alg)
    assert public_jwk["pub"] == impl.to_jwk(key.public_key(), as_dict=True)["pub"]
    assert private_jwk["priv"] == impl.to_jwk(key, as_dict=True)["priv"]
    assert public_jwk["kid"] == private_jwk["kid"]
    # And the same PEM again
    assert create_key("--private-keyfile", str(keyfile), "--pem-private").stdout == pem


@pytest.mark.mldsa
def test_pem_public_and_public_keyfile(tmp_path):
    pem = create_key("--create-keys", "--alg", "ML-DSA-65", "--pem-public").stdout
    assert pem.startswith(b"-----BEGIN PUBLIC KEY-----")
    key = serialization.load_pem_public_key(pem, backend=default_backend())
    assert algorithms.algorithm_for_public_key(key) == "ML-DSA-65"
    keyfile = tmp_path / "pub.pem"
    keyfile.write_bytes(pem)
    jwk = json.loads(create_key("--public-keyfile", str(keyfile), "--jwks-public").stdout)["keys"][0]
    assert jwk["alg"] == "ML-DSA-65"
    # Asking for a different algorithm than the key is an error
    proc = create_key("--public-keyfile", str(keyfile), "--alg", "ML-DSA-44", "--jwks-public", check=False)
    assert proc.returncode != 0
    assert b"ML-DSA-65" in proc.stderr


def test_ec_alg_conflict():
    proc = create_key("--create-keys", "--ec", "--alg", "RS256", "--jwks-public", check=False)
    assert proc.returncode != 0
    assert b"conflicts" in proc.stderr
    # --ec with --alg ES256 is fine
    jwk = json.loads(create_key("--create-keys", "--ec", "--alg", "ES256", "--jwks-public").stdout)["keys"][0]
    assert jwk["kty"] == "EC"


def test_mldsa_unavailable_exit(monkeypatch, capsys):
    monkeypatch.setattr(algorithms, "_MLDSA_SUPPORTED", False)
    monkeypatch.setattr(algorithms, "_MLDSA_MODULE", None)
    monkeypatch.setattr(algorithms, "_REGISTERED", algorithms._REGISTERED)
    monkeypatch.setattr(sys, "argv", ["scitokens-admin-create-key", "--create-keys", "--alg", "ML-DSA-44",
                                      "--jwks-public"])
    with pytest.raises(SystemExit) as excinfo:
        admin_create_key.main()
    assert excinfo.value.code != 0
    assert "ML-DSA-44 is not available" in capsys.readouterr().err


def _openssl_mldsa_key(tmp_path):
    openssl = shutil.which("openssl")
    if not openssl:
        pytest.skip("openssl not found")
    keyfile = tmp_path / "openssl_default.pem"
    proc = subprocess.run([openssl, "genpkey", "-algorithm", "ML-DSA-44", "-out", str(keyfile)],
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE)  # nosec
    if proc.returncode != 0:
        pytest.skip("openssl cannot generate ML-DSA keys (needs OpenSSL 3.5+)")
    return keyfile


@pytest.mark.mldsa
def test_openssl_default_format_hint(tmp_path):
    keyfile = _openssl_mldsa_key(tmp_path)
    if pem_der_len(keyfile.read_bytes()) == SEED_ONLY_PKCS8_LEN:
        pytest.skip("this openssl writes seed-only ML-DSA keys by default")
    proc = create_key("--private-keyfile", str(keyfile), "--jwks-public", check=False)
    assert proc.returncode != 0
    assert b"seed-only" in proc.stderr
    assert b"Traceback" not in proc.stderr

    proc = run_tool("scitokens.tools.admin_create_token", "--keyfile", str(keyfile), "--issuer",
                    "https://issuer.example.com", "scope=read:/", check=False)
    assert proc.returncode != 0
    assert b"seed-only" in proc.stderr


@pytest.mark.mldsa
def test_openssl_seed_only_key_loads(tmp_path):
    keyfile = _openssl_mldsa_key(tmp_path)
    seedfile = tmp_path / "seed.pem"
    proc = subprocess.run([shutil.which("openssl"), "pkey", "-in", str(keyfile), "-provparam",
                           "ml-dsa.output_formats=seed-only", "-out", str(seedfile)],
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE)  # nosec
    if proc.returncode != 0:
        pytest.skip("openssl cannot write seed-only ML-DSA keys")
    jwk = json.loads(create_key("--private-keyfile", str(seedfile), "--jwks-public").stdout)["keys"][0]
    assert jwk["alg"] == "ML-DSA-44"


@pytest.mark.mldsa
def test_admin_create_token_mldsa(tmp_path):
    pem = create_key("--create-keys", "--alg", "ML-DSA-44", "--pem-private").stdout
    keyfile = tmp_path / "key.pem"
    keyfile.write_bytes(pem)
    proc = run_tool("scitokens.tools.admin_create_token", "--keyfile", str(keyfile), "--key_id", "abcd",
                    "--issuer", "https://issuer.example.com", "scope=read:/")
    serialized = proc.stdout.decode().strip()
    key = serialization.load_pem_private_key(pem, password=None, backend=default_backend())
    public = key.public_key().public_bytes(serialization.Encoding.PEM,
                                           serialization.PublicFormat.SubjectPublicKeyInfo)
    token = scitokens.SciToken.deserialize(serialized, public_key=public)
    assert token["scope"] == "read:/"
    header = json.loads(b64url_decode(serialized.split(".")[0]))
    assert header == {"alg": "ML-DSA-44", "kid": "abcd", "typ": "JWT"}


def test_verify_token_lists_supported_algorithms(monkeypatch, capsys):
    def raise_unsupported(*args, **kwargs):
        raise UnsupportedKeyException("test reason")
    monkeypatch.setattr(scitokens.SciToken, "deserialize", staticmethod(raise_unsupported))
    monkeypatch.setattr(sys, "argv", ["scitokens-verify-token", "token"])
    verify_token.main()
    out = capsys.readouterr().out
    assert "({0})".format(", ".join(algorithms.supported_algorithms())) in out
    assert "test reason" in out
