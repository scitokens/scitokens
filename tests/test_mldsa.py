"""Tests for ML-DSA (RFC 9964) signing and verification."""

# Tests marked ``mldsa`` need ML-DSA support in cryptography; they skip
# without it (or fail, when SCITOKENS_REQUIRE_MLDSA is set).  The remaining
# tests check behaviour that must hold everywhere, including where ML-DSA is
# unavailable (simulated with the ``mldsa_disabled`` fixture).

import base64
import json
import os
import sqlite3
import sys
import time
from pathlib import Path

import pytest
import jwt

# Allow tests to be run from within the project base.
if os.path.exists("src"):
    sys.path.append("src")
if os.path.exists("../src"):
    sys.path.append("../src")

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

import scitokens
import scitokens.utils.keycache as keycache_mod
from scitokens.utils import algorithms
from scitokens.utils.errors import AlgorithmUnavailableException, MissingKeyException, UnsupportedKeyException
from scitokens.utils.keycache import KeyCache

from create_webserver import start_server

TESTS_DIR = Path(__file__).parent

MLDSA_ALGS = list(algorithms.MLDSA_PARAMS)
SIG_LEN = {alg: params[1] for alg, params in algorithms.MLDSA_PARAMS.items()}
PUB_LEN = {alg: params[0] for alg, params in algorithms.MLDSA_PARAMS.items()}


# --- helpers -----------------------------------------------------------------

def b64url(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(data):
    return base64.urlsafe_b64decode(data + "=" * (-len(data) % 4))


def generate_mldsa(alg):
    from cryptography.hazmat.primitives.asymmetric import mldsa
    return getattr(mldsa, algorithms.MLDSA_PARAMS[alg][2]).generate()


def public_pem(key):
    return key.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)


def akp_jwk(public_key, alg, kid):
    return {"kty": "AKP", "alg": alg, "use": "sig", "kid": kid, "pub": b64url(public_key.public_bytes_raw())}


def fake_akp_jwk(alg, kid, pub_len=None):
    """A structurally valid AKP JWK that needs no ML-DSA support to build."""
    if pub_len is None:
        pub_len = PUB_LEN[alg]
    return {"kty": "AKP", "alg": alg, "use": "sig", "kid": kid, "pub": b64url(os.urandom(pub_len))}


def fake_mldsa_spki_pem(alg="ML-DSA-44"):
    """A SubjectPublicKeyInfo PEM for an ML-DSA key, built by hand."""
    oid_last = {"ML-DSA-44": 0x11, "ML-DSA-65": 0x12, "ML-DSA-87": 0x13}[alg]
    pub = os.urandom(PUB_LEN[alg])
    alg_id = bytes([0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, oid_last])
    bitstring_body = b"\x00" + pub
    bitstring = b"\x03\x82" + len(bitstring_body).to_bytes(2, "big") + bitstring_body
    body = alg_id + bitstring
    der = b"\x30\x82" + len(body).to_bytes(2, "big") + body
    b64 = base64.b64encode(der).decode("ascii")
    lines = [b64[i:i + 64] for i in range(0, len(b64), 64)]
    return "-----BEGIN PUBLIC KEY-----\n" + "\n".join(lines) + "\n-----END PUBLIC KEY-----\n"


def forge_token(header, payload, signature=b"\x00" * 16):
    """Build a compact JWS with an arbitrary header and signature."""
    return ".".join([
        b64url(json.dumps(header).encode()),
        b64url(json.dumps(payload).encode()),
        b64url(signature),
    ])


def load_test_keys():
    with open(TESTS_DIR / "simple_private_key.pem", "rb") as key_file:
        rsa_key = serialization.load_pem_private_key(key_file.read(), password=None, backend=default_backend())
    with open(TESTS_DIR / "simple_ec_private_key.pem", "rb") as key_file:
        ec_key = serialization.load_pem_private_key(key_file.read(), password=None, backend=default_backend())
    return rsa_key, ec_key


# --- fixtures ----------------------------------------------------------------

@pytest.fixture
def cache_dir(tmp_path, monkeypatch):
    """Give every test its own key cache (including the KeyCache singleton)."""
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path))
    monkeypatch.setattr(keycache_mod, "KEYCACHE_INSTANCE", KeyCache())
    # ... and its own per-process record of keys this process cannot use
    monkeypatch.setattr(keycache_mod, "_UNAVAILABLE_KEYS", {})
    return tmp_path


def disable_mldsa(monkeypatch):
    """Make scitokens behave as if cryptography had no ML-DSA support."""
    # Also restore the registration flag afterwards: registration attempted
    # while "unsupported" would otherwise stick for the whole process.
    monkeypatch.setattr(algorithms, "_MLDSA_SUPPORTED", False)
    monkeypatch.setattr(algorithms, "_MLDSA_MODULE", None)
    monkeypatch.setattr(algorithms, "_REGISTERED", algorithms._REGISTERED)


@pytest.fixture
def mldsa_disabled(monkeypatch):
    disable_mldsa(monkeypatch)


class Issuer(object):
    """A local JWKS server with RSA, EC and optional extra (AKP) keys."""

    RSA_KID = "rsa_kid"
    EC_KID = "ec_kid"

    def __init__(self, extra_keys=None):
        """Start a JWKS server serving the test RSA and EC keys plus ``extra_keys``."""
        self.rsa_key, self.ec_key = load_test_keys()
        rsa_numbers = self.rsa_key.public_key().public_numbers()
        ec_numbers = self.ec_key.public_key().public_numbers()
        address = start_server(rsa_numbers.n, rsa_numbers.e, self.RSA_KID,
                               test_ec={"kid": self.EC_KID, "x": ec_numbers.x, "y": ec_numbers.y},
                               extra_keys=extra_keys)
        self.url = "http://localhost:{}/".format(address[1])

    def token(self, key, kid, algorithm=None):
        token = scitokens.SciToken(key=key, key_id=kid, algorithm=algorithm)
        token.update_claims({"test": "true"})
        return token.serialize(issuer=self.url)


@pytest.fixture(scope="module")
def mldsa_keys():
    """One ML-DSA private key per parameter set (generated once)."""
    if not algorithms.mldsa_supported():
        return {}
    return {alg: generate_mldsa(alg) for alg in MLDSA_ALGS}


def kid_for(alg):
    return "kid-" + alg.lower()


@pytest.fixture
def mldsa_issuer(cache_dir, mldsa_keys):
    extra = [akp_jwk(key.public_key(), alg, kid_for(alg)) for alg, key in mldsa_keys.items()]
    return Issuer(extra_keys=extra)


# --- algorithm table and helpers (run everywhere) ----------------------------

def test_supported_algorithms_always_include_classic():
    algs = algorithms.supported_algorithms()
    assert algs[:2] == ["RS256", "ES256"]
    if algorithms.mldsa_supported():
        assert algs[2:] == MLDSA_ALGS
    else:
        assert algs == ["RS256", "ES256"]


def test_supported_algorithms_without_mldsa(mldsa_disabled):
    assert algorithms.supported_algorithms() == ["RS256", "ES256"]
    assert not algorithms.mldsa_supported()


def test_classic_algorithm_mapping():
    rsa_key, ec_key = load_test_keys()
    assert algorithms.algorithm_for_private_key(rsa_key) == "RS256"
    assert algorithms.algorithm_for_public_key(rsa_key.public_key()) == "RS256"
    assert algorithms.algorithm_for_private_key(ec_key) == "ES256"
    assert algorithms.algorithm_for_public_key(ec_key.public_key()) == "ES256"
    p384 = ec.generate_private_key(ec.SECP384R1(), backend=default_backend())
    with pytest.raises(UnsupportedKeyException):
        algorithms.algorithm_for_public_key(p384.public_key())
    with pytest.raises(UnsupportedKeyException):
        algorithms.algorithm_for_private_key(p384)


def test_unsupported_mldsa_signing_alg(mldsa_disabled):
    with pytest.raises(UnsupportedKeyException) as excinfo:
        scitokens.SciToken(algorithm="ML-DSA-44")
    assert "ML-DSA-44" in str(excinfo.value)
    assert "cryptography" in str(excinfo.value)


def test_unknown_signing_alg():
    with pytest.raises(UnsupportedKeyException):
        scitokens.SciToken(algorithm="HS256")


MALFORMED_AKP = [
    ("no alg", lambda: {k: v for k, v in fake_akp_jwk("ML-DSA-44", "x").items() if k != "alg"},
     "missing the required 'alg'"),
    ("non-ML-DSA alg", lambda: dict(fake_akp_jwk("ML-DSA-44", "x"), alg="ES256"), "not a supported ML-DSA"),
    ("unknown alg", lambda: dict(fake_akp_jwk("ML-DSA-44", "x"), alg="ML-DSA-99"), "not a supported ML-DSA"),
    ("alg is a list", lambda: dict(fake_akp_jwk("ML-DSA-44", "x"), alg=["ML-DSA-44"]),
     "'alg' must be a string"),
    ("alg is an object", lambda: dict(fake_akp_jwk("ML-DSA-44", "x"), alg={"ML-DSA-44": 1}),
     "'alg' must be a string"),
    ("priv present", lambda: dict(fake_akp_jwk("ML-DSA-44", "x"), priv=b64url(os.urandom(32))), "private key"),
    ("pub missing", lambda: {k: v for k, v in fake_akp_jwk("ML-DSA-44", "x").items() if k != "pub"},
     "missing the required 'pub'"),
    ("pub one byte short", lambda: fake_akp_jwk("ML-DSA-44", "x", pub_len=1311), "1311 bytes"),
    ("pub one byte long", lambda: fake_akp_jwk("ML-DSA-44", "x", pub_len=1313), "1313 bytes"),
    ("pub 65-sized for 44", lambda: fake_akp_jwk("ML-DSA-44", "x", pub_len=1952), "1952 bytes"),
    ("pub not base64url", lambda: dict(fake_akp_jwk("ML-DSA-44", "x"), pub="!!!" + "A" * 1747), "base64url"),
    ("pub standard base64", lambda: dict(fake_akp_jwk("ML-DSA-44", "x"),
                                         pub=base64.b64encode(b"\xfb\xff" * 656).decode()), "base64url"),
    ("pub not a string", lambda: dict(fake_akp_jwk("ML-DSA-44", "x"), pub=12), "base64url"),
]


@pytest.mark.parametrize("name,make_jwk,message", MALFORMED_AKP, ids=[m[0] for m in MALFORMED_AKP])
def test_malformed_akp_jwk(name, make_jwk, message):
    with pytest.raises(UnsupportedKeyException) as excinfo:
        algorithms.public_key_from_akp_jwk(make_jwk())
    assert message in str(excinfo.value)


def test_kty_alg_mismatch():
    with pytest.raises(UnsupportedKeyException):
        algorithms.check_jwk_alg_consistency({"kty": "EC", "alg": "ML-DSA-44"})
    with pytest.raises(UnsupportedKeyException):
        algorithms.check_jwk_alg_consistency({"kty": "RSA", "alg": "ML-DSA-87"})
    algorithms.check_jwk_alg_consistency({"kty": "EC", "alg": "ES256"})
    algorithms.check_jwk_alg_consistency({"kty": "RSA"})


def test_valid_akp_jwk_without_mldsa(mldsa_disabled):
    with pytest.raises(UnsupportedKeyException) as excinfo:
        algorithms.public_key_from_akp_jwk(fake_akp_jwk("ML-DSA-65", "x"))
    assert "ML-DSA-65 is not available" in str(excinfo.value)


def test_mldsa_public_key_pem_without_mldsa(mldsa_disabled, monkeypatch):
    """public_key= with an ML-DSA PEM where ML-DSA is unsupported."""
    pem = fake_mldsa_spki_pem()
    token = forge_token({"alg": "ML-DSA-44", "typ": "JWT"}, {"iss": "https://example.com"})
    if _crypto_can_load_mldsa():
        # cryptography itself could load it; simulate cryptography >= 48 on an
        # old OpenSSL, where loading raises UnsupportedAlgorithm.
        _raise_on_load(monkeypatch, UnsupportedAlgorithm("ML-DSA not supported by this backend"))
    with pytest.raises(UnsupportedKeyException):
        scitokens.SciToken.deserialize(token, public_key=pem.encode())


def test_malformed_public_key_pem_still_value_error():
    token = forge_token({"alg": "RS256", "typ": "JWT"}, {"iss": "https://example.com"})
    with pytest.raises(ValueError):
        scitokens.SciToken.deserialize(token, public_key=b"not a pem")


def _crypto_can_load_mldsa():
    try:
        serialization.load_pem_public_key(fake_mldsa_spki_pem().encode(), backend=default_backend())
        return True
    except (ValueError, UnsupportedAlgorithm):
        return False


def _raise_on_load(monkeypatch, exc):
    def loader(*args, **kwargs):
        raise exc
    monkeypatch.setattr(algorithms.serialization, "load_pem_public_key", loader)


# --- signing and verification with public_key= -------------------------------

@pytest.mark.mldsa
@pytest.mark.parametrize("alg", MLDSA_ALGS)
def test_derive_algorithm(alg, mldsa_keys):
    key = mldsa_keys[alg]
    assert scitokens.SciToken._derive_algorithm(key) == alg
    assert algorithms.algorithm_for_public_key(key.public_key()) == alg


@pytest.mark.mldsa
@pytest.mark.parametrize("alg", MLDSA_ALGS)
def test_roundtrip_public_key(alg, mldsa_keys):
    key = mldsa_keys[alg]
    token = scitokens.SciToken(key=key, key_id="mykid")
    token.update_claims({"scope": "read:/"})
    serialized = token.serialize(issuer="https://issuer.example.com")

    header_b64, _, sig_b64 = serialized.decode().split(".")
    header = json.loads(b64url_decode(header_b64))
    assert header["alg"] == alg
    assert header["kid"] == "mykid"
    assert len(b64url_decode(sig_b64)) == SIG_LEN[alg]

    verified = scitokens.SciToken.deserialize(serialized, public_key=public_pem(key.public_key()))
    assert verified["scope"] == "read:/"
    assert verified["iss"] == "https://issuer.example.com"


@pytest.mark.mldsa
def test_algorithm_mismatch(mldsa_keys):
    with pytest.raises(UnsupportedKeyException):
        scitokens.SciToken(key=mldsa_keys["ML-DSA-65"], algorithm="ML-DSA-44")
    _, ec_key = load_test_keys()
    with pytest.raises(UnsupportedKeyException):
        scitokens.SciToken(key=ec_key, algorithm="ML-DSA-44")
    # The matching explicit algorithm is fine
    scitokens.SciToken(key=mldsa_keys["ML-DSA-65"], algorithm="ML-DSA-65")


@pytest.mark.mldsa
def test_tampering(mldsa_keys):
    key = mldsa_keys["ML-DSA-44"]
    pem = public_pem(key.public_key())
    token = scitokens.SciToken(key=key)
    token["scope"] = "read:/"
    header, payload, sig = token.serialize(issuer="https://issuer.example.com").decode().split(".")

    claims = json.loads(b64url_decode(payload))
    claims["scope"] = "write:/"
    bad_payload = ".".join([header, b64url(json.dumps(claims).encode()), sig])
    with pytest.raises(jwt.exceptions.InvalidSignatureError):
        scitokens.SciToken.deserialize(bad_payload, public_key=pem)

    raw_sig = bytearray(b64url_decode(sig))
    raw_sig[10] ^= 0x01
    bad_sig = ".".join([header, payload, b64url(bytes(raw_sig))])
    with pytest.raises(jwt.exceptions.InvalidSignatureError):
        scitokens.SciToken.deserialize(bad_sig, public_key=pem)

    short_sig = ".".join([header, payload, b64url(bytes(raw_sig[:-1]))])
    with pytest.raises(jwt.exceptions.InvalidSignatureError):
        scitokens.SciToken.deserialize(short_sig, public_key=pem)


@pytest.mark.mldsa
@pytest.mark.parametrize("header_alg", ["none", "HS256", "ES256", "RS256", "ML-DSA-65"])
def test_wrong_alg_with_mldsa_public_key(header_alg, mldsa_keys):
    pem = public_pem(mldsa_keys["ML-DSA-44"].public_key())
    payload = {"iss": "https://issuer.example.com", "exp": int(time.time()) + 600}
    token = forge_token({"alg": header_alg, "typ": "JWT"}, payload)
    with pytest.raises(jwt.exceptions.InvalidAlgorithmError):
        scitokens.SciToken.deserialize(token, public_key=pem)


@pytest.mark.mldsa
def test_hs256_signed_with_public_key_bytes(mldsa_keys):
    """Classic HMAC confusion: HS256 'signed' with the public key PEM."""
    pem = public_pem(mldsa_keys["ML-DSA-44"].public_key())
    payload = {"iss": "https://issuer.example.com", "exp": int(time.time()) + 600}
    header = b64url(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
    body = b64url(json.dumps(payload).encode())
    import hashlib
    import hmac as hmac_mod
    sig = hmac_mod.new(pem, (header + "." + body).encode(), hashlib.sha256).digest()
    with pytest.raises(jwt.exceptions.InvalidAlgorithmError):
        scitokens.SciToken.deserialize(header + "." + body + "." + b64url(sig), public_key=pem)


# --- verification through an issuer JWKS ------------------------------------

@pytest.mark.mldsa
@pytest.mark.parametrize("alg", MLDSA_ALGS)
def test_roundtrip_jwks(alg, mldsa_issuer, mldsa_keys):
    serialized = mldsa_issuer.token(mldsa_keys[alg], kid_for(alg))
    verified = scitokens.SciToken.deserialize(serialized, insecure=True)
    assert verified["test"] == "true"


@pytest.mark.mldsa
def test_classic_tokens_with_mixed_jwks(mldsa_issuer):
    for key, kid in [(mldsa_issuer.rsa_key, Issuer.RSA_KID), (mldsa_issuer.ec_key, Issuer.EC_KID)]:
        verified = scitokens.SciToken.deserialize(mldsa_issuer.token(key, kid), insecure=True)
        assert verified["test"] == "true"


@pytest.mark.mldsa
def test_confusion_44_header_65_key(mldsa_issuer, mldsa_keys):
    serialized = mldsa_issuer.token(mldsa_keys["ML-DSA-44"], kid_for("ML-DSA-65"))
    with pytest.raises(jwt.exceptions.InvalidAlgorithmError):
        scitokens.SciToken.deserialize(serialized, insecure=True)


@pytest.mark.mldsa
def test_confusion_es256_header_akp_key(mldsa_issuer):
    serialized = mldsa_issuer.token(mldsa_issuer.ec_key, kid_for("ML-DSA-44"))
    with pytest.raises(jwt.exceptions.InvalidAlgorithmError):
        scitokens.SciToken.deserialize(serialized, insecure=True)


@pytest.mark.mldsa
def test_confusion_mldsa_header_ec_key(mldsa_issuer, mldsa_keys):
    serialized = mldsa_issuer.token(mldsa_keys["ML-DSA-44"], Issuer.EC_KID)
    with pytest.raises(jwt.exceptions.InvalidAlgorithmError):
        scitokens.SciToken.deserialize(serialized, insecure=True)


@pytest.mark.mldsa
def test_confusion_mldsa_header_rsa_key(mldsa_issuer, mldsa_keys):
    serialized = mldsa_issuer.token(mldsa_keys["ML-DSA-44"], Issuer.RSA_KID)
    with pytest.raises(jwt.exceptions.InvalidAlgorithmError):
        scitokens.SciToken.deserialize(serialized, insecure=True)


@pytest.mark.parametrize("name,make_jwk,message", MALFORMED_AKP, ids=[m[0] for m in MALFORMED_AKP])
def test_malformed_akp_in_jwks(name, make_jwk, message, cache_dir):
    """Runs everywhere: a malformed AKP key is reported as such, not as missing."""
    bad = make_jwk()
    bad["kid"] = "badkid"
    issuer = Issuer(extra_keys=[bad])
    serialized = issuer.token(issuer.ec_key, "badkid")
    with pytest.raises(UnsupportedKeyException) as excinfo:
        scitokens.SciToken.deserialize(serialized, insecure=True)
    assert message in str(excinfo.value)
    # The good keys at the same issuer still work
    assert scitokens.SciToken.deserialize(issuer.token(issuer.ec_key, Issuer.EC_KID), insecure=True)
    assert scitokens.SciToken.deserialize(issuer.token(issuer.rsa_key, Issuer.RSA_KID), insecure=True)


@pytest.mark.parametrize("kty", ["EC", "RSA"])
def test_classic_kty_with_mldsa_alg_in_jwks(kty, cache_dir):
    rsa_key, ec_key = load_test_keys()
    if kty == "EC":
        numbers = ec_key.public_key().public_numbers()
        bad = {"kty": "EC", "crv": "P-256", "alg": "ML-DSA-44", "kid": "badkid",
               "x": b64url(numbers.x.to_bytes(32, "big")), "y": b64url(numbers.y.to_bytes(32, "big"))}
        key = ec_key
    else:
        numbers = rsa_key.public_key().public_numbers()
        bad = {"kty": "RSA", "alg": "ML-DSA-44", "kid": "badkid",
               "n": b64url(numbers.n.to_bytes(256, "big")), "e": "AQAB"}
        key = rsa_key
    issuer = Issuer(extra_keys=[bad])
    with pytest.raises(UnsupportedKeyException):
        scitokens.SciToken.deserialize(issuer.token(key, "badkid"), insecure=True)


@pytest.mark.parametrize("alg", [["ML-DSA-44"], {"ML-DSA-44": 1}, 44])
def test_alg_consistency_ignores_non_string_alg(alg):
    """A non-string ``alg`` on a classic key is not an ML-DSA name, so the check passes it."""
    algorithms.check_jwk_alg_consistency({"kty": "RSA", "alg": alg})


UNTRUSTED_VALUES = [
    ("newline and escape codes", "x\n2026-01-01 CRITICAL forged line\x1b[2J\r"),
    ("bidi override", "abc\u202edef"),
    ("huge string", "K" * 2000000),
    ("huge list", ["A" * 100000] * 1000),
    ("deep list", json.loads("[" * 500 + "]" * 500)),
]


@pytest.mark.parametrize("name,value", UNTRUSTED_VALUES, ids=[v[0] for v in UNTRUSTED_VALUES])
def test_untrusted_repr(name, value):
    text = algorithms.untrusted_repr(value)
    assert len(text) <= algorithms.UNTRUSTED_REPR_LIMIT + 3
    assert all(" " <= char <= "~" for char in text)


def test_untrusted_repr_short_values_unchanged():
    assert algorithms.untrusted_repr("OKP") == "'OKP'"
    assert algorithms.untrusted_repr(["AKP"]) == "['AKP']"


UNTRUSTED_JWKS = [
    ("kty", lambda value: {"kty": value, "pub": b64url(os.urandom(32))}),
    ("kty with ML-DSA alg", lambda value: {"kty": value, "alg": "ML-DSA-44", "pub": b64url(os.urandom(32))}),
    ("alg on AKP key", lambda value: dict(fake_akp_jwk("ML-DSA-44", "x"), alg=value)),
]


@pytest.mark.parametrize("name,make_jwk", UNTRUSTED_JWKS, ids=[j[0] for j in UNTRUSTED_JWKS])
@pytest.mark.parametrize("value", ["x\nforged line\x1b[2J", "K" * 2000000], ids=["control", "huge"])
def test_untrusted_jwk_values_not_logged_raw(name, make_jwk, value, cache_dir, caplog):
    """An issuer's JWKS cannot forge log lines or flood the log through error messages."""
    bad = make_jwk(value)
    bad["kid"] = "badkid"
    issuer = Issuer(extra_keys=[bad])
    with caplog.at_level("ERROR", logger="scitokens"):
        with pytest.raises(UnsupportedKeyException) as excinfo:
            scitokens.SciToken.deserialize(issuer.token(issuer.ec_key, "badkid"), insecure=True)
    message = str(excinfo.value)
    assert len(message) < 300
    assert "\n" not in message and "\x1b" not in message
    assert "Issuer key is not usable" in caplog.text
    assert len(caplog.text) < 1000
    assert "forged line\x1b" not in caplog.text


def test_mixed_jwks_without_mldsa(cache_dir, mldsa_disabled):
    """Classic tokens verify, ML-DSA tokens fail clearly, when ML-DSA is unavailable."""
    issuer = Issuer(extra_keys=[fake_akp_jwk(alg, kid_for(alg)) for alg in MLDSA_ALGS])
    for key, kid in [(issuer.rsa_key, Issuer.RSA_KID), (issuer.ec_key, Issuer.EC_KID)]:
        assert scitokens.SciToken.deserialize(issuer.token(key, kid), insecure=True)["test"] == "true"

    payload = {"iss": issuer.url, "exp": int(time.time()) + 600}
    token = forge_token({"alg": "ML-DSA-44", "typ": "JWT", "kid": kid_for("ML-DSA-44")}, payload,
                        signature=os.urandom(SIG_LEN["ML-DSA-44"]))
    with pytest.raises(UnsupportedKeyException) as excinfo:
        scitokens.SciToken.deserialize(token, insecure=True)
    assert "ML-DSA-44 is not available" in str(excinfo.value)


@pytest.mark.mldsa
def test_real_mldsa_token_after_support_lost(mldsa_issuer, mldsa_keys, monkeypatch):
    """A genuine ML-DSA token, verified where ML-DSA has become unavailable."""
    serialized = mldsa_issuer.token(mldsa_keys["ML-DSA-87"], kid_for("ML-DSA-87"))
    disable_mldsa(monkeypatch)
    with pytest.raises(UnsupportedKeyException):
        scitokens.SciToken.deserialize(serialized, insecure=True)


# --- key cache ---------------------------------------------------------------

def _cache_rows(cache):
    with sqlite3.connect(cache.cache_location) as conn:
        return conn.execute("SELECT issuer, key_id, keydata FROM keycache").fetchall()


@pytest.mark.mldsa
def test_mldsa_key_cached(mldsa_issuer, mldsa_keys, monkeypatch):
    cache = KeyCache()
    kid = kid_for("ML-DSA-65")
    first = cache.getkeyinfo(mldsa_issuer.url, kid, insecure=True)
    assert first.public_bytes_raw() == mldsa_keys["ML-DSA-65"].public_key().public_bytes_raw()

    def no_download(*args, **kwargs):
        raise AssertionError("key should have come from the cache")
    monkeypatch.setattr(KeyCache, "_get_issuer_publickey", staticmethod(no_download))
    second = cache.getkeyinfo(mldsa_issuer.url, kid, insecure=True)
    assert second.public_bytes_raw() == first.public_bytes_raw()
    assert algorithms.algorithm_for_public_key(second) == "ML-DSA-65"


def test_cached_mldsa_key_without_mldsa(cache_dir, monkeypatch):
    """A cache row written where ML-DSA works, read where it does not."""
    cache = KeyCache()
    issuer, kid = "https://issuer.example.com", "pqkid"
    keydata = json.dumps({"pub_key": fake_mldsa_spki_pem("ML-DSA-44")})
    now = time.time()
    with sqlite3.connect(cache.cache_location) as conn:
        conn.execute("INSERT INTO keycache VALUES(?, ?, ?, ?, ?)", [issuer, now + 3600, kid, keydata, now + 3600])

    if _crypto_can_load_mldsa():
        _raise_on_load(monkeypatch, UnsupportedAlgorithm("ML-DSA not supported by this backend"))
    disable_mldsa(monkeypatch)

    with pytest.raises(UnsupportedKeyException):
        cache.getkeyinfo(issuer, kid)
    # The row is kept for processes that can use it
    assert [(r[0], r[1]) for r in _cache_rows(cache)] == [(issuer, kid)]


def test_negative_cache_for_malformed_key(cache_dir):
    bad = dict(fake_akp_jwk("ML-DSA-44", "pqkid"), priv=b64url(os.urandom(32)))
    issuer = Issuer(extra_keys=[bad])
    cache = KeyCache()
    with pytest.raises(UnsupportedKeyException) as excinfo:
        cache.getkeyinfo(issuer.url, "pqkid", insecure=True)
    assert not isinstance(excinfo.value, AlgorithmUnavailableException)
    rows = [r for r in _cache_rows(cache) if r[1] == "pqkid"]
    assert rows and rows[0][2] == ""
    # Within the retry interval the negative entry is honoured
    assert cache.getkeyinfo(issuer.url, "pqkid", insecure=True) is None


NO_KEY_HEADERS = ["none", "HS256", "RS256", "ES256", "ML-DSA-44", "ML-DSA-65", "PS256"]


@pytest.mark.parametrize("header_alg", NO_KEY_HEADERS)
def test_negative_cache_hit_is_missing_key(header_alg, cache_dir, monkeypatch):
    """While a key is negative-cached, every token for it fails as MissingKeyException, before PyJWT."""
    kid = "pq\nkid" + "K" * 1000
    bad = dict(fake_akp_jwk("ML-DSA-44", kid), priv=b64url(os.urandom(32)))
    issuer = Issuer(extra_keys=[bad])
    payload = {"iss": issuer.url, "exp": int(time.time()) + 600, "scope": "write:/"}
    with pytest.raises(UnsupportedKeyException):
        scitokens.SciToken.deserialize(forge_token({"alg": "ML-DSA-44", "kid": kid}, payload), insecure=True)

    def no_verify(*args, **kwargs):
        raise AssertionError("no algorithm should be asked to verify without a key")
    monkeypatch.setattr(algorithms, "algorithm_for_public_key", no_verify)
    fetches = FetchCounter(monkeypatch)
    for signature in (b"", b"\x00" * 64):
        token = forge_token({"alg": header_alg, "typ": "JWT", "kid": kid}, payload, signature=signature)
        with pytest.raises(MissingKeyException) as excinfo:
            scitokens.SciToken.deserialize(token, insecure=True)
        message = str(excinfo.value)
        assert "No usable key" in message
        assert "\n" not in message and len(message) < 500
    assert fetches.calls == 0


def test_no_negative_cache_without_mldsa(cache_dir, mldsa_disabled):
    """Lacking ML-DSA is local to this process, so the shared cache is left alone."""
    issuer = Issuer(extra_keys=[fake_akp_jwk("ML-DSA-44", "pqkid")])
    cache = KeyCache()
    for _ in range(2):
        with pytest.raises(AlgorithmUnavailableException):
            cache.getkeyinfo(issuer.url, "pqkid", insecure=True)
        assert not [r for r in _cache_rows(cache) if r[1] == "pqkid"]


@pytest.mark.mldsa
def test_capable_verifier_after_incapable_one(mldsa_issuer, mldsa_keys, monkeypatch):
    """A process without ML-DSA must not stop one with ML-DSA from verifying."""
    serialized = mldsa_issuer.token(mldsa_keys["ML-DSA-44"], kid_for("ML-DSA-44"))
    saved = (algorithms._MLDSA_SUPPORTED, algorithms._MLDSA_MODULE, algorithms._REGISTERED)
    disable_mldsa(monkeypatch)
    with pytest.raises(AlgorithmUnavailableException):
        scitokens.SciToken.deserialize(serialized, insecure=True)

    algorithms._MLDSA_SUPPORTED, algorithms._MLDSA_MODULE, algorithms._REGISTERED = saved
    # The capable verifier is another process, without the first one's
    # in-memory record of keys it could not use
    monkeypatch.setattr(keycache_mod, "_UNAVAILABLE_KEYS", {})
    assert scitokens.SciToken.deserialize(serialized, insecure=True)["test"] == "true"


class FetchCounter(object):
    """Wrap ``KeyCache._get_issuer_publickey`` and count the issuer downloads."""

    def __init__(self, monkeypatch):
        """Install the counting wrapper for the rest of the test."""
        self.calls = 0
        real = KeyCache._get_issuer_publickey

        def counting(*args, **kwargs):
            self.calls += 1
            return real(*args, **kwargs)
        monkeypatch.setattr(KeyCache, "_get_issuer_publickey", staticmethod(counting))


def test_unavailable_key_not_refetched(cache_dir, mldsa_disabled, monkeypatch):
    """A key this process cannot use is downloaded once per retry interval, not per token."""
    issuer = Issuer(extra_keys=[fake_akp_jwk("ML-DSA-44", "pqkid")])
    cache = KeyCache()
    fetches = FetchCounter(monkeypatch)
    for _ in range(5):
        with pytest.raises(AlgorithmUnavailableException) as excinfo:
            cache.getkeyinfo(issuer.url, "pqkid", insecure=True)
        assert "ML-DSA-44 is not available" in str(excinfo.value)
    assert fetches.calls == 1
    # Still nothing in the shared cache
    assert not [r for r in _cache_rows(cache) if r[1] == "pqkid"]
    # Other keys at the same issuer are unaffected
    assert cache.getkeyinfo(issuer.url, Issuer.EC_KID, insecure=True) is not None
    # force_refresh always downloads
    with pytest.raises(AlgorithmUnavailableException):
        cache.getkeyinfo(issuer.url, "pqkid", insecure=True, force_refresh=True)
    assert fetches.calls == 3


def test_unavailable_key_retried_after_interval(cache_dir, mldsa_disabled, monkeypatch):
    issuer = Issuer(extra_keys=[fake_akp_jwk("ML-DSA-44", "pqkid")])
    cache = KeyCache()
    fetches = FetchCounter(monkeypatch)
    for _ in range(3):
        with pytest.raises(AlgorithmUnavailableException):
            cache.getkeyinfo(issuer.url, "pqkid", insecure=True, cache_retry_interval=0)
    assert fetches.calls == 3


def test_unavailable_key_not_refetched_on_update(cache_dir, monkeypatch):
    """A cached ML-DSA key due for update is not re-downloaded per token where ML-DSA is unavailable."""
    issuer = Issuer(extra_keys=[fake_akp_jwk("ML-DSA-44", "pqkid")])
    cache = KeyCache()
    keydata = json.dumps({"pub_key": fake_mldsa_spki_pem("ML-DSA-44")})
    now = time.time()
    with sqlite3.connect(cache.cache_location) as conn:
        # Still valid, but past its next update time
        conn.execute("INSERT INTO keycache VALUES(?, ?, ?, ?, ?)",
                     [issuer.url, now + 3600, "pqkid", keydata, now - 60])
    if _crypto_can_load_mldsa():
        _raise_on_load(monkeypatch, UnsupportedAlgorithm("ML-DSA not supported by this backend"))
    disable_mldsa(monkeypatch)
    fetches = FetchCounter(monkeypatch)
    for _ in range(3):
        with pytest.raises(AlgorithmUnavailableException):
            cache.getkeyinfo(issuer.url, "pqkid", insecure=True)
    assert fetches.calls == 1
    # The row is kept for processes that can use it
    assert [(r[0], r[1]) for r in _cache_rows(cache)] == [(issuer.url, "pqkid")]


def test_unavailable_keys_bounded(cache_dir, monkeypatch):
    monkeypatch.setattr(keycache_mod, "MAX_UNAVAILABLE_KEYS", 3)
    for i in range(5):
        KeyCache._mark_unavailable("https://issuer.example.com", "kid{0}".format(i), "unavailable", 300)
    assert list(keycache_mod._UNAVAILABLE_KEYS) == [
        keycache_mod._unavailable_lookup_key("https://issuer.example.com", "kid{0}".format(i)) for i in (2, 3, 4)]
    with pytest.raises(AlgorithmUnavailableException):
        KeyCache._check_unavailable("https://issuer.example.com", "kid4")
    KeyCache._check_unavailable("https://issuer.example.com", "kid0")


def test_unavailable_keys_bounded_by_size(cache_dir, monkeypatch):
    """Token-supplied issuer and kid strings are not kept, however long they are."""
    monkeypatch.setattr(keycache_mod, "_UNAVAILABLE_KEYS", {})
    issuer, kid = "https://" + "i" * 1000000, "k" * 1000000
    KeyCache._mark_unavailable(issuer, kid, "m" * 1000000, 300)
    KeyCache._mark_unavailable(issuer, None, "unavailable", 300)
    for lookup_key, (_, message) in keycache_mod._UNAVAILABLE_KEYS.items():
        assert isinstance(lookup_key, bytes) and len(lookup_key) == 32
        assert len(message) <= keycache_mod.MAX_UNAVAILABLE_MESSAGE
    with pytest.raises(AlgorithmUnavailableException):
        KeyCache._check_unavailable(issuer, kid)
    with pytest.raises(AlgorithmUnavailableException):
        KeyCache._check_unavailable(issuer, None)
    # Distinct keys stay distinct
    KeyCache._check_unavailable(issuer, kid[:-1])
    KeyCache._check_unavailable(issuer + "/", kid)


def test_unavailable_marker_cleared_by_usable_download(cache_dir, monkeypatch):
    """A download that returns a usable key clears the marker, even if SQLite is unusable."""
    monkeypatch.setattr(keycache_mod, "_UNAVAILABLE_KEYS", {})
    issuer = Issuer()
    cache = KeyCache()
    monkeypatch.setattr(cache, "cache_location", str(cache_dir / "missing-dir" / "keycache.sqlite"))
    KeyCache._mark_unavailable(issuer.url, Issuer.EC_KID, "ML-DSA-44 is not available", 300)
    with pytest.raises(AlgorithmUnavailableException):
        cache.getkeyinfo(issuer.url, Issuer.EC_KID, insecure=True)

    assert cache.getkeyinfo(issuer.url, Issuer.EC_KID, insecure=True, force_refresh=True) is not None
    # The next ordinary lookup downloads again rather than repeating the old error
    assert cache.getkeyinfo(issuer.url, Issuer.EC_KID, insecure=True) is not None


def test_unavailable_marker_cleared_on_update(cache_dir, monkeypatch):
    """The scheduled-update download also clears the marker when it returns a usable key."""
    monkeypatch.setattr(keycache_mod, "_UNAVAILABLE_KEYS", {})
    issuer = Issuer()
    cache = KeyCache()
    ec_pem = public_pem(issuer.ec_key.public_key()).decode()
    now = time.time()
    with sqlite3.connect(cache.cache_location) as conn:
        # Still valid, but past its next update time
        conn.execute("INSERT INTO keycache VALUES(?, ?, ?, ?, ?)",
                     [issuer.url, now + 3600, Issuer.EC_KID, json.dumps({"pub_key": ec_pem}), now - 60])
    KeyCache._mark_unavailable(issuer.url, Issuer.EC_KID, "ML-DSA-44 is not available", 300)
    assert cache.getkeyinfo(issuer.url, Issuer.EC_KID, insecure=True, force_refresh=True) is not None
    assert KeyCache._recently_unavailable(issuer.url, Issuer.EC_KID) is None


def test_missing_kid_still_missing_key(cache_dir):
    issuer = Issuer(extra_keys=[fake_akp_jwk("ML-DSA-44", "pqkid")])
    with pytest.raises(MissingKeyException):
        scitokens.SciToken.deserialize(issuer.token(issuer.ec_key, "doesnotexist"), insecure=True)


# --- PyJWT registration ------------------------------------------------------

def _global_jws():
    """Return the PyJWT object whose registry ``jwt.register_algorithm`` (and ``jwt.decode``) use."""
    # PyJWS in PyJWT 2.x; the PyJWT subclass instance in PyJWT 1.x.
    return jwt.register_algorithm.__self__


def _global_algorithms():
    return _global_jws()._algorithms


@pytest.mark.mldsa
def test_registration_idempotent():
    algorithms.ensure_mldsa_registered()
    before = dict(_global_algorithms())
    algorithms.ensure_mldsa_registered()
    assert dict(_global_algorithms()) == before
    for name in MLDSA_ALGS:
        assert name in _global_algorithms()


@pytest.mark.mldsa
def test_registration_does_not_replace_existing(monkeypatch):
    class Dummy(jwt.algorithms.Algorithm):
        def prepare_key(self, key):
            return key

        def sign(self, msg, key):
            return b""

        def verify(self, msg, key, sig):
            return False

        def to_jwk(self, key_obj, as_dict=False):
            raise NotImplementedError()

        def from_jwk(self, jwk):
            raise NotImplementedError()

    dummy = Dummy()
    jws = _global_jws()
    native = jwt.algorithms.get_default_algorithms()
    registry = dict(jws._algorithms)
    for name in MLDSA_ALGS:
        if name not in native:
            registry.pop(name, None)
    registry["ML-DSA-44"] = dummy
    monkeypatch.setattr(jws, "_algorithms", registry)
    if hasattr(jws, "_valid_algs"):
        monkeypatch.setattr(jws, "_valid_algs", set(registry))
    monkeypatch.setattr(algorithms, "_REGISTERED", False)

    algorithms.ensure_mldsa_registered()

    assert jws._algorithms["ML-DSA-44"] is dummy
    for name in ("ML-DSA-65", "ML-DSA-87"):
        if name in native:
            assert jws._algorithms[name] is registry[name]
        else:
            assert isinstance(jws._algorithms[name], algorithms.MLDSAAlgorithm)
    # Classic algorithms are untouched
    for name in ("RS256", "ES256", "HS256"):
        assert jws._algorithms[name] is registry[name]


def test_no_registration_without_mldsa(mldsa_disabled, monkeypatch):
    jws = _global_jws()
    native = jwt.algorithms.get_default_algorithms()
    registry = {k: v for k, v in jws._algorithms.items() if k not in MLDSA_ALGS or k in native}
    monkeypatch.setattr(jws, "_algorithms", registry)
    monkeypatch.setattr(algorithms, "_REGISTERED", False)
    algorithms.ensure_mldsa_registered()
    assert set(jws._algorithms) == set(registry)


BAD_FROM_JWK = [
    "not json",
    "[]",
    json.dumps({"kty": "EC", "alg": "ML-DSA-44", "pub": "AA"}),
    json.dumps({"kty": "AKP", "pub": "AA"}),
    json.dumps({"kty": "AKP", "alg": "ML-DSA-65", "pub": "AA"}),
    json.dumps({"kty": "AKP", "alg": "ML-DSA-44", "pub": "AA"}),
    json.dumps({"kty": "AKP", "alg": "ML-DSA-44", "pub": "!" * 1750}),
    {"kty": "AKP", "alg": "ML-DSA-44"},
    {"kty": "AKP", "alg": "ML-DSA-44", "pub": b64url(os.urandom(1312)), "priv": "AA"},
    {"kty": "AKP", "alg": "ML-DSA-44", "pub": b64url(os.urandom(1312)), "priv": b64url(os.urandom(32))},
    12,
    None,
]


@pytest.mark.mldsa
@pytest.mark.parametrize("bad", BAD_FROM_JWK)
def test_from_jwk_invalid_key_error(bad):
    alg = algorithms.MLDSAAlgorithm("ML-DSA-44")
    with pytest.raises(jwt.exceptions.InvalidKeyError):
        alg.from_jwk(bad)


@pytest.mark.mldsa
@pytest.mark.parametrize("alg", MLDSA_ALGS)
def test_jwk_roundtrip(alg, mldsa_keys):
    impl = algorithms.MLDSAAlgorithm(alg)
    key = mldsa_keys[alg]
    private_jwk = impl.to_jwk(key, as_dict=True)
    assert set(private_jwk) == {"kty", "alg", "pub", "priv"}
    assert len(b64url_decode(private_jwk["priv"])) == 32
    restored = impl.from_jwk(json.dumps(private_jwk))
    assert restored.private_bytes_raw() == key.private_bytes_raw()

    public_jwk = json.loads(impl.to_jwk(key.public_key()))
    assert set(public_jwk) == {"kty", "alg", "pub"}
    assert len(b64url_decode(public_jwk["pub"])) == PUB_LEN[alg]
    assert impl.from_jwk(public_jwk).public_bytes_raw() == key.public_key().public_bytes_raw()

    # A key from a different parameter set is rejected everywhere
    other = algorithms.MLDSAAlgorithm(MLDSA_ALGS[(MLDSA_ALGS.index(alg) + 1) % 3])
    with pytest.raises(jwt.exceptions.InvalidKeyError):
        other.prepare_key(key)
    with pytest.raises(jwt.exceptions.InvalidKeyError):
        other.to_jwk(key)
    with pytest.raises(jwt.exceptions.InvalidKeyError):
        other.from_jwk(private_jwk)


@pytest.mark.mldsa
def test_prepare_key_pem(mldsa_keys):
    impl = algorithms.MLDSAAlgorithm("ML-DSA-44")
    key = mldsa_keys["ML-DSA-44"]
    pub = impl.prepare_key(public_pem(key.public_key()).decode())
    assert pub.public_bytes_raw() == key.public_key().public_bytes_raw()
    priv_pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                 serialization.NoEncryption())
    assert impl.prepare_key(priv_pem).private_bytes_raw() == key.private_bytes_raw()
    rsa_key, _ = load_test_keys()
    for bad in [public_pem(rsa_key.public_key()), b"garbage", 42, rsa_key]:
        with pytest.raises(jwt.exceptions.InvalidKeyError):
            impl.prepare_key(bad)


def _pyjwt_version():
    return tuple(int(p) for p in jwt.__version__.split(".")[:2])


@pytest.mark.skipif(_pyjwt_version() < (2, 15), reason="PyJWKSet skips unusable keys in PyJWT 2.15+")
def test_pyjwkset_keeps_rsa_with_malformed_akp():
    algorithms.ensure_mldsa_registered()
    rsa_key, _ = load_test_keys()
    numbers = rsa_key.public_key().public_numbers()
    rsa_jwk = {"kty": "RSA", "alg": "RS256", "kid": "r", "use": "sig",
               "n": b64url(numbers.n.to_bytes(256, "big")), "e": "AQAB"}
    bad_akp = {"kty": "AKP", "alg": "ML-DSA-44", "kid": "p", "pub": "AA"}
    jwks = jwt.PyJWKSet([rsa_jwk, bad_akp])
    assert [k.key_id for k in jwks.keys] == ["r"]


# --- RFC 9964 known-answer tests ---------------------------------------------

with open(TESTS_DIR / "rfc9964_jose_examples.json") as _examples:
    RFC9964_EXAMPLES = json.load(_examples)["examples"]


def test_rfc9964_examples_cover_all_parameter_sets():
    assert sorted(e["alg"] for e in RFC9964_EXAMPLES) == sorted(MLDSA_ALGS)


@pytest.mark.parametrize("example", RFC9964_EXAMPLES, ids=[e["alg"] for e in RFC9964_EXAMPLES])
def test_rfc9964_public_jwk_parses(example):
    """Runs everywhere: the published key passes the strict structural checks."""
    public_jwk = {k: v for k, v in example["jwk"].items() if k != "priv"}
    if algorithms.mldsa_supported():
        key = algorithms.public_key_from_akp_jwk(public_jwk)
        assert algorithms.algorithm_for_public_key(key) == example["alg"]
    else:
        with pytest.raises(UnsupportedKeyException) as excinfo:
            algorithms.public_key_from_akp_jwk(public_jwk)
        assert "is not available" in str(excinfo.value)
    # The full JWK carries 'priv', which an issuer must never publish
    with pytest.raises(UnsupportedKeyException):
        algorithms.public_key_from_akp_jwk(example["jwk"])


@pytest.mark.parametrize("example", RFC9964_EXAMPLES, ids=[e["alg"] for e in RFC9964_EXAMPLES])
def test_rfc9964_thumbprint(example):
    """Runs everywhere: the published kids are the RFC 7638 thumbprints."""
    jwk = example["jwk"]
    assert algorithms.akp_jwk_thumbprint(jwk["alg"], b64url_decode(jwk["pub"])) == jwk["kid"]


@pytest.mark.mldsa
@pytest.mark.parametrize("example", RFC9964_EXAMPLES, ids=[e["alg"] for e in RFC9964_EXAMPLES])
def test_rfc9964_known_answer(example):
    alg = example["alg"]
    impl = algorithms.MLDSAAlgorithm(alg)

    # The seed reproduces the published key pair
    private_key = impl.from_jwk(example["jwk"])
    assert private_key.private_bytes_raw() == bytes.fromhex(example["seed"])
    assert b64url(private_key.public_key().public_bytes_raw()) == example["jwk"]["pub"]

    # The published JWS verifies through PyJWT with the issuer-style key
    public_key = algorithms.public_key_from_akp_jwk({k: v for k, v in example["jwk"].items() if k != "priv"})
    # A private PyJWS, since the payload is not a JWT claims set; its API is
    # the same from PyJWT 1.6 on.
    jws = jwt.PyJWS()
    if alg not in jws.get_algorithms():
        jws.register_algorithm(alg, impl)
    assert jws.get_unverified_header(example["jws"])["alg"] == alg
    payload = jws.decode(example["jws"], public_key, algorithms=[alg])
    assert payload.startswith(b"It\xe2\x80\x99s a dangerous business")

    # ... and fails once tampered with
    header, payload, sig = example["jws"].split(".")
    tampered = ".".join([header, b64url(b"x" + b64url_decode(payload)), sig])
    with pytest.raises(jwt.exceptions.InvalidSignatureError):
        jws.decode(tampered, public_key, algorithms=[alg])
