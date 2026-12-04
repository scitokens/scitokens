"""Signing algorithm support for SciTokens, including ML-DSA (RFC 9964)."""

# RS256 and ES256 are handled entirely by PyJWT.  ML-DSA (FIPS 204, the
# post-quantum signature scheme) needs ``cryptography>=48`` built against
# OpenSSL 3.5 or later.  PyJWT releases up to at least 2.15 do not know about
# ML-DSA, so this module provides a small :class:`jwt.algorithms.Algorithm`
# implementation and registers it with PyJWT the first time it is needed.  When
# PyJWT ships native ML-DSA support, that implementation is used instead and
# nothing is registered.
#
# Nothing in this module imports the ``cryptography`` ML-DSA module at import
# time, so it stays importable on platforms whose ``cryptography`` has no
# ML-DSA support (for example the EL8/EL9 distribution packages).

import base64
import binascii
import hashlib
import hmac
import json
import logging
import re
import reprlib
import threading

import jwt
from jwt.algorithms import Algorithm, get_default_algorithms
from jwt.exceptions import InvalidKeyError

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from scitokens.utils.errors import AlgorithmUnavailableException, UnsupportedKeyException

LOGGER = logging.getLogger("scitokens")

#: The classic (pre-quantum) algorithms SciTokens always supports.
CLASSIC_ALGS = ("RS256", "ES256")

#: ML-DSA parameter sets from RFC 9964:
#: alg -> (public key length, signature length, private class, public class)
MLDSA_PARAMS = {
    "ML-DSA-44": (1312, 2420, "MLDSA44PrivateKey", "MLDSA44PublicKey"),
    "ML-DSA-65": (1952, 3309, "MLDSA65PrivateKey", "MLDSA65PublicKey"),
    "ML-DSA-87": (2592, 4627, "MLDSA87PrivateKey", "MLDSA87PublicKey"),
}

#: Length of an ML-DSA private key seed (the JWK ``priv`` value), in bytes.
MLDSA_SEED_LEN = 32

_B64URL_RE = re.compile(r"^[A-Za-z0-9_-]*={0,2}$")

_PROBE_LOCK = threading.Lock()
_MLDSA_MODULE = None
_MLDSA_SUPPORTED = None

_REGISTER_LOCK = threading.Lock()
_REGISTERED = False

#: Longest rendering of an untrusted value (for example a JWK member from an
#: issuer's JWKS or its ``jwks_uri``) that is put into an error message or log line.
UNTRUSTED_REPR_LIMIT = 128

_UNTRUSTED_REPR = reprlib.Repr()
_UNTRUSTED_REPR.maxstring = UNTRUSTED_REPR_LIMIT
_UNTRUSTED_REPR.maxother = UNTRUSTED_REPR_LIMIT


def untrusted_repr(value):
    """Return a short, ASCII-only repr of an untrusted value for error messages and logs."""
    # Whoever presents a token chooses its issuer, so JWKS contents are
    # attacker-controlled.  Escaping newlines, terminal control codes and
    # non-ASCII text stops forged log lines; the length cap stops one token
    # writing megabytes to the log.
    text = _UNTRUSTED_REPR.repr(value).encode("ascii", "backslashreplace").decode("ascii")
    if len(text) > UNTRUSTED_REPR_LIMIT:
        text = text[:UNTRUSTED_REPR_LIMIT] + "..."
    return text


def mldsa_unsupported_message(alg="ML-DSA"):
    """Return the error message for an ML-DSA algorithm cryptography cannot provide."""
    return ("{0} is not available: it requires the Python 'cryptography' package "
            "version 48 or later built against OpenSSL 3.5 or later "
            "(pip install 'scitokens[mldsa]')".format(alg))


def _probe_mldsa():
    """Import the ML-DSA module and check that it actually works."""
    # A version check is not enough: cryptography 48+ built against an older
    # OpenSSL or LibreSSL raises UnsupportedAlgorithm from every ML-DSA
    # constructor.
    try:
        from cryptography.hazmat.primitives.asymmetric import mldsa
    except ImportError:
        LOGGER.debug("ML-DSA unavailable: cryptography has no mldsa module")
        return None
    try:
        mldsa.MLDSA44PrivateKey.generate()
    except UnsupportedAlgorithm:
        LOGGER.debug("ML-DSA unavailable: cryptography backend does not support it")
        return None
    except Exception as ex:  # pragma: no cover - defensive
        LOGGER.debug("ML-DSA unavailable: probe failed: %s", ex)
        return None
    return mldsa


def _mldsa_module():
    """Return the cryptography ML-DSA module if ML-DSA works here, else None."""
    # The probe runs once per process; the result is cached.
    global _MLDSA_MODULE, _MLDSA_SUPPORTED
    if _MLDSA_SUPPORTED is None:
        with _PROBE_LOCK:
            if _MLDSA_SUPPORTED is None:
                _MLDSA_MODULE = _probe_mldsa()
                _MLDSA_SUPPORTED = _MLDSA_MODULE is not None
    return _MLDSA_MODULE


def mldsa_supported():
    """Return True if ML-DSA signing and verification work in this process."""
    return _mldsa_module() is not None


def supported_algorithms():
    """Return the list of JWS algorithms SciTokens can sign and verify here."""
    algs = list(CLASSIC_ALGS)
    if mldsa_supported():
        algs.extend(MLDSA_PARAMS.keys())
    return algs


def _mldsa_classes(alg):
    """Return (private class, public class) for an ML-DSA name, or None if unsupported."""
    module = _mldsa_module()
    if module is None:
        return None
    _, _, priv_name, pub_name = MLDSA_PARAMS[alg]
    return getattr(module, priv_name), getattr(module, pub_name)


def _mldsa_alg_for_key(key, private):
    """Return the ML-DSA algorithm name matching a key object, or None."""
    module = _mldsa_module()
    if module is None:
        return None
    for alg, (_, _, priv_name, pub_name) in MLDSA_PARAMS.items():
        cls = getattr(module, priv_name if private else pub_name)
        if isinstance(key, cls):
            return alg
    return None


def algorithm_for_private_key(key):
    """Return the single JWS algorithm to sign with for a private key object."""
    # :raises UnsupportedKeyException: if the key type is not supported.
    if isinstance(key, rsa.RSAPrivateKey):
        return "RS256"
    if isinstance(key, ec.EllipticCurvePrivateKey):
        if key.curve.name == "secp256r1":
            return "ES256"
        raise UnsupportedKeyException(
            "Unsupported elliptic curve {0}; only P-256 (ES256) is supported".format(key.curve.name))
    alg = _mldsa_alg_for_key(key, private=True)
    if alg:
        return alg
    raise UnsupportedKeyException("Unsupported private key type: {0}".format(type(key).__name__))


def algorithm_for_public_key(key):
    """Return the single JWS algorithm that a public key object may verify."""
    # Each key is bound to exactly one algorithm, so a token can never be
    # verified with an algorithm the key was not meant for.
    #
    # :raises UnsupportedKeyException: if the key type is not supported.
    if isinstance(key, rsa.RSAPublicKey):
        return "RS256"
    if isinstance(key, ec.EllipticCurvePublicKey):
        if key.curve.name == "secp256r1":
            return "ES256"
        raise UnsupportedKeyException(
            "Unsupported elliptic curve {0}; only P-256 (ES256) is supported".format(key.curve.name))
    alg = _mldsa_alg_for_key(key, private=False)
    if alg:
        return alg
    raise UnsupportedKeyException("Unsupported public key type: {0}".format(type(key).__name__))


def _b64url_decode_strict(value, name):
    """Decode a base64url string (padding tolerated)."""
    # :raises ValueError: if the value is not a valid base64url string.
    if not isinstance(value, str):
        raise ValueError("'{0}' must be a base64url string".format(name))
    if not _B64URL_RE.match(value):
        raise ValueError("'{0}' is not valid base64url".format(name))
    stripped = value.rstrip("=")
    padded = stripped + "=" * (-len(stripped) % 4)
    try:
        return base64.urlsafe_b64decode(padded.encode("ascii"))
    except (binascii.Error, ValueError):
        raise ValueError("'{0}' is not valid base64url".format(name)) from None


def _b64url_encode(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _parse_akp_jwk(jwk, expected_alg=None, allow_private=False):
    """Validate an RFC 9964 AKP JWK and return (alg, pub bytes, seed bytes or None)."""
    # :raises ValueError: describing the first problem found.  Messages never
    # include key material.
    if not isinstance(jwk, dict):
        raise ValueError("JWK must be a JSON object")
    if jwk.get("kty") != "AKP":
        raise ValueError("JWK 'kty' must be 'AKP' for ML-DSA keys")
    alg = jwk.get("alg")
    if alg is None:
        raise ValueError("AKP JWK is missing the required 'alg' parameter")
    if not isinstance(alg, str):
        raise ValueError("AKP JWK 'alg' must be a string")
    if alg not in MLDSA_PARAMS:
        raise ValueError("AKP JWK 'alg' {0} is not a supported ML-DSA algorithm "
                         "({1})".format(untrusted_repr(alg), ", ".join(MLDSA_PARAMS)))
    if expected_alg is not None and alg != expected_alg:
        raise ValueError("AKP JWK 'alg' {0!r} does not match {1}".format(alg, expected_alg))
    if "priv" in jwk and not allow_private:
        raise ValueError("AKP JWK contains a private key ('priv'); refusing to use a published private key")
    if "pub" not in jwk:
        raise ValueError("AKP JWK is missing the required 'pub' parameter")
    pub = _b64url_decode_strict(jwk["pub"], "pub")
    pub_len = MLDSA_PARAMS[alg][0]
    if len(pub) != pub_len:
        raise ValueError("AKP JWK 'pub' is {0} bytes; {1} requires {2}".format(len(pub), alg, pub_len))
    seed = None
    if "priv" in jwk:
        seed = _b64url_decode_strict(jwk["priv"], "priv")
        if len(seed) != MLDSA_SEED_LEN:
            raise ValueError("AKP JWK 'priv' must be a {0}-byte seed".format(MLDSA_SEED_LEN))
    return alg, pub, seed


def akp_jwk_thumbprint(alg, pub):
    """Return the RFC 7638 JWK Thumbprint (SHA-256, base64url) of an AKP public key."""
    # RFC 9964 section 6: the required members are "alg", "kty" and "pub",
    # serialized in that (lexicographic) order with no whitespace.
    members = json.dumps({"alg": alg, "kty": "AKP", "pub": _b64url_encode(pub)},
                         sort_keys=True, separators=(",", ":"))
    return _b64url_encode(hashlib.sha256(members.encode("utf-8")).digest())


def check_jwk_alg_consistency(jwk):
    """Reject JWKs whose ``alg`` names an ML-DSA algorithm for a non-AKP key type."""
    # AKP keys with a non-ML-DSA ``alg`` are rejected by
    # :func:`public_key_from_akp_jwk`.
    #
    # :raises UnsupportedKeyException: on a mismatch.
    kty = jwk.get("kty")
    alg = jwk.get("alg")
    if kty != "AKP" and isinstance(alg, str) and alg in MLDSA_PARAMS:
        raise UnsupportedKeyException(
            "JWK with 'kty' {0} cannot be used with ML-DSA algorithm {1!r}".format(untrusted_repr(kty), alg))


def public_key_from_akp_jwk(jwk):
    """Build an ML-DSA public key from an RFC 9964 AKP JWK, strictly."""
    # :raises UnsupportedKeyException: if the JWK is malformed or contains a
    # private key; :class:`AlgorithmUnavailableException` (a subclass) if
    # ML-DSA is not supported here.
    try:
        alg, pub, _ = _parse_akp_jwk(jwk)
    except ValueError as ex:
        raise UnsupportedKeyException(str(ex)) from None
    classes = _mldsa_classes(alg)
    if classes is None:
        raise AlgorithmUnavailableException(mldsa_unsupported_message(alg))
    try:
        return classes[1].from_public_bytes(pub)
    except UnsupportedAlgorithm as ex:
        raise AlgorithmUnavailableException("Unable to load {0} public key: {1}".format(alg, ex)) from None
    except ValueError as ex:
        raise UnsupportedKeyException("Unable to load {0} public key: {1}".format(alg, ex)) from None


def load_public_key_pem(data):
    """Load a PEM (SubjectPublicKeyInfo) public key."""
    # A key this environment cannot handle (for example an ML-DSA key where
    # ML-DSA is unsupported) raises :class:`AlgorithmUnavailableException` rather
    # than cryptography's ``UnsupportedAlgorithm`` or ``ValueError``.  Any
    # other parse failure (malformed PEM) raises ``ValueError`` as before.
    if isinstance(data, str):
        data = data.encode()
    try:
        return serialization.load_pem_public_key(data, backend=default_backend())
    except UnsupportedAlgorithm as ex:
        raise AlgorithmUnavailableException(
            "Unable to load public key: {0}. {1}".format(ex, mldsa_unsupported_message())) from None
    except ValueError:
        if not mldsa_supported() and _looks_like_mldsa(data):
            raise AlgorithmUnavailableException(
                "Unable to load public key. {0}".format(mldsa_unsupported_message())) from None
        raise


# DER encodings of the ML-DSA algorithm OIDs (2.16.840.1.101.3.4.3.17-19),
# used only to give a more helpful error message.
_MLDSA_OID_DER = (
    bytes.fromhex("0609608648016503040311"),
    bytes.fromhex("0609608648016503040312"),
    bytes.fromhex("0609608648016503040313"),
)


def _pem_body(data):
    try:
        lines = [line.strip() for line in data.decode("ascii", "replace").splitlines()]
        body = "".join(line for line in lines if line and not line.startswith("-----"))
        return base64.b64decode(body)
    except (binascii.Error, ValueError):
        return b""


def _looks_like_mldsa(data):
    der = _pem_body(data)
    return any(oid in der for oid in _MLDSA_OID_DER)


def mldsa_private_key_hint(data):
    """Return a hint for PEM private key bytes that failed to load."""
    # The hint is non-empty only if the key looks like an ML-DSA key.
    #
    # OpenSSL 3.5 writes ML-DSA private keys as seed plus expanded key by
    # default; cryptography loads only the seed-only form.
    if isinstance(data, str):
        data = data.encode()
    if not _looks_like_mldsa(data):
        return ""
    if not mldsa_supported():
        return " " + mldsa_unsupported_message()
    return (" This looks like an ML-DSA private key that is not in seed-only form "
            "(OpenSSL writes seed plus expanded key by default). Re-export it seed-only, "
            "for example: openssl pkey -in key.pem "
            "-provparam ml-dsa.output_formats=seed-only -out seed.pem")


class MLDSAAlgorithm(Algorithm):
    """PyJWT algorithm implementing pure ML-DSA (RFC 9964) with an empty context."""

    # Works with PyJWT 2.2 and later.  Instances are only created when ML-DSA
    # is supported by the installed cryptography.

    def __init__(self, name):
        """Create the algorithm for one ML-DSA parameter set, e.g. ``ML-DSA-44``."""
        if name not in MLDSA_PARAMS:
            raise ValueError("Unknown ML-DSA algorithm {0}".format(name))
        classes = _mldsa_classes(name)
        if classes is None:
            raise AlgorithmUnavailableException(mldsa_unsupported_message(name))
        self.name = name
        self.pub_len, self.sig_len = MLDSA_PARAMS[name][0], MLDSA_PARAMS[name][1]
        self._priv_cls, self._pub_cls = classes
        # PyJWT >= 2.10 checks key types through this attribute; harmless on
        # older releases.
        self._crypto_key_types = (self._priv_cls, self._pub_cls)

    def prepare_key(self, key):
        """Return a key object of this parameter set from a key object or PEM."""
        if isinstance(key, (self._priv_cls, self._pub_cls)):
            return key
        if isinstance(key, str):
            key = key.encode("utf-8")
        if isinstance(key, bytes):
            try:
                if b"PRIVATE KEY" in key:
                    loaded = serialization.load_pem_private_key(key, password=None, backend=default_backend())
                else:
                    loaded = serialization.load_pem_public_key(key, backend=default_backend())
            except (ValueError, TypeError, UnsupportedAlgorithm) as ex:
                raise InvalidKeyError("Unable to load {0} key: {1}".format(self.name, ex)) from None
            if isinstance(loaded, (self._priv_cls, self._pub_cls)):
                return loaded
            raise InvalidKeyError("Key is not an {0} key".format(self.name))
        raise InvalidKeyError("Expecting an {0} private or public key".format(self.name))

    def sign(self, msg, key):
        """Sign ``msg`` with an ML-DSA private key of this parameter set."""
        if not isinstance(key, self._priv_cls):
            raise InvalidKeyError("Signing with {0} requires an {0} private key".format(self.name))
        # Pure ML-DSA with an empty context string, as RFC 9964 requires.
        return key.sign(msg)

    def verify(self, msg, key, sig):
        """Return True if ``sig`` is a valid signature of ``msg`` by ``key``."""
        if isinstance(key, self._priv_cls):
            key = key.public_key()
        if not isinstance(key, self._pub_cls):
            return False
        if len(sig) != self.sig_len:
            return False
        try:
            key.verify(sig, msg)
        except InvalidSignature:
            return False
        return True

    def to_jwk(self, key_obj, as_dict=False):
        """Return an RFC 9964 AKP JWK (``priv`` only for private keys)."""
        if isinstance(key_obj, self._priv_cls):
            pub = key_obj.public_key().public_bytes_raw()
            seed = key_obj.private_bytes_raw()
        elif isinstance(key_obj, self._pub_cls):
            pub = key_obj.public_bytes_raw()
            seed = None
        else:
            raise InvalidKeyError("Not an {0} key".format(self.name))
        jwk = {"kty": "AKP", "alg": self.name, "pub": _b64url_encode(pub)}
        if seed is not None:
            jwk["priv"] = _b64url_encode(seed)
        if as_dict:
            return jwk
        return json.dumps(jwk)

    def from_jwk(self, jwk):
        """Build a key from an AKP JWK, raising InvalidKeyError on any problem."""
        try:
            if isinstance(jwk, (str, bytes)):
                jwk = json.loads(jwk)
            _, pub, seed = _parse_akp_jwk(jwk, expected_alg=self.name, allow_private=True)
            if seed is not None:
                key = self._priv_cls.from_seed_bytes(seed)
                if not hmac.compare_digest(key.public_key().public_bytes_raw(), pub):
                    raise ValueError("AKP JWK 'priv' does not match 'pub'")
                return key
            return self._pub_cls.from_public_bytes(pub)
        except InvalidKeyError:
            raise
        except (ValueError, TypeError, AttributeError, UnsupportedAlgorithm) as ex:
            raise InvalidKeyError(str(ex)) from None


def ensure_mldsa_registered():
    """Make the ML-DSA algorithms available to PyJWT's module-level API."""
    # Idempotent and thread-safe.  Registers scitokens' implementation only for
    # ML-DSA names PyJWT does not already handle, and only when ML-DSA actually
    # works here.  Never replaces or removes PyJWT's own algorithms.
    global _REGISTERED
    if _REGISTERED:
        return
    with _REGISTER_LOCK:
        if _REGISTERED:
            return
        if mldsa_supported():
            native = get_default_algorithms()
            for name in MLDSA_PARAMS:
                if name in native:
                    LOGGER.debug("Using PyJWT's native %s implementation", name)
                    continue
                try:
                    jwt.register_algorithm(name, MLDSAAlgorithm(name))
                    LOGGER.debug("Registered scitokens' %s implementation with PyJWT", name)
                except ValueError:
                    # Already registered by someone else; use theirs.
                    LOGGER.debug("%s already registered with PyJWT; using existing handler", name)
        _REGISTERED = True
