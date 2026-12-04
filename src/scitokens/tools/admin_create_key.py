
"""
Create the oauth2 certs file from a given private or public key.  The resulting format
should be something like:

{
    "keys": [
        {
            "alg": "RS256",
            "e": "AQAB",
            "kid": "ca78d4d8011b0442025c05885efba3f83764b436961d5cf09cec408ac6c675f2",
            "kty": "RSA",
            "n": "07llFSVsW8cXjy0kG2jHYm084QaSEZcrtw02fHbo30gxgdp6h-maIwNkj_xB-N29kUAe0McoJaL_P4P29rZfh_gh06f9fu60g_GPfVXBuKI61k1FfseaHLtwk2l20WOYHnx92v69UeylJEyNVVYNEhPUHEZdWWqzOjMUIC7XBnQ_GRiGu_9y7JFY-sIS28Iv36r7HKxv1k_i_B5LpOcZ0wUVxmk2WsflgSLg94iUAs8EU2ugI0ea8HG8hP6lPvcWdz4xIQlPYaovrLV_PgTOxVouye979BGIiWgkC7v0hYn5TV7xoIu_3ytm-MKFfas3MZ0cnGBWjlBqVNf-wNguSQ==",
            "use": "sig"
        }
    ]
}

ML-DSA keys (--alg ML-DSA-44, ML-DSA-65 or ML-DSA-87) are written as RFC 9964
"AKP" JWKs, and private keys as seed-only PKCS#8 PEM.

"""

import sys
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives.asymmetric import rsa, ec
import binascii
import json
import argparse
from scitokens.utils import string_from_long, bytes_from_long
from scitokens.utils import algorithms
from scitokens.utils.errors import UnsupportedKeyException

ALGORITHM_CHOICES = list(algorithms.CLASSIC_ALGS) + list(algorithms.MLDSA_PARAMS)


def add_args():
    """
    Generate the ArgumentParser object for the CLI.
    """
    parser = argparse.ArgumentParser(description='Format a given public key (or create one from a private key) in the format needed for OAuth2 issuer')

    # Mutual exclude.  Either give the private keyfile, or public, but not both, and at least 1
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument('--private-keyfile',
                        help='Location of the unencrypted private key file')
    group.add_argument('--public-keyfile',
                        help='Location of a public key file')
    group.add_argument('--create-keys',
                        help='Create the private and public keys',
                        action='store_true')

    parser.add_argument('--jwks-public', help='Print the JWK formatted public key', action='store_true')
    parser.add_argument('--jwks-private', help='Print the JWK formatted private key', action='store_true')
    parser.add_argument('--pem-private', help='Print the PEM formatted private key', action='store_true')
    parser.add_argument('--pem-public', help='Print the PEM formatted public key', action='store_true')
    parser.add_argument('--alg', choices=ALGORITHM_CHOICES,
                        help='Key algorithm.  With --create-keys the default is RS256; with a key file '
                             'it is detected from the key.')
    parser.add_argument('--ec', help='Use eliptical curve cryptograph (same as --alg ES256)', action='store_true')

    args = parser.parse_args()
    if args.ec:
        if args.alg and args.alg != "ES256":
            parser.error("--ec conflicts with --alg {0}".format(args.alg))
        args.alg = "ES256"
    return args


def _fail(message):
    print("Error: {0}".format(message), file=sys.stderr)
    sys.exit(1)


def _require_mldsa(alg):
    if alg in algorithms.MLDSA_PARAMS and not algorithms.mldsa_supported():
        _fail(algorithms.mldsa_unsupported_message(alg))


def _load_private_key(filename):
    with open(filename, 'rb') as key_file:
        data = key_file.read()
    try:
        return serialization.load_pem_private_key(data, password=None, backend=default_backend())
    except (ValueError, TypeError, UnsupportedAlgorithm) as ex:
        _fail("Unable to load private key {0}: {1}.{2}".format(
            filename, ex, algorithms.mldsa_private_key_hint(data)))


def _load_public_key(filename):
    with open(filename, 'rb') as key_file:
        data = key_file.read()
    try:
        return algorithms.load_public_key_pem(data)
    except (ValueError, UnsupportedKeyException) as ex:
        _fail("Unable to load public key {0}: {1}".format(filename, ex))


def _create_private_key(alg):
    if alg == "ES256":
        return ec.generate_private_key(ec.SECP256R1(), backend=default_backend())
    if alg in algorithms.MLDSA_PARAMS:
        _require_mldsa(alg)
        from cryptography.hazmat.primitives.asymmetric import mldsa
        return getattr(mldsa, algorithms.MLDSA_PARAMS[alg][2]).generate()
    return rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
        backend=default_backend()
    )


def _make_kid(public_key, alg):
    """Return the kid: the RFC 7638 thumbprint for ML-DSA, else 4 hex chars of SHA-256 of RSA n or EC x."""
    # ML-DSA keys use the full thumbprint (RFC 9964 section 6): a 16-bit kid
    # can collide between two keys of one issuer.  RSA and EC keep the short
    # form so existing kids do not change.
    if alg in algorithms.MLDSA_PARAMS:
        return algorithms.akp_jwk_thumbprint(alg, public_key.public_bytes_raw())
    digest = hashes.Hash(hashes.SHA256(), backend=default_backend())
    if alg == "ES256":
        digest.update(bytes_from_long(public_key.public_numbers().x))
    else:
        digest.update(bytes_from_long(public_key.public_numbers().n))
    return binascii.hexlify(digest.finalize())[:4].decode('utf-8')


def _print_json(data):
    print(json.dumps(data, sort_keys=True, indent=4, separators=(',', ': ')))


def main():
    """
    Given a set of command line parameters, generate a corresponding oauth2 certs file.
    """
    args = add_args()
    private_key = None
    public_key = None
    _require_mldsa(args.alg)

    if args.private_keyfile:
        private_key = _load_private_key(args.private_keyfile)
        public_key = private_key.public_key()
    elif args.public_keyfile:
        # Check for conflicting arguments
        if args.jwks_private or args.pem_private:
            raise Exception("Only given public key on command line, cannot output private keys")
        public_key = _load_public_key(args.public_keyfile)
    elif args.create_keys:
        # Create the private key
        private_key = _create_private_key(args.alg or "RS256")
        public_key = private_key.public_key()

    # Detect the algorithm from the key itself
    try:
        alg = algorithms.algorithm_for_public_key(public_key)
    except UnsupportedKeyException as ex:
        _fail(str(ex))
    if args.alg and args.alg != alg:
        _fail("Key is a {0} key, but --alg {1} (or --ec) was given".format(alg, args.alg))

    kid = _make_kid(public_key, alg)
    is_mldsa = alg in algorithms.MLDSA_PARAMS

    if args.jwks_public:
        if is_mldsa:
            jwk = algorithms.MLDSAAlgorithm(alg).to_jwk(public_key, as_dict=True)
            jwk.update({"use": "sig", "kid": kid})
        elif alg == "ES256":
            public_numbers = public_key.public_numbers()
            jwk = {
                "alg": "ES256",
                "crv": "P-256",
                "x": string_from_long(public_numbers.x),
                "y": string_from_long(public_numbers.y),
                "kty": "EC",
                "use": "sig",
                "kid": kid
            }
        else:
            public_numbers = public_key.public_numbers()
            jwk = {
                "alg": "RS256",
                "n": string_from_long(public_numbers.n),
                "e": string_from_long(public_numbers.e),
                "kty": "RSA",
                "use": "sig",
                "kid": kid
            }
        _print_json({'keys': [jwk]})

    if args.jwks_private:
        if is_mldsa:
            jwk = algorithms.MLDSAAlgorithm(alg).to_jwk(private_key, as_dict=True)
            jwk.update({"use": "sig", "kid": kid})
        elif alg == "ES256":
            private_numbers = private_key.private_numbers()
            jwk = {
                'kty': 'EC',
                "crv": "P-256",
                'kid': kid,
                "x": string_from_long(private_numbers.public_numbers.x),
                "y": string_from_long(private_numbers.public_numbers.y),
                'd': string_from_long(private_numbers.private_value)
            }
        else:
            private_numbers = private_key.private_numbers()
            jwk = {
                'kty': 'RSA',
                "alg": "RS256",
                'kid': kid,
                "n": string_from_long(private_numbers.public_numbers.n),
                "e": string_from_long(private_numbers.public_numbers.e),
                'p': string_from_long(private_numbers.p),
                'q': string_from_long(private_numbers.q),
                'd': string_from_long(private_numbers.d),
                'dp': string_from_long(private_numbers.dmp1),
                'dq': string_from_long(private_numbers.dmq1),
                'qi': string_from_long(private_numbers.iqmp),
            }
        _print_json({'keys': [jwk]})

    if args.pem_private:
        # ML-DSA keys cannot be written in the traditional OpenSSL format;
        # PKCS#8 from cryptography is the seed-only form.
        private_format = (serialization.PrivateFormat.PKCS8 if is_mldsa
                          else serialization.PrivateFormat.TraditionalOpenSSL)
        private_pem = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=private_format,
            encryption_algorithm=serialization.NoEncryption()
        )
        for line in private_pem.splitlines():
            print(line.decode())

    if args.pem_public:
        public_pem = public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )
        for line in public_pem.splitlines():
            print(line.decode())


if __name__ == "__main__":
    main()
