import hmac

from .p521 import GE, G, Scalar


def rfc6979_nonce(seckey: bytes, msghash: bytes) -> Scalar:
    """Compute signing nonce using RFC6979 (with HMAC-SHA512).

    Only the first nonce candidate is computed. RFC6979 specifies to retry if the
    candidate is not in the range 1..n-1; as this happens only with negligible
    probability, a ValueError is raised in that case instead."""
    keydata = seckey + Scalar.from_bytes_wrapping(msghash).to_bytes()
    v = bytes([1] * 64)
    k = bytes([0] * 64)
    k = hmac.new(k, v + b"\x00" + keydata, 'sha512').digest()
    v = hmac.new(k, v, 'sha512').digest()
    k = hmac.new(k, v + b"\x01" + keydata, 'sha512').digest()
    v = hmac.new(k, v, 'sha512').digest()
    v1 = hmac.new(k, v, 'sha512').digest()
    v2 = hmac.new(k, v1, 'sha512').digest()
    return Scalar.from_int_nonzero_checked(int.from_bytes(v1 + v2, 'big') >> 503)


def ecdsa_sign_p1363_low_s(msghash: bytes, seckey: bytes) -> bytes:
    """Construct a IEEE P1363-encoded ECDSA signature with low S value.

    The nonce is derived deterministically according to RFC6979. Raises a ValueError
    if the message hash or the secret key is invalid.

    See https://en.wikipedia.org/wiki/Elliptic_Curve_Digital_Signature_Algorithm for the
    ECDSA signer algorithm."""
    if len(msghash) != 64:
        raise ValueError("The message hash must be a 64-byte array.")
    if len(seckey) != 66:
        raise ValueError("The secret key must be a 66-byte array.")
    try:
        d = Scalar.from_bytes_nonzero_checked(seckey)
    except ValueError:
        raise ValueError("The secret key must represent an integer in the range 1..n-1.")
    z = Scalar.from_bytes_wrapping(msghash)
    k = rfc6979_nonce(seckey, msghash)
    R = k * G
    r = Scalar.from_int_wrapping(int(R.x))
    s = (k ** (-1)) * (z + d * r)
    if int(s) > GE.ORDER_HALF:
        s = -s
    # Serialize in IEEE P1363 format, i.e. fixed-length raw concatenation r || s
    return r.to_bytes() + s.to_bytes()


def ecdsa_verify_p1363_low_s(msghash: bytes, pubkey: bytes, sig: bytes) -> bool:
    """Verify a IEEE P1363-encoded ECDSA signature with low S value.

    Returns False if the signature's S value is larger than half the group order, if the
    public key cannot be parsed, or if the signature is not valid for the given message
    hash and public key. Raises a ValueError if any of the passed byte strings have
    an invalid length.

    See https://en.wikipedia.org/wiki/Elliptic_Curve_Digital_Signature_Algorithm for the
    ECDSA verifier algorithm."""
    if len(msghash) != 64:
        raise ValueError("The message hash must be a 64-byte array.")
    if len(pubkey) not in (67, 133):
        raise ValueError("The public key must be a 67-byte or 133-byte array.")
    if len(sig) != 132:
        raise ValueError("The signature must be a 132-byte array.")

    try:
        r = Scalar.from_bytes_nonzero_checked(sig[:66])
        s = Scalar.from_bytes_nonzero_checked(sig[66:])
    except ValueError:
        return False

    if int(s) > GE.ORDER_HALF:
        return False
    z = Scalar.from_bytes_wrapping(msghash)

    # Run verifier algorithm on r, s
    w = s ** (-1)
    try:
        P = GE.from_bytes(pubkey)
    except ValueError:
        return False
    R = GE.batch_mul((z * w, G), (r * w, P))
    if R.infinity or Scalar.from_int_wrapping(int(R.x)) != r:
        return False
    return True
