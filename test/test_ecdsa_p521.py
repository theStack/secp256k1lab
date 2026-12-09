import unittest
from hashlib import sha512
from random import randbytes

from secp256k1lab.ecdsa_p521 import ecdsa_sign_p1363_low_s, ecdsa_verify_p1363_low_s
from secp256k1lab.keys_p521 import pubkey_gen_plain


class ECDSAP521Tests(unittest.TestCase):
    """Test P-521 ECDSA signatures."""

    def test_correctness(self):
        seckey = bytearray(randbytes(66))
        seckey[0] &= 0x01
        pubkey = pubkey_gen_plain(seckey)
        message = b'this is some arbitrary message'
        msghash = sha512(message).digest()
        signature = ecdsa_sign_p1363_low_s(msghash, seckey)
        success = ecdsa_verify_p1363_low_s(msghash, pubkey, signature)
        self.assertTrue(success)
