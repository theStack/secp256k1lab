import json
import unittest
from hashlib import sha512
from pathlib import Path
from random import randbytes

from secp256k1lab.ecdsa_p521 import ecdsa_sign_p1363_low_s, ecdsa_verify_p1363_low_s
from secp256k1lab.keys_p521 import pubkey_gen_plain
from secp256k1lab.p521 import GE, Scalar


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

    def test_wycheproof_vectors(self):
        # Test against vectors from the Wycheproof repository
        # [https://github.com/C2SP/wycheproof/blob/main/testvectors_v1/ecdsa_secp521r1_sha512_p1363_test.json]
        vectors_file = Path(__file__).parent / "vectors" / "wycheproof" / "ecdsa_secp521r1_sha512_p1363_test.json"
        with open(vectors_file, encoding='utf8') as jsonfile:
            vectors = json.load(jsonfile)
            for group in vectors['testGroups']:
                pubkey = bytes.fromhex(group['publicKey']['uncompressed'])
                for case in group['tests']:
                    with self.subTest(i=case['tcId']):
                        self.subtest_wycheproof_vectors_case(pubkey, case)

    def subtest_wycheproof_vectors_case(self, pubkey, case):
        msghash = sha512(bytes.fromhex(case['msg'])).digest()
        sig = bytes.fromhex(case['sig'])
        result_str = case['result']
        comment = case['comment']

        result = result_str == 'valid'
        assert result or result_str == 'invalid'
        if result:
            # The Wycheproof vectors don't know about the low-S rule. A valid signature
            # with high S must be rejected, but verify after negating S (mod n).
            assert len(sig) == 132
            s = Scalar.from_bytes_nonzero_checked(sig[66:])
            if int(s) > GE.ORDER_HALF:
                self.assertFalse(ecdsa_verify_p1363_low_s(msghash, pubkey, sig),
                                 f"ECDSA test vector ({comment}): verification with high S succeeded unexpectedly")
                sig = sig[:66] + (-s).to_bytes()
        if len(sig) != 132:  # TODO: alternatively, could return False for invalid lengths
            with self.assertRaises(ValueError):
                _ = ecdsa_verify_p1363_low_s(msghash, pubkey, sig)
            result_actual = False
        else:
            result_actual = ecdsa_verify_p1363_low_s(msghash, pubkey, sig)
        if result:
            self.assertEqual(result, result_actual, f"ECDSA test vector ({comment}): verification failed unexpectedly")
        else:
            self.assertEqual(result, result_actual, f"ECDSA test vector ({comment}): verification succeeded unexpectedly")
