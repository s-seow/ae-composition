import unittest, binascii
from src.primitives.mac import hmac_sha256, verify_hmac_sha256
from src.primitives.sym_enc import aes_ctr_encrypt, aes_ctr_decrypt, aes_cbc_pkcs7_encrypt, aes_cbc_pkcs7_decrypt
from src import util

class TestPrimitives(unittest.TestCase):

    def test_hmac_vectors(self):
        vectors = [
            (b'key', b'The quick brown fox jumps over the lazy dog', 'f7bc83f430538424b13298e6aa6fb143ef4d59a14946175997479dbc2d1a3cd8'),
            (b'\x00'*32, b'', 'b613679a0814d9ec772f95d778c35fc5ff1697c493715653c6c712144292c5ad'),
            (b'\x0b'*20, b'Hi There', 'b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7'),
            (b'Jefe', b'what do ya want for nothing?', '5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843'),
        ]

        for k,m,hex_tag in vectors:
            tag = hmac_sha256(k, m)
            self.assertEqual(binascii.hexlify(tag).decode(), hex_tag)
            self.assertTrue(verify_hmac_sha256(k, m, tag))


    def test_aes_ctr_roundtrip(self):
        k = util.randbytes(32)
        n, c = aes_ctr_encrypt(k, b"hello CTR")
        m = aes_ctr_decrypt(k, n, c)
        self.assertEqual(m, b"hello CTR")


    def test_aes_cbc_roundtrip(self):
        k = util.randbytes(32)
        iv, c = aes_cbc_pkcs7_encrypt(k, b"hello CBC")
        m = aes_cbc_pkcs7_decrypt(k, iv, c)
        self.assertEqual(m, b"hello CBC")

if __name__ == "__main__":
    unittest.main()
