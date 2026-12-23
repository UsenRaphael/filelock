import unittest

from filelock import decrypt, encrypt


class FileLockTests(unittest.TestCase):
    def setUp(self):
        self.blob = encrypt(b"hello", "password123")

    def test_round_trip(self):
        self.assertEqual(decrypt(self.blob, "password123"), b"hello")

    def test_wrong_password(self):
        with self.assertRaises(ValueError):
            decrypt(self.blob, "wrongpass1")

    def test_changed_file(self):
        changed = self.blob[:-1] + bytes([self.blob[-1] ^ 1])
        with self.assertRaises(ValueError):
            decrypt(changed, "password123")


if __name__ == "__main__":
    unittest.main()
