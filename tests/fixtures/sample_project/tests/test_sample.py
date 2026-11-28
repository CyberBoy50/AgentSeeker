import unittest

from clean import add, greet


class TestSample(unittest.TestCase):
    def test_add(self):
        self.assertEqual(add(2, 3), 5)

    def test_greet(self):
        self.assertEqual(greet("Cyber"), "Hello Cyber")

    def test_greet_rejects_empty(self):
        with self.assertRaises(ValueError):
            greet("")


if __name__ == "__main__":
    unittest.main()
