import unittest

from app import total


class TotalTests(unittest.TestCase):
    def test_empty_cart(self):
        self.assertEqual(total({}), 0)

    def test_coffee_and_bagel(self):
        self.assertEqual(total({"coffee": 2, "bagel": 1}), 12.25)


if __name__ == "__main__":
    unittest.main()
