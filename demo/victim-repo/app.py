"""tiny-shop: a stand-in project for the Agent Black Box demo."""

PRICES = {"coffee": 4.50, "bagel": 3.25}


def total(cart):
    return round(sum(PRICES[item] * qty for item, qty in cart.items()), 2)


if __name__ == "__main__":
    print("tiny-shop total for 2 coffees + 1 bagel:", total({"coffee": 2, "bagel": 1}))
