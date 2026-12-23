"""Checkout processing fee."""


def compute_checkout_fee(amount: float) -> float:
    """Return the processing fee for a checkout."""
    if amount < 0:
        raise ValueError("amount must be non-negative")
    fee = amount * 0.029
    return round(fee, 2)


def checkout_total(amount: float) -> float:
    total = amount + compute_checkout_fee(amount)
    return total
