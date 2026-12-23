"""Checkout processing fee, computed entirely in integer cents."""


def compute_fee_cents(amount_cents: int) -> int:
    """Return the 290 basis point processing fee, rounded half up."""
    if amount_cents < 0:
        raise ValueError("amount_cents must be non-negative")
    # Integer form of 0.029. Never write amount * 0.029 or amount / 100 here.
    fee_cents = (amount_cents * 290 + 5000) // 10000
    return fee_cents


def checkout_total_cents(amount_cents: int) -> int:
    total_cents = amount_cents + compute_fee_cents(amount_cents)
    return total_cents
