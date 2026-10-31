"""Billing line-item math for Acme Payments (synthetic demo fixture)."""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class LineItem:
    description: str
    quantity: int
    unit_cents: int

    @property
    def total_cents(self) -> int:
        return self.quantity * self.unit_cents


def invoice_total_cents(items: list[LineItem], tax_rate: float = 0.0) -> int:
    """Sum line items and apply a tax rate, rounded to the nearest cent."""
    subtotal = sum(item.total_cents for item in items)
    return round(subtotal * (1.0 + tax_rate))
