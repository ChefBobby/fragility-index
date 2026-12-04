"""Published per-token prices, used to estimate what each score costs.

These are estimates for the daily budget, not a bill: check the Anthropic Console for
actual charges. Prices are US dollars per million tokens (input, output).
"""

from __future__ import annotations

from typing import Any

PRICES_PER_MTOK: dict[str, tuple[float, float]] = {
    "claude-fable-5-2": (8.00, 40.00),
    "claude-opus-5-5": (4.00, 20.00),
    "claude-opus-5": (5.00, 25.00),
    "claude-opus-4-8": (5.00, 25.00),  # a possible refusal fallback
    "claude-sonnet-5-5": (2.00, 10.00),
    "claude-sonnet-5": (2.00, 10.00),
    "claude-haiku-5-5": (0.10, 0.50),
}
# Unknown models are priced like the most expensive one, so the budget errs on the safe side.
FALLBACK_PRICE = max(PRICES_PER_MTOK.values())


def estimate_cost_usd(model: str, usage: Any) -> float:
    """Estimate the cost of one response from its usage counts.

    Cache writes are billed at 1.25x the input price and cache reads at 0.1x. Thinking
    tokens are included in output_tokens.
    """
    input_price, output_price = PRICES_PER_MTOK.get(model, FALLBACK_PRICE)
    input_tokens = getattr(usage, "input_tokens", 0) or 0
    output_tokens = getattr(usage, "output_tokens", 0) or 0
    cache_write = getattr(usage, "cache_creation_input_tokens", 0) or 0
    cache_read = getattr(usage, "cache_read_input_tokens", 0) or 0
    dollars = (
        input_tokens * input_price
        + cache_write * input_price * 1.25
        + cache_read * input_price * 0.10
        + output_tokens * output_price
    ) / 1_000_000
    return round(dollars, 6)
