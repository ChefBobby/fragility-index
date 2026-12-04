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

# Cache reads cost a fraction of the input price, which varies by model.
CACHE_READ_MULTIPLIER: dict[str, float] = {
    "claude-fable-5-2": 0.025,
    "claude-opus-5-5": 0.05,
    "claude-sonnet-5-5": 0.05,
}
DEFAULT_CACHE_READ_MULTIPLIER = 0.10
CACHE_WRITE_MULTIPLIER = 1.25  # 5-minute cache entries


def _cache_read_multiplier(model: str) -> float:
    return CACHE_READ_MULTIPLIER.get(model, DEFAULT_CACHE_READ_MULTIPLIER)


def cache_savings_usd(model: str, cache_read_tokens: int, cache_write_tokens: int) -> float:
    """What caching saved versus sending those tokens uncached (negative if writes cost more)."""
    input_price = PRICES_PER_MTOK.get(model, FALLBACK_PRICE)[0]
    saved = cache_read_tokens * input_price * (1 - _cache_read_multiplier(model))
    extra = cache_write_tokens * input_price * (CACHE_WRITE_MULTIPLIER - 1)
    return round((saved - extra) / 1_000_000, 6)


def estimate_cost_usd(model: str, usage: Any) -> float:
    """Estimate the cost of one response from its usage counts.

    Cache writes are billed at 1.25x the input price and cache reads at a per-model
    fraction of it (0.05x on Opus 5.5). Thinking tokens are included in output_tokens.
    """
    input_price, output_price = PRICES_PER_MTOK.get(model, FALLBACK_PRICE)
    input_tokens = getattr(usage, "input_tokens", 0) or 0
    output_tokens = getattr(usage, "output_tokens", 0) or 0
    cache_write = getattr(usage, "cache_creation_input_tokens", 0) or 0
    cache_read = getattr(usage, "cache_read_input_tokens", 0) or 0
    dollars = (
        input_tokens * input_price
        + cache_write * input_price * CACHE_WRITE_MULTIPLIER
        + cache_read * input_price * _cache_read_multiplier(model)
        + output_tokens * output_price
    ) / 1_000_000
    return round(dollars, 6)
