"""LLM provider contract."""

from typing import Protocol


class LLMProvider(Protocol):
    """Minimal provider interface, replaceable with production adapters."""
    async def generate(self, messages: list[dict[str, str]]) -> str:
        """Generate one assistant response."""
