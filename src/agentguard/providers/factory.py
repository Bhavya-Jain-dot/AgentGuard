"""Provider selection based on validated configuration."""

from agentguard.core.config import Settings
from agentguard.providers.mock import MockProvider


def make_provider(settings: Settings):
    """Construct the configured provider or an offline mock."""
    if settings.llm_provider.lower() == "mock":
        return MockProvider()
    if settings.llm_provider.lower() in {"openai", "gemini", "ollama"}:
        raise RuntimeError(f"Provider adapter '{settings.llm_provider}' is not configured; use mock or implement its adapter")
    raise ValueError(f"Unknown provider: {settings.llm_provider}")
