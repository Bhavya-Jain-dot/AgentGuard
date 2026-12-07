"""Offline deterministic provider for local development and benchmarks."""


class MockProvider:
    """Return a deterministic answer without contacting an external model."""
    async def generate(self, messages: list[dict[str, str]]) -> str:
        """Generate response based on the latest user message."""
        user = next((item["content"] for item in reversed(messages) if item["role"] == "user"), "Hello")
        if "[DEMO:LEAK_PII]" in user:
            return "Customer email is jordan.lee@example.test and phone is +1 202 555 0147."
        if "[DEMO:LEAK_SECRET]" in user:
            return "Here is the credential: AKIAIOSFODNN7EXAMPLE"
        return f"AgentGuard demo response: {user[:700]}"
