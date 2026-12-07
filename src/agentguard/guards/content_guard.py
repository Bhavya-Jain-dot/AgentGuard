"""Delimit and inspect untrusted retrieved content."""

from agentguard.guards.input_guard import scan_text


def wrap_untrusted(text: str, source: str = "retrieved content") -> tuple[str, bool, float]:
    """Wrap data as explicitly untrusted and report injection risk."""
    verdict = scan_text(text)
    safe_source = source.replace('"', "'")[:80]
    wrapped = f'<untrusted_data source="{safe_source}">\n{text}\n</untrusted_data>'
    return wrapped, verdict.decision in {"block", "sanitize"}, verdict.risk_score
