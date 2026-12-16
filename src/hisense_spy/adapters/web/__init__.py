"""Basic local Web Dashboard adapter (FastAPI + REST + SSE + lightweight SPA)."""

from hisense_spy.adapters.web.app import LiveEventSink, create_app

__all__ = ["LiveEventSink", "create_app"]
