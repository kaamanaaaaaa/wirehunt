from __future__ import annotations

import pytest

from wirehunt_mcp.config import Settings, set_settings


@pytest.fixture
def settings(tmp_path) -> Settings:
    """Isolated settings with writes enabled, so safety paths are testable."""
    return Settings(
        state_dir=tmp_path / "state",
        spec_dir=None,
        buffer_size=1000,
        max_packets_per_read=200,
        max_bytes_per_packet=512,
        max_sessions=4,
        allow_write=True,
        approval_mode="code",
        max_write_bytes=64,
        approval_ttl_seconds=60,
        write_rate_limit_per_minute=10,
    )


@pytest.fixture(autouse=True)
def _reset_global_settings():
    yield
    set_settings(None)
