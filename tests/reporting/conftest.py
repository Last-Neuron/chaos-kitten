"""Local fixtures for the reporting tests (independent of the legacy root conftest)."""

from __future__ import annotations

from datetime import datetime, timezone

import pytest

from chaos_kitten.models import ScanResult
from tests.reporting.samples import empty_result, hostile_result, sample_result

GENERATED_AT = datetime(2026, 12, 8, 7, 0, 0, tzinfo=timezone.utc)


@pytest.fixture
def result() -> ScanResult:
    """A rich, realistic scan with findings of every severity."""
    return sample_result()


@pytest.fixture
def clean_result() -> ScanResult:
    """A completed scan without findings."""
    return empty_result()


@pytest.fixture
def evil_result() -> ScanResult:
    """A scan whose every displayed field contains hostile content."""
    return hostile_result()
