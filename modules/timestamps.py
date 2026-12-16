"""Shared timestamp parsing and ordering for SecureWatch.

Offset-aware event timestamps are compared as UTC instants while their stored
text remains untouched. Historical naive timestamps have unknown timezone:
they are ordered by their wall-clock value in a separate group before aware
timestamps (after aware timestamps when sorting in reverse), and must not be
used for time-window detection.

Generated workflow timestamps use fixed-precision UTC ISO 8601 text ending in
``Z`` so their representation is consistent across supported databases.
"""

import re
from dataclasses import dataclass
from datetime import datetime, timezone
from decimal import Decimal


_TIMESTAMP_FRACTION = re.compile(r"[T ]\d{2}:\d{2}:\d{2}[.,](\d+)")
_UTC_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)


@dataclass(frozen=True)
class ParsedTimestamp:
    """Parsed timestamp precision and timezone classification."""

    aware: bool
    seconds: Decimal


def parse_timestamp(value, *, require_timezone=False):
    """Parse ISO 8601 text without losing fractional precision.

    Raises ``ValueError`` for invalid values and, when requested, timezone-naive
    values. The returned Decimal represents UTC seconds for aware values and
    wall-clock seconds from the epoch for naive values; those domains are never
    compared to one another as instants.
    """
    if not isinstance(value, str) or not value.strip():
        raise ValueError("Timestamp must be non-empty ISO 8601 text.")

    original = value.strip()
    try:
        parsed = datetime.fromisoformat(original.replace("Z", "+00:00"))
    except ValueError as error:
        raise ValueError("Timestamp must be valid ISO 8601 text.") from error

    aware = parsed.utcoffset() is not None
    if require_timezone and not aware:
        raise ValueError(
            "Timezone-naive timestamps are not accepted; include Z or an explicit UTC offset."
        )

    whole_second = parsed.replace(microsecond=0)
    if aware:
        whole_second = whole_second.astimezone(timezone.utc)
        delta = whole_second - _UTC_EPOCH
    else:
        delta = whole_second - _UTC_EPOCH.replace(tzinfo=None)

    seconds = Decimal(delta.days * 86400 + delta.seconds)
    fraction_match = _TIMESTAMP_FRACTION.search(original)
    if fraction_match:
        seconds += Decimal("0." + fraction_match.group(1))

    return ParsedTimestamp(aware=aware, seconds=seconds)


def timestamp_order_key(value):
    """Return a stable order key, keeping unknown-zone values separate.

    Invalid values sort first, historical naive values next by wall-clock
    value, and aware values last by UTC instant. This deliberately does not
    claim a chronological relationship between naive and aware values.
    """
    try:
        parsed = parse_timestamp(value)
    except ValueError:
        return (0, Decimal(0))

    return (2 if parsed.aware else 1, parsed.seconds)


def utc_timestamp_text():
    """Return an application-generated UTC timestamp at fixed microsecond precision."""
    return (
        datetime.now(timezone.utc)
        .isoformat(timespec="microseconds")
        .replace("+00:00", "Z")
    )
