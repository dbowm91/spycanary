"""Local review admission window policy; no queue or lease side effects."""
from dataclasses import dataclass
from datetime import datetime, timezone, tzinfo
import re
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError


DAYS = ("mon", "tue", "wed", "thu", "fri", "sat", "sun")
MAX_WINDOWS = 32
TIME = re.compile(r"(?:[01][0-9]|2[0-3]):[0-5][0-9]\Z")
ZONE = re.compile(r"[A-Za-z0-9_+.-]+(?:/[A-Za-z0-9_+.-]+)*\Z")


class ScheduleError(ValueError):
    """Invalid local schedule or clock input."""


def require(condition, message):
    if not condition:
        raise ScheduleError(message)


def minute(value):
    require(type(value) is str and TIME.fullmatch(value), "expected HH:MM")
    hours, minutes = value.split(":")
    return 60 * int(hours) + int(minutes)


@dataclass(frozen=True)
class Window:
    days: frozenset
    start: int
    end: int

    @classmethod
    def parse(cls, raw):
        require(type(raw) is dict and set(raw) == {"days", "start", "end"},
                "invalid runtime window")
        days = raw["days"]
        require(type(days) is list and 1 <= len(days) <= 7 and
                all(type(day) is str and day in DAYS for day in days),
                "invalid window weekdays")
        require(len(set(days)) == len(days), "duplicate weekday")
        start, end = minute(raw["start"]), minute(raw["end"])
        require(start != end, "equal window endpoints are ambiguous")
        return cls(frozenset(DAYS.index(day) for day in days), start, end)

    def contains(self, local):
        weekday = local.weekday()
        value = local.hour * 60 + local.minute
        if self.start < self.end:
            return weekday in self.days and self.start <= value < self.end
        return ((weekday in self.days and value >= self.start) or
                ((weekday - 1) % 7 in self.days and value < self.end))


@dataclass(frozen=True)
class ReviewSchedule:
    zone: tzinfo
    windows: tuple
    allow_operator_override: bool

    @classmethod
    def parse(cls, raw=None):
        """Accept a local trusted configuration object, not a queue record."""
        if raw is None:
            return cls(timezone.utc, (), False)
        require(type(raw) is dict and
                {"timezone", "windows"} <= set(raw) <=
                {"timezone", "windows", "allow_operator_override"},
                "invalid local schedule fields")
        name = raw["timezone"]
        require(type(name) is str and len(name) <= 128 and ZONE.fullmatch(name) and
                all(part not in (".", "..") for part in name.split("/")),
                "invalid timezone name")
        try:
            zone = timezone.utc if name == "UTC" else ZoneInfo(name)
        except (ZoneInfoNotFoundError, ValueError):
            raise ScheduleError("timezone not available") from None
        items = raw["windows"]
        require(type(items) is list and len(items) <= MAX_WINDOWS,
                "invalid runtime windows")
        windows = tuple(Window.parse(item) for item in items)
        require(len(set(windows)) == len(windows), "duplicate runtime window")
        override = raw.get("allow_operator_override", False)
        require(type(override) is bool, "invalid override policy")
        return cls(zone, windows, override)

    def admit_at(self, now, *, operator_override=False):
        """True means only that the time gate permits an admission attempt.

        Caller must source the override from a trusted local operator, then
        independently enforce all existing queue, retry, lease and slot
        constraints. This function cannot claim or cancel an existing job.
        """
        require(isinstance(now, datetime) and now.tzinfo is not None and
                now.utcoffset() is not None, "expected an aware clock instant")
        require(type(operator_override) is bool, "invalid operator override")
        if not self.windows or (operator_override and self.allow_operator_override):
            return True
        # Normalize an instant through UTC; local nonexistent wall times
        # must not be accepted as artificial instants in a skipped DST hour.
        try:
            local = now.astimezone(timezone.utc).astimezone(self.zone)
        except (OverflowError, ValueError):
            raise ScheduleError("clock instant outside supported range") from None
        return any(window.contains(local) for window in self.windows)
