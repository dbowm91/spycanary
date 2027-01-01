import importlib.util
from datetime import datetime, timezone, timedelta
from pathlib import Path
import sys
import unittest

PATH = Path(__file__).resolve().parents[1] / "pipeline" / "review_schedule.py"
SPEC = importlib.util.spec_from_file_location("review_schedule", PATH)
MOD = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = MOD
SPEC.loader.exec_module(MOD)


def instant(text):
    return datetime.fromisoformat(text.replace("Z", "+00:00"))


def schedule(zone="UTC", days=None, start="01:00", end="03:00", override=False):
    return {"timezone": zone,
            "windows": [{"days": days or ["mon"], "start": start, "end": end}],
            "allow_operator_override": override}


class ScheduleTests(unittest.TestCase):
    def test_default_no_windows_and_strict_override(self):
        now = instant("2026-12-31T12:00:00Z")
        self.assertTrue(MOD.ReviewSchedule.parse().admit_at(now))
        self.assertTrue(MOD.ReviewSchedule.parse({"timezone": "UTC", "windows": []}).admit_at(now))
        self.assertFalse(MOD.ReviewSchedule.parse(schedule()).admit_at(now, operator_override=True))
        self.assertTrue(MOD.ReviewSchedule.parse(schedule(override=True)).admit_at(
            now, operator_override=True))
        with self.assertRaises(MOD.ScheduleError):
            MOD.ReviewSchedule.parse().admit_at(now, operator_override="true")
        with self.assertRaises(MOD.ScheduleError):
            MOD.ReviewSchedule.parse().admit_at(datetime(2026, 12, 31))

    def test_half_open_and_weekday(self):
        gate = MOD.ReviewSchedule.parse(schedule())
        for value, expected in [
            ("2026-12-28T00:59:59.999999Z", False),
            ("2026-12-28T01:00:00Z", True),
            ("2026-12-28T02:59:59.999999Z", True),
            ("2026-12-28T03:00:00Z", False),
            ("2026-12-29T01:30:00Z", False),
        ]:
            self.assertEqual(gate.admit_at(instant(value)), expected)

    def test_overnight_start_day_and_week_wrap(self):
        gate = MOD.ReviewSchedule.parse(schedule(days=["sun"], start="23:00", end="02:00"))
        for value, expected in [
            ("2026-12-27T22:59:59Z", False),
            ("2026-12-27T23:00:00Z", True),
            ("2026-12-28T01:59:59Z", True),
            ("2026-12-28T02:00:00Z", False),
            ("2026-12-29T01:00:00Z", False),
        ]:
            self.assertEqual(gate.admit_at(instant(value)), expected)

    def test_dst_skip_and_repeated_hour_restart(self):
        raw = schedule(zone="America/New_York", days=["sun"], start="01:00", end="02:00")
        cases = [
            ("2026-03-08T05:59:59Z", False),
            ("2026-03-08T06:00:00Z", True),
            ("2026-03-08T06:59:59Z", True),
            ("2026-03-08T07:00:00Z", False),
            ("2026-11-01T05:30:00Z", True),
            ("2026-11-01T06:30:00Z", True),
            ("2026-11-01T07:00:00Z", False),
        ]
        for value, expected in cases:
            # Reparse after simulated restart; no inherited slot/window state.
            self.assertEqual(MOD.ReviewSchedule.parse(raw).admit_at(instant(value)), expected)
        gap = MOD.ReviewSchedule.parse(schedule(zone="America/New_York", days=["sun"],
                                                start="02:00", end="03:00"))
        self.assertFalse(gap.admit_at(instant("2026-03-08T06:59:59Z")))
        self.assertFalse(gap.admit_at(instant("2026-03-08T07:00:00Z")))
        offset_clock = instant("2026-11-01T06:30:00Z").astimezone(
            timezone(timedelta(hours=7)))
        self.assertTrue(MOD.ReviewSchedule.parse(raw).admit_at(offset_clock))

    def test_overlapping_windows_union_and_fresh_clock(self):
        raw = {"timezone":"UTC", "windows":[
            {"days":["mon"],"start":"01:00","end":"02:30"},
            {"days":["mon"],"start":"02:00","end":"03:00"},
        ]}
        gate = MOD.ReviewSchedule.parse(raw)
        self.assertTrue(gate.admit_at(instant("2026-12-28T02:15:00Z")))
        self.assertFalse(gate.admit_at(instant("2026-12-28T03:00:00Z")))
        self.assertTrue(gate.admit_at(instant("2026-12-28T01:15:00Z")))
        # Admission is stateless even if the caller's clock has stepped.
        gap = MOD.ReviewSchedule.parse(schedule(zone="America/New_York", days=["sun"],
                                                start="02:00", end="03:00"))
        imaginary = datetime(2026, 3, 8, 2, 30, tzinfo=MOD.ZoneInfo("America/New_York"))
        self.assertFalse(gap.admit_at(imaginary))

    def test_malformed_configuration_fails_closed(self):
        for raw in [
            [], {}, {"timezone": "UTC", "windows": [], "queue_priority": True},
            {"timezone": "../etc", "windows": []},
            {"timezone": "No/Such/Zone", "windows": []},
            {"timezone": "UTC", "windows": "always"},
            {"timezone": "UTC", "windows": [], "allow_operator_override": 1},
            schedule(start="1:00"), schedule(end="24:00"), schedule(end="01:00"),
            schedule(days=["mon", "mon"]), schedule(days=["Monday"]),
            {"timezone":"UTC", "windows":[{"days":[],"start":"01:00","end":"02:00"}]},
            {"timezone":"UTC", "windows":[schedule()["windows"][0]] * 33},
            {"timezone":"UTC", "windows":[schedule()["windows"][0]] * 2},
        ]:
            with self.subTest(raw=raw), self.assertRaises(MOD.ScheduleError):
                MOD.ReviewSchedule.parse(raw)


if __name__ == "__main__":
    unittest.main()
