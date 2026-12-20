from datetime import datetime, time

from scanner.config import Config
from scanner.schedule import next_daily, nightly_kind


def test_next_daily_today_or_tomorrow():
    assert next_daily(datetime(2026, 10, 25, 2, 0), time(3, 0)) == datetime(2026, 10, 25, 3, 0)
    assert next_daily(datetime(2026, 10, 25, 3, 0), time(3, 0)) == datetime(2026, 10, 26, 3, 0)


def test_full_scan_on_sunday_only():
    assert nightly_kind(datetime(2026, 10, 25, 3, 0), True) == "full"  # zondag
    assert nightly_kind(datetime(2026, 10, 26, 3, 0), True) == "top"
    assert nightly_kind(datetime(2026, 10, 25, 3, 0), False) == "top"


def test_config_from_options():
    cfg = Config.from_dict({"report_time": "07:30", "trusted_macs": ["AA-BB-CC-DD-EE-FF"], "onbekend": 1})
    assert cfg.report_time == time(7, 30)
    assert cfg.trusted_macs == {"aa:bb:cc:dd:ee:ff"}


def test_time_zone_from_home_assistant():
    from scanner.homeassistant import HomeAssistant

    class Resp:
        def raise_for_status(self):
            pass

        def json(self):
            return {"time_zone": "Europe/Amsterdam"}

    ha = HomeAssistant(token="x")
    ha.session.get = lambda url, timeout: Resp()
    assert ha.time_zone() == "Europe/Amsterdam"


def test_time_zone_is_retried_until_home_assistant_answers(monkeypatch):
    import pytest

    from scanner import __main__ as main

    answers = iter([False, True])
    monkeypatch.setattr(main, "use_home_assistant_time_zone", lambda: next(answers))
    monkeypatch.setenv("TZ", "Europe/Amsterdam")
    clock = {"now": datetime(2026, 12, 19, 12, 0)}

    class Clock(datetime):
        @classmethod
        def now(cls, tz=None):
            return clock["now"]

    class Stop(Exception):
        pass

    ran = []
    s = main.Scanner.__new__(main.Scanner)
    s.cfg = Config.from_dict({})
    s.time_zone_known = False
    s.db = type("Db", (), {"set_trusted": lambda self, m: None})()
    s.worker = type("W", (), {"start": lambda self: None})()
    s.unifi = None
    s.use_mqtt = lambda: None
    run_task = s._run_task

    def record(task, when):
        if task == "time_zone":
            ran.append(clock["now"])
            run_task(task, when)

    s._run_task = record

    def sleep(_):
        clock["now"] = clock["now"].replace(minute=clock["now"].minute + 1)
        if clock["now"].minute > 5:
            raise Stop

    monkeypatch.setattr(main, "datetime", Clock)
    monkeypatch.setattr(main.time, "sleep", sleep)
    monkeypatch.setattr(main, "EventListener", lambda *a, **k: type("E", (), {"start": lambda self: None})())
    with pytest.raises(Stop):
        s.run()
    assert s.time_zone_known and len(ran) == 2  # eerst mislukt, dan gelukt, daarna niet meer
