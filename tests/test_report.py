from datetime import datetime, timedelta, timezone

from scanner.db import Database, iso
from scanner.report import build_report, build_summary

T0 = datetime(2026, 12, 27, 6, 0, tzinfo=timezone.utc)
SIG = "A network intrusion attempt from 142.251.154.4 to iPhone ce:9f has been detected and blocked."


def _db(tmp_path):
    db = Database(tmp_path / "t.db")
    db.upsert_device("de:00:a0:78:ce:9f", iso(T0), name="iPhone", ip="192.168.1.20")
    db.upsert_device("aa:aa:aa:aa:aa:01", iso(T0), hostname="unifi", ip="192.168.1.2")
    return db


def _ts(minutes):
    return iso(T0 + timedelta(minutes=minutes))


def _quiet_night(db):
    """Zoals een gewone nacht: aanvallen die geblokkeerd zijn, naam heen en weer, poorten die wisselen."""
    for i, dst in enumerate(["de:00:a0:78:ce:9f", "de:00:a0:78:ce:9f", "fc:91:5d:d8:5d:b7"]):
        db.add_event(_ts(i), "intrusion", None,
                     {"src": "142.251.154.4", "dst": dst, "signature": SIG, "blocked": True})
    db.add_event(_ts(10), "hostname_changed", "aa:aa:aa:aa:aa:01", {"old": "unifi", "new": "Cloud-Key-Gen2"})
    db.add_event(_ts(11), "hostname_changed", "aa:aa:aa:aa:aa:01", {"old": "Cloud-Key-Gen2", "new": "unifi"})
    db.add_event(_ts(12), "port_opened", "de:00:a0:78:ce:9f", {"ip": "192.168.1.20", "port": 35937, "proto": "tcp"})
    db.add_event(_ts(13), "port_closed", "de:00:a0:78:ce:9f", {"ip": "192.168.1.20", "port": 44971, "proto": "tcp"})
    db.add_event(_ts(14), "device_gone", "de:00:a0:78:ce:9f", {"ip": "192.168.1.20", "last_seen": "x"})


def test_quiet_night_is_a_few_lines(tmp_path):
    db = _db(tmp_path)
    _quiet_night(db)
    text, count = build_report(db, _ts(-1), _ts(60))
    assert count == 8
    assert text.startswith("✅ Niets dat aandacht vraagt.")
    assert "3× van 142.251.154.4 op 2 apparaten" in text
    assert "2 poortwijzigingen, 1 komen en gaan." in text
    assert "naamwissels" not in text  # heen en weer telt niet
    assert "network intrusion" not in text
    assert len(text.splitlines()) <= 7


def test_attention_goes_on_top(tmp_path):
    db = _db(tmp_path)
    _quiet_night(db)
    db.add_event(_ts(20), "new_device", "11:22:33:44:55:66", {"ip": "192.168.1.77", "vendor": "Espressif"})
    db.add_event(_ts(21), "port_opened", "de:00:a0:78:ce:9f", {"ip": "192.168.1.20", "port": 23, "proto": "tcp"})
    db.add_event(_ts(22), "intrusion", None,
                 {"src": "1.2.3.4", "dst": "de:00:a0:78:ce:9f", "signature": "ET SCAN", "blocked": False})
    text, _ = build_report(db, _ts(-1), _ts(60))
    lines = text.splitlines()
    assert lines[0] == "⚠️ 3 punten om naar te kijken."
    assert "Aanval niet geblokkeerd (1)" in text
    assert "ET SCAN van 1.2.3.4 op iPhone (niet geblokkeerd)" in text
    assert "Risicovolle poort geopend (1)" in text
    assert "Nieuwe apparaten (1)" in text
    assert text.index("Nieuwe apparaten") < text.index("Afgeweerd")

    summary = build_summary(db, _ts(-1), _ts(60))
    assert summary.splitlines()[0] == "⚠️ 3 punten om naar te kijken."
    assert "Nieuwe apparaten (1)" in summary
    assert len(summary.splitlines()) == 5


def test_empty_period(tmp_path):
    db = _db(tmp_path)
    assert build_report(db, _ts(0), _ts(60)) == ("✅ Niets dat aandacht vraagt.", 0)
    assert build_summary(db, _ts(0), _ts(60)) == "✅ Niets dat aandacht vraagt."
