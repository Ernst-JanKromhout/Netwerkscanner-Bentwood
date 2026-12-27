from datetime import datetime, timezone

from scanner.config import Config
from scanner.db import Database
from scanner.engine import Engine, Sighting
from scanner.nmap import Host
from scanner.overview import devices, port_overview, recent_changes
from scanner.ports import explain, risk

T0 = datetime(2026, 10, 25, 12, 0, tzinfo=timezone.utc)


class FakeHA:
    def notify(self, services, title, message, url=None):
        return True

    def persistent_notification(self, notification_id, title, message):
        return True


def test_devices_with_latest_ports_online_first(tmp_path):
    db = Database(tmp_path / "t.db")
    engine = Engine(db, Config(), FakeHA())
    engine.handle_sightings([
        Sighting("00:11:32:00:00:01", "192.168.1.10", "nas", vendor="Synology"),
        Sighting("00:11:32:00:00:02", "192.168.1.9", "printer"),
    ], "unifi", T0)
    engine.handle_scan("00:11:32:00:00:01", "192.168.1.10", "top",
                       Host("192.168.1.10", True, ports={(22, "tcp"): {"service": "ssh"}}), 5, T0)
    engine.handle_scan("00:11:32:00:00:01", "192.168.1.10", "top",
                       Host("192.168.1.10", True, ports={(443, "tcp"): {"service": "https"}}), 5, T0)
    db.set_present("00:11:32:00:00:02", False)

    rows = devices(db)
    assert [r["naam"] for r in rows] == ["nas", "printer"]
    assert rows[0]["poorten"] == ["443/tcp https"]
    assert rows[0]["gescand"] and not rows[1]["gescand"]
    assert rows[1]["online"] is False


def test_recent_changes_newest_first(tmp_path):
    db = Database(tmp_path / "t.db")
    engine = Engine(db, Config(), FakeHA())
    engine.handle_sightings([Sighting("00:11:32:00:00:01", "192.168.1.10", "nas")], "unifi", T0)
    engine.handle_sightings([Sighting("00:11:32:00:00:05", "192.168.1.40", "camera")], "unifi", T0)
    changes = recent_changes(db)
    assert changes[0]["type"] == "new_device" and "camera" in changes[0]["tekst"]
    assert changes[0]["soort"] == "Nieuwe apparaten"
    assert changes[-1]["type"] == "baseline"


def test_port_overview_explains_each_port_once(tmp_path):
    db = Database(tmp_path / "t.db")
    engine = Engine(db, Config(), FakeHA())
    engine.handle_sightings([
        Sighting("00:11:32:00:00:01", "192.168.1.10", "nas"),
        Sighting("00:11:32:00:00:02", "192.168.1.11", "pi"),
    ], "unifi", T0)
    for mac, ip in (("00:11:32:00:00:01", "192.168.1.10"), ("00:11:32:00:00:02", "192.168.1.11")):
        engine.handle_scan(mac, ip, "top", Host(ip, True, ports={(22, "tcp"): {"service": "ssh"}}), 5, T0)
    engine.handle_scan("00:11:32:00:00:01", "192.168.1.10", "top",
                       Host("192.168.1.10", True, ports={(22, "tcp"): {"service": "ssh"},
                                                         (5000, "tcp"): {"service": "http"}}), 5, T0)

    rows = port_overview(devices(db), db)
    assert [r["poort"] for r in rows] == ["22/tcp", "5000/tcp"]
    assert rows[0]["apparaten"] == ["nas", "pi"] and "SSH" in rows[0]["uitleg"]
    assert rows[1]["apparaten"] == ["nas"]
    assert rows[0]["risico"] == "let op"


def test_explain_falls_back_to_service():
    assert explain(22).startswith("SSH")
    assert explain(12345, "http") == "Webinterface (HTTP)"
    assert "Onbekende" in explain(12345)


def test_risk_levels():
    assert risk(23) == "hoog" and risk(445) == "hoog"
    assert risk(22) == "let op" and risk(12345) == "let op"
    assert risk(443) == "normaal"


def test_publish_keeps_every_sensor_under_16kb(tmp_path):
    import json as _json

    from scanner.overview import publish

    class RecordingHA(FakeHA):
        def __init__(self):
            self.sensors = {}

        def set_sensor(self, entity_id, state, attributes):
            self.sensors[entity_id] = (state, attributes)

        def set_select_options(self, entity_id, options):
            pass

    db = Database(tmp_path / "t.db")
    engine = Engine(db, Config(), FakeHA())
    sightings = [Sighting(f"00:11:32:00:{i // 256:02x}:{i % 256:02x}", f"192.168.1.{i % 250}",
                          f"apparaat-met-een-lange-naam-{i}", vendor="Een fabrikant met een lange naam")
                 for i in range(250)]
    engine.handle_sightings(sightings, "unifi", T0)
    for s in sightings:
        ports = {(p, "tcp"): {"service": "http"} for p in range(8000, 8020)}
        engine.handle_scan(s.mac, s.ip, "top", Host(s.ip, True, ports=ports), 5, T0)

    ha = RecordingHA()
    publish(db, ha)
    for entity_id, (_, attributes) in ha.sensors.items():
        assert len(_json.dumps(attributes, ensure_ascii=False).encode()) < 16384, entity_id
    parts = [ha.sensors[f"sensor.netwerkscanner_apparaten_{i}"] for i in (1, 2, 3)]
    assert sum(state for state, _ in parts) == 250
    assert parts[0][1]["apparaten"][0]["poorten"][:2] == [8000, 8001]
    assert "apparaten" not in ha.sensors["sensor.netwerkscanner_apparaten"][1]


def test_recent_changes_skip_dynamic_ports(tmp_path):
    db = Database(tmp_path / "t.db")
    db.add_event("2026-12-27T03:48:00+00:00", "port_opened", "aa", {"ip": "1", "port": 35937, "proto": "tcp"})
    db.add_event("2026-12-27T03:49:00+00:00", "port_opened", "aa", {"ip": "1", "port": 8009, "proto": "tcp"})
    assert [c["tekst"].split(": ")[-1] for c in recent_changes(db)] == ["8009/tcp"]


def test_dynamic_ports():
    from scanner.ports import is_dynamic
    assert is_dynamic(44971) and not is_dynamic(49160) and not is_dynamic(8009) and not is_dynamic(23)
