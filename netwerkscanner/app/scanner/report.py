"""Bouwt het dagrapport uit de gebeurtenissen van de afgelopen periode."""

from __future__ import annotations

import json

from .db import Database, label
from .networks import strip_port
from .ports import risk

SECTIONS = [
    ("scanner_fault", "Storingen van de scanner"),
    ("scanner_ok", "Scanner werkt weer"),
    ("intrusion", "Aanvallen (IPS van de gateway)"),
    ("login_failed", "Mislukte inlogpogingen op Home Assistant"),
    ("unknown_network", "Onbekende netwerken"),
    ("new_device", "Nieuwe apparaten"),
    ("rejected", "Afgekeurd"),
    ("approved", "Goedgekeurd"),
    ("port_opened", "Poorten geopend"),
    ("service_changed", "Dienst of versie gewijzigd"),
    ("port_closed", "Poorten gesloten"),
    ("first_scan", "Eerste poortscan"),
    ("device_gone", "Verdwenen"),
    ("device_back", "Weer terug"),
    ("ip_changed", "IP-wissels"),
    ("hostname_changed", "Naamwissels"),
    ("renamed", "Zelf hernoemd"),
    ("baseline", "Start van de scanner"),
]


def _label(db: Database, mac: str | None) -> str:
    if mac is None:
        return ""
    device = db.device(mac)
    if device is None:
        return mac
    return label(device, mac)


def _target(db: Database, address: str | None) -> str:
    """Doel van een aanval als naam: UniFi geeft een MAC, soms een IP met poort."""
    if not address:
        return "onbekend"
    device = db.device(address) or db.device_by_ip(strip_port(address))
    return label(device, address) if device is not None else address


def _port(d: dict) -> str:
    service = " ".join(v for v in (d.get("service"), d.get("version")) if v)
    return f"{d['port']}/{d['proto']}" + (f" ({service})" if service else "")


def _line(db: Database, type_: str, mac: str | None, d: dict) -> str:
    who = _label(db, mac)
    if type_ == "new_device":
        extra = ", willekeurig MAC" if d.get("random_mac") else ""
        if d.get("vendor"):
            extra += f", {d['vendor']}"
        elif d.get("vendor_status") in ("verborgen", "onbekend"):
            extra += f", ⚠️ fabrikant {d['vendor_status']}"
        return f"{who}: {d.get('ip') or 'geen IP'}, {mac}{extra}"
    if type_ in ("port_opened", "port_closed"):
        return f"{who} ({d.get('ip')}): {_port(d)}"
    if type_ == "service_changed":
        old = " ".join(v for v in (d.get("old_service"), d.get("old_version")) if v) or "onbekend"
        return f"{who} ({d.get('ip')}): poort {d['port']}/{d['proto']} van {old} naar {_port(d)}"
    if type_ == "first_scan":
        ports = ", ".join(_port(p) for p in d.get("ports", [])) or "geen open poorten"
        return f"{who} ({d.get('ip')}): {ports}"
    if type_ == "device_gone":
        return f"{who} ({d.get('ip')}), laatst gezien {d.get('last_seen')}"
    if type_ == "device_back":
        return f"{who} ({d.get('ip')}), weg sinds {d.get('away_since')}"
    if type_ in ("ip_changed", "hostname_changed", "renamed"):
        return f"{who}: {d.get('old')} naar {d.get('new')}"
    if type_ in ("approved", "rejected"):
        return f"{who} ({d.get('ip')}, {mac})"
    if type_ == "intrusion":
        blocked = "geblokkeerd" if d.get("blocked") else "niet geblokkeerd"
        target = _target(db, d.get("dst"))
        signature = d.get("signature") or ""
        # UniFi zet bron en doel al in de tekst ("A network intrusion attempt from ... to ..."); dan niet dubbel.
        if signature.startswith("A network intrusion attempt") or (d.get("src") and d["src"] in signature):
            return f"van {d.get('src')} op {target} ({blocked})"
        return f"{signature} van {d.get('src')} op {target} ({blocked})"
    if type_ == "login_failed":
        return f"van {d.get('host')} ({d.get('ip')})"
    if type_ == "unknown_network":
        return f"{d.get('network')}, gezien bij {d.get('voorbeeld')}"
    if type_ == "scanner_fault":
        return f"{d.get('bron')}: {d.get('fout') or 'onbekende fout'}"
    if type_ == "scanner_ok":
        return f"{d.get('bron')}"
    if type_ == "baseline":
        return f"{d.get('devices')} apparaten vastgelegd als beginsituatie"
    return f"{who}: {json.dumps(d, ensure_ascii=False)}"


def _rejected_online(db: Database) -> str | None:
    rows = db.conn.execute(
        "SELECT * FROM devices WHERE review = 'rejected' AND present = 1 ORDER BY ip"
    ).fetchall()
    if not rows:
        return None
    lines = "\n".join(f"- {_label(db, r['mac'])} ({r['ip']}, {r['mac']})" for r in rows)
    return f"Let op: afgekeurde apparaten nog online ({len(rows)})\n{lines}"


# Wat in het dagrapport bovenaan komt: hier moet je iets mee. De rest telt alleen mee in één regel.
ATTENTION = ("scanner_fault", "login_failed", "unknown_network", "new_device")
ROUTINE_GROUPS = [
    (("hostname_changed", "renamed"), "naamwissels"),
    (("port_opened", "port_closed", "service_changed", "first_scan"), "poortwijzigingen"),
    (("device_gone", "device_back"), "komen en gaan"),
    (("ip_changed",), "IP-wissels"),
]


def _needs_attention(type_: str, d: dict) -> bool:
    if type_ in ATTENTION:
        return True
    if type_ == "intrusion":
        return not d.get("blocked")
    if type_ == "port_opened":
        return risk(int(d.get("port", 0))) == "hoog"
    return False


def _net_name_changes(events: list[tuple[str, str | None, dict]]) -> int:
    """Apparaten waarvan de naam echt anders is. Heen en weer (unifi, Cloud-Key-Gen2, unifi) telt niet."""
    first: dict[str | None, str] = {}
    last: dict[str | None, str] = {}
    for type_, mac, d in events:
        if type_ != "hostname_changed":
            continue
        first.setdefault(mac, d.get("old"))
        last[mac] = d.get("new")
    return sum(1 for mac in first if first[mac] != last[mac])


def _blocked_line(db: Database, attacks: list[dict]) -> str:
    """Geblokkeerde aanvallen per bron samengevat: '5 van 142.251.154.4 op 3 apparaten'."""
    by_src: dict[str, set] = {}
    count: dict[str, int] = {}
    for d in attacks:
        src = strip_port(d.get("src") or "onbekend")
        by_src.setdefault(src, set()).add(d.get("dst"))
        count[src] = count.get(src, 0) + 1
    parts = []
    for src in sorted(count, key=lambda s: -count[s]):
        targets = by_src[src]
        on = _target(db, next(iter(targets))) if len(targets) == 1 else f"{len(targets)} apparaten"
        parts.append(f"{count[src]}× van {src} op {on}")
    return f"Afgeweerd ({len(attacks)} aanvallen, alle geblokkeerd): " + "; ".join(parts)


def _digest(db: Database, start: str, end: str) -> tuple[list[str], str | None, str | None, int]:
    """(wat aandacht vraagt, regel geblokkeerde aanvallen, routineregel, aantal gebeurtenissen)."""
    rows = db.events_between(start, end)
    events = [(e["type"], e["mac"], json.loads(e["detail"])) for e in rows]
    titles = dict(SECTIONS)
    attention: dict[str, list[str]] = {}
    blocked: list[dict] = []
    routine: dict[str, int] = {}
    for type_, mac, d in events:
        if _needs_attention(type_, d):
            attention.setdefault(type_, []).append(_line(db, type_, mac, d))
        elif type_ == "intrusion":
            blocked.append(d)
        else:
            routine[type_] = routine.get(type_, 0) + 1
    items: list[str] = []
    warning = _rejected_online(db)
    if warning:
        items.append(warning)
    for type_, title in SECTIONS:
        lines = attention.pop(type_, None)
        if lines:
            title = "Aanval niet geblokkeerd" if type_ == "intrusion" else title
            title = "Risicovolle poort geopend" if type_ == "port_opened" else title
            items.append(f"{title} ({len(lines)})\n" + "\n".join(f"- {l}" for l in lines))
    routine["hostname_changed"] = _net_name_changes(events)
    counted = []
    for types, name in ROUTINE_GROUPS:
        n = sum(routine.pop(t, 0) for t in types)
        if n:
            counted.append(f"{n} {name}")
    n_other = sum(routine.values())
    if n_other:
        counted.append(f"{n_other} overig")
    routine_line = ("Verder: " + ", ".join(counted) + ".") if counted else None
    return items, (_blocked_line(db, blocked) if blocked else None), routine_line, len(events)


def _headline(items: list[str]) -> str:
    if not items:
        return "✅ Niets dat aandacht vraagt."
    return f"⚠️ {len(items)} {'punt' if len(items) == 1 else 'punten'} om naar te kijken."


def build_report(db: Database, start: str, end: str) -> tuple[str, int]:
    """Kort rapport: eerst wat aandacht vraagt, dan één regel aanvallen en één regel routine.

    Alle losse wijzigingen staan op het dashboard. Geeft (tekst, aantal gebeurtenissen).
    """
    items, blocked, routine, count = _digest(db, start, end)
    parts = [_headline(items), *items]
    parts += [line for line in (blocked, routine) if line]
    if count:
        parts.append("Alle details staan op het dashboard Netwerk.")
    return "\n\n".join(parts), count


def build_summary(db: Database, start: str, end: str) -> str:
    """Pushmelding voor de telefoon: de kopregel, en wat aandacht vraagt in een paar woorden."""
    items, blocked, _routine, _count = _digest(db, start, end)
    lines = [_headline(items)]
    lines += [item.split("\n", 1)[0] for item in items]
    if blocked:
        lines.append(blocked.split(":", 1)[0])
    return "\n".join(lines)
