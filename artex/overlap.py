#!/usr/bin/env python3
"""Junta IPs ARTEX e CyberStrikeAI num só CSV e marca os que têm ambos.

Corre depois do collect.py e usa o ips.txt/master.csv que ele escreve.

  ARTEX          tracker (ips.txt) + ThreatDefence + Shodan (opcional)
  CyberStrikeAI  Maltrail + ThreatDefence + Shodan (opcional)

O Shodan usa /shodan/host/count com a facet 'ip': não gasta query credits.
O InternetDB (grátis, sem key) diz que portas o Shodan vê agora em cada IP.
Só biblioteca standard. Uma fonte que falha não apaga nada do histórico.
"""
import csv
import io
import ipaddress
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
from datetime import date, datetime, timedelta, timezone

from collect import (ACTIVE_DAYS, DATA, REFRESH_DAYS, _ipkey, fetch, is_cdn,
                     log, telegram, valid_ip)

MALTRAIL_CS = "https://raw.githubusercontent.com/stamparm/trails/main/malicious/cyberstrikeai.txt"
THREATDEFENCE = ("https://raw.githubusercontent.com/ThreatDefence/"
                 "agentic-attack-detections/main/exposure/consoles.csv")
IDB_MAX = int(os.environ.get("IDB_MAX", "200"))  # consultas InternetDB por execução
FACET_MAX = 1000
OUT_CSV = DATA / "overlap_cyberstrikeai.csv"
OUT_IPS = DATA / "overlap_cyberstrikeai_ips.txt"
OUT_ALL = DATA / "artex_cyberstrikeai_all.csv"
ALL_COLS = ["ip", "framework", "artex_ports", "cyberstrikeai_ports",
            "artex_sources", "cyberstrikeai_sources", "honeypot"]
COLS = ["ip", "artex_sources", "artex_ports", "cs_sources", "cs_ports",
        "corroboration", "both_ports_open", "honeypot", "first_seen",
        "last_seen", "idb_ports", "idb_tags", "idb_checked"]

RE_TRAIL = re.compile(r"^(?:https?://)?(\d{1,3}(?:\.\d{1,3}){3})(?::(\d{1,5}))?/?$")

SHODAN = {
    "artex": [
        "http.favicon.hash:-1898746557,81682008,-576220750,-1356779733,-397770841",
        'http.title:"ARTEX"',
        'http.title:"自主渗透测试控制台"',
    ],
    "cs": [
        'http.title:"CyberStrikeAI"',
        "http.favicon.hash:-1349384020,-1149488178,-1389405690",
        'ssl.cert.subject.cn:"CyberStrikeAI"',
    ],
}


class Side:
    """{ip: (fontes, portas)} para um dos frameworks."""

    def __init__(self):
        self.src, self.ports = {}, {}

    def add(self, ip, src, port=None):
        if not valid_ip(ip):
            return
        self.src.setdefault(ip, set()).add(src)
        if port:
            self.ports.setdefault(ip, set()).add(int(port))


def load_tracker(artex):
    active = set((DATA / "ips.txt").read_text().split())
    with (DATA / "master.csv").open(newline="") as f:
        for r in csv.DictReader(f):
            if r["type"] == "domain":
                continue
            ip, _, port = r["indicator"].partition(":")
            if ip in active:
                for s in r["sources"].split("|"):
                    artex.add(ip, s, port)


def load_maltrail(cs):
    n = 0
    for line in fetch(MALTRAIL_CS).splitlines():
        m = RE_TRAIL.match(line.split("#")[0].strip())
        if m:
            cs.add(m.group(1), "maltrail", m.group(2))
            n += 1
    if not n:
        raise RuntimeError("nenhum IP no trail, o formato pode ter mudado")


def load_threatdefence(artex, cs, honeypots):
    sides = {"artex": artex, "cyberstrikeai": cs}
    n = 0
    for r in csv.DictReader(io.StringIO(fetch(THREATDEFENCE))):
        n += 1
        if r["honeypot"] == "yes":
            honeypots.add(r["address"])
        elif r["framework"] in sides:
            sides[r["framework"]].add(r["address"], "threatdefence", r["port"])
    if not n:
        raise RuntimeError("CSV vazio")


def shodan_facet(key, query, facet):
    time.sleep(1.1)  # limite de 1 pedido/s
    url = "https://api.shodan.io/shodan/host/count?" + urllib.parse.urlencode(
        {"key": key, "query": query, "facets": f"{facet}:{FACET_MAX}"})
    try:
        d = json.loads(fetch(url))
    except urllib.error.HTTPError as e:
        # nunca registar o URL: leva a key e os logs deste repo são públicos
        raise RuntimeError(f"HTTP {e.code}") from None
    vals = [v["value"] for v in (d.get("facets") or {}).get(facet) or []]
    if d["total"] and not vals:
        raise RuntimeError(f"facet '{facet}' vazia com total={d['total']}")
    return vals


def load_shodan(key, sides):
    def ip_str(v):
        return str(ipaddress.ip_address(int(v) if str(v).isdigit() else v))

    for name, queries in SHODAN.items():
        for q in queries:
            vals = shodan_facet(key, q, "ip")
            if len(vals) >= FACET_MAX:  # truncado: partir por país
                for c in shodan_facet(key, q, "country"):
                    vals += shodan_facet(key, f"{q} country:{c}", "ip")
            for v in vals:
                sides[name].add(ip_str(v), "shodan")


def internetdb(ip):
    """(portas, tags), ou None se não deu para consultar."""
    time.sleep(0.5)
    try:
        d = json.loads(fetch(f"https://internetdb.shodan.io/{ip}", timeout=20))
        return d.get("ports", []), d.get("tags", [])
    except urllib.error.HTTPError as e:
        return ([], []) if e.code == 404 else None
    except Exception:  # noqa: BLE001
        return None


def age(iso, today):
    return (today - date.fromisoformat(iso)).days if iso else 10 ** 6


def ints(s):
    return {int(x) for x in s.split()}


def join(xs):
    return " ".join(map(str, sorted(xs)))


def check_internetdb(rows, today):
    todo = sorted((r for r in rows if age(r["idb_checked"], today) >= REFRESH_DAYS),
                  key=lambda r: (r["idb_checked"], _ipkey(r["ip"])))[:IDB_MAX]
    errors = 0
    for r in todo:
        res = internetdb(r["ip"])
        if res is None:
            errors += 1
            if errors >= 5:
                log("::warning::InternetDB: 5 erros, fica para a próxima execução")
                break
            continue
        r["idb_ports"], r["idb_tags"] = join(res[0]), " ".join(sorted(res[1]))
        r["idb_checked"] = today.isoformat()


def score(r, honeypots):
    a, c = len(r["artex_sources"].split("|")), len(r["cs_sources"].split("|"))
    r["corroboration"] = ("high" if a >= 2 and c >= 2
                          else "medium" if a >= 2 or c >= 2 else "low")
    r["honeypot"] = "yes" if (r["ip"] in honeypots or r["honeypot"] == "yes"
                              or "honeypot" in r["idb_tags"].split()) else "no"
    if not (r["idb_checked"] and r["artex_ports"] and r["cs_ports"]):
        r["both_ports_open"] = "unknown"
        return
    ap, cp, op = ints(r["artex_ports"]), ints(r["cs_ports"]), ints(r["idb_ports"])
    # duas portas diferentes abertas, uma conhecida de cada framework
    ok = any(x != y for x in ap & op for y in cp & op)
    r["both_ports_open"] = "yes" if ok else "no"


def load_previous():
    if not OUT_CSV.exists():
        return {}
    with OUT_CSV.open(newline="") as f:
        return {r["ip"]: r for r in csv.DictReader(f)}


def write_all(artex, cs, honeypots):
    """Um só CSV com a união dos dois lados, uma linha por IP. Estado atual."""
    ips = sorted((ip for ip in artex.src.keys() | cs.src.keys() if not is_cdn(ip)),
                 key=_ipkey)
    count = {"artex": 0, "cyberstrikeai": 0, "both": 0}
    with OUT_ALL.open("w", newline="") as f:
        w = csv.writer(f, lineterminator="\n")
        w.writerow(ALL_COLS)
        for ip in ips:
            a, c = artex.src.get(ip, set()), cs.src.get(ip, set())
            fw = "both" if a and c else "artex" if a else "cyberstrikeai"
            count[fw] += 1
            w.writerow([ip, fw, join(artex.ports.get(ip, ())), join(cs.ports.get(ip, ())),
                        "|".join(sorted(a)), "|".join(sorted(c)),
                        "yes" if ip in honeypots else "no"])
    log(f"csv único: {len(ips)} IPs ({count['artex']} só ARTEX, "
        f"{count['cyberstrikeai']} só CyberStrikeAI, {count['both']} ambos)")


def main():
    today = datetime.now(timezone.utc).date()
    artex, cs, honeypots = Side(), Side(), set()
    load_tracker(artex)

    loaders = {"maltrail": lambda: load_maltrail(cs),
               "threatdefence": lambda: load_threatdefence(artex, cs, honeypots)}
    key = os.environ.get("SHODAN_API_KEY")
    if key:
        loaders["shodan"] = lambda: load_shodan(key, {"artex": artex, "cs": cs})
    failed = set()
    for name, fn in loaders.items():
        try:
            fn()
        except Exception as e:  # noqa: BLE001
            failed.add(name)
            log(f"::warning::overlap: {name} falhou: {e}")
    if not cs.src:
        log("::error::overlap: nenhuma fonte CyberStrikeAI respondeu")
        return 1

    rows = load_previous()
    first_run = not rows
    both = {ip for ip in artex.src.keys() & cs.src.keys() if not is_cdn(ip)}
    new = []
    for ip in both:
        r = rows.get(ip)
        if r is None:
            r = rows[ip] = dict.fromkeys(COLS, "")
            r.update(ip=ip, first_seen=today.isoformat(), last_seen=today.isoformat())
            new.append(ip)
        elif age(r["last_seen"], today) >= REFRESH_DAYS:
            r["last_seen"] = today.isoformat()
        for side, s in (("artex", artex), ("cs", cs)):
            old = set(filter(None, r[f"{side}_sources"].split("|")))
            r[f"{side}_sources"] = "|".join(sorted(old | s.src[ip]))
            r[f"{side}_ports"] = join(ints(r[f"{side}_ports"]) | s.ports.get(ip, set()))

    cutoff = (today - timedelta(days=ACTIVE_DAYS)).isoformat()
    check_internetdb([r for r in rows.values() if r["last_seen"] >= cutoff], today)
    for r in rows.values():
        score(r, honeypots)

    honeypots |= {r["ip"] for r in rows.values() if r["honeypot"] == "yes"}
    if failed - {"shodan"} and OUT_ALL.exists():
        log("::warning::csv único não atualizado: faltou uma fonte principal")
    else:
        write_all(artex, cs, honeypots)

    with OUT_CSV.open("w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=COLS, lineterminator="\n")
        w.writeheader()
        w.writerows(rows[ip] for ip in sorted(rows, key=_ipkey))
    active = [r for r in rows.values()
              if r["last_seen"] >= cutoff and r["honeypot"] != "yes"]
    OUT_IPS.write_text("".join(ip + "\n" for ip in
                               sorted((r["ip"] for r in active), key=_ipkey)))

    n_open = sum(r["both_ports_open"] == "yes" for r in active)
    log(f"overlap: {len(artex.src)} ARTEX, {len(cs.src)} CyberStrikeAI, "
        f"{len(active)} com ambos (sem honeypots), {n_open} com as duas portas "
        f"abertas, {len(new)} novos")

    alert = sorted((ip for ip in new if rows[ip]["honeypot"] != "yes"), key=_ipkey)
    if alert and not first_run:
        lines = [f"{ip} ARTEX:{rows[ip]['artex_ports'] or '?'} "
                 f"CyberStrikeAI:{rows[ip]['cs_ports'] or '?'} "
                 f"({rows[ip]['corroboration']})" for ip in alert[:15]]
        more = f"\n(+{len(alert) - 15})" if len(alert) > 15 else ""
        telegram(f"ARTEX + CyberStrikeAI: {len(alert)} hosts novos\n"
                 + "\n".join(lines) + more)
    return 0


if __name__ == "__main__":
    sys.exit(main())
