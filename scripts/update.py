"""Stáhne stavy nádrží z pěti povodí, zprávy a vzdálenosti a zapíše data.json."""
import json, re, ssl, subprocess, tempfile, time, datetime as dt, email.utils, urllib.parse
from pathlib import Path
from zoneinfo import ZoneInfo
import certifi
import requests
from bs4 import BeautifulSoup

FILE = Path(__file__).resolve().parent.parent / "data.json"
NOW = dt.datetime.now(ZoneInfo("Europe/Prague"))
UA = {"User-Agent": "prehrady-app/1.0 (osobni prehled nadrzi)"}
SOURCES = [
    ("vltava", "Povodí Vltavy", "Čechy", "https://www.pvl.cz/portal/nadrze/cz/pc/Objemy.aspx"),
    ("labe", "Povodí Labe", "Čechy", "https://www5.pla.cz/portal/nadrze/cz/pc/Objemy.aspx"),
    ("ohre", "Povodí Ohře", "Čechy", "https://sap.poh.cz/portal/nadrze/cz/pc/Objemy.aspx"),
    ("morava", "Povodí Moravy", "Morava", "https://sap.pmo.cz/portal/Nadrze/cz/pc/Objemy.aspx"),
    ("odra", "Povodí Odry", "Slezsko", "https://www.pod.cz/portal/Nadrze/cz/pc/Objemy.aspx"),
]
DATE = re.compile(r"(\d{1,2})\.(\d{1,2})\.(\d{4})(?:\s+(\d{1,2}):(\d{2}))?")
SITES = ["idnes.cz", "novinky.cz", "irozhlas.cz", "lidovky.cz"]
TOPIC = re.compile(r"přehrad|nádrž|hladin|such[oa]\b|zásob\w* vody|lipn|orlík|vranov|slap", re.I)

def openssl(*args, data=None):
    return subprocess.run(["openssl", *args], input=data, capture_output=True, check=True, timeout=30).stdout

def full_chain(host):
    """Některé servery neposílají mezilehlý certifikát. Stáhne ho z adresy uvedené v certifikátu
    a použije jen tehdy, když ho podepsala důvěryhodná autorita. Ověřování zůstává zapnuté."""
    cert = ssl.get_server_certificate((host, 443), timeout=30).encode()
    found = []
    with tempfile.NamedTemporaryFile(delete=False) as chain:
        for _ in range(3):
            text = openssl("x509", "-noout", "-text", data=cert).decode(errors="ignore")
            m = re.search(r"CA Issuers - URI:(http\S+)", text)
            if not m:
                break
            raw = requests.get(m[1], headers=UA, timeout=30).content
            cert = raw if b"BEGIN CERT" in raw else openssl("x509", "-inform", "DER", data=raw)
            found.append(cert)
            chain.write(cert)
            chain.flush()
            ok = subprocess.run(["openssl", "verify", "-CAfile", certifi.where(), "-untrusted", chain.name],
                                input=cert, capture_output=True, timeout=30).returncode == 0
            if ok:
                with tempfile.NamedTemporaryFile(delete=False) as bundle:
                    bundle.write(Path(certifi.where()).read_bytes() + b"\n" + b"".join(found))
                return bundle.name
    raise ValueError(f"nelze ověřit certifikát serveru {host}")

BUNDLES = {}

def get(url, **kw):
    host = urllib.parse.urlsplit(url).hostname
    try:
        r = requests.get(url, headers=UA, timeout=40, verify=BUNDLES.get(host, True), **kw)
    except requests.exceptions.SSLError:
        if host in BUNDLES:
            raise
        BUNDLES[host] = full_chain(host)
        return get(url, **kw)
    r.raise_for_status()
    return r

def number(text):
    text = text.replace("\xa0", "").replace(" ", "").replace(",", ".")
    return float(text) if re.fullmatch(r"-?\d+(\.\d+)?", text) else None

def iso(m):
    d, mo, y, h, mi = m.groups()
    return f"{y}-{int(mo):02}-{int(d):02}" + (f" {int(h):02}:{mi}" if h else "")

def parse_volumes(html):
    """Z tabulky Objemy vrátí (název, tok, % zásobního prostoru, čas, odkaz)."""
    soup = BeautifulSoup(html, "html.parser")
    page_date = DATE.search(soup.get_text(" "))
    out = []
    for tr in soup.find_all("tr"):
        tds = tr.find_all("td", recursive=False)
        link = tds[0].find("a", href=re.compile("Mereni", re.I)) if tds else None
        if not link:
            continue
        cells = [td.get_text(" ", strip=True) for td in tds]
        di = next((i for i, c in enumerate(cells) if DATE.match(c)), None)
        if di is not None:
            start, when = di + 1, iso(DATE.match(cells[di]))
        else:
            start = next((i for i in range(2, len(cells)) if number(cells[i]) is not None), None)
            when = iso(page_date) if page_date else None
        if start is None or start + 1 >= len(cells) or not when:
            continue
        pct = number(cells[start + 1])
        if pct is None or not 0 <= pct <= 100:
            continue
        name = re.sub(r"^VD\s+", "", link.get_text(" ", strip=True))
        out.append((name, cells[1], pct, when, link["href"]))
    return out

def update_reservoirs(data):
    known = {r["id"]: r for r in data["reservoirs"]}
    for key, source, region, url in SOURCES:
        try:
            try:
                page = get(url)
            except requests.exceptions.ConnectionError:
                if key != "morava":
                    raise
                url = url.replace("https://", "http://")  # server Moravy odmítl HTTPS
                page = get(url)
            rows = parse_volumes(page.text)
            if not rows:
                raise ValueError("v tabulce nebyla rozpoznána žádná nádrž")
        except Exception as e:
            data["errors"].append(f"{source}: {e}")
            continue
        for name, river, pct, when, _ in rows:
            rid = f"{key}:{name}"
            r = known.setdefault(rid, {"id": rid, "km": None, "history": []})
            r.update(name=name, river=river, region=region, source=source, pct=pct, time=when)
            history = {h[0]: h[1] for h in r["history"] if h[1] is not None}
            history[when[:10]] = pct
            limit = (NOW - dt.timedelta(days=70)).date().isoformat()
            r["history"] = [[d, p] for d, p in sorted(history.items()) if d >= limit]
    data["reservoirs"] = list(known.values())

def update_news(data):
    items = {n["title"]: n for n in data["news"]}
    for site in SITES:
        q = f'(přehrada OR přehrady OR "vodní nádrž") site:{site} when:31d'
        try:
            xml = get("https://news.google.com/rss/search", params={"q": q, "hl": "cs", "gl": "CZ", "ceid": "CZ:cs"}).content
        except Exception as e:
            data["errors"].append(f"Zprávy {site}: {e}")
            continue
        for it in BeautifulSoup(xml, "xml").find_all("item"):
            title = it.title.text.rsplit(" - ", 1)[0].strip()
            if not TOPIC.search(title) or title in items:
                continue
            day = email.utils.parsedate_to_datetime(it.pubDate.text).date().isoformat()
            items[title] = {"title": title, "site": site, "date": day, "url": it.link.text}
    limit = (NOW - dt.timedelta(days=31)).date().isoformat()
    data["news"] = sorted((n for n in items.values() if n["date"] >= limit), key=lambda n: n["date"], reverse=True)

def update_distances(data):
    """Hráz hledá v OpenStreetMap, trasu autem z centra Prahy počítá OSRM. Nejasné výsledky vynechá."""
    missing = [r for r in data["reservoirs"] if r.get("km") is None]
    if not missing:
        return
    try:
        query = '[out:json][timeout:90];area["ISO3166-1"="CZ"][admin_level=2]->.c;nwr["waterway"="dam"]["name"](area.c);out center;'
        dams = requests.post("https://overpass-api.de/api/interpreter", data={"data": query}, headers=UA, timeout=120).json()["elements"]
    except Exception as e:
        data["errors"].append(f"Hráze: {e}")
        return
    for r in missing:
        name = re.escape(re.sub(r"\s*(\(.*\)|\d+)$", "", r["name"]))
        hits = [d.get("center", d) for d in dams if re.search(rf"(?<!\w){name}(?!\w)", d["tags"]["name"])]
        if not hits or max(h["lat"] for h in hits) - min(h["lat"] for h in hits) > 0.02 or max(h["lon"] for h in hits) - min(h["lon"] for h in hits) > 0.03:
            continue
        try:
            url = f"https://router.project-osrm.org/route/v1/driving/14.4213,50.0875;{hits[0]['lon']},{hits[0]['lat']}?overview=false"
            r["km"] = round(get(url).json()["routes"][0]["distance"] / 1000)
            time.sleep(1.1)
        except Exception as e:
            print("trasa", r["id"], e)

if __name__ == "__main__":
    data = json.loads(FILE.read_text(encoding="utf-8"))
    data["errors"] = []
    update_reservoirs(data)
    update_news(data)
    update_distances(data)
    data["updated"] = NOW.strftime("%Y-%m-%d %H:%M")
    FILE.write_text(json.dumps(data, ensure_ascii=False, indent=1), encoding="utf-8")
    print(len(data["reservoirs"]), "nádrží,", len(data["news"]), "článků, chyby:", data["errors"])
