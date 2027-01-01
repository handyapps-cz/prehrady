"""Stáhne stavy nádrží z pěti povodí, zprávy a vzdálenosti a zapíše data.json."""
import json, os, re, ssl, subprocess, tempfile, time, datetime as dt, email.utils, urllib.parse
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
SITES = ["novinky.cz", "idnes.cz", "irozhlas.cz", "seznamzpravy.cz", "lidovky.cz"]
# Zprávy: Google hledá dotaz QUERY, titulek pak musí projít přes TOPIC a nesmí obsahovat SKIP.
QUERY = ('přehrada OR přehrady OR "vodní nádrž" OR sucho OR "množství vody" OR "zásoby vody" '
         'OR "hladina vody" OR přítok OR odtok')  # jeden dotaz na web, při dvou Google odmítal (429)
TOPIC = re.compile(r"přehrad|nádrž|\bsuch(?:o|a|u|em)\b|(?:množství|zásob\w*|nedostatek|úbytek) (?:\w+ )?vody"
                   r"|\bpřítok\w*|\bodtok\w*|hladin\w* (?:vody|řek|přehrad|nádrž|rybník|Vltav|Labe|Morav|Odry|Ohře|Lipn|Orlík)", re.I)
SKIP = re.compile(r"naft|benz[ií]n|palivov|\bLPG\b|\d\+(?:kk|1)\b|chalup|na prodej|\bprodej (?:chat|chalup|dom|byt|pozemk)|mrtv|utonul|\bromán", re.I)

def relevant(title):
    return bool(TOPIC.search(title)) and not SKIP.search(title)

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

LEVEL = r"\D{0,40}?(\d{2,4}[,.]\d+)"
ZERO_LABEL, FULL_LABEL = "Hladina stálého nadržení", "Maximální retenční hladina"  # 0 % a 100 %
PROXY_FILE = FILE.parent / "morava.txt"

def parse_detail(html):
    """Ze stránky Mereni vrátí (kóta 0 %, kóta 100 %, {den: (čas, hladina)}, {hodina: hladina})."""
    # lxml: vestavěný html.parser stránku povodí rozebere špatně a tabulku s hladinami ztratí
    soup = BeautifulSoup(html, "lxml")
    text = " ".join(soup.get_text(" ").split())
    limits = []
    for label in (ZERO_LABEL, FULL_LABEL):
        m = re.search(label + LEVEL, text)
        limits.append(float(m[1].replace(",", ".")) if m else None)
    days, hours = {}, {}
    for table in soup.find_all("table"):
        col = None
        for tr in table.find_all("tr"):
            if tr.find_parent("table") is not table:
                continue
            cells = [c.get_text(" ", strip=True) for c in tr.find_all(["td", "th"], recursive=False)]
            head = next((i for i, c in enumerate(cells) if c.startswith("Hladina")), None)
            if cells and head is not None and cells[0].startswith("Datum"):
                col = head
            elif col is not None and len(cells) > col and DATE.match(cells[0]):
                level, stamp = number(cells[col]), iso(DATE.match(cells[0]))
                if level and level > 50:
                    hours[stamp[:13]] = level  # jedno měření za hodinu
                    if stamp > days.get(stamp[:10], ("", 0))[0]:
                        days[stamp[:10]] = (stamp, level)
    return limits[0], limits[1], days, hours

NORMAL_LABEL = "Hladina zásobního prostoru"  # běžná plná hladina

def parse_extra(html):
    """Ze stránky Mereni vrátí (běžnou plnou hladinu, aktuální přítok, aktuální odtok); co chybí, je None."""
    soup = BeautifulSoup(html, "lxml")
    text = " ".join(soup.get_text(" ").split())
    m = re.search(NORMAL_LABEL + LEVEL, text)
    flows = {"Přítok": None, "Odtok": None}
    for tr in soup.find_all("tr"):
        cells = [td.get_text(" ", strip=True) for td in tr.find_all("td", recursive=False)]
        if len(cells) == 2:
            for label in flows:
                if cells[0].startswith(label) and flows[label] is None:
                    flows[label] = number(cells[1])
    return float(m[1].replace(",", ".")) if m else None, flows["Přítok"], flows["Odtok"]

def thin(history):
    """Posledních 100 dní po dnech, starší po týdnech, nejdéle 800 dní."""
    today, out, weeks = NOW.date(), [], {}
    for d, p in sorted(history.items()):
        day = dt.date.fromisoformat(d)
        age = (today - day).days
        if age <= 100:
            out.append([d, p])
        elif age <= 800:
            weeks[day.isocalendar()[:2]] = [d, p]
    return sorted(list(weeks.values()) + out)

def daily(r, hours, days, zero, full):
    """Hodnoty do historie. Stránka povodí ukazuje po hodinách jen posledních zhruba 24 hodin, proto se
    hodinová měření sbírají v r["hours"] a ze dne s aspoň 6 měřeními se počítá průměr. Ten už pozdější
    jednotlivé měření nepřepíše, aby špičkování elektráren nedělalo z kolísání „pokles“."""
    since = (NOW - dt.timedelta(days=1)).date().isoformat()
    merged = {h: v for h, v in {**r.get("hours", {}), **hours}.items() if h[:10] >= since}
    averaged = set(r.get("avg", []))
    values = {d: percent(v, zero, full) for d, (_, v) in days.items() if d not in averaged}
    for d in {h[:10] for h in merged}:
        day = [v for h, v in merged.items() if h[:10] == d]
        if len(day) >= 6:
            values[d] = percent(sum(day) / len(day), zero, full)
            averaged.add(d)
    r["hours"], r["avg"] = merged, sorted(averaged)[-100:]
    return values

def percent(level, zero, full):
    return round(max(0, min(100, (level - zero) / (full - zero) * 100)), 2)

def fetch(key, url):
    """Stránka povodí; Moravu, která GitHub odmítá, zkusí přes morava.php na vlastním hostingu."""
    try:
        return get(url)
    except requests.exceptions.ConnectionError:
        if key != "morava":
            raise
        if not PROXY_FILE.exists():
            raise ValueError("server odmítá GitHub a v souboru morava.txt chybí adresa morava.php")
        proxy = PROXY_FILE.read_text(encoding="utf-8").strip()
        return get(proxy, params={"p": url.rsplit("/", 1)[1]})

def update_reservoirs(data):
    known = {r["id"]: r for r in data["reservoirs"]}
    for key, source, region, url in SOURCES:
        rows = []
        for attempt in (1, 2, 3):
            try:
                page = fetch(key, url).text
                rows = parse_volumes(page)
                if not rows:  # začátek odpovědi pomůže poznat, co server místo tabulky poslal
                    start = " ".join(BeautifulSoup(page[:20000], "html.parser").get_text(" ").split())[:150]
                    raise ValueError(f"v tabulce nebyla rozpoznána žádná nádrž (odpověď: {start or 'prázdná'})")
                data.setdefault("ok", {})[key] = NOW.isoformat()
                break
            except Exception as e:
                if attempt < 3:
                    time.sleep(30)
                    continue
                # Weby povodí občas na chvíli vrátí prázdnou tabulku. Do chyb jde až výpadek delší než 3 hodiny.
                last = data.get("ok", {}).get(key)
                if not last or NOW - dt.datetime.fromisoformat(last) > dt.timedelta(hours=3):
                    data["errors"].append(f"{source}: {e}")
                else:
                    print(source, "přechodný výpadek:", e)
        for name, river, volume, when, href in rows:
            rid = f"{key}:{name}"
            r = known.setdefault(rid, {"id": rid, "km": None, "history": []})
            r.update(name=name, river=river, region=region, source=source)
            zero, full, days, hours = r.get("zero"), r.get("full"), {}, {}
            extra = None
            try:
                page = fetch(key, urllib.parse.urljoin(url, href)).text
                new_zero, new_full, days, hours = parse_detail(page)
                extra = parse_extra(page)
                if new_zero and new_full and new_full > new_zero:
                    zero, full = new_zero, new_full
                time.sleep(0.3)
            except Exception as e:
                print("hladina", rid, e)
            if extra:  # při výpadku stránky zůstanou poslední hodnoty i s jejich časem
                normal, inflow, outflow = extra
                if normal and zero and full and zero < normal <= full:
                    r["normal"], r["normalLevel"] = percent(normal, zero, full), normal
                r.update(inflow=inflow, outflow=outflow, flowTime=NOW.strftime("%Y-%m-%d %H:%M"))
                if inflow is not None or outflow is not None:  # historie pro pozdější grafy
                    flows = {d: [i, o] for d, i, o in r.get("flows", [])}
                    flows[NOW.date().isoformat()] = [inflow, outflow]
                    r["flows"] = [[d, *v] for d, v in sorted(flows.items())][-100:]
            if zero and full and days:
                basis, values = "level", daily(r, hours, days, zero, full)
                stamp, level = days[max(days)]
                r.update(zero=zero, full=full, level=level, pct=percent(level, zero, full), time=stamp)
            elif r.get("basis") == "level":
                continue  # dočasný výpadek: ponechat poslední správnou hodnotu
            else:
                basis, values = "volume", {when[:10]: volume}
                r.update(pct=volume, time=when)
            history = dict(r["history"]) if r.get("basis") == basis else {}
            history.update(values)
            r["basis"] = basis
            r["history"] = thin(history)
    data["reservoirs"] = list(known.values())
    missing = [r["name"] for r in known.values() if r.get("basis") != "level"]
    print("Bez výpočtu z hladiny:", len(missing), missing)

def update_news(data):
    """Dvakrát denně (první běh po půlnoci a po poledni) stáhne články za posledních 24 hodin. Web, který
    selže, se zkouší znovu při každém dalším hodinovém běhu. Ve výpisu zůstává týden."""
    period = NOW.date().isoformat() + (" 12" if NOW.hour >= 12 else " 00")
    limit = (NOW - dt.timedelta(days=7)).date().isoformat()
    items = {n["title"]: n for n in data["news"] if n["date"] >= limit and relevant(n["title"])}
    done = data.get("newsDone", {})
    for site in SITES:
        if done.get(site) == period:
            continue
        q = f'({QUERY}) site:{site} when:1d'
        try:
            time.sleep(5)  # jinak Google odpovídá „příliš mnoho dotazů“
            xml = get("https://news.google.com/rss/search", params={"q": q, "hl": "cs", "gl": "CZ", "ceid": "CZ:cs"}).content
            found = BeautifulSoup(xml, "xml")
            if not found.find("channel"):
                raise ValueError("odpověď není seznam článků")
        except Exception as e:
            data["errors"].append(f"Zprávy {site}: {e}")
            continue
        done[site] = period
        for it in found.find_all("item"):
            title = it.title.text.rsplit(" - ", 1)[0].strip()
            published = email.utils.parsedate_to_datetime(it.pubDate.text)
            if not relevant(title) or title in items or NOW - published > dt.timedelta(hours=24):
                continue
            items[title] = {"title": title, "site": site, "date": published.astimezone(NOW.tzinfo).date().isoformat(), "url": it.link.text}
    data["news"] = sorted(items.values(), key=lambda n: n["date"], reverse=True)
    data["newsDone"] = done

# Výchozí adresa je v tajném nastavení GitHubu (Secrets), aby nebyla ve veřejném kódu ani v data.json.
# Chybové zprávy proto nesmí obsahovat text výjimek: mohla by v nich být adresa nebo její souřadnice.
ORIGIN = os.environ.get("START_ADDRESS", "").strip()

def nominatim(query):
    time.sleep(1.1)  # pravidlo služby: nejvýše jeden dotaz za sekundu
    return get("https://nominatim.openstreetmap.org/search",
               params={"q": query, "format": "jsonv2", "countrycodes": "cz", "limit": 5}).json()

OVERPASS = ["https://overpass-api.de/api/interpreter", "https://overpass.kumi.systems/api/interpreter"]
ALIASES = {  # nádrže, které mapy vedou pod jiným jménem
    "Nové Mlýny - Horní nádrž": ["Mušovská"],
    "Nové Mlýny - Střední nádrž": ["Věstonická"],
    "Nové Mlýny - Dolní nádrž": ["Novomlýnská"],
}
# Nádrže, které mapové služby pod jménem z tabulky nenajdou. Poloha hráze (šířka, délka) z evidence
# vodních děl (dppcr.cz, přepočteno z S-JTSK); jen Zhejral je z Wikipedie.
POINTS = {
    "Dráteník": (49.8015, 13.8682),
    "Karhof": (49.2093, 15.3046),
    "Pilská u Žďáru": (49.5882, 15.9298),
    "Zhejral": (49.2222, 15.3097),
    "Křímov": (50.4976, 13.3145),
    "Sedlec F-M": (50.2708, 13.2439),
    "Nové Mlýny - Horní nádrž": (48.8934, 16.5889),
    "Nové Mlýny - Dolní nádrž": (48.8582, 16.7222),
    # Tady mapové služby našly jiné místo stejného nebo podobného jména.
    "Pilská (u Příbramě)": (49.6761, 13.9095),
    "Blatno F-M": (50.1012, 13.3996),
    "Brno": (49.2322, 16.519),
    "Lipno 2": (48.6259, 14.304),
}
KM_METHOD = "5"  # po změně hledání zvýšit, chybějící vzdálenosti se pak zkusí hned znovu

def water_areas():
    query = ('[out:json][timeout:90];area["ISO3166-1"="CZ"][admin_level=2]->.c;'
             '(wr["water"="reservoir"]["name"](area.c);wr["natural"="water"]["name"~"nádrž|přehrad",i](area.c););out tags bb;')
    for i, server in enumerate(OVERPASS):
        try:
            r = requests.post(server, data={"data": query}, headers=UA, timeout=120)
            r.raise_for_status()
            return r.json()["elements"]
        except Exception:
            if i == len(OVERPASS) - 1:
                raise

def variants(name):
    """Jméno z tabulky povodí bez přípisků, které v mapách nejsou („F-M“, „- přepočítaná“, „I“)."""
    clean = re.sub(r"\s*(\(.*?\)|- přepočítaná|F-M)\s*$", "", name)
    clean = re.sub(r"\s+(\d+|I{1,3})$", "", clean)
    return ALIASES.get(name, []) + [clean]

def name_pattern(name):
    """Jméno jako celé slovo, i v přídavném tvaru (Vranov → Vranovská)."""
    return re.compile(rf"(?<!\w){re.escape(name)}(?:(?:ov|eck|ick)?[sc]?k[áé])?(?!\w)", re.I)

def wikipedia(name):
    """Souřadnice z článku české Wikipedie o nádrži."""
    time.sleep(0.5)
    pages = get("https://cs.wikipedia.org/w/api.php", params={
        "action": "query", "format": "json", "generator": "search", "gsrsearch": f"{name} nádrž přehrada",
        "gsrlimit": 10, "prop": "coordinates", "colimit": "max"}).json().get("query", {}).get("pages", {})
    for page in sorted(pages.values(), key=lambda p: p.get("index", 99)):
        title = page.get("title", "")
        if "coordinates" in page and name_pattern(name).search(title) and re.search("nádrž|přehrad|rybník", title, re.I):
            c = page["coordinates"][0]
            return c["lat"], c["lon"]
    return None

def center(r, areas):
    """Střed vodní plochy (šířka, délka). Postupně zkusí obrysy z OpenStreetMap, vyhledávač
    Nominatim a českou Wikipedii."""
    if r["name"] in POINTS:
        return POINTS[r["name"]]
    names = variants(r["name"])
    for name in names:
        hits = [a["bounds"] for a in areas if "bounds" in a and name_pattern(name).search(a["tags"]["name"])]
        if hits:  # při více shodách vyhraje největší plocha
            b = max(hits, key=lambda b: (b["maxlat"] - b["minlat"]) * (b["maxlon"] - b["minlon"]))
            return (b["minlat"] + b["maxlat"]) / 2, (b["minlon"] + b["maxlon"]) / 2
    for name in names:
        for query in (f"vodní nádrž {name}", f"přehrada {name}"):
            for h in nominatim(query):
                if h.get("category") in ("water", "natural", "waterway", "landuse"):
                    return float(h["lat"]), float(h["lon"])
    for name in names:
        point = wikipedia(name)
        if point:
            return point
    return None

def update_distances(data):
    """Trasa autem z výchozí adresy ke středu nádrže (OSRM ji ukončí na nejbližší silnici)."""
    data.pop("origin", None)  # dřívější verze sem adresu ukládala
    missing = [r for r in data["reservoirs"] if r.get("km") is None or r.get("lat") is None
               or (r["name"] in POINTS and (r["lat"], r.get("lon")) != POINTS[r["name"]])]
    tried = f"{KM_METHOD} {NOW.date().isoformat()}"
    if not missing or data.get("kmTried") == tried:
        return
    if not ORIGIN:
        # Pár nádrží bez polohy nevadí. Chyba jen tehdy, když vzdálenost nemá žádná nádrž.
        if all(r.get("km") is None for r in data["reservoirs"]):
            data["errors"].append("Vzdálenosti: chybí tajné nastavení START_ADDRESS")
        else:
            print("START_ADDRESS není k dispozici, chybějících vzdáleností:", len(missing))
        return
    try:
        start = nominatim(ORIGIN)[0]
    except Exception as e:
        data["errors"].append(f"Vzdálenosti: výchozí adresu se nepodařilo dohledat ({type(e).__name__})")
        return
    try:
        for r in missing:
            if r["name"] in POINTS and (r.get("lat"), r.get("lon")) != POINTS[r["name"]]:
                r["km"] = None                                 # stará vzdálenost patřila k jinému místu
        areas = water_areas() if any(r["name"] not in POINTS for r in missing) else []
    except Exception as e:
        data["errors"].append(f"Vzdálenosti, obrysy nádrží (Overpass): {e}")
        areas = []
    failed = 0
    for r in missing:
        try:
            point = center(r, areas)
            if not point:
                print("poloha nenalezena:", r["name"])
                continue
            r["lat"], r["lon"] = round(point[0], 4), round(point[1], 4)
            url = (f"https://router.project-osrm.org/route/v1/driving/{start['lon']},{start['lat']};"
                   f"{point[1]},{point[0]}?overview=false")
            r["km"] = round(get(url).json()["routes"][0]["distance"] / 1000)
            time.sleep(1.1)
        except Exception as e:
            failed += 1
            print("trasa", r["id"], type(e).__name__)
    if failed:
        data["errors"].append(f"Vzdálenost se nepodařilo spočítat u {failed} nádrží")
    else:
        data["kmTried"] = tried

if __name__ == "__main__":
    data = json.loads(FILE.read_text(encoding="utf-8"))
    data["errors"] = []
    update_reservoirs(data)
    update_news(data)
    update_distances(data)
    data["updated"] = NOW.strftime("%Y-%m-%d %H:%M")
    FILE.write_text(json.dumps(data, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
    print(len(data["reservoirs"]), "nádrží,", len(data["news"]), "článků, chyby:", data["errors"])
