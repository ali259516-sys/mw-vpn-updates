#!/usr/bin/env python3
import base64, concurrent.futures, hashlib, ipaddress, json, os, re, socket, subprocess, sys, tempfile, threading, time, urllib.error, urllib.parse, urllib.request

PUBLIC_KEY_X509_B64 = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEqYswGYsF0bZHJSnUXCbqfJFNOrzOeeU7CzwZhuPdAauuvVLlXGpg1lXgc3ApkjsWjoIuVsAxXBaIlIZxBhXBGQ=="
EXPECTED_CERT_SHA256 = "0bc74d4ca06ae6c0fe94d5f183e343dde52b132e27dfe0f9b8eaeb3e5102b6da"

MAX_ENC_BYTES = 340_000   # Guaranteed under MW VPN OtaUpdateManager.MAX_MANIFEST_BYTES (393216)
MIN_PUBLISH_NODES = 5
PING_BUDGET_SEC = 165     # Hard cap for DNS + IPv4 TCP prefilter
SCAN_BUDGET_SEC = 750     # 12.5-min total cap so Actions (18m) ALWAYS publishes cleanly

BLOCKED_CC = {
    "IR", "SY", "CU", "KP", "RU", "BY", "CN", "HK", "MO", "AF", "MM", "SD", "SS",
    "VE", "YE", "IQ", "LY", "SO", "CF", "CD", "ER", "ZW", "XX", "T1", "A1", "A2", "EU"
}
EUROPE_CC = {
    "DE", "NL", "FR", "GB", "CH", "IT", "AT", "SE", "FI", "NO", "PL", "ES", "CZ", "RO",
    "HU", "BE", "DK", "IE", "PT", "GR", "BG", "SK", "LT", "LV", "EE", "LU", "IS", "UA",
    "RS", "HR", "MD", "SI", "AL", "BA", "MK", "ME", "MT"
}
AFRICA_CC = {
    "ZA", "MA", "TN", "DZ", "EG", "NG", "KE", "GH", "SN", "CI", "MU", "TZ", "RW", "NA", "BW"
}
MENA_CC = {
    "AE", "SA", "QA", "KW", "BH", "OM", "JO", "TR", "CY", "GE", "AM", "LB", "AZ"
}
ASIA_CC = {
    "SG", "JP", "KR", "IN", "MY", "TH", "ID", "VN", "PH", "TW", "AU", "NZ", "KZ", "UZ", "PK"
}
# All verified iChancy-compatible countries (Zero-Block + Full Game Providers)
ICHANCY_EU_CC = {"FI", "NO", "DE", "IE", "CH", "AT", "CZ", "PL"}
ICHANCY_OT_CC = {"BR", "JP", "SG", "JO", "EG"}
ICHANCY_CC = {"CA"} | ICHANCY_EU_CC | ICHANCY_OT_CC
PRIORITY_CC = ICHANCY_CC | {"KR"} | AFRICA_CC
SECRET_CORE_CC = ICHANCY_CC | {"US", "GB", "NL", "FR", "IT", "SE", "TR", "AE", "SA", "KR", "ZA"}

def load_secret_allowed_ccs() -> set:
    allowed = set(SECRET_CORE_CC)
    if os.path.isfile("network.json"):
        try:
            net_m = json.load(open("network.json", encoding="utf-8"))
            nb = str(net_m.get("net_b64", "")).strip()
            if nb:
                dec = b64_flex_decode(nb)
                if dec:
                    rt = (json.loads(dec.decode("utf-8", errors="ignore")).get("routing") or {})
                    for k in ("app_routes", "domain_routes"):
                        for v in (rt.get(k) or {}).values():
                            s = str(v or "").strip().upper().lstrip("!").strip()
                            if s.startswith("G:"):
                                cc = s[2:].strip()
                                if len(cc) == 2 and cc.isalpha() and cc not in BLOCKED_CC:
                                    allowed.add(cc)
        except Exception:
            pass
    return allowed

HIGH_ABUSE_DC_RE = re.compile(
    r"(hetzner|ovh|digitalocean|contabo|m247|vultr|choopa|linode|akamai connected|"
    r"stark industries|amazon|aws|oracle|google cloud|microsoft corporation|scaleway|"
    r"hostinger|frantech|buyvm|leaseweb|datacamp|cdn77|melbicom|aeza|vdsina|selectel|"
    r"quadranet|colocrossing|psychz|tzulo|g-core|claw|alibaba|tencent|huawei|servers\.com)",
    re.I,
)

# (url, hint_cc_or_none)
FEEDS = [
    # === Tier 0: iChancy Priority Countries (CA, FI, NO, DE, IE, CH, AT, CZ, PL, BR, JP, SG, JO, EG) ===
    ("https://raw.githubusercontent.com/Danialsamadi/v2go/main/Splitted-By-Country/CA.txt", "CA"),
    ("https://raw.githubusercontent.com/ShatakVPN/ConfigForge-V2Ray/main/configs/ca/all.txt", "CA"),
    ("https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/main/Countries/Canada.txt", "CA"),
    ("https://raw.githubusercontent.com/sakha1370/OpenRay/main/output/country/CA.txt", "CA"),
    ("https://raw.githubusercontent.com/Danialsamadi/v2go/main/Splitted-By-Country/FI.txt", "FI"),
    ("https://raw.githubusercontent.com/ShatakVPN/ConfigForge-V2Ray/main/configs/fi/all.txt", "FI"),
    ("https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/main/Countries/Finland.txt", "FI"),
    ("https://raw.githubusercontent.com/sakha1370/OpenRay/main/output/country/FI.txt", "FI"),
    ("https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/main/Countries/Norway.txt", "NO"),
    ("https://raw.githubusercontent.com/ShatakVPN/ConfigForge-V2Ray/main/configs/no/all.txt", "NO"),
    ("https://raw.githubusercontent.com/Danialsamadi/v2go/main/Splitted-By-Country/DE.txt", "DE"),
    ("https://raw.githubusercontent.com/ShatakVPN/ConfigForge-V2Ray/main/configs/de/all.txt", "DE"),
    ("https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/main/Countries/Germany.txt", "DE"),
    ("https://raw.githubusercontent.com/sakha1370/OpenRay/main/output/country/DE.txt", "DE"),
    ("https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/main/Countries/Ireland.txt", "IE"),
    ("https://raw.githubusercontent.com/ShatakVPN/ConfigForge-V2Ray/main/configs/ie/all.txt", "IE"),
    ("https://raw.githubusercontent.com/ShatakVPN/ConfigForge-V2Ray/main/configs/ch/all.txt", "CH"),
    ("https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/main/Countries/Switzerland.txt", "CH"),
    ("https://raw.githubusercontent.com/sakha1370/OpenRay/main/output/country/CH.txt", "CH"),
    ("https://raw.githubusercontent.com/ShatakVPN/ConfigForge-V2Ray/main/configs/at/all.txt", "AT"),
    ("https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/main/Countries/Austria.txt", "AT"),
    ("https://raw.githubusercontent.com/sakha1370/OpenRay/main/output/country/AT.txt", "AT"),
    ("https://raw.githubusercontent.com/ShatakVPN/ConfigForge-V2Ray/main/configs/cz/all.txt", "CZ"),
    ("https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/main/Countries/Czech_Republic.txt", "CZ"),
    ("https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/main/Countries/Czechia.txt", "CZ"),
    ("https://raw.githubusercontent.com/sakha1370/OpenRay/main/output/country/CZ.txt", "CZ"),
    ("https://raw.githubusercontent.com/Danialsamadi/v2go/main/Splitted-By-Country/PL.txt", "PL"),
    ("https://raw.githubusercontent.com/ShatakVPN/ConfigForge-V2Ray/main/configs/pl/all.txt", "PL"),
    ("https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/main/Countries/Poland.txt", "PL"),
    ("https://raw.githubusercontent.com/sakha1370/OpenRay/main/output/country/PL.txt", "PL"),
    ("https://raw.githubusercontent.com/Danialsamadi/v2go/main/Splitted-By-Country/BR.txt", "BR"),
    ("https://raw.githubusercontent.com/ShatakVPN/ConfigForge-V2Ray/main/configs/br/all.txt", "BR"),
    ("https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/main/Countries/Brazil.txt", "BR"),
    ("https://raw.githubusercontent.com/sakha1370/OpenRay/main/output/country/BR.txt", "BR"),
    ("https://raw.githubusercontent.com/Danialsamadi/v2go/main/Splitted-By-Country/JP.txt", "JP"),
    ("https://raw.githubusercontent.com/ShatakVPN/ConfigForge-V2Ray/main/configs/jp/all.txt", "JP"),
    ("https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/main/Countries/Japan.txt", "JP"),
    ("https://raw.githubusercontent.com/sakha1370/OpenRay/main/output/country/JP.txt", "JP"),
    ("https://raw.githubusercontent.com/Danialsamadi/v2go/main/Splitted-By-Country/SG.txt", "SG"),
    ("https://raw.githubusercontent.com/ShatakVPN/ConfigForge-V2Ray/main/configs/sg/all.txt", "SG"),
    ("https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/main/Countries/Singapore.txt", "SG"),
    ("https://raw.githubusercontent.com/sakha1370/OpenRay/main/output/country/SG.txt", "SG"),
    ("https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/main/Countries/Jordan.txt", "JO"),
    ("https://raw.githubusercontent.com/ShatakVPN/ConfigForge-V2Ray/main/configs/jo/all.txt", "JO"),
    ("https://raw.githubusercontent.com/Danialsamadi/v2go/main/Splitted-By-Country/EG.txt", "EG"),
    ("https://raw.githubusercontent.com/ShatakVPN/ConfigForge-V2Ray/main/configs/eg/all.txt", "EG"),
    ("https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/main/Countries/Egypt.txt", "EG"),
    ("https://raw.githubusercontent.com/sakha1370/OpenRay/main/output/country/EG.txt", "EG"),
    # === Tier 1: Africa, Asia & Global Clean Reserves ===
    ("https://raw.githubusercontent.com/Danialsamadi/v2go/main/Splitted-By-Country/KR.txt", "KR"),
    ("https://raw.githubusercontent.com/ShatakVPN/ConfigForge-V2Ray/main/configs/kr/all.txt", "KR"),
    ("https://raw.githubusercontent.com/Danialsamadi/v2go/main/Splitted-By-Country/ZA.txt", "ZA"),
    ("https://raw.githubusercontent.com/ShatakVPN/ConfigForge-V2Ray/main/configs/za/all.txt", "ZA"),
    ("https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/main/Countries/South_Africa.txt", "ZA"),
    ("https://raw.githubusercontent.com/Danialsamadi/v2go/main/Splitted-By-Country/MA.txt", "MA"),
    ("https://raw.githubusercontent.com/Danialsamadi/v2go/main/Splitted-By-Country/NG.txt", "NG"),
    ("https://raw.githubusercontent.com/Danialsamadi/v2go/main/Splitted-By-Country/US.txt", "US"),
    ("https://raw.githubusercontent.com/Danialsamadi/v2go/main/Splitted-By-Country/SA.txt", "SA"),
    ("https://raw.githubusercontent.com/ShatakVPN/ConfigForge-V2Ray/main/configs/ae/all.txt", "AE"),
    ("https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/main/Countries/United_Arab_Emirates.txt", "AE"),
    ("https://raw.githubusercontent.com/ShatakVPN/ConfigForge-V2Ray/main/configs/tr/all.txt", "TR"),
    ("https://raw.githubusercontent.com/sakha1370/OpenRay/main/output/all_valid_proxies.txt", None),
    ("https://raw.githubusercontent.com/MatinGhanbari/v2ray-configs/main/subscriptions/filtered/subs/vless.txt", None),
    ("https://raw.githubusercontent.com/MatinGhanbari/v2ray-configs/main/subscriptions/filtered/subs/ss.txt", None),
    ("https://raw.githubusercontent.com/MatinGhanbari/v2ray-configs/main/subscriptions/filtered/subs/trojan.txt", None),
    ("https://radarhub.top/by-protocol/vless.txt", None),
    ("https://radarhub.top/by-protocol/shadowsocks.txt", None),
    ("https://radarhub.top/by-protocol/trojan.txt", None),
]

MAIN_VIP_URLS = [
    "https://raw.githubusercontent.com/ali259516-sys/mw-vpn-updates/feeds/vip_clean.enc",
    "https://cdn.jsdelivr.net/gh/ali259516-sys/mw-vpn-updates@feeds/vip_clean.enc",
    "https://raw.githubusercontent.com/ali259516-sys/mw-vpn-updates/feeds/vip_clean.txt",
]

PREV_ROUTE_POOL_URLS = [
    "https://raw.githubusercontent.com/ali259516-sys/mw-vpn-updates/route-pool/route_pool.enc",
    "https://cdn.jsdelivr.net/gh/ali259516-sys/mw-vpn-updates@route-pool/route_pool.enc",
]

UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-?[0-9a-fA-F]{4}-?[0-9a-fA-F]{4}-?[0-9a-fA-F]{4}-?[0-9a-fA-F]{12}$")
IPV4_RE = re.compile(r"^\d+\.\d+\.\d+\.\d+$")
DOMAIN_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$")
SID_RE = re.compile(r"^[0-9a-fA-F]{0,16}$")
B64_CHARS_RE = re.compile(r"^[A-Za-z0-9\-_+/=]+$")
HINT_TAG_RE = re.compile(
    r"(?:^|[^A-Z])(CA|CANADA|TORONTO|MONTREAL|VANCOUVER|"
    r"FI|FINLAND|HELSINKI|NO|NORWAY|OSLO|DE|GERMANY|FRANKFURT|"
    r"IE|IRELAND|DUBLIN|CH|SWITZERLAND|ZURICH|AT|AUSTRIA|VIENNA|"
    r"CZ|CZECH|PRAGUE|PL|POLAND|WARSAW|BR|BRAZIL|SAOPAULO|"
    r"KR|KOREA|SEOUL|ZA|AFRICA|JOHANNESBURG|CAPETOWN|MA|MOROCCO|TN|TUNISIA|DZ|ALGERIA|EG|EGYPT|CAIRO|"
    r"NG|NIGERIA|LAGOS|KE|KENYA|NAIROBI|GH|GHANA|MU|MAURITIUS|"
    r"AE|UAE|DUBAI|EMIRATES|SA|SAUDI|RIYADH|TR|TURKEY|ISTANBUL|QA|QATAR|KW|KUWAIT|OM|OMAN|JO|JORDAN|AMMAN|"
    r"SG|SINGAPORE|JP|JAPAN|TOKYO|IN|INDIA|MUMBAI|AU|AUSTRALIA|SYDNEY)(?:$|[^A-Z])"
)
TAG_TO_CC = {
    "CANADA": "CA", "TORONTO": "CA", "MONTREAL": "CA", "VANCOUVER": "CA",
    "FINLAND": "FI", "HELSINKI": "FI", "NORWAY": "NO", "OSLO": "NO",
    "GERMANY": "DE", "FRANKFURT": "DE", "IRELAND": "IE", "DUBLIN": "IE",
    "SWITZERLAND": "CH", "ZURICH": "CH", "AUSTRIA": "AT", "VIENNA": "AT",
    "CZECH": "CZ", "PRAGUE": "CZ", "POLAND": "PL", "WARSAW": "PL",
    "BRAZIL": "BR", "SAOPAULO": "BR", "KOREA": "KR", "SEOUL": "KR",
    "AFRICA": "ZA", "JOHANNESBURG": "ZA", "CAPETOWN": "ZA",
    "MOROCCO": "MA", "TUNISIA": "TN", "ALGERIA": "DZ", "EGYPT": "EG", "CAIRO": "EG",
    "NIGERIA": "NG", "LAGOS": "NG", "KENYA": "KE", "NAIROBI": "KE", "GHANA": "GH", "MAURITIUS": "MU",
    "UAE": "AE", "DUBAI": "AE", "EMIRATES": "AE", "SAUDI": "SA", "RIYADH": "SA",
    "TURKEY": "TR", "ISTANBUL": "TR", "QATAR": "QA", "KUWAIT": "KW", "OMAN": "OM", "JORDAN": "JO", "AMMAN": "JO",
    "SINGAPORE": "SG", "JAPAN": "JP", "TOKYO": "JP", "INDIA": "IN", "MUMBAI": "IN",
    "AUSTRALIA": "AU", "SYDNEY": "AU",
}

PORT_LOCK = threading.Lock()
NEXT_PORT = 21000

def alloc_local_port() -> int:
    global NEXT_PORT
    with PORT_LOCK:
        for _ in range(500):
            p = NEXT_PORT
            NEXT_PORT += 1
            if NEXT_PORT > 48000:
                NEXT_PORT = 21000
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                try:
                    s.bind(("127.0.0.1", p))
                    return p
                except OSError:
                    continue
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]

def wait_port_open(port: int, proc, max_wait: float = 2.8) -> bool:
    deadline = time.monotonic() + max_wait
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            return False
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.15):
                return True
        except OSError:
            time.sleep(0.05)
    return False

def derive_v1_key() -> bytes:
    h = hashlib.sha256()
    h.update(b"MW_VIP_AES256_V1|")
    h.update(PUBLIC_KEY_X509_B64.encode("ascii"))
    h.update(b"|")
    h.update(EXPECTED_CERT_SHA256.encode("ascii"))
    return h.digest()

def encrypt_v1(plain_text: str) -> str:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    key = derive_v1_key()
    iv = os.urandom(12)
    ct = AESGCM(key).encrypt(iv, plain_text.encode("utf-8"), b"MW_VIP_ENC_V1")
    iv_b64 = base64.urlsafe_b64encode(iv).decode("ascii")
    ct_b64 = base64.urlsafe_b64encode(ct).decode("ascii")
    return f"V1:{iv_b64}:{ct_b64}"

def decrypt_v1(packed: str) -> str:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    s = (packed or "").lstrip("\ufeff").strip()
    if not s.startswith("V1:"):
        return ""
    parts = s.split(":", 2)
    if len(parts) != 3:
        return ""
    def b64u(x):
        return base64.urlsafe_b64decode(x + "=" * (-len(x) % 4))
    key = derive_v1_key()
    pt = AESGCM(key).decrypt(b64u(parts[1]), b64u(parts[2]), b"MW_VIP_ENC_V1")
    return pt.decode("utf-8", errors="ignore")

def b64_flex_decode(raw: str):
    try:
        compact = re.sub(r"\s+", "", (raw or "").lstrip("\ufeff"))
        if len(compact) < 4 or not B64_CHARS_RE.match(compact):
            return None
        norm = compact.replace("-", "+").replace("_", "/").rstrip("=")
        if (len(norm) % 4) == 1:
            return None
        padded = norm + "=" * (-len(norm) % 4)
        return base64.b64decode(padded, validate=True)
    except Exception:
        return None

def normalize_uuid_canonical(raw_uuid: str):
    s = (raw_uuid or "").strip()
    if not UUID_RE.match(s):
        return None
    h = s.replace("-", "").lower()
    if len(h) != 32:
        return None
    return f"{h[:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:]}"

def parse_query_raw(qs: str) -> dict:
    out = {}
    if not qs:
        return out
    for part in qs.split("&"):
        if "=" not in part:
            continue
        k, v = part.split("=", 1)
        kl = k.strip().lower()
        if kl and kl not in out:
            out[kl] = urllib.parse.unquote(v)
    return out

def is_public_host(host: str) -> bool:
    if not host or len(host) > 253 or " " in host or "[" in host or ":" in host:
        return False
    h = host.strip().lower().rstrip(".")
    if not h:
        return False
    if h == "localhost" or h.endswith((".localhost", ".local", ".lan", ".home", ".internal", ".nip.io", ".sslip.io", ".xip.io")):
        return False
    if h.isdigit() or h.startswith("0x") or ".0x" in h:
        return False
    if re.fullmatch(r"[0-9.]+", h):
        if not IPV4_RE.match(h):
            return False
        parts = h.split(".")
        if any(len(o) > 1 and o.startswith("0") for o in parts):
            return False
        try:
            ip = ipaddress.IPv4Address(h)
            if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved or ip.is_unspecified:
                return False
            b0, b1 = int(parts[0]), int(parts[1])
            if (b0 == 100 and 64 <= b1 <= 127) or (b0 == 198 and b1 in (18, 19)):
                return False
            return True
        except Exception:
            return False
    return bool(DOMAIN_RE.match(h))

def is_valid_sni_domain(sni: str) -> bool:
    if not sni:
        return False
    s = sni.strip().rstrip(".")
    if not s or len(s) > 253 or IPV4_RE.match(s):
        return False
    return bool(DOMAIN_RE.match(s))

def normalize_valid_pbk32(pbk: str):
    if not pbk:
        return None
    s = pbk.strip()
    if not B64_CHARS_RE.match(s):
        return None
    norm = s.replace("+", "-").replace("/", "_").rstrip("=")
    if (len(norm) % 4) == 1:
        return None
    try:
        raw = base64.urlsafe_b64decode(norm + "=" * (-len(norm) % 4))
        return norm if len(raw) == 32 else None
    except Exception:
        return None

def is_valid_sid(sid: str) -> bool:
    s = (sid or "").strip()
    return (len(s) % 2 == 0) and bool(SID_RE.match(s))

def extract_hint_cc(feed_hint, raw_line: str):
    if feed_hint:
        return feed_hint
    if "#" not in raw_line:
        return None
    tag = urllib.parse.unquote(raw_line.rsplit("#", 1)[1])
    for i in range(len(tag) - 1):
        c1, c2 = ord(tag[i]), ord(tag[i + 1])
        if 0x1F1E6 <= c1 <= 0x1F1FF and 0x1F1E6 <= c2 <= 0x1F1FF:
            return chr(ord("A") + c1 - 0x1F1E6) + chr(ord("A") + c2 - 0x1F1E6)
    m = HINT_TAG_RE.search(tag.upper())
    if m:
        tok = m.group(1)
        return TAG_TO_CC.get(tok, tok if len(tok) == 2 else None)
    return None

def classify_bucket(hcc) -> str:
    if hcc == "CA":
        return "CA"
    if hcc in ICHANCY_EU_CC:
        return "ICH_EU"
    if hcc in ICHANCY_OT_CC:
        return "ICH_OT"
    if hcc in AFRICA_CC:
        return "AF"
    if hcc in MENA_CC:
        return "MENA"
    if hcc in ASIA_CC:
        return "ASIA"
    return "GL"

def balance_by_hint_cc(items: list, limit: int) -> list:
    if not items or limit <= 0:
        return []
    by_h = {}
    for x in items:
        by_h.setdefault(x[4] or "ZZ", []).append(x)
    for lst in by_h.values():
        lst.sort(key=lambda x: x[5])
    keys = sorted(by_h.keys(), key=lambda k: (k not in ICHANCY_CC, k not in PRIORITY_CC, k))
    out = []
    mx = max(len(v) for v in by_h.values())
    for i in range(mx):
        for k in keys:
            if i < len(by_h[k]):
                out.append(by_h[k][i])
                if len(out) >= limit:
                    return out
    return out

def is_public_resolved_host(host: str) -> bool:
    if not is_public_host(host):
        return False
    try:
        infos = socket.getaddrinfo(host, 443, socket.AF_UNSPEC, socket.SOCK_STREAM)
        if not infos:
            return False
        for info in infos:
            addr = ipaddress.ip_address(info[4][0])
            if not addr.is_global or addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_multicast or addr.is_reserved:
                return False
        return True
    except Exception:
        return False

class _SafeHttpsRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        pu = urllib.parse.urlsplit(newurl)
        if pu.scheme.lower() != "https" or not is_public_resolved_host(pu.hostname or ""):
            raise urllib.error.URLError(f"Blocked unsafe redirect: {newurl}")
        return super().redirect_request(req, fp, code, msg, headers, newurl)

_SAFE_OPENER = urllib.request.build_opener(_SafeHttpsRedirect())

def fetch_text(url: str, timeout: int = 10, cache_bust: bool = False) -> str:
    try:
        req_url = url
        if cache_bust and "raw.githubusercontent.com" in url:
            req_url = f"{url}{'&' if '?' in url else '?'}t={int(time.time())}"
        req = urllib.request.Request(
            req_url,
            headers={"User-Agent": "Mozilla/5.0", "Accept-Encoding": "identity"}
        )
        with _SAFE_OPENER.open(req, timeout=timeout) as r:
            return r.read(2_500_000).decode("utf-8", errors="ignore").lstrip("\ufeff")
    except Exception:
        return ""

def load_main_pool_hosts() -> set:
    hosts = set()
    raw = ""
    for u in MAIN_VIP_URLS:
        raw = fetch_text(u, 10, cache_bust=True).strip()
        if raw:
            break
    if raw.startswith("V1:"):
        try:
            raw = decrypt_v1(raw)
        except Exception:
            raw = ""
    for ln in raw.splitlines():
        s = ln.strip()
        low = s.lower()
        try:
            if low.startswith("vmess://"):
                dec = b64_flex_decode(s[8:].split("#", 1)[0])
                if dec:
                    j = json.loads(dec.decode("utf-8", errors="ignore"))
                    h = str(j.get("add", "")).strip().lower().rstrip(".")
                    if h:
                        hosts.add(h)
            elif low.startswith("ss://"):
                body = s[5:].split("#", 1)[0].split("?", 1)[0].strip()
                if "@" not in body:
                    dec = b64_flex_decode(body)
                    body = dec.decode("utf-8", errors="ignore").strip() if dec else ""
                if "@" in body:
                    hp = body.rsplit("@", 1)[1].rstrip("/")
                    if ":" in hp and not hp.startswith("["):
                        hosts.add(hp.rsplit(":", 1)[0].strip().lower().rstrip("."))
            elif low.startswith(("vless://", "trojan://")):
                body = s.split("://", 1)[1].split("#", 1)[0].split("?", 1)[0]
                if "@" in body:
                    hp = body.rsplit("@", 1)[1].strip().rstrip("/")
                    if ":" in hp and not hp.startswith("["):
                        hosts.add(hp.rsplit(":", 1)[0].strip().lower().rstrip("."))
        except Exception:
            continue
    cdn_nets = (
        ipaddress.ip_network("104.16.0.0/12"), ipaddress.ip_network("172.64.0.0/13"),
        ipaddress.ip_network("162.158.0.0/15"), ipaddress.ip_network("188.114.96.0/20"),
        ipaddress.ip_network("198.41.128.0/17"), ipaddress.ip_network("108.162.192.0/18"),
        ipaddress.ip_network("141.101.64.0/18"), ipaddress.ip_network("151.101.0.0/16"),
    )
    def _res_main(h):
        if IPV4_RE.match(h):
            return h
        try:
            infos = socket.getaddrinfo(h, 443, socket.AF_INET, socket.SOCK_STREAM)
            return infos[0][4][0] if infos else ""
        except Exception:
            return ""
    if hosts:
        with concurrent.futures.ThreadPoolExecutor(max_workers=24) as _ex:
            for ip in _ex.map(_res_main, list(hosts)):
                if ip and IPV4_RE.match(ip):
                    try:
                        addr = ipaddress.IPv4Address(ip)
                        if not any(addr in net for net in cdn_nets):
                            hosts.add(ip)
                    except Exception:
                        pass
    return hosts

def load_prev_route_pool_nodes():
    out = []
    raw = ""
    for u in PREV_ROUTE_POOL_URLS:
        raw = fetch_text(u, 10, cache_bust=True).strip()
        if raw:
            break
    if not raw:
        return out
    if raw.startswith("V1:"):
        try:
            raw = decrypt_v1(raw)
        except Exception:
            return out
    try:
        root = json.loads(raw)
        countries = root.get("countries") or {}
        for cc, arr in countries.items():
            cc_up = str(cc).strip().upper()
            if len(cc_up) != 2 or cc_up in BLOCKED_CC or not isinstance(arr, list):
                continue
            for item in arr:
                if isinstance(item, dict) and item.get("uri"):
                    out.append((str(item["uri"]).strip(), cc_up))
    except Exception:
        pass
    out.sort(key=lambda x: (x[1] not in ICHANCY_CC, x[1] not in PRIORITY_CC, x[1]))
    return out

def parse_direct_uri(raw_line: str, feed_hint):
    try:
        hint_cc = extract_hint_cc(feed_hint, raw_line)
        clean_uri = raw_line.lstrip("\ufeff").split("#", 1)[0].strip()
        if not clean_uri or len(clean_uri) > 1024 or any(c in clean_uri for c in ("\r", "\n", "\0", " ")):
            return None
        low = clean_uri.lower()

        if low.startswith("vless://"):
            u = urllib.parse.urlsplit(clean_uri)
            if u.password is not None or not u.username or not u.hostname or not u.port:
                return None
            q = parse_query_raw(u.query)
            if q.get("allowinsecure", "0").strip().lower() in ("1", "true"):
                return None
            htype = q.get("headertype", "none").strip().lower()
            if htype and htype != "none":
                return None
            enc = q.get("encryption", "none").strip().lower()
            if enc and enc != "none":
                return None
            net = q.get("type", "tcp").strip().lower()
            sec = q.get("security", "").strip().lower()
            if net not in ("", "tcp", "raw") or sec not in ("reality", "tls"):
                return None
            uuid_s = normalize_uuid_canonical(u.username)
            if not uuid_s:
                return None
            host = u.hostname.strip().lower().rstrip(".")
            port = int(u.port)
            if not (1 <= port <= 65535) or not is_public_host(host):
                return None
            flow = q.get("flow", "").strip().lower()
            ob = {
                "protocol": "vless",
                "settings": {"vnext": [{"address": host, "port": port, "users": [{"id": uuid_s, "encryption": "none"}]}]},
                "streamSettings": {"network": "tcp", "security": sec}
            }
            if sec == "reality":
                if q.get("pqv", "").strip():
                    return None
                pbk_xray = normalize_valid_pbk32(q.get("pbk", ""))
                sid = q.get("sid", "").strip().lower()
                sni = q.get("sni", "").strip().lower().rstrip(".")
                if not pbk_xray or not is_valid_sid(sid) or not is_valid_sni_domain(sni):
                    return None
                if flow and flow not in ("xtls-rprx-vision", "xtls-rprx-vision-udp443"):
                    return None
                if flow:
                    ob["settings"]["vnext"][0]["users"][0]["flow"] = flow
                ob["streamSettings"]["realitySettings"] = {
                    "serverName": sni, "publicKey": pbk_xray, "shortId": sid, "fingerprint": "chrome"
                }
                params = f"encryption=none&security=reality&type=tcp&sni={sni}&pbk={pbk_xray}"
                if sid:
                    params += f"&sid={sid}"
                if flow:
                    params += f"&flow={flow}"
                canonical_vless = f"vless://{uuid_s}@{host}:{port}?{params}"
            else:
                if flow and flow != "none":
                    return None
                sni = (q.get("sni") or q.get("host") or host).strip().lower().rstrip(".")
                if not is_valid_sni_domain(sni):
                    return None
                ob["streamSettings"]["tlsSettings"] = {"serverName": sni, "allowInsecure": False, "minVersion": "1.2"}
                canonical_vless = f"vless://{uuid_s}@{host}:{port}?encryption=none&security=tls&type=tcp&sni={sni}"
            return (host, port, canonical_vless, ob, hint_cc)

        if low.startswith("trojan://"):
            body = clean_uri[9:]
            qs = ""
            if "?" in body:
                body, qs = body.split("?", 1)
            if "@" not in body:
                return None
            raw_pwd, hp = body.rsplit("@", 1)
            hp = hp.strip().rstrip("/")
            if not raw_pwd or ":" not in hp or hp.startswith("["):
                return None
            q = parse_query_raw(qs)
            if q.get("allowinsecure", "0").strip().lower() in ("1", "true"):
                return None
            htype = q.get("headertype", "none").strip().lower()
            if htype and htype != "none":
                return None
            net = q.get("type", "tcp").strip().lower()
            sec = q.get("security", "tls").strip().lower()
            if net not in ("", "tcp", "raw") or (sec and sec != "tls"):
                return None
            pwd = urllib.parse.unquote(raw_pwd, errors="strict")
            if not pwd or len(pwd) > 160 or any(c in pwd for c in ("\r", "\n", "\0")):
                return None
            host, port_s = hp.rsplit(":", 1)
            host = host.strip().lower().rstrip(".")
            port = int(port_s.strip())
            if not (1 <= port <= 65535) or not is_public_host(host):
                return None
            sni = (q.get("sni") or q.get("peer") or q.get("host") or host).strip().lower().rstrip(".")
            if not is_valid_sni_domain(sni):
                return None
            ob = {
                "protocol": "trojan",
                "settings": {"servers": [{"address": host, "port": port, "password": pwd}]},
                "streamSettings": {"network": "tcp", "security": "tls", "tlsSettings": {"serverName": sni, "allowInsecure": False, "minVersion": "1.2"}}
            }
            enc_pwd = urllib.parse.quote(pwd, safe="")
            canonical_trojan = f"trojan://{enc_pwd}@{host}:{port}?security=tls&type=tcp&sni={sni}"
            return (host, port, canonical_trojan, ob, hint_cc)

        if low.startswith("ss://"):
            body = clean_uri[5:].strip()
            if "?" in body:
                body, qs = body.split("?", 1)
                if "plugin=" in qs.lower():
                    return None
                body = body.strip()
            if "@" in body:
                userinfo, hp = body.rsplit("@", 1)
                userinfo = urllib.parse.unquote(userinfo.strip(), errors="strict")
                if ":" not in userinfo:
                    dec = b64_flex_decode(userinfo)
                    if not dec:
                        return None
                    userinfo = dec.decode("utf-8")
            else:
                dec = b64_flex_decode(body)
                if not dec:
                    return None
                full = dec.decode("utf-8").strip()
                if "@" not in full:
                    return None
                userinfo, hp = full.rsplit("@", 1)
            hp = hp.strip().rstrip("/")
            if ":" not in userinfo or ":" not in hp or hp.startswith("["):
                return None
            method, pwd = userinfo.split(":", 1)
            method = method.strip().lower()
            if method == "aead_aes_256_gcm": method = "aes-256-gcm"
            elif method == "aead_aes_128_gcm": method = "aes-128-gcm"
            elif method == "aead_chacha20_poly1305": method = "chacha20-ietf-poly1305"
            if method not in ("aes-256-gcm", "aes-128-gcm", "chacha20-ietf-poly1305"):
                return None
            if not pwd or len(pwd) > 160 or any(c in pwd for c in ("\r", "\n", "\0")):
                return None
            host, port_s = hp.rsplit(":", 1)
            host = host.strip().lower().rstrip(".")
            port = int(port_s.strip())
            if not (1 <= port <= 65535) or not is_public_host(host):
                return None
            ui_b64u = base64.urlsafe_b64encode(f"{method}:{pwd}".encode("utf-8")).decode("ascii")
            canonical_ss = f"ss://{ui_b64u}@{host}:{port}"
            ob = {
                "protocol": "shadowsocks",
                "settings": {"servers": [{"address": host, "port": port, "method": method, "password": pwd}]}
            }
            return (host, port, canonical_ss, ob, hint_cc)
    except Exception:
        return None
    return None

def tcp_ping_ipv4(host: str, port: int, ping_deadline: float, main_hosts: set, timeout: float = 1.6):
    if time.monotonic() >= ping_deadline:
        return (-1, None)
    try:
        infos = socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_STREAM)
        if not infos:
            return (-1, None)
        ipv4 = infos[0][4][0]
        if not is_public_host(ipv4) or ipv4 in main_hosts:
            return (-1, None)
        t0 = time.monotonic()
        with socket.create_connection((ipv4, port), timeout=timeout):
            return (max(1, int((time.monotonic() - t0) * 1000)), ipv4)
    except Exception:
        return (-1, None)

def bind_outbound_ipv4(outbound: dict, ipv4: str) -> dict:
    ob = json.loads(json.dumps(outbound))
    st = ob.get("settings", {})
    if "vnext" in st and st["vnext"]:
        st["vnext"][0]["address"] = ipv4
    elif "servers" in st and st["servers"]:
        st["servers"][0]["address"] = ipv4
    return ob

def is_chacha_outbound(outbound: dict) -> bool:
    if outbound.get("protocol") != "shadowsocks":
        return False
    srvs = outbound.get("settings", {}).get("servers") or []
    return bool(srvs and srvs[0].get("method") == "chacha20-ietf-poly1305")

def split_http_head_body(raw_out: str):
    sep = "\r\n\r\n" if "\r\n\r\n" in raw_out else ("\n\n" if "\n\n" in raw_out else None)
    if not sep:
        return raw_out, ""
    head, body = raw_out.split(sep, 1)
    return head, body

def parse_http_status(head: str) -> int:
    first = head.splitlines()[0].strip() if head else ""
    m = re.match(r"^HTTP/\S+\s+(\d{3})\b", first, re.IGNORECASE)
    return int(m.group(1)) if m else 0

def classify_exit_ips_reputation(verified_list: list) -> dict:
    unique_ips = []
    seen = set()
    for x in verified_list:
        ip = (x.get("exit_ip") or "").strip()
        if not ip or ip in seen:
            continue
        try:
            ipaddress.ip_address(ip)  # Supports both IPv4 & IPv6 exit IPs
        except ValueError:
            continue
        seen.add(ip)
        unique_ips.append(ip)
    rep_map = {}
    for off in range(0, min(len(unique_ips), 500), 100):
        chunk = unique_ips[off:off + 100]
        try:
            payload = json.dumps([{"query": ip} for ip in chunk]).encode("utf-8")
            req = urllib.request.Request(
                "http://ip-api.com/batch?fields=status,query,as,isp,org,hosting,proxy",
                data=payload,
                headers={"Content-Type": "application/json", "User-Agent": "MW-RoutePool/11.0"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=7) as resp:
                rows = json.loads(resp.read().decode("utf-8", errors="replace"))
            if isinstance(rows, list):
                for row in rows:
                    if isinstance(row, dict) and row.get("status") == "success":
                        q = row.get("query", "").strip().lower()
                        meta_s = f"{row.get('as', '')} {row.get('isp', '')} {row.get('org', '')}"
                        if row.get("proxy") or HIGH_ABUSE_DC_RE.search(meta_s):
                            rep_map[q] = 2  # High-Abuse DC / Proxy
                        elif not row.get("hosting"):
                            rep_map[q] = 0  # Clean ISP / Residential (Zero Turnstile!)
                        else:
                            rep_map[q] = 1  # Standard / Niche Cloud
        except Exception:
            break
    return rep_map

def test_node_zero_cf(item, deadline_mono: float):
    if time.monotonic() >= deadline_mono:
        return None
    host, port, uri, outbound, hint_cc, tcp_ms, ipv4 = item
    socks_port = alloc_local_port()
    cfg = {
        "log": {"loglevel": "none"},
        "inbounds": [{"listen": "127.0.0.1", "port": socks_port, "protocol": "socks", "settings": {"udp": False}}],
        "outbounds": [bind_outbound_ipv4(outbound, ipv4)]
    }
    proc = None
    cfg_path = None
    ua = "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Mobile Safari/537.36"
    base_curl = ["curl", "-sS", "--http1.1", "--max-filesize", "262144", "--socks5-hostname", f"127.0.0.1:{socks_port}"]
    try:
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as tf:
            json.dump(cfg, tf)
            cfg_path = tf.name
        proc = subprocess.Popen(["xray", "run", "-c", cfg_path], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if not wait_port_open(socks_port, proc, 2.8):
            return None

        # 1) Cloudflare trace: real exit country + exit IP + WARP detection + raw TTFB
        t0 = time.monotonic()
        r1 = subprocess.run(
            base_curl + ["-m", "7", "https://www.cloudflare.com/cdn-cgi/trace"],
            capture_output=True, encoding="utf-8", errors="replace", timeout=9
        )
        raw_ttfb = max(40, int((time.monotonic() - t0) * 1000))
        if r1.returncode != 0:
            return None
        m = re.search(r"^loc=([A-Z]{2})\b", r1.stdout, re.MULTILINE)
        if not m:
            return None
        cc = m.group(1).upper()
        if cc in BLOCKED_CC:
            return None
        ip_m = re.search(r"^ip=([^\s]+)", r1.stdout, re.MULTILINE)
        exit_ip = ip_m.group(1).strip().lower() if ip_m else ""
        warp_m = re.search(r"^warp=([^\s]+)", r1.stdout, re.MULTILINE)
        is_warp = bool(warp_m and warp_m.group(1).strip().lower() != "off")

        # 2) Zero-Warning Cloudflare WAF Gate #1: www.cloudflare.com/robots.txt
        r2 = subprocess.run(
            base_curl + ["-i", "-m", "7", "-A", ua, "https://www.cloudflare.com/robots.txt"],
            capture_output=True, encoding="utf-8", errors="replace", timeout=9
        )
        if r2.returncode != 0:
            return None
        head2, body2 = split_http_head_body(r2.stdout)
        code2 = parse_http_status(head2)
        low_h2, low_b2 = head2.lower(), body2.lower()
        if code2 != 200 or "cf-mitigated:" in low_h2:
            return None
        if any(b in low_b2 for b in ("just a moment", "attention required", "__cf_chl_", "why have i been blocked", "challenges.cloudflare.com")):
            return None

        # 3) Zero-Warning Cloudflare WAF Gate #2: api.cloudflare.com/client/v4/ips (strict JSON validation)
        r3 = subprocess.run(
            base_curl + ["-i", "-m", "6", "-A", ua, "https://api.cloudflare.com/client/v4/ips"],
            capture_output=True, encoding="utf-8", errors="replace", timeout=8
        )
        if r3.returncode != 0:
            return None
        head3, body3 = split_http_head_body(r3.stdout)
        code3 = parse_http_status(head3)
        if code3 != 200 or "cf-mitigated:" in head3.lower():
            return None
        try:
            j3 = json.loads(body3)
            if not isinstance(j3, dict) or j3.get("success") is not True:
                return None
        except Exception:
            return None

        # 3.5) Real 64KB Throughput Probe (rejects throttled/unusable servers)
        r_spd = subprocess.run(
            base_curl + ["-m", "7", "-A", ua, "-o", os.devnull, "-w", "%{http_code}:%{size_download}:%{speed_download}", "https://speed.cloudflare.com/__down?bytes=65536"],
            capture_output=True, encoding="utf-8", errors="replace", timeout=9
        )
        speed_kbps = 0
        if r_spd.returncode != 0:
            return None
        try:
            sc_s, sz_s, sp_s = (r_spd.stdout or "").strip().split(":")
            speed_kbps = int(float(sp_s) / 1024.0)
            min_req = 20 if cc in PRIORITY_CC else 35
            if int(sc_s) != 200 or int(sz_s) < 32768 or speed_kbps < min_req:
                return None
        except Exception:
            return None

        # 4) Bonus: Gemini GeoIP check for ai_clean (Non-EU only, non-blocking)
        ai_clean = False
        if cc not in EUROPE_CC and time.monotonic() < deadline_mono:
            try:
                r4 = subprocess.run(
                    base_curl + ["-m", "5", "https://generativelanguage.googleapis.com/v1beta/models?key=MW_CHECK"],
                    capture_output=True, encoding="utf-8", errors="replace", timeout=7
                )
                low4 = (r4.stdout or "").lower()
                if ("api_key_invalid" in low4 or "api key not valid" in low4) and "location" not in low4 and "failed_precondition" not in low4:
                    ai_clean = True
            except Exception:
                pass

        return {
            "cc": cc, "host": host, "exit_ip": exit_ip, "uri": uri,
            "cf_clean": True, "ai_clean": ai_clean,
            "is_warp": is_warp, "is_chacha": is_chacha_outbound(outbound),
            "raw_ttfb": raw_ttfb, "tcp_ms": tcp_ms, "speed_kbps": speed_kbps
        }
    except Exception:
        return None
    finally:
        if proc:
            try:
                proc.terminate()
                proc.wait(timeout=1.5)
            except Exception:
                try:
                    proc.kill()
                    proc.wait(timeout=1.0)
                except Exception:
                    pass
        if cfg_path and os.path.exists(cfg_path):
            try: os.remove(cfg_path)
            except Exception: pass

def main():
    socket.setdefaulttimeout(4.0)
    start_mono = time.monotonic()
    ping_deadline = start_mono + PING_BUDGET_SEC
    scan_deadline = start_mono + SCAN_BUDGET_SEC
    main_hosts = load_main_pool_hosts()
    seen_hp = set()

    # Phase 0: Carry-over previous proven clean nodes (iChancy countries sorted first)
    prev_parsed = []
    for raw_u, prev_cc in load_prev_route_pool_nodes():
        p = parse_direct_uri(raw_u, prev_cc)
        if p and p[0] not in main_hosts:
            hp_key = (p[0], p[1])
            if hp_key not in seen_hp:
                seen_hp.add(hp_key)
                prev_parsed.append(p)

    # Phase 1: Parallel fresh feed download
    raw_feeds = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=16) as ex:
        futs = [(ex.submit(fetch_text, u, 10), hint) for u, hint in FEEDS]
        for fut, hint in futs:
            txt = fut.result()
            if txt:
                raw_feeds.append((txt, hint))

    per_feed_lists = []
    for txt, f_hint in raw_feeds:
        if "://" not in txt:
            dec = b64_flex_decode(txt)
            if not dec:
                continue
            txt = dec.decode("utf-8", errors="ignore")
        lst = []
        for ln in txt.splitlines():
            p = parse_direct_uri(ln, f_hint)
            if p and p[0] not in main_hosts:
                hp_key = (p[0], p[1])
                if hp_key not in seen_hp:
                    seen_hp.add(hp_key)
                    lst.append(p)
        if lst:
            per_feed_lists.append(lst)

    # Balanced per-country sampling inside iChancy buckets so DE/BR can NEVER starve FI/NO/IE/CH/AT/CZ/PL/JO/EG
    bucket_order = ("PREV", "CA", "ICH_EU", "ICH_OT", "AF", "MENA", "ASIA", "GL")
    buckets = {k: [] for k in bucket_order if k != "PREV"}
    b_caps = {"CA": 460, "ICH_EU": 1120, "ICH_OT": 750, "AF": 420, "MENA": 360, "ASIA": 360, "GL": 800}
    per_cc_in_ich = {}
    max_len = max((len(x) for x in per_feed_lists), default=0)
    for idx in range(max_len):
        for lst in per_feed_lists:
            if idx < len(lst):
                item = lst[idx]
                hcc = item[4]
                bkey = classify_bucket(hcc)
                if len(buckets[bkey]) >= b_caps[bkey]:
                    continue
                if bkey in ("ICH_EU", "ICH_OT") and hcc:
                    if per_cc_in_ich.get(hcc, 0) >= 150:
                        continue
                    per_cc_in_ich[hcc] = per_cc_in_ich.get(hcc, 0) + 1
                buckets[bkey].append(item)

    ping_src = {"PREV": prev_parsed[:360]}
    for bk in bucket_order:
        if bk != "PREV":
            ping_src[bk] = buckets[bk]
    all_to_ping = []
    max_p = max((len(v) for v in ping_src.values()), default=0)
    for idx in range(max_p):
        for bk in bucket_order:
            lst = ping_src[bk]
            if idx < len(lst):
                all_to_ping.append((bk, lst[idx]))

    reach_buckets = {bk: [] for bk in bucket_order}
    with concurrent.futures.ThreadPoolExecutor(max_workers=64) as ex:
        futs = {ex.submit(tcp_ping_ipv4, p[0], p[1], ping_deadline, main_hosts): (bk, p) for bk, p in all_to_ping}
        for fut in concurrent.futures.as_completed(futs):
            ms, ipv4 = fut.result()
            if ipv4 and 0 < ms <= 1400:
                bk, p = futs[fut]
                reach_buckets[bk].append((p[0], p[1], p[2], p[3], p[4], ms, ipv4))

    v_caps = {"PREV": 100, "CA": 70, "ICH_EU": 160, "ICH_OT": 110, "AF": 50, "MENA": 40, "ASIA": 40, "GL": 50}
    picked_buckets = {}
    leftovers = []
    for k in bucket_order:
        if k in ("PREV", "ICH_EU", "ICH_OT", "AF", "MENA", "ASIA"):
            chosen = balance_by_hint_cc(reach_buckets[k], v_caps[k])
        else:
            reach_buckets[k].sort(key=lambda x: x[5])
            chosen = reach_buckets[k][:v_caps[k]]
        picked_buckets[k] = chosen
        chosen_ids = {id(x) for x in chosen}
        leftovers.extend(x for x in reach_buckets[k] if id(x) not in chosen_ids)

    to_verify = []
    max_v = max((len(v) for v in picked_buckets.values()), default=0)
    for idx in range(max_v):
        for k in bucket_order:
            lst = picked_buckets[k]
            if idx < len(lst):
                to_verify.append(lst[idx])
    if len(to_verify) < 620 and leftovers:
        leftovers.sort(key=lambda x: (x[4] not in ICHANCY_CC, x[5]))
        to_verify.extend(leftovers[:620 - len(to_verify)])

    verified_all = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=16) as ex:
        futs = [ex.submit(test_node_zero_cf, item, scan_deadline) for item in to_verify]
        for fut in concurrent.futures.as_completed(futs):
            res = fut.result()
            if res:
                verified_all.append(res)

    # Anti-Turnstile ISP/ASN Reputation Enrichment (IPv4 + IPv6)
    rep_map = classify_exit_ips_reputation(verified_all)
    for res in verified_all:
        res["rep_tier"] = rep_map.get((res.get("exit_ip") or "").lower(), 1)

    # Rank: Non-WARP -> Clean ISP/ASN -> Universal Cipher -> Speed Tier -> AI-Clean -> Fastest TTFB
    def _rank_key(x):
        spd = int(x.get("speed_kbps", 0))
        spd_tier = 0 if spd >= 400 else (1 if spd >= 180 else (2 if spd >= 70 else 3))
        return (x["is_warp"], x["rep_tier"], x["is_chacha"], spd_tier, not x["ai_clean"], x["raw_ttfb"], x["tcp_ms"])

    fresh_main_hosts = load_main_pool_hosts()
    if fresh_main_hosts:
        main_hosts |= fresh_main_hosts
    verified_all.sort(key=_rank_key)
    seen_final_hosts = set()
    seen_final_ips = set()
    by_cc = {}
    for res in verified_all:
        h = res["host"]
        eip = res["exit_ip"]
        if h in seen_final_hosts or h in main_hosts:
            continue
        if eip and (eip in seen_final_ips or eip in main_hosts):
            continue
        seen_final_hosts.add(h)
        if eip:
            seen_final_ips.add(eip)
        entry = {
            "uri": res["uri"],
            "cf_clean": True,
            "ai_clean": res["ai_clean"],
            "ttfb_ms": res["raw_ttfb"],
            "speed_kbps": res.get("speed_kbps", 0),
            "rep_tier": res["rep_tier"],
        }
        if eip:
            entry["ip"] = eip
        by_cc.setdefault(res["cc"], []).append(entry)

    allowed_secret_ccs = load_secret_allowed_ccs()
    final_countries = {}
    for cc, items in sorted(by_cc.items()):
        if cc not in allowed_secret_ccs:
            continue
        cap = 12 if cc in ICHANCY_CC else 8
        final_countries[cc] = items[:cap]

    total_clean = sum(len(v) for v in final_countries.values())
    if total_clean < MIN_PUBLISH_NODES:
        print(f"[WARN] Too few clean nodes ({total_clean} < {MIN_PUBLISH_NODES}) — skipping publish to protect existing pool.")
        sys.exit(0)

    now_ep = int(time.time())
    while True:
        payload = json.dumps({"updated_at": now_ep, "updated_epoch": now_ep, "countries": final_countries}, ensure_ascii=False, separators=(",", ":"))
        enc_payload = encrypt_v1(payload)
        if len(enc_payload.encode("utf-8")) <= MAX_ENC_BYTES:
            break
        trimmed = False
        for min_keep in (2, 1):
            for cc in list(final_countries.keys()):
                if cc not in PRIORITY_CC and len(final_countries[cc]) > min_keep:
                    final_countries[cc].pop()
                    trimmed = True
            if trimmed:
                break
        if not trimmed:
            for cc in list(final_countries.keys()):
                if cc not in PRIORITY_CC:
                    del final_countries[cc]
                    trimmed = True
                    break
        if not trimmed:
            for cc in list(final_countries.keys()):
                if len(final_countries[cc]) > 1:
                    final_countries[cc].pop()
                    trimmed = True
        if not trimmed and len(final_countries) > 1:
            final_countries.popitem()
            trimmed = True
        if not trimmed:
            raise RuntimeError("Encrypted route_pool exceeds MAX_ENC_BYTES even with 1 country")

    assert decrypt_v1(enc_payload) == payload, "AES-GCM self-check failed"

    meta = {
        "updated_at": int(time.time()),
        "total_countries": len(final_countries),
        "total_nodes": sum(len(v) for v in final_countries.values()),
        "counts": {cc: len(v) for cc, v in sorted(final_countries.items())}
    }
    with open("route_pool.enc", "w", encoding="utf-8") as f:
        f.write(enc_payload)
    with open("meta.json", "w", encoding="utf-8") as f:
        json.dump(meta, f, ensure_ascii=False, indent=2)
    isp_cnt = sum(1 for arr in final_countries.values() for x in arr if x.get("rep_tier") == 0)
    print(f"[✓] Global Zero-CF Pool v11 built: {meta['total_countries']} countries, {meta['total_nodes']} clean nodes (ISP-Clean={isp_cnt}, {len(enc_payload)}B enc).")

if __name__ == "__main__":
    main()
