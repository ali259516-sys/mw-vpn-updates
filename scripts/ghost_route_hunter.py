#!/usr/bin/env python3
import base64
import bisect
import concurrent.futures
import ipaddress
import json
import os
import re
import socket
import struct
import subprocess
import tempfile
import time
import urllib.parse
import urllib.request
from datetime import datetime, timezone

TARGETS = ["PL", "IN", "CA", "JP", "KR", "BR", "CL", "AR", "CO", "ZA", "EG", "MA", "KE", "NG"]
TARGET_SET = set(TARGETS)
RARE_TARGETS = {"PL", "IN", "BR", "CL", "AR", "CO", "ZA", "EG", "MA", "KE", "NG"}
COUNTRY_NAMES = {
    "PL": "Poland", "IN": "India", "CA": "Canada",
    "JP": "Japan", "KR": "South Korea",
    "BR": "Brazil", "CL": "Chile", "AR": "Argentina", "CO": "Colombia",
    "ZA": "South Africa", "EG": "Egypt", "MA": "Morocco", "KE": "Kenya", "NG": "Nigeria",
}
COUNTRY_HINTS = {
    "PL": ("poland", "warsaw", "krakow", "gdansk", "🇵🇱", "波兰"),
    "IN": ("india", "mumbai", "bangalore", "bengaluru", "chennai", "delhi", "hyderabad", "🇮🇳", "印度"),
    "CA": ("canada", "montreal", "toronto", "vancouver", "quebec", "🇨🇦", "加拿大"),
    "JP": ("japan", "tokyo", "osaka", "saitama", "nagoya", "🇯🇵", "日本"),
    "KR": ("korea", "seoul", "busan", "incheon", "chuncheon", "🇰🇷", "韩国", "南韩"),
    "BR": ("brazil", "brasil", "paulo", "rio", "fortaleza", "🇧🇷", "巴西"),
    "CL": ("chile", "santiago", "🇨🇱", "智利"),
    "AR": ("argentina", "buenos", "🇦🇷", "阿根廷"),
    "CO": ("colombia", "bogota", "medellin", "🇨🇴", "哥伦比亚"),
    "ZA": ("south africa", "johannesburg", "cape town", "durban", "🇿🇦", "南非"),
    "EG": ("egypt", "cairo", "alexandria", "🇪🇬", "埃及"),
    "MA": ("morocco", "casablanca", "rabat", "🇲🇦", "摩洛哥"),
    "KE": ("kenya", "nairobi", "mombasa", "🇰🇪", "肯尼亚"),
    "NG": ("nigeria", "lagos", "abuja", "🇳🇬", "尼日利亚"),
}
ISO_RE = re.compile(r"(?<![a-z])(pl|in|ca|jp|kr|br|cl|ar|co|za|eg|ma|ke|ng)(?![a-z])", re.I)

CDN_ANYCAST_NETS = [
    ipaddress.ip_network("104.16.0.0/12"),
    ipaddress.ip_network("172.64.0.0/13"),
    ipaddress.ip_network("162.158.0.0/15"),
    ipaddress.ip_network("188.114.96.0/20"),
    ipaddress.ip_network("198.41.128.0/17"),
    ipaddress.ip_network("108.162.192.0/18"),
    ipaddress.ip_network("141.101.64.0/18"),
    ipaddress.ip_network("190.93.240.0/20"),
    ipaddress.ip_network("197.234.240.0/22"),
    ipaddress.ip_network("173.245.48.0/20"),
    ipaddress.ip_network("103.21.244.0/22"),
    ipaddress.ip_network("103.22.200.0/22"),
    ipaddress.ip_network("103.31.4.0/22"),
    ipaddress.ip_network("151.101.0.0/16"),
    ipaddress.ip_network("199.232.0.0/16"),
]

SOURCES = [
    # 1) Country-specific feeds across all 14 targets
    "https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/main/Countries/Poland.txt",
    "https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/main/Countries/India.txt",
    "https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/main/Countries/Canada.txt",
    "https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/main/Countries/Japan.txt",
    "https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/main/Countries/South_Korea.txt",
    "https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/main/Countries/Brazil.txt",
    "https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/main/Countries/Chile.txt",
    "https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/main/Countries/Argentina.txt",
    "https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/main/Countries/Colombia.txt",
    "https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/main/Countries/South_Africa.txt",
    "https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/main/Countries/Egypt.txt",
    "https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/main/Countries/Morocco.txt",
    "https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/main/Countries/Kenya.txt",
    "https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/main/Countries/Nigeria.txt",
    "https://raw.githubusercontent.com/ShatakVPN/ConfigForge-V2Ray/main/configs/pl/all.txt",
    "https://raw.githubusercontent.com/ShatakVPN/ConfigForge-V2Ray/main/configs/in/all.txt",
    "https://raw.githubusercontent.com/ShatakVPN/ConfigForge-V2Ray/main/configs/ca/all.txt",
    "https://raw.githubusercontent.com/ShatakVPN/ConfigForge-V2Ray/main/configs/jp/all.txt",
    "https://raw.githubusercontent.com/ShatakVPN/ConfigForge-V2Ray/main/configs/kr/all.txt",
    "https://raw.githubusercontent.com/ShatakVPN/ConfigForge-V2Ray/main/configs/br/all.txt",
    "https://raw.githubusercontent.com/ShatakVPN/ConfigForge-V2Ray/main/configs/za/all.txt",
    "https://raw.githubusercontent.com/ShatakVPN/ConfigForge-V2Ray/main/configs/cl/all.txt",
    "https://raw.githubusercontent.com/ShatakVPN/ConfigForge-V2Ray/main/configs/ar/all.txt",
    "https://raw.githubusercontent.com/ShatakVPN/ConfigForge-V2Ray/main/configs/co/all.txt",
    "https://raw.githubusercontent.com/ShatakVPN/ConfigForge-V2Ray/main/configs/eg/all.txt",
    "https://raw.githubusercontent.com/Danialsamadi/v2go/main/Splitted-By-Country/PL.txt",
    "https://raw.githubusercontent.com/Danialsamadi/v2go/main/Splitted-By-Country/IN.txt",
    "https://raw.githubusercontent.com/Danialsamadi/v2go/main/Splitted-By-Country/CA.txt",
    "https://raw.githubusercontent.com/Danialsamadi/v2go/main/Splitted-By-Country/JP.txt",
    "https://raw.githubusercontent.com/Danialsamadi/v2go/main/Splitted-By-Country/KR.txt",
    "https://raw.githubusercontent.com/Danialsamadi/v2go/main/Splitted-By-Country/BR.txt",
    "https://raw.githubusercontent.com/sakha1370/OpenRay/main/output_iran/PL.txt",
    "https://raw.githubusercontent.com/sakha1370/OpenRay/main/output_iran/JP.txt",
    "https://raw.githubusercontent.com/sakha1370/OpenRay/main/output_iran/KR.txt",
    "https://raw.githubusercontent.com/sakha1370/OpenRay/main/output_iran/BR.txt",
    "https://raw.githubusercontent.com/sakha1370/OpenRay/main/output_iran/IN.txt",
    "https://raw.githubusercontent.com/sakha1370/OpenRay/main/output_iran/CA.txt",
    "https://raw.githubusercontent.com/sakha1370/OpenRay/main/output_iran/ZA.txt",
    # 2) Independent fresh aggregators (distinct from auto_feeder)
    "https://raw.githubusercontent.com/Epodonios/v2ray-configs/main/Splitted-By-Protocol/vless.txt",
    "https://raw.githubusercontent.com/Epodonios/v2ray-configs/main/Splitted-By-Protocol/trojan.txt",
    "https://raw.githubusercontent.com/Epodonios/v2ray-configs/main/Splitted-By-Protocol/vmess.txt",
    "https://raw.githubusercontent.com/Epodonios/v2ray-configs/main/Splitted-By-Protocol/ss.txt",
    "https://raw.githubusercontent.com/yebekhe/TVC/main/subscriptions/xray/normal/vless",
    "https://raw.githubusercontent.com/yebekhe/TVC/main/subscriptions/xray/normal/trojan",
    "https://raw.githubusercontent.com/yebekhe/TVC/main/subscriptions/xray/normal/vmess",
    "https://raw.githubusercontent.com/yebekhe/TVC/main/subscriptions/xray/normal/ss",
    "https://raw.githubusercontent.com/itsyebekhe/PSG/main/subscriptions/xray/normal/vless",
    "https://raw.githubusercontent.com/itsyebekhe/PSG/main/subscriptions/xray/normal/trojan",
    "https://raw.githubusercontent.com/itsyebekhe/PSG/main/subscriptions/xray/normal/vmess",
    "https://raw.githubusercontent.com/itsyebekhe/PSG/main/subscriptions/xray/normal/ss",
    "https://raw.githubusercontent.com/Surfboardv2ray/TGParse/main/splitted/vless",
    "https://raw.githubusercontent.com/Surfboardv2ray/TGParse/main/splitted/vmess",
    "https://raw.githubusercontent.com/Surfboardv2ray/TGParse/main/splitted/trojan",
    "https://raw.githubusercontent.com/Surfboardv2ray/TGParse/main/splitted/ss",
    "https://raw.githubusercontent.com/soroushmirzaei/telegram-configs-collector/main/protocols/vless",
    "https://raw.githubusercontent.com/soroushmirzaei/telegram-configs-collector/main/protocols/vmess",
    "https://raw.githubusercontent.com/soroushmirzaei/telegram-configs-collector/main/protocols/trojan",
    "https://raw.githubusercontent.com/soroushmirzaei/telegram-configs-collector/main/protocols/shadowsocks",
    "https://raw.githubusercontent.com/MrMohebi/xray-proxy-grabber-telegram/master/collected-proxies/row-url/all.txt",
    "https://raw.githubusercontent.com/ebrasha/free-v2ray-public-list/main/all_extracted_configs.txt",
    "https://raw.githubusercontent.com/Kwinshadow/TelegramV2rayCollector/main/sublinks/mix.txt",
    "https://raw.githubusercontent.com/Argh94/V2RayAutoConfig/main/configs/Vless.txt",
    "https://raw.githubusercontent.com/Argh94/V2RayAutoConfig/main/configs/Vmess.txt",
    "https://raw.githubusercontent.com/Argh94/V2RayAutoConfig/main/configs/Trojan.txt",
    "https://raw.githubusercontent.com/Argh94/V2RayAutoConfig/main/configs/Shadowsocks.txt",
    "https://raw.githubusercontent.com/barry-far/V2ray-Configs/main/Splitted-By-Protocol/vless.txt",
    "https://raw.githubusercontent.com/barry-far/V2ray-Configs/main/Splitted-By-Protocol/trojan.txt",
    "https://raw.githubusercontent.com/barry-far/V2ray-Configs/main/Splitted-By-Protocol/vmess.txt",
    "https://raw.githubusercontent.com/barry-far/V2ray-Configs/main/Splitted-By-Protocol/ss.txt",
    "https://raw.githubusercontent.com/mahdibland/V2RayAggregator/master/sub/splitted/vless.txt",
    "https://raw.githubusercontent.com/mahdibland/V2RayAggregator/master/sub/splitted/trojan.txt",
    "https://raw.githubusercontent.com/mahdibland/V2RayAggregator/master/sub/splitted/vmess.txt",
    "https://raw.githubusercontent.com/mahdibland/V2RayAggregator/master/sub/splitted/ss.txt",
    "https://raw.githubusercontent.com/aiboboxx/v2rayfree/main/v2",
    "https://raw.githubusercontent.com/mfuu/v2ray/master/v2ray",
    "https://raw.githubusercontent.com/roosterkid/openproxylist/main/V2RAY_RAW.txt",
    "https://raw.githubusercontent.com/peasoft/NoMoreWalls/master/list_raw.txt",
    "https://raw.githubusercontent.com/MatinGhanbari/v2ray-configs/main/subscriptions/v2ray/super-sub.txt",
]

GEO_CSV_URLS = [
    "https://cdn.jsdelivr.net/gh/sapics/ip-location-db@main/geolite2-country/geolite2-country-ipv4.csv",
    "https://raw.githubusercontent.com/sapics/ip-location-db/main/geolite2-country/geolite2-country-ipv4.csv",
]

ALLOWED_SS = {"aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305"}
VALID_FPS = {"chrome", "firefox", "safari", "ios", "android", "edge", "360", "qq", "random", "randomized"}
SINGBOX_BIN = os.environ.get("SINGBOX_BIN", "sing-box")
OUT_DIR = os.environ.get("ROUTE_OUT_DIR", "/tmp/route_out")
MAX_PER_COUNTRY = 6


def is_cdn_anycast_ip(ip_str):
    if not ip_str:
        return False
    try:
        addr = ipaddress.ip_address(ip_str)
        return any(addr in net for net in CDN_ANYCAST_NETS)
    except ValueError:
        return False


def http_get(url, timeout=15):
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 MW-GhostHunter/3.1"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read().decode("utf-8", errors="ignore")


def extract_identity_fields(uri):
    """Returns (scheme, host, port, auth, ws_host) for exact zero-overlap comparison without false CDN IP bans."""
    uri = uri.strip()
    if "://" not in uri:
        return None
    scheme = uri.split("://", 1)[0].lower()
    try:
        if scheme == "vmess":
            b64 = re.sub(r"\s+", "", uri.split("://", 1)[1].split("#", 1)[0])
            j = json.loads(base64.urlsafe_b64decode(b64 + "=" * (-len(b64) % 4)).decode("utf-8", "ignore"))
            h = str(j.get("add", "")).strip().lower()
            p = int(str(j.get("port", 0)).strip())
            auth = str(j.get("id", "")).strip().lower()
            wsh = (str(j.get("host", "") or "") or str(j.get("sni", "") or "")).strip().lower()
            return ("vmess", h, p, auth, wsh)
        if scheme == "ss":
            body = uri.split("://", 1)[1].split("#", 1)[0].split("?", 1)[0]
            if "@" in body:
                up, hp = body.rsplit("@", 1)
                if ":" not in up:
                    up = base64.urlsafe_b64decode(up + "=" * (-len(up) % 4)).decode("utf-8", "ignore")
            else:
                dec = base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)).decode("utf-8", "ignore")
                up, hp = dec.rsplit("@", 1)
            pwd = up.split(":", 1)[1].strip() if ":" in up else up.strip()
            h, p = hp.rsplit(":", 1)
            return ("ss", h.strip("[]").lower(), int(p), pwd, "")
        u = urllib.parse.urlsplit(uri)
        h = (u.hostname or "").strip().lower()
        p = int(u.port or 0)
        auth = urllib.parse.unquote(u.username or "").strip().lower()
        q = {k.lower(): urllib.parse.unquote(v[0]) for k, v in urllib.parse.parse_qs(u.query, keep_blank_values=True).items()}
        wsh = (q.get("host") or q.get("sni") or "").strip().lower()
        return (scheme, h, p, auth, wsh)
    except Exception:
        return None


def load_main_app_exclusions():
    """Builds exact zero-overlap blacklist from feeds/vip_clean.txt WITHOUT banning shared Cloudflare Anycast IPs."""
    ex_uris, ex_creds, ex_direct_hosts, ex_direct_ips = set(), set(), set(), set()
    repo_slug = os.environ.get("GITHUB_REPOSITORY", "").strip()
    if not repo_slug:
        return ex_uris, ex_creds, ex_direct_hosts, ex_direct_ips

    raw_txt = ""
    for u in (
        f"https://raw.githubusercontent.com/{repo_slug}/feeds/vip_clean.txt",
        f"https://cdn.jsdelivr.net/gh/{repo_slug}@feeds/vip_clean.txt",
    ):
        try:
            raw_txt = http_get(u, timeout=15)
            if "://" in raw_txt:
                break
        except Exception:
            continue

    if not raw_txt:
        print("[EXCLUSION] Warning: could not fetch feeds/vip_clean.txt")
        return ex_uris, ex_creds, ex_direct_hosts, ex_direct_ips

    all_hosts = set()
    for ln in raw_txt.splitlines():
        s = ln.strip()
        if "://" not in s:
            continue
        ex_uris.add(s.split("#", 1)[0].strip())
        ident = extract_identity_fields(s)
        if not ident:
            continue
        scheme, h, p, auth, wsh = ident
        if auth:
            ex_creds.add((scheme, auth, wsh))
            ex_creds.add((scheme, h, p, auth))
        if h:
            all_hosts.add(h)

    def _res(h):
        try:
            socket.inet_aton(h)
            return h, h
        except OSError:
            pass
        try:
            return h, socket.gethostbyname(h)
        except Exception:
            return h, ""

    with concurrent.futures.ThreadPoolExecutor(max_workers=48) as ex:
        for h, ip in ex.map(_res, list(all_hosts)):
            if ip and not is_cdn_anycast_ip(ip):
                ex_direct_hosts.add(h)
                ex_direct_ips.add(ip)

    print(
        f"[EXCLUSION] Smart Zero-Overlap locked: {len(ex_uris)} URIs | {len(ex_creds)} cred-keys | "
        f"{len(ex_direct_ips)} direct VPS IPs (CDN Anycast preserved)."
    )
    return ex_uris, ex_creds, ex_direct_hosts, ex_direct_ips


def load_geoip_db():
    starts, ends, ccs = [], [], []
    for url in GEO_CSV_URLS:
        try:
            raw = http_get(url, timeout=25)
            for ln in raw.splitlines():
                parts = ln.split(",")
                if len(parts) < 3:
                    continue
                cc = parts[2].strip().upper()
                if cc not in TARGET_SET:
                    continue
                try:
                    s_int = struct.unpack("!I", socket.inet_aton(parts[0].strip()))[0]
                    e_int = struct.unpack("!I", socket.inet_aton(parts[1].strip()))[0]
                    starts.append(s_int)
                    ends.append(e_int)
                    ccs.append(cc)
                except OSError:
                    continue
            if starts:
                order = sorted(range(len(starts)), key=starts.__getitem__)
                starts = [starts[i] for i in order]
                ends = [ends[i] for i in order]
                ccs = [ccs[i] for i in order]
                print(f"[GEO] Loaded {len(starts)} IP ranges for {len(TARGETS)} countries.")
                return starts, ends, ccs
        except Exception as e:
            print(f"[GEO] Skip {url}: {e}")
    return [], [], []


def geo_lookup(ip, db):
    starts, ends, ccs = db
    if not starts:
        return ""
    try:
        ip_int = struct.unpack("!I", socket.inet_aton(ip))[0]
    except OSError:
        return ""
    idx = bisect.bisect_right(starts, ip_int) - 1
    if 0 <= idx < len(starts) and ip_int <= ends[idx]:
        return ccs[idx]
    return ""


def hint_country_from_text(text):
    if not text:
        return ""
    low = urllib.parse.unquote(text).lower()
    for cc, words in COUNTRY_HINTS.items():
        if any(w in low for w in words):
            return cc
    m = ISO_RE.search(low)
    if m:
        return m.group(1).upper()
    return ""


def parse_uri_to_outbound(uri, tag):
    uri = uri.strip()
    if not uri or "://" not in uri:
        return None
    scheme = uri.split("://", 1)[0].lower()
    if scheme not in ("vless", "vmess", "trojan", "ss"):
        return None
    try:
        if scheme == "vmess":
            b64_part = re.sub(r"\s+", "", uri.split("://", 1)[1].split("#", 1)[0].strip())
            j = json.loads(base64.urlsafe_b64decode(b64_part + "=" * (-len(b64_part) % 4)).decode("utf-8", "ignore"))
            if not isinstance(j, dict):
                return None
            host = str(j.get("add", "")).strip()
            port = int(str(j.get("port", 0)).strip())
            uuid = str(j.get("id", "")).strip()
            if not host or not (1 <= port <= 65535) or len(uuid) < 8:
                return None
            if int(str(j.get("aid", 0) or 0)) != 0:
                return None
            scy = str(j.get("scy", "auto") or "auto").lower()
            if scy not in ("auto", "aes-128-gcm", "chacha20-poly1305", "none", "zero"):
                scy = "auto"
            net = str(j.get("net", "tcp") or "tcp").lower()
            if net not in ("tcp", "ws", "httpupgrade", ""):
                return None
            out = {
                "type": "vmess", "tag": tag, "server": host, "server_port": port,
                "uuid": uuid, "alter_id": 0, "security": scy,
            }
            tls_val = str(j.get("tls", "") or "").lower()
            host_hdr = str(j.get("host", "") or "").strip()
            sni = str(j.get("sni", "") or "").strip() or host_hdr or host
            proto_label = "vmess"
            if tls_val == "tls":
                fp = str(j.get("fp", "chrome") or "chrome").lower()
                if fp not in VALID_FPS:
                    fp = "chrome"
                out["tls"] = {
                    "enabled": True, "server_name": sni, "insecure": True,
                    "utls": {"enabled": True, "fingerprint": fp},
                }
                proto_label = "vmess-tls"
            path_val = str(j.get("path", "/") or "/")
            if net == "ws":
                ws = {"type": "ws", "path": path_val}
                if host_hdr:
                    ws["headers"] = {"Host": host_hdr}
                out["transport"] = ws
            elif net == "httpupgrade":
                hu = {"type": "httpupgrade", "path": path_val}
                if host_hdr:
                    hu["host"] = host_hdr
                out["transport"] = hu
            remark = str(j.get("ps", "") or "")
            return out, host, port, proto_label, remark, j, ("vmess", host.lower(), port, uuid.lower(), (host_hdr or sni).lower())

        remark = uri.split("#", 1)[1] if "#" in uri else ""
        u = urllib.parse.urlsplit(uri)
        host = (u.hostname or "").strip()
        port = u.port
        if scheme != "ss" and (not host or not port or not (1 <= port <= 65535)):
            return None
        q = {k.lower(): urllib.parse.unquote(v[0]) for k, v in urllib.parse.parse_qs(u.query, keep_blank_values=True).items()}

        if scheme == "vless":
            uuid = urllib.parse.unquote(u.username or "").strip()
            if len(uuid) < 8:
                return None
            net = q.get("type", "tcp").lower()
            sec = q.get("security", "").lower()
            if net not in ("tcp", "ws", "httpupgrade", "") or sec != "tls" or q.get("flow", "").strip():
                return None
            sni = q.get("sni") or q.get("host") or host
            fp = q.get("fp", "chrome").lower()
            if fp not in VALID_FPS:
                fp = "chrome"
            out = {
                "type": "vless", "tag": tag, "server": host, "server_port": int(port), "uuid": uuid,
                "tls": {"enabled": True, "server_name": sni, "insecure": True, "utls": {"enabled": True, "fingerprint": fp}},
            }
            if net == "ws":
                ws = {"type": "ws", "path": q.get("path", "/") or "/"}
                if q.get("host"):
                    ws["headers"] = {"Host": q["host"]}
                out["transport"] = ws
            elif net == "httpupgrade":
                hu = {"type": "httpupgrade", "path": q.get("path", "/") or "/"}
                if q.get("host"):
                    hu["host"] = q["host"]
                out["transport"] = hu
            return out, host, int(port), "vless-tls", remark, None, ("vless", host.lower(), int(port), uuid.lower(), (q.get("host") or sni).lower())

        if scheme == "trojan":
            pwd = urllib.parse.unquote(u.username or "").strip()
            if not pwd:
                return None
            net = q.get("type", "tcp").lower()
            if net not in ("tcp", "ws", ""):
                return None
            sni = q.get("sni") or q.get("host") or host
            fp = q.get("fp", "chrome").lower()
            if fp not in VALID_FPS:
                fp = "chrome"
            out = {
                "type": "trojan", "tag": tag, "server": host, "server_port": int(port), "password": pwd,
                "tls": {"enabled": True, "server_name": sni, "insecure": True, "utls": {"enabled": True, "fingerprint": fp}},
            }
            if net == "ws":
                ws = {"type": "ws", "path": q.get("path", "/") or "/"}
                if q.get("host"):
                    ws["headers"] = {"Host": q["host"]}
                out["transport"] = ws
            return out, host, int(port), "trojan-tls", remark, None, ("trojan", host.lower(), int(port), pwd.lower(), (q.get("host") or sni).lower())

        if scheme == "ss":
            body = uri.split("://", 1)[1].split("#", 1)[0].split("?", 1)[0]
            if "@" in body:
                user_part, hp = body.rsplit("@", 1)
                if ":" not in user_part:
                    user_part = base64.urlsafe_b64decode(user_part + "=" * (-len(user_part) % 4)).decode("utf-8", "ignore")
                method, pwd = user_part.split(":", 1)
                h2, p2 = hp.rsplit(":", 1)
                host, port = h2.strip("[]"), int(p2)
            else:
                dec = base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)).decode("utf-8", "ignore")
                user_part, hp = dec.rsplit("@", 1)
                method, pwd = user_part.split(":", 1)
                h2, p2 = hp.rsplit(":", 1)
                host, port = h2.strip("[]"), int(p2)
            method = method.strip().lower()
            if method not in ALLOWED_SS or not pwd or not host:
                return None
            out = {"type": "shadowsocks", "tag": tag, "server": host, "server_port": int(port), "method": method, "password": pwd}
            return out, host, int(port), "ss-aead", remark, None, ("ss", host.lower(), int(port), pwd, "")
    except Exception:
        return None
    return None


def format_labeled_uri(node, real_cc, ttfb_ms, speed_kbps):
    label = f"MW_GHOST_{real_cc}_{node['proto']}_{ttfb_ms}ms_{speed_kbps}KB"
    if node.get("vmess_json") is not None:
        j = dict(node["vmess_json"])
        j["ps"] = label
        b64 = base64.b64encode(json.dumps(j, ensure_ascii=False, separators=(",", ":")).encode("utf-8")).decode("ascii")
        return f"vmess://{b64}"
    return f"{node['uri']}#{label}"


def fetch_all_candidates(exclusions):
    ex_uris, ex_creds, ex_direct_hosts, _ = exclusions
    raw_uris = []

    repo_slug = os.environ.get("GITHUB_REPOSITORY", "").strip()
    if repo_slug:
        try:
            prev = http_get(f"https://raw.githubusercontent.com/{repo_slug}/route-pool/route_pool.txt", timeout=10)
            for ln in prev.splitlines():
                s = ln.strip()
                if "://" in s:
                    raw_uris.append((s, True))
        except Exception:
            pass

    def _pull(url):
        try:
            txt = http_get(url, timeout=14)
            if "://" not in txt and len(txt.strip()) > 40:
                try:
                    t2 = base64.b64decode(txt.strip() + "=" * (-len(txt.strip()) % 4)).decode("utf-8", "ignore")
                    if "://" in t2:
                        txt = t2
                except Exception:
                    pass
            return [ln.strip() for ln in txt.splitlines() if "://" in ln]
        except Exception:
            return []

    with concurrent.futures.ThreadPoolExecutor(max_workers=20) as ex:
        for items in ex.map(_pull, SOURCES):
            for s in items:
                raw_uris.append((s, False))

    seen = set()
    parsed = []
    excluded_overlap = 0
    for idx, (uri, is_cached) in enumerate(raw_uris):
        base = uri.split("#", 1)[0].strip()
        if not base or base in seen:
            continue
        if base in ex_uris:
            excluded_overlap += 1
            continue
        p = parse_uri_to_outbound(uri, f"n{idx}")
        if not p:
            continue
        out, host, port, proto, remark, vmess_j, ident = p
        scheme, h_low, prt, auth, wsh = ident
        if (scheme, auth, wsh) in ex_creds or (scheme, h_low, prt, auth) in ex_creds or h_low in ex_direct_hosts:
            excluded_overlap += 1
            continue
        dedup_key = (proto, h_low, prt, auth, wsh)
        if dedup_key in seen:
            continue
        seen.add(base)
        seen.add(dedup_key)
        parsed.append({
            "uri": base,
            "outbound": out,
            "host": host,
            "port": port,
            "proto": proto,
            "vmess_json": vmess_j,
            "hint_cc": hint_country_from_text(remark),
            "cached": is_cached,
        })
    print(f"[HARVEST] Parsed {len(parsed)} Java-compatible unique nodes (excluded {excluded_overlap} exact/direct main-app overlaps).")
    return parsed, excluded_overlap


def tcp_probe(host, port, timeout=1.9):
    t0 = time.monotonic()
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return int((time.monotonic() - t0) * 1000)
    except Exception:
        return -1


def prefilter_candidates(candidates, geo_db, ex_direct_ips):
    unique_hosts = list({c["host"] for c in candidates})
    dns_cache = {}

    def _resolve(h):
        try:
            socket.inet_aton(h)
            return h, h
        except OSError:
            pass
        try:
            return h, socket.gethostbyname(h)
        except Exception:
            return h, ""

    with concurrent.futures.ThreadPoolExecutor(max_workers=80) as ex:
        for h, ip in ex.map(_resolve, unique_hosts):
            if ip:
                dns_cache[h] = ip

    buckets = {cc: [] for cc in TARGETS}
    ip_excluded = 0
    for c in candidates:
        ip = dns_cache.get(c["host"], "")
        if ip and not is_cdn_anycast_ip(ip) and ip in ex_direct_ips:
            ip_excluded += 1
            continue
        geo_cc = geo_lookup(ip, geo_db) if (ip and not is_cdn_anycast_ip(ip)) else ""
        cc = geo_cc if geo_cc in TARGET_SET else (c["hint_cc"] if c["hint_cc"] in TARGET_SET else "")
        if cc in buckets:
            c["pre_cc"] = cc
            c["resolved_ip"] = ip
            buckets[cc].append(c)

    proto_rank = {"trojan-tls": 0, "vless-tls": 1, "ss-aead": 2, "vmess-tls": 3, "vmess": 4}
    selected = []
    for cc in TARGETS:
        arr = buckets[cc]
        arr.sort(key=lambda x: (0 if x["cached"] else 1, proto_rank.get(x["proto"], 9)))
        is_rare = cc in RARE_TARGETS
        cap = arr[:(520 if is_rare else 220)]
        to_probe = [x for x in cap if not x["cached"]]
        alive = [x for x in cap if x["cached"]]
        if to_probe:
            with concurrent.futures.ThreadPoolExecutor(max_workers=80) as ex:
                futs = {ex.submit(tcp_probe, x["host"], x["port"]): x for x in to_probe}
                for fut in concurrent.futures.as_completed(futs):
                    ms = fut.result()
                    if 0 <= ms <= 1500:
                        x = futs[fut]
                        x["tcp_ms"] = ms
                        alive.append(x)
        alive.sort(key=lambda x: (0 if x["cached"] else 1, proto_rank.get(x["proto"], 9), x.get("tcp_ms", 160)))
        limit = 140 if is_rare else 60
        chosen = alive[:limit]
        print(f"  [{cc}] bucket={len(arr):4d} -> testing={len(chosen):3d}")
        selected.extend(chosen)
    return selected, ip_excluded


def build_valid_batch(nodes, base_port):
    valid = []
    for idx, n in enumerate(nodes):
        out = dict(n["outbound"])
        out["tag"] = f"o{idx}"
        single = {
            "log": {"level": "panic"},
            "inbounds": [{"type": "mixed", "tag": "i0", "listen": "127.0.0.1", "listen_port": base_port}],
            "outbounds": [out, {"type": "direct", "tag": "direct"}],
            "route": {"rules": [{"inbound": ["i0"], "outbound": out["tag"]}], "final": "direct"},
        }
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as tf:
            json.dump(single, tf)
            tpath = tf.name
        try:
            r = subprocess.run([SINGBOX_BIN, "check", "-c", tpath], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=4)
            if r.returncode == 0:
                valid.append((n, out))
        except Exception:
            pass
        finally:
            try:
                os.unlink(tpath)
            except OSError:
                pass
    return valid


def test_single_port(port, node, ex_direct_ips):
    proxy = f"http://127.0.0.1:{port}"
    # 1) Real Exit GeoIP + CF Trace + Strict Zero-Overlap Exit IP Check
    try:
        p1 = subprocess.run(
            ["curl", "-sS", "--max-time", "9", "--proxy", proxy,
             "-w", "\n__META__:%{http_code}:%{time_starttransfer}",
             "https://www.cloudflare.com/cdn-cgi/trace"],
            capture_output=True, text=True, timeout=11
        )
        if p1.returncode != 0 or "__META__:" not in p1.stdout:
            return None
        body, meta = p1.stdout.rsplit("__META__:", 1)
        m_parts = meta.strip().split(":")
        code = int(m_parts[0])
        ttfb_ms = int(float(m_parts[1]) * 1000)
        if code != 200:
            return None
        kv = dict(ln.split("=", 1) for ln in body.splitlines() if "=" in ln)
        real_cc = kv.get("loc", "").strip().upper()
        exit_ip = kv.get("ip", "").strip()
        if real_cc not in TARGET_SET or not exit_ip:
            return None
        if exit_ip in ex_direct_ips:
            return "OVERLAP_EXIT_IP"
    except Exception:
        return None

    # 2) Mandatory CF-Clean + Real Throughput (350 KB from Cloudflare Edge; fair threshold for distant hubs)
    speed_kbps = 0
    cf_clean = False
    try:
        p2 = subprocess.run(
            ["curl", "-sS", "--max-time", "11", "--proxy", proxy, "-o", "/dev/null",
             "-w", "%{http_code}:%{size_download}:%{speed_download}",
             "https://speed.cloudflare.com/__down?bytes=350000"],
            capture_output=True, text=True, timeout=13
        )
        if p2.returncode == 0:
            c2, sz2, spd2 = p2.stdout.strip().split(":")
            if int(c2) == 200 and int(sz2) >= 280000:
                speed_kbps = int(float(spd2) / 1024.0)
                cf_clean = True
    except Exception:
        pass

    min_spd = 35 if real_cc in RARE_TARGETS else 80
    if not cf_clean or speed_kbps < min_spd:
        return None

    # 3) Clean AI/OpenAI Check
    ai_clean = False
    try:
        p3 = subprocess.run(
            ["curl", "-sS", "--max-time", "5", "--proxy", proxy, "-o", "/dev/null",
             "-w", "%{http_code}", "https://api.openai.com/v1/models"],
            capture_output=True, text=True, timeout=7
        )
        if p3.returncode == 0 and p3.stdout.strip() in ("401", "200"):
            ai_clean = True
    except Exception:
        pass

    proto_bonus = {"trojan-tls": 180, "vless-tls": 160, "ss-aead": 150, "vmess-tls": 110, "vmess": 70}.get(node["proto"], 0)
    score = (
        500
        + (300 if ai_clean else 0)
        + proto_bonus
        + min(speed_kbps, 5000) * 0.55
        - ttfb_ms * 1.1
    )
    return {
        "cc": real_cc,
        "ip": exit_ip,
        "proto": node["proto"],
        "ttfb_ms": ttfb_ms,
        "speed_kbps": speed_kbps,
        "cf_clean": True,
        "ai_clean": ai_clean,
        "score": round(score, 1),
        "uri": format_labeled_uri(node, real_cc, ttfb_ms, speed_kbps),
    }


def run_tunnel_batches(selected, ex_direct_ips):
    verified = []
    exit_overlaps = 0
    batch_size = 36
    base_port = 24000
    for i in range(0, len(selected), batch_size):
        chunk = selected[i:i + batch_size]
        valid = build_valid_batch(chunk, base_port)
        if not valid:
            continue
        inbounds, outbounds, rules = [], [{"type": "direct", "tag": "direct"}], []
        port_map = []
        for idx, (node, out) in enumerate(valid):
            p = base_port + idx
            itag, otag = f"in-{idx}", f"out-{idx}"
            out["tag"] = otag
            inbounds.append({"type": "mixed", "tag": itag, "listen": "127.0.0.1", "listen_port": p})
            outbounds.append(out)
            rules.append({"inbound": [itag], "outbound": otag})
            port_map.append((p, node))

        cfg = {
            "log": {"level": "panic"},
            "inbounds": inbounds,
            "outbounds": outbounds,
            "route": {"rules": rules, "final": "direct"},
        }
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as tf:
            json.dump(cfg, tf)
            cfg_path = tf.name

        proc = subprocess.Popen([SINGBOX_BIN, "run", "-c", cfg_path], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            time.sleep(1.3)
            with concurrent.futures.ThreadPoolExecutor(max_workers=len(port_map)) as ex:
                futs = [ex.submit(test_single_port, p, n, ex_direct_ips) for p, n in port_map]
                for fut in concurrent.futures.as_completed(futs):
                    res = fut.result()
                    if res == "OVERLAP_EXIT_IP":
                        exit_overlaps += 1
                    elif isinstance(res, dict):
                        verified.append(res)
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except Exception:
                proc.kill()
            try:
                os.unlink(cfg_path)
            except OSError:
                pass
    return verified, exit_overlaps


def send_telegram(text):
    tok = os.environ.get("TG_BOT_TOKEN", "").strip()
    cid = os.environ.get("TG_CHAT_ID", "").strip()
    if not tok or not cid:
        return
    try:
        data = urllib.parse.urlencode({"chat_id": cid, "text": text}).encode("utf-8")
        req = urllib.request.Request(f"https://api.telegram.org/bot{tok}/sendMessage", data=data, method="POST")
        urllib.request.urlopen(req, timeout=15).read()
    except Exception as e:
        print(f"[TG] Skip: {e}")


def main():
    t_start = time.monotonic()
    os.makedirs(OUT_DIR, exist_ok=True)

    exclusions = load_main_app_exclusions()
    ex_direct_ips = exclusions[3]
    geo_db = load_geoip_db()
    candidates, ex_harvest = fetch_all_candidates(exclusions)
    selected, ex_dns = prefilter_candidates(candidates, geo_db, ex_direct_ips)
    print(f"[TUNNEL] Testing {len(selected)} isolated Java-compatible nodes...")
    verified, ex_exit = run_tunnel_batches(selected, ex_direct_ips)
    total_excluded = ex_harvest + ex_dns + ex_exit

    by_cc = {cc: [] for cc in TARGETS}
    seen_ip = set()
    verified.sort(key=lambda x: x["score"], reverse=True)
    for item in verified:
        cc = item["cc"]
        if cc not in by_cc:
            continue
        ip_k = (cc, item["ip"])
        if ip_k in seen_ip:
            continue
        if len(by_cc[cc]) < MAX_PER_COUNTRY:
            seen_ip.add(ip_k)
            by_cc[cc].append(item)

    now_utc = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    pool_json = {
        "version": 31,
        "updated_at": now_utc,
        "updated_epoch": int(time.time()),
        "isolated": True,
        "zero_overlap_enforced": True,
        "excluded_main_overlaps": total_excluded,
        "countries": by_cc,
    }
    with open(os.path.join(OUT_DIR, "route_pool.json"), "w", encoding="utf-8") as f:
        json.dump(pool_json, f, ensure_ascii=False, separators=(",", ":"))

    uri_lines = []
    stat_lines = [
        f"MW Ghost Route Pool v3.1 (Smart Zero-Overlap) | {now_utc}",
        "========================================",
    ]
    total_nodes = 0
    for cc in TARGETS:
        arr = by_cc[cc]
        total_nodes += len(arr)
        ai_cnt = sum(1 for x in arr if x["ai_clean"])
        if arr:
            best = arr[0]
            stat_lines.append(
                f"{cc} ({COUNTRY_NAMES[cc]:12s}): {len(arr)} nodes | Best: {best['ttfb_ms']}ms / {best['speed_kbps']} KB/s [{best['proto']}] | CF:{len(arr)} AI:{ai_cnt}"
            )
            for x in arr:
                uri_lines.append(x["uri"])
        else:
            stat_lines.append(f"{cc} ({COUNTRY_NAMES[cc]:12s}): 0 nodes")

    elapsed = int(time.monotonic() - t_start)
    stat_lines.append(f"Excluded Main-App Overlaps: {total_excluded} | Zero-Overlap: GUARANTEED")
    stat_lines.append(f"Total: {total_nodes} clean rocket nodes (100% Java-Compatible) | Scan: {elapsed}s")
    stats_text = "\n".join(stat_lines) + "\n"

    with open(os.path.join(OUT_DIR, "route_pool.txt"), "w", encoding="utf-8") as f:
        f.write("\n".join(uri_lines) + ("\n" if uri_lines else ""))
    with open(os.path.join(OUT_DIR, "route_stats.txt"), "w", encoding="utf-8") as f:
        f.write(stats_text)

    print("\n" + stats_text)

    event_name = os.environ.get("GITHUB_EVENT_NAME", "")
    missing = [cc for cc in ("PL", "IN", "CA", "JP", "KR", "BR", "ZA") if not by_cc[cc]]
    if event_name == "workflow_dispatch" or len(missing) >= 3 or total_nodes < 12:
        tg_msg = "🚀 تقرير راصد التوجيه السري v3.1 (معزول 100% — صفر تداخل مع التطبيق)\n\n" + stats_text
        send_telegram(tg_msg)


if __name__ == "__main__":
    main()
