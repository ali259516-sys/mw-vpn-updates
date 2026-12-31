#!/usr/bin/env python3
"""
MW Global Dynamic Feeds Radar v2.13 (All-World, Multi-Source, Standalone & Self-Healing)
- Zero external dependencies (100% Python 3 stdlib -> runs for years without pip breakage)
- Zero repo writes (permissions: contents: read, state persisted via actions/cache)
- 100% Worldwide Coverage: ALL 250 ISO 3166-1 alpha-2 countries & territories (with CF Cloudflare & 2-letter guards)
- Multi-Vector Global Discovery:
    1) GitHub Search API + Seed Multi-Country Repos (main/default_branch auto-heal) + Recursive Tree + README/Gist miner
    2) Telegram Public Channels Web Scraper (t.me/s/<ch>, text + order-agnostic link previews, ASCII-safe URL extraction)
    3) Multi-Platform Trusted Seeds (GitHub/jsDelivr, Gist, GitLab, Codeberg, RadarHub, Web)
- Strict MW VPN Parity: HTTPS-only redirects + Cached IPv4 DNS + Direct IPv4 Probe + 22-node Bayesian Probe + Deadline Read
- Slice-Safe Category-Scoped Jaccard Dedup + Per-Repo Anti-Monopoly + 3-Part UTF-16 Section-Aware Telegram Report
"""

import base64
import concurrent.futures
import datetime
import gzip
import hashlib
import html
import io
import ipaddress
import json
import math
import os
import random
import re
import socket
import ssl
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

socket.setdefaulttimeout(10.0)

# ===================== CONFIGURATION =====================
STATE_FILE = "dyn_feeds_state.json"
TOTAL_BUDGET_SEC = 760.0
DISCOVERY_INTERVAL_SEC = 18000      # 5h threshold (1h margin below 6h cron to prevent jitter skips)
MIN_HEALTHY_BEFORE_DISCOVER = 30
MAX_CANDIDATES_PER_RUN = 195
MAX_FEED_BYTES = 4_500_000          # Mobile-friendly cap (~4.5 MB max per feed)
MAX_PARSE_URIS_PER_FEED = 15000     # Guard CPU/RAM against degenerate giant files
FETCH_TIMEOUT_SEC = 8.0
PROBE_SAMPLE_PER_FEED = 22          # Higher statistical confidence per feed
PROBE_TIMEOUT_SEC = 3.0
PROBE_FEED_DEADLINE_SEC = 20.0
MAX_CONCURRENT_PROBING_FEEDS = 4    # Prevents FIFO queue starvation in shared probe pool
MAX_TRACKED_STATE_URLS = 750
MAX_TRACKED_TG_CHANNELS = 100
QUARANTINE_SEC = 48 * 3600
MAX_DEAD_EVICT = 7

JACCARD_DUP_THRESHOLD = 0.55
CONTAINMENT_DUP_THRESHOLD = 0.72

# Non-country GeoIP pseudo-codes ONLY (no real country is ever excluded)
PSEUDO_NON_COUNTRIES = {"XX", "ZZ", "T1", "A1", "A2", "EU", "AP", "UN", "O1"}

# 2-letter abbreviations that mean proxy/CDN tech rather than country codes in filenames (full country name still matches!)
NON_COUNTRY_2LETTER_FILENAMES = {"CF"}

# Complete ISO 3166-1 alpha-2 world country & territory set (all 249 official + XK Kosovo = 250)
ALL_ISO_COUNTRIES = frozenset((
    "AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ "
    "BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR BS BT BV BW BY BZ "
    "CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ "
    "DE DJ DK DM DO DZ "
    "EC EE EG EH ER ES ET "
    "FI FJ FK FM FO FR "
    "GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY "
    "HK HM HN HR HT HU "
    "ID IE IL IM IN IO IQ IR IS IT "
    "JE JM JO JP "
    "KE KG KH KI KM KN KP KR KW KY KZ "
    "LA LB LC LI LK LR LS LT LU LV LY "
    "MA MC MD ME MF MG MH MK ML MM MN MO MP MQ MR MS MT MU MV MW MX MY MZ "
    "NA NC NE NF NG NI NL NO NP NR NU NZ "
    "OM "
    "PA PE PF PG PH PK PL PM PN PR PS PT PW PY "
    "QA "
    "RE RO RS RU RW "
    "SA SB SC SD SE SG SH SI SJ SK SL SM SN SO SR SS ST SV SX SY SZ "
    "TC TD TF TG TH TJ TK TL TM TN TO TR TT TV TW TZ "
    "UA UG UM US UY UZ "
    "VA VC VE VG VI VN VU "
    "WF WS "
    "XK "
    "YE YT "
    "ZA ZM ZW"
).split())

GENERIC_FILENAMES = {
    "all", "sub", "subs", "config", "configs", "nodes", "node", "mix",
    "proxies", "proxy", "vless", "vmess", "trojan", "reality", "index",
    "list", "raw", "normal", "base64", "v2ray", "xray",
}

SELF_BLACKLIST_SUBSTR = (
    "ali259516-sys/mw-vpn-updates",
    "vip_clean.enc",
    "vip_clean.txt",
    "route_pool.enc",
    "mw-ctrl-mirror",
    "mw-beacon",
)

NON_FEED_DOMAINS = {
    "t.me", "telegram.me", "telegram.dog", "telegram.org", "telesco.pe",
    "telegram-cdn.org", "tg.dev", "telegra.ph", "youtube.com", "youtu.be",
    "twitter.com", "x.com", "instagram.com", "facebook.com", "tiktok.com",
    "discord.gg", "discord.com", "reddit.com", "medium.com", "wikipedia.org",
    "shields.io", "img.shields.io", "badgen.net", "codecov.io",
    "fonts.googleapis.com", "fonts.gstatic.com", "play.google.com",
    "apps.apple.com", "chrome.google.com", "addons.mozilla.org",
    "cloudflare.com", "www.cloudflare.com", "google.com", "www.google.com",
    "bing.com", "apple.com", "microsoft.com", "amazon.com", "paypal.com",
    "buymeacoffee.com", "ko-fi.com", "patreon.com", "opencollective.com",
    "virustotal.com", "ipinfo.io", "speedtest.net", "fast.com",
}

# Resilient multi-country repos whose live git trees are always crawled to discover ALL real country feeds
SEED_REPOS = [
    ("ShatakVPN/ConfigForge-V2Ray", "main"),
    ("Danialsamadi/v2go", "main"),
    ("SoliSpirit/v2ray-configs", "main"),
    ("barry-far/V2ray-Config", "main"),
    ("Epodonios/v2ray-configs", "main"),
    ("MatinGhanbari/v2ray-configs", "main"),
    ("yebekhe/TVC", "main"),
    ("itsyebekhe/PSG", "main"),
]

# Curated resilient multi-platform seed feeds (auto-resurrects pool even if cache is cleared)
SEED_FEEDS = [
    # --- GitHub / jsDelivr Global & Protocol Aggregators ---
    ("https://cdn.jsdelivr.net/gh/barry-far/V2ray-Config@main/All_Configs_Sub.txt", "gh"),
    ("https://cdn.jsdelivr.net/gh/barry-far/V2ray-Config@main/Splitted-By-Protocol/vless.txt", "gh"),
    ("https://cdn.jsdelivr.net/gh/barry-far/V2ray-Config@main/Splitted-By-Protocol/trojan.txt", "gh"),
    ("https://cdn.jsdelivr.net/gh/barry-far/V2ray-Config@main/Splitted-By-Protocol/vmess.txt", "gh"),
    ("https://cdn.jsdelivr.net/gh/barry-far/V2ray-Config@main/Splitted-By-Protocol/ss.txt", "gh"),
    ("https://cdn.jsdelivr.net/gh/Epodonios/v2ray-configs@main/All_Configs_Sub.txt", "gh"),
    ("https://cdn.jsdelivr.net/gh/Epodonios/v2ray-configs@main/Splitted-By-Protocol/vless.txt", "gh"),
    ("https://cdn.jsdelivr.net/gh/Epodonios/v2ray-configs@main/Splitted-By-Protocol/trojan.txt", "gh"),
    ("https://cdn.jsdelivr.net/gh/MatinGhanbari/v2ray-configs@main/subscriptions/v2ray/all_sub.txt", "gh"),
    ("https://cdn.jsdelivr.net/gh/MatinGhanbari/v2ray-configs@main/subscriptions/filtered/subs/vless.txt", "gh"),
    ("https://cdn.jsdelivr.net/gh/MatinGhanbari/v2ray-configs@main/subscriptions/filtered/subs/trojan.txt", "gh"),
    ("https://cdn.jsdelivr.net/gh/SoliSpirit/v2ray-configs@main/all_configs.txt", "gh"),
    ("https://cdn.jsdelivr.net/gh/SoliSpirit/v2ray-configs@main/Protocols/vless.txt", "gh"),
    ("https://cdn.jsdelivr.net/gh/SoliSpirit/v2ray-configs@main/Protocols/trojan.txt", "gh"),
    ("https://cdn.jsdelivr.net/gh/sakha1370/OpenRay@main/output/all_valid_proxies.txt", "gh"),
    ("https://cdn.jsdelivr.net/gh/yebekhe/TVC@main/subscriptions/xray/normal/mix", "gh"),
    ("https://cdn.jsdelivr.net/gh/yebekhe/TVC@main/subscriptions/xray/normal/vless", "gh"),
    ("https://cdn.jsdelivr.net/gh/yebekhe/TVC@main/subscriptions/xray/normal/trojan", "gh"),
    ("https://cdn.jsdelivr.net/gh/yebekhe/TVC@main/subscriptions/xray/normal/reality", "gh"),
    ("https://cdn.jsdelivr.net/gh/itsyebekhe/PSG@main/subscriptions/xray/normal/mix", "gh"),
    ("https://cdn.jsdelivr.net/gh/itsyebekhe/PSG@main/subscriptions/xray/normal/vless", "gh"),
    ("https://cdn.jsdelivr.net/gh/itsyebekhe/PSG@main/subscriptions/xray/normal/reality", "gh"),
    ("https://cdn.jsdelivr.net/gh/mahdibland/V2RayAggregator@master/sub/sub_merge.txt", "gh"),
    ("https://cdn.jsdelivr.net/gh/mahdibland/V2RayAggregator@master/Eternity.txt", "gh"),
    ("https://cdn.jsdelivr.net/gh/peasoft/NoMoreWalls@master/list_raw.txt", "gh"),
    ("https://cdn.jsdelivr.net/gh/aiboboxx/v2rayfree@main/v2", "gh"),
    ("https://cdn.jsdelivr.net/gh/mfuu/v2ray@master/v2ray", "gh"),
    ("https://cdn.jsdelivr.net/gh/LalatinaHub/Mineral@master/result/nodes", "gh"),
    ("https://cdn.jsdelivr.net/gh/Pawdroid/Free-servers@main/sub", "gh"),
    ("https://cdn.jsdelivr.net/gh/roosterkid/openproxylist@main/V2RAY_RAW.txt", "gh"),
    ("https://cdn.jsdelivr.net/gh/F0rc3Run/F0rc3Run@main/Best-Results/proxies.txt", "gh"),
    ("https://cdn.jsdelivr.net/gh/V2RayRoot/V2RayConfig@main/Config/vless.txt", "gh"),
    ("https://cdn.jsdelivr.net/gh/V2RayRoot/V2RayConfig@main/Config/vmess.txt", "gh"),
    ("https://cdn.jsdelivr.net/gh/V2RayRoot/V2RayConfig@main/Config/shadowsocks.txt", "gh"),
    ("https://cdn.jsdelivr.net/gh/Danialsamadi/v2go@main/AllConfigsSub.txt", "gh"),
    ("https://cdn.jsdelivr.net/gh/ShatakVPN/ConfigForge-V2Ray@main/configs/all.txt", "gh"),
    ("https://cdn.jsdelivr.net/gh/ebrasha/free-v2ray-public-list@main/all_extracted_configs.txt", "gh"),
    ("https://cdn.jsdelivr.net/gh/ebrasha/free-v2ray-public-list@main/vless_configs.txt", "gh"),
    ("https://cdn.jsdelivr.net/gh/arshiacomplus/v2rayExtractor@main/mix/sub.html", "gh"),
    ("https://cdn.jsdelivr.net/gh/arshiacomplus/v2rayExtractor@main/vless.html", "gh"),
    ("https://cdn.jsdelivr.net/gh/NiREvil/vless@main/sub/SSTime", "gh"),
    ("https://cdn.jsdelivr.net/gh/hamedcode/port-based-v2ray-configs@main/sub/vless.txt", "gh"),
    ("https://cdn.jsdelivr.net/gh/miladtahanian/V2RayCFGDumper@main/config.txt", "gh"),
    ("https://cdn.jsdelivr.net/gh/sevcator/5ubscrpt10n@main/protocols/vl.txt", "gh"),
    ("https://cdn.jsdelivr.net/gh/sevcator/5ubscrpt10n@main/protocols/tr.txt", "gh"),
    # --- Trusted Non-GitHub / Independent Web / RadarHub Sources ---
    ("https://radarhub.top/by-protocol/vless.txt", "web"),
    ("https://radarhub.top/by-protocol/trojan.txt", "web"),
    ("https://radarhub.top/by-protocol/shadowsocks.txt", "web"),
    ("https://radarhub.top/by-protocol/vmess.txt", "web"),
    ("https://sub.pmsub.me/base64", "web"),
]

# Trusted public Telegram channels sharing verified dynamic subscription links
SEED_TG_CHANNELS = [
    "v2ray_free_conf", "V2rayNGn", "PrivateVPNs", "DirectVPN",
    "v2rayng_org", "Outline_Vpn", "vpn_tehran", "v2ray_saz",
    "freev2raym", "v2ray_alpha", "ConfigsHUB", "v2rayng_vpnrog",
    "v2rayng_fast", "v2ray_outlineir", "v2ray_configs_pool", "v2rayng_config_amin",
    "V2rayCollectorDonate", "v2ray_vmess_vless", "free_v2rayyy", "v2ray_ng_free",
    "v2rayng_v", "v2ray_sub", "v2ray_reality_new", "proxystore11",
    "v2rayng_sub", "v2ray_configs_sub", "vless_config", "Reality_VPN",
    "FreeV2rayM", "V2RayRoot", "ConfigForge", "OpenRay",
]
SEED_TG_SET = frozenset(ch.lower() for ch in SEED_TG_CHANNELS)

# 10 Rotating GitHub Search queries for continuous multi-year global discovery
GH_SEARCH_QUERIES = [
    'vless reality sub OR configs in:name,description,readme',
    'v2ray-configs OR ConfigForge OR Splitted-By-Country in:name,description',
    'xray subscription vless trojan in:name,description,readme',
    'free v2ray subscription all_configs OR sub_merge in:readme,name',
    'shadowsocks vless vmess auto updated in:description,readme',
    'v2rayng configs reality github actions in:description,readme',
    'v2ray collector subscription base64 in:name,description,readme',
    'free proxies vless vmess trojan ss in:description,readme',
    'v2ray splitted by country protocol in:name,description,readme',
    'xray vless ws tls grpc subscription in:readme,description',
]

URI_SCHEME_START_RE = re.compile(r"^(?:vless|vmess|trojan|ss|hy2|hysteria2|tuic)://", re.I)
URI_SCHEME_ANY_RE = re.compile(r"(?:vless|vmess|trojan|ss|hy2|hysteria2|tuic)://", re.I)
URI_LINE_RE = re.compile(r"(?:vless|vmess|trojan|ss|hy2|hysteria2|tuic)://[^\s<>\"'`]+", re.I)
UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-?[0-9a-fA-F]{4}-?[0-9a-fA-F]{4}-?[0-9a-fA-F]{4}-?[0-9a-fA-F]{12}$")
HEX_SID_RE = re.compile(r"^[0-9a-fA-F]{0,16}$")
IPV4_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
HREF_HTTPS_RE = re.compile(r'href=["\'](https://[^"\']+)["\']', re.I)
HTTPS_FEED_RE = re.compile(r"https://[A-Za-z0-9\-._~:/?#@!$&*+,;=%]+", re.I)
TG_MSG_TEXT_RE = re.compile(r'<div[^>]+class="[^"]*tgme_widget_message_text[^"]*"[^>]*>(.*?)</div>', re.S | re.I)
TG_PREVIEW_TAG_RE = re.compile(r'<a\b[^>]*class="[^"]*tgme_widget_message_link_preview[^"]*"[^>]*>', re.I)
TG_CHANNEL_RE = re.compile(r"https?://t\.me/(?:s/)?([A-Za-z][A-Za-z0-9_]{4,31})\b")
SLICE_STEM_RE = re.compile(r"^(?:sub|subs|part|chunk|split|list|config|configs|node|nodes|mix|proxy|proxies|v2ray|all)[_-]?\d+$", re.I)
HTML_TAG_RE = re.compile(r"<[^>]+>")

SS_SUPPORTED_CIPHERS = {
    "aes-128-gcm",
    "aes-256-gcm",
    "chacha20-ietf-poly1305",
    "2022-blake3-aes-128-gcm",
    "2022-blake3-aes-256-gcm",
    "2022-blake3-chacha20-poly1305",
}

# Comprehensive worldwide country name & repo-slug map (sorted longest-first at match time)
COUNTRY_NAME_TO_CC = {
    "united_arab_emirates": "AE", "uae": "AE", "emirates": "AE", "dubai": "AE",
    "saudi_arabia": "SA", "saudi": "SA", "bahrain": "BH", "qatar": "QA", "oman": "OM",
    "kuwait": "KW", "jordan": "JO", "egypt": "EG", "lebanon": "LB", "syria": "SY",
    "syrian_arab_republic": "SY", "iraq": "IQ", "yemen": "YE", "palestine": "PS",
    "israel": "IL", "libya": "LY", "tunisia": "TN", "algeria": "DZ", "morocco": "MA",
    "mauritania": "MR", "sudan": "SD", "south_sudan": "SS", "somalia": "SO",
    "djibouti": "DJ", "comoros": "KM", "turkey": "TR", "turkiye": "TR", "cyprus": "CY",
    "iran": "IR", "afghanistan": "AF", "pakistan": "PK", "india": "IN", "bangladesh": "BD",
    "sri_lanka": "LK", "nepal": "NP", "bhutan": "BT", "maldives": "MV", "myanmar": "MM",
    "burma": "MM", "thailand": "TH", "vietnam": "VN", "viet_nam": "VN", "cambodia": "KH",
    "laos": "LA", "malaysia": "MY", "singapore": "SG", "indonesia": "ID", "philippines": "PH",
    "brunei": "BN", "timor_leste": "TL", "china": "CN", "hong_kong": "HK", "hongkong": "HK",
    "macau": "MO", "macao": "MO", "taiwan": "TW", "japan": "JP", "south_korea": "KR",
    "republic_of_korea": "KR", "korea": "KR", "north_korea": "KP", "mongolia": "MN",
    "kazakhstan": "KZ", "uzbekistan": "UZ", "turkmenistan": "TM", "kyrgyzstan": "KG",
    "tajikistan": "TJ", "russia": "RU", "russian_federation": "RU", "ukraine": "UA",
    "belarus": "BY", "moldova": "MD", "georgia": "GE", "armenia": "AM", "azerbaijan": "AZ",
    "germany": "DE", "netherlands": "NL", "holland": "NL", "united_kingdom": "GB",
    "great_britain": "GB", "britain": "GB", "england": "GB", "uk": "GB", "ireland": "IE",
    "france": "FR", "belgium": "BE", "luxembourg": "LU", "switzerland": "CH",
    "austria": "AT", "liechtenstein": "LI", "monaco": "MC", "andorra": "AD",
    "spain": "ES", "portugal": "PT", "italy": "IT", "san_marino": "SM", "vatican": "VA",
    "malta": "MT", "greece": "GR", "poland": "PL", "czech_republic": "CZ", "czechia": "CZ",
    "czech": "CZ", "slovakia": "SK", "hungary": "HU", "romania": "RO", "bulgaria": "BG",
    "serbia": "RS", "croatia": "HR", "slovenia": "SI", "bosnia_and_herzegovina": "BA",
    "bosnia": "BA", "montenegro": "ME", "north_macedonia": "MK", "macedonia": "MK",
    "albania": "AL", "kosovo": "XK", "denmark": "DK", "sweden": "SE", "norway": "NO",
    "finland": "FI", "iceland": "IS", "estonia": "EE", "latvia": "LV", "lithuania": "LT",
    "faroe_islands": "FO", "gibraltar": "GI", "greenland": "GL",
    "united_states": "US", "usa": "US", "america": "US", "canada": "CA", "mexico": "MX",
    "guatemala": "GT", "belize": "BZ", "honduras": "HN", "el_salvador": "SV",
    "nicaragua": "NI", "costa_rica": "CR", "panama": "PA", "cuba": "CU", "jamaica": "JM",
    "haiti": "HT", "dominican_republic": "DO", "puerto_rico": "PR", "bahamas": "BS",
    "barbados": "BB", "trinidad_and_tobago": "TT", "bermuda": "BM", "cayman_islands": "KY",
    "brazil": "BR", "argentina": "AR", "chile": "CL", "colombia": "CO", "peru": "PE",
    "venezuela": "VE", "ecuador": "EC", "bolivia": "BO", "paraguay": "PY", "uruguay": "UY",
    "guyana": "GY", "suriname": "SR",
    "australia": "AU", "new_zealand": "NZ", "fiji": "FJ", "papua_new_guinea": "PG",
    "guam": "GU", "samoa": "WS", "tonga": "TO", "vanuatu": "VU", "solomon_islands": "SB",
    "south_africa": "ZA", "nigeria": "NG", "kenya": "KE", "ethiopia": "ET", "ghana": "GH",
    "tanzania": "TZ", "uganda": "UG", "rwanda": "RW", "burundi": "BI", "angola": "AO",
    "mozambique": "MZ", "zimbabwe": "ZW", "zambia": "ZM", "botswana": "BW", "namibia": "NA",
    "malawi": "MW", "madagascar": "MG", "mauritius": "MU", "seychelles": "SC",
    "senegal": "SN", "cameroon": "CM", "ivory_coast": "CI", "cote_divoire": "CI",
    "mali": "ML", "niger": "NE", "chad": "TD", "burkina_faso": "BF", "benin": "BJ",
    "togo": "TG", "guinea": "GN", "sierra_leone": "SL", "liberia": "LR", "gambia": "GM",
    "cape_verde": "CV", "gabon": "GA", "congo": "CG", "dr_congo": "CD",
    "democratic_republic_of_the_congo": "CD", "central_african_republic": "CF",
    "equatorial_guinea": "GQ", "eritrea": "ER", "lesotho": "LS", "eswatini": "SZ",
    "swaziland": "SZ", "reunion": "RE",
}
_COUNTRY_NAMES_SORTED = sorted(COUNTRY_NAME_TO_CC.items(), key=lambda kv: -len(kv[0]))

ORIGIN_BADGE = {"gh": "🐙", "tg": "✈️", "gl": "🦊", "web": "🌐"}

RUN_START_MONO = time.monotonic()
_IPV4_CACHE_LOCK = threading.Lock()
_IPV4_HOST_CACHE = {}
_PROBE_GATE = threading.Semaphore(MAX_CONCURRENT_PROBING_FEEDS)

_TLS_PROBE_CTX = ssl.create_default_context()
_TLS_PROBE_CTX.check_hostname = False
_TLS_PROBE_CTX.verify_mode = ssl.CERT_NONE
try:
    _TLS_PROBE_CTX.minimum_version = ssl.TLSVersion.TLSv1_2
except Exception:
    pass


def cc_to_flag(cc: str) -> str:
    """Programmatically generates the exact flag emoji for ANY of the 250 ISO countries."""
    if cc and len(cc) == 2 and cc.isalpha():
        u = cc.upper()
        if u in ALL_ISO_COUNTRIES:
            return chr(0x1F1E6 + ord(u[0]) - 65) + chr(0x1F1E6 + ord(u[1]) - 65)
    return "🌐"


def format_size(num_bytes: int) -> str:
    b = max(0, int(num_bytes or 0))
    if b < 1024:
        return f"{b}B"
    if b < 1024 * 1024:
        return f"{int(round(b / 1024.0))}KB"
    return f"{b / (1024.0 * 1024.0):.1f}MB"


def tg_visible_len(html_text: str) -> int:
    """Computes Telegram's actual post-parse UTF-16 character length (ignoring HTML markup)."""
    plain = html.unescape(HTML_TAG_RE.sub("", html_text or ""))
    return len(plain.encode("utf-16-le")) // 2


def elapsed_sec() -> float:
    return time.monotonic() - RUN_START_MONO


def budget_remaining() -> float:
    return max(0.0, TOTAL_BUDGET_SEC - elapsed_sec())


# ===================== STATE & AUTO-HEAL ENGINE =====================
def load_state(path: str = STATE_FILE) -> dict:
    try:
        if os.path.isfile(path):
            with open(path, "r", encoding="utf-8") as f:
                d = json.load(f)
            if isinstance(d, dict):
                raw_feeds = d.get("feeds")
                merged_feeds = {}
                if isinstance(raw_feeds, dict):
                    for k, v in raw_feeds.items():
                        if not isinstance(v, dict):
                            continue
                        nk = normalize_feed_url(k)
                        if nk not in merged_feeds or int(v.get("last_ok", 0)) > int(merged_feeds[nk].get("last_ok", 0)):
                            merged_feeds[nk] = v
                d["feeds"] = merged_feeds
                d.setdefault("repos", {})
                d.setdefault("tg_channels", {})
                d.setdefault("last_discovery", 0)
                d.setdefault("run_count", 0)
                d.setdefault("consec_empty_runs", 0)
                return d
    except Exception:
        pass
    return {
        "feeds": {},
        "repos": {},
        "tg_channels": {},
        "last_discovery": 0,
        "run_count": 0,
        "consec_empty_runs": 0,
    }


def save_state(state: dict, path: str = STATE_FILE):
    try:
        feeds = state.get("feeds", {})
        if len(feeds) > MAX_TRACKED_STATE_URLS:
            unscanned = [
                (k, v) for k, v in feeds.items()
                if int(v.get("last_checked", 0)) == 0 and int(v.get("dead_streak", 0)) == 0
            ]
            unscanned.sort(key=lambda kv: -int(kv[1].get("first_seen", 0)))
            kept_unscanned = unscanned[:150]
            kept_keys = {k for k, _ in kept_unscanned}
            rest = [(k, v) for k, v in feeds.items() if k not in kept_keys]
            rest.sort(
                key=lambda kv: (
                    kv[1].get("dead_streak", 0) >= 4,
                    -float(kv[1].get("ewma_score", 0.0)),
                    -int(kv[1].get("last_ok", 0)),
                )
            )
            rem_cap = max(0, MAX_TRACKED_STATE_URLS - len(kept_unscanned))
            state["feeds"] = dict(kept_unscanned + rest[:rem_cap])

        repos = state.get("repos", {})
        if len(repos) > 200:
            r_ord = sorted(repos.items(), key=lambda kv: -int(kv[1].get("last_seen", 0)))
            state["repos"] = dict(r_ord[:200])

        tgs = state.get("tg_channels", {})
        if len(tgs) > MAX_TRACKED_TG_CHANNELS:
            t_ord = sorted(
                tgs.items(),
                key=lambda kv: (
                    kv[0] not in SEED_TG_SET and kv[1].get("dead_streak", 0) >= 3,
                    kv[0] not in SEED_TG_SET and int(kv[1].get("last_ok", 0)) > 0 and int(kv[1].get("yield_hits", 0)) == 0,
                    -int(kv[1].get("yield_hits", 0)),
                    -int(kv[1].get("last_ok", 0)),
                ),
            )
            state["tg_channels"] = dict(t_ord[:MAX_TRACKED_TG_CHANNELS])

        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(state, f, ensure_ascii=False, separators=(",", ":"))
        os.replace(tmp, path)
    except Exception:
        pass


# ===================== URL NORMALIZATION & PRECISE COUNTRY INFERENCE =====================
def normalize_feed_url(url: str) -> str:
    """
    Canonicalizes scheme/host and GitHub/jsDelivr/Gist/GitLab/Codeberg links.
    Lowercases case-insensitive owner/repo segments while preserving case-sensitive branch/fpath.
    """
    u = html.unescape((url or "").strip()).rstrip(".,);:`\"'!?")
    if not u.lower().startswith("https://"):
        return u
    if "#" in u:
        u = u.split("#", 1)[0]

    try:
        sp = urllib.parse.urlsplit(u)
        if not sp.hostname:
            return u
        netloc = sp.hostname.lower() + (f":{sp.port}" if sp.port and sp.port != 443 else "")
        u = urllib.parse.urlunsplit(("https", netloc, sp.path, sp.query, ""))
    except Exception:
        pass

    m = re.match(r"^https://raw\.githubusercontent\.com/([^/]+)/([^/]+)/(?:refs/heads/)?([^/]+)/(.+?)(?:\?.*)?$", u)
    if m:
        owner, repo, branch, fpath = m.groups()
        return f"https://cdn.jsdelivr.net/gh/{owner.lower()}/{repo.lower()}@{branch}/{fpath}"

    m2 = re.match(r"^https://github\.com/([^/]+)/([^/]+)/(?:raw|blob)/(?:refs/heads/)?([^/]+)/(.+?)(?:\?.*)?$", u)
    if m2:
        owner, repo, branch, fpath = m2.groups()
        return f"https://cdn.jsdelivr.net/gh/{owner.lower()}/{repo.lower()}@{branch}/{fpath}"

    m3 = re.match(r"^https://(?:cdn|fastly|gcore|testingcf)\.jsdelivr\.net/gh/([^/]+)/([^/@]+)(?:@([^/]+))?/(.+?)(?:\?.*)?$", u)
    if m3:
        owner, repo, branch, fpath = m3.groups()
        b_seg = f"@{branch}" if branch else ""
        return f"https://cdn.jsdelivr.net/gh/{owner.lower()}/{repo.lower()}{b_seg}/{fpath}"

    m_gist = re.match(r"^https://gist\.github\.com/([^/]+)/([0-9a-fA-F]{16,40})(/raw(?:/[^?#]+)?)?(?:\?.*)?$", u)
    if m_gist:
        g_user, g_id, raw_tail = m_gist.groups()
        return f"https://gist.githubusercontent.com/{g_user.lower()}/{g_id.lower()}{raw_tail or '/raw'}"

    m_gl = re.match(r"^https://gitlab\.com/(.+?)/-/blob/([^/]+)/(.+?)(?:\?.*)?$", u)
    if m_gl:
        proj, branch, fpath = m_gl.groups()
        return f"https://gitlab.com/{proj.lower()}/-/raw/{branch}/{fpath}"

    m_cb = re.match(r"^https://codeberg\.org/([^/]+)/([^/]+)/src/branch/([^/]+)/(.+?)(?:\?.*)?$", u)
    if m_cb:
        owner, repo, branch, fpath = m_cb.groups()
        return f"https://codeberg.org/{owner.lower()}/{repo.lower()}/raw/branch/{branch}/{fpath}"

    return u


def extract_repo_source_key(url: str) -> str:
    """Identifies the parent repo/host/gist-author key to enforce cross-source diversity."""
    low = (url or "").lower()
    m = re.match(r"^https://(?:cdn|fastly)\.jsdelivr\.net/gh/([^/]+/[^/@]+)", low)
    if m:
        return m.group(1)
    m2 = re.match(r"^https://raw\.githubusercontent\.com/([^/]+/[^/]+)", low)
    if m2:
        return m2.group(1)
    m_g = re.match(r"^https://gist\.githubusercontent\.com/([^/]+)", low)
    if m_g:
        return "gist:" + m_g.group(1)
    m3 = re.match(r"^https://gitlab\.com/([^/]+/[^/]+)", low)
    if m3:
        return "gl:" + m3.group(1)
    m4 = re.match(r"^https://codeberg\.org/([^/]+/[^/]+)", low)
    if m4:
        return "cb:" + m4.group(1)
    return (urllib.parse.urlsplit(low).hostname or low)


def detect_url_origin(url: str, fallback: str = "web") -> str:
    low = (url or "").lower()
    if "jsdelivr.net/gh/" in low or "githubusercontent.com/" in low or "github.io/" in low:
        return "gh" if fallback != "tg" else "tg"
    if "gitlab.com/" in low or "codeberg.org/" in low or "bitbucket.org/" in low:
        return "gl" if fallback != "tg" else "tg"
    return fallback


def is_blacklisted_url(url: str) -> bool:
    u = (url or "").strip()
    low = u.lower()
    if not low.startswith("https://"):
        return True
    if "…" in u or "..." in u or len(low) > 280 or any(ord(c) > 127 or c in (" ", "\n", "\r", "\t", "<", ">", '"', "'") for c in u):
        return True
    for bad in SELF_BLACKLIST_SUBSTR:
        if bad in low:
            return True

    try:
        parsed = urllib.parse.urlsplit(low)
    except Exception:
        return True
    host = (parsed.hostname or "").lower()
    path = parsed.path or ""
    if not host or "." not in host:
        return True
    if host in NON_FEED_DOMAINS or any(host.endswith("." + d) for d in NON_FEED_DOMAINS):
        return True
    if host in ("github.com", "gist.github.com"):
        return True
    if host.endswith("jsdelivr.net") and "/npm/" in path:
        return True
    if not path or path == "/":
        return True

    for ext in (".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".apk", ".zip", ".gz",
                ".tar", ".exe", ".dmg", ".deb", ".pdf", ".md", ".py", ".js", ".ts", ".java",
                ".cpp", ".c", ".go", ".rs", ".yml", ".yaml", ".sh", ".css", ".ico", ".woff",
                ".woff2", ".mp4", ".mp3", ".mkv", ".json.gz", ".mmdb", ".dat"):
        if path.endswith(ext):
            return True
    return False


def jsdelivr_fallback_urls(url: str) -> list:
    m = re.match(r"^https://cdn\.jsdelivr\.net/gh/([^/]+)/([^/@]+)(?:@([^/]+))?/(.+)$", url)
    if not m:
        return []
    owner, repo, branch, fpath = m.groups()
    if branch:
        return [
            f"https://fastly.jsdelivr.net/gh/{owner}/{repo}@{branch}/{fpath}",
            f"https://raw.githubusercontent.com/{owner}/{repo}/{branch}/{fpath}",
        ]
    return [f"https://fastly.jsdelivr.net/gh/{owner}/{repo}/{fpath}"]


def strip_repo_prefix(url: str) -> str:
    """Strips repo/branch prefixes for jsDelivr (with or without @branch), GitHub raw, GitLab, and Codeberg."""
    sp = urllib.parse.urlsplit(url or "")
    host = (sp.hostname or "").lower()
    p = urllib.parse.unquote(sp.path or "")
    if host.endswith("jsdelivr.net"):
        m = re.match(r"^/gh/[^/]+/[^/@]+(?:@[^/]+)?/(.+)$", p)
        if m:
            return m.group(1)
    elif host == "raw.githubusercontent.com":
        m = re.match(r"^/[^/]+/[^/]+/(?:refs/heads/)?[^/]+/(.+)$", p)
        if m:
            return m.group(1)
    elif host == "gitlab.com":
        m = re.match(r"^/.+?/-/raw/[^/]+/(.+)$", p)
        if m:
            return m.group(1)
    elif host == "codeberg.org":
        m = re.match(r"^/[^/]+/[^/]+/raw/branch/[^/]+/(.+)$", p)
        if m:
            return m.group(1)
    return p.lstrip("/")


def is_numbered_slice_url(url: str) -> bool:
    """Detects numbered chunk/slice files (e.g. Sub1.txt, part2.txt) so full aggregators rank above slices."""
    rel = strip_repo_prefix(url)
    fname = rel.rsplit("/", 1)[-1] if rel else ""
    stem = re.sub(r"\.(?:txt|sub|conf|list|html)$", "", fname, flags=re.I)
    return bool(SLICE_STEM_RE.match(stem))


def infer_country_from_url(url: str):
    """
    Accurately detects ANY of the 250 world ISO countries ONLY from the file stem
    or immediate parent directory (never false-matching CF=Cloudflare, lowercase sub/tr.txt,
    'by_country', or repo owner names).
    """
    rel = strip_repo_prefix(url)
    low_rel = rel.lower().replace("-", "_")

    if any(k in low_rel for k in ("protocol", "by_protocol", "splitted_by_protocol", "protocols/")):
        return None

    parts = [seg for seg in rel.split("/") if seg]
    if not parts:
        return None

    fname = parts[-1]
    stem = re.sub(r"\.(?:txt|sub|conf|list|html)$", "", fname, flags=re.I)
    low_stem = stem.lower().replace("-", "_").replace(" ", "_")
    parent = parts[-2] if len(parts) >= 2 else ""
    low_parent = parent.lower().replace("-", "_").replace(" ", "_")
    in_country_dir = any(k in low_rel for k in ("country", "countries", "location", "geo/", "region", "configs/"))
    strict_country_dir = any(k in low_rel for k in ("country", "countries", "location", "geo", "region"))

    for name, cc in _COUNTRY_NAMES_SORTED:
        if low_stem == name or re.search(r"(?:^|_)" + re.escape(name) + r"(?:$|_)", low_stem):
            return cc

    def valid_2letter_cc(code: str) -> bool:
        if code not in ALL_ISO_COUNTRIES or code in PSEUDO_NON_COUNTRIES:
            return False
        if code in NON_COUNTRY_2LETTER_FILENAMES:
            return False
        if code in ("SS", "WS") and not strict_country_dir:
            return False
        return True

    # Bare 2-letter stems must be in a country directory OR explicitly uppercase (prevents sub/tr.txt, tg.txt, my.txt)
    if len(stem) == 2 and stem.isalpha():
        if in_country_dir or stem.isupper():
            up = stem.upper()
            if valid_2letter_cc(up):
                return up

    if in_country_dir and "_" in low_stem:
        toks = [t for t in low_stem.split("_") if t]
        if len(toks) == 2:
            if len(toks[0]) == 2 and toks[1] in GENERIC_FILENAMES:
                up = toks[0].upper()
                if valid_2letter_cc(up):
                    return up
            elif len(toks[1]) == 2 and toks[0] in GENERIC_FILENAMES:
                up = toks[1].upper()
                if valid_2letter_cc(up):
                    return up

    if low_stem in GENERIC_FILENAMES and parent:
        if len(parent) == 2 and parent.isalpha() and in_country_dir:
            up = parent.upper()
            if valid_2letter_cc(up):
                return up
        for name, cc in _COUNTRY_NAMES_SORTED:
            if low_parent == name:
                return cc

    return None


# MW_DYN_RADAR_V216_CLEAN60: Pure Reality/VLESS gate + censored-country parity with mw_feeds_inbox.py
EXCLUDED_COUNTRY_FEED_CCS = frozenset({"IL", "CN", "IR", "RU", "BY", "KP", "CU", "SY"})
EXCLUDED_COUNTRY_NAMES = frozenset({"israel", "china", "iran", "russia", "belarus", "north_korea", "north-korea", "northkorea", "cuba", "syria"})
_COUNTRY_DIR_HINTS_V216 = frozenset({"country", "countries", "region", "regions", "location", "locations", "configs", "geo", "splitted-by-country", "by-country"})
_STRICT_BY_DIR_HINTS_V216 = frozenset({"country", "countries", "region", "regions", "location", "locations", "configs", "geo", "splitted-by-country", "by-country"})
_EXCLUDED_IL_PATH_RE_V216 = re.compile(
    r"(?:^|[/._-])israel(?:$|[/._-])|/il(?:$|/|\.(?:txt|yaml|yml|json|sub|list|base64|b64|conf)|[_-](?:vless|vmess|trojan|ss|all|sub|nodes|configs))",
    re.I,
)
_EXCLUDED_NK_RE_V216 = re.compile(r'(?:^|[^a-z])north[^a-z]?korea(?:$|[^a-z])', re.I)


def _is_excluded_country_feed(cc: str, url: str) -> bool:
    c = (cc or "").strip().upper()
    if c in EXCLUDED_COUNTRY_FEED_CCS:
        return True
    u = (url or "").strip()
    if not u:
        return False
    try:
        sp = urllib.parse.urlsplit(u)
        host = (sp.hostname or '').lower()
        full_path = urllib.parse.unquote(sp.path or '')
    except Exception:
        host = ''
        full_path = u.split("?", 1)[0].split("#", 1)[0]
    if _EXCLUDED_IL_PATH_RE_V216.search(full_path):
        return True
    low = full_path.lower()
    if host.endswith(".jsdelivr.net"):
        m_js = re.match(r"^/gh/[^/]+/[^/]+/(.*)$", low)
        subpath = m_js.group(1) if m_js else low.lstrip("/")
    elif host == "raw.githubusercontent.com":
        m_raw = re.match(r"^/[^/]+/[^/]+/(?:refs/heads/[^/]+/|[^/]+/)(.*)$", low)
        subpath = m_raw.group(1) if m_raw else low.lstrip("/")
    elif host == "gitlab.com":
        m_gl = re.match(r"^/[^/]+/[^/]+/-/raw/[^/]+/(.*)$", low)
        subpath = m_gl.group(1) if m_gl else low.lstrip("/")
    elif host == "codeberg.org":
        m_cb = re.match(r"^/[^/]+/[^/]+/raw/(?:branch|tag|commit)/[^/]+/(.*)$", low)
        subpath = m_cb.group(1) if m_cb else low.lstrip("/")
    else:
        subpath = low.lstrip("/")
    segs = [seg for seg in subpath.split("/") if seg]
    if not segs:
        return False
    fname = segs[-1]
    stem = fname.rsplit(".", 1)[0] if "." in fname else fname
    parent = segs[-2] if len(segs) >= 2 else ''
    for seg in segs:
        s_stem = seg.rsplit(".", 1)[0] if "." in seg else seg
        if s_stem in EXCLUDED_COUNTRY_NAMES or _EXCLUDED_NK_RE_V216.search(s_stem):
            return True
        for tok in re.split(r"[^a-z]+", s_stem):
            if tok in EXCLUDED_COUNTRY_NAMES:
                return True
    excl_low = {x.lower() for x in EXCLUDED_COUNTRY_FEED_CCS}
    if stem in excl_low:
        return True
    in_cc_ctx = (parent in _COUNTRY_DIR_HINTS_V216) or any(h in subpath for h in ('country', 'location', 'region', 'geo'))
    if in_cc_ctx:
        m_suf = re.search(r"(?:^|[_-])([a-z]{2})$", stem)
        if m_suf and m_suf.group(1) in excl_low:
            if m_suf.group(1) != "by" or parent in _STRICT_BY_DIR_HINTS_V216:
                return True
        m_pre = re.match(r"^([a-z]{2})[_-]", stem)
        if m_pre and m_pre.group(1) in excl_low:
            if m_pre.group(1) != "by" or parent in _STRICT_BY_DIR_HINTS_V216:
                return True
    for idx_s, seg in enumerate(segs[:-1]):
        if seg in excl_low:
            if seg != "by":
                return True
            prev_seg = segs[idx_s - 1] if idx_s > 0 else ''
            if prev_seg in _STRICT_BY_DIR_HINTS_V216:
                return True
    return False


def infer_feed_category(url: str, proto_counts: dict, country_hint: str) -> str:
    low = url.lower()
    total = max(1, sum(proto_counts.values()))
    reality_cnt = proto_counts.get("reality", 0)
    reality_ratio = reality_cnt / total
    vless_ratio = (proto_counts.get("vless", 0) + reality_cnt) / total
    if country_hint and country_hint in ALL_ISO_COUNTRIES:
        return "country"
    if (vless_ratio >= 0.75 and (reality_ratio >= 0.25 or "vless" in low or "reality" in low or reality_cnt >= 5)) or reality_ratio >= 0.60:
        return "reality_vless"
    return "global"


# ===================== HTTP + HTTPS-ONLY REDIRECT + DEADLINE CHUNKED READ =====================
def has_ipv4_record(url: str) -> bool:
    try:
        host = (urllib.parse.urlsplit(url).hostname or "").lower()
        if not host:
            return False
        if IPV4_RE.match(host):
            return True
        with _IPV4_CACHE_LOCK:
            if host in _IPV4_HOST_CACHE:
                return _IPV4_HOST_CACHE[host]
        ok = bool(socket.getaddrinfo(host, 443, socket.AF_INET, socket.SOCK_STREAM))
        with _IPV4_CACHE_LOCK:
            _IPV4_HOST_CACHE[host] = ok
        return ok
    except Exception:
        return False


def http_get_bytes(url: str, timeout: float = FETCH_TIMEOUT_SEC, headers: dict = None, max_bytes: int = MAX_FEED_BYTES):
    req_headers = {
        "User-Agent": "Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 Chrome/128.0 Mobile Safari/537.36",
        "Accept": "*/*",
        "Accept-Encoding": "gzip",
    }
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, headers=req_headers)
    t0 = time.monotonic()
    read_deadline = t0 + max(10.0, timeout * 2.5)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            code = getattr(resp, "status", 200)
            if code != 200:
                return None, 0, code
            final_url = (resp.geturl() or url).lower()
            if not final_url.startswith("https://"):
                return None, int((time.monotonic() - t0) * 1000), 403
            buf = bytearray()
            while True:
                if time.monotonic() > read_deadline:
                    return None, int((time.monotonic() - t0) * 1000), 408
                chunk = resp.read(65536)
                if not chunk:
                    break
                buf.extend(chunk)
                if len(buf) > max_bytes:
                    return None, int((time.monotonic() - t0) * 1000), 413
            raw = bytes(buf)
            ms = int((time.monotonic() - t0) * 1000)
            enc = (resp.headers.get("Content-Encoding") or "").lower()
            if "gzip" in enc or (len(raw) >= 2 and raw[0] == 0x1F and raw[1] == 0x8B):
                try:
                    with gzip.GzipFile(fileobj=io.BytesIO(raw)) as gz:
                        raw = gz.read(max_bytes + 1)
                except Exception:
                    return None, ms, 422
                if len(raw) > max_bytes:
                    return None, ms, 413
            return raw, ms, 200
    except urllib.error.HTTPError as e:
        return None, int((time.monotonic() - t0) * 1000), e.code
    except Exception:
        return None, int((time.monotonic() - t0) * 1000), 0


def gh_api_json(url: str, gh_token: str, timeout: float = 10.0):
    headers = {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "MW-Dynamic-Feeds-Radar/2.13",
    }
    if gh_token:
        headers["Authorization"] = f"Bearer {gh_token}"
    data, _, code = http_get_bytes(url, timeout=timeout, headers=headers, max_bytes=3_000_000)
    if code != 200 or not data:
        return None
    try:
        return json.loads(data.decode("utf-8", errors="ignore"))
    except Exception:
        return None


def looks_like_subscription_url(url: str) -> bool:
    if is_blacklisted_url(url):
        return False
    low = url.lower()
    if any(bad in low for bad in ("clash", "sing-box", "singbox", "hysteria", "hy2", "tuic",
                                  "warp", "wireguard", "nekobox", "mihomo", "shadowrocket",
                                  "quantumult", "surge", "loon", "release", "/issues/", "/pull/")):
        return False
    if any(h in low for h in ("jsdelivr.net/gh/", "githubusercontent.com/", "gist.githubusercontent.com/",
                              "gitlab.com/", "codeberg.org/", "bitbucket.org/", "radarhub.top/")):
        return True
    if any(k in low for k in ("/sub", "sub.", "v2ray", "vless", "trojan", "vmess", "reality",
                              "config", "proxies", "proxy", "nodes", "all.txt", "mix", "base64",
                              ".workers.dev/", ".pages.dev/")):
        return True
    return False


# ===================== VECTOR 1: GITHUB ALL-WORLD DISCOVERY =====================
def discover_github_feeds(state: dict, gh_token: str) -> tuple:
    discovered = {}
    repo_hits = 0
    if budget_remaining() < 260:
        return discovered, 0

    since_dt = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=5)).strftime("%Y-%m-%d")
    run_idx = int(state.get("run_count", 0))
    queries = [GH_SEARCH_QUERIES[(run_idx * 3 + i) % len(GH_SEARCH_QUERIES)] for i in range(3)]

    candidate_repos = []
    seen_repos = set()

    for full_name, branch in SEED_REPOS:
        seen_repos.add(full_name.lower())
        candidate_repos.append((full_name, branch))

    for idx_q, q in enumerate(queries):
        if budget_remaining() < 240:
            break
        if idx_q > 0:
            time.sleep(0.6)
        full_q = f"{q} pushed:>={since_dt} stars:>=5"
        api_url = (
            "https://api.github.com/search/repositories?q="
            + urllib.parse.quote(full_q)
            + "&sort=updated&order=desc&per_page=18"
        )
        res = gh_api_json(api_url, gh_token, timeout=10.0)
        if not res or not isinstance(res.get("items"), list):
            continue
        for item in res["items"]:
            full_name = (item.get("full_name") or "").strip()
            if not full_name or full_name.lower() in seen_repos:
                continue
            if "ali259516-sys/mw-vpn-updates" in full_name.lower():
                continue
            if item.get("archived") or item.get("disabled"):
                continue
            if int(item.get("size") or 0) > 600_000:
                continue
            seen_repos.add(full_name.lower())
            branch = (item.get("default_branch") or "main").strip()
            candidate_repos.append((full_name, branch))

    candidate_repos = candidate_repos[:24]
    now_ts = int(time.time())

    def crawl_repo(repo_tuple):
        full_name, branch = repo_tuple
        local_urls = {}
        if budget_remaining() < 210:
            return full_name, local_urls
        eff_branch = branch
        tree_url = f"https://api.github.com/repos/{full_name}/git/trees/{urllib.parse.quote(eff_branch)}?recursive=1"
        tree = gh_api_json(tree_url, gh_token, timeout=9.0)
        if (not tree or not isinstance(tree.get("tree"), list)) and eff_branch != "HEAD":
            repo_meta = gh_api_json(f"https://api.github.com/repos/{full_name}", gh_token, timeout=7.0)
            if isinstance(repo_meta, dict) and repo_meta.get("default_branch"):
                eff_branch = str(repo_meta["default_branch"]).strip()
                tree_url = f"https://api.github.com/repos/{full_name}/git/trees/{urllib.parse.quote(eff_branch)}?recursive=1"
                tree = gh_api_json(tree_url, gh_token, timeout=9.0)
        if not tree or not isinstance(tree.get("tree"), list):
            return full_name, local_urls

        owner, repo = full_name.split("/", 1)
        general_picks = []
        country_picks = []
        readme_path = None
        for entry in tree["tree"]:
            if entry.get("type") != "blob":
                continue
            fpath = entry.get("path") or ""
            fsize = int(entry.get("size") or 0)
            low = fpath.lower()
            base = os.path.basename(low)
            if readme_path is None and base == "readme.md" and "/" not in fpath:
                readme_path = fpath
                continue
            if fsize < 180 or fsize > MAX_FEED_BYTES:
                continue
            if any(bad in low for bad in ("clash", "sing-box", "singbox", "hysteria", "hy2", "tuic",
                                          "warp", "wireguard", "nekobox", "shadowrocket", "loon",
                                          "quantumult", "surge", "mihomo", "meta")):
                continue
            if not (low.endswith(".txt") or low.endswith(".sub") or "." not in base):
                continue

            encoded_fpath = urllib.parse.quote(fpath, safe="/@._-~+")
            cdn_url = normalize_feed_url(f"https://cdn.jsdelivr.net/gh/{owner}/{repo}@{eff_branch}/{encoded_fpath}")
            if is_blacklisted_url(cdn_url):
                continue

            cc = infer_country_from_url(cdn_url)
            if cc and cc in ALL_ISO_COUNTRIES:
                country_picks.append((cc, cdn_url))
                continue

            prio = 0
            if any(k in base for k in ("all_configs", "allconfigssub", "all_sub", "sub_merge", "all_valid", "all.txt", "proxies.txt", "list_raw", "mix")):
                prio = 10
            elif any(k in base for k in ("reality", "vless", "trojan", "vmess", "shadowsocks", "ss.txt")):
                prio = 8
            elif base in ("sub", "sub.txt", "v2", "v2ray", "nodes", "nodes.txt", "configs.txt"):
                prio = 6
            if prio > 0:
                general_picks.append((prio, cdn_url))

        general_picks.sort(key=lambda x: -x[0])
        for _, u in general_picks[:6]:
            local_urls[u] = "gh"

        if country_picks:
            rng = random.Random(f"{full_name}:{run_idx}")
            rng.shuffle(country_picks)
            seen_cc = set()
            for cc, u in country_picks:
                if cc in seen_cc:
                    continue
                seen_cc.add(cc)
                local_urls[u] = "gh"
                if len(seen_cc) >= 16:
                    break

        if readme_path:
            enc_rm = urllib.parse.quote(readme_path, safe="/@._-~+")
            readme_url = f"https://cdn.jsdelivr.net/gh/{owner.lower()}/{repo.lower()}@{eff_branch}/{enc_rm}"
            rdata, _, rcode = http_get_bytes(readme_url, timeout=5.0, max_bytes=200_000)
            if rcode == 200 and rdata:
                rtxt = rdata.decode("utf-8", errors="ignore")
                added_ext = 0
                for m in HTTPS_FEED_RE.findall(rtxt):
                    cand = normalize_feed_url(m)
                    if looks_like_subscription_url(cand) and cand not in local_urls:
                        local_urls[cand] = detect_url_origin(cand, "web")
                        added_ext += 1
                        if added_ext >= 8:
                            break
        return full_name, local_urls

    ex = concurrent.futures.ThreadPoolExecutor(max_workers=8)
    try:
        futs = [ex.submit(crawl_repo, r) for r in candidate_repos]
        wait_cap = max(10.0, min(95.0, budget_remaining() - 200.0))
        try:
            for fut in concurrent.futures.as_completed(futs, timeout=wait_cap):
                if budget_remaining() < 200:
                    break
                try:
                    rname, urls = fut.result()
                    if urls:
                        repo_hits += 1
                        state["repos"][rname.lower()] = {"last_seen": now_ts, "feeds": len(urls)}
                        discovered.update(urls)
                except Exception:
                    pass
        except concurrent.futures.TimeoutError:
            pass
    finally:
        ex.shutdown(wait=False, cancel_futures=True)

    return discovered, repo_hits


# ===================== VECTOR 2: TELEGRAM PUBLIC CHANNELS HUNTER =====================
def discover_telegram_feeds(state: dict) -> tuple:
    discovered = {}
    new_tg_count = 0
    if budget_remaining() < 200:
        return discovered, 0

    now_ts = int(time.time())
    tg_state = state.setdefault("tg_channels", {})
    for ch in SEED_TG_CHANNELS:
        key = ch.lower()
        if key not in tg_state:
            tg_state[key] = {
                "handle": ch, "yield_hits": 1, "zero_yield_runs": 0,
                "dead_streak": 0, "cooldown_until": 0, "last_ok": 0,
            }

    eligible_ch = []
    for key, meta in list(tg_state.items()):
        if int(meta.get("cooldown_until", 0)) > now_ts:
            continue
        prio = int(meta.get("yield_hits", 0)) * 3 + (10 if int(meta.get("last_ok", 0)) == 0 else 0)
        eligible_ch.append((prio, key, meta.get("handle", key)))

    eligible_ch.sort(key=lambda x: -x[0])
    to_scrape = eligible_ch[:24]

    def scrape_channel(ch_tuple):
        _, key, handle = ch_tuple
        if budget_remaining() < 180:
            return key, False, {}, set()
        url = f"https://t.me/s/{urllib.parse.quote(handle)}"
        data, _, code = http_get_bytes(url, timeout=7.0, max_bytes=900_000)
        if code != 200 or not data:
            return key, False, {}, set()
        body = data.decode("utf-8", errors="ignore")
        if "tgme_widget_message" not in body:
            return key, False, {}, set()

        msg_blocks = TG_MSG_TEXT_RE.findall(body)
        msg_scope = "\n".join(msg_blocks) if msg_blocks else body
        preview_hrefs = []
        for tag in TG_PREVIEW_TAG_RE.findall(body):
            preview_hrefs.extend(HREF_HTTPS_RE.findall(tag))

        found_urls = {}
        raw_candidates = preview_hrefs + HREF_HTTPS_RE.findall(msg_scope) + HTTPS_FEED_RE.findall(msg_scope)
        for raw_u in raw_candidates:
            cand = normalize_feed_url(raw_u)
            if looks_like_subscription_url(cand) and cand not in found_urls:
                found_urls[cand] = "tg"
                if len(found_urls) >= 12:
                    break

        found_chs = set()
        for m in TG_CHANNEL_RE.findall(msg_scope):
            low_m = m.lower()
            if low_m != key and not low_m.endswith("bot") and low_m not in ("share", "proxy", "addstickers", "iv", "s"):
                found_chs.add(m)
                if len(found_chs) >= 8:
                    break
        return key, True, found_urls, found_chs

    ex = concurrent.futures.ThreadPoolExecutor(max_workers=8)
    try:
        futs = [ex.submit(scrape_channel, c) for c in to_scrape]
        wait_cap = max(10.0, min(60.0, budget_remaining() - 170.0))
        try:
            for fut in concurrent.futures.as_completed(futs, timeout=wait_cap):
                if budget_remaining() < 170:
                    break
                try:
                    key, ok, urls, chs = fut.result()
                    meta = tg_state.get(key)
                    if not meta:
                        continue
                    if ok:
                        meta["dead_streak"] = 0
                        meta["cooldown_until"] = 0
                        meta["last_ok"] = now_ts
                        if urls:
                            meta["yield_hits"] = min(100, int(meta.get("yield_hits", 0)) + len(urls))
                            meta["zero_yield_runs"] = 0
                            discovered.update(urls)
                        else:
                            zy = int(meta.get("zero_yield_runs", 0)) + 1
                            meta["zero_yield_runs"] = zy
                            if zy >= 6 and int(meta.get("yield_hits", 0)) == 0 and key not in SEED_TG_SET:
                                tg_state.pop(key, None)
                        for new_h in chs:
                            nk = new_h.lower()
                            if nk not in tg_state and len(tg_state) < (MAX_TRACKED_TG_CHANNELS + 30):
                                tg_state[nk] = {
                                    "handle": new_h,
                                    "yield_hits": 0,
                                    "zero_yield_runs": 0,
                                    "dead_streak": 0,
                                    "cooldown_until": 0,
                                    "last_ok": 0,
                                }
                                new_tg_count += 1
                    else:
                        ds = int(meta.get("dead_streak", 0)) + 1
                        meta["dead_streak"] = ds
                        if ds >= 5 and key not in SEED_TG_SET:
                            tg_state.pop(key, None)
                        elif ds >= 3:
                            meta["cooldown_until"] = now_ts + QUARANTINE_SEC
                except Exception:
                    pass
        except concurrent.futures.TimeoutError:
            pass
    finally:
        ex.shutdown(wait=False, cancel_futures=True)

    return discovered, new_tg_count


# ===================== MW-ENGINE COMPATIBLE PARSER =====================
def decode_b64_flex(s: str) -> bytes:
    s = (s or "").strip().replace(" ", "+").replace("-", "+").replace("_", "/")
    pad = (-len(s)) % 4
    if pad:
        s += "=" * pad
    try:
        return base64.b64decode(s, validate=False)
    except Exception:
        return b""


def is_valid_public_host(host: str, port: int) -> bool:
    if not host or port < 1 or port > 65535:
        return False
    h = host.strip().lower()
    if h.startswith("[") or ":" in h or " " in h or len(h) < 3 or len(h) > 253:
        return False
    if h in ("localhost", "127.0.0.1", "0.0.0.0"):
        return False
    if IPV4_RE.match(h):
        try:
            return bool(ipaddress.IPv4Address(h).is_global)
        except Exception:
            return False
    return "." in h


def extract_flag_cc(text: str):
    """Extracts ANY of the 250 ISO world country flags without excluding any country."""
    if not text:
        return None
    i = 0
    n = len(text)
    while i < n - 1:
        c1, c2 = ord(text[i]), ord(text[i + 1])
        if 0x1F1E6 <= c1 <= 0x1F1FF and 0x1F1E6 <= c2 <= 0x1F1FF:
            cc = chr(ord("A") + (c1 - 0x1F1E6)) + chr(ord("A") + (c2 - 0x1F1E6))
            if cc in ALL_ISO_COUNTRIES and cc not in PSEUDO_NON_COUNTRIES:
                return cc
            i += 2
            continue
        i += 1
    return None


def parse_uri_query(query: str) -> dict:
    """Preserves literal '+' inside Base64 query parameters (e.g. Reality pbk)."""
    out = {}
    for pair in (query or "").split("&"):
        if not pair or "=" not in pair:
            continue
        k, v = pair.split("=", 1)
        k = urllib.parse.unquote(k).strip().lower()
        if k and k not in out:
            out[k] = urllib.parse.unquote(v).strip()
    return out


def parse_mw_compatible_uri(uri: str):
    """Mirrors EncryptedTransportAdapter.parseEncryptedLine() strictly."""
    u = html.unescape(uri.strip())
    low = u.lower()
    if low.startswith("hy2://") or low.startswith("hysteria2://") or low.startswith("tuic://"):
        return None

    remark = ""
    if "#" in u:
        u_main, rem_raw = u.split("#", 1)
        try:
            remark = urllib.parse.unquote(rem_raw)
        except Exception:
            remark = rem_raw
    else:
        u_main = u
    flag_cc = extract_flag_cc(remark)

    # --- VLESS ---
    if low.startswith("vless://"):
        body = u_main[8:]
        query = ""
        if "?" in body:
            body, query = body.split("?", 1)
        if "@" not in body:
            return None
        uuid, hostport = body.rsplit("@", 1)
        if not UUID_RE.match(uuid.strip()):
            return None
        hostport = hostport.strip().split("/", 1)[0]
        if hostport.startswith("[") or ":" not in hostport:
            return None
        host, port_s = hostport.rsplit(":", 1)
        try:
            port = int(port_s.strip())
        except Exception:
            return None
        if not is_valid_public_host(host, port):
            return None
        params = parse_uri_query(query)
        enc = params.get("encryption", "none").lower()
        if enc and enc != "none":
            return None
        sec = params.get("security", "").lower()
        ntype = params.get("type", "tcp").lower()
        if ntype == "raw":
            ntype = "tcp"
        flow = params.get("flow", "").lower()

        if sec == "reality":
            if ntype not in ("", "tcp", "grpc"):
                return None
            pbk = params.get("pbk", "").replace(" ", "+")
            sid = params.get("sid", "")
            if len(decode_b64_flex(pbk)) != 32:
                return None
            if not HEX_SID_RE.match(sid) or (len(sid) % 2 != 0):
                return None
            sni = params.get("sni", "")
            if not sni or IPV4_RE.match(sni):
                return None
            if ntype == "grpc":
                if params.get("mode", "").lower() == "multi":
                    return None
                if flow and flow != "none":
                    return None
            else:
                if flow and flow not in ("xtls-rprx-vision", "xtls-rprx-vision-udp443"):
                    return None
            return {
                "proto": "reality",
                "host": host,
                "port": port,
                "sni": sni,
                "needs_tls": True,
                "backend_key": f"{host.lower()}:{port}",
                "flag_cc": flag_cc,
            }

        if sec != "tls":
            return None
        if ntype not in ("ws", "httpupgrade", "grpc", "tcp"):
            return None
        if ntype == "grpc" and params.get("mode", "").lower() == "multi":
            return None
        sni = params.get("sni") or params.get("host") or host
        return {
            "proto": "vless",
            "host": host,
            "port": port,
            "sni": sni,
            "needs_tls": True,
            "backend_key": f"{host.lower()}:{port}",
            "flag_cc": flag_cc,
        }

    # --- TROJAN ---
    if low.startswith("trojan://"):
        body = u_main[9:]
        query = ""
        if "?" in body:
            body, query = body.split("?", 1)
        if "@" not in body:
            return None
        pwd, hostport = body.rsplit("@", 1)
        if not pwd.strip():
            return None
        hostport = hostport.strip().split("/", 1)[0]
        if hostport.startswith("[") or ":" not in hostport:
            return None
        host, port_s = hostport.rsplit(":", 1)
        try:
            port = int(port_s.strip())
        except Exception:
            return None
        if not is_valid_public_host(host, port):
            return None
        params = parse_uri_query(query)
        sec = params.get("security", "tls").lower()
        if sec and sec != "tls":
            return None
        ntype = params.get("type", "tcp").lower()
        if ntype == "raw":
            ntype = "tcp"
        if ntype not in ("tcp", "ws", "httpupgrade", "grpc"):
            return None
        if ntype == "grpc" and params.get("mode", "").lower() == "multi":
            return None
        sni = params.get("sni") or params.get("host") or host
        return {
            "proto": "trojan",
            "host": host,
            "port": port,
            "sni": sni,
            "needs_tls": True,
            "backend_key": f"{host.lower()}:{port}",
            "flag_cc": flag_cc,
        }

    # --- VMESS ---
    if low.startswith("vmess://"):
        b64 = u_main[8:].strip()
        if len(b64) < 16 or len(b64) > 4096:
            return None
        raw = decode_b64_flex(b64)
        if len(raw) < 16:
            return None
        try:
            obj = json.loads(raw.decode("utf-8", errors="ignore"))
        except Exception:
            return None
        if not isinstance(obj, dict):
            return None
        aid = obj.get("aid")
        if aid is not None and str(aid).strip() not in ("", "null", "0"):
            return None
        host = str(obj.get("add", "")).strip()
        try:
            port = int(float(str(obj.get("port", "")).strip()))
        except Exception:
            return None
        uuid = str(obj.get("id", "")).strip()
        if not UUID_RE.match(uuid) or not is_valid_public_host(host, port):
            return None
        tls = str(obj.get("tls", "")).strip().lower()
        use_tls = (tls == "tls")
        if not use_tls and tls not in ("", "none"):
            return None
        net = str(obj.get("net", "tcp")).strip().lower()
        if net == "raw":
            net = "tcp"
        if net in ("ws", "httpupgrade", "grpc"):
            if not use_tls:
                return None
            if net == "grpc" and str(obj.get("type", "")).strip().lower() == "multi":
                return None
        elif net != "tcp":
            return None
        sni = str(obj.get("sni") or "").strip() or str(obj.get("host") or "").strip() or host
        ps_cc = extract_flag_cc(str(obj.get("ps", "")))
        return {
            "proto": "vmess",
            "host": host,
            "port": port,
            "sni": sni,
            "needs_tls": use_tls,
            "backend_key": f"{host.lower()}:{port}",
            "flag_cc": flag_cc or ps_cc,
        }

    # --- SHADOWSOCKS ---
    if low.startswith("ss://"):
        body = u_main[5:].strip()
        query = ""
        if "?" in body:
            body, query = body.split("?", 1)
        if query and "plugin=" in query.lower():
            return None
        if "@" in body:
            userinfo, hostport = body.rsplit("@", 1)
            unq = urllib.parse.unquote(userinfo)
            if ":" in unq:
                dec = unq
            else:
                dec = decode_b64_flex(unq).decode("utf-8", errors="ignore")
            if ":" not in dec:
                return None
            method, pwd = dec.split(":", 1)
        else:
            dec = decode_b64_flex(urllib.parse.unquote(body)).decode("utf-8", errors="ignore")
            if "@" not in dec or ":" not in dec:
                return None
            userinfo, hostport = dec.rsplit("@", 1)
            if ":" not in userinfo:
                return None
            method, pwd = userinfo.split(":", 1)
        method = method.strip().lower()
        if method not in SS_SUPPORTED_CIPHERS or not pwd.strip():
            return None
        hostport = hostport.strip().split("/", 1)[0]
        if hostport.startswith("[") or ":" not in hostport:
            return None
        host, port_s = hostport.rsplit(":", 1)
        try:
            port = int(port_s.strip())
        except Exception:
            return None
        if not is_valid_public_host(host, port):
            return None
        return {
            "proto": "ss",
            "host": host,
            "port": port,
            "sni": "",
            "needs_tls": False,
            "backend_key": f"{host.lower()}:{port}",
            "flag_cc": flag_cc,
        }

    return None


def extract_subscription_lines(raw_bytes: bytes) -> list:
    """
    Decodes plain or Base64 subscriptions (including those with leading #profile headers)
    while preserving full #remarks containing spaces and safely stripping trailing columns when no # is present.
    """
    txt = raw_bytes.decode("utf-8", errors="ignore").lstrip("\ufeff").strip()
    if not txt:
        return []
    head_low = txt[:512].lower()
    if any(tag in head_low for tag in ("<!doctype html", "<html", "<head>", "<body", "<script")):
        return []
    non_comment_lines = [ln.strip() for ln in txt.splitlines() if ln.strip() and not ln.lstrip().startswith("#")]
    if not non_comment_lines:
        return []
    body = "\n".join(non_comment_lines)
    if "://" not in body[:2048]:
        compact = re.sub(r"\s+", "", body)
        if len(compact) >= 32 and re.match(r"^[A-Za-z0-9+/=_-]+$", compact[:256]):
            dec = decode_b64_flex(compact)
            if dec:
                dec_txt = dec.decode("utf-8", errors="ignore")
                if "://" in dec_txt:
                    body = dec_txt

    out = []
    for raw_ln in body.splitlines():
        if len(out) >= MAX_PARSE_URIS_PER_FEED:
            break
        ln = raw_ln.strip()
        if not ln or ln.startswith("#"):
            continue
        if URI_SCHEME_START_RE.match(ln) and len(URI_SCHEME_ANY_RE.findall(ln)) == 1:
            if "#" in ln:
                head, tail = ln.split("#", 1)
                head_tok = head.split()[0] if head.strip() else ""
                if head_tok:
                    out.append(head_tok + "#" + tail)
                    continue
            else:
                out.append(ln.split()[0])
                continue
        out.extend(URI_LINE_RE.findall(ln))
    return out[:MAX_PARSE_URIS_PER_FEED]


# ===================== LIVE IPV4 TCP + TLS PROBER =====================
def probe_single_node(node: dict) -> int:
    if budget_remaining() < 25.0:
        return -1
    host = node["host"]
    port = node["port"]
    t0 = time.monotonic()
    sock = None
    ssl_sock = None
    try:
        if IPV4_RE.match(host):
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(PROBE_TIMEOUT_SEC)
            sock.connect((host, port))
        else:
            infos = socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_STREAM)
            if not infos:
                return -1
            af, socktype, proto, _, sa = infos[0]
            sock = socket.socket(af, socktype, proto)
            sock.settimeout(PROBE_TIMEOUT_SEC)
            sock.connect(sa)
        tcp_ms = max(1, int((time.monotonic() - t0) * 1000))
        if node["needs_tls"]:
            sni = node["sni"] or host
            srv_name = None if IPV4_RE.match(sni) else sni
            ssl_sock = _TLS_PROBE_CTX.wrap_socket(sock, server_hostname=srv_name)
            ssl_sock.do_handshake()
        return tcp_ms
    except Exception:
        return -1
    finally:
        if ssl_sock is not None:
            try:
                ssl_sock.close()
            except Exception:
                pass
        elif sock is not None:
            try:
                sock.close()
            except Exception:
                pass


# ===================== FEED AUDITOR & BAYESIAN SCORER =====================
# MW_PHASE3_EMA72_SURVIVAL_V217: Time-Decayed 72h EMA Survival Scoring (36h Half-Life)
EMA72_HALF_LIFE_SEC = 36.0 * 3600.0


def _ema_safe_float(val, default: float = 0.0) -> float:
    if isinstance(val, bool) or val is None:
        return default
    try:
        f = float(val)
        return f if (f == f and abs(f) != float("inf")) else default
    except Exception:
        return default


def _compute_ema72_survival(prev_meta: dict | None, cur_score: float, is_ok: bool, now_ts: float) -> tuple:
    """Return (ema72_score, ema72_uptime, ema72_survival) with real time-decay over a 72h horizon."""
    pm = prev_meta if isinstance(prev_meta, dict) else {}
    sc_now = max(1.0, min(100.0, _ema_safe_float(cur_score, 50.0)))
    prev_ts = _ema_safe_float(pm.get('ema72_ts') or pm.get('last_checked') or pm.get('last_ok'), 0.0)
    prev_sc = _ema_safe_float(pm.get('ema72_score') or pm.get('ewma_score'), 0.0)
    has_prev_up = ('ema72_uptime' in pm) and (not isinstance(pm.get('ema72_uptime'), bool))
    if has_prev_up:
        prev_up = max(0.0, min(1.0, _ema_safe_float(pm.get('ema72_uptime'), 0.55)))
    else:
        p_strk = max(0, int(_ema_safe_float(pm.get('streak'), 0.0)))
        p_dead = max(0, int(_ema_safe_float(pm.get('dead_streak'), 0.0)))
        if p_strk > 0:
            prev_up = min(0.92, 0.58 + p_strk * 0.07)
        elif p_dead > 0:
            prev_up = max(0.15, 0.55 - p_dead * 0.12)
        else:
            prev_up = 0.55 if is_ok else 0.35
    if prev_sc <= 0.0:
        prev_sc = sc_now if is_ok else 40.0
    if prev_ts > 0.0 and prev_ts <= (float(now_ts) + 3600.0):
        dt = max(0.0, float(now_ts) - prev_ts)
        decay = max(0.15, min(0.94, 0.5 ** (dt / EMA72_HALF_LIFE_SEC)))
    else:
        decay = 0.65
    alpha = 1.0 - decay
    if is_ok:
        new_sc = prev_sc * decay + sc_now * alpha
        new_up = prev_up * decay + 1.0 * alpha
    else:
        new_sc = prev_sc * decay + (prev_sc * 0.45) * alpha
        new_up = prev_up * decay
    new_sc = round(max(1.0, min(100.0, new_sc)), 1)
    new_up = round(max(0.0, min(1.0, new_up)), 4)
    survival = round(max(1.0, min(100.0, new_sc * (0.65 + 0.35 * new_up))), 1)
    return new_sc, new_up, survival


# MW_FIELD_TELEMETRY_RADAR_V4: Closed-Loop Beacon Field Telemetry (Bayesian + AI-Corridor Fair + IPv6 Safe)
BEACON_FIELD_TEL_URL = os.environ.get("MW_BEACON_TELEMETRY_URL", "https://mw-beacon.syria148421.workers.dev/v1/telemetry/summary").strip()
BEACON_FIELD_TEL_MAX_AGE_SEC = 72 * 3600


def _load_beacon_field_telemetry() -> dict:
    empty = {"cc": {}, "hosts": {}, "samples": 0}
    if not BEACON_FIELD_TEL_URL:
        return empty
    try:
        import urllib.request as _ureq
        req = _ureq.Request(
            BEACON_FIELD_TEL_URL,
            headers={"User-Agent": "MW-DynFeedsRadar/2.17", "Accept": "application/json", "Cache-Control": "no-cache"},
        )
        with _ureq.urlopen(req, timeout=6) as resp:
            obj = json.loads(resp.read(512_000).decode("utf-8", errors="ignore"))
        if isinstance(obj, dict) and obj.get("ok"):
            cc_map = obj.get("cc") if isinstance(obj.get("cc"), dict) else {}
            h_map = obj.get("hosts") if isinstance(obj.get("hosts"), dict) else {}
            try:
                tot = max(0, int(float(obj.get("samples") or 0)))
            except Exception:
                tot = len(cc_map) + len(h_map)
            return {"cc": cc_map, "hosts": h_map, "samples": tot}
    except Exception:
        pass
    return empty


def _extract_host_from_compat_node(node: dict) -> str:
    if not isinstance(node, dict):
        return ""
    for k in ("host", "server", "addr", "ip"):
        val = str(node.get(k) or "").strip().lower().strip("[]").rstrip(".")
        if val:
            return val
    bk = node.get("backend_key")
    if isinstance(bk, (tuple, list)) and bk:
        return str(bk[0] or "").strip().lower().strip("[]").rstrip(".")
    bks = str(bk or "").strip().lower()
    if not bks:
        return ""
    if "|" in bks:
        parts = [p.strip() for p in bks.split("|") if p.strip()]
        for p in parts:
            if p.startswith(("vless", "vmess", "trojan", "ss", "hy")):
                continue
            if ":" in p or "." in p:
                bks = p
                break
    if bks.startswith("[") and "]" in bks:
        return bks[1:bks.index("]")].strip().rstrip(".")
    if bks.count(":") == 1:
        return bks.rsplit(":", 1)[0].strip().rstrip(".")
    return bks.rstrip(".")


def _score_field_rec(rec: dict, now_sec: int) -> float | None:
    if not isinstance(rec, dict):
        return None
    try:
        import math as _m
        rts = int(rec.get("ts") or 0)
        if rts > 10_000_000_000:
            rts //= 1000
        if rts > 0 and now_sec > 0 and (now_sec - rts) > BEACON_FIELD_TEL_MAX_AGE_SEC:
            return None
        cnt = int(rec.get("n") or 0)
        if cnt < 3:
            return None
        ok_r = float(rec.get("ok", -1.0))
        avg_rtt = float(rec.get("rtt") or 0.0)
        if not (_m.isfinite(ok_r) and _m.isfinite(avg_rtt)):
            return None
    except Exception:
        return None
    if ok_r < 0.0 or ok_r > 1.0:
        return None
    if ok_r >= 0.78 and 0.0 < avg_rtt <= 220.0:
        return 3.6
    if ok_r >= 0.75 and (avg_rtt <= 420.0 or avg_rtt == 0.0):
        return 2.2
    if ok_r >= 0.65 and (avg_rtt <= 350.0 or avg_rtt == 0.0):
        return 1.5
    if ok_r < 0.30 and cnt >= 5:
        return -3.8
    if ok_r < 0.45 and cnt >= 5:
        return -1.8
    if ok_r < 0.65 and avg_rtt >= 550.0 and cnt >= 5:
        return -1.2
    return 0.0


def _compute_field_telemetry_bonus(compat_nodes: list, countries: set, country_hint: str | None, field_telemetry: dict | None, now_sec: int | None = None) -> float:
    if not isinstance(field_telemetry, dict) or int(field_telemetry.get("samples") or 0) <= 0:
        return 0.0
    import hashlib as _hl, time as _tm
    cur_s = int(now_sec) if now_sec is not None else int(_tm.time())
    h_map = field_telemetry.get("hosts") if isinstance(field_telemetry.get("hosts"), dict) else {}
    cc_map = field_telemetry.get("cc") if isinstance(field_telemetry.get("cc"), dict) else {}
    host_deltas = []
    if h_map and compat_nodes:
        seen_h = set()
        n_nodes = len(compat_nodes)
        step = (n_nodes + 799) // 800 if n_nodes > 800 else 1
        for nd in compat_nodes[::step][:800]:
            h = _extract_host_from_compat_node(nd)
            if not h or h in seen_h:
                continue
            seen_h.add(h)
            hh = _hl.sha256(h.encode("utf-8", errors="ignore")).hexdigest()[:12]
            rec = h_map.get(hh)
            if rec is not None:
                d = _score_field_rec(rec, cur_s)
                if d is not None:
                    host_deltas.append(d)
    cc_deltas = []
    if cc_map:
        if country_hint:
            rec = cc_map.get(str(country_hint).strip().upper())
            if rec is not None:
                d = _score_field_rec(rec, cur_s)
                if d is not None:
                    cc_deltas.append(d)
        elif countries:
            for c in sorted(countries)[:32]:
                rec = cc_map.get(str(c).strip().upper())
                if rec is not None:
                    d = _score_field_rec(rec, cur_s)
                    if d is not None:
                        cc_deltas.append(d)
    h_conf = min(1.0, len(host_deltas) / 3.0) if host_deltas else 0.0
    h_raw = (sum(host_deltas) / len(host_deltas)) if host_deltas else None
    c_avg = (sum(cc_deltas) / len(cc_deltas)) if cc_deltas else None
    if h_raw is not None and c_avg is not None:
        w_h = 0.65 * h_conf
        c_eff = c_avg * (1.0 if country_hint else 0.75)
        adj = w_h * h_raw + (1.0 - w_h) * c_eff
    elif h_raw is not None:
        adj = h_raw * h_conf
    elif c_avg is not None:
        adj = c_avg * (0.75 if country_hint else 0.50)
    else:
        return 0.0
    return round(max(-4.0, min(4.0, adj)), 2)


def audit_single_feed(url: str, prev_meta: dict, probe_pool: concurrent.futures.ThreadPoolExecutor, field_telemetry: dict | None = None) -> dict:
    if budget_remaining() < 35.0:
        return {"url": url, "effective_url": url, "ok": False, "skipped": True}

    effective_url = url
    data, fetch_ms, code = http_get_bytes(effective_url, timeout=FETCH_TIMEOUT_SEC)
    if (code != 200 or not data) and effective_url.startswith("https://cdn.jsdelivr.net/gh/"):
        for fb_url in jsdelivr_fallback_urls(effective_url):
            data2, fetch_ms2, code2 = http_get_bytes(fb_url, timeout=FETCH_TIMEOUT_SEC)
            if code2 == 200 and data2:
                effective_url = fb_url
                data, fetch_ms, code = data2, fetch_ms2, code2
                break

    if code != 200 or not data:
        if code == 429:
            return {"url": url, "effective_url": effective_url, "ok": False, "skipped": True, "http_code": 429}
        return {"url": url, "effective_url": effective_url, "ok": False, "http_code": code}

    if not has_ipv4_record(effective_url):
        return {"url": url, "effective_url": effective_url, "ok": False, "reason": "no_ipv4"}

    size_bytes = len(data)
    raw_uris = extract_subscription_lines(data)
    raw_total = len(raw_uris)
    if raw_total < 3:
        return {"url": url, "effective_url": effective_url, "ok": False, "reason": "too_few_uris"}

    compat_nodes = []
    seen_backends = set()
    proto_counts = {}
    countries = set()
    for u in raw_uris:
        parsed = parse_mw_compatible_uri(u)
        if parsed is None:
            continue
        bk = parsed["backend_key"]
        if bk in seen_backends:
            continue
        seen_backends.add(bk)
        compat_nodes.append(parsed)
        p = parsed["proto"]
        proto_counts[p] = proto_counts.get(p, 0) + 1
        if parsed["flag_cc"]:
            countries.add(parsed["flag_cc"])

    unique_compat = len(compat_nodes)
    if unique_compat < 4:
        return {"url": url, "effective_url": effective_url, "ok": False, "reason": "low_compat"}

    country_hint = infer_country_from_url(effective_url)
    if country_hint:
        countries.add(country_hint)

    rng = random.Random(hashlib.md5(effective_url.encode()).hexdigest())
    by_proto = {}
    for nd in compat_nodes:
        by_proto.setdefault(nd["proto"], []).append(nd)
    sample = []
    proto_order = ["reality", "vless", "trojan", "vmess", "ss"]
    per_p = max(2, PROBE_SAMPLE_PER_FEED // max(1, len(by_proto)))
    for pr in proto_order:
        bucket = by_proto.get(pr, [])
        if bucket:
            sample.extend(rng.sample(bucket, min(len(bucket), per_p)))
    if len(sample) < min(PROBE_SAMPLE_PER_FEED, unique_compat):
        picked_keys = {n["backend_key"] for n in sample}
        rem = [n for n in compat_nodes if n["backend_key"] not in picked_keys]
        need = min(PROBE_SAMPLE_PER_FEED, unique_compat) - len(sample)
        sample.extend(rng.sample(rem, min(len(rem), need)))
    sample = sample[:PROBE_SAMPLE_PER_FEED]

    rtts = []
    acquired = _PROBE_GATE.acquire(timeout=min(20.0, max(1.0, budget_remaining() - 35.0)))
    if not acquired:
        return {"url": url, "effective_url": effective_url, "ok": False, "skipped": True}
    try:
        if budget_remaining() < 30.0:
            return {"url": url, "effective_url": effective_url, "ok": False, "skipped": True}
        pfuts = [probe_pool.submit(probe_single_node, nd) for nd in sample]
        try:
            for pf in concurrent.futures.as_completed(pfuts, timeout=PROBE_FEED_DEADLINE_SEC):
                try:
                    rtt = pf.result()
                    if rtt > 0:
                        rtts.append(rtt)
                except Exception:
                    pass
        except concurrent.futures.TimeoutError:
            for pf in pfuts:
                pf.cancel()
    finally:
        _PROBE_GATE.release()

    alive_count = len(rtts)
    sample_size = max(1, len(sample))
    alive_ratio = alive_count / sample_size
    if alive_count < 2 or alive_ratio < 0.14:
        return {"url": url, "effective_url": effective_url, "ok": False, "reason": f"low_alive({alive_count}/{sample_size})"}

    rtts.sort()
    median_rtt = rtts[len(rtts) // 2]
    compat_ratio = min(1.0, unique_compat / max(1, raw_total))
    fp_src = "|".join(sorted(seen_backends)[:60])
    fp_hash = hashlib.sha1(fp_src.encode()).hexdigest()[:12]

    # --- Composite Bayesian Worldwide Score (0 - 100) ---
    # Beta prior (2, 3) => (alive+2)/(sample+5): 5/5=0.70, 20/22=0.815, 22/22=0.889
    smoothed_alive = (alive_count + 2.0) / (sample_size + 5.0)
    s_alive = 35.0 * min(1.0, smoothed_alive / 0.88)
    s_compat = 20.0 * min(1.0, compat_ratio / 0.78)

    # Fair volume curve: tiny feeds (<25 nodes) scale gradually instead of getting full volume marks
    if unique_compat < 25:
        s_vol = 15.0 * (unique_compat / 25.0)
    elif unique_compat <= 1400:
        s_vol = 15.0
    else:
        s_vol = max(7.0, 15.0 - 2.5 * math.log10(unique_compat / 1400.0))

    # MW_PHASE2_GEO_CORRIDOR_V216: Prioritize Levant/MENA & Core EU Submarine Corridor feeds over US-biased RTT
    _CORR_T0 = {"TR", "CY", "LB", "JO", "GR", "BG", "RO", "AE", "EG", "SA", "QA", "KW", "BH", "OM", "GE", "AM", "AZ"}
    _CORR_T1 = {"DE", "NL", "FR", "IT", "CH", "AT", "GB", "BE", "LU", "CZ", "HU", "PL", "SI", "HR"}
    reality_share = proto_counts.get("reality", 0) / max(1, unique_compat)
    if country_hint:
        _ch_u = str(country_hint).strip().upper()
        geo_pts = 7.5 if _ch_u in _CORR_T0 else (6.8 if _ch_u in _CORR_T1 else 5.2)
        proto_pts = min(9.0, len(proto_counts) * 1.5 + reality_share * 5.0)
    else:
        _corr_hits = sum(1 for _c in countries if str(_c).upper() in _CORR_T0 or str(_c).upper() in _CORR_T1)
        geo_pts = min(9.0, len(countries) * 0.50 + min(2.2, _corr_hits * 0.30))
        proto_pts = min(7.0, len(proto_counts) * 1.5 + reality_share * 4.5)
    s_div = min(15.0, geo_pts + proto_pts)

    rtt_pts = 5.0 * max(0.0, min(1.0, (900.0 - median_rtt) / 750.0))
    cdn_pts = 2.5 if ("jsdelivr.net/" in effective_url) else 1.5
    prev_streak = int((prev_meta or {}).get("streak", 0))
    streak_pts = min(2.5, prev_streak * 0.5)
    s_speed = rtt_pts + cdn_pts + streak_pts

    prev_fp = (prev_meta or {}).get("last_fp", "")
    stale_runs = int((prev_meta or {}).get("stale_runs", 0))
    if not prev_fp or prev_fp != fp_hash:
        s_fresh = 5.0
        new_stale = 0
    else:
        new_stale = stale_runs + 1
        s_fresh = max(1.0, 5.0 - new_stale * 0.5)

    # Prefer full aggregators over numbered sub-slices (e.g. AllConfigsSub.txt over Sub1.txt)
    slice_pen = 3.5 if (not country_hint and is_numbered_slice_url(effective_url)) else 0.0
    raw_score = round(max(1.0, min(100.0, s_alive + s_compat + s_vol + s_div + s_speed + s_fresh - slice_pen)), 1)
    _ema_sc, _ema_up, ema72_survival = _compute_ema72_survival(prev_meta, raw_score, True, time.time())
    # Blend 72h survival bonus (-2.5..+2.5, neutral at 0.70 cold-start) so multi-day feeds outrank spikes
    _surv_adj = max(-2.5, min(2.5, (_ema_up - 0.70) * 8.0))
    _field_adj = _compute_field_telemetry_bonus(compat_nodes, countries, country_hint, field_telemetry)
    total_score = round(max(1.0, min(100.0, raw_score + _surv_adj + _field_adj)), 1)

    cat = infer_feed_category(effective_url, proto_counts, country_hint)
    origin = (prev_meta or {}).get("origin") or detect_url_origin(effective_url, "web")

    return {
        "url": url,
        "effective_url": effective_url,
        "origin": origin,
        "ok": True,
        "score": total_score,
        "field_adj": _field_adj,
        "alive_ratio": alive_ratio,
        "smoothed_alive": smoothed_alive,
        "alive_count": alive_count,
        "sample_size": sample_size,
        "median_rtt": median_rtt,
        "fetch_ms": fetch_ms,
        "size_bytes": size_bytes,
        "raw_total": raw_total,
        "unique_compat": unique_compat,
        "compat_ratio": compat_ratio,
        "proto_counts": proto_counts,
        "countries": sorted(countries),
        "country_hint": country_hint,
        "category": cat,
        "backends": seen_backends,
        "fp_hash": fp_hash,
        "stale_runs": new_stale,
        "ema72": ema72_survival,
        "ema72_score": _ema_sc,
        "ema72_uptime": _ema_up,
    }


# ===================== SLICE-SAFE CATEGORY-SCOPED ANTI-CLONE JACCARD DEDUP =====================
def deduplicate_feeds_jaccard(passed_feeds: list) -> tuple:
    # Evaluate full feeds before numbered slices so a small slice never drops its parent full aggregator
    ordered = sorted(
        passed_feeds,
        key=lambda x: (
            bool(x["category"] != "country" and is_numbered_slice_url(x["effective_url"])),
            -x["score"],
            -x["alive_ratio"],
            x["median_rtt"],
        ),
    )
    selected = []
    seen_eff_urls = set()
    dropped = 0
    for cand in ordered:
        eu = cand["effective_url"]
        if eu in seen_eff_urls:
            dropped += 1
            continue
        b_cand = cand["backends"]
        is_clone = False
        for kept in selected:
            if cand["category"] != kept["category"]:
                continue
            b_kept = kept["backends"]
            inter = len(b_cand & b_kept)
            if inter == 0:
                continue
            union = len(b_cand | b_kept)
            jacc = inter / max(1, union)
            cont = inter / max(1, min(len(b_cand), len(b_kept)))
            if jacc >= JACCARD_DUP_THRESHOLD or cont >= CONTAINMENT_DUP_THRESHOLD:
                is_clone = True
                break
        if is_clone:
            dropped += 1
        else:
            seen_eff_urls.add(eu)
            selected.append(cand)
    return selected, dropped


# ===================== SECTION-AWARE UTF-16 TELEGRAM SENDER =====================
def pack_message_groups(message_groups: list, max_visible_len: int = 3900) -> list:
    """Packs each logical section group cleanly using Telegram's post-parse UTF-16 length."""
    chunks = []
    for blocks in message_groups:
        cur = ""
        for blk in blocks:
            if not blk:
                continue
            sep = "\n" if cur else ""
            cand = cur + sep + blk
            if tg_visible_len(cand) <= max_visible_len:
                cur = cand
            else:
                if cur:
                    chunks.append(cur)
                cur = blk
        if cur:
            chunks.append(cur)
    return chunks


def send_telegram_messages(message_groups: list):
    token = os.environ.get("TELEGRAM_BOT_TOKEN", "").strip()
    chat_id = os.environ.get("TELEGRAM_CHAT_ID", "").strip()
    chunks = pack_message_groups(message_groups, max_visible_len=3900)

    if not token or not chat_id:
        print("[WARN] Telegram credentials not set; printing report to stdout only.")
        print("\n\n==========\n\n".join(chunks))
        return

    api_url = f"https://api.telegram.org/bot{token}/sendMessage"
    for idx, chunk in enumerate(chunks, 1):
        sent = False
        for attempt in range(3):
            payload = json.dumps({
                "chat_id": chat_id,
                "text": chunk,
                "parse_mode": "HTML",
                "disable_web_page_preview": True,
            }).encode("utf-8")
            try:
                req = urllib.request.Request(
                    api_url,
                    data=payload,
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with urllib.request.urlopen(req, timeout=15) as r:
                    if getattr(r, "status", 200) == 200:
                        sent = True
                        break
            except urllib.error.HTTPError as e:
                if e.code == 429:
                    wait = 3.0 * (attempt + 1)
                    try:
                        err_j = json.loads(e.read().decode("utf-8", errors="ignore"))
                        ra = float((err_j.get("parameters") or {}).get("retry_after") or 0)
                        if ra > 0:
                            wait = min(15.0, ra + 0.5)
                    except Exception:
                        pass
                    time.sleep(wait)
                    continue
                if e.code == 400:
                    plain = html.unescape(HTML_TAG_RE.sub("", chunk))[:4000]
                    fb_payload = json.dumps({
                        "chat_id": chat_id,
                        "text": plain,
                        "disable_web_page_preview": True,
                    }).encode("utf-8")
                    try:
                        req2 = urllib.request.Request(api_url, data=fb_payload, headers={"Content-Type": "application/json"}, method="POST")
                        with urllib.request.urlopen(req2, timeout=15):
                            sent = True
                            break
                    except Exception:
                        pass
                time.sleep(1.5 * (attempt + 1))
            except Exception as e:
                if attempt == 2:
                    print(f"[WARN] Telegram send chunk {idx} failed: {e}")
                time.sleep(1.5 * (attempt + 1))
        if sent and idx < len(chunks):
            time.sleep(0.6)


def send_telegram_blocks(blocks: list):
    send_telegram_messages([blocks])


def format_proto_tags(proto_counts: dict) -> str:
    """Shows ALL 5 supported protocols (never hiding SS when all 5 are present)."""
    order = [("reality", "RLT"), ("vless", "VL"), ("trojan", "TR"), ("vmess", "VM"), ("ss", "SS")]
    tags = [f"{lbl}:{proto_counts[k]}" for k, lbl in order if proto_counts.get(k, 0) > 0]
    return " ".join(tags)


# MW_DYN_RADAR_REPORT_V214
def _format_inbox_status_badge(raw_badge: str, inbox_synced: bool) -> str:
    b = (raw_badge or "").strip()
    if b == "✅ مضاف للمصادر":
        return "🆕 <b>أُضيف للمصادر الآن</b>"
    if b == "📥 بالمصادر التلقائية":
        return "📥 بالمصادر التلقائية"
    if b == "♻️ موجود يدوياً":
        return "🔒 مثبّت يدوياً بالإدارة"
    if b == "🚫 مستبعد من الإدارة":
        return "🚫 مستبعد من الإدارة"
    if "ممتلئ" in b:
        return "⚠️ الصندوق ممتلئ"
    if "بانتظار" in b:
        return "⚠️ بانتظار المزامنة"
    if b:
        return html.escape(b)
    return "👀 رصد فقط" if inbox_synced else "⚠️ غير متزامن"


def format_feed_block(rank: int, item: dict, state_meta: dict, inbox_badge: str = "", inbox_synced: bool = True) -> str:
    streak = int(state_meta.get("streak", 1))
    streak_tag = "جديد" if streak <= 1 else f"🔥×{streak}"
    orig_ico = ORIGIN_BADGE.get(item.get("origin", "gh"), "🌐")
    score = float(item.get("score") or 0.0)
    alive_pct = int(round(float(item.get("alive_ratio") or 0.0) * 100))
    compat_pct = int(round(float(item.get("compat_ratio") or 0.0) * 100))
    rtt = int(item.get("median_rtt") or 0)
    uniq = int(item.get("unique_compat") or 0)
    size_str = format_size(item.get("size_bytes", 0))
    cc_hint = item.get("country_hint")
    cc_str = ""
    if cc_hint:
        cc_str = f"{cc_to_flag(cc_hint)} {cc_hint} • "
    elif item.get("countries"):
        cc_str = f"🌍 {len(item['countries'])} دولة • "
    ptags = format_proto_tags(item.get("proto_counts") or {})
    safe_url = html.escape(str(item.get("effective_url") or item.get("url") or ""))
    status_str = _format_inbox_status_badge(inbox_badge, inbox_synced)
    lines = [
        f"<b>{rank}) [{score:.1f}]</b> • {status_str} • {orig_ico} {streak_tag}",
        f"   {cc_str}حي <b>{alive_pct}%</b> ({rtt}ms) • <b>{uniq}</b> سيرفر ({size_str}) • توافق {compat_pct}%",
        f"   <code>{safe_url}</code>",
    ]
    if ptags:
        lines.append(f"   <i>{html.escape(ptags)}</i>")
    return "\n".join(lines)


def _pick_diverse(items: list, limit: int, max_per_repo: int, unique_cc: bool = False) -> list:
    picked = []
    repo_cnt = {}
    seen_cc = set()
    used_urls = set()
    for it in items:
        eu = it["effective_url"]
        rk = extract_repo_source_key(eu)
        cc = it.get("country_hint") or ""
        if eu in used_urls:
            continue
        if unique_cc and cc in seen_cc:
            continue
        if repo_cnt.get(rk, 0) >= max_per_repo:
            continue
        picked.append(it)
        used_urls.add(eu)
        repo_cnt[rk] = repo_cnt.get(rk, 0) + 1
        if unique_cc and cc:
            seen_cc.add(cc)
        if len(picked) >= limit:
            return picked
    if unique_cc and len(picked) < limit:
        for it in items:
            eu = it["effective_url"]
            cc = it.get("country_hint") or ""
            if eu in used_urls or (cc and cc in seen_cc):
                continue
            picked.append(it)
            used_urls.add(eu)
            if cc:
                seen_cc.add(cc)
            if len(picked) >= limit:
                break
    return picked


def build_telegram_messages(selected: list, all_passed: list, state: dict, stats: dict) -> list:
    now_sy = datetime.datetime.now(datetime.timezone(datetime.timedelta(hours=3)))
    ts_str = now_sy.strftime("%Y-%m-%d %H:%M (+03)")

    world_countries = set()
    for it in all_passed:
        world_countries.update(it.get("countries") or [])

    # 1) Global pool: prefer multi-protocol aggregators, max 1 feed per repository
    global_cands = [x for x in selected if x["category"] == "global"]
    global_cands.sort(
        key=lambda x: (
            -(x["score"] + (2.0 if len(x["proto_counts"]) >= 3 else (-2.5 if len(x["proto_counts"]) == 1 else 0.0))),
            -x["alive_ratio"],
            x["median_rtt"],
        )
    )
    globals_list = _pick_diverse(global_cands, limit=6, max_per_repo=1)
    globals_list.sort(key=lambda x: (-float(x.get("score") or 0.0), -float(x.get("alive_ratio") or 0.0), int(x.get("median_rtt") or 0)))

    # 2) Reality & VLESS pool: boost true Reality density & count, max 1 feed per repository
    reality_cands = [x for x in selected if x["category"] == "reality_vless"]
    def _reality_rank_score(x: dict) -> float:
        rc = x["proto_counts"].get("reality", 0)
        rr = rc / max(1, x["unique_compat"])
        return x["score"] + min(9.0, rr * 6.0 + math.log10(max(1, rc)) * 2.2)
    reality_cands.sort(key=lambda x: (-_reality_rank_score(x), -x["alive_ratio"], x["median_rtt"]))
    _tg_g_repos = {extract_repo_source_key(str(x.get("effective_url") or x.get("url") or "")) for x in globals_list}
    _tg_r_indep = [x for x in reality_cands if extract_repo_source_key(str(x.get("effective_url") or x.get("url") or "")) not in _tg_g_repos]
    _tg_r_same = [x for x in reality_cands if extract_repo_source_key(str(x.get("effective_url") or x.get("url") or "")) in _tg_g_repos]
    reality_list = _pick_diverse(_tg_r_indep + _tg_r_same, limit=5, max_per_repo=1)
    reality_list.sort(key=lambda x: (-float(x.get("score") or 0.0), -int((x.get("proto_counts") or {}).get("reality", 0)), int(x.get("median_rtt") or 0)))

    # 3) MW_DYN_RADAR_V216_CLEAN60: Country pool (excludes IL/CN/IR/RU/BY/KP/CU/SY, >=12 nodes priority, max 2/repo)
    def _is_excl_country(x: dict) -> bool:
        return _is_excluded_country_feed(str(x.get("country_hint") or ""), str(x.get("effective_url") or x.get("url") or ""))
    country_cands = [x for x in selected if x["category"] == "country" and not _is_excl_country(x)]
    country_cands.sort(key=lambda x: (0 if int(x.get("unique_compat") or 0) >= 12 else 1, -float(x.get("score") or 0.0), -int(x.get("unique_compat") or 0), int(x.get("median_rtt") or 0)))
    country_list = _pick_diverse(country_cands, limit=16, max_per_repo=2, unique_cc=True)
    country_list.sort(key=lambda x: (-float(x.get("score") or 0.0), -int(x.get("unique_compat") or 0), int(x.get("median_rtt") or 0)))

    feeds_state = state.get("feeds", {})
    inbox_sync = stats.get("inbox_sync") if isinstance(stats.get("inbox_sync"), dict) else {}
    inbox_synced = bool(inbox_sync.get("synced"))
    raw_badges = inbox_sync.get("badges") if isinstance(inbox_sync.get("badges"), dict) else {}

    def _get_badge(it: dict) -> str:
        eu = str(it.get("effective_url") or "").strip()
        ou = str(it.get("url") or "").strip()
        return raw_badges.get(eu) or raw_badges.get(ou) or ""

    added_cnt = int(inbox_sync.get("added", 0))
    total_cnt = int(inbox_sync.get("total", 0))
    cap_cnt = int(inbox_sync.get("capacity") or 60)
    blocked_cnt = int(inbox_sync.get("blocked", 0))
    existing_cnt = sum(1 for v in raw_badges.values() if v == "📥 بالمصادر التلقائية")
    manual_cnt = sum(1 for v in raw_badges.values() if v == "♻️ موجود يدوياً")
    full_cnt = sum(1 for v in raw_badges.values() if "ممتلئ" in str(v))
    skipped_blk_cnt = sum(1 for v in raw_badges.values() if v == "🚫 مستبعد من الإدارة")

    # Collect exact newly added feeds (including extra curated slots) with full metadata
    newly_added_items = []
    seen_new_u = set()
    for it in (globals_list + reality_list + country_list + selected):
        eu = str(it.get("effective_url") or it.get("url") or "").strip()
        if eu and eu not in seen_new_u and _get_badge(it) == "✅ مضاف للمصادر":
            seen_new_u.add(eu)
            newly_added_items.append(it)
    newly_added_items.sort(key=lambda x: (-float(x.get("score") or 0.0), int(x.get("median_rtt") or 0)))
    extra_added_urls = [
        u for u, b in raw_badges.items()
        if b == "✅ مضاف للمصادر" and u not in seen_new_u
    ]

    if inbox_synced:
        inbox_lines = [
            "📥 <b>حالة صندوق المصادر الديناميكية:</b>",
            f"• 🆕 أُضيف الآن: <b>+{added_cnt}</b>  |  📥 موجود مسبقاً: <b>{existing_cnt}</b>  |  🔒 مثبّت يدوياً: <b>{manual_cnt}</b>",
            (
                f"• 🟢 الإجمالي الحي بالصندوق: <b>{total_cnt}/{cap_cnt}</b> مصدر"
                + (f"  |  🚫 مستبعد (الجولة/الكل): <b>{skipped_blk_cnt}/{blocked_cnt}</b>" if blocked_cnt > 0 else "")
                + (f"  |  ⚠️ ممتلئ: <b>{full_cnt}</b>" if full_cnt > 0 else "")
            ),
        ]
    else:
        inbox_lines = [
            "⚠️ <b>صندوق المصادر التلقائي:</b> لم تتم المزامنة في هذه الجولة (رصد فقط)"
        ]

    # --- Message 1: Header + Newly Added Spotlight + Global + Reality & VLESS ---
    msg1 = [
        "\n".join([
            "🛰️ <b>راصد الروابط الديناميكية العالمي v2.16 — MW Dynamic Feeds</b>",
            f"🕒 <code>{ts_str}</code> • جولة #{state.get('run_count', 1)} • ⏱️ <b>{int(elapsed_sec())}ث</b>",
            (
                f"📊 فُحص: <b>{stats['scanned']}</b> • نجح: <b>{stats['passed']}</b> • "
                f"مكرر محذوف: <b>{stats['clones_dropped']}</b> • 🌍 <b>{len(world_countries)}</b> دولة"
            ),
            (
                f"🧭 اكتشاف جديد: <b>{stats['newly_discovered']}</b> "
                f"(🐙 GH: {stats['gh_found']} • ✈️ TG: {stats['tg_found']})"
            ),
            "━━━━━━━━━━━━━━━━━━━━",
            *inbox_lines,
            "━━━━━━━━━━━━━━━━━━━━",
        ])
    ]

    if inbox_synced:
        if newly_added_items or extra_added_urls:
            total_new_shown = len(newly_added_items) + len(extra_added_urls)
            msg1.append(f"\n🆕 <b>أُضيف الآن لصندوق المصادر الديناميكية ({max(added_cnt, total_new_shown)}):</b>")
            cat_map = {"global": "🌍 عالمي", "reality_vless": "🛡️ Reality", "country": "🗺️ دولة"}
            for idx_n, it in enumerate(newly_added_items[:10], 1):
                c_lbl = cat_map.get(it.get("category", "global"), "🌍 عالمي")
                cc_h = it.get("country_hint")
                if cc_h:
                    c_lbl = f"{cc_to_flag(cc_h)} {cc_h}"
                sc_v = float(it.get("score") or 0.0)
                al_p = int(round(float(it.get("alive_ratio") or 0.0) * 100))
                msg1.append(
                    f"<b>{idx_n}) [{sc_v:.1f}]</b> {c_lbl} • حي <b>{al_p}%</b> ({int(it.get('median_rtt') or 0)}ms) • <b>{int(it.get('unique_compat') or 0)}</b> سيرفر\n"
                    f"   <code>{html.escape(str(it.get('effective_url') or it.get('url') or ''))}</code>"
                )
            rem_slots = max(0, 10 - min(10, len(newly_added_items)))
            for u_ex in extra_added_urls[:rem_slots]:
                msg1.append(f"• <code>{html.escape(u_ex)}</code>")
            if total_new_shown > 10:
                msg1.append(f"<i>… و +{total_new_shown - 10} مصدر جديد آخر في الصندوق</i>")
        else:
            msg1.append("ℹ️ <i>لم تُضف روابط جديدة هذه الجولة — أقوى المصادر مضافة مسبقاً بالصندوق أو مثبّتة يدوياً.</i>")

    if globals_list:
        msg1.append(f"\n🌍 <b>أقوى المصادر العالمية الشاملة ({len(globals_list)} — فريد لكل مستودع):</b>")
        for i, item in enumerate(globals_list, 1):
            msg1.append(format_feed_block(i, item, feeds_state.get(item["url"], {}), _get_badge(item), inbox_synced))

    if reality_list:
        msg1.append(f"\n🛡️ <b>مصادر Reality &amp; VLESS الصافية ({len(reality_list)} — فريد لكل مستودع):</b>")
        for i, item in enumerate(reality_list, 1):
            msg1.append(format_feed_block(i, item, feeds_state.get(item["url"], {}), _get_badge(item), inbox_synced))

    # --- Message 2: Dedicated Complete Country List (never split mid-list) ---
    msg2 = []
    if country_list:
        msg2.append(f"🗺️ <b>أفضل المصادر المخصّصة حسب الدولة ({len(country_list)} دولة فريدة • توزيع متوازن):</b>")
        for i, item in enumerate(country_list, 1):
            msg2.append(format_feed_block(i, item, feeds_state.get(item["url"], {}), _get_badge(item), inbox_synced))

    # --- Message 3: Dedicated Balanced 1-Tap Quick-Copy Top 10 (4 Global + 2 Reality + 4 Country) + Footer ---
    top_pack = []
    seen_u = set()
    seen_repos_pack = set()
    seen_cc_pack = set()
    seen_country_repos_pack = set()

    def _fill_pack(pool_items: list, quota: int, repo_guard: set, track_cc: bool) -> int:
        added = 0
        for it in pool_items:
            eu = it["effective_url"]
            rk = extract_repo_source_key(eu)
            cc = it.get("country_hint") or ""
            if eu in seen_u:
                continue
            if repo_guard is not None and rk in repo_guard:
                continue
            if track_cc and cc and cc in seen_cc_pack:
                continue
            seen_u.add(eu)
            seen_repos_pack.add(rk)
            if repo_guard is not None:
                repo_guard.add(rk)
            if track_cc and cc:
                seen_cc_pack.add(cc)
                seen_country_repos_pack.add(rk)
            top_pack.append(eu)
            added += 1
            if added >= quota:
                break
        return added

    _fill_pack(global_cands, 4, seen_repos_pack, track_cc=False)
    _fill_pack(reality_cands, 2, seen_repos_pack, track_cc=False)
    # Country quota (4): prefer repos unused globally first, then distinct repos within countries
    c_added = _fill_pack(country_cands, 4, seen_repos_pack, track_cc=True)
    if c_added < 4:
        c_added += _fill_pack(country_list, 4 - c_added, seen_country_repos_pack, track_cc=True)
    if c_added < 4:
        _fill_pack(country_list, 4 - c_added, None, track_cc=True)

    # Final top-up only if total < 10
    if len(top_pack) < 10:
        _fill_pack(globals_list + reality_list + country_list, 10 - len(top_pack), None, track_cc=True)

    msg3 = []
    if top_pack:
        msg3.append(
            f"📋 <b>حزمة النسخ السريع (Top {len(top_pack)} — للنسخ اليدوي عند الحاجة):</b>\n"
            "<i>تُضاف أقوى المصادر تلقائياً لصندوق الإدارة بدون تدخّل.</i>\n"
            "<pre>" + html.escape("\n".join(top_pack)) + "</pre>"
        )
    msg3.append(
        f"🛡️ <i>ذاكرة الإصلاح الذاتي: {len(feeds_state)} رابط • "
        f"{len(state.get('tg_channels', {}))} قناة تليجرام • "
        f"عينة فحص {PROBE_SAMPLE_PER_FEED} سيرفر • 250 دولة • معزول 100%</i>"
    )

    return [g for g in (msg1, msg2, msg3) if g]


# ===================== MAIN ORCHESTRATOR =====================
def main() -> int:
    state = load_state()
    now_ts = int(time.time())
    state["run_count"] = int(state.get("run_count", 0)) + 1
    gh_token = os.environ.get("GITHUB_TOKEN", "").strip()

    feeds_state = state.setdefault("feeds", {})
    seed_url_set = set()

    # 1) Ensure resilient multi-platform seeds exist in pool
    for raw_seed, orig in SEED_FEEDS:
        norm = normalize_feed_url(raw_seed)
        if not is_blacklisted_url(norm):
            seed_url_set.add(norm)
            if norm not in feeds_state:
                feeds_state[norm] = {
                    "origin": orig,
                    "ewma_score": 50.0,
                    "streak": 0,
                    "dead_streak": 0,
                    "cooldown_until": 0,
                    "first_seen": now_ts,
                    "last_ok": 0,
                    "last_checked": 0,
                    "last_fp": "",
                    "stale_runs": 0,
                }

    # 2) Multi-Vector Auto-Discovery (GitHub + Seed Trees + Telegram + Gist/GitLab/Codeberg/Web)
    healthy_known = sum(
        1 for m in feeds_state.values()
        if m.get("dead_streak", 0) == 0 and m.get("last_ok", 0) > 0
    )
    newly_discovered = 0
    gh_found = 0
    tg_found = 0
    if (now_ts - int(state.get("last_discovery", 0))) >= DISCOVERY_INTERVAL_SEC or healthy_known < MIN_HEALTHY_BEFORE_DISCOVER:
        gh_urls, _ = discover_github_feeds(state, gh_token)
        tg_urls, _ = discover_telegram_feeds(state)
        state["last_discovery"] = now_ts

        for url_map, is_tg in ((gh_urls, False), (tg_urls, True)):
            for du, orig in url_map.items():
                norm = normalize_feed_url(du)
                if not is_blacklisted_url(norm) and norm not in feeds_state:
                    feeds_state[norm] = {
                        "origin": orig,
                        "ewma_score": 48.0,
                        "streak": 0,
                        "dead_streak": 0,
                        "cooldown_until": 0,
                        "first_seen": now_ts,
                        "last_ok": 0,
                        "last_checked": 0,
                        "last_fp": "",
                        "stale_runs": 0,
                    }
                    newly_discovered += 1
                    if is_tg:
                        tg_found += 1
                    else:
                        gh_found += 1

    # 3) Build prioritized candidate queue with fair 24h age-based rotation across all tracked countries
    eligible = []
    for url, meta in list(feeds_state.items()):
        if is_blacklisted_url(url):
            feeds_state.pop(url, None)
            continue
        if int(meta.get("cooldown_until", 0)) > now_ts:
            continue
        is_new = (int(meta.get("last_checked", 0)) == 0 and int(meta.get("dead_streak", 0)) == 0)
        age_hours = max(0.0, (now_ts - int(meta.get("last_checked", 0))) / 3600.0) if meta.get("last_checked") else 0.0
        rotation_bonus = min(28.0, age_hours * 1.2)
        prio = float(meta.get("ewma_score", 45.0)) + (16.0 if is_new else rotation_bonus)
        eligible.append((prio, url))

    eligible.sort(key=lambda x: -x[0])
    to_scan = [u for _, u in eligible[:MAX_CANDIDATES_PER_RUN]]

    # 4) Parallel Audit + Semaphore-Gated Bounded Live IPv4 TCP/TLS Probe Pool (4x22=88 zero-queue workers)
    field_telemetry = _load_beacon_field_telemetry()
    _ft_s = field_telemetry.get("samples", 0)
    _ft_c = len(field_telemetry.get("cc", {}))
    _ft_h = len(field_telemetry.get("hosts", {}))
    print(f"[FIELD] Beacon telemetry: samples={_ft_s} ccs={_ft_c} hosts={_ft_h}", flush=True)
    passed = []
    scanned = 0
    feed_pool = concurrent.futures.ThreadPoolExecutor(max_workers=8)
    probe_pool = concurrent.futures.ThreadPoolExecutor(max_workers=MAX_CONCURRENT_PROBING_FEEDS * PROBE_SAMPLE_PER_FEED)
    try:
        fut_map = {
            feed_pool.submit(audit_single_feed, u, dict(feeds_state.get(u, {})), probe_pool, field_telemetry): u
            for u in to_scan
        }
        audit_cap = max(15.0, budget_remaining() - 40.0)
        try:
            for fut in concurrent.futures.as_completed(fut_map, timeout=audit_cap):
                if budget_remaining() < 40.0:
                    break
                u = fut_map[fut]
                try:
                    res = fut.result()
                except Exception:
                    res = {"url": u, "ok": False}
                if res.get("skipped"):
                    continue
                scanned += 1
                meta = feeds_state.setdefault(u, {"first_seen": now_ts, "origin": detect_url_origin(u, "web")})
                _ema_prev_meta = dict(meta)
                meta["last_checked"] = now_ts

                if res.get("ok"):
                    prev_ewma = float(meta.get("ewma_score", res["score"]))
                    meta["ewma_score"] = round(0.65 * res["score"] + 0.35 * prev_ewma, 1)
                    if "ema72_score" in res and "ema72_uptime" in res and "ema72" in res:
                        _es, _eu_up, _esurv = res["ema72_score"], res["ema72_uptime"], res["ema72"]
                    else:
                        _es, _eu_up, _esurv = _compute_ema72_survival(_ema_prev_meta, res["score"], True, now_ts)
                    meta["ema72_score"] = _es
                    meta["ema72_uptime"] = _eu_up
                    meta["ema72_survival"] = _esurv
                    meta["ema72_ts"] = now_ts
                    res["ema72"] = _esurv
                    meta["streak"] = int(meta.get("streak", 0)) + 1
                    meta["dead_streak"] = 0
                    meta["cooldown_until"] = 0
                    meta["last_ok"] = now_ts
                    meta["last_fp"] = res["fp_hash"]
                    meta["stale_runs"] = res["stale_runs"]
                    passed.append(res)
                else:
                    ds = int(meta.get("dead_streak", 0)) + 1
                    meta["dead_streak"] = ds
                    meta["streak"] = 0
                    meta["ewma_score"] = round(float(meta.get("ewma_score", 40.0)) * 0.72, 1)
                    _es, _eu_up, _esurv = _compute_ema72_survival(_ema_prev_meta, 0.0, False, now_ts)
                    meta["ema72_score"] = _es
                    meta["ema72_uptime"] = _eu_up
                    meta["ema72_survival"] = _esurv
                    meta["ema72_ts"] = now_ts
                    if ds >= MAX_DEAD_EVICT and u not in seed_url_set:
                        feeds_state.pop(u, None)
                    elif ds >= 3:
                        meta["cooldown_until"] = now_ts + QUARANTINE_SEC * min(4, ds - 2)
        except concurrent.futures.TimeoutError:
            pass
    finally:
        feed_pool.shutdown(wait=False, cancel_futures=True)
        probe_pool.shutdown(wait=False, cancel_futures=True)

    # 5) Slice-Safe Category-Scoped Jaccard + Containment Anti-Clone Filtering
    selected, clones_dropped = deduplicate_feeds_jaccard(passed)

    if selected:
        state["consec_empty_runs"] = 0
        # MW_DYN_FEEDS_AUTO_INBOX_V1: Sync curated diverse feeds -> isolated feeds-inbox branch
        inbox_sync_res = {}
        try:
            try:
                import mw_feeds_inbox as _mfi
            except ImportError:
                from scripts import mw_feeds_inbox as _mfi
            _g_c = [x for x in selected if x.get("category") == "global"]
            _g_c.sort(key=lambda x: (-(x["score"] + (2.0 if len(x.get("proto_counts") or {}) >= 3 else (-2.5 if len(x.get("proto_counts") or {}) == 1 else 0.0))), -x["alive_ratio"], x["median_rtt"]))
            _r_c = [x for x in selected if x.get("category") == "reality_vless"]
            _r_c.sort(key=lambda x: (-(x["score"] + min(9.0, ((x.get("proto_counts") or {}).get("reality", 0) / max(1, x["unique_compat"])) * 6.0 + math.log10(max(1, (x.get("proto_counts") or {}).get("reality", 0))) * 2.2)), -x["alive_ratio"], x["median_rtt"]))
            _c_c = [
                x for x in selected
                if x.get("category") == "country"
                and not _is_excluded_country_feed(str(x.get("country_hint") or ""), str(x.get("effective_url") or x.get("url") or ""))
            ]
            _c_c.sort(key=lambda x: (0 if int(x.get("unique_compat") or 0) >= 12 else 1, -x["score"], -x["unique_compat"], x["median_rtt"]))
            _g_picked = _pick_diverse(_g_c, limit=8, max_per_repo=1)
            _g_repos = {extract_repo_source_key(str(x.get("effective_url") or x.get("url") or "")) for x in _g_picked}
            _r_c_indep = [x for x in _r_c if extract_repo_source_key(str(x.get("effective_url") or x.get("url") or "")) not in _g_repos]
            _r_c_same = [x for x in _r_c if extract_repo_source_key(str(x.get("effective_url") or x.get("url") or "")) in _g_repos]
            _r_picked = _pick_diverse(_r_c_indep + _r_c_same, limit=6, max_per_repo=1)
            _c_picked = _pick_diverse(_c_c, limit=24, max_per_repo=2, unique_cc=True)
            _curated = _g_picked + _r_picked + _c_picked
            _seen_eu = set()
            _inbox_cands = []
            for _it in _curated:
                _eu = str(_it.get("effective_url") or _it.get("url") or "").strip()
                if not _eu or _eu in _seen_eu:
                    continue
                _seen_eu.add(_eu)
                _inbox_cands.append({
                    "url": _eu,
                    "cat": str(_it.get("category") or "global"),
                    "cc": str(_it.get("country_hint") or "").upper(),
                    "score": float(_it.get("score") or 0.0),
                    "ema72": round(float(_it.get("ema72") or _it.get("score") or 0.0), 1),
                    "alive": float(_it.get("alive_ratio") or 0.0),
                    "rtt": int(_it.get("median_rtt") or 0),
                    "nodes": int(_it.get("unique_compat") or 0),
                })
            inbox_sync_res = _mfi.sync_dynamic_feeds(_inbox_cands, source_tag="dyn_radar")
        except Exception as _fex:
            print(f"[FEEDS-INBOX] WARN: sync skipped ({_fex})", flush=True)
        msg_groups = build_telegram_messages(
            selected,
            passed,
            state,
            {
                "scanned": scanned,
                "passed": len(passed),
                "clones_dropped": clones_dropped,
                "newly_discovered": newly_discovered,
                "gh_found": gh_found,
                "tg_found": tg_found,
                "inbox_sync": inbox_sync_res,
            },
        )
        send_telegram_messages(msg_groups)
    else:
        state["consec_empty_runs"] = int(state.get("consec_empty_runs", 0)) + 1
        for meta in feeds_state.values():
            meta["cooldown_until"] = 0
            meta["dead_streak"] = 0
        for tg_m in state.get("tg_channels", {}).values():
            tg_m["cooldown_until"] = 0
            tg_m["dead_streak"] = 0
            tg_m["zero_yield_runs"] = 0
        state["last_discovery"] = 0
        if state["consec_empty_runs"] >= 2:
            send_telegram_blocks([
                "⚠️ <b>راصد الروابط الديناميكية (إصلاح ذاتي)</b>\n"
                f"لم ينجح فحص أي رابط في الجولة #{state['run_count']} (فُحص {scanned}).\n"
                "تم تصفير العزل تلقائياً وإعادة تفعيل الاكتشاف العالمي (GitHub + Telegram) للجولة القادمة."
            ])

    save_state(state)
    print(
        f"[DONE] run={state['run_count']} scanned={scanned} passed={len(passed)} "
        f"selected={len(selected)} clones={clones_dropped} new={newly_discovered} "
        f"(gh={gh_found}, tg={tg_found}) elapsed={elapsed_sec():.1f}s",
        flush=True,
    )
    return 0


if __name__ == "__main__":
    try:
        rc = main()
    except Exception as exc:
        print(f"[RECOVERED_ERROR] {exc}", file=sys.stderr, flush=True)
        rc = 0
    sys.stdout.flush()
    sys.stderr.flush()
    if threading.active_count() > 1:
        os._exit(rc)
    sys.exit(rc)
