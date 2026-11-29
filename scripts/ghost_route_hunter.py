#!/usr/bin/env python3
import bisect
import concurrent.futures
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
COUNTRY_NAMES = {
    "PL": "Poland", "IN": "India", "CA": "Canada",
    "JP": "Japan", "KR": "South Korea",
    "BR": "Brazil", "CL": "Chile", "AR": "Argentina", "CO": "Colombia",
    "ZA": "South Africa", "EG": "Egypt", "MA": "Morocco", "KE": "Kenya", "NG": "Nigeria",
}
COUNTRY_HINTS = {
    "PL": ("poland", "warsaw", "🇵🇱", "_pl", "-pl", "[pl]", " pl "),
    "IN": ("india", "mumbai", "bangalore", "chennai", "delhi", "🇮🇳", "_in", "-in", "[in]"),
    "CA": ("canada", "montreal", "toronto", "vancouver", "🇨🇦", "_ca", "-ca", "[ca]"),
    "JP": ("japan", "tokyo", "osaka", "🇯🇵", "_jp", "-jp", "[jp]"),
    "KR": ("korea", "seoul", "🇰🇷", "_kr", "-kr", "[kr]"),
    "BR": ("brazil", "brasil", "paulo", "🇧🇷", "_br", "-br", "[br]"),
    "CL": ("chile", "santiago", "🇨🇱", "_cl", "-cl", "[cl]"),
    "AR": ("argentina", "buenos", "🇦🇷", "_ar", "-ar", "[ar]"),
    "CO": ("colombia", "bogota", "🇨🇴", "_co", "-co", "[co]"),
    "ZA": ("south africa", "johannesburg", "cape town", "🇿🇦", "_za", "-za", "[za]"),
    "EG": ("egypt", "cairo", "🇪🇬", "_eg", "-eg", "[eg]"),
    "MA": ("morocco", "casablanca", "🇲🇦", "_ma", "-ma", "[ma]"),
    "KE": ("kenya", "nairobi", "🇰🇪", "_ke", "-ke", "[ke]"),
    "NG": ("nigeria", "lagos", "🇳🇬", "_ng", "-ng", "[ng]"),
}

SOURCES = [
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
    "https://raw.githubusercontent.com/barry-far/V2ray-Configs/main/Splitted-By-Protocol/vless.txt",
    "https://raw.githubusercontent.com/barry-far/V2ray-Configs/main/Splitted-By-Protocol/trojan.txt",
    "https://raw.githubusercontent.com/barry-far/V2ray-Configs/main/Splitted-By-Protocol/hy2.txt",
    "https://raw.githubusercontent.com/Epodonios/v2ray-configs/main/Splitted-By-Protocol/vless.txt",
    "https://raw.githubusercontent.com/Epodonios/v2ray-configs/main/Splitted-By-Protocol/trojan.txt",
    "https://raw.githubusercontent.com/yebekhe/TVC/main/subscriptions/xray/normal/reality",
    "https://raw.githubusercontent.com/yebekhe/TVC/main/subscriptions/xray/normal/vless",
    "https://raw.githubusercontent.com/yebekhe/TVC/main/subscriptions/xray/normal/trojan",
    "https://raw.githubusercontent.com/mahdibland/V2RayAggregator/master/sub/splitted/vless.txt",
    "https://raw.githubusercontent.com/mahdibland/V2RayAggregator/master/sub/splitted/trojan.txt",
    "https://raw.githubusercontent.com/roosterkid/openproxylist/main/V2RAY_RAW.txt",
    "https://raw.githubusercontent.com/MatinGhanbari/v2ray-configs/main/subscriptions/v2ray/super-sub.txt",
]

GEO_CSV_URLS = [
    "https://cdn.jsdelivr.net/gh/sapics/ip-location-db@main/geolite2-country/geolite2-country-ipv4.csv",
    "https://raw.githubusercontent.com/sapics/ip-location-db/main/geolite2-country/geolite2-country-ipv4.csv",
]

ALLOWED_SS = {
    "aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305",
    "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305",
}
VALID_FPS = {"chrome", "firefox", "safari", "ios", "android", "edge", "360", "qq", "random", "randomized"}
SINGBOX_BIN = os.environ.get("SINGBOX_BIN", "sing-box")
OUT_DIR = os.environ.get("ROUTE_OUT_DIR", "/tmp/route_out")
MAX_PER_COUNTRY = 6
MAX_TEST_PER_COUNTRY = 40


def http_get(url, timeout=15):
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 MW-GhostHunter/1.0"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read().decode("utf-8", errors="ignore")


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
                print(f"[GEO] Loaded {len(starts)} target IP ranges.")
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


def hint_country(uri):
    low = urllib.parse.unquote(uri).lower()
    for cc, words in COUNTRY_HINTS.items():
        if any(w in low for w in words):
            return cc
    return ""


def parse_uri_to_outbound(uri, tag):
    uri = uri.strip()
    if not uri or "://" not in uri:
        return None
    scheme = uri.split("://", 1)[0].lower()
    if scheme not in ("vless", "trojan", "hy2", "hysteria2", "ss"):
        return None
    try:
        u = urllib.parse.urlsplit(uri)
        host = (u.hostname or "").strip()
        port = u.port
        if not host or not port or not (1 <= port <= 65535):
            if scheme == "ss":
                pass
            else:
                return None
        q = {k.lower(): urllib.parse.unquote(v[0]) for k, v in urllib.parse.parse_qs(u.query, keep_blank_values=True).items()}

        if scheme == "vless":
            uuid = urllib.parse.unquote(u.username or "").strip()
            if len(uuid) < 8:
                return None
            net = q.get("type", "tcp").lower()
            sec = q.get("security", "").lower()
            if net not in ("tcp", "ws", "grpc", "httpupgrade", ""):
                return None
            if sec not in ("tls", "reality"):
                return None
            out = {"type": "vless", "tag": tag, "server": host, "server_port": int(port), "uuid": uuid}
            sni = q.get("sni") or q.get("host") or host
            fp = q.get("fp", "chrome").lower()
            if fp not in VALID_FPS:
                fp = "chrome"
            tls_obj = {
                "enabled": True,
                "server_name": sni,
                "insecure": True,
                "utls": {"enabled": True, "fingerprint": fp},
            }
            proto_label = "vless-tls"
            if sec == "reality":
                pbk = q.get("pbk", "").strip()
                if len(pbk) < 20:
                    return None
                sid = q.get("sid", "").strip()
                if sid and not re.fullmatch(r"[0-9a-fA-F]{1,16}", sid):
                    sid = ""
                tls_obj["reality"] = {"enabled": True, "public_key": pbk, "short_id": sid}
                proto_label = "vless-reality"
            out["tls"] = tls_obj
            flow = q.get("flow", "").strip()
            if flow == "xtls-rprx-vision" and net in ("tcp", ""):
                out["flow"] = flow
            if net == "ws":
                ws = {"type": "ws", "path": q.get("path", "/") or "/"}
                if q.get("host"):
                    ws["headers"] = {"Host": q["host"]}
                out["transport"] = ws
            elif net == "grpc":
                sn = q.get("servicename", "") or q.get("path", "")
                if not sn:
                    return None
                out["transport"] = {"type": "grpc", "service_name": sn}
            elif net == "httpupgrade":
                hu = {"type": "httpupgrade", "path": q.get("path", "/") or "/"}
                if q.get("host"):
                    hu["host"] = q["host"]
                out["transport"] = hu
            return out, host, int(port), proto_label

        if scheme == "trojan":
            pwd = urllib.parse.unquote(u.username or "").strip()
            if not pwd:
                return None
            net = q.get("type", "tcp").lower()
            if net not in ("tcp", "ws", "grpc", ""):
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
            elif net == "grpc":
                sn = q.get("servicename", "") or q.get("path", "")
                if not sn:
                    return None
                out["transport"] = {"type": "grpc", "service_name": sn}
            return out, host, int(port), "trojan"

        if scheme in ("hy2", "hysteria2"):
            pwd = urllib.parse.unquote(u.username or "").strip()
            if not pwd:
                return None
            sni = q.get("sni") or host
            out = {
                "type": "hysteria2", "tag": tag, "server": host, "server_port": int(port), "password": pwd,
                "tls": {"enabled": True, "server_name": sni, "insecure": True},
            }
            if q.get("obfs", "").lower() == "salamander" and q.get("obfs-password"):
                out["obfs"] = {"type": "salamander", "password": q["obfs-password"]}
            return out, host, int(port), "hysteria2"

        if scheme == "ss":
            import base64 as _b64
            body = uri.split("://", 1)[1].split("#", 1)[0].split("?", 1)[0]
            if "@" in body:
                user_part, hp = body.rsplit("@", 1)
                if ":" not in user_part:
                    pad = "=" * (-len(user_part) % 4)
                    user_part = _b64.urlsafe_b64decode(user_part + pad).decode("utf-8", "ignore")
                method, pwd = user_part.split(":", 1)
                h2, p2 = hp.rsplit(":", 1)
                host, port = h2.strip("[]"), int(p2)
            else:
                pad = "=" * (-len(body) % 4)
                dec = _b64.urlsafe_b64decode(body + pad).decode("utf-8", "ignore")
                user_part, hp = dec.rsplit("@", 1)
                method, pwd = user_part.split(":", 1)
                h2, p2 = hp.rsplit(":", 1)
                host, port = h2.strip("[]"), int(p2)
            method = method.strip().lower()
            if method not in ALLOWED_SS or not pwd or not host:
                return None
            out = {"type": "shadowsocks", "tag": tag, "server": host, "server_port": int(port), "method": method, "password": pwd}
            return out, host, int(port), "ss"
    except Exception:
        return None
    return None


def fetch_all_candidates():
    raw_uris = []
    pinned_env = os.environ.get("PINNED_ROUTE_NODES", "").strip()
    pinned_set = set()
    if pinned_env:
        for ln in pinned_env.splitlines():
            s = ln.strip()
            if "://" in s:
                raw_uris.append((s, True))
                pinned_set.add(s.split("#", 1)[0])

    def _pull(url):
        try:
            txt = http_get(url, timeout=15)
            if "://" not in txt and len(txt.strip()) > 40:
                import base64 as _b64
                try:
                    t2 = _b64.b64decode(txt.strip() + "=" * (-len(txt.strip()) % 4)).decode("utf-8", "ignore")
                    if "://" in t2:
                        txt = t2
                except Exception:
                    pass
            return [ln.strip() for ln in txt.splitlines() if "://" in ln]
        except Exception:
            return []

    with concurrent.futures.ThreadPoolExecutor(max_workers=12) as ex:
        for items in ex.map(_pull, SOURCES):
            for s in items:
                raw_uris.append((s, False))

    seen = set()
    parsed = []
    for idx, (uri, is_pinned) in enumerate(raw_uris):
        base = uri.split("#", 1)[0].strip()
        if not base or base in seen:
            continue
        p = parse_uri_to_outbound(uri, f"n{idx}")
        if not p:
            continue
        out, host, port, proto = p
        dedup_key = (proto, host.lower(), port, out.get("uuid") or out.get("password") or "")
        if dedup_key in seen:
            continue
        seen.add(base)
        seen.add(dedup_key)
        parsed.append({
            "uri": base,
            "raw_uri": uri,
            "outbound": out,
            "host": host,
            "port": port,
            "proto": proto,
            "hint_cc": hint_country(uri),
            "pinned": is_pinned or (base in pinned_set),
        })
    print(f"[HARVEST] Parsed {len(parsed)} unique modern-protocol candidates.")
    return parsed


def tcp_probe(host, port, timeout=1.2):
    t0 = time.monotonic()
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return int((time.monotonic() - t0) * 1000)
    except Exception:
        return -1


def prefilter_candidates(candidates, geo_db):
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

    with concurrent.futures.ThreadPoolExecutor(max_workers=64) as ex:
        for h, ip in ex.map(_resolve, unique_hosts):
            if ip:
                dns_cache[h] = ip

    buckets = {cc: [] for cc in TARGETS}
    for c in candidates:
        ip = dns_cache.get(c["host"], "")
        geo_cc = geo_lookup(ip, geo_db) if ip else ""
        cc = geo_cc if geo_cc in TARGET_SET else (c["hint_cc"] if c["hint_cc"] in TARGET_SET else "")
        if c["pinned"] and not cc:
            cc = "PL"
        if cc in buckets:
            c["pre_cc"] = cc
            c["resolved_ip"] = ip
            buckets[cc].append(c)

    proto_rank = {"vless-reality": 0, "hysteria2": 1, "trojan": 2, "vless-tls": 3, "ss": 4}
    selected = []
    for cc in TARGETS:
        arr = buckets[cc]
        arr.sort(key=lambda x: (0 if x["pinned"] else 1, proto_rank.get(x["proto"], 9)))
        cap = arr[:160]
        # Fast TCP check (skip TCP check for UDP-only hysteria2 and pinned nodes)
        to_probe = [x for x in cap if x["proto"] != "hysteria2" and not x["pinned"]]
        udp_or_pin = [x for x in cap if x["proto"] == "hysteria2" or x["pinned"]]

        alive = list(udp_or_pin)
        if to_probe:
            with concurrent.futures.ThreadPoolExecutor(max_workers=64) as ex:
                futs = {ex.submit(tcp_probe, x["host"], x["port"]): x for x in to_probe}
                for fut in concurrent.futures.as_completed(futs):
                    ms = fut.result()
                    if 0 <= ms <= 700:
                        x = futs[fut]
                        x["tcp_ms"] = ms
                        alive.append(x)
        alive.sort(key=lambda x: (0 if x["pinned"] else 1, proto_rank.get(x["proto"], 9), x.get("tcp_ms", 120)))
        chosen = alive[:MAX_TEST_PER_COUNTRY]
        print(f"  [{cc}] pre-bucket={len(arr)} -> alive_for_tunnel={len(chosen)}")
        selected.extend(chosen)
    return selected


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
            r = subprocess.run([SINGBOX_BIN, "check", "-c", tpath], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5)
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


def test_single_port(port, node):
    proxy = f"http://127.0.0.1:{port}"
    # 1) Real exit GeoIP + Cloudflare Trace + TTFB
    try:
        p1 = subprocess.run(
            ["curl", "-sS", "--max-time", "6", "--proxy", proxy,
             "-w", "\n__META__:%{http_code}:%{time_starttransfer}",
             "https://www.cloudflare.com/cdn-cgi/trace"],
            capture_output=True, text=True, timeout=8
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
        if real_cc not in TARGET_SET:
            return None
    except Exception:
        return None

    # 2) Real Throughput (250 KB from Cloudflare Edge) + CF Clean check
    speed_kbps = 0
    cf_clean = False
    try:
        p2 = subprocess.run(
            ["curl", "-sS", "--max-time", "8", "--proxy", proxy, "-o", "/dev/null",
             "-w", "%{http_code}:%{size_download}:%{speed_download}",
             "https://speed.cloudflare.com/__down?bytes=250000"],
            capture_output=True, text=True, timeout=10
        )
        if p2.returncode == 0:
            c2, sz2, spd2 = p2.stdout.strip().split(":")
            if int(c2) == 200 and int(sz2) >= 200000:
                speed_kbps = int(float(spd2) / 1024.0)
                cf_clean = True
    except Exception:
        pass

    if speed_kbps < 40 and not node["pinned"]:
        return None

    # 3) Bonus check: OpenAI API endpoint (401 JSON = clean IP, 403 HTML = CF/WAF flagged)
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

    proto_bonus = {"vless-reality": 220, "hysteria2": 200, "trojan": 120, "vless-tls": 90, "ss": 60}.get(node["proto"], 0)
    score = (
        (10000 if node["pinned"] else 0)
        + (500 if cf_clean else 0)
        + (350 if ai_clean else 0)
        + proto_bonus
        + min(speed_kbps, 4000) * 0.45
        - ttfb_ms * 1.4
    )
    return {
        "cc": real_cc,
        "ip": exit_ip,
        "proto": node["proto"],
        "ttfb_ms": ttfb_ms,
        "speed_kbps": speed_kbps,
        "cf_clean": cf_clean,
        "ai_clean": ai_clean,
        "pinned": node["pinned"],
        "score": round(score, 1),
        "uri": f"{node['uri']}#MW_RT_{real_cc}_{node['proto']}_{ttfb_ms}ms_{speed_kbps}KB",
    }


def run_tunnel_batches(selected):
    verified = []
    batch_size = 24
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
            itag = f"in-{idx}"
            otag = f"out-{idx}"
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
            time.sleep(1.2)
            with concurrent.futures.ThreadPoolExecutor(max_workers=len(port_map)) as ex:
                futs = [ex.submit(test_single_port, p, n) for p, n in port_map]
                for fut in concurrent.futures.as_completed(futs):
                    res = fut.result()
                    if res:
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
    return verified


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
    geo_db = load_geoip_db()
    candidates = fetch_all_candidates()
    selected = prefilter_candidates(candidates, geo_db)
    print(f"[TUNNEL] End-to-end sing-box testing {len(selected)} nodes...")
    verified = run_tunnel_batches(selected)

    by_cc = {cc: [] for cc in TARGETS}
    seen_ip = set()
    verified.sort(key=lambda x: x["score"], reverse=True)
    for item in verified:
        cc = item["cc"]
        if cc not in by_cc:
            continue
        ip_k = (cc, item["ip"], item["proto"])
        if ip_k in seen_ip and not item["pinned"]:
            continue
        if len(by_cc[cc]) < MAX_PER_COUNTRY:
            seen_ip.add(ip_k)
            by_cc[cc].append(item)

    now_utc = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    pool_json = {
        "version": 1,
        "updated_at": now_utc,
        "updated_epoch": int(time.time()),
        "isolated": True,
        "countries": by_cc,
    }
    with open(os.path.join(OUT_DIR, "route_pool.json"), "w", encoding="utf-8") as f:
        json.dump(pool_json, f, ensure_ascii=False, separators=(",", ":"))

    uri_lines = []
    stat_lines = [f"MW Ghost Route Pool | {now_utc}", "========================================"]
    total_nodes = 0
    total_cf_clean = 0
    for cc in TARGETS:
        arr = by_cc[cc]
        total_nodes += len(arr)
        cf_cnt = sum(1 for x in arr if x["cf_clean"])
        ai_cnt = sum(1 for x in arr if x["ai_clean"])
        total_cf_clean += cf_cnt
        if arr:
            best = arr[0]
            stat_lines.append(
                f"{cc} ({COUNTRY_NAMES[cc]:11s}): {len(arr)} nodes | Best: {best['ttfb_ms']}ms / {best['speed_kbps']} KB/s [{best['proto']}] | CF:{cf_cnt} AI:{ai_cnt}"
            )
            for x in arr:
                uri_lines.append(x["uri"])
        else:
            stat_lines.append(f"{cc} ({COUNTRY_NAMES[cc]:11s}): 0 nodes")

    elapsed = int(time.monotonic() - t_start)
    stat_lines.append(f"Total: {total_nodes} rocket nodes (CF-Clean: {total_cf_clean}) | Scan: {elapsed}s")
    stats_text = "\n".join(stat_lines) + "\n"

    with open(os.path.join(OUT_DIR, "route_pool.txt"), "w", encoding="utf-8") as f:
        f.write("\n".join(uri_lines) + ("\n" if uri_lines else ""))
    with open(os.path.join(OUT_DIR, "route_stats.txt"), "w", encoding="utf-8") as f:
        f.write(stats_text)

    print("\n" + stats_text)

    event_name = os.environ.get("GITHUB_EVENT_NAME", "")
    missing = [cc for cc in ("PL", "IN", "CA", "JP", "KR", "ZA") if not by_cc[cc]]
    if event_name == "workflow_dispatch" or missing or total_nodes < 10:
        tg_msg = "🚀 تقرير راصد التوجيه المعزول (Ghost Route Pool)\n\n" + stats_text
        if missing:
            tg_msg += f"\n⚠️ دول بدون سيرفرات بهذه الجولة: {', '.join(missing)}"
        send_telegram(tg_msg)


if __name__ == "__main__":
    main()
