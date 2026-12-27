#!/usr/bin/env python3
"""
MW AdShield Binary Database Compiler (adshield.bin)
- Exact ABI match for jni/mw_adshield.hpp (AdShieldHeader 56B + 64B Blocked Bloom + Sorted hash56|flags8 + CIDR4 + IEEE CRC32)
- Zero third-party dependencies (runs in Termux offline or GitHub Actions online).
"""
from __future__ import annotations
from pathlib import Path
import argparse
import gzip
import hashlib
import ipaddress
import math
import re
import struct
import sys
import time
import urllib.request
import zlib

ADSHIELD_MAGIC   = 0x5341574D  # "MWAS"
ADSHIELD_VERSION = 1

RF_ADS       = 1 << 0
RF_TRACKER   = 1 << 1
RF_MALWARE   = 1 << 2
RF_DOH       = 1 << 3
RF_WHITELIST = 1 << 7

MASK64 = (1 << 64) - 1
HOST_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$")

# Curated DNS-safe online sources (zero cosmetic/path false positives)
# MW_ADSHIELD_MULTI_MIRROR_V3 — Active wildcard/*-onlydomains.txt + 5 official mirrors (immune to legacy removal & jsDelivr 403)
def _hagezi_mirrors(rel_path: str) -> tuple:
    return (
        f"https://raw.githubusercontent.com/hagezi/dns-blocklists/main/{rel_path}",
        f"https://hagezi-mirror.dnsbunker.org/{rel_path}",
        f"https://gitlab.com/hagezi/mirror/-/raw/main/dns-blocklists/{rel_path}",
        f"https://codeberg.org/hagezi/mirror2/raw/branch/main/dns-blocklists/{rel_path}",
        f"https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/{rel_path}",
    )

ONLINE_SOURCES = [
    ("AdGuard_DNS",     RF_ADS,     (
        "https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt",
        "https://raw.githubusercontent.com/AdguardTeam/AdGuardSDNSFilter/master/Filters/filter.txt",
    )),
    ("HaGeZi_Light",    RF_ADS,     _hagezi_mirrors("wildcard/light-onlydomains.txt")),
    ("HaGeZi_Multi",    RF_TRACKER, _hagezi_mirrors("wildcard/multi-onlydomains.txt")),
    ("HaGeZi_TIF_Mini", RF_MALWARE, _hagezi_mirrors("wildcard/tif.mini-onlydomains.txt")),
    ("HaGeZi_DoH",      RF_DOH,     _hagezi_mirrors("wildcard/doh-onlydomains.txt")),
]

# Hard Syria + Gaming + Infrastructure Allowlist (never blocked)
HARD_WHITELIST = [
    "google.com", "googleapis.com", "gstatic.com", "youtube.com", "googlevideo.com",
    "ytimg.com", "play.googleapis.com", "gvt1.com", "gvt2.com",
    "whatsapp.com", "whatsapp.net", "telegram.org", "t.me", "cdn-telegram.org",
    "github.com", "githubusercontent.com", "jsdelivr.net", "cloudflare.com",
    "apple.com", "icloud.com", "microsoft.com", "live.com", "outlook.com",
    "pubgmobile.com", "igamecj.com", "proximabeta.com", "gcloudsdk.com",
    "tencent.com", "qq.com", "epicgames.com", "supercell.com", "riotgames.com",
    "syriatel.sy", "mtnsyr.com", "ecash-sy.com", "fatora.sy", "syriatelcash.sy",
    "cbs-bank.sy", "bemo.sy", "albaraka.com.sy", "cham-bank.com",
    "mw-ctrl-mirror.ali259516.workers.dev",
    "mw-ctrl-mirror2.syria148421.workers.dev",
    "mw-gh-relay.ali259516.workers.dev",
    "mw-cron-trigger.ali259516.workers.dev",
    "mw-beacon.syria148421.workers.dev",
    "mw-vip1.ali259516.workers.dev",
    "mw-vip2.syria148421.workers.dev",
]

BUILTIN_DOH = [
    "dns.google", "dns.google.com", "cloudflare-dns.com", "mozilla.cloudflare-dns.com",
    "one.one.one.one", "dns.quad9.net", "doh.opendns.com", "dns.nextdns.io",
    "dns.adguard.com", "dns.adguard-dns.com", "doh.cleanbrowsing.org", "doh.pub",
    "dns.alidns.com", "chrome.cloudflare-dns.com", "doh.dns.sb", "dns.switch.ch",
]

BUILTIN_ADS_FALLBACK = [
    "doubleclick.net", "googlesyndication.com", "googleadservices.com", "adservice.google.com",
    "pagead2.googlesyndication.com", "admob.com", "app-measurement.com", "google-analytics.com",
    "googletagmanager.com", "ads.youtube.com", "applovin.com", "applvn.com", "unityads.unity3d.com",
    "ads.unity3d.com", "ironsrc.com", "vungle.com", "liftoff.io", "pangle.io", "pangle-global.com",
    "mintegral.com", "mbridge.com", "rayjump.com", "chartboost.com", "inmobi.com", "tapjoy.com",
    "startappservice.com", "start.io", "criteo.com", "taboola.com", "outbrain.com", "adnxs.com",
    "pubmatic.com", "rubiconproject.com", "openx.net", "amazon-adsystem.com", "adjust.com",
    "appsflyer.com", "branch.io", "mixpanel.com", "amplitude.com", "segment.io", "sentry.io",
    "popads.net", "propellerads.com", "adsterra.com", "monetag.com", "mgid.com", "exoclick.com",
    "speakol.com", "jubna.com", "arabyads.com", "adfalcon.com", "ads.hsoub.com",
    "an.facebook.com", "ads.tiktok.com", "analytics.tiktok.com", "log-va.tiktokv.com",
    "ad.xiaomi.com", "tracking.miui.com", "data.mistat.xiaomi.com",
]

# Known dedicated DoH resolver IPv4s (UDP/53 still passes to Fake-IP DNS; TCP/443 DoH is blocked)
BUILTIN_CIDR4 = [
    ("8.8.8.8/32", RF_DOH),
    ("8.8.4.4/32", RF_DOH),
    ("1.1.1.1/32", RF_DOH),
    ("1.0.0.1/32", RF_DOH),
    ("9.9.9.9/32", RF_DOH),
    ("149.112.112.112/32", RF_DOH),
]


def fmix64(x: int) -> int:
    x &= MASK64
    x = ((x ^ (x >> 30)) * 0xBF58476D1CE4E5B9) & MASK64
    x = ((x ^ (x >> 27)) * 0x94D049BB133111EB) & MASK64
    return (x ^ (x >> 31)) & MASK64


def hash64_domain(dom: str, seed: int) -> int:
    h = (0xCBF29CE484222325 ^ (seed & MASK64)) & MASK64
    for ch in dom.encode("ascii"):
        h = ((h ^ ch) * 0x100000001B3) & MASK64
    return fmix64(h)


def extract_domain(line: str) -> str | None:
    s = line.strip()
    if not s or s[0] in ("#", "!", ";", "[", "@", "|") and not s.startswith("||"):
        return None
    for sep in ("#", "!"):
        idx = s.find(sep)
        if idx >= 0:
            s = s[:idx].strip()
    if not s:
        return None
    if s.startswith("||"):
        s = s[2:]
        if "/" in s or "*" in s:
            return None
        if "$" in s:
            dom_part, mods = s.split("$", 1)
            if mods.strip().lower() != "important":
                return None
            s = dom_part
        if not s.endswith("^"):
            return None
        s = s[:-1]
    else:
        parts = s.split()
        if len(parts) >= 2 and parts[0] in ("0.0.0.0", "127.0.0.1", "::", "::1"):
            s = parts[1]
        elif len(parts) == 1:
            s = parts[0]
        else:
            return None
    s = s.strip().lower().strip(".")
    if s.startswith("*."):
        s = s[2:]
    if len(s) < 4 or len(s) > 250 or "." not in s:
        return None
    if not HOST_RE.match(s):
        return None
    if s.replace(".", "").isdigit():
        return None
    return s


def fetch_url(url, timeout: int = 25) -> str:
    import gzip as _gz
    import time as _tm
    import urllib.error as _uerr

    urls = (url,) if isinstance(url, str) else tuple(url)
    headers = {
        "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) MW-AdShieldBuilder/3.0",
        "Accept": "text/plain, */*;q=0.8",
        "Accept-Encoding": "gzip, identity",
    }
    last_err = None
    for idx, u in enumerate(urls, 1):
        for att in range(2):
            try:
                req = urllib.request.Request(u, headers=headers)
                with urllib.request.urlopen(req, timeout=timeout) as r:
                    raw = r.read(25 * 1024 * 1024)
                    enc = (r.headers.get("Content-Encoding") or "").lower()
                    if enc == "gzip" or raw[:2] == b"\x1f\x8b":
                        raw = _gz.decompress(raw)
                    body = raw.decode("utf-8", "ignore")
                    head = body.lstrip()[:64].lower()
                    if len(body.strip()) < 64 or head.startswith(("<!doctype html", "<html")):
                        last_err = RuntimeError(f"Invalid/HTML body from {u}")
                        break
                    if idx > 1:
                        print(f"    [i] fallback mirror #{idx} succeeded: {u.split('/')[2]}")
                    return body
            except _uerr.HTTPError as e:
                last_err = e
                if e.code in (429, 500, 502, 503, 504) and att == 0:
                    _tm.sleep(1.5)
                    continue
                break
            except Exception as e:
                last_err = e
                if att == 0:
                    _tm.sleep(1.0)
                    continue
                break
    raise last_err if last_err is not None else RuntimeError("All mirrors failed")


def prune_redundant_subdomains(rules: dict[str, int]) -> dict[str, int]:
    """Remove child.example.com if parent example.com already has >= same block flags and isn't whitelisted."""
    pruned = {}
    for dom, fl in rules.items():
        if fl & RF_WHITELIST:
            pruned[dom] = fl
            continue
        redundant = False
        dot = dom.find(".")
        while dot > 0 and (len(dom) - dot - 1) >= 4:
            parent = dom[dot + 1:]
            pfl = rules.get(parent)
            if pfl is not None:
                if pfl & RF_WHITELIST:
                    break
                if (pfl & fl) == fl:
                    redundant = True
                    break
            dot = dom.find(".", dot + 1)
        if not redundant:
            pruned[dom] = fl
    return pruned


def merge_cidr4(raw_cidrs: list[tuple[str, int]]) -> list[tuple[int, int, int]]:
    # MW_EXACT_SWEEPLINE_CIDR4_V1: Preserves exact bitmask per sub-range without flag bleed
    points: dict[int, list[int]] = {}
    for cidr_s, fl in raw_cidrs:
        try:
            net = ipaddress.IPv4Network(cidr_s.strip(), strict=False)
        except Exception:
            continue
        if not net.is_global or net.is_multicast:
            continue
        mask = fl & 0xFF
        if mask == 0:
            continue
        st = int(net.network_address)
        en_excl = int(net.broadcast_address) + 1
        d_st = points.get(st)
        if d_st is None:
            d_st = [0] * 8
            points[st] = d_st
        d_en = points.get(en_excl)
        if d_en is None:
            d_en = [0] * 8
            points[en_excl] = d_en
        for bit in range(8):
            if mask & (1 << bit):
                d_st[bit] += 1
                d_en[bit] -= 1
    if not points:
        return []
    coords = sorted(points.keys())
    counts = [0] * 8
    merged: list[list[int]] = []
    for idx in range(len(coords) - 1):
        pos = coords[idx]
        nxt = coords[idx + 1]
        delta = points[pos]
        cur_mask = 0
        for bit in range(8):
            counts[bit] += delta[bit]
            if counts[bit] > 0:
                cur_mask |= (1 << bit)
        if cur_mask == 0 or pos >= nxt:
            continue
        seg_en = nxt - 1
        if merged and merged[-1][2] == cur_mask and merged[-1][1] + 1 == pos:
            merged[-1][1] = seg_en
        else:
            merged.append([pos, seg_en, cur_mask])
    return [(a, b, c) for a, b, c in merged]


def build_binary(rules: dict[str, int], cidrs: list[tuple[int, int, int]], build_seq: int, hash_seed: int) -> bytes:
    h_map: dict[int, tuple[int, int]] = {}  # key56 -> (full_h, flags8)
    for dom, fl in rules.items():
        h = hash64_domain(dom, hash_seed)
        k56 = h & ~0xFF
        prev = h_map.get(k56)
        if prev is None:
            h_map[k56] = (h, fl & 0xFF)
        else:
            merged_fl = RF_WHITELIST if ((prev[1] | fl) & RF_WHITELIST) else ((prev[1] | fl) & 0xFF)
            h_map[k56] = (prev[0], merged_fl)

    sorted_keys = sorted(h_map.keys())
    hash_count = len(sorted_keys)

    bits_needed = max(512, hash_count * 10)
    bloom_blocks = max(1, math.ceil(bits_needed / 512))
    bloom_words = [0] * (bloom_blocks * 8)

    packed_hashes = []
    for k56 in sorted_keys:
        full_h, fl = h_map[k56]
        packed_hashes.append(k56 | fl)
        bidx = (full_h * bloom_blocks) >> 64
        h2 = fmix64(full_h ^ 0x9E3779B97F4A7C15)
        base_w = bidx << 3
        for i in range(6):
            bit = (h2 >> (i * 9)) & 511
            bloom_words[base_w + (bit >> 6)] |= (1 << (bit & 63))

    header_size = 56
    bloom_offset = header_size
    bloom_bytes = struct.pack(f"<{len(bloom_words)}Q", *bloom_words)
    hash_offset = bloom_offset + len(bloom_bytes)
    hash_bytes = struct.pack(f"<{hash_count}Q", *packed_hashes) if hash_count else b""
    cidr4_offset = hash_offset + len(hash_bytes)
    cidr_bytes = b"".join(struct.pack("<IIB3x", st, en, fl) for st, en, fl in cidrs)

    payload = bloom_bytes + hash_bytes + cidr_bytes
    crc = zlib.crc32(payload) & 0xFFFFFFFF

    hdr = struct.pack(
        "<IHHQQIIIIIIII",
        ADSHIELD_MAGIC,
        ADSHIELD_VERSION,
        0,
        build_seq,
        hash_seed,
        bloom_offset,
        bloom_blocks,
        hash_offset,
        hash_count,
        cidr4_offset,
        len(cidrs),
        crc,
        0,
    )
    assert len(hdr) == 56, f"Header size mismatch: {len(hdr)}"
    return hdr + payload


def self_verify_binary(blob: bytes, sample_checks: list[tuple[str, int]]) -> None:
    if len(blob) < 56:
        raise ValueError("Binary too short")
    magic, ver, _fl, seq, seed, boff, bblk, hoff, hcnt, coff, ccnt, crc, _res = struct.unpack("<IHHQQIIIIIIII", blob[:56])
    if magic != ADSHIELD_MAGIC or ver != ADSHIELD_VERSION:
        raise ValueError("Bad magic/version")
    calc_crc = zlib.crc32(blob[56:]) & 0xFFFFFFFF
    if calc_crc != crc:
        raise ValueError(f"CRC mismatch: {calc_crc:#x} != {crc:#x}")

    bloom = struct.unpack_from(f"<{bblk * 8}Q", blob, boff)
    hashes = struct.unpack_from(f"<{hcnt}Q", blob, hoff)

    for dom, expected_flag in sample_checks:
        h = hash64_domain(dom, seed)
        bidx = (h * bblk) >> 64
        h2 = fmix64(h ^ 0x9E3779B97F4A7C15)
        for i in range(6):
            bit = (h2 >> (i * 9)) & 511
            if (bloom[(bidx << 3) + (bit >> 6)] & (1 << (bit & 63))) == 0:
                raise ValueError(f"Bloom false negative for {dom}")
        k56 = h & ~0xFF
        lo, hi = 0, hcnt
        while lo < hi:
            mid = (lo + hi) >> 1
            if (hashes[mid] & ~0xFF) < k56:
                lo = mid + 1
            else:
                hi = mid
        if lo >= hcnt or (hashes[lo] & ~0xFF) != k56:
            raise ValueError(f"L2 missing {dom}")
        got_fl = hashes[lo] & 0xFF
        if (got_fl & expected_flag) == 0:
            raise ValueError(f"Flag mismatch for {dom}: got={got_fl:#x}, expected={expected_flag:#x}")


def main() -> int:
    ap = argparse.ArgumentParser(description="Build MW AdShield binary DB (adshield.bin)")
    ap.add_argument("--out", default="adshield.bin", help="Output binary path")
    ap.add_argument("--offline", action="store_true", help="Offline build using built-in + extra files only")
    ap.add_argument("--extra", action="append", default=[], help="Extra domain list file(s) to include as RF_ADS")
    ap.add_argument("--max-domains", type=int, default=160000, help="Safety cap on total domain rules")
    ap.add_argument("--gzip", action="store_true", help="Also emit <out>.gz for cloud transport")
    args = ap.parse_args()

    rules: dict[str, int] = {}
    for d in BUILTIN_ADS_FALLBACK:
        rules[d] = rules.get(d, 0) | RF_ADS
    for d in BUILTIN_DOH:
        rules[d] = rules.get(d, 0) | RF_DOH

    if not args.offline:
        for name, flag, url in ONLINE_SOURCES:
            try:
                raw = fetch_url(url)
                added = 0
                for line in raw.splitlines():
                    d = extract_domain(line)
                    if d:
                        prev = rules.get(d, 0)
                        if (prev & flag) == 0:
                            rules[d] = prev | flag
                            added += 1
                print(f"  [✓] {name}: +{added} دومين")
            except Exception as e:
                print(f"  [!] فشل تحميل {name}: {e}")

    for extra_path in args.extra:
        p = Path(extra_path)
        if p.is_file():
            added = 0
            for line in p.read_text(encoding="utf-8", errors="ignore").splitlines():
                d = extract_domain(line)
                if d:
                    rules[d] = rules.get(d, 0) | RF_ADS
                    added += 1
            print(f"  [✓] ملف محلي {p.name}: +{added} دومين")

    for w in HARD_WHITELIST:
        rules[w.strip().lower()] = RF_WHITELIST

    before_prune = len(rules)
    rules = prune_redundant_subdomains(rules)
    if len(rules) > args.max_domains:
        def prio(item):
            fl = item[1]
            if fl & RF_WHITELIST: return 0
            if fl & RF_MALWARE:   return 1
            if fl & RF_DOH:       return 2
            if fl & RF_ADS:       return 3
            return 4
        rules = dict(sorted(rules.items(), key=prio)[:args.max_domains])

    cidrs = merge_cidr4(BUILTIN_CIDR4)
    build_seq = int(time.time())
    hash_seed = int.from_bytes(hashlib.sha256(f"MW_ADSHIELD_V1|{build_seq}".encode()).digest()[:8], "little")

    blob = build_binary(rules, cidrs, build_seq, hash_seed)
    self_verify_binary(blob, [
        ("doubleclick.net", RF_ADS),
        ("dns.google", RF_DOH),
        ("syriatel.sy", RF_WHITELIST),
    ])

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_out = out_path.parent / (out_path.name + ".tmp")
    tmp_out.write_bytes(blob)
    tmp_out.replace(out_path)

    sha256_hex = hashlib.sha256(blob).hexdigest()
    gz_info = ""
    if args.gzip:
        gz_bytes = gzip.compress(blob, compresslevel=9)
        gz_path = Path(str(out_path) + ".gz")
        gz_tmp = gz_path.parent / (gz_path.name + ".tmp")
        gz_tmp.write_bytes(gz_bytes)
        gz_tmp.replace(gz_path)
        gz_info = f" | gz={len(gz_bytes)/1024:.1f} KB"

    print(f"[✓] تم بناء وتدقيق {out_path} بنجاح:")
    print(f"    • القواعد: {len(rules):,} (قبل التشذيب: {before_prune:,}) | CIDR4: {len(cidrs)}")
    print(f"    • الحجم: {len(blob)/1024:.1f} KB{gz_info} | seq={build_seq}")
    print(f"    • SHA-256: {sha256_hex[:24]}...")
    return 0


if __name__ == "__main__":
    sys.exit(main())
