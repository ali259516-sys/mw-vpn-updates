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
MAX_BIN_BYTES    = 5_600_000   # Strictly below 6 MB native app safety cap
MIN_ONLINE_RULES = 20_000      # Abort online publish if upstream sources collapse

RF_ADS       = 1 << 0
RF_TRACKER   = 1 << 1
RF_MALWARE   = 1 << 2
RF_DOH       = 1 << 3
RF_WHITELIST = 1 << 7

MASK64 = (1 << 64) - 1
HOST_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$")

# Curated DNS-safe online sources (zero cosmetic/path false positives)
ONLINE_SOURCES = [
    ("AdGuard_DNS",     RF_ADS,     "https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt"),
    ("HaGeZi_Light",    RF_ADS,     "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/domains/light.txt"),
    ("HaGeZi_Multi",    RF_TRACKER, "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/domains/multi.txt"),
    ("HaGeZi_TIF_Mini", RF_MALWARE, "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/domains/tif.mini.txt"),
    ("HaGeZi_DoH",      RF_DOH,     "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/domains/doh.txt"),
]

# Hard Syria + Banking + Gaming + MW Cloud Infrastructure Allowlist (never blocked)
HARD_WHITELIST = [
    "google.com", "googleapis.com", "gstatic.com", "youtube.com", "googlevideo.com",
    "ytimg.com", "play.googleapis.com", "gvt1.com", "gvt2.com",
    "whatsapp.com", "whatsapp.net", "telegram.org", "t.me", "cdn-telegram.org",
    "github.com", "githubusercontent.com", "gitlab.com", "jsdelivr.net", "cloudflare.com",
    "apple.com", "icloud.com", "microsoft.com", "live.com", "outlook.com",
    "pubgmobile.com", "igamecj.com", "proximabeta.com", "gcloudsdk.com",
    "tencent.com", "qq.com", "epicgames.com", "supercell.com", "riotgames.com",
    "syriatel.sy", "mtnsyr.com", "ecash-sy.com", "fatora.sy", "syriatelcash.sy",
    "shamcash.com", "bbsfbank.com", "sgb.sy",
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


def fetch_url(url: str, timeout: int = 25, attempts: int = 3) -> str:
    last_err: Exception | None = None
    for i in range(1, attempts + 1):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "MW-AdShieldBuilder/1.2"})
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return r.read(25 * 1024 * 1024).decode("utf-8", "ignore")
        except Exception as e:
            last_err = e
            if i < attempts:
                time.sleep(i * 2)
    raise last_err if last_err else RuntimeError(f"Failed fetching {url}")


def prune_redundant_subdomains(rules: dict[str, int]) -> dict[str, int]:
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
    events = []
    for cidr_s, fl in raw_cidrs:
        try:
            net = ipaddress.IPv4Network(cidr_s.strip(), strict=False)
        except Exception:
            continue
        if net.is_private or net.is_loopback or net.is_multicast or net.is_reserved:
            continue
        st = int(net.network_address)
        en = int(net.broadcast_address)
        events.append((st, en, fl & 0xFF))
    if not events:
        return []
    events.sort(key=lambda x: (x[0], x[1]))
    merged = [list(events[0])]
    for st, en, fl in events[1:]:
        last = merged[-1]
        if st <= last[1] + 1 and fl == last[2]:
            if en > last[1]:
                last[1] = en
        elif st <= last[1]:
            last[2] |= fl
            if en > last[1]:
                last[1] = en
        else:
            merged.append([st, en, fl])
    return [(a, b, c) for a, b, c in merged]


def build_binary(rules: dict[str, int], cidrs: list[tuple[int, int, int]], build_seq: int, hash_seed: int) -> bytes:
    h_map: dict[int, tuple[int, int]] = {}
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
    if len(blob) > MAX_BIN_BYTES:
        raise ValueError(f"Binary exceeds safety limit: {len(blob)} > {MAX_BIN_BYTES}")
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

    sources_ok = 0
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
                if added > 0:
                    sources_ok += 1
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
    if (not args.offline) and (sources_ok < 2 or len(rules) < MIN_ONLINE_RULES):
        print(f"[ABORT] عدد المصادر ({sources_ok}) أو القواعد ({len(rules)}) أقل من الحد الآمن ({MIN_ONLINE_RULES})!", file=sys.stderr)
        return 1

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
        ("shamcash.com", RF_WHITELIST),
        ("mw-ctrl-mirror2.syria148421.workers.dev", RF_WHITELIST),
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
