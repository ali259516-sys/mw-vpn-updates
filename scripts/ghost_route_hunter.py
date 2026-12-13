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
import sys
import tempfile
import time
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone

TARGETS = [
    # Priority Canada
    "CA",
    # Asia (10 countries)
    "SG", "JP", "KR", "HK", "TW", "IN", "AE", "MY", "ID", "TH",
    # Africa (6 countries)
    "ZA", "EG", "MA", "KE", "NG", "TN",
    # South America & LATAM (6 countries)
    "BR", "CL", "AR", "CO", "PE", "MX",
    # Global Clean & Fast Reserves (7 countries)
    "PL", "AU", "US", "GB", "CH", "NL", "DE",
]
TARGET_SET = set(TARGETS)
RARE_TARGETS = {
    "PL", "IN", "AE", "MY", "ID", "TH",
    "ZA", "EG", "MA", "KE", "NG", "TN",
    "BR", "CL", "AR", "CO", "PE", "MX",
    "AU",
}
COUNTRY_NAMES = {
    "CA": "Canada",
    "SG": "Singapore", "JP": "Japan", "KR": "South Korea", "HK": "Hong Kong", "TW": "Taiwan",
    "IN": "India", "AE": "UAE", "MY": "Malaysia", "ID": "Indonesia", "TH": "Thailand",
    "ZA": "South Africa", "EG": "Egypt", "MA": "Morocco", "KE": "Kenya", "NG": "Nigeria", "TN": "Tunisia",
    "BR": "Brazil", "CL": "Chile", "AR": "Argentina", "CO": "Colombia", "PE": "Peru", "MX": "Mexico",
    "PL": "Poland", "AU": "Australia", "US": "United States", "GB": "United Kingdom",
    "CH": "Switzerland", "NL": "Netherlands", "DE": "Germany",
}
COUNTRY_HINTS = {
    "CA": ("canada", "montreal", "toronto", "vancouver", "quebec", "ottawa", "calgary", "🇨🇦", "加拿大", "канад", "كندا"),
    "SG": ("singapore", "🇸🇬", "新加坡", "сингапур", "سنغافورة"),
    "JP": ("japan", "tokyo", "osaka", "saitama", "nagoya", "fukuoka", "sapporo", "🇯🇵", "日本", "япон", "اليابان"),
    "KR": ("korea", "seoul", "busan", "incheon", "chuncheon", "daegu", "🇰🇷", "韩国", "南韩", "коре", "كوريا"),
    "HK": ("hong kong", "hongkong", "🇭🇰", "香港", "гонконг", "هونغ كونغ"),
    "TW": ("taiwan", "taipei", "kaohsiung", "🇹🇼", "台湾", "тайван", "تايوان"),
    "IN": ("india", "mumbai", "bangalore", "bengaluru", "chennai", "delhi", "hyderabad", "pune", "kolkata", "🇮🇳", "印度", "инди", "الهند"),
    "AE": ("emirates", "dubai", "abudhabi", "abu dhabi", "sharjah", "🇦🇪", "阿联酋", "迪拜", "дубай", "الإمارات", "دبي"),
    "MY": ("malaysia", "kuala lumpur", "penang", "johor", "🇲🇾", "马来西亚", "малайз", "ماليزيا"),
    "ID": ("indonesia", "jakarta", "surabaya", "bandung", "batam", "🇮🇩", "印度尼西亚", "印尼", "индонез", "إندونيسيا"),
    "TH": ("thailand", "bangkok", "chiang mai", "🇹🇭", "泰国", "таиланд", "تايلاند"),
    "ZA": ("south africa", "johannesburg", "cape town", "durban", "pretoria", "🇿🇦", "南非", "юар", "جنوب أفريقيا"),
    "EG": ("egypt", "cairo", "alexandria", "giza", "🇪🇬", "埃及", "егип", "مصر"),
    "MA": ("morocco", "casablanca", "rabat", "marrakech", "tangier", "🇲🇦", "摩洛哥", "марокк", "المغرب"),
    "KE": ("kenya", "nairobi", "mombasa", "🇰🇪", "肯尼亚", "кени", "كينيا"),
    "NG": ("nigeria", "lagos", "abuja", "🇳🇬", "尼日利亚", "нигер", "نيجيريا"),
    "TN": ("tunisia", "tunis", "sfax", "🇹🇳", "突尼斯", "тунис", "تونس"),
    "BR": ("brazil", "brasil", "paulo", "rio de janeiro", "fortaleza", "curitiba", "vinhedo", "🇧🇷", "巴西", "бразил", "البرازيل"),
    "CL": ("chile", "santiago", "valparaiso", "🇨🇱", "智利", "чили", "تشيلي"),
    "AR": ("argentina", "buenos aires", "cordoba", "mendoza", "🇦🇷", "阿根廷", "аргентин", "الأرجنتين"),
    "CO": ("colombia", "bogota", "medellin", "cali", "barranquilla", "🇨🇴", "哥伦比亚", "колумб", "كولومبيا"),
    "PE": ("peru", "lima", "arequipa", "🇵🇪", "秘鲁", "перу", "بيرو"),
    "MX": ("mexico", "guadalajara", "monterrey", "queretaro", "🇲🇽", "墨西哥", "мексик", "المكسيك"),
    "PL": ("poland", "warsaw", "krakow", "gdansk", "wroclaw", "poznan", "🇵🇱", "波兰", "польш", "بولندا"),
    "AU": ("australia", "sydney", "melbourne", "brisbane", "perth", "🇦🇺", "澳大利亚", "澳洲", "австрал", "أستراليا"),
    "US": ("united states", "america", "new york", "los angeles", "dallas", "chicago", "seattle", "miami", "silicon", "ashburn", "🇺🇸", "美国", "сша", "أمريكا"),
    "GB": ("united kingdom", "britain", "london", "manchester", "england", "🇬🇧", "英国", "великобрит", "بريطانيا"),
    "CH": ("switzerland", "zurich", "geneva", "basel", "🇨🇭", "瑞士", "швейцар", "سويسرا"),
    "NL": ("netherlands", "holland", "amsterdam", "rotterdam", "🇳🇱", "荷兰", "нидерланд", "هولندا"),
    "DE": ("germany", "frankfurt", "berlin", "munich", "nuremberg", "falkenstein", "🇩🇪", "德国", "герман", "ألمانيا"),
}
ISO_RE = re.compile(
    r"(?<![a-z])(ca|sg|jp|kr|hk|tw|in|ae|my|id|th|za|eg|ma|ke|ng|tn|br|cl|ar|co|pe|mx|pl|au|us|gb|uk|ch|nl|de)(?![a-z])",
    re.I,
)

GENERIC_SNIS = {
    "", "cloudflare.com", "www.cloudflare.com", "google.com", "www.google.com",
    "microsoft.com", "apple.com", "amazon.com", "bing.com", "speed.cloudflare.com",
    "fastly.net", "cloudfront.net", "cdn.jsdelivr.net", "github.com",
}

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

# Layer 1: Live 2026 Meta-Directories (automatically yield 500-900+ fresh subscription URLs!)
META_DIRECTORIES = [
    "https://raw.githubusercontent.com/mehdirzfx/v2ray-sub/main/README.md",
    "https://raw.githubusercontent.com/Kolandone/v2raycollector/main/Sources.json",
    "https://raw.githubusercontent.com/patterniha/Free-Configs/main/sources.txt",
    "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/scripts/sources.py",
    "https://raw.githubusercontent.com/Leadaxe/LxBox/main/docs/PUBLIC_SOURCES.md",
    "https://raw.githubusercontent.com/sakha1370/OpenRay/main/README.md",
    "https://raw.githubusercontent.com/mahdibland/V2RayAggregator/master/README.md",
]

# Layer 2: Curated Rare-Country & High-Yield 2026 Seeds (140+ direct endpoints)
SEED_SOURCES = [
    # --- Live-Verified High-Yield Telegram Channels (Curated V3.2.1) ---
    "https://t.me/s/prrofile_purple",
    "https://t.me/s/outline_vpn",
    "https://t.me/s/v2rayng3",
    "https://t.me/s/v2rayng_matsuri",
    "https://t.me/s/hope_net",
    "https://t.me/s/v2ray_alpha",
    "https://t.me/s/meliproxyy",
    "https://t.me/s/v2ray_swhil",
    "https://t.me/s/meli_proxyy",
    "https://t.me/s/surfboardv2ray",
    "https://t.me/s/proxymtalpha",
    "https://t.me/s/freev2rays",
    "https://t.me/s/freakconfig",
    "https://t.me/s/v2ray_outlineir",
    "https://t.me/s/v2ray_free_conf",
    # === Global v5.0 Expansion Seeds (Asia, Africa, LATAM, Canada & Clean World) ===
    "https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/country/v2ray-base64-SG.txt",
    "https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/country/v2ray-base64-HK.txt",
    "https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/country/v2ray-base64-TW.txt",
    "https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/country/v2ray-base64-AE.txt",
    "https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/country/v2ray-base64-MY.txt",
    "https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/country/v2ray-base64-ID.txt",
    "https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/country/v2ray-base64-TH.txt",
    "https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/country/v2ray-base64-MX.txt",
    "https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/country/v2ray-base64-PE.txt",
    "https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/country/v2ray-base64-AU.txt",
    "https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/country/v2ray-base64-US.txt",
    "https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/country/v2ray-base64-GB.txt",
    "https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/country/v2ray-base64-CH.txt",
    "https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/country/v2ray-base64-NL.txt",
    "https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/country/v2ray-base64-DE.txt",
    "https://raw.githubusercontent.com/Danialsamadi/v2go/main/Splitted-By-Country/SG.txt",
    "https://raw.githubusercontent.com/Danialsamadi/v2go/main/Splitted-By-Country/HK.txt",
    "https://raw.githubusercontent.com/Danialsamadi/v2go/main/Splitted-By-Country/TW.txt",
    "https://raw.githubusercontent.com/Danialsamadi/v2go/main/Splitted-By-Country/AE.txt",
    "https://raw.githubusercontent.com/Danialsamadi/v2go/main/Splitted-By-Country/MY.txt",
    "https://raw.githubusercontent.com/Danialsamadi/v2go/main/Splitted-By-Country/ID.txt",
    "https://raw.githubusercontent.com/Danialsamadi/v2go/main/Splitted-By-Country/TH.txt",
    "https://raw.githubusercontent.com/Danialsamadi/v2go/main/Splitted-By-Country/MX.txt",
    "https://raw.githubusercontent.com/Danialsamadi/v2go/main/Splitted-By-Country/AU.txt",
    "https://raw.githubusercontent.com/Danialsamadi/v2go/main/Splitted-By-Country/US.txt",
    "https://raw.githubusercontent.com/Danialsamadi/v2go/main/Splitted-By-Country/GB.txt",
    "https://raw.githubusercontent.com/Danialsamadi/v2go/main/Splitted-By-Country/CH.txt",
    "https://raw.githubusercontent.com/Danialsamadi/v2go/main/Splitted-By-Country/NL.txt",
    "https://raw.githubusercontent.com/Danialsamadi/v2go/main/Splitted-By-Country/DE.txt",
    "https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/main/Countries/Singapore.txt",
    "https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/main/Countries/Hong_Kong.txt",
    "https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/main/Countries/Taiwan.txt",
    "https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/main/Countries/United_Arab_Emirates.txt",
    "https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/main/Countries/Malaysia.txt",
    "https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/main/Countries/Indonesia.txt",
    "https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/main/Countries/Thailand.txt",
    "https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/main/Countries/Mexico.txt",
    "https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/main/Countries/Australia.txt",
    "https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/main/Countries/Switzerland.txt",
    # rtwo2/FastNodes (Global 2026 Aggregator — Country + Protocol + Top)
    # Au1rxx/free-vpn-subscriptions (Live-verified per-country & global)
    "https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/country/v2ray-base64-PL.txt",
    "https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/country/v2ray-base64-IN.txt",
    "https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/country/v2ray-base64-CA.txt",
    "https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/country/v2ray-base64-JP.txt",
    "https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/country/v2ray-base64-KR.txt",
    "https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/country/v2ray-base64-BR.txt",
    "https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/country/v2ray-base64-CL.txt",
    "https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/country/v2ray-base64-AR.txt",
    "https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/country/v2ray-base64-CO.txt",
    "https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/country/v2ray-base64-ZA.txt",
    "https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/country/v2ray-base64-EG.txt",
    "https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/all-verified/v2ray-base64-0001.txt",
    "https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/all-verified/v2ray-base64-0002.txt",
    # Proven 2026 High-Yield Heavy Hitters
    "https://raw.githubusercontent.com/Delta-Kronecker/V2ray-Config/main/config/all_configs.txt",
    "https://raw.githubusercontent.com/snakem982/proxypool/main/source/v2ray-2.txt",
    "https://raw.githubusercontent.com/snakem982/proxypool/main/source/v2ray.txt",
    "https://raw.githubusercontent.com/free-nodes/v2rayfree/main/sub",
    "https://raw.githubusercontent.com/LalatinaHub/LatinaSub/main/result/sub",
    "https://raw.githubusercontent.com/mahsanet/MahsaFreeConfig/main/mci/sub_1.txt",
    "https://raw.githubusercontent.com/mahsanet/MahsaFreeConfig/main/mtn/sub_1.txt",
    "https://raw.githubusercontent.com/Danialsamadi/v2go/main/AllConfigsSub.txt",
    "https://raw.githubusercontent.com/Danialsamadi/v2go/main/Sub1.txt",
    "https://raw.githubusercontent.com/Danialsamadi/v2go/main/Sub2.txt",
    "https://raw.githubusercontent.com/Danialsamadi/v2go/main/Splitted-By-Country/PL.txt",
    "https://raw.githubusercontent.com/Danialsamadi/v2go/main/Splitted-By-Country/IN.txt",
    "https://raw.githubusercontent.com/Danialsamadi/v2go/main/Splitted-By-Country/CA.txt",
    "https://raw.githubusercontent.com/Danialsamadi/v2go/main/Splitted-By-Country/JP.txt",
    "https://raw.githubusercontent.com/Danialsamadi/v2go/main/Splitted-By-Country/KR.txt",
    "https://raw.githubusercontent.com/Danialsamadi/v2go/main/Splitted-By-Country/BR.txt",
    "https://raw.githubusercontent.com/Danialsamadi/v2go/main/Splitted-By-Country/ZA.txt",
    "https://raw.githubusercontent.com/Danialsamadi/v2go/main/Splitted-By-Country/CL.txt",
    "https://raw.githubusercontent.com/Danialsamadi/v2go/main/Splitted-By-Country/AR.txt",
    "https://raw.githubusercontent.com/Danialsamadi/v2go/main/Splitted-By-Country/CO.txt",
    # SoliSpirit & ShatakVPN & OpenRay (All 14 target countries)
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
    "https://raw.githubusercontent.com/ShatakVPN/ConfigForge-V2Ray/main/configs/ma/all.txt",
    "https://raw.githubusercontent.com/sakha1370/OpenRay/main/output_iran/PL.txt",
    "https://raw.githubusercontent.com/sakha1370/OpenRay/main/output_iran/JP.txt",
    "https://raw.githubusercontent.com/sakha1370/OpenRay/main/output_iran/KR.txt",
    "https://raw.githubusercontent.com/sakha1370/OpenRay/main/output_iran/BR.txt",
    "https://raw.githubusercontent.com/sakha1370/OpenRay/main/output_iran/IN.txt",
    "https://raw.githubusercontent.com/sakha1370/OpenRay/main/output_iran/CA.txt",
    "https://raw.githubusercontent.com/sakha1370/OpenRay/main/output_iran/ZA.txt",
    # Independent Global Multi-Protocol Collectors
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
    "https://raw.githubusercontent.com/lagzian/new-configs-collector/main/protocols/vless",
    "https://raw.githubusercontent.com/lagzian/new-configs-collector/main/protocols/vmess",
    "https://raw.githubusercontent.com/lagzian/new-configs-collector/main/protocols/trojan",
    "https://raw.githubusercontent.com/lagzian/new-configs-collector/main/protocols/ss",
    "https://raw.githubusercontent.com/sevcator/5ubscrpt10n/main/protocols/vl.txt",
    "https://raw.githubusercontent.com/sevcator/5ubscrpt10n/main/protocols/vm.txt",
    "https://raw.githubusercontent.com/sevcator/5ubscrpt10n/main/protocols/tr.txt",
    "https://raw.githubusercontent.com/sevcator/5ubscrpt10n/main/protocols/ss.txt",
    "https://raw.githubusercontent.com/vpei/Free-Node-Merge/main/o/node.txt",
    "https://raw.githubusercontent.com/ripaojiedian/freenode/main/sub",
    "https://raw.githubusercontent.com/ermaozi/get_subscribe/main/subscribe/v2ray.txt",
    "https://raw.githubusercontent.com/Leon406/SubCrawler/main/sub/share/v2",
    "https://raw.githubusercontent.com/tbbatbb/Proxy/master/dist/v2ray.config.txt",
    "https://raw.githubusercontent.com/Pawdroid/Free-servers/main/sub",
    "https://raw.githubusercontent.com/ALIILAPRO/v2rayNG-Config/main/server.txt",
    "https://raw.githubusercontent.com/barry-far/V2ray-Config/main/Splitted-By-Protocol/ss.txt",
    "https://raw.githubusercontent.com/barry-far/V2ray-Config/main/Splitted-By-Protocol/trojan.txt",
    "https://raw.githubusercontent.com/barry-far/V2ray-Config/main/Splitted-By-Protocol/vmess.txt",
    "https://raw.githubusercontent.com/barry-far/V2ray-Config/main/Splitted-By-Protocol/vless.txt",
    "https://raw.githubusercontent.com/mahdibland/V2RayAggregator/master/sub/splitted/vless.txt",
    "https://raw.githubusercontent.com/mahdibland/V2RayAggregator/master/sub/splitted/trojan.txt",
    "https://raw.githubusercontent.com/mahdibland/V2RayAggregator/master/sub/splitted/vmess.txt",
    "https://raw.githubusercontent.com/mahdibland/V2RayAggregator/master/sub/splitted/ss.txt",
    "https://raw.githubusercontent.com/aiboboxx/v2rayfree/main/v2",
    "https://raw.githubusercontent.com/mfuu/v2ray/master/v2ray",
    "https://raw.githubusercontent.com/roosterkid/openproxylist/main/V2RAY_RAW.txt",
    "https://raw.githubusercontent.com/peasoft/NoMoreWalls/master/list_raw.txt",
    "https://raw.githubusercontent.com/MatinGhanbari/v2ray-configs/main/subscriptions/v2ray/all_sub.txt",
    "https://raw.githubusercontent.com/MatinGhanbari/v2ray-configs/main/subscriptions/v2ray/super-sub.txt",
    "https://raw.githubusercontent.com/mohamadfg-dev/telegram-v2ray-configs-collector/main/category/vless.txt",
    "https://raw.githubusercontent.com/mohamadfg-dev/telegram-v2ray-configs-collector/main/category/vmess.txt",
    "https://raw.githubusercontent.com/mohamadfg-dev/telegram-v2ray-configs-collector/main/category/trojan.txt",
    "https://raw.githubusercontent.com/mohamadfg-dev/telegram-v2ray-configs-collector/main/category/ss.txt",
]

RAW_URL_RE = re.compile(r"https://(?:raw\.githubusercontent\.com|cdn\.jsdelivr\.net/gh)/[A-Za-z0-9_.\-/@%+]+")
SKIP_URL_KW = (
    ".json", ".md", ".py", ".sh", ".js", ".ts", ".png", ".jpg", ".svg", ".zip", ".gz", ".exe",
    "singbox", "sing-box", "wireguard", "warp", "hysteria", "hy2", "tuic",
    "/ssr", "ssr.txt", "everything", "archive", "broken", "dead", "readme", "license", "vip_clean.txt", "route_pool",
)

GEO_CSV_URLS = [
    "https://cdn.jsdelivr.net/gh/sapics/ip-location-db@main/geolite2-country/geolite2-country-ipv4.csv",
    "https://raw.githubusercontent.com/sapics/ip-location-db/main/geolite2-country/geolite2-country-ipv4.csv",
]

SS2022_KEY_LEN = {
    "2022-blake3-aes-128-gcm": (16, True),
    "2022-blake3-aes-256-gcm": (32, True),
    "2022-blake3-chacha20-poly1305": (32, False),
}
ALLOWED_SS = {"aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305"} | set(SS2022_KEY_LEN.keys())
IPV4_ONLY_RE = re.compile(r"^\d+\.\d+\.\d+\.\d+$")
UUID_HEX32_RE = re.compile(r"^[0-9a-fA-F]{32}$")


def _b64_decode_flex_bytes(s: str):
    c = re.sub(r"\s+", "", s or "").replace("-", "+").replace("_", "/")
    if not c or (len(c) % 4) == 1:
        return None
    if len(c) % 4:
        c += "=" * (4 - (len(c) % 4))
    try:
        return base64.b64decode(c, validate=True)
    except Exception:
        return None


def _b64_decode_flex_str(s: str) -> str:
    raw = _b64_decode_flex_bytes(s)
    return raw.decode("utf-8", "ignore") if raw is not None else ""


def is_valid_uuid_str(u: str) -> bool:
    return bool(u and UUID_HEX32_RE.match(u.replace("-", "")))


def sanitize_grpc_service(raw: str) -> str:
    s = (raw or "").strip()
    s = s.split("?", 1)[0].split("#", 1)[0].replace("|", "").replace(" ", "").strip("/")
    return s or "GunService"


def normalize_ss2022_psk(method: str, pwd: str):
    spec = SS2022_KEY_LEN.get(method)
    if not spec:
        return pwd
    need_len, allow_eih = spec
    parts = pwd.split(":")
    if not (1 <= len(parts) <= 5) or (not allow_eih and len(parts) != 1):
        return None
    norm = []
    for p in parts:
        dec = _b64_decode_flex_bytes(p)
        if dec is None or len(dec) != need_len:
            return None
        norm.append(base64.b64encode(dec).decode("ascii"))
    return ":".join(norm)
VALID_FPS = {"chrome", "firefox", "safari", "ios", "android", "edge", "360", "qq", "random", "randomized"}
SINGBOX_BIN = os.environ.get("SINGBOX_BIN", "sing-box")
OUT_DIR = os.environ.get("ROUTE_OUT_DIR", "/tmp/route_out")
MAX_PER_COUNTRY = 6
MAX_ACTIVE_SOURCES = 480
MAX_READ_BYTES = 2_800_000


def is_cdn_anycast_ip(ip_str):
    if not ip_str:
        return False
    try:
        addr = ipaddress.ip_address(ip_str)
        return any(addr in net for net in CDN_ANYCAST_NETS)
    except ValueError:
        return False


def http_get(url, timeout=12, max_bytes=MAX_READ_BYTES, extra_headers=None):
    hdrs = {"User-Agent": "Mozilla/5.0 MW-GhostHunter/4.0"}
    if extra_headers:
        hdrs.update(extra_headers)
    req = urllib.request.Request(url, headers=hdrs)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read(max_bytes).decode("utf-8", errors="ignore")


def normalize_sub_url(u):
    u = u.strip().rstrip(".,;)>\"'`]")
    if "/refs/heads/" in u:
        u = u.replace("/refs/heads/", "/")
    return u


def is_useful_sub_url(u):
    if not u.startswith("https://") or len(u) < 35 or len(u) > 260:
        return False
    low = u.lower()
    if any(k in low for k in SKIP_URL_KW):
        return False
    if "raw.githubusercontent.com/" in low:
        parts = u.split("raw.githubusercontent.com/", 1)[1].split("/")
        if len(parts) < 4:
            return False
    return True


def load_sources_state():
    repo_slug = os.environ.get("GITHUB_REPOSITORY", "").strip()
    if not repo_slug:
        return {}
    try:
        raw = http_get(f"https://raw.githubusercontent.com/{repo_slug}/route-pool/ghost_sources_state.json", timeout=10)
        obj = json.loads(raw)
        return obj if isinstance(obj, dict) else {}
    except Exception:
        return {}


def load_prev_route_pool():
    repo_slug = os.environ.get("GITHUB_REPOSITORY", "").strip()
    if not repo_slug:
        return {}
    try:
        raw = http_get(f"https://raw.githubusercontent.com/{repo_slug}/route-pool/route_pool.json", timeout=12)
        obj = json.loads(raw)
        return obj if isinstance(obj, dict) else {}
    except Exception:
        return {}


def compute_ghost_mtbf_score(ok_runs: int, fail_runs: int, streak: int, ewma_kbps: int, ewma_ttfb: int) -> int:
    ok_r = max(0, int(ok_runs or 0))
    fl_r = max(0, int(fail_runs or 0))
    st_r = max(0, int(streak or 0))
    spd = max(0, int(ewma_kbps or 0))
    rtt = max(1, int(ewma_ttfb or 1200))
    reliability = (ok_r + 1.0) / (ok_r + fl_r + 2.0)
    longevity = min(1.0, st_r / 8.0)
    perf_spd = min(1.0, spd / 1200.0)
    perf_rtt = max(0.0, min(1.0, (2500.0 - rtt) / 2100.0))
    score = int(round(45.0 * reliability + 30.0 * longevity + 15.0 * perf_spd + 10.0 * perf_rtt))
    return max(0, min(100, score))


def ghost_mtbf_key(uri: str, cc: str, ip: str) -> str:
    ident = extract_identity_fields(uri or "")
    if ident:
        return f"{cc}|{ip}|{'|'.join(str(x) for x in ident)}"
    return f"{cc}|{ip}|{(uri or '').split('#', 1)[0]}" 


def discover_meta_and_github_sources(prev_state):
    """Layer 1 + Layer 2 + Layer 3: Auto-discovers 400-1000+ fresh subscription URLs globally."""
    discovered = []
    seen = set()

    def _add(u, priority=2):
        nu = normalize_sub_url(u)
        if not is_useful_sub_url(nu):
            return
        if nu not in seen:
            seen.add(nu)
            discovered.append((priority, nu))

    # 1) Always seed curated high-yield & rare-country feeds at priority 0
    for s in SEED_SOURCES:
        _add(s, priority=0)

    # 2) Crawl live 2026 Meta-Directories (e.g. mehdirzfx/v2ray-sub with 584+ links!)
    meta_found = 0
    def _crawl_meta(url):
        try:
            txt = http_get(url, timeout=14, max_bytes=1_800_000)
            return RAW_URL_RE.findall(txt)
        except Exception:
            return []

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
        for urls in ex.map(_crawl_meta, META_DIRECTORIES):
            for u in urls:
                before = len(seen)
                _add(u, priority=1)
                if len(seen) > before:
                    meta_found += 1

    # 3) Autonomous GitHub API Search for freshly updated V2Ray/SS/Trojan/VMess repos (last 14 days)
    gh_found = 0
    gh_tok = os.environ.get("GITHUB_TOKEN", "").strip()
    if gh_tok:
        since = (datetime.now(timezone.utc) - timedelta(days=14)).strftime("%Y-%m-%d")
        queries = [
            f"v2ray configs sub pushed:>{since}",
            f"shadowsocks vmess trojan vless sub pushed:>{since}",
            f"v2ray-configs countries pushed:>{since}",
            f"free-v2ray subscriptions pushed:>{since}",
        ]
        hdrs = {
            "Authorization": f"Bearer {gh_tok}",
            "Accept": "application/vnd.github+json",
            "User-Agent": "MW-GhostHunter/4.0",
        }
        candidate_repos = []
        repo_seen = set()
        for q in queries:
            try:
                api_url = (
                    "https://api.github.com/search/repositories?q="
                    + urllib.parse.quote(q)
                    + "&sort=updated&order=desc&per_page=18"
                )
                data = json.loads(http_get(api_url, timeout=10, max_bytes=500_000, extra_headers=hdrs))
                for it in data.get("items", []):
                    full = it.get("full_name", "")
                    br = it.get("default_branch", "main") or "main"
                    if full and full not in repo_seen and full.lower() != os.environ.get("GITHUB_REPOSITORY", "").lower():
                        repo_seen.add(full)
                        candidate_repos.append((full, br))
            except Exception:
                continue

        # Inspect top 24 fresh repos' root trees to find real raw config files automatically
        def _inspect_repo(pair):
            full, br = pair
            found = []
            try:
                tr_url = f"https://api.github.com/repos/{full}/git/trees/{br}?recursive=1"
                tr = json.loads(http_get(tr_url, timeout=8, max_bytes=400_000, extra_headers=hdrs))
                for node in tr.get("tree", [])[:350]:
                    if node.get("type") != "blob":
                        continue
                    p = node.get("path", "")
                    pl = p.lower()
                    if any(k in pl for k in SKIP_URL_KW):
                        continue
                    if any(k in pl for k in ("sub", "v2ray", "vless", "vmess", "trojan", "ss", "shadowsocks", "config", "poland", "brazil", "india", "africa", "japan", "korea", "canada", "pl.txt", "br.txt", "za.txt", "in.txt")):
                        if pl.endswith(".txt") or "/" in p and "." not in p.rsplit("/", 1)[-1]:
                            found.append(f"https://raw.githubusercontent.com/{full}/{br}/{p}")
                            if len(found) >= 6:
                                break
            except Exception:
                pass
            return found

        with concurrent.futures.ThreadPoolExecutor(max_workers=10) as ex:
            for flist in ex.map(_inspect_repo, candidate_repos[:24]):
                for u in flist:
                    before = len(seen)
                    _add(u, priority=2)
                    if len(seen) > before:
                        gh_found += 1

    # 4) Apply smart health ranking & 24h quarantine for dead URLs
    now_ts = int(time.time())
    active_list = []
    quarantined = 0
    for prio, url in discovered:
        st = prev_state.get(url, {})
        q_until = int(st.get("quarantine_until", 0) or 0)
        if q_until > now_ts and prio > 0:
            quarantined += 1
            continue
        rare_hits = int(st.get("rare_hits", 0) or 0)
        ok_cnt = int(st.get("ok", 0) or 0)
        # Prioritize rare-country champions and proven seeds
        rank_key = (0 if rare_hits > 0 else 1, prio, -rare_hits, -ok_cnt)
        active_list.append((rank_key, url))

    active_list.sort(key=lambda x: x[0])
    final_urls = [u for _, u in active_list[:MAX_ACTIVE_SOURCES]]
    print(
        f"[DISCOVERY] Total pool={len(discovered)} (seeds={len(SEED_SOURCES)}, meta={meta_found}, "
        f"github_live={gh_found}, quarantined={quarantined}) -> harvesting top {len(final_urls)} active sources!"
    )
    return final_urls, len(discovered), meta_found, gh_found


def extract_identity_fields(uri):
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
                up = urllib.parse.unquote(up.strip())
                if ":" not in up:
                    up = _b64_decode_flex_str(up)
            else:
                dec = _b64_decode_flex_str(body)
                up, hp = dec.rsplit("@", 1)
            pwd = up.split(":", 1)[1].strip() if ":" in up else up.strip()
            h, p = hp.strip().rstrip("/").rsplit(":", 1)
            return ("ss", h.strip("[]").lower(), int(p.strip()), pwd, "")
        u = urllib.parse.urlsplit(uri)
        h = (u.hostname or "").strip().lower()
        p = int(u.port or 0)
        auth = urllib.parse.unquote(u.username or "").strip().lower()
        q = {k.lower(): urllib.parse.unquote(v[0]) for k, v in urllib.parse.parse_qs(u.query, keep_blank_values=True).items()}
        wsh = (q.get("authority") or q.get("host") or q.get("sni") or "").strip().lower()
        return (scheme, h, p, auth, wsh)
    except Exception:
        return None


def load_main_app_exclusions():
    """Exact zero-overlap blacklist against feeds/vip_clean.txt."""
    ex_uris, ex_exact, ex_cdn_backend, ex_direct_hosts, ex_direct_ips = set(), set(), set(), set(), set()
    repo_slug = os.environ.get("GITHUB_REPOSITORY", "").strip()
    if not repo_slug:
        return ex_uris, ex_exact, ex_cdn_backend, ex_direct_hosts, ex_direct_ips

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
        return ex_uris, ex_exact, ex_cdn_backend, ex_direct_hosts, ex_direct_ips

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
        if h and p > 0:
            ex_exact.add((scheme, h, p, auth))
            all_hosts.add(h)
        if scheme != "ss" and auth and wsh and wsh not in GENERIC_SNIS and "." in wsh:
            ex_cdn_backend.add((scheme, wsh, auth))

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

    with concurrent.futures.ThreadPoolExecutor(max_workers=60) as ex:
        for h, ip in ex.map(_res, list(all_hosts)):
            if ip and not is_cdn_anycast_ip(ip):
                ex_direct_hosts.add(h)
                ex_direct_ips.add(ip)

    print(
        f"[EXCLUSION] Precision Zero-Overlap locked: {len(ex_uris)} URIs | {len(ex_exact)} exact tuples | "
        f"{len(ex_cdn_backend)} CDN backends | {len(ex_direct_ips)} direct VPS IPs."
    )
    return ex_uris, ex_exact, ex_cdn_backend, ex_direct_hosts, ex_direct_ips


def load_geoip_db():
    starts, ends, ccs = [], [], []
    for url in GEO_CSV_URLS:
        try:
            raw = http_get(url, timeout=25, max_bytes=25_000_000)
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
                print(f"[GEO] Loaded {len(starts)} IP ranges for {len(TARGETS)} target countries.")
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
        code = m.group(1).upper(); return "GB" if code == "UK" else code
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
            dec_s = _b64_decode_flex_str(b64_part)
            if not dec_s:
                return None
            j = json.loads(dec_s)
            if not isinstance(j, dict):
                return None
            host = str(j.get("add", "")).strip()
            port = int(str(j.get("port", 0)).strip())
            uuid = str(j.get("id", "")).strip()
            if not host or ":" in host or not (1 <= port <= 65535) or not is_valid_uuid_str(uuid):
                return None
            if int(str(j.get("aid", 0) or 0)) != 0:
                return None
            scy = str(j.get("scy", "auto") or "auto").lower()
            if scy not in ("auto", "aes-128-gcm", "chacha20-poly1305", "none", "zero"):
                scy = "auto"
            net = str(j.get("net", "tcp") or "tcp").lower().strip()
            if net == "raw":
                net = "tcp"
            if net not in ("tcp", "ws", "httpupgrade", "grpc", ""):
                return None
            tls_val = str(j.get("tls", "") or "").lower().strip()
            if tls_val not in ("", "none", "tls"):
                return None
            if net in ("ws", "httpupgrade", "grpc") and tls_val != "tls":
                return None
            if net == "grpc" and str(j.get("type", "") or "").lower().strip() == "multi":
                return None
            if net in ("tcp", "") and str(j.get("type", "none") or "none").lower().strip() not in ("", "none"):
                return None
            out = {
                "type": "vmess", "tag": tag, "server": host, "server_port": port,
                "uuid": uuid, "alter_id": 0, "security": scy,
            }
            host_hdr = str(j.get("host", "") or "").strip()
            sni = str(j.get("sni", "") or "").strip() or host_hdr or host
            proto_label = "vmess"
            if tls_val == "tls":
                if not sni or IPV4_ONLY_RE.match(sni):
                    return None
                fp = str(j.get("fp", "chrome") or "chrome").lower()
                if fp not in VALID_FPS:
                    fp = "chrome"
                out["tls"] = {
                    "enabled": True, "server_name": sni, "insecure": False,
                    "utls": {"enabled": True, "fingerprint": fp},
                }
                proto_label = "vmess-grpc" if net == "grpc" else "vmess-tls"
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
            elif net == "grpc":
                out["transport"] = {"type": "grpc", "service_name": sanitize_grpc_service(j.get("path", ""))}
            remark = str(j.get("ps", "") or "")
            return out, host, port, proto_label, remark, j, ("vmess", host.lower(), port, uuid.lower(), (host_hdr or sni).lower())

        remark = uri.split("#", 1)[1] if "#" in uri else ""
        u = urllib.parse.urlsplit(uri)
        host = (u.hostname or "").strip()
        port = u.port
        if scheme != "ss" and (not host or ":" in host or not port or not (1 <= port <= 65535)):
            return None
        q = {k.lower(): urllib.parse.unquote(v[0]) for k, v in urllib.parse.parse_qs(u.query, keep_blank_values=True).items()}

        if scheme == "vless":
            uuid = urllib.parse.unquote(u.username or "").strip()
            if not is_valid_uuid_str(uuid):
                return None
            enc = q.get("encryption", "none").lower().strip()
            if enc not in ("", "none"):
                return None
            net = q.get("type", "tcp").lower().strip() or "tcp"
            if net == "raw":
                net = "tcp"
            sec = q.get("security", "").lower().strip()
            flow = q.get("flow", "").strip()
            flow_l = flow.lower()
            fp = q.get("fp", "chrome").lower()
            if fp not in VALID_FPS:
                fp = "chrome"

            if sec == "reality":
                is_r_grpc = (net == "grpc")
                if not is_r_grpc and net not in ("tcp", ""):
                    return None
                if is_r_grpc:
                    if q.get("mode", "").lower().strip() == "multi" or (flow_l and flow_l != "none"):
                        return None
                elif flow_l not in ("", "xtls-rprx-vision", "xtls-rprx-vision-udp443"):
                    return None
                pbk = q.get("pbk", "").strip()
                sid = q.get("sid", "").strip()
                sni = (q.get("sni") or "").strip()
                pbk_b = _b64_decode_flex_bytes(pbk)
                if not pbk_b or len(pbk_b) != 32 or not sni or IPV4_ONLY_RE.match(sni):
                    return None
                if sid and (len(sid) > 16 or (len(sid) & 1) != 0 or not re.fullmatch(r"[0-9a-fA-F]+", sid)):
                    return None
                out = {
                    "type": "vless", "tag": tag, "server": host, "server_port": int(port), "uuid": uuid,
                    "tls": {
                        "enabled": True, "server_name": sni,
                        "utls": {"enabled": True, "fingerprint": fp},
                        "reality": {"enabled": True, "public_key": pbk, "short_id": sid},
                    },
                }
                if is_r_grpc:
                    svc = sanitize_grpc_service(q.get("servicename") or q.get("path") or "")
                    out["transport"] = {"type": "grpc", "service_name": svc}
                    return out, host, int(port), "vless-reality-grpc", remark, None, ("vless", host.lower(), int(port), uuid.lower(), sni.lower())
                if "vision" in flow_l:
                    out["flow"] = "xtls-rprx-vision"
                return out, host, int(port), "vless-reality", remark, None, ("vless", host.lower(), int(port), uuid.lower(), sni.lower())

            if net not in ("tcp", "ws", "httpupgrade", "grpc", "") or sec != "tls" or (flow_l and flow_l != "none"):
                return None
            if net == "grpc":
                if q.get("mode", "").lower().strip() == "multi":
                    return None
                g_auth = (q.get("authority") or q.get("host") or "").strip()
                sni = (q.get("sni") or g_auth or host).strip()
            else:
                g_auth = ""
                sni = (q.get("sni") or q.get("host") or host).strip()
            if not sni or IPV4_ONLY_RE.match(sni):
                return None
            out = {
                "type": "vless", "tag": tag, "server": host, "server_port": int(port), "uuid": uuid,
                "tls": {"enabled": True, "server_name": sni, "insecure": False, "utls": {"enabled": True, "fingerprint": fp}},
            }
            proto_label = "vless-tls"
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
            elif net == "grpc":
                svc = sanitize_grpc_service(q.get("servicename") or q.get("path") or "")
                out["transport"] = {"type": "grpc", "service_name": svc}
                proto_label = "vless-grpc"
            return out, host, int(port), proto_label, remark, None, ("vless", host.lower(), int(port), uuid.lower(), (g_auth or q.get("host") or sni).lower())

        if scheme == "trojan":
            pwd = urllib.parse.unquote(u.username or "").strip()
            if not pwd or len(pwd) > 160:
                return None
            sec = q.get("security", "tls").lower().strip()
            if sec not in ("", "tls"):
                return None
            net = q.get("type", "tcp").lower().strip() or "tcp"
            if net == "raw":
                net = "tcp"
            if net not in ("tcp", "ws", "httpupgrade", "grpc", ""):
                return None
            if net == "grpc":
                if q.get("mode", "").lower().strip() == "multi":
                    return None
                g_auth = (q.get("authority") or q.get("host") or "").strip()
                sni = (q.get("sni") or q.get("peer") or g_auth or host).strip()
            else:
                g_auth = ""
                sni = (q.get("sni") or q.get("peer") or q.get("host") or host).strip()
            if not sni or IPV4_ONLY_RE.match(sni):
                return None
            fp = q.get("fp", "chrome").lower()
            if fp not in VALID_FPS:
                fp = "chrome"
            out = {
                "type": "trojan", "tag": tag, "server": host, "server_port": int(port), "password": pwd,
                "tls": {"enabled": True, "server_name": sni, "insecure": False, "utls": {"enabled": True, "fingerprint": fp}},
            }
            proto_label = "trojan-tls"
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
            elif net == "grpc":
                svc = sanitize_grpc_service(q.get("servicename") or q.get("path") or "")
                out["transport"] = {"type": "grpc", "service_name": svc}
                proto_label = "trojan-grpc"
            return out, host, int(port), proto_label, remark, None, ("trojan", host.lower(), int(port), pwd.lower(), (g_auth or q.get("host") or sni).lower())

        if scheme == "ss":
            raw_after = uri.split("://", 1)[1].split("#", 1)[0].strip()
            if "?" in raw_after:
                body, qs_raw = raw_after.split("?", 1)
                if "plugin=" in qs_raw.lower():
                    return None
                body = body.strip()
            else:
                body = raw_after
            if not body:
                return None
            if "@" in body:
                user_part, hp = body.rsplit("@", 1)
                user_part = urllib.parse.unquote(user_part.strip())
                if ":" not in user_part:
                    user_part = _b64_decode_flex_str(user_part)
            else:
                dec = _b64_decode_flex_str(body)
                if "@" not in dec:
                    return None
                user_part, hp = dec.rsplit("@", 1)
            if ":" not in user_part:
                return None
            method, pwd = user_part.split(":", 1)
            hp = hp.strip().rstrip("/")
            if hp.startswith("[") or ":" not in hp:
                return None
            h2, p2 = hp.rsplit(":", 1)
            host, port = h2.strip(), int(p2.strip())
            method = method.strip().lower()
            pwd = pwd.strip()
            if method not in ALLOWED_SS or not pwd or len(pwd) > 256 or not host or ":" in host or not (1 <= port <= 65535):
                return None
            out_pwd = normalize_ss2022_psk(method, pwd)
            if out_pwd is None:
                return None
            proto_label = "ss-2022" if method in SS2022_KEY_LEN else "ss-aead"
            out = {"type": "shadowsocks", "tag": tag, "server": host, "server_port": int(port), "method": method, "password": out_pwd}
            return out, host, int(port), proto_label, remark, None, ("ss", host.lower(), int(port), pwd, "")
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



# MW_GHOST_EXTERNAL_ENGINE_V1_1
import html as _gh_html
import ipaddress as _gh_ipaddress
import threading as _gh_threading
import urllib.parse as _gh_urlparse
import urllib.request as _gh_urlreq

_GH_HARVEST_LOCK = _gh_threading.Lock()
_GH_HARVESTED_SUBS = set()

_GH_RE_URI = re.compile(r"(?:vless|trojan|vmess|ss)://[^\s<>\"'\\`]+", re.I)
_GH_RE_HTTP = re.compile(r"https?://[^\s<>\"'\\`]+", re.I)
_GH_RE_CLASH = re.compile(r"^proxies\s*:", re.M)

_GH_SUB_HINTS = (
    "workers.dev/", "pages.dev/", "gitlab.com/", "codeberg.org/",
    "bitbucket.org/", "pastebin.com/raw/", "rentry.co/", "rentry.org/",
    "dpaste.com/", "paste.rs/", "/sub", "subscribe", "clash", "v2ray",
    "xray", "singbox", "sing-box", ".yaml", ".yml", ".txt", "base64",
)
_GH_SUB_BAD = (
    "t.me/", "telegram.me/", "telegram.org", "cdn-telegram", "telesco.pe",
    "youtube.com", "youtu.be", "instagram.com", "twitter.com", "x.com/",
    "facebook.com", "tiktok.com", "google.com", "play.google", "apple.com",
    "whatsapp.com", "discord.gg", "github.com/", "raw.githubusercontent.com/",
    "cdn.jsdelivr.net/", ".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg",
    ".mp4", ".mp3", ".apk", ".exe", ".zip", ".rar", ".pdf", ".css", ".js",
    "hysteria", "hy2.txt", "/hy2", "hy2.", "tuic", "/ssr", "ssr.txt",
    "wireguard", "/warp", "warp.txt", "juicity",
)


def _gh_fetch_tg_html(url: str, timeout: int = 9, max_bytes: int = 2 * 1024 * 1024) -> str:
    req = _gh_urlreq.Request(
        url,
        headers={
            "User-Agent": (
                "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 "
                "(KHTML, like Gecko) Chrome/126.0.0.0 Mobile Safari/537.36"
            ),
            "Accept-Encoding": "identity",
        },
    )
    with _gh_urlreq.urlopen(req, timeout=timeout) as resp:
        return resp.read(max_bytes).decode("utf-8", errors="ignore")


def _gh_is_safe_sub_url(u: str) -> bool:
    if not u or len(u) < 16 or len(u) > 260 or "\u2026" in u or "..." in u:
        return False
    low = u.lower()
    if not (low.startswith("https://") or low.startswith("http://")):
        return False
    if any(b in low for b in _GH_SUB_BAD) or not any(h in low for h in _GH_SUB_HINTS):
        return False
    try:
        host = (_gh_urlparse.urlparse(u).hostname or "").lower()
        if not host or "." not in host or host in ("localhost", "127.0.0.1", "0.0.0.0"):
            return False
        try:
            ip_obj = _gh_ipaddress.ip_address(host)
            if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_reserved:
                return False
        except ValueError:
            pass
    except Exception:
        return False
    return True


def _gh_unquote_yaml(v: str) -> str:
    v = v.strip()
    if len(v) >= 2 and v[0] in ('"', "'"):
        q = v[0]
        end_idx = v.find(q, 1)
        while end_idx > 0 and q == '"' and v[end_idx - 1] == "\\":
            end_idx = v.find(q, end_idx + 1)
        if end_idx > 0:
            rest = v[end_idx + 1:].strip()
            if not rest or rest.startswith("#"):
                return v[1:end_idx]
    m_cmt = re.search(r"\s+#.*$", v)
    return v[:m_cmt.start()].rstrip() if m_cmt else v


def _gh_split_flow(s: str) -> list:
    parts, cur, depth, in_q, esc = [], [], 0, None, False
    for ch in s:
        if esc:
            cur.append(ch); esc = False; continue
        if ch == "\\" and in_q == '"':
            cur.append(ch); esc = True; continue
        if in_q:
            cur.append(ch)
            if ch == in_q:
                in_q = None
            continue
        if ch in ('"', "'"):
            in_q = ch; cur.append(ch); continue
        if ch in "{[":
            depth += 1; cur.append(ch)
        elif ch in "}]":
            depth = max(0, depth - 1); cur.append(ch)
        elif ch == "," and depth == 0:
            parts.append("".join(cur).strip()); cur = []
        else:
            cur.append(ch)
    if cur:
        parts.append("".join(cur).strip())
    return parts


def _gh_parse_flow_dict(s: str) -> dict:
    s = s.strip()
    if s.startswith("{") and s.endswith("}"):
        s = s[1:-1].strip()
    out = {}
    for item in _gh_split_flow(s):
        if ":" not in item:
            continue
        k, v = item.split(":", 1)
        kl = _gh_unquote_yaml(k).strip().lower()
        vs = v.strip()
        out[kl] = _gh_parse_flow_dict(vs) if (vs.startswith("{") and vs.endswith("}")) else _gh_unquote_yaml(vs)
    return out


def _gh_bool(v) -> bool:
    return v if isinstance(v, bool) else str(v or "").strip().lower() in ("true", "1", "yes", "tls")


def _gh_proxy_to_uri(p: dict):
    if not isinstance(p, dict):
        return None
    ptype = str(p.get("type") or "").strip().lower()
    server = str(p.get("server") or "").strip()
    port = str(p.get("port") or "").strip()
    if not server or not port.isdigit():
        return None
    raw_name = str(p.get("name") or f"{ptype}-{server}").strip()[:48]
    name = _gh_urlparse.quote(raw_name, safe="")
    host_fmt = f"[{server}]" if (":" in server and not server.startswith("[")) else server

    ws_opts = p.get("ws-opts") if isinstance(p.get("ws-opts"), dict) else {}
    ws_hdrs = ws_opts.get("headers") if isinstance(ws_opts.get("headers"), dict) else {}
    grpc_opts = p.get("grpc-opts") if isinstance(p.get("grpc-opts"), dict) else {}
    rl_opts = p.get("reality-opts") if isinstance(p.get("reality-opts"), dict) else {}

    net = str(p.get("network") or "tcp").strip().lower() or "tcp"
    ws_path = str(ws_opts.get("path") or p.get("ws-path") or "/").strip()
    ws_host = ""
    for _hk, _hv in ws_hdrs.items():
        if str(_hk).strip().lower() == "host" and str(_hv or "").strip():
            ws_host = str(_hv).strip()
            break
    if not ws_host:
        ws_host = str(p.get("host") or "").strip()
    sni = str(p.get("servername") or p.get("sni") or ws_host or "").strip()
    fp = str(p.get("client-fingerprint") or p.get("fp") or "").strip()

    if ptype == "vless":
        uid = str(p.get("uuid") or "").strip()
        if not uid:
            return None
        q = {"encryption": "none", "type": net}
        pbk = str(rl_opts.get("public-key") or "").strip()
        sid = str(rl_opts.get("short-id") or "").strip()
        if pbk:
            q["security"] = "reality"; q["pbk"] = pbk
            if sid: q["sid"] = sid
        else:
            q["security"] = "tls" if _gh_bool(p.get("tls")) else "none"
        if sni: q["sni"] = sni
        if fp: q["fp"] = fp
        flow = str(p.get("flow") or "").strip()
        if flow: q["flow"] = flow
        if net in ("ws", "httpupgrade"):
            q["path"] = ws_path
            if ws_host: q["host"] = ws_host
        elif net == "grpc":
            sn = str(grpc_opts.get("grpc-service-name") or grpc_opts.get("service-name") or "").strip()
            if sn: q["serviceName"] = sn
        return f"vless://{uid}@{host_fmt}:{port}?{_gh_urlparse.urlencode(q)}#{name}"

    if ptype == "trojan":
        pwd = str(p.get("password") or "").strip()
        if not pwd:
            return None
        q = {"security": "tls", "type": net}
        if sni: q["sni"] = sni
        if fp: q["fp"] = fp
        if net in ("ws", "httpupgrade"):
            q["path"] = ws_path
            if ws_host: q["host"] = ws_host
        elif net == "grpc":
            sn = str(grpc_opts.get("grpc-service-name") or grpc_opts.get("service-name") or "").strip()
            if sn: q["serviceName"] = sn
        return f"trojan://{_gh_urlparse.quote(pwd, safe='')}@{host_fmt}:{port}?{_gh_urlparse.urlencode(q)}#{name}"

    if ptype == "vmess":
        uid = str(p.get("uuid") or "").strip()
        if not uid:
            return None
        aid_raw = str(p.get("alterid") if p.get("alterid") is not None else (p.get("alterId") or 0)).strip()
        obj = {
            "v": "2", "ps": raw_name, "add": server, "port": int(port), "id": uid,
            "aid": int(aid_raw) if aid_raw.isdigit() else 0,
            "scy": str(p.get("cipher") or "auto"), "net": net, "type": "none",
            "host": ws_host or sni,
            "path": ws_path if net in ("ws", "httpupgrade") else str(grpc_opts.get("grpc-service-name") or grpc_opts.get("service-name") or ""),
            "tls": "tls" if _gh_bool(p.get("tls")) else "", "sni": sni,
        }
        return "vmess://" + base64.b64encode(json.dumps(obj, separators=(",", ":")).encode("utf-8")).decode("ascii")

    if ptype in ("ss", "shadowsocks"):
        if str(p.get("plugin") or "").strip():
            return None
        cipher = str(p.get("cipher") or p.get("method") or "").strip()
        pwd = str(p.get("password") or "").strip()
        if not cipher or not pwd:
            return None
        cred = base64.urlsafe_b64encode(f"{cipher}:{pwd}".encode("utf-8")).decode("ascii")
        return f"ss://{cred}@{host_fmt}:{port}#{name}"
    return None


def _gh_parse_clash_yaml(raw: str, max_items: int = 800) -> list:
    uris = []
    raw = (raw or "").lstrip("\ufeff")
    if not _GH_RE_CLASH.search(raw):
        return uris
    in_p, p_ind, k_ind, cur, sub, sub_i, sub2, sub2_i = False, None, None, None, None, None, None, None

    def flush():
        nonlocal cur
        if cur:
            u = _gh_proxy_to_uri(cur)
            if u: uris.append(u)
            cur = None

    for raw_ln in raw.splitlines():
        if len(uris) >= max_items:
            break
        ln = raw_ln.rstrip()
        st = ln.strip()
        if not st or st.startswith("#"):
            continue
        ind = len(ln) - len(ln.lstrip(" "))
        if not in_p:
            if ind == 0 and st.startswith("proxies:"):
                in_p = True
            continue
        if ind == 0 and not st.startswith("-"):
            flush(); break
        if st.startswith("- ") or st == "-":
            if p_ind is None: p_ind = ind
            if ind > p_ind: continue
            flush()
            k_ind = sub = sub_i = sub2 = sub2_i = None
            rest = st[2:].strip() if st.startswith("- ") else ""
            if rest.startswith("{") and rest.endswith("}"):
                u = _gh_proxy_to_uri(_gh_parse_flow_dict(rest))
                if u: uris.append(u)
                continue
            cur = {}
            if ":" in rest:
                k, v = rest.split(":", 1)
                cur[k.strip().lower()] = _gh_unquote_yaml(v)
            continue
        if cur is not None and ":" in st:
            k, v = st.split(":", 1)
            kl, vl = k.strip().lower(), v.strip()
            if k_ind is None: k_ind = ind
            if ind <= k_ind:
                sub = sub_i = sub2 = sub2_i = None
                if not vl:
                    cur[kl] = {}; sub = kl; sub_i = ind
                elif vl.startswith("{") and vl.endswith("}"):
                    cur[kl] = _gh_parse_flow_dict(vl)
                else:
                    cur[kl] = _gh_unquote_yaml(vl)
            elif sub and isinstance(cur.get(sub), dict):
                if sub2 and sub2_i is not None and ind > sub2_i and isinstance(cur[sub].get(sub2), dict):
                    cur[sub][sub2][kl] = _gh_unquote_yaml(vl)
                else:
                    sub2 = sub2_i = None
                    if not vl:
                        cur[sub][kl] = {}; sub2 = kl; sub2_i = ind
                    elif vl.startswith("{") and vl.endswith("}"):
                        cur[sub][kl] = _gh_parse_flow_dict(vl)
                    else:
                        cur[sub][kl] = _gh_unquote_yaml(vl)
    flush()
    return uris


def _gh_parse_singbox_json(raw: str, max_items: int = 800) -> list:
    uris = []
    st = (raw or "").lstrip("\ufeff").strip()
    if not (st.startswith("{") and '"outbounds"' in st):
        return uris
    try:
        obs = json.loads(st).get("outbounds")
    except Exception:
        return uris
    if not isinstance(obs, list):
        return uris
    for ob in obs:
        if len(uris) >= max_items:
            break
        if not isinstance(ob, dict):
            continue
        t = str(ob.get("type") or "").lower()
        if t not in ("vless", "trojan", "vmess", "shadowsocks"):
            continue
        tr = ob.get("transport") if isinstance(ob.get("transport"), dict) else {}
        tls = ob.get("tls") if isinstance(ob.get("tls"), dict) else {}
        rl = tls.get("reality") if isinstance(tls.get("reality"), dict) else {}
        ut = tls.get("utls") if isinstance(tls.get("utls"), dict) else {}
        u = _gh_proxy_to_uri({
            "name": ob.get("tag") or f"{t}-{ob.get('server', '')}",
            "type": "ss" if t == "shadowsocks" else t,
            "server": ob.get("server") or "", "port": ob.get("server_port") or "",
            "uuid": ob.get("uuid") or "", "password": ob.get("password") or "",
            "plugin": ob.get("plugin") or "", "cipher": ob.get("method") or ob.get("security") or "auto",
            "alterid": ob.get("alter_id", 0), "flow": ob.get("flow") or "",
            "network": tr.get("type") or "tcp", "tls": bool(tls.get("enabled", False)),
            "servername": tls.get("server_name") or "", "client-fingerprint": ut.get("fingerprint") or "",
            "ws-opts": {"path": tr.get("path") or "/", "headers": tr.get("headers") or {}},
            "grpc-opts": {"grpc-service-name": tr.get("service_name") or ""},
            "reality-opts": {"public-key": rl.get("public_key") or "", "short-id": rl.get("short_id") or ""},
        })
        if u:
            uris.append(u)
    return uris


def _gh_extract_telegram_html(raw_html: str) -> list:
    if not raw_html:
        return []
    found_subs = set()
    for m in _GH_RE_HTTP.findall(raw_html):
        u = _gh_html.unescape(m).rstrip(").,;:]'\"")
        if _gh_is_safe_sub_url(u):
            found_subs.add(u)
    if found_subs:
        with _GH_HARVEST_LOCK:
            _GH_HARVESTED_SUBS.update(found_subs)
    txt = re.sub(r"<br\s*/?>", "\n", raw_html, flags=re.I)
    txt = re.sub(r"</(?:p|div|code|pre|li)>", "\n", txt, flags=re.I)
    txt = re.sub(r"<[^>]+>", "", txt)
    txt = _gh_html.unescape(txt)
    uris, seen = [], set()
    for m in _GH_RE_URI.findall(txt):
        u = m.strip().rstrip(".,;)]}")
        if u and u not in seen:
            seen.add(u); uris.append(u)
    return uris


def fetch_all_candidates(source_urls, exclusions, prev_state):
    ex_uris, ex_exact, ex_cdn_backend, ex_direct_hosts, _ = exclusions
    raw_items = []  # (uri, is_cached, src_url)

    # Carry over previously verified rocket nodes from route-pool
    repo_slug = os.environ.get("GITHUB_REPOSITORY", "").strip()
    if repo_slug:
        try:
            prev = http_get(f"https://raw.githubusercontent.com/{repo_slug}/route-pool/route_pool.txt", timeout=10)
            for ln in prev.splitlines():
                s = ln.strip()
                if "://" in s:
                    raw_items.append((s, True, "__sticky__"))
        except Exception:
            pass

    def _pull(url):
        try:
            is_tg = "t.me/s/" in url.lower()
            txt = (
                _gh_fetch_tg_html(url, timeout=9, max_bytes=MAX_READ_BYTES)
                if is_tg
                else http_get(url, timeout=11, max_bytes=MAX_READ_BYTES)
            )
            txt = (txt or "").lstrip("\ufeff").strip()
            if not txt:
                return url, False, []
            if is_tg:
                lines = _gh_extract_telegram_html(txt)
                return url, bool(lines), lines[:3000]
            lines = None
            if _GH_RE_CLASH.search(txt):
                lines = _gh_parse_clash_yaml(txt, max_items=1500)
            elif txt.startswith("{") and '"outbounds"' in txt:
                lines = _gh_parse_singbox_json(txt, max_items=1500)
            if not lines:
                work = txt
                if "://" not in work and len(work) > 40:
                    try:
                        comp = re.sub(r"\s+", "", work)
                        pad = comp + "=" * (-len(comp) % 4)
                        raw_b = base64.urlsafe_b64decode(pad) if ("-" in comp or "_" in comp) else base64.b64decode(pad)
                        t2 = raw_b.decode("utf-8", "ignore").lstrip("\ufeff")
                        if t2 and ("://" in t2 or _GH_RE_CLASH.search(t2) or '"outbounds"' in t2):
                            work = t2
                    except Exception:
                        pass
                if _GH_RE_CLASH.search(work):
                    lines = _gh_parse_clash_yaml(work, max_items=1500)
                elif work.lstrip().startswith("{") and '"outbounds"' in work:
                    lines = _gh_parse_singbox_json(work, max_items=1500)
                else:
                    lines = [ln.strip() for ln in work.splitlines() if "://" in ln]
            return url, bool(lines), lines[:3000]
        except Exception:
            return url, False, []

    now_ts = int(time.time())
    src_state = dict(prev_state)
    ok_sources = 0
    dead_sources = 0
    with concurrent.futures.ThreadPoolExecutor(max_workers=36) as ex:
        for url, ok, lines in ex.map(_pull, source_urls):
            st = dict(src_state.get(url, {}))
            if ok and lines:
                ok_sources += 1
                st["ok"] = int(st.get("ok", 0) or 0) + 1
                st["fails"] = 0
                st["quarantine_until"] = 0
                for s in lines:
                    raw_items.append((s, False, url))
            else:
                dead_sources += 1
                fails = int(st.get("fails", 0) or 0) + 1
                st["fails"] = fails
                if fails >= 2:
                    st["quarantine_until"] = now_ts + 86400
            src_state[url] = st

    # Wave 2: Harvest non-GitHub sub links discovered inside Telegram channels
    _seen_src_lower = {k.lower() for k in src_state} | {u.lower() for u in source_urls}
    with _GH_HARVEST_LOCK:
        _w2_urls = [u for u in _GH_HARVESTED_SUBS if u.lower() not in _seen_src_lower][:35]
        _GH_HARVESTED_SUBS.clear()
    if _w2_urls:
        _w2_ok = 0
        with concurrent.futures.ThreadPoolExecutor(max_workers=20) as ex2:
            for url, ok, lines in ex2.map(_pull, _w2_urls):
                if ok and lines:
                    _w2_ok += 1
                    ok_sources += 1
                    for s in lines:
                        raw_items.append((s, False, url))
        print(f"[GHOST-WAVE2] Harvested {len(_w2_urls)} external sub links -> {_w2_ok} OK")

    seen = set()
    parsed = []
    excluded_overlap = 0
    for idx, (uri, is_cached, src_url) in enumerate(raw_items):
        base = uri.split("#", 1)[0].strip()
        if not base or base in seen:
            continue
        seen.add(base)
        if base in ex_uris:
            excluded_overlap += 1
            continue
        p = parse_uri_to_outbound(uri, f"n{idx}")
        if not p:
            continue
        out, host, port, proto, remark, vmess_j, ident = p
        scheme, h_low, prt, auth, wsh = ident
        if (
            (scheme, h_low, prt, auth) in ex_exact
            or h_low in ex_direct_hosts
            or (scheme != "ss" and wsh not in GENERIC_SNIS and (scheme, wsh, auth) in ex_cdn_backend)
        ):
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
            "src_url": src_url,
        })
    print(
        f"[HARVEST] Active sources: {ok_sources} OK / {dead_sources} dead | Raw lines={len(raw_items)} -> "
        f"{len(parsed)} unique Java-compatible nodes (excluded {excluded_overlap} main-app overlaps)."
    )
    return parsed, excluded_overlap, ok_sources, src_state


def tcp_probe(host, port, timeout=1.8):
    t0 = time.monotonic()
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return int((time.monotonic() - t0) * 1000)
    except Exception:
        return -1


def prefilter_candidates(candidates, geo_db, ex_direct_ips):
    # First keep only candidates that either match a target country by hint OR need DNS GeoIP lookup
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

    with concurrent.futures.ThreadPoolExecutor(max_workers=100) as ex:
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

    proto_order = (
        "vless-reality", "vless-reality-grpc", "ss-2022", "ss-aead",
        "trojan-tls", "trojan-grpc", "vless-tls", "vless-grpc",
        "vmess-tls", "vmess-grpc", "vmess",
    )
    proto_rank = {
        "vless-reality": 0, "vless-reality-grpc": 1, "ss-2022": 2, "ss-aead": 3,
        "trojan-tls": 4, "trojan-grpc": 5, "vless-tls": 6, "vless-grpc": 7,
        "vmess-tls": 8, "vmess-grpc": 9, "vmess": 10,
    }
    selected = []
    for cc in TARGETS:
        arr = buckets[cc]
        is_rare = cc in RARE_TARGETS
        max_cap = 540 if (is_rare or cc == "CA") else 240
        cached_part = [x for x in arr if x["cached"]]
        fresh_by_p = {p: [] for p in proto_order}
        for x in arr:
            if not x["cached"]:
                fresh_by_p.setdefault(x["proto"], []).append(x)
        cap = list(cached_part)
        # Round-Robin balanced pick across ALL protocols so dead trojan/vless never starve working ss/vmess
        max_b = max((len(v) for v in fresh_by_p.values()), default=0)
        for i_rr in range(max_b):
            if len(cap) >= max_cap:
                break
            for p_name in proto_order:
                bl = fresh_by_p.get(p_name) or []
                if i_rr < len(bl):
                    cap.append(bl[i_rr])
                    if len(cap) >= max_cap:
                        break
        to_probe = [x for x in cap if not x["cached"]]
        alive = [x for x in cap if x["cached"]]
        if to_probe:
            with concurrent.futures.ThreadPoolExecutor(max_workers=100) as ex:
                futs = {ex.submit(tcp_probe, x["host"], x["port"]): x for x in to_probe}
                for fut in concurrent.futures.as_completed(futs):
                    ms = fut.result()
                    if 0 <= ms <= 1500:
                        x = futs[fut]
                        x["tcp_ms"] = ms
                        alive.append(x)
        alive.sort(key=lambda x: (0 if x["cached"] else 1, proto_rank.get(x["proto"], 9), x.get("tcp_ms", 160)))
        limit = 160 if is_rare else 100
        chosen = alive[:limit]
        print(f"  [{cc}] bucket={len(arr):4d} -> alive_testing={len(chosen):3d}")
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

    speed_kbps = 0
    cf_clean = False
    try:
        p2 = subprocess.run(
            ["curl", "-sS", "--max-time", "10", "--proxy", proxy, "-o", "/dev/null",
             "-w", "%{http_code}:%{size_download}:%{speed_download}",
             "https://speed.cloudflare.com/__down?bytes=250000"],
            capture_output=True, text=True, timeout=12
        )
        if p2.returncode == 0:
            c2, sz2, spd2 = p2.stdout.strip().split(":")
            if int(c2) == 200 and int(sz2) >= 200000:
                speed_kbps = int(float(spd2) / 1024.0)
                cf_clean = True
    except Exception:
        pass

    min_spd = 30 if real_cc in RARE_TARGETS else 70
    if not cf_clean or speed_kbps < min_spd:
        return None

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

    proto_bonus = {
        "vless-reality": 220, "vless-reality-grpc": 215,
        "trojan-tls": 180, "trojan-grpc": 175,
        "ss-2022": 175, "vless-tls": 160, "vless-grpc": 155,
        "ss-aead": 150, "vmess-tls": 110, "vmess-grpc": 105, "vmess": 70,
    }.get(node["proto"], 0)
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
        "src_url": node.get("src_url", ""),
        "uri": format_labeled_uri(node, real_cc, ttfb_ms, speed_kbps),
    }


def run_tunnel_batches(selected, ex_direct_ips, t_start):
    verified = []
    exit_overlaps = 0
    batch_size = 40
    base_port = 24000
    for i in range(0, len(selected), batch_size):
        if (time.monotonic() - t_start) > 840:
            print("[BUDGET] Reached safe time cap (18m); finalizing verified pool.")
            break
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

    prev_state = load_sources_state()
    prev_pool = load_prev_route_pool()
    prev_countries = prev_pool.get("countries", {}) if isinstance(prev_pool.get("countries"), dict) else {}
    prev_mtbf = prev_pool.get("mtbf_registry", {}) if isinstance(prev_pool.get("mtbf_registry"), dict) else {}
    now_epoch = int(time.time())
    # Smooth migration: seed prev_mtbf from previous route_pool countries on first MTBF run
    if not prev_mtbf and prev_countries:
        for _cc, _arr in prev_countries.items():
            if not isinstance(_arr, list):
                continue
            for _it in _arr:
                if not isinstance(_it, dict) or not _it.get("uri"):
                    continue
                _mk = ghost_mtbf_key(_it["uri"], _cc, str(_it.get("ip", "")))
                _spd = int(_it.get("speed_kbps", 0) or 0)
                _rtt = int(_it.get("ttfb_ms", 800) or 800)
                prev_mtbf[_mk] = {
                    "cc": _cc, "ip": str(_it.get("ip", "")), "proto": str(_it.get("proto", "")),
                    "ok_runs": 1, "fail_runs": 0, "streak": 1,
                    "ewma_kbps": _spd, "ewma_ttfb": _rtt,
                    "mtbf_score": compute_ghost_mtbf_score(1, 0, 1, _spd, _rtt),
                    "grace_misses": 0, "last_seen": int(prev_pool.get("updated_epoch", now_epoch) or now_epoch),
                }

    source_urls, total_disc, meta_cnt, gh_cnt = discover_meta_and_github_sources(prev_state)
    exclusions = load_main_app_exclusions()
    ex_uris, ex_exact, ex_cdn_backend, ex_direct_hosts, ex_direct_ips = exclusions
    geo_db = load_geoip_db()

    candidates, ex_harvest, ok_sources, src_state = fetch_all_candidates(source_urls, exclusions, prev_state)
    selected, ex_dns = prefilter_candidates(candidates, geo_db, ex_direct_ips)
    print(f"[TUNNEL] End-to-end testing {len(selected)} isolated Java-compatible nodes...")
    verified, ex_exit = run_tunnel_batches(selected, ex_direct_ips, t_start)
    total_excluded = ex_harvest + ex_dns + ex_exit

    # Reward sources that produced verified rare-country nodes
    for item in verified:
        su = item.get("src_url", "")
        if su and su in src_state and item["cc"] in RARE_TARGETS:
            src_state[su]["rare_hits"] = int(src_state[su].get("rare_hits", 0) or 0) + 1

    # Trim source state to top 900 entries
    if len(src_state) > 900:
        kept = sorted(
            src_state.items(),
            key=lambda kv: (int(kv[1].get("rare_hits", 0) or 0), int(kv[1].get("ok", 0) or 0)),
            reverse=True,
        )[:900]
        src_state = dict(kept)

    # MTBF + EWMA Scoring Engine for freshly verified nodes
    new_mtbf = {}
    for item in verified:
        mkey = ghost_mtbf_key(item["uri"], item["cc"], item["ip"])
        old = prev_mtbf.get(mkey, {})
        ok_r = int(old.get("ok_runs", 0) or 0) + 1
        fl_r = int(old.get("fail_runs", 0) or 0)
        st_r = int(old.get("streak", 0) or 0) + 1
        old_spd = int(old.get("ewma_kbps", 0) or 0)
        old_rtt = int(old.get("ewma_ttfb", 0) or 0)
        ewma_spd = int(round(0.45 * item["speed_kbps"] + 0.55 * old_spd)) if old_spd > 0 else int(item["speed_kbps"])
        ewma_rtt = int(round(0.45 * item["ttfb_ms"] + 0.55 * old_rtt)) if old_rtt > 0 else int(item["ttfb_ms"])
        mtbf = compute_ghost_mtbf_score(ok_r, fl_r, st_r, ewma_spd, ewma_rtt)
        item["mtbf_score"] = mtbf
        item["streak"] = st_r
        item["ok_runs"] = ok_r
        item["score"] = round(float(item["score"]) + (mtbf - 50) * 6.0, 1)
        new_mtbf[mkey] = {
            "cc": item["cc"], "ip": item["ip"], "proto": item["proto"],
            "ok_runs": ok_r, "fail_runs": fl_r, "streak": st_r,
            "ewma_kbps": ewma_spd, "ewma_ttfb": ewma_rtt, "mtbf_score": mtbf,
            "grace_misses": 0, "last_seen": now_epoch,
        }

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
            clean_item = {k: v for k, v in item.items() if k != "src_url"}
            by_cc[cc].append(clean_item)

    # MW_P0_PACK1_GHOST: Publish Circuit Breaker checked strictly on FRESH verified nodes
    _active_ccs = sum(1 for _arr in by_cc.values() if _arr)
    _found_total = sum(len(_arr) for _arr in by_cc.values())
    if os.environ.get("MW_FORCE_PUBLISH", "").strip() != "1" and (_found_total < 10 or _active_ccs < 4):
        _state_to_save = src_state if ok_sources >= 10 else prev_state
        with open(os.path.join(OUT_DIR, "ghost_sources_state.json"), "w", encoding="utf-8") as f:
            json.dump(_state_to_save, f, ensure_ascii=False, separators=(",", ":"))
        _cb_txt = (
            f"⚠️🛡️ [صمّام أمان الراصد السري] تم إيقاف نشر دورة متدهورة لحماية route-pool!\n"
            f"• النتيجة الهابطة: {_found_total} سيرفر ({_active_ccs} دولة) | المصادر: {ok_sources} OK\n"
            f"• الإجراء: الإبقاء على القائمة السرية السابقة دون تعديل ✓"
        )
        print(_cb_txt)
        send_telegram(_cb_txt)
        return

    # Adaptive Grace Carry-Over (up to 2 misses for Veterans, 1 miss for Proven) with strict Zero-Overlap check
    grace_added = 0
    for cc in TARGETS:
        if len(by_cc[cc]) >= MAX_PER_COUNTRY:
            continue
        for old_it in prev_countries.get(cc, []):
            if len(by_cc[cc]) >= MAX_PER_COUNTRY:
                break
            if not isinstance(old_it, dict) or not old_it.get("uri") or not old_it.get("ip"):
                continue
            ip_k = (cc, old_it["ip"])
            if ip_k in seen_ip:
                continue
            raw_u = str(old_it["uri"]).split("#", 1)[0]
            ident_u = extract_identity_fields(old_it["uri"])
            if old_it["ip"] in ex_direct_ips or raw_u in ex_uris:
                continue
            if ident_u:
                if ident_u[:4] in ex_exact:
                    continue
                if ident_u[1] and not is_cdn_anycast_ip(ident_u[1]) and ident_u[1] in ex_direct_hosts:
                    continue
                if ident_u[0] != "ss" and ident_u[4] and ident_u[4] not in GENERIC_SNIS and (ident_u[0], ident_u[4], ident_u[3]) in ex_cdn_backend:
                    continue
            mkey = ghost_mtbf_key(old_it["uri"], cc, old_it["ip"])
            old_m = prev_mtbf.get(mkey, {})
            pre_mtbf = int(old_m.get("mtbf_score", 0) or 0)
            old_st = int(old_m.get("streak", 0) or 0)
            old_gm = int(old_m.get("grace_misses", 0) or 0)
            max_gm = 2 if (pre_mtbf >= 80 and old_st >= 4) else (1 if (pre_mtbf >= 65 and old_st >= 2) else 0)
            if max_gm <= 0 or old_gm >= max_gm:
                continue
            new_fl = int(old_m.get("fail_runs", 0) or 0) + 1
            new_st = max(1, old_st - 1)
            decayed_mtbf = compute_ghost_mtbf_score(
                int(old_m.get("ok_runs", 1) or 1), new_fl, new_st,
                int(old_m.get("ewma_kbps", old_it.get("speed_kbps", 0)) or 0),
                int(old_m.get("ewma_ttfb", old_it.get("ttfb_ms", 800)) or 800),
            )
            g_item = dict(old_it)
            g_item["grace"] = True
            g_item["mtbf_score"] = decayed_mtbf
            g_item["streak"] = new_st
            by_cc[cc].append(g_item)
            seen_ip.add(ip_k)
            grace_added += 1
            new_mtbf[mkey] = {
                "cc": cc, "ip": old_it["ip"], "proto": str(old_it.get("proto", "")),
                "ok_runs": int(old_m.get("ok_runs", 1) or 1), "fail_runs": new_fl, "streak": new_st,
                "ewma_kbps": int(old_m.get("ewma_kbps", old_it.get("speed_kbps", 0)) or 0),
                "ewma_ttfb": int(old_m.get("ewma_ttfb", old_it.get("ttfb_ms", 800)) or 800),
                "mtbf_score": decayed_mtbf, "grace_misses": old_gm + 1,
                "last_seen": int(old_m.get("last_seen", now_epoch) or now_epoch),
            }

    # Retain recent non-verified history entries briefly (capped at 450)
    for mk, om in prev_mtbf.items():
        if mk in new_mtbf or not isinstance(om, dict):
            continue
        ok_r = int(om.get("ok_runs", 0) or 0)
        fl_r = int(om.get("fail_runs", 0) or 0) + 1
        if ok_r >= 2 and fl_r <= 4:
            new_mtbf[mk] = {
                "cc": str(om.get("cc", "")), "ip": str(om.get("ip", "")), "proto": str(om.get("proto", "")),
                "ok_runs": ok_r, "fail_runs": fl_r, "streak": 0,
                "ewma_kbps": int(om.get("ewma_kbps", 0) or 0),
                "ewma_ttfb": int(om.get("ewma_ttfb", 1000) or 1000),
                "mtbf_score": compute_ghost_mtbf_score(ok_r, fl_r, 0, int(om.get("ewma_kbps", 0) or 0), int(om.get("ewma_ttfb", 1000) or 1000)),
                "grace_misses": int(om.get("grace_misses", 0) or 0) + 1,
                "last_seen": int(om.get("last_seen", 0) or 0),
            }
    if len(new_mtbf) > 450:
        new_mtbf = dict(sorted(
            new_mtbf.items(),
            key=lambda kv: (int(kv[1].get("mtbf_score", 0)), int(kv[1].get("ok_runs", 0)), int(kv[1].get("last_seen", 0))),
            reverse=True,
        )[:450])

    all_pub = [x for arr in by_cc.values() for x in arr]
    avg_mtbf = int(round(sum(int(x.get("mtbf_score", 50) or 50) for x in all_pub) / max(1, len(all_pub))))
    vet_cnt = sum(1 for x in all_pub if int(x.get("mtbf_score", 0) or 0) >= 80 and int(x.get("streak", 0) or 0) >= 4)
    prv_cnt = sum(1 for x in all_pub if 65 <= int(x.get("mtbf_score", 0) or 0) < 80 and int(x.get("streak", 0) or 0) >= 2)

    now_utc = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    pool_json = {
        "version": 43,
        "updated_at": now_utc,
        "updated_epoch": now_epoch,
        "isolated": True,
        "zero_overlap_enforced": True,
        "sources_discovered": total_disc,
        "sources_active_ok": ok_sources,
        "excluded_main_overlaps": total_excluded,
        "mtbf_summary": {"avg": avg_mtbf, "veteran": vet_cnt, "proven": prv_cnt, "grace": grace_added},
        "countries": by_cc,
        "mtbf_registry": new_mtbf,
    }

    with open(os.path.join(OUT_DIR, "route_pool.json"), "w", encoding="utf-8") as f:
        json.dump(pool_json, f, ensure_ascii=False, separators=(",", ":"))
    with open(os.path.join(OUT_DIR, "ghost_sources_state.json"), "w", encoding="utf-8") as f:
        json.dump(src_state, f, ensure_ascii=False, separators=(",", ":"))

    uri_lines = []
    stat_lines = [
        f"MW Ghost Route Pool v4.3 (Reality+Vision+SS2022+gRPC+MTBF) | {now_utc}",
        f"Sources: {total_disc} discovered (Meta:{meta_cnt} GH:{gh_cnt}) | {ok_sources} Active OK",
        f"Stability: MTBF avg={avg_mtbf} (Veteran={vet_cnt}, Proven={prv_cnt}, Grace={grace_added})",
        "========================================",
    ]
    total_nodes = 0
    for cc in TARGETS:
        arr = by_cc[cc]
        total_nodes += len(arr)
        ai_cnt = sum(1 for x in arr if x.get("ai_clean"))
        if arr:
            best = arr[0]
            stat_lines.append(
                f"{cc} ({COUNTRY_NAMES[cc]:12s}): {len(arr)} nodes | Best: {best['ttfb_ms']}ms / {best['speed_kbps']} KB/s [{best['proto']}|M{best.get('mtbf_score', 0)}] | CF:{len(arr)} AI:{ai_cnt}"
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
    if event_name == "workflow_dispatch" or len(missing) >= 3 or total_nodes < 15:
        tg_msg = "🌍🚀 تقرير راصد التوجيه السري v4.3 (SS-2022 + gRPC + MTBF — صفر تداخل)\n\n" + stats_text
        send_telegram(tg_msg)


def run_self_test():
    # 1) SS-2022 valid (AES-128 urlsafe unpadded -> normalized, AES-256 + EIH, ChaCha20) + invalid PSK & plugin rejection
    k16_raw = b"0123456789abcdef"
    k16_url = base64.urlsafe_b64encode(k16_raw).decode().rstrip("=")
    k16_std = base64.b64encode(k16_raw).decode()
    k32 = base64.b64encode(b"0123456789abcdef0123456789abcdef").decode()
    u_ss128 = f"ss://{base64.urlsafe_b64encode(f'2022-blake3-aes-128-gcm:{k16_url}'.encode()).decode()}@1.1.1.1:8388/#CA"
    r1 = parse_uri_to_outbound(u_ss128, "t1")
    assert r1 is not None and r1[3] == "ss-2022" and r1[0]["password"] == k16_std, r1
    u_sseih = f"ss://{base64.urlsafe_b64encode(f'2022-blake3-aes-256-gcm:{k32}:{k32}'.encode()).decode()}@1.1.1.1:8388#SG"
    r2 = parse_uri_to_outbound(u_sseih, "t2")
    assert r2 is not None and r2[3] == "ss-2022", r2
    u_ssch = f"ss://{base64.urlsafe_b64encode(f'2022-blake3-chacha20-poly1305:{k32}'.encode()).decode()}@1.1.1.1:8388#JP"
    r3 = parse_uri_to_outbound(u_ssch, "t3")
    assert r3 is not None and r3[3] == "ss-2022", r3
    assert parse_uri_to_outbound(f"ss://{base64.urlsafe_b64encode(f'2022-blake3-aes-256-gcm:{k16_std}'.encode()).decode()}@1.1.1.1:8388", "bad") is None
    assert parse_uri_to_outbound(u_ss128.replace("#CA", "?plugin=obfs-local#CA"), "bad2") is None

    # 2) VLESS-Reality-gRPC + VLESS-TLS-gRPC + Trojan-gRPC/httpupgrade + VMess-TLS-gRPC/raw + strict UUID check
    pbk = base64.urlsafe_b64encode(b"A" * 32).decode().rstrip("=")
    rg = parse_uri_to_outbound(f"vless://11111111-2222-3333-4444-555555555555@1.1.1.1:443?security=reality&type=grpc&serviceName=/mySvc/&pbk={pbk}&sid=a1b2&sni=www.microsoft.com#DE", "rg")
    assert rg is not None and rg[3] == "vless-reality-grpc" and rg[0]["transport"] == {"type": "grpc", "service_name": "mySvc"}, rg
    assert parse_uri_to_outbound("vless://not-a-valid-uuid@1.1.1.1:443?security=tls&type=tcp&sni=example.com", "badu") is None
    vg = parse_uri_to_outbound("vless://11111111-2222-3333-4444-555555555555@1.1.1.1:443?security=tls&type=grpc&serviceName=gun&sni=example.com#US", "vg")
    assert vg is not None and vg[3] == "vless-grpc" and vg[0]["transport"]["service_name"] == "gun", vg
    assert parse_uri_to_outbound("vless://11111111-2222-3333-4444-555555555555@1.1.1.1:443?security=tls&type=grpc&mode=multi&serviceName=gun&sni=example.com", "badm") is None
    tg = parse_uri_to_outbound("trojan://secretpass@1.1.1.1:443?security=tls&type=grpc&serviceName=trsvc&sni=example.com#NL", "tg")
    assert tg is not None and tg[3] == "trojan-grpc" and tg[0]["transport"]["service_name"] == "trsvc", tg
    thu = parse_uri_to_outbound("trojan://secretpass@1.1.1.1:443?security=tls&type=httpupgrade&path=/up&sni=example.com#NL", "thu")
    assert thu is not None and thu[3] == "trojan-tls" and thu[0]["transport"]["type"] == "httpupgrade", thu
    vm_g = "vmess://" + base64.b64encode(json.dumps({"v": "2", "add": "1.1.1.1", "port": 443, "id": "11111111-2222-3333-4444-555555555555", "aid": 0, "net": "grpc", "path": "vmSvc", "tls": "tls", "sni": "example.com"}).encode()).decode()
    vmg = parse_uri_to_outbound(vm_g, "vmg")
    assert vmg is not None and vmg[3] == "vmess-grpc" and vmg[0]["transport"]["service_name"] == "vmSvc", vmg
    vm_raw = "vmess://" + base64.b64encode(json.dumps({"v": "2", "add": "1.1.1.1", "port": 443, "id": "11111111-2222-3333-4444-555555555555", "aid": 0, "net": "raw", "tls": "", "type": "none"}).encode()).decode()
    vmr = parse_uri_to_outbound(vm_raw, "vmr")
    assert vmr is not None and vmr[3] == "vmess", vmr
    vm_bad = "vmess://" + base64.b64encode(json.dumps({"v": "2", "add": "1.1.1.1", "port": 80, "id": "11111111-2222-3333-4444-555555555555", "aid": 0, "net": "ws", "tls": ""}).encode()).decode()
    assert parse_uri_to_outbound(vm_bad, "vmb") is None

    # 3) MTBF monotonicity & label-invariant key stability
    m_vet = compute_ghost_mtbf_score(10, 0, 8, 1500, 350)
    m_prv = compute_ghost_mtbf_score(4, 0, 3, 900, 650)
    m_new = compute_ghost_mtbf_score(1, 0, 1, 800, 700)
    m_flp = compute_ghost_mtbf_score(2, 4, 0, 300, 1800)
    assert m_vet >= 80 and m_vet > m_prv > m_new > m_flp, (m_vet, m_prv, m_new, m_flp)
    k_a = ghost_mtbf_key("vless://11111111-2222-3333-4444-555555555555@1.1.1.1:443?security=tls&type=grpc&sni=example.com#MW_GHOST_CA_200ms", "CA", "1.1.1.1")
    k_b = ghost_mtbf_key("vless://11111111-2222-3333-4444-555555555555@1.1.1.1:443?security=tls&type=grpc&sni=example.com#MW_GHOST_CA_450ms", "CA", "1.1.1.1")
    assert k_a == k_b, (k_a, k_b)
    assert extract_identity_fields(u_ss128) is not None
    print("[OK] اجتاز Ghost Route Hunter v4.3 الفحص الذاتي الأوفلاين (SS-2022 + gRPC gun + raw + MTBF + Grace) بـ 0 أخطاء!")


if __name__ == "__main__":
    if "--self-test" in sys.argv:
        run_self_test()
    else:
        main()
