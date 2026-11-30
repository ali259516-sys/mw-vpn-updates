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
from datetime import datetime, timedelta, timezone

TARGETS = [
    # Priority Canada
    "CA",
    # Asia (10 countries)
    "SG", "JP", "KR", "TW", "IN", "AE", "MY", "ID", "TH",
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
    "SG": "Singapore", "JP": "Japan", "KR": "South Korea", "TW": "Taiwan",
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
    r"(?<![A-Za-z])(CA|SG|JP|KR|TW|IN|AE|MY|ID|TH|ZA|EG|MA|KE|NG|TN|BR|CL|AR|CO|PE|MX|PL|AU|US|GB|UK|CH|NL|DE)(?![A-Za-z])"
)
EU_NO_AI_SET = {"DE", "NL", "CH", "PL", "GB"}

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
    "https://raw.githubusercontent.com/sakha1370/OpenRay/main/output/country/BR.txt",
    "https://raw.githubusercontent.com/sakha1370/OpenRay/main/output/country/MX.txt",
    "https://raw.githubusercontent.com/sakha1370/OpenRay/main/output/country/CL.txt",
    "https://raw.githubusercontent.com/sakha1370/OpenRay/main/output/country/AR.txt",
    "https://raw.githubusercontent.com/sakha1370/OpenRay/main/output/country/CO.txt",
    "https://raw.githubusercontent.com/sakha1370/OpenRay/main/output/country/ZA.txt",
    "https://raw.githubusercontent.com/sakha1370/OpenRay/main/output/country/EG.txt",
    "https://raw.githubusercontent.com/sakha1370/OpenRay/main/output/country/AE.txt",
    "https://raw.githubusercontent.com/sakha1370/OpenRay/main/output/country/SG.txt",
    "https://raw.githubusercontent.com/sakha1370/OpenRay/main/output/country/AU.txt",
    "https://raw.githubusercontent.com/ShatakVPN/ConfigForge-V2Ray/main/configs/mx/all.txt",
    "https://raw.githubusercontent.com/ShatakVPN/ConfigForge-V2Ray/main/configs/ae/all.txt",
    "https://raw.githubusercontent.com/ShatakVPN/ConfigForge-V2Ray/main/configs/sg/all.txt",
    "https://raw.githubusercontent.com/ShatakVPN/ConfigForge-V2Ray/main/configs/au/all.txt",
    # === Global v5.0 Expansion Seeds (Asia, Africa, LATAM, Canada & Clean World) ===
    "https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/country/v2ray-base64-SG.txt",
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
    ".yaml", ".yml", ".json", ".md", ".py", ".sh", ".js", ".ts", ".png", ".jpg", ".svg", ".zip", ".gz", ".exe",
    "clash", "mihomo", "singbox", "sing-box", "wireguard", "warp", "hysteria", "hy2", "tuic",
    "/ssr", "ssr.txt", "everything", "archive", "broken", "dead", "readme", "license", "vip_clean.txt", "route_pool",
)

GEO_CSV_URLS = [
    "https://cdn.jsdelivr.net/gh/sapics/ip-location-db@main/geolite2-country/geolite2-country-ipv4.csv",
    "https://raw.githubusercontent.com/sapics/ip-location-db/main/geolite2-country/geolite2-country-ipv4.csv",
]

ALLOWED_SS = {"aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305"}
VALID_FPS = {"chrome", "firefox", "safari", "ios", "android", "edge", "360", "qq", "random", "randomized"}
SINGBOX_BIN = os.environ.get("SINGBOX_BIN", "sing-box")
OUT_DIR = os.environ.get("ROUTE_OUT_DIR", "/tmp/route_out")
MAX_PER_COUNTRY = 6
MAX_ACTIVE_SOURCES = 480
MAX_READ_BYTES = 2_800_000


IPV4_LIT_RE = re.compile(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$")


def is_public_host(host: str) -> bool:
    if not host or len(host) > 253 or " " in host or "[" in host or ":" in host:
        return False
    h = host.lower().strip()
    if "." not in h or h in ("localhost", "0.0.0.0") or h.endswith(
        (".localhost", ".local", ".lan", ".home", ".internal", ".nip.io", ".sslip.io", ".xip.io")
    ):
        return False
    if IPV4_LIT_RE.match(h):
        try:
            p = [int(x) for x in h.split(".")]
            if any(x < 0 or x > 255 for x in p): return False
            b0, b1 = p[0], p[1]
            if b0 in (0, 10, 127) or b0 >= 224: return False
            if b0 == 192 and b1 == 168: return False
            if b0 == 172 and 16 <= b1 <= 31: return False
            if b0 == 169 and b1 == 254: return False
            if b0 == 100 and 64 <= b1 <= 127: return False
            if b0 == 198 and b1 in (18, 19): return False
        except Exception:
            return False
    return True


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
    if os.path.isfile("prev_ghost_sources_state.json"):
        try:
            obj = json.load(open("prev_ghost_sources_state.json", "r", encoding="utf-8"))
            if isinstance(obj, dict):
                return obj
        except Exception:
            pass
    repo_slug = os.environ.get("GITHUB_REPOSITORY", "").strip()
    if not repo_slug:
        return {}
    try:
        raw = http_get(f"https://raw.githubusercontent.com/{repo_slug}/route-pool/ghost_sources_state.json", timeout=10)
        obj = json.loads(raw)
        return obj if isinstance(obj, dict) else {}
    except Exception:
        return {}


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
        if q_until > now_ts:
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
    """Exact zero-overlap blacklist against feeds/vip_clean.txt (matches Android host-level isolation 100%)."""
    ex_uris, ex_exact, ex_cdn_backend, ex_all_hosts, ex_direct_ips = set(), set(), set(), set(), set()
    raw_txt = ""
    if os.path.isfile("prev_vip_clean.txt"):
        try:
            raw_txt = open("prev_vip_clean.txt", "r", encoding="utf-8", errors="ignore").read()
        except Exception:
            raw_txt = ""
    repo_slug = os.environ.get("GITHUB_REPOSITORY", "").strip()
    if "://" not in raw_txt and repo_slug:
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
        return ex_uris, ex_exact, ex_cdn_backend, ex_all_hosts, ex_direct_ips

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
            ex_all_hosts.add(h)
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
        for h, ip in ex.map(_res, list(ex_all_hosts)):
            if ip and not is_cdn_anycast_ip(ip):
                ex_direct_ips.add(ip)

    print(
        f"[EXCLUSION] Strict Zero-Overlap locked: {len(ex_uris)} URIs | {len(ex_all_hosts)} hosts (ALL) | "
        f"{len(ex_cdn_backend)} CDN backends | {len(ex_direct_ips)} direct VPS IPs."
    )
    return ex_uris, ex_exact, ex_cdn_backend, ex_all_hosts, ex_direct_ips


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
                if len(cc) != 2:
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
    unq = urllib.parse.unquote(text)
    low = unq.lower()
    for cc, words in COUNTRY_HINTS.items():
        if any(w in low for w in words):
            return cc
    m = ISO_RE.search(unq)
    if m:
        code = m.group(1).upper()
        return "GB" if code == "UK" else code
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
            if not is_public_host(host) or not (1 <= port <= 65535) or not re.fullmatch(r"[0-9a-fA-F]{32}", uuid.replace("-", "")):
                return None
            if int(str(j.get("aid", 0) or 0)) != 0:
                return None
            scy = "aes-128-gcm"
            net = str(j.get("net", "tcp") or "tcp").lower() or "tcp"
            tls_val = str(j.get("tls", "") or "").lower().strip()
            if tls_val not in ("", "none", "tls"):
                return None
            use_tls = (tls_val == "tls")
            if net in ("ws", "httpupgrade"):
                if not use_tls:
                    return None
            elif net == "tcp":
                hdr_t = str(j.get("type", "none") or "none").lower().strip()
                if hdr_t not in ("", "none"):
                    return None
            else:
                return None
            out = {
                "type": "vmess", "tag": tag, "server": host, "server_port": port,
                "uuid": uuid, "alter_id": 0, "security": scy, "domain_strategy": "ipv4_only",
            }
            host_hdr = str(j.get("host", "") or "").strip()
            sni = (str(j.get("sni", "") or "").strip() or host_hdr or host) if use_tls else ""
            proto_label = "vmess"
            if use_tls:
                if not sni or IPV4_LIT_RE.match(sni):
                    return None
                fp = str(j.get("fp", "chrome") or "chrome").lower()
                if fp not in VALID_FPS:
                    fp = "chrome"
                out["tls"] = {
                    "enabled": True, "server_name": sni,
                    "utls": {"enabled": True, "fingerprint": fp},
                }
                proto_label = "vmess-tls"
            path_val = str(j.get("path", "/") or "/")
            eff_wsh = host_hdr or sni or host
            if net == "ws":
                ws = {"type": "ws", "path": path_val}
                if eff_wsh:
                    ws["headers"] = {"Host": eff_wsh}
                out["transport"] = ws
            elif net == "httpupgrade":
                hu = {"type": "httpupgrade", "path": path_val}
                if eff_wsh:
                    hu["host"] = eff_wsh
                out["transport"] = hu
            remark = str(j.get("ps", "") or "")
            return out, host, port, proto_label, remark, j, ("vmess", host.lower(), port, uuid.lower(), (host_hdr or sni).lower())

        remark = uri.split("#", 1)[1] if "#" in uri else ""
        u = urllib.parse.urlsplit(uri)
        host = (u.hostname or "").strip()
        port = u.port
        if scheme != "ss" and (not is_public_host(host) or not port or not (1 <= port <= 65535)):
            return None
        q = {k.lower(): urllib.parse.unquote(v[0]) for k, v in urllib.parse.parse_qs(u.query, keep_blank_values=True).items()}

        if scheme == "vless":
            uuid = urllib.parse.unquote(u.username or "").strip()
            if not re.fullmatch(r"[0-9a-fA-F]{32}", uuid.replace("-", "")):
                return None
            enc_v = q.get("encryption", "none").lower().strip()
            if enc_v and enc_v != "none":
                return None
            net = q.get("type", "tcp").lower() or "tcp"
            sec = q.get("security", "").lower()
            flow = q.get("flow", "").strip()
            fp = q.get("fp", "chrome").lower()
            if fp not in VALID_FPS:
                fp = "chrome"

            if sec == "reality":
                if net not in ("tcp", "") or flow not in ("", "xtls-rprx-vision", "xtls-rprx-vision-udp443"):
                    return None
                pbk = q.get("pbk", "").strip()
                sid = q.get("sid", "").strip()
                sni = (q.get("sni") or "").strip()
                if not pbk or not sni or IPV4_LIT_RE.match(sni):
                    return None
                pbk_pad = pbk.replace("+", "-").replace("/", "_")
                pbk_pad += "=" * (-len(pbk_pad) % 4)
                if len(base64.urlsafe_b64decode(pbk_pad)) != 32:
                    return None
                if sid and (len(sid) > 16 or (len(sid) & 1) != 0 or not re.fullmatch(r"[0-9a-fA-F]+", sid)):
                    return None
                out = {
                    "type": "vless", "tag": tag, "server": host, "server_port": int(port), "uuid": uuid,
                    "domain_strategy": "ipv4_only",
                    "tls": {
                        "enabled": True, "server_name": sni,
                        "utls": {"enabled": True, "fingerprint": fp},
                        "reality": {"enabled": True, "public_key": pbk, "short_id": sid},
                    },
                }
                if flow:
                    out["flow"] = "xtls-rprx-vision"
                return out, host, int(port), "vless-reality", remark, None, ("vless", host.lower(), int(port), uuid.lower(), sni.lower())

            if net not in ("tcp", "ws", "httpupgrade", "") or sec != "tls" or flow:
                return None
            sni = (q.get("sni") or q.get("host") or host).strip()
            if not sni or IPV4_LIT_RE.match(sni):
                return None
            out = {
                "type": "vless", "tag": tag, "server": host, "server_port": int(port), "uuid": uuid,
                "domain_strategy": "ipv4_only",
                "tls": {"enabled": True, "server_name": sni, "utls": {"enabled": True, "fingerprint": fp}},
            }
            eff_vh = (q.get("host") or sni).strip()
            if net == "ws":
                ws = {"type": "ws", "path": q.get("path", "/") or "/"}
                if eff_vh:
                    ws["headers"] = {"Host": eff_vh}
                out["transport"] = ws
            elif net == "httpupgrade":
                hu = {"type": "httpupgrade", "path": q.get("path", "/") or "/"}
                if eff_vh:
                    hu["host"] = eff_vh
                out["transport"] = hu
            return out, host, int(port), "vless-tls", remark, None, ("vless", host.lower(), int(port), uuid.lower(), (q.get("host") or sni).lower())

        if scheme == "trojan":
            pwd = urllib.parse.unquote(u.username or "").strip()
            if not pwd or len(pwd) > 160:
                return None
            sec = q.get("security", "tls").lower().strip()
            if sec not in ("", "tls"):
                return None
            net = q.get("type", "tcp").lower() or "tcp"
            if net not in ("tcp", "ws", "httpupgrade"):
                return None
            sni = (q.get("sni") or q.get("peer") or q.get("host") or host).strip()
            if not sni or IPV4_LIT_RE.match(sni):
                return None
            fp = q.get("fp", "chrome").lower()
            if fp not in VALID_FPS:
                fp = "chrome"
            out = {
                "type": "trojan", "tag": tag, "server": host, "server_port": int(port), "password": pwd,
                "domain_strategy": "ipv4_only",
                "tls": {"enabled": True, "server_name": sni, "utls": {"enabled": True, "fingerprint": fp}},
            }
            eff_th = (q.get("host") or sni).strip()
            if net == "ws":
                ws = {"type": "ws", "path": q.get("path", "/") or "/"}
                if eff_th:
                    ws["headers"] = {"Host": eff_th}
                out["transport"] = ws
            elif net == "httpupgrade":
                hu = {"type": "httpupgrade", "path": q.get("path", "/") or "/"}
                if eff_th:
                    hu["host"] = eff_th
                out["transport"] = hu
            return out, host, int(port), "trojan-tls", remark, None, ("trojan", host.lower(), int(port), pwd.lower(), (q.get("host") or sni).lower())

        if scheme == "ss":
            raw_ss = uri.split("://", 1)[1].split("#", 1)[0]
            if "?" in raw_ss:
                body, sq = raw_ss.split("?", 1)
                if "plugin=" in sq.lower():
                    return None
            else:
                body = raw_ss
            if "@" in body:
                user_part, hp = body.rsplit("@", 1)
                user_part = urllib.parse.unquote(user_part.strip())
                if ":" not in user_part:
                    user_part = base64.urlsafe_b64decode(user_part + "=" * (-len(user_part) % 4)).decode("utf-8", "ignore")
                method, pwd = user_part.split(":", 1)
                h2, p2 = hp.strip().rstrip("/").rsplit(":", 1)
                host, port = h2.strip("[]"), int(p2)
            else:
                dec = base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)).decode("utf-8", "ignore")
                user_part, hp = dec.rsplit("@", 1)
                method, pwd = user_part.split(":", 1)
                h2, p2 = hp.strip().rstrip("/").rsplit(":", 1)
                host, port = h2.strip("[]"), int(p2)
            method = method.strip().lower()
            pwd = pwd.strip()
            if method not in ALLOWED_SS or not pwd or len(pwd) > 160 or not is_public_host(host) or not (1 <= port <= 65535):
                return None
            out = {"type": "shadowsocks", "tag": tag, "server": host, "server_port": int(port), "method": method, "password": pwd, "domain_strategy": "ipv4_only"}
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


def fetch_all_candidates(source_urls, exclusions, prev_state):
    ex_uris, ex_exact, ex_cdn_backend, ex_direct_hosts, _ = exclusions
    raw_items = []  # (uri, is_cached, src_url)

    # Carry over previously verified rocket nodes from local git fetch (or HTTP fallback)
    prev_rp_txt = ""
    if os.path.isfile("prev_route_pool.txt"):
        try:
            prev_rp_txt = open("prev_route_pool.txt", "r", encoding="utf-8", errors="ignore").read()
        except Exception:
            prev_rp_txt = ""
    repo_slug = os.environ.get("GITHUB_REPOSITORY", "").strip()
    if "://" not in prev_rp_txt and repo_slug:
        try:
            prev_rp_txt = http_get(f"https://raw.githubusercontent.com/{repo_slug}/route-pool/route_pool.txt", timeout=10)
        except Exception:
            prev_rp_txt = ""
    for ln in prev_rp_txt.splitlines():
        s = ln.strip()
        if "://" in s:
            raw_items.append((s, True, "__sticky__"))

    def _pull(url):
        try:
            txt = http_get(url, timeout=11, max_bytes=MAX_READ_BYTES)
            if "://" not in txt and len(txt.strip()) > 40:
                try:
                    comp = re.sub(r"\s+", "", txt)
                    t2 = base64.b64decode(comp + "=" * (-len(comp) % 4)).decode("utf-8", "ignore")
                    if "://" in t2:
                        txt = t2
                except Exception:
                    pass
            lines = [ln.strip() for ln in txt.splitlines() if "://" in ln]
            return url, True, lines[:3000]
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
        if ip and not is_cdn_anycast_ip(ip):
            geo_cc = geo_lookup(ip, geo_db)
            if geo_cc:
                cc = geo_cc if geo_cc in TARGET_SET else ""
            else:
                cc = c["hint_cc"] if c["hint_cc"] in TARGET_SET else ""
        else:
            cc = c["hint_cc"] if c["hint_cc"] in TARGET_SET else ""
        if cc in buckets:
            c["pre_cc"] = cc
            c["resolved_ip"] = ip
            buckets[cc].append(c)

    proto_order = ("vless-reality", "ss-aead", "vless-tls", "vmess-tls", "vmess", "trojan-tls")
    proto_rank = {"vless-reality": 0, "ss-aead": 1, "vless-tls": 2, "trojan-tls": 3, "vmess-tls": 4, "vmess": 5}

    all_to_probe = []
    for cc in TARGETS:
        arr = buckets[cc]
        is_rare = cc in RARE_TARGETS
        max_cap = 480 if (is_rare or cc == "CA") else 220
        cached_part = [x for x in arr if x["cached"]]
        fresh_by_p = {p: [] for p in proto_order}
        for x in arr:
            if not x["cached"]:
                fresh_by_p.setdefault(x["proto"], []).append(x)
        cap = list(cached_part)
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
        all_to_probe.extend(cap)

    alive_by_cc = {cc: [] for cc in TARGETS}
    if all_to_probe:
        with concurrent.futures.ThreadPoolExecutor(max_workers=180) as ex:
            futs = {ex.submit(tcp_probe, x["host"], x["port"], 2.4 if x["cached"] else 1.7): x for x in all_to_probe}
            for fut in concurrent.futures.as_completed(futs):
                ms = fut.result()
                x = futs[fut]
                max_ms = 2300 if x["cached"] else 1600
                if 0 <= ms <= max_ms:
                    x["tcp_ms"] = ms
                    alive_by_cc[x["pre_cc"]].append(x)

    ordered_cc_lists = []
    cc_priority = [cc for cc in TARGETS if cc in RARE_TARGETS or cc == "CA"] + [cc for cc in TARGETS if cc not in RARE_TARGETS and cc != "CA"]
    for cc in cc_priority:
        al = alive_by_cc[cc]
        al.sort(key=lambda x: (0 if x["cached"] else 1, proto_rank.get(x["proto"], 9), x.get("tcp_ms", 160)))
        limit = 140 if (cc in RARE_TARGETS or cc == "CA") else 80
        chosen = al[:limit]
        print(f"  [{cc}] bucket={len(buckets[cc]):4d} -> alive_testing={len(chosen):3d}")
        if chosen:
            ordered_cc_lists.append(chosen)

    # Round-Robin interleave across all countries (4 per country per wave) so NO rare country ever starves!
    selected = []
    max_len = max((len(lst) for lst in ordered_cc_lists), default=0)
    for step in range(0, max_len, 4):
        for lst in ordered_cc_lists:
            if step < len(lst):
                selected.extend(lst[step:step + 4])
    return selected, ip_excluded


def _singbox_check_group(items, base_port):
    if not items:
        return True
    inbounds, outbounds, rules = [], [{"type": "direct", "tag": "direct"}], []
    for idx, (_, out) in enumerate(items):
        o = dict(out)
        o["tag"] = f"chk-{idx}"
        inbounds.append({"type": "mixed", "tag": f"in-{idx}", "listen": "127.0.0.1", "listen_port": base_port + idx})
        outbounds.append(o)
        rules.append({"inbound": [f"in-{idx}"], "outbound": o["tag"]})
    cfg = {"log": {"level": "panic"}, "inbounds": inbounds, "outbounds": outbounds, "route": {"rules": rules, "final": "direct"}}
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as tf:
        json.dump(cfg, tf)
        tpath = tf.name
    try:
        r = subprocess.run([SINGBOX_BIN, "check", "-c", tpath], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=8)
        return r.returncode == 0
    except Exception:
        return False
    finally:
        try:
            os.unlink(tpath)
        except OSError:
            pass


def build_valid_batch(nodes, base_port):
    pairs = [(n, dict(n["outbound"])) for n in nodes]
    if not pairs:
        return []
    if _singbox_check_group(pairs, base_port):
        return pairs
    # Binary-split isolation: only drops broken nodes without checking every good node individually
    def _isolate(grp):
        if not grp:
            return []
        if _singbox_check_group(grp, base_port):
            return grp
        if len(grp) == 1:
            return []
        mid = len(grp) // 2
        return _isolate(grp[:mid]) + _isolate(grp[mid:])
    return _isolate(pairs)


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
    is_rare_cc = real_cc in RARE_TARGETS
    dl_bytes = 100000 if is_rare_cc else 250000
    min_sz = 65536 if is_rare_cc else 180000
    try:
        p2 = subprocess.run(
            ["curl", "-sS", "--max-time", "10", "--proxy", proxy, "-o", "/dev/null",
             "-w", "%{http_code}:%{size_download}:%{speed_download}",
             f"https://speed.cloudflare.com/__down?bytes={dl_bytes}"],
            capture_output=True, text=True, timeout=12
        )
        if p2.returncode == 0:
            c2, sz2, spd2 = p2.stdout.strip().split(":")
            if int(c2) == 200 and int(sz2) >= min_sz:
                speed_kbps = int(float(spd2) / 1024.0)
                cf_clean = True
    except Exception:
        pass

    min_spd = 25 if is_rare_cc else 70
    if not cf_clean or speed_kbps < min_spd:
        return None

    ai_clean = False
    if real_cc not in EU_NO_AI_SET:
        try:
            p3 = subprocess.run(
                ["curl", "-sS", "--max-time", "6", "--proxy", proxy,
                 "https://generativelanguage.googleapis.com/v1beta/models?key=MW_LOCATION_VERIFICATION"],
                capture_output=True, text=True, timeout=8
            )
            if p3.returncode == 0:
                low3 = (p3.stdout or "").lower()
                if (("api_key_invalid" in low3 or "api key not valid" in low3 or "invalid_argument" in low3)
                        and "location" not in low3 and "failed_precondition" not in low3):
                    p4 = subprocess.run(
                        ["curl", "-sS", "-i", "--max-time", "6", "--proxy", proxy,
                         "https://gemini.google.com/app"],
                        capture_output=True, text=True, timeout=8
                    )
                    low4 = (p4.stdout or "")[:4096].lower()
                    if (p4.returncode == 0
                            and "unsupported" not in low4 and "/faq" not in low4
                            and "google.com/sorry" not in low4 and " 403" not in low4[:60]):
                        ai_clean = True
        except Exception:
            pass

    proto_bonus = {"vless-reality": 220, "trojan-tls": 180, "vless-tls": 160, "ss-aead": 150, "vmess-tls": 110, "vmess": 70}.get(node["proto"], 0)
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
    found_ips_per_cc = {cc: set() for cc in TARGETS}
    idx_cursor = 0
    total_sel = len(selected)
    while idx_cursor < total_sel:
        if (time.monotonic() - t_start) > 1140:
            print("[BUDGET] Reached safe time cap (19m); finalizing verified pool.")
            break
        if all(len(v) >= MAX_PER_COUNTRY for v in found_ips_per_cc.values()):
            print("[DONE] All target countries reached full capacity!")
            break
        chunk = []
        while idx_cursor < total_sel and len(chunk) < batch_size:
            cand = selected[idx_cursor]
            idx_cursor += 1
            pcc = cand.get("pre_cc", "")
            if pcc in found_ips_per_cc and len(found_ips_per_cc[pcc]) >= MAX_PER_COUNTRY:
                continue
            chunk.append(cand)
        if not chunk:
            break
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
                        rcc = res.get("cc", "")
                        if rcc in found_ips_per_cc and res.get("ip"):
                            found_ips_per_cc[rcc].add(res["ip"])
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
    source_urls, total_disc, meta_cnt, gh_cnt = discover_meta_and_github_sources(prev_state)
    exclusions = load_main_app_exclusions()
    ex_direct_ips = exclusions[4]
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

    now_utc = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    pool_json = {
        "version": 52,
        "updated_at": now_utc,
        "updated_epoch": int(time.time()),
        "isolated": True,
        "zero_overlap_enforced": True,
        "sources_discovered": total_disc,
        "sources_active_ok": ok_sources,
        "excluded_main_overlaps": total_excluded,
        "countries": by_cc,
    }
    with open(os.path.join(OUT_DIR, "route_pool.json"), "w", encoding="utf-8") as f:
        json.dump(pool_json, f, ensure_ascii=False, separators=(",", ":"))
    with open(os.path.join(OUT_DIR, "ghost_sources_state.json"), "w", encoding="utf-8") as f:
        json.dump(src_state, f, ensure_ascii=False, separators=(",", ":"))

    uri_lines = []
    stat_lines = [
        f"MW Ghost Route Pool v5.2 Stable Global (Reality+Vision) (Global Meta-Crawler) | {now_utc}",
        f"Sources: {total_disc} discovered (Meta:{meta_cnt} GH:{gh_cnt}) | {ok_sources} Active OK",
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
    if event_name == "workflow_dispatch" or len(missing) >= 3 or total_nodes < 15:
        tg_msg = "🌍🚀 تقرير راصد التوجيه السري العالمي v5.2 (زحف عالمي متوازن ذاتي — صفر تداخل)\n\n" + stats_text
        send_telegram(tg_msg)


if __name__ == "__main__":
    main()
