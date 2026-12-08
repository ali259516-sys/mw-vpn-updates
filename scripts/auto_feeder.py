#!/usr/bin/env python3
"""
MaintenanceWorld VPN — Autonomous Cloud Hunter v6.6
(Self-Evolving GitHub Source Discovery + Reputation Registry + Real 64KB Speed & CF WAF Probe
 + World-First Country Diversity + /24 Subnet Dedup + Non-EU 2-Gate AI Verification)
- 100% backward compatible with MW VPN & MW Admin (vip_clean.txt + stats.txt).
- Persists reputation in registry.json and source health in sources_state.json on feeds branch.
"""

import base64
import concurrent.futures
import datetime
import hashlib
import ipaddress
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

SEED_FEEDS = [
    # --- v7.0 Global Meta-Crawler High-Yield & Rare 2026 Seeds ---
    ("NEAR",   "FastNodes-AE",   "https://cdn.jsdelivr.net/gh/rtwo2/FastNodes@main/sub/countries/AE.txt", 160),
    ("NEAR",   "FastNodes-TR",   "https://cdn.jsdelivr.net/gh/rtwo2/FastNodes@main/sub/countries/TR.txt", 180),
    ("NEAR",   "FastNodes-SA",   "https://cdn.jsdelivr.net/gh/rtwo2/FastNodes@main/sub/countries/SA.txt", 120),
    ("NEAR",   "FastNodes-BG",   "https://cdn.jsdelivr.net/gh/rtwo2/FastNodes@main/sub/countries/BG.txt", 120),
    ("NEAR",   "FastNodes-RO",   "https://cdn.jsdelivr.net/gh/rtwo2/FastNodes@main/sub/countries/RO.txt", 120),
    ("NEAR",   "FastNodes-GR",   "https://cdn.jsdelivr.net/gh/rtwo2/FastNodes@main/sub/countries/GR.txt", 100),
    ("NEAR",   "Au1rxx-AE",      "https://cdn.jsdelivr.net/gh/Au1rxx/free-vpn-subscriptions@main/output/country/v2ray-base64-AE.txt", 120),
    ("NEAR",   "Au1rxx-TR",      "https://cdn.jsdelivr.net/gh/Au1rxx/free-vpn-subscriptions@main/output/country/v2ray-base64-TR.txt", 140),
    ("GLOBAL", "Delta-All",      "https://cdn.jsdelivr.net/gh/Delta-Kronecker/V2ray-Config@main/config/all_configs.txt", 260),
    ("GLOBAL", "FastNodes-Top",  "https://cdn.jsdelivr.net/gh/rtwo2/FastNodes@main/sub/top.txt", 240),
    ("GLOBAL", "FastNodes-SS",   "https://cdn.jsdelivr.net/gh/rtwo2/FastNodes@main/sub/protocols/ss.txt", 220),
    ("GLOBAL", "FastNodes-Trj",  "https://cdn.jsdelivr.net/gh/rtwo2/FastNodes@main/sub/protocols/trojan.txt", 180),
    ("GLOBAL", "FastNodes-VL",   "https://cdn.jsdelivr.net/gh/rtwo2/FastNodes@main/sub/protocols/vless.txt", 220),
    ("GLOBAL", "FastNodes-VM",   "https://cdn.jsdelivr.net/gh/rtwo2/FastNodes@main/sub/protocols/vmess.txt", 200),
    ("GLOBAL", "Au1rxx-V2",      "https://cdn.jsdelivr.net/gh/Au1rxx/free-vpn-subscriptions@main/output/all-verified/v2ray-base64-0002.txt", 200),
    ("GLOBAL", "Snakem-V2",      "https://cdn.jsdelivr.net/gh/snakem982/proxypool@main/source/v2ray-2.txt", 200),
    ("GLOBAL", "FreeNodes-Sub",  "https://cdn.jsdelivr.net/gh/free-nodes/v2rayfree@main/sub", 200),
    ("GLOBAL", "Mahsa-MCI",      "https://cdn.jsdelivr.net/gh/mahsanet/MahsaFreeConfig@main/mci/sub_1.txt", 180),
    ("GLOBAL", "Mahsa-MTN",      "https://cdn.jsdelivr.net/gh/mahsanet/MahsaFreeConfig@main/mtn/sub_1.txt", 180),
    ("GLOBAL", "Epo-VLESS",      "https://cdn.jsdelivr.net/gh/Epodonios/v2ray-configs@main/Splitted-By-Protocol/vless.txt", 200),
    ("GLOBAL", "Epo-Trojan",     "https://cdn.jsdelivr.net/gh/Epodonios/v2ray-configs@main/Splitted-By-Protocol/trojan.txt", 160),
    ("GLOBAL", "Epo-SS",         "https://cdn.jsdelivr.net/gh/Epodonios/v2ray-configs@main/Splitted-By-Protocol/ss.txt", 180),
    ("GLOBAL", "Yebekhe-SS",     "https://cdn.jsdelivr.net/gh/yebekhe/TVC@main/subscriptions/xray/normal/ss", 180),
    ("GLOBAL", "Yebekhe-Trj",    "https://cdn.jsdelivr.net/gh/yebekhe/TVC@main/subscriptions/xray/normal/trojan", 160),
    ("GLOBAL", "Yebekhe-VL",     "https://cdn.jsdelivr.net/gh/yebekhe/TVC@main/subscriptions/xray/normal/vless", 180),
    ("GLOBAL", "PSG-SS",         "https://cdn.jsdelivr.net/gh/itsyebekhe/PSG@main/subscriptions/xray/normal/ss", 160),
    ("GLOBAL", "PSG-VL",         "https://cdn.jsdelivr.net/gh/itsyebekhe/PSG@main/subscriptions/xray/normal/vless", 180),
    ("GLOBAL", "MrMohebi-All",   "https://cdn.jsdelivr.net/gh/MrMohebi/xray-proxy-grabber-telegram@master/collected-proxies/row-url/all.txt", 220),
    ("GLOBAL", "Ebrasha-All",    "https://cdn.jsdelivr.net/gh/ebrasha/free-v2ray-public-list@main/all_extracted_configs.txt", 200),
    ("GLOBAL", "Kwin-Mix",       "https://cdn.jsdelivr.net/gh/Kwinshadow/TelegramV2rayCollector@main/sublinks/mix.txt", 180),
    ("GLOBAL", "Soroush-VL",     "https://cdn.jsdelivr.net/gh/soroushmirzaei/telegram-configs-collector@main/protocols/vless", 180),
    ("GLOBAL", "Soroush-SS",     "https://cdn.jsdelivr.net/gh/soroushmirzaei/telegram-configs-collector@main/protocols/shadowsocks", 180),
    ("GLOBAL", "Surf-VL",        "https://cdn.jsdelivr.net/gh/Surfboardv2ray/TGParse@main/splitted/vless", 180),
    ("GLOBAL", "Surf-VM",        "https://cdn.jsdelivr.net/gh/Surfboardv2ray/TGParse@main/splitted/vmess", 160),
    ("GLOBAL", "Argh94-VL",      "https://cdn.jsdelivr.net/gh/Argh94/V2RayAutoConfig@main/configs/Vless.txt", 160),
    ("GLOBAL", "Argh94-SS",      "https://cdn.jsdelivr.net/gh/Argh94/V2RayAutoConfig@main/configs/Shadowsocks.txt", 160),
    ("GLOBAL", "Lagzian-VL",     "https://cdn.jsdelivr.net/gh/lagzian/new-configs-collector@main/protocols/vless", 160),
    ("GLOBAL", "Sevcator-SS",    "https://cdn.jsdelivr.net/gh/sevcator/5ubscrpt10n@main/protocols/ss.txt", 160),
    ("GLOBAL", "Ermaozi-V2",     "https://cdn.jsdelivr.net/gh/ermaozi/get_subscribe@main/subscribe/v2ray.txt", 160),
    ("GLOBAL", "Leon-Sub",       "https://cdn.jsdelivr.net/gh/Leon406/SubCrawler@main/sub/share/v2", 160),
    # --- Dedicated Turkey & Arab NEAR Boost (v6.6.1) ---
    ("NEAR", "Soli-TR", "https://cdn.jsdelivr.net/gh/SoliSpirit/v2ray-configs@main/Countries/Turkey.txt", 180),
    ("NEAR", "Epo-TR", "https://cdn.jsdelivr.net/gh/Epodonios/v2ray-configs@main/Splitted-By-Country/TR.txt", 180),
    ("NEAR", "Barry-TR", "https://cdn.jsdelivr.net/gh/barry-far/V2ray-Config@main/Splitted-By-Country/TR.txt", 180),
    ("NEAR", "Matin-TR", "https://cdn.jsdelivr.net/gh/MatinGhanbari/v2ray-configs@main/subscriptions/filtered/countries/TR.txt", 180),
    ("NEAR", "Soli-JO", "https://cdn.jsdelivr.net/gh/SoliSpirit/v2ray-configs@main/Countries/Jordan.txt", 100),
    # --- Tier 0: Middle East & Near-Mediterranean Low-Ping Feeds ---
    ("NEAR", "Forge-AE",      "https://cdn.jsdelivr.net/gh/ShatakVPN/ConfigForge-V2Ray@main/configs/ae/all.txt", 160),
    ("NEAR", "Forge-TR",      "https://cdn.jsdelivr.net/gh/ShatakVPN/ConfigForge-V2Ray@main/configs/tr/all.txt", 160),
    ("NEAR", "Forge-CY",      "https://cdn.jsdelivr.net/gh/ShatakVPN/ConfigForge-V2Ray@main/configs/cy/all.txt", 120),
    ("NEAR", "Forge-BG",      "https://cdn.jsdelivr.net/gh/ShatakVPN/ConfigForge-V2Ray@main/configs/bg/all.txt", 120),
    ("NEAR", "Forge-RO",      "https://cdn.jsdelivr.net/gh/ShatakVPN/ConfigForge-V2Ray@main/configs/ro/all.txt", 120),
    ("NEAR", "OpenRay-AE",    "https://cdn.jsdelivr.net/gh/sakha1370/OpenRay@main/output/country/AE.txt", 140),
    ("NEAR", "OpenRay-TR",    "https://cdn.jsdelivr.net/gh/sakha1370/OpenRay@main/output/country/TR.txt", 140),
    ("NEAR", "OpenRay-RO",    "https://cdn.jsdelivr.net/gh/sakha1370/OpenRay@main/output/country/RO.txt", 100),
    ("NEAR", "Soli-AE",       "https://cdn.jsdelivr.net/gh/SoliSpirit/v2ray-configs@main/Countries/United_Arab_Emirates.txt", 140),
    ("NEAR", "Soli-BG",       "https://cdn.jsdelivr.net/gh/SoliSpirit/v2ray-configs@main/Countries/Bulgaria.txt", 100),
    ("NEAR", "Soli-RO",       "https://cdn.jsdelivr.net/gh/SoliSpirit/v2ray-configs@main/Countries/Romania.txt", 100),
    ("NEAR", "Soli-AM",       "https://cdn.jsdelivr.net/gh/SoliSpirit/v2ray-configs@main/Countries/Armenia.txt", 100),
    ("NEAR", "v2go-AE",       "https://cdn.jsdelivr.net/gh/Danialsamadi/v2go@main/Splitted-By-Country/AE.txt", 100),
    ("NEAR", "v2go-TR",       "https://cdn.jsdelivr.net/gh/Danialsamadi/v2go@main/Splitted-By-Country/TR.txt", 100),
    # --- Tier 1: Low-Ping Central & Mediterranean Europe Feeds ---
    ("EU",   "Forge-IT",      "https://cdn.jsdelivr.net/gh/ShatakVPN/ConfigForge-V2Ray@main/configs/it/all.txt", 120),
    ("EU",   "Forge-DE",      "https://cdn.jsdelivr.net/gh/ShatakVPN/ConfigForge-V2Ray@main/configs/de/all.txt", 120),
    ("EU",   "Forge-AT",      "https://cdn.jsdelivr.net/gh/ShatakVPN/ConfigForge-V2Ray@main/configs/at/all.txt", 100),
    ("EU",   "Forge-CH",      "https://cdn.jsdelivr.net/gh/ShatakVPN/ConfigForge-V2Ray@main/configs/ch/all.txt", 100),
    ("EU",   "Forge-FR",      "https://cdn.jsdelivr.net/gh/ShatakVPN/ConfigForge-V2Ray@main/configs/fr/all.txt", 120),
    ("EU",   "Forge-NL",      "https://cdn.jsdelivr.net/gh/ShatakVPN/ConfigForge-V2Ray@main/configs/nl/all.txt", 120),
    ("EU",   "Forge-GB",      "https://cdn.jsdelivr.net/gh/ShatakVPN/ConfigForge-V2Ray@main/configs/gb/all.txt", 100),
    ("EU",   "Forge-PL",      "https://cdn.jsdelivr.net/gh/ShatakVPN/ConfigForge-V2Ray@main/configs/pl/all.txt", 100),
    ("EU",   "v2go-DE",       "https://cdn.jsdelivr.net/gh/Danialsamadi/v2go@main/Splitted-By-Country/DE.txt", 100),
    ("EU",   "v2go-FR",       "https://cdn.jsdelivr.net/gh/Danialsamadi/v2go@main/Splitted-By-Country/FR.txt", 100),
    ("EU",   "v2go-NL",       "https://cdn.jsdelivr.net/gh/Danialsamadi/v2go@main/Splitted-By-Country/NL.txt", 100),
    ("EU",   "v2go-GB",       "https://cdn.jsdelivr.net/gh/Danialsamadi/v2go@main/Splitted-By-Country/GB.txt", 100),
    ("EU",   "v2go-SE",       "https://cdn.jsdelivr.net/gh/Danialsamadi/v2go@main/Splitted-By-Country/SE.txt", 90),
    ("EU",   "Soli-DE",       "https://cdn.jsdelivr.net/gh/SoliSpirit/v2ray-configs@main/Countries/Germany.txt", 120),
    ("EU",   "Soli-IT",       "https://cdn.jsdelivr.net/gh/SoliSpirit/v2ray-configs@main/Countries/Italy.txt", 100),
    ("EU",   "Soli-FR",       "https://cdn.jsdelivr.net/gh/SoliSpirit/v2ray-configs@main/Countries/France.txt", 100),
    # --- Tier 2: Global Multi-Continent & Verified Pools ---
    ("GLOBAL", "v2go-US",     "https://cdn.jsdelivr.net/gh/Danialsamadi/v2go@main/Splitted-By-Country/US.txt", 140),
    ("GLOBAL", "v2go-CA",     "https://cdn.jsdelivr.net/gh/Danialsamadi/v2go@main/Splitted-By-Country/CA.txt", 100),
    ("GLOBAL", "v2go-SG",     "https://cdn.jsdelivr.net/gh/Danialsamadi/v2go@main/Splitted-By-Country/SG.txt", 100),
    ("GLOBAL", "v2go-JP",     "https://cdn.jsdelivr.net/gh/Danialsamadi/v2go@main/Splitted-By-Country/JP.txt", 100),
    ("GLOBAL", "v2go-BR",     "https://cdn.jsdelivr.net/gh/Danialsamadi/v2go@main/Splitted-By-Country/BR.txt", 90),
    ("GLOBAL", "v2go-KR",     "https://cdn.jsdelivr.net/gh/Danialsamadi/v2go@main/Splitted-By-Country/KR.txt", 90),
    ("GLOBAL", "v2go-IN",     "https://cdn.jsdelivr.net/gh/Danialsamadi/v2go@main/Splitted-By-Country/IN.txt", 90),
    ("GLOBAL", "v2go-SS",     "https://cdn.jsdelivr.net/gh/Danialsamadi/v2go@main/Splitted-By-Protocol/ss.txt", 160),
    ("GLOBAL", "v2go-VMess",  "https://cdn.jsdelivr.net/gh/Danialsamadi/v2go@main/Splitted-By-Protocol/vmess.txt", 140),
    ("GLOBAL", "v2go-Trojan", "https://cdn.jsdelivr.net/gh/Danialsamadi/v2go@main/Splitted-By-Protocol/trojan.txt", 120),
    ("GLOBAL", "Radikal-Top", "https://cdn.jsdelivr.net/gh/0xRadikal/Free-v2ray-Configs@main/top100.txt", 120),
    ("GLOBAL", "Radikal-Ver", "https://cdn.jsdelivr.net/gh/0xRadikal/Free-v2ray-Configs@main/verified/configs_base64.txt", 180),
    ("GLOBAL", "Au1rxx-Ver",  "https://cdn.jsdelivr.net/gh/Au1rxx/free-vpn-subscriptions@main/output/all-verified/v2ray-base64-0001.txt", 180),
    ("GLOBAL", "OpenRay-All", "https://cdn.jsdelivr.net/gh/sakha1370/OpenRay@main/output/all_valid_proxies.txt", 180),
    ("GLOBAL", "Matin-SS",    "https://cdn.jsdelivr.net/gh/MatinGhanbari/v2ray-configs@main/subscriptions/filtered/subs/ss.txt", 160),
    ("GLOBAL", "Matin-Troj",  "https://cdn.jsdelivr.net/gh/MatinGhanbari/v2ray-configs@main/subscriptions/filtered/subs/trojan.txt", 120),
    ("GLOBAL", "Matin-VMess", "https://cdn.jsdelivr.net/gh/MatinGhanbari/v2ray-configs@main/subscriptions/filtered/subs/vmess.txt", 120),
    ("GLOBAL", "Alirewa-1",   "https://cdn.jsdelivr.net/gh/Alirewa/V2ray-Configs@main/sub1.txt", 140),
    ("GLOBAL", "Morpheus",    "https://raw.githubusercontent.com/morpheusadam/v2ray-config/main/subs/bundles/best.txt", 140),
    ("GLOBAL", "CFY-Troj",    "https://cdn.jsdelivr.net/gh/mohammadaz2/v2rayConfigsForYou@main/sub/trojan.txt", 100),
    ("GLOBAL", "CFY-VMess",   "https://cdn.jsdelivr.net/gh/mohammadaz2/v2rayConfigsForYou@main/sub/vmess.txt", 100),
    ("GLOBAL", "Barry-SS",    "https://cdn.jsdelivr.net/gh/barry-far/V2ray-Config@main/Splitted-By-Protocol/ss.txt", 140),
    ("GLOBAL", "Barry-Troj",  "https://cdn.jsdelivr.net/gh/barry-far/V2ray-Config@main/Splitted-By-Protocol/trojan.txt", 120),
    ("GLOBAL", "Radar-SS",    "https://radarhub.top/by-protocol/shadowsocks.txt", 150),
    ("GLOBAL", "Radar-Troj",  "https://radarhub.top/by-protocol/trojan.txt", 120),
    ("GLOBAL", "Radar-VMess", "https://radarhub.top/by-protocol/vmess.txt", 120),
    ("EU",   "Forge-ES",      "https://cdn.jsdelivr.net/gh/ShatakVPN/ConfigForge-V2Ray@main/configs/es/all.txt", 100),
    ("EU",   "Forge-PT",      "https://cdn.jsdelivr.net/gh/ShatakVPN/ConfigForge-V2Ray@main/configs/pt/all.txt", 90),
    ("EU",   "Forge-CZ",      "https://cdn.jsdelivr.net/gh/ShatakVPN/ConfigForge-V2Ray@main/configs/cz/all.txt", 100),
    ("EU",   "Forge-HU",      "https://cdn.jsdelivr.net/gh/ShatakVPN/ConfigForge-V2Ray@main/configs/hu/all.txt", 90),
    ("EU",   "Forge-UA",      "https://cdn.jsdelivr.net/gh/ShatakVPN/ConfigForge-V2Ray@main/configs/ua/all.txt", 90),
    ("EU",   "Forge-MD",      "https://cdn.jsdelivr.net/gh/ShatakVPN/ConfigForge-V2Ray@main/configs/md/all.txt", 90),
    ("EU",   "Forge-RS",      "https://cdn.jsdelivr.net/gh/ShatakVPN/ConfigForge-V2Ray@main/configs/rs/all.txt", 90),
    ("GLOBAL", "Forge-SG",    "https://cdn.jsdelivr.net/gh/ShatakVPN/ConfigForge-V2Ray@main/configs/sg/all.txt", 110),
    ("GLOBAL", "Forge-JP",    "https://cdn.jsdelivr.net/gh/ShatakVPN/ConfigForge-V2Ray@main/configs/jp/all.txt", 110),
    ("GLOBAL", "Forge-AU",    "https://cdn.jsdelivr.net/gh/ShatakVPN/ConfigForge-V2Ray@main/configs/au/all.txt", 100),
    ("GLOBAL", "Forge-BR",    "https://cdn.jsdelivr.net/gh/ShatakVPN/ConfigForge-V2Ray@main/configs/br/all.txt", 100),
    ("GLOBAL", "Forge-IN",    "https://cdn.jsdelivr.net/gh/ShatakVPN/ConfigForge-V2Ray@main/configs/in/all.txt", 100),
    ("GLOBAL", "Forge-KR",    "https://cdn.jsdelivr.net/gh/ShatakVPN/ConfigForge-V2Ray@main/configs/kr/all.txt", 100),
    ("GLOBAL", "Forge-ID",    "https://cdn.jsdelivr.net/gh/ShatakVPN/ConfigForge-V2Ray@main/configs/id/all.txt", 90),
    ("NEAR",   "Soli-SA",      "https://cdn.jsdelivr.net/gh/SoliSpirit/v2ray-configs@main/Countries/Saudi_Arabia.txt", 90),
    ("NEAR",   "Soli-EG",      "https://cdn.jsdelivr.net/gh/SoliSpirit/v2ray-configs@main/Countries/Egypt.txt", 90),
    ("NEAR",   "Soli-GR",      "https://cdn.jsdelivr.net/gh/SoliSpirit/v2ray-configs@main/Countries/Greece.txt", 90),
    ("EU",     "OpenRay-DE",   "https://cdn.jsdelivr.net/gh/sakha1370/OpenRay@main/output/country/DE.txt", 120),
    ("EU",     "OpenRay-NL",   "https://cdn.jsdelivr.net/gh/sakha1370/OpenRay@main/output/country/NL.txt", 120),
    ("EU",     "OpenRay-FR",   "https://cdn.jsdelivr.net/gh/sakha1370/OpenRay@main/output/country/FR.txt", 120),
    ("EU",     "OpenRay-GB",   "https://cdn.jsdelivr.net/gh/sakha1370/OpenRay@main/output/country/GB.txt", 110),
    ("EU",     "OpenRay-IT",   "https://cdn.jsdelivr.net/gh/sakha1370/OpenRay@main/output/country/IT.txt", 100),
    ("EU",     "OpenRay-SE",   "https://cdn.jsdelivr.net/gh/sakha1370/OpenRay@main/output/country/SE.txt", 100),
    ("EU",     "OpenRay-FI",   "https://cdn.jsdelivr.net/gh/sakha1370/OpenRay@main/output/country/FI.txt", 100),
    ("EU",     "OpenRay-PL",   "https://cdn.jsdelivr.net/gh/sakha1370/OpenRay@main/output/country/PL.txt", 100),
    ("EU",     "OpenRay-CH",   "https://cdn.jsdelivr.net/gh/sakha1370/OpenRay@main/output/country/CH.txt", 100),
    ("EU",     "OpenRay-AT",   "https://cdn.jsdelivr.net/gh/sakha1370/OpenRay@main/output/country/AT.txt", 90),
    ("EU",     "OpenRay-ES",   "https://cdn.jsdelivr.net/gh/sakha1370/OpenRay@main/output/country/ES.txt", 90),
    ("EU",     "OpenRay-CZ",   "https://cdn.jsdelivr.net/gh/sakha1370/OpenRay@main/output/country/CZ.txt", 90),
    ("EU",     "OpenRay-UA",   "https://cdn.jsdelivr.net/gh/sakha1370/OpenRay@main/output/country/UA.txt", 90),
    ("EU",     "Soli-GB",      "https://cdn.jsdelivr.net/gh/SoliSpirit/v2ray-configs@main/Countries/United_Kingdom.txt", 110),
    ("EU",     "Soli-SE",      "https://cdn.jsdelivr.net/gh/SoliSpirit/v2ray-configs@main/Countries/Sweden.txt", 90),
    ("EU",     "Soli-FI",      "https://cdn.jsdelivr.net/gh/SoliSpirit/v2ray-configs@main/Countries/Finland.txt", 90),
    ("EU",     "Soli-CH",      "https://cdn.jsdelivr.net/gh/SoliSpirit/v2ray-configs@main/Countries/Switzerland.txt", 90),
    ("EU",     "Soli-PL",      "https://cdn.jsdelivr.net/gh/SoliSpirit/v2ray-configs@main/Countries/Poland.txt", 90),
    ("EU",     "Soli-ES",      "https://cdn.jsdelivr.net/gh/SoliSpirit/v2ray-configs@main/Countries/Spain.txt", 90),
    ("EU",     "Soli-AT",      "https://cdn.jsdelivr.net/gh/SoliSpirit/v2ray-configs@main/Countries/Austria.txt", 90),
    ("EU",     "Soli-NO",      "https://cdn.jsdelivr.net/gh/SoliSpirit/v2ray-configs@main/Countries/Norway.txt", 80),
    ("EU",     "Soli-IE",      "https://cdn.jsdelivr.net/gh/SoliSpirit/v2ray-configs@main/Countries/Ireland.txt", 80),
    ("GLOBAL", "OpenRay-SG",   "https://cdn.jsdelivr.net/gh/sakha1370/OpenRay@main/output/country/SG.txt", 110),
    ("GLOBAL", "OpenRay-JP",   "https://cdn.jsdelivr.net/gh/sakha1370/OpenRay@main/output/country/JP.txt", 110),
    ("GLOBAL", "OpenRay-CA",   "https://cdn.jsdelivr.net/gh/sakha1370/OpenRay@main/output/country/CA.txt", 100),
    ("GLOBAL", "OpenRay-AU",   "https://cdn.jsdelivr.net/gh/sakha1370/OpenRay@main/output/country/AU.txt", 90),
    ("GLOBAL", "OpenRay-KR",   "https://cdn.jsdelivr.net/gh/sakha1370/OpenRay@main/output/country/KR.txt", 90),
    ("GLOBAL", "OpenRay-BR",   "https://cdn.jsdelivr.net/gh/sakha1370/OpenRay@main/output/country/BR.txt", 90),
    ("GLOBAL", "OpenRay-IN",   "https://cdn.jsdelivr.net/gh/sakha1370/OpenRay@main/output/country/IN.txt", 90),
    ("GLOBAL", "OpenRay-TW",   "https://cdn.jsdelivr.net/gh/sakha1370/OpenRay@main/output/country/TW.txt", 90),
    ("GLOBAL", "Soli-SG",      "https://cdn.jsdelivr.net/gh/SoliSpirit/v2ray-configs@main/Countries/Singapore.txt", 100),
    ("GLOBAL", "Soli-JP",      "https://cdn.jsdelivr.net/gh/SoliSpirit/v2ray-configs@main/Countries/Japan.txt", 100),
    ("GLOBAL", "Soli-CA",      "https://cdn.jsdelivr.net/gh/SoliSpirit/v2ray-configs@main/Countries/Canada.txt", 100),
    ("GLOBAL", "Soli-AU",      "https://cdn.jsdelivr.net/gh/SoliSpirit/v2ray-configs@main/Countries/Australia.txt", 90),
    ("GLOBAL", "Soli-BR",      "https://cdn.jsdelivr.net/gh/SoliSpirit/v2ray-configs@main/Countries/Brazil.txt", 90),
    ("GLOBAL", "Soli-IN",      "https://cdn.jsdelivr.net/gh/SoliSpirit/v2ray-configs@main/Countries/India.txt", 90),
    ("GLOBAL", "Soli-KR",      "https://cdn.jsdelivr.net/gh/SoliSpirit/v2ray-configs@main/Countries/South_Korea.txt", 90),
    ("GLOBAL", "Soli-ZA",      "https://cdn.jsdelivr.net/gh/SoliSpirit/v2ray-configs@main/Countries/South_Africa.txt", 80),
    ("GLOBAL", "Soli-TW",      "https://cdn.jsdelivr.net/gh/SoliSpirit/v2ray-configs@main/Countries/Taiwan.txt", 80),
    ("GLOBAL", "Radar-VLESS",  "https://radarhub.top/by-protocol/vless.txt", 120),
    # --- Tier 3: Elite Verified & High-Volume Global Aggregators (v6.6) ---
    ("GLOBAL", "LatinaSub", "https://raw.githubusercontent.com/LalatinaHub/LatinaSub/main/result/sub", 260),
    ("GLOBAL", "WhiteDNS", "https://cdn.jsdelivr.net/gh/iampedii/whitedns-sub@main/base64.txt", 260),
    ("GLOBAL", "Delta-All", "https://raw.githubusercontent.com/Delta-Kronecker/V2ray-Config/refs/heads/main/config/all_configs.txt", 320),
    ("GLOBAL", "Rooster-Raw", "https://raw.githubusercontent.com/roosterkid/openproxylist/refs/heads/main/V2RAY_RAW.txt", 280),
    ("GLOBAL", "F0rc3-Best", "https://raw.githubusercontent.com/F0rc3Run/F0rc3Run/refs/heads/main/Best-Results/proxies.txt", 240),
    ("GLOBAL", "F0rc3-SS", "https://raw.githubusercontent.com/F0rc3Run/F0rc3Run/refs/heads/main/splitted-by-protocol/shadowsocks.txt", 220),
    ("GLOBAL", "F0rc3-Troj", "https://raw.githubusercontent.com/F0rc3Run/F0rc3Run/refs/heads/main/splitted-by-protocol/trojan.txt", 200),
    ("GLOBAL", "F0rc3-VMess", "https://raw.githubusercontent.com/F0rc3Run/F0rc3Run/refs/heads/main/splitted-by-protocol/vmess.txt", 200),
    ("GLOBAL", "F0rc3-VLESS", "https://raw.githubusercontent.com/F0rc3Run/F0rc3Run/refs/heads/main/splitted-by-protocol/vless.txt", 200),
    ("GLOBAL", "Epo-All", "https://cdn.jsdelivr.net/gh/Epodonios/v2ray-configs@main/All_Configs_Sub.txt", 240),
    ("GLOBAL", "Epo-SS", "https://cdn.jsdelivr.net/gh/Epodonios/v2ray-configs@main/Splitted-By-Protocol/ss.txt", 200),
    ("GLOBAL", "Epo-Troj", "https://cdn.jsdelivr.net/gh/Epodonios/v2ray-configs@main/Splitted-By-Protocol/trojan.txt", 180),
    ("GLOBAL", "Epo-VMess", "https://cdn.jsdelivr.net/gh/Epodonios/v2ray-configs@main/Splitted-By-Protocol/vmess.txt", 180),
    ("GLOBAL", "Epo-VLESS", "https://cdn.jsdelivr.net/gh/Epodonios/v2ray-configs@main/Splitted-By-Protocol/vless.txt", 180),
    ("GLOBAL", "Barry-All", "https://cdn.jsdelivr.net/gh/barry-far/V2ray-Config@main/All_Configs_Sub.txt", 220),
    ("GLOBAL", "Barry-VMess", "https://cdn.jsdelivr.net/gh/barry-far/V2ray-Config@main/Splitted-By-Protocol/vmess.txt", 180),
    ("GLOBAL", "Barry-VLESS", "https://cdn.jsdelivr.net/gh/barry-far/V2ray-Config@main/Splitted-By-Protocol/vless.txt", 180),
    ("GLOBAL", "EbraSha-All", "https://raw.githubusercontent.com/ebrasha/free-v2ray-public-list/refs/heads/main/V2Ray-Config-By-EbraSha.txt", 240),
    ("GLOBAL", "ALIILAPRO", "https://raw.githubusercontent.com/ALIILAPRO/v2rayNG-Config/main/server.txt", 220),
    ("GLOBAL", "4n0nymou3", "https://raw.githubusercontent.com/4n0nymou3/multi-proxy-config-fetcher/refs/heads/main/configs/proxy_configs.txt", 240),
    ("GLOBAL", "ShadowEx", "https://raw.githubusercontent.com/ShadowException/VPN/refs/heads/main/configs/VPN-cat", 200),
    ("GLOBAL", "v2forge", "https://raw.githubusercontent.com/NakuTenshi/v2forge/main/configs/configs.txt", 220),
    ("GLOBAL", "v2go-All", "https://cdn.jsdelivr.net/gh/Danialsamadi/v2go@main/AllConfigsSub.txt", 220),
    ("GLOBAL", "Morpheus-All", "https://cdn.jsdelivr.net/gh/morpheusadam/v2ray-config@main/subs/all.txt", 200),
    ("GLOBAL", "Forge-SS", "https://cdn.jsdelivr.net/gh/ShatakVPN/ConfigForge-V2Ray@main/configs/shadowsocks.txt", 200),
    ("GLOBAL", "Forge-Troj", "https://cdn.jsdelivr.net/gh/ShatakVPN/ConfigForge-V2Ray@main/configs/trojan.txt", 180),
    ("GLOBAL", "Forge-VMess", "https://cdn.jsdelivr.net/gh/ShatakVPN/ConfigForge-V2Ray@main/configs/vmess.txt", 180),
    ("GLOBAL", "Forge-VLESS", "https://cdn.jsdelivr.net/gh/ShatakVPN/ConfigForge-V2Ray@main/configs/vless.txt", 180),
    ("GLOBAL", "Matin-VLESS", "https://cdn.jsdelivr.net/gh/MatinGhanbari/v2ray-configs@main/subscriptions/filtered/subs/vless.txt", 180),
    ("GLOBAL", "Mahsa-Sub1", "https://raw.githubusercontent.com/mahsanet/MahsaFreeConfig/refs/heads/main/mci/sub_1.txt", 160),
    ("GLOBAL", "Goida-M1", "https://raw.githubusercontent.com/aneek0/goida-vpn-configs/main/githubmirror/1.txt", 180),
    ("GLOBAL", "Goida-M2", "https://raw.githubusercontent.com/aneek0/goida-vpn-configs/main/githubmirror/2.txt", 180),
    ("GLOBAL", "Goida-M4", "https://raw.githubusercontent.com/aneek0/goida-vpn-configs/main/githubmirror/4.txt", 180),
    ("GLOBAL", "NoMoreWalls", "https://raw.githubusercontent.com/peasoft/NoMoreWalls/master/list_raw.txt", 220),
    ("GLOBAL", "MahdiBland", "https://raw.githubusercontent.com/mahdibland/V2RayAggregator/master/sub/sub_merge.txt", 220),
    ("GLOBAL", "Pawdroid", "https://raw.githubusercontent.com/Pawdroid/Free-servers/main/sub", 200),
    ("GLOBAL", "Soroush-SS", "https://raw.githubusercontent.com/soroushmirzaei/telegram-configs-collector/main/protocols/shadowsocks", 200),
    ("GLOBAL", "Soroush-Troj", "https://raw.githubusercontent.com/soroushmirzaei/telegram-configs-collector/main/protocols/trojan", 180),
    ("GLOBAL", "Yebekhe-Mix", "https://raw.githubusercontent.com/yebekhe/TVC/main/subscriptions/xray/normal/mix", 200),
    ("GLOBAL", "Soli-All", "https://cdn.jsdelivr.net/gh/SoliSpirit/v2ray-configs@main/all_configs.txt", 220),
    # --- Tier 4: Dedicated Rare Countries Boost (Gulf + Latin America + Asia + Africa) ---
    # Gulf & Near MENA
    ("NEAR",   "Forge-SA",      "https://cdn.jsdelivr.net/gh/ShatakVPN/ConfigForge-V2Ray@main/configs/sa/all.txt", 110),
    ("NEAR",   "Forge-QA",      "https://cdn.jsdelivr.net/gh/ShatakVPN/ConfigForge-V2Ray@main/configs/qa/all.txt", 100),
    ("NEAR",   "Forge-KW",      "https://cdn.jsdelivr.net/gh/ShatakVPN/ConfigForge-V2Ray@main/configs/kw/all.txt", 100),
    ("NEAR",   "Forge-BH",      "https://cdn.jsdelivr.net/gh/ShatakVPN/ConfigForge-V2Ray@main/configs/bh/all.txt", 90),
    ("NEAR",   "Forge-OM",      "https://cdn.jsdelivr.net/gh/ShatakVPN/ConfigForge-V2Ray@main/configs/om/all.txt", 90),
    ("NEAR",   "Forge-JO",      "https://cdn.jsdelivr.net/gh/ShatakVPN/ConfigForge-V2Ray@main/configs/jo/all.txt", 90),
    ("NEAR",   "Forge-EG",      "https://cdn.jsdelivr.net/gh/ShatakVPN/ConfigForge-V2Ray@main/configs/eg/all.txt", 100),
    ("NEAR",   "Forge-GE",      "https://cdn.jsdelivr.net/gh/ShatakVPN/ConfigForge-V2Ray@main/configs/ge/all.txt", 90),
    ("NEAR",   "Forge-AM",      "https://cdn.jsdelivr.net/gh/ShatakVPN/ConfigForge-V2Ray@main/configs/am/all.txt", 90),
    ("NEAR",   "Forge-AZ",      "https://cdn.jsdelivr.net/gh/ShatakVPN/ConfigForge-V2Ray@main/configs/az/all.txt", 90),
    ("NEAR",   "Soli-QA",       "https://cdn.jsdelivr.net/gh/SoliSpirit/v2ray-configs@main/Countries/Qatar.txt", 90),
    ("NEAR",   "Soli-KW",       "https://cdn.jsdelivr.net/gh/SoliSpirit/v2ray-configs@main/Countries/Kuwait.txt", 90),
    ("NEAR",   "Soli-BH",       "https://cdn.jsdelivr.net/gh/SoliSpirit/v2ray-configs@main/Countries/Bahrain.txt", 80),
    ("NEAR",   "Soli-OM",       "https://cdn.jsdelivr.net/gh/SoliSpirit/v2ray-configs@main/Countries/Oman.txt", 80),
    ("NEAR",   "Soli-CY",       "https://cdn.jsdelivr.net/gh/SoliSpirit/v2ray-configs@main/Countries/Cyprus.txt", 90),
    ("NEAR",   "Soli-GE",       "https://cdn.jsdelivr.net/gh/SoliSpirit/v2ray-configs@main/Countries/Georgia.txt", 90),
    ("NEAR",   "Soli-AZ",       "https://cdn.jsdelivr.net/gh/SoliSpirit/v2ray-configs@main/Countries/Azerbaijan.txt", 90),
    ("NEAR",   "OpenRay-SA",    "https://cdn.jsdelivr.net/gh/sakha1370/OpenRay@main/output/country/SA.txt", 100),
    ("NEAR",   "OpenRay-QA",    "https://cdn.jsdelivr.net/gh/sakha1370/OpenRay@main/output/country/QA.txt", 90),
    ("NEAR",   "OpenRay-KW",    "https://cdn.jsdelivr.net/gh/sakha1370/OpenRay@main/output/country/KW.txt", 90),
    ("NEAR",   "OpenRay-EG",    "https://cdn.jsdelivr.net/gh/sakha1370/OpenRay@main/output/country/EG.txt", 90),
    ("NEAR",   "OpenRay-CY",    "https://cdn.jsdelivr.net/gh/sakha1370/OpenRay@main/output/country/CY.txt", 90),
    ("NEAR",   "Au1rxx-SA",     "https://cdn.jsdelivr.net/gh/Au1rxx/free-vpn-subscriptions@main/output/country/v2ray-base64-SA.txt", 100),
    ("NEAR",   "Au1rxx-EG",     "https://cdn.jsdelivr.net/gh/Au1rxx/free-vpn-subscriptions@main/output/country/v2ray-base64-EG.txt", 100),
    # Latin America
    ("GLOBAL", "Soli-MX",       "https://cdn.jsdelivr.net/gh/SoliSpirit/v2ray-configs@main/Countries/Mexico.txt", 100),
    ("GLOBAL", "Soli-CL",       "https://cdn.jsdelivr.net/gh/SoliSpirit/v2ray-configs@main/Countries/Chile.txt", 90),
    ("GLOBAL", "Soli-AR",       "https://cdn.jsdelivr.net/gh/SoliSpirit/v2ray-configs@main/Countries/Argentina.txt", 90),
    ("GLOBAL", "Soli-CO",       "https://cdn.jsdelivr.net/gh/SoliSpirit/v2ray-configs@main/Countries/Colombia.txt", 90),
    ("GLOBAL", "Soli-PE",       "https://cdn.jsdelivr.net/gh/SoliSpirit/v2ray-configs@main/Countries/Peru.txt", 80),
    ("GLOBAL", "Soli-PA",       "https://cdn.jsdelivr.net/gh/SoliSpirit/v2ray-configs@main/Countries/Panama.txt", 80),
    ("GLOBAL", "Forge-MX",      "https://cdn.jsdelivr.net/gh/ShatakVPN/ConfigForge-V2Ray@main/configs/mx/all.txt", 100),
    ("GLOBAL", "Forge-CL",      "https://cdn.jsdelivr.net/gh/ShatakVPN/ConfigForge-V2Ray@main/configs/cl/all.txt", 90),
    ("GLOBAL", "Forge-AR",      "https://cdn.jsdelivr.net/gh/ShatakVPN/ConfigForge-V2Ray@main/configs/ar/all.txt", 90),
    ("GLOBAL", "Forge-CO",      "https://cdn.jsdelivr.net/gh/ShatakVPN/ConfigForge-V2Ray@main/configs/co/all.txt", 90),
    ("GLOBAL", "OpenRay-MX",    "https://cdn.jsdelivr.net/gh/sakha1370/OpenRay@main/output/country/MX.txt", 90),
    ("GLOBAL", "OpenRay-CL",    "https://cdn.jsdelivr.net/gh/sakha1370/OpenRay@main/output/country/CL.txt", 90),
    ("GLOBAL", "OpenRay-AR",    "https://cdn.jsdelivr.net/gh/sakha1370/OpenRay@main/output/country/AR.txt", 90),
    ("GLOBAL", "OpenRay-CO",    "https://cdn.jsdelivr.net/gh/sakha1370/OpenRay@main/output/country/CO.txt", 90),
    ("GLOBAL", "v2go-CL",       "https://cdn.jsdelivr.net/gh/Danialsamadi/v2go@main/Splitted-By-Country/CL.txt", 90),
    ("GLOBAL", "v2go-AR",       "https://cdn.jsdelivr.net/gh/Danialsamadi/v2go@main/Splitted-By-Country/AR.txt", 90),
    ("GLOBAL", "v2go-CO",       "https://cdn.jsdelivr.net/gh/Danialsamadi/v2go@main/Splitted-By-Country/CO.txt", 90),
    ("GLOBAL", "Au1rxx-BR",     "https://cdn.jsdelivr.net/gh/Au1rxx/free-vpn-subscriptions@main/output/country/v2ray-base64-BR.txt", 100),
    ("GLOBAL", "Au1rxx-MX",     "https://cdn.jsdelivr.net/gh/Au1rxx/free-vpn-subscriptions@main/output/country/v2ray-base64-MX.txt", 90),
    ("GLOBAL", "Au1rxx-CL",     "https://cdn.jsdelivr.net/gh/Au1rxx/free-vpn-subscriptions@main/output/country/v2ray-base64-CL.txt", 90),
    # Asia, Oceania & Africa Rare Hubs
    ("GLOBAL", "Soli-MY",       "https://cdn.jsdelivr.net/gh/SoliSpirit/v2ray-configs@main/Countries/Malaysia.txt", 100),
    ("GLOBAL", "Soli-TH",       "https://cdn.jsdelivr.net/gh/SoliSpirit/v2ray-configs@main/Countries/Thailand.txt", 100),
    ("GLOBAL", "Soli-VN",       "https://cdn.jsdelivr.net/gh/SoliSpirit/v2ray-configs@main/Countries/Vietnam.txt", 100),
    ("GLOBAL", "Soli-PH",       "https://cdn.jsdelivr.net/gh/SoliSpirit/v2ray-configs@main/Countries/Philippines.txt", 90),
    ("GLOBAL", "Soli-ID",       "https://cdn.jsdelivr.net/gh/SoliSpirit/v2ray-configs@main/Countries/Indonesia.txt", 100),
    ("GLOBAL", "Soli-KZ",       "https://cdn.jsdelivr.net/gh/SoliSpirit/v2ray-configs@main/Countries/Kazakhstan.txt", 90),
    ("GLOBAL", "Soli-NZ",       "https://cdn.jsdelivr.net/gh/SoliSpirit/v2ray-configs@main/Countries/New_Zealand.txt", 80),
    ("GLOBAL", "Soli-MA",       "https://cdn.jsdelivr.net/gh/SoliSpirit/v2ray-configs@main/Countries/Morocco.txt", 80),
    ("GLOBAL", "Soli-KE",       "https://cdn.jsdelivr.net/gh/SoliSpirit/v2ray-configs@main/Countries/Kenya.txt", 80),
    ("GLOBAL", "Soli-NG",       "https://cdn.jsdelivr.net/gh/SoliSpirit/v2ray-configs@main/Countries/Nigeria.txt", 80),
    ("GLOBAL", "Forge-MY",      "https://cdn.jsdelivr.net/gh/ShatakVPN/ConfigForge-V2Ray@main/configs/my/all.txt", 100),
    ("GLOBAL", "Forge-TH",      "https://cdn.jsdelivr.net/gh/ShatakVPN/ConfigForge-V2Ray@main/configs/th/all.txt", 100),
    ("GLOBAL", "Forge-VN",      "https://cdn.jsdelivr.net/gh/ShatakVPN/ConfigForge-V2Ray@main/configs/vn/all.txt", 100),
    ("GLOBAL", "Forge-PH",      "https://cdn.jsdelivr.net/gh/ShatakVPN/ConfigForge-V2Ray@main/configs/ph/all.txt", 90),
    ("GLOBAL", "Forge-TW",      "https://cdn.jsdelivr.net/gh/ShatakVPN/ConfigForge-V2Ray@main/configs/tw/all.txt", 90),
    ("GLOBAL", "Forge-KZ",      "https://cdn.jsdelivr.net/gh/ShatakVPN/ConfigForge-V2Ray@main/configs/kz/all.txt", 90),
    ("GLOBAL", "Forge-ZA",      "https://cdn.jsdelivr.net/gh/ShatakVPN/ConfigForge-V2Ray@main/configs/za/all.txt", 90),
    ("GLOBAL", "OpenRay-MY",    "https://cdn.jsdelivr.net/gh/sakha1370/OpenRay@main/output/country/MY.txt", 90),
    ("GLOBAL", "OpenRay-TH",    "https://cdn.jsdelivr.net/gh/sakha1370/OpenRay@main/output/country/TH.txt", 90),
    ("GLOBAL", "OpenRay-VN",    "https://cdn.jsdelivr.net/gh/sakha1370/OpenRay@main/output/country/VN.txt", 90),
    ("GLOBAL", "OpenRay-ID",    "https://cdn.jsdelivr.net/gh/sakha1370/OpenRay@main/output/country/ID.txt", 90),
    ("GLOBAL", "OpenRay-ZA",    "https://cdn.jsdelivr.net/gh/sakha1370/OpenRay@main/output/country/ZA.txt", 90),
    ("GLOBAL", "Au1rxx-MY",     "https://cdn.jsdelivr.net/gh/Au1rxx/free-vpn-subscriptions@main/output/country/v2ray-base64-MY.txt", 90),
    ("GLOBAL", "Au1rxx-TH",     "https://cdn.jsdelivr.net/gh/Au1rxx/free-vpn-subscriptions@main/output/country/v2ray-base64-TH.txt", 90),
    ("GLOBAL", "Au1rxx-VN",     "https://cdn.jsdelivr.net/gh/Au1rxx/free-vpn-subscriptions@main/output/country/v2ray-base64-VN.txt", 90),
    ("GLOBAL", "Au1rxx-ZA",     "https://cdn.jsdelivr.net/gh/Au1rxx/free-vpn-subscriptions@main/output/country/v2ray-base64-ZA.txt", 90),
]

NEAR_LOW_PING_COUNTRIES = {
    "CY", "TR", "LB", "JO", "EG", "AE", "SA", "QA", "KW", "BH", "OM",
    "GE", "AM", "AZ", "GR", "BG", "RO",
}

EU_LOW_PING_COUNTRIES = {
    "IT", "AT", "DE", "HU", "CZ", "SK", "SI", "HR", "RS", "AL", "BA", "MK", "ME", "MT",
    "CH", "PL", "FR", "NL", "BE", "LU", "GB", "IE", "ES", "PT",
    "DK", "SE", "FI", "NO", "LT", "LV", "EE", "UA", "MD", "IS",
}

MENA_COUNTRIES = {
    "AE", "SA", "QA", "KW", "BH", "OM", "JO", "EG",
    "TR", "CY", "LB", "GE", "AM", "AZ", "MA", "TN", "DZ",
}

BLOCKED_COUNTRIES = {
    "IR", "SY", "CU", "KP", "RU", "BY", "CN", "HK", "MO",
    "AF", "MM", "SD", "SS", "VE", "YE", "IQ", "LY", "SO",
    "CF", "CD", "ER", "ZW", "XX", "T1", "A1", "A2", "EU",
}

NEAR_TAG_RE = re.compile(
    r"(?:^|[^A-Z])(AE|SA|QA|KW|BH|OM|JO|EG|TR|CY|GE|AM|LB|AZ|GR|BG|RO|"
    r"UAE|EMIRATES|DUBAI|ABUDHABI|RIYADH|SAUDI|DOHA|QATAR|KUWAIT|BAHRAIN|OMAN|"
    r"JORDAN|AMMAN|EGYPT|CAIRO|TURKEY|ISTANBUL|ANKARA|CYPRUS|GREECE|ATHENS|"
    r"BULGARIA|SOFIA|ROMANIA|BUCHAREST|GEORGIA|TBILISI|ARMENIA|YEREVAN)(?:$|[^A-Z])"
)

EU_TAG_RE = re.compile(
    r"(?:^|[^A-Z])(IT|DE|AT|CH|FR|NL|GB|UK|PL|SE|FI|ES|CZ|HU|BE|DK|IE|PT|NO|MD|UA|RS|HR|"
    r"ITALY|MILAN|GERMANY|FRANKFURT|AUSTRIA|VIENNA|SWITZERLAND|ZURICH|FRANCE|PARIS|"
    r"NETHERLANDS|AMSTERDAM|LONDON|BRITAIN|POLAND|WARSAW|SWEDEN|FINLAND|SPAIN)(?:$|[^A-Z])"
)

SS_CIPHER_MAP = {
    "aes-256-gcm": "SS-AES256",
    "aead_aes_256_gcm": "SS-AES256",
    "aes-128-gcm": "SS-AES128",
    "aead_aes_128_gcm": "SS-AES128",
    "chacha20-ietf-poly1305": "SS-CHACHA",
    "aead_chacha20_poly1305": "SS-CHACHA",
}

IPV4_RE = re.compile(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$")
UUID_HEX_RE = re.compile(r"^[0-9a-fA-F]{32}$")

PREV_FEED_FILE = "prev_vip_clean.txt"
PREV_REGISTRY_FILE = "prev_registry.json"
PREV_SOURCES_FILE = "prev_sources_state.json"

MEGA_COUNTRIES = {"US", "DE", "FR", "NL", "GB", "JP", "SG", "CA"}
ARAB_COUNTRIES = {"AE", "SA", "QA", "KW", "BH", "OM", "JO", "EG", "LB", "MA", "TN", "DZ", "PS"}
RARE_COUNTRIES = {
    "AU", "NZ", "TW", "MY", "TH", "VN", "PH", "ID", "KR", "IN", "KZ", "UZ", "PK", "BD", "LK", "NP", "KH", "LA", "MN", "BN",
    "BR", "MX", "CL", "AR", "CO", "PE", "PA", "EC", "UY", "CR", "PY", "BO", "DO", "GT", "HN", "SV", "NI", "JM", "TT", "PR",
    "ZA", "MA", "TN", "DZ", "NG", "KE", "GH", "MU", "SN", "TZ", "RW", "NA", "BW", "UG", "ZM", "AO", "CI", "CM", "ET", "SC",
    "CZ", "FI", "NO", "IE", "PT", "HU", "UA", "MD", "RS", "HR", "SK", "SI", "LT", "LV", "EE",
    "DK", "BE", "IS", "LU", "CH", "AT", "ES", "PL", "SE", "IT", "AL", "BA", "MK", "ME", "MT", "AD", "MC", "LI", "SM",
}

MAX_PREV_CANDIDATES = 1000
MAX_STAGE1_RAW = 32000
MAX_STAGE2_ALIVE = 9500
MAX_FINAL_NODES = 720
MAX_RAW_BYTES = 245_000
MIN_ACCEPTABLE_KBPS = 50
NEAR_RESERVED_SLOTS = 150
AI_BRIDGE_RESERVED_SLOTS = 42
EU_RESERVED_SLOTS = 210
EU_COUNTRY_CAP = 38
US_COUNTRY_CAP = 36
OTHER_COUNTRY_CAP = 30
MAX_PER_SUBNET_NEAR = 10
MAX_PER_SUBNET_GLOBAL = 8
MAX_PER_HOST_NEAR = 5
MAX_PER_HOST_GLOBAL = 3

MAX_AUTO_DISCOVERED_SOURCES = 280
MAX_COUNTRY_HUB_FEEDS = 1050
DISCOVERY_INTERVAL_SEC = 3 * 3600
COUNTRY_HUB_DISCOVERY_INTERVAL_SEC = 6 * 3600
PREV_GHOST_POOL_FILE = "prev_route_pool.json"

# Active 2026 Per-Country Super-Hubs (auto-crawled via GitHub Trees API for 80-130+ live countries)
COUNTRY_HUB_REPOS = [
    ("miladtahanian/V2RayScrapeByCountry", "main", ("countries/",)),
    ("itsyebekhe/PSG", "main", ("subscriptions/locations/normal/", "subscriptions/locations/")),
    ("0xRadikal/Free-v2ray-Configs", "main", ("countries/",)),
    ("Danialsamadi/v2go", "main", ("splitted-by-country/",)),
    ("Au1rxx/free-vpn-subscriptions", "main", ("output/country/",)),
    ("SoliSpirit/v2ray-configs", "main", ("countries/",)),
    ("F0rc3Run/F0rc3Run", "main", ("splitted-by-country/",)),
    ("Argh73/VpnConfigCollector", "main", ("splitted-by-country/",)),
    ("sakha1370/OpenRay", "main", ("output/country/",)),
    ("ShatakVPN/ConfigForge-V2Ray", "main", ("configs/",)),
]

COUNTRY_NAME_TO_ISO2 = {
    "albania": "AL", "algeria": "DZ", "andorra": "AD", "angola": "AO", "argentina": "AR",
    "armenia": "AM", "australia": "AU", "austria": "AT", "azerbaijan": "AZ", "bahamas": "BS",
    "bahrain": "BH", "bangladesh": "BD", "barbados": "BB", "belgium": "BE", "belize": "BZ",
    "benin": "BJ", "bermuda": "BM", "bhutan": "BT", "bolivia": "BO", "bosnia": "BA",
    "bosnia_and_herzegovina": "BA", "botswana": "BW", "brazil": "BR", "brunei": "BN",
    "bulgaria": "BG", "burkina_faso": "BF", "cambodia": "KH", "cameroon": "CM", "canada": "CA",
    "chile": "CL", "colombia": "CO", "costa_rica": "CR", "cote_divoire": "CI", "ivory_coast": "CI",
    "croatia": "HR", "cyprus": "CY", "czech": "CZ", "czechia": "CZ", "czech_republic": "CZ",
    "denmark": "DK", "djibouti": "DJ", "dominican_republic": "DO", "ecuador": "EC", "egypt": "EG",
    "el_salvador": "SV", "estonia": "EE", "ethiopia": "ET", "fiji": "FJ", "finland": "FI",
    "france": "FR", "gabon": "GA", "gambia": "GM", "georgia": "GE", "germany": "DE",
    "ghana": "GH", "gibraltar": "GI", "greece": "GR", "greenland": "GL", "guatemala": "GT",
    "guinea": "GN", "guyana": "GY", "haiti": "HT", "honduras": "HN", "hungary": "HU",
    "iceland": "IS", "india": "IN", "indonesia": "ID", "ireland": "IE", "israel": "IL",
    "italy": "IT", "jamaica": "JM", "japan": "JP", "jordan": "JO", "kazakhstan": "KZ",
    "kenya": "KE", "korea": "KR", "south_korea": "KR", "republic_of_korea": "KR",
    "kosovo": "XK", "kuwait": "KW", "kyrgyzstan": "KG", "laos": "LA", "latvia": "LV",
    "lebanon": "LB", "lesotho": "LS", "liberia": "LR", "liechtenstein": "LI", "lithuania": "LT",
    "luxembourg": "LU", "macedonia": "MK", "north_macedonia": "MK", "madagascar": "MG",
    "malawi": "MW", "malaysia": "MY", "maldives": "MV", "mali": "ML", "malta": "MT",
    "mauritania": "MR", "mauritius": "MU", "mexico": "MX", "moldova": "MD", "monaco": "MC",
    "mongolia": "MN", "montenegro": "ME", "morocco": "MA", "mozambique": "MZ", "namibia": "NA",
    "nepal": "NP", "netherlands": "NL", "holland": "NL", "new_zealand": "NZ", "nicaragua": "NI",
    "niger": "NE", "nigeria": "NG", "norway": "NO", "oman": "OM", "pakistan": "PK",
    "palestine": "PS", "panama": "PA", "papua_new_guinea": "PG", "paraguay": "PY", "peru": "PE",
    "philippines": "PH", "poland": "PL", "portugal": "PT", "puerto_rico": "PR", "qatar": "QA",
    "reunion": "RE", "romania": "RO", "rwanda": "RW", "san_marino": "SM", "saudi": "SA",
    "saudi_arabia": "SA", "senegal": "SN", "serbia": "RS", "seychelles": "SC",
    "sierra_leone": "SL", "singapore": "SG", "slovakia": "SK", "slovenia": "SI",
    "south_africa": "ZA", "spain": "ES", "sri_lanka": "LK", "suriname": "SR", "sweden": "SE",
    "switzerland": "CH", "taiwan": "TW", "tajikistan": "TJ", "tanzania": "TZ", "thailand": "TH",
    "togo": "TG", "trinidad_and_tobago": "TT", "tunisia": "TN", "turkey": "TR", "turkiye": "TR",
    "turkmenistan": "TM", "uganda": "UG", "ukraine": "UA", "uae": "AE",
    "united_arab_emirates": "AE", "uk": "GB", "britain": "GB", "united_kingdom": "GB",
    "usa": "US", "united_states": "US", "united_states_of_america": "US", "uruguay": "UY",
    "uzbekistan": "UZ", "vietnam": "VN", "viet_nam": "VN", "zambia": "ZM",
}
VALID_ISO2_SET = set(COUNTRY_NAME_TO_ISO2.values()) - BLOCKED_COUNTRIES

META_DIRECTORIES_V7 = [
    "https://raw.githubusercontent.com/mehdirzfx/v2ray-sub/main/README.md",
    "https://raw.githubusercontent.com/Kolandone/v2raycollector/main/Sources.json",
    "https://raw.githubusercontent.com/patterniha/Free-Configs/main/sources.txt",
    "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/scripts/sources.py",
    "https://raw.githubusercontent.com/Leadaxe/LxBox/main/docs/PUBLIC_SOURCES.md",
    "https://raw.githubusercontent.com/sakha1370/OpenRay/main/README.md",
    "https://raw.githubusercontent.com/mahdibland/V2RayAggregator/master/README.md",
]
GHOST_CDN_NETS = [
    ipaddress.ip_network("104.16.0.0/12"), ipaddress.ip_network("172.64.0.0/13"),
    ipaddress.ip_network("162.158.0.0/15"), ipaddress.ip_network("188.114.96.0/20"),
    ipaddress.ip_network("198.41.128.0/17"), ipaddress.ip_network("108.162.192.0/18"),
    ipaddress.ip_network("141.101.64.0/18"), ipaddress.ip_network("190.93.240.0/20"),
    ipaddress.ip_network("197.234.240.0/22"), ipaddress.ip_network("173.245.48.0/20"),
    ipaddress.ip_network("103.21.244.0/22"), ipaddress.ip_network("103.22.200.0/22"),
    ipaddress.ip_network("103.31.4.0/22"), ipaddress.ip_network("151.101.0.0/16"),
    ipaddress.ip_network("199.232.0.0/16"),
]
SOURCE_QUARANTINE_SEC = 2 * 3600

# Self-contained Zero-Dependency Java 8+ Real Tunnel Exit-IP + 64KB Speed + CF WAF + 2-Gate Fair AI Verifier
JAVA_VERIFIER_SRC = r"""
import java.io.*;
import java.math.BigInteger;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.regex.*;
import java.util.zip.CRC32;
import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import javax.net.ssl.*;

public final class RealExitVerifier {
    private static final SecureRandom RNG = new SecureRandom();
    private static final Pattern TRACE_LOC = Pattern.compile("loc=([A-Z]{2})");
    private static final Pattern TRACE_IP = Pattern.compile("(?m)^ip=([^\\s]+)");
    private static final Pattern JSON_CC = Pattern.compile("\"country\"\\s*:\\s*\"([A-Z]{2})\"");
    private static final Pattern JSON_IP = Pattern.compile("\"ip\"\\s*:\\s*\"([^\"]+)\"");
    private static final String WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
    private static final byte[] SS_SUBKEY_INFO = "ss-subkey".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] VMESS_MAGIC = "c48619fe-8f02-49e0-b9e9-edf763e17e21".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] VMESS_KDF_SALT = "VMess AEAD KDF".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] KDF_AUTH_ID = "AES Auth ID Encryption".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] KDF_HLEN_K = "VMess Header AEAD Key_Length".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] KDF_HLEN_N = "VMess Header AEAD Nonce_Length".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] KDF_HDR_K = "VMess Header AEAD Key".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] KDF_HDR_N = "VMess Header AEAD Nonce".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] KDF_RLEN_K = "AEAD Resp Header Len Key".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] KDF_RLEN_N = "AEAD Resp Header Len IV".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] KDF_RHDR_K = "AEAD Resp Header Key".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] KDF_RHDR_N = "AEAD Resp Header IV".getBytes(StandardCharsets.US_ASCII);
    private static final Set<String> BLOCKED_CC = new HashSet<>(Arrays.asList(
            "IR","SY","CU","KP","RU","BY","CN","HK","MO","AF","MM","SD","SS",
            "VE","YE","IQ","LY","SO","CF","CD","ER","ZW","XX","T1","A1","A2","EU"
    ));
    private static final Set<String> EU_CC = new HashSet<>(Arrays.asList(
            "DE","NL","FR","GB","CH","IT","AT","SE","FI","NO","PL","ES","CZ","RO","HU",
            "BE","DK","IE","PT","GR","BG","SK","LT","LV","EE","LU","IS","UA","RS","HR",
            "MD","SI","AL","BA","MK","ME","MT"
    ));
    private static final Pattern YT_GL_PAT = Pattern.compile("\"INNERTUBE_CONTEXT_GL\"\\s*:\\s*\"([A-Z]{2})\"");
    private static final Pattern CONSENT_GL_PAT = Pattern.compile("[?&]gl=([A-Z]{2})");
    private static final String CHACHA_ALG = detectChaChaAlg();
    private static final Map<String, String> DNS_CACHE = new ConcurrentHashMap<>();
    private static SSLSocketFactory SSL_FACTORY;

    private static String detectChaChaAlg() {
        for (String name : new String[]{"ChaCha20-Poly1305", "ChaCha20/Poly1305/NoPadding"}) {
            try {
                Cipher c = Cipher.getInstance(name);
                c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(new byte[32], "ChaCha20"), new IvParameterSpec(new byte[12]));
                if (c.doFinal(new byte[]{1}).length == 17) return name;
            } catch (Throwable ignored) {}
        }
        return null;
    }

    private static boolean isPublicIpv4(String ip) {
        if (ip == null) return false;
        String[] p = ip.split("\\.");
        if (p.length != 4) return false;
        try {
            int b0 = Integer.parseInt(p[0]), b1 = Integer.parseInt(p[1]),
                b2 = Integer.parseInt(p[2]), b3 = Integer.parseInt(p[3]);
            if (b0 < 0 || b0 > 255 || b1 < 0 || b1 > 255 || b2 < 0 || b2 > 255 || b3 < 0 || b3 > 255) return false;
            if (b0 == 0 || b0 == 10 || b0 == 127 || b0 >= 224) return false;
            if (b0 == 192 && b1 == 168) return false;
            if (b0 == 172 && b1 >= 16 && b1 <= 31) return false;
            if (b0 == 169 && b1 == 254) return false;
            if (b0 == 100 && b1 >= 64 && b1 <= 127) return false;
            return !(b0 == 198 && (b1 == 18 || b1 == 19));
        } catch (Throwable ignored) { return false; }
    }

    private static String resolvePublicIpv4(String host) {
        if (host == null || host.isEmpty()) return null;
        String norm = host.toLowerCase(Locale.ROOT).trim();
        String cached = DNS_CACHE.get(norm);
        if (cached != null) return cached.isEmpty() ? null : cached;
        if (norm.matches("^\\d+\\.\\d+\\.\\d+\\.\\d+$")) {
            String res = isPublicIpv4(norm) ? norm : "";
            DNS_CACHE.put(norm, res);
            return res.isEmpty() ? null : res;
        }
        try {
            for (InetAddress a : InetAddress.getAllByName(norm)) {
                if (a instanceof Inet4Address) {
                    String ip = a.getHostAddress();
                    if (isPublicIpv4(ip)) {
                        DNS_CACHE.put(norm, ip);
                        return ip;
                    }
                }
            }
        } catch (Throwable ignored) {}
        DNS_CACHE.put(norm, "");
        return null;
    }

    private static SSLSocket wrapStrictTls(Socket raw, String sni, int port, int timeoutMs) throws Exception {
        SSLSocket ssl = (SSLSocket) SSL_FACTORY.createSocket(raw, sni, port, true);
        List<String> protos = new ArrayList<>();
        for (String p : ssl.getSupportedProtocols()) {
            if ("TLSv1.3".equals(p) || "TLSv1.2".equals(p)) protos.add(p);
        }
        if (!protos.isEmpty()) ssl.setEnabledProtocols(protos.toArray(new String[0]));
        SSLParameters sp = ssl.getSSLParameters();
        sp.setEndpointIdentificationAlgorithm("HTTPS");
        if (sni != null && !sni.isEmpty()) {
            sp.setServerNames(Collections.singletonList(new SNIHostName(sni)));
        }
        ssl.setSSLParameters(sp);
        ssl.setSoTimeout(timeoutMs);
        ssl.startHandshake();
        SSLSession ses = ssl.getSession();
        if (ses == null || !ses.isValid() || ses.getPeerCertificates() == null || ses.getPeerCertificates().length == 0) {
            throw new SSLPeerUnverifiedException("Invalid TLS session");
        }
        return ssl;
    }

    private static String readHeaderBlock(InputStream in) throws IOException {
        ByteArrayOutputStream buf = new ByteArrayOutputStream(512);
        int st = 0, b;
        while (buf.size() < 16384 && (b = in.read()) != -1) {
            buf.write(b);
            if (b == 13) st = (st == 0 || st == 2) ? st + 1 : 1;
            else if (b == 10) {
                if (st == 1) st = 2;
                else if (st == 3) break;
                else st = 0;
            } else st = 0;
        }
        return buf.size() == 0 ? null : new String(buf.toByteArray(), StandardCharsets.US_ASCII);
    }

    private static String decodeChunkedBody(String body) {
        StringBuilder out = new StringBuilder();
        int p = 0, n = body.length();
        while (p < n) {
            int cr = body.indexOf("\r\n", p);
            if (cr < 0) break;
            String szLine = body.substring(p, cr).trim();
            int semi = szLine.indexOf(';');
            if (semi >= 0) szLine = szLine.substring(0, semi).trim();
            int sz;
            try { sz = Integer.parseInt(szLine, 16); } catch (Throwable t) { break; }
            p = cr + 2;
            if (sz <= 0 || p + sz > n) break;
            out.append(body, p, p + sz);
            p += sz + 2;
        }
        return out.toString();
    }

    private static byte[] parseUuid(String u) {
        String hex = u.replace("-", "").trim();
        if (hex.length() != 32) return null;
        byte[] out = new byte[16];
        for (int i = 0; i < 16; i++) {
            int hi = Character.digit(hex.charAt(i * 2), 16);
            int lo = Character.digit(hex.charAt(i * 2 + 1), 16);
            if (hi < 0 || lo < 0) return null;
            out[i] = (byte) ((hi << 4) | lo);
        }
        return out;
    }

    private static byte[] buildSocks5DomainAddr(String host, int port) {
        byte[] hb = host.getBytes(StandardCharsets.US_ASCII);
        byte[] out = new byte[1 + 1 + hb.length + 2];
        out[0] = 0x03;
        out[1] = (byte) hb.length;
        System.arraycopy(hb, 0, out, 2, hb.length);
        out[2 + hb.length] = (byte) ((port >> 8) & 0xFF);
        out[3 + hb.length] = (byte) (port & 0xFF);
        return out;
    }

    private static String sha224Hex(byte[] data) throws Exception {
        byte[] d = MessageDigest.getInstance("SHA-224").digest(data);
        char[] alph = "0123456789abcdef".toCharArray();
        char[] out = new char[d.length * 2];
        for (int i = 0; i < d.length; i++) {
            out[i * 2] = alph[(d[i] >>> 4) & 0x0F];
            out[i * 2 + 1] = alph[d[i] & 0x0F];
        }
        return new String(out);
    }

    private static byte[] evpMd5(byte[] pw, int keyLen) throws Exception {
        MessageDigest md5 = MessageDigest.getInstance("MD5");
        byte[] res = new byte[keyLen];
        byte[] prev = null;
        int filled = 0;
        while (filled < keyLen) {
            md5.reset();
            if (prev != null) md5.update(prev);
            md5.update(pw);
            prev = md5.digest();
            int cp = Math.min(prev.length, keyLen - filled);
            System.arraycopy(prev, 0, res, filled, cp);
            filled += cp;
        }
        return res;
    }

    private static byte[] hkdfSha1(byte[] ikm, byte[] salt, byte[] info, int outLen) throws Exception {
        Mac hmac = Mac.getInstance("HmacSHA1");
        hmac.init(new SecretKeySpec(salt, "HmacSHA1"));
        byte[] prk = hmac.doFinal(ikm);
        byte[] out = new byte[outLen];
        byte[] t = new byte[0];
        int filled = 0;
        byte ctr = 1;
        while (filled < outLen) {
            hmac.init(new SecretKeySpec(prk, "HmacSHA1"));
            hmac.update(t);
            hmac.update(info);
            hmac.update(ctr++);
            t = hmac.doFinal();
            int cp = Math.min(t.length, outLen - filled);
            System.arraycopy(t, 0, out, filled, cp);
            filled += cp;
        }
        return out;
    }

    private static void incNonceLE(byte[] n) {
        for (int i = 0; i < n.length; i++) {
            int v = (n[i] & 0xFF) + 1;
            n[i] = (byte) v;
            if ((v & 0x100) == 0) break;
        }
    }

    private interface HashFn { byte[] hash(byte[] data) throws Exception; }
    private static final HashFn SHA256_FN = new HashFn() {
        @Override public byte[] hash(byte[] data) throws Exception {
            return MessageDigest.getInstance("SHA-256").digest(data);
        }
    };

    private static HashFn wrapHmac(final HashFn inner, byte[] key) throws Exception {
        byte[] k = key.length > 64 ? inner.hash(key) : key;
        final byte[] ipad = new byte[64], opad = new byte[64];
        for (int i = 0; i < 64; i++) {
            byte b = (i < k.length) ? k[i] : 0;
            ipad[i] = (byte) (b ^ 0x36);
            opad[i] = (byte) (b ^ 0x5C);
        }
        return new HashFn() {
            @Override public byte[] hash(byte[] msg) throws Exception {
                byte[] inBuf = new byte[64 + msg.length];
                System.arraycopy(ipad, 0, inBuf, 0, 64);
                System.arraycopy(msg, 0, inBuf, 64, msg.length);
                byte[] id = inner.hash(inBuf);
                byte[] outBuf = new byte[64 + id.length];
                System.arraycopy(opad, 0, outBuf, 0, 64);
                System.arraycopy(id, 0, outBuf, 64, id.length);
                return inner.hash(outBuf);
            }
        };
    }

    private static byte[] vmessKdf(byte[] key, byte[]... path) throws Exception {
        HashFn cur = wrapHmac(SHA256_FN, VMESS_KDF_SALT);
        for (byte[] p : path) cur = wrapHmac(cur, p);
        return cur.hash(key);
    }

    private static int fnv1a32(byte[] d, int len) {
        int h = 0x811c9dc5;
        for (int i = 0; i < len; i++) { h ^= (d[i] & 0xFF); h *= 0x01000193; }
        return h;
    }

    private static byte[] aesGcm(Cipher c, int mode, SecretKeySpec k, byte[] iv, byte[] aad, byte[] in, int off, int len) throws Exception {
        c.init(mode, k, new GCMParameterSpec(128, iv));
        if (aad != null && aad.length > 0) c.updateAAD(aad);
        return c.doFinal(in, off, len);
    }

    private static abstract class BaseWrapSocket extends Socket {
        protected final Socket base;
        BaseWrapSocket(Socket base) { this.base = base; }
        @Override public void close() throws IOException { base.close(); }
        @Override public boolean isClosed() { return base.isClosed(); }
        @Override public boolean isConnected() { return base.isConnected(); }
        @Override public void setSoTimeout(int t) throws SocketException { base.setSoTimeout(t); }
        @Override public int getSoTimeout() throws SocketException { return base.getSoTimeout(); }
        @Override public InetAddress getInetAddress() { return base.getInetAddress(); }
        @Override public int getPort() { return base.getPort(); }
    }

    private static final class BufSocket extends BaseWrapSocket {
        private final InputStream in;
        BufSocket(Socket base, InputStream in) { super(base); this.in = in; }
        @Override public InputStream getInputStream() { return in; }
        @Override public OutputStream getOutputStream() throws IOException { return base.getOutputStream(); }
    }

    private static final class WsSocket extends BaseWrapSocket {
        private final DataInputStream rawIn;
        private final OutputStream rawOut;
        private final Object wLock = new Object();
        private final InputStream wsIn;
        private final OutputStream wsOut;
        private volatile boolean closed = false;

        WsSocket(Socket base, InputStream bis, OutputStream rawOut) {
            super(base);
            this.rawIn = new DataInputStream(bis);
            this.rawOut = rawOut;
            this.wsOut = new OutputStream() {
                @Override public void write(int b) throws IOException { write(new byte[]{(byte) b}, 0, 1); }
                @Override public void write(byte[] b, int off, int len) throws IOException {
                    int pos = off, end = off + len;
                    while (pos < end) {
                        int ch = Math.min(32768, end - pos);
                        sendFrame(0x82, b, pos, ch);
                        pos += ch;
                    }
                }
                @Override public void flush() throws IOException { synchronized (wLock) { rawOut.flush(); } }
                @Override public void close() throws IOException { WsSocket.this.close(); }
            };
            this.wsIn = new InputStream() {
                private byte[] buf = null;
                private int pos = 0, len = 0;
                @Override public int read() throws IOException {
                    byte[] one = new byte[1];
                    int r = read(one, 0, 1);
                    return r == -1 ? -1 : (one[0] & 0xFF);
                }
                @Override public int read(byte[] b, int off, int l) throws IOException {
                    if (l <= 0) return 0;
                    while (pos >= len) {
                        if (closed || !nextFrame()) return -1;
                    }
                    int cp = Math.min(len - pos, l);
                    System.arraycopy(buf, pos, b, off, cp);
                    pos += cp;
                    return cp;
                }
                private boolean nextFrame() throws IOException {
                    int ctrl = 0;
                    while (!closed) {
                        int b0;
                        try { b0 = rawIn.readUnsignedByte(); } catch (EOFException e) { closed = true; return false; }
                        int b1 = rawIn.readUnsignedByte();
                        int op = b0 & 0x0F;
                        boolean masked = (b1 & 0x80) != 0;
                        long plen = b1 & 0x7F;
                        if (plen == 126) plen = rawIn.readUnsignedShort();
                        else if (plen == 127) plen = rawIn.readLong();
                        if (plen < 0 || plen > 262144) throw new IOException("WS frame too big");
                        byte[] mk = null;
                        if (masked) { mk = new byte[4]; rawIn.readFully(mk); }
                        int p = (int) plen;
                        byte[] pay = new byte[p];
                        if (p > 0) {
                            rawIn.readFully(pay);
                            if (masked) for (int i = 0; i < p; i++) pay[i] ^= mk[i & 3];
                        }
                        if (op == 0x08) { closed = true; return false; }
                        if (op == 0x09) {
                            if (++ctrl > 16) throw new IOException("WS ping flood");
                            try { sendFrame(0x8A, pay, 0, p); } catch (Throwable ignored) {}
                            continue;
                        }
                        if (op == 0x0A) { if (++ctrl > 16) throw new IOException("WS pong flood"); continue; }
                        if ((op == 0 || op == 1 || op == 2) && p > 0) { buf = pay; pos = 0; len = p; return true; }
                    }
                    return false;
                }
                @Override public void close() throws IOException { WsSocket.this.close(); }
            };
        }

        private void sendFrame(int fb, byte[] data, int off, int len) throws IOException {
            byte[] mk = new byte[4];
            RNG.nextBytes(mk);
            int hlen = (len <= 125) ? 6 : (len <= 65535 ? 8 : 14);
            byte[] f = new byte[hlen + len];
            f[0] = (byte) fb;
            int idx;
            if (len <= 125) { f[1] = (byte) (0x80 | len); idx = 2; }
            else if (len <= 65535) { f[1] = (byte) (0x80 | 126); f[2] = (byte) (len >> 8); f[3] = (byte) len; idx = 4; }
            else { f[1] = (byte) (0x80 | 127); f[6] = (byte) (len >>> 24); f[7] = (byte) (len >>> 16); f[8] = (byte) (len >>> 8); f[9] = (byte) len; idx = 10; }
            System.arraycopy(mk, 0, f, idx, 4);
            idx += 4;
            for (int i = 0; i < len; i++) f[idx + i] = (byte) (data[off + i] ^ mk[i & 3]);
            synchronized (wLock) { rawOut.write(f); rawOut.flush(); }
        }
        @Override public InputStream getInputStream() { return wsIn; }
        @Override public OutputStream getOutputStream() { return wsOut; }
        @Override public void close() throws IOException { closed = true; super.close(); }
    }

    private static final class DeferredSocket extends BaseWrapSocket {
        private final byte[] hdr;
        private final boolean stripVless;
        private volatile boolean sent = false;
        private final Object lock = new Object();
        private final InputStream wIn;
        private final OutputStream wOut;

        DeferredSocket(Socket base, byte[] hdr, boolean stripVless) throws IOException {
            super(base);
            this.hdr = hdr;
            this.stripVless = stripVless;
            final InputStream rIn = base.getInputStream();
            final OutputStream rOut = base.getOutputStream();
            this.wOut = new OutputStream() {
                @Override public void write(int b) throws IOException { write(new byte[]{(byte) b}, 0, 1); }
                @Override public void write(byte[] b, int off, int len) throws IOException {
                    if (len <= 0) return;
                    synchronized (lock) {
                        if (!sent) {
                            sent = true;
                            byte[] m = new byte[hdr.length + len];
                            System.arraycopy(hdr, 0, m, 0, hdr.length);
                            System.arraycopy(b, off, m, hdr.length, len);
                            rOut.write(m);
                            return;
                        }
                    }
                    rOut.write(b, off, len);
                }
                @Override public void flush() throws IOException { rOut.flush(); }
                @Override public void close() throws IOException { DeferredSocket.this.close(); }
            };
            this.wIn = new InputStream() {
                private boolean stripped = !stripVless;
                @Override public int read() throws IOException {
                    byte[] one = new byte[1];
                    int r = read(one, 0, 1);
                    return r == -1 ? -1 : (one[0] & 0xFF);
                }
                @Override public int read(byte[] b, int off, int len) throws IOException {
                    if (len <= 0) return 0;
                    if (!sent) { synchronized (lock) { if (!sent) { sent = true; rOut.write(hdr); rOut.flush(); } } }
                    if (!stripped) {
                        int ver = rIn.read();
                        if (ver != 0) return -1;
                        int aLen = rIn.read();
                        if (aLen < 0) return -1;
                        for (int i = 0; i < aLen; i++) if (rIn.read() < 0) return -1;
                        stripped = true;
                    }
                    return rIn.read(b, off, len);
                }
                @Override public void close() throws IOException { DeferredSocket.this.close(); }
            };
        }
        @Override public InputStream getInputStream() { return wIn; }
        @Override public OutputStream getOutputStream() { return wOut; }
    }

    private static final class SsSocket extends BaseWrapSocket {
        private final boolean isChaCha;
        private final int keyLen;
        private final byte[] masterKey, txSalt, addrHdr;
        private final SecretKeySpec txKeySpec;
        private final Cipher txCipher;
        private final byte[] txNonce = new byte[12];
        private final DataInputStream rawIn;
        private final OutputStream rawOut;
        private final Object wLock = new Object();
        private volatile boolean hdrSent = false;
        private final InputStream sIn;
        private final OutputStream sOut;

        SsSocket(Socket base, String proto, String pw, String destHost, int destPort) throws Exception {
            super(base);
            this.isChaCha = "SS-CHACHA".equals(proto);
            if (isChaCha && CHACHA_ALG == null) throw new IOException("No ChaCha20");
            this.keyLen = "SS-AES128".equals(proto) ? 16 : 32;
            this.addrHdr = buildSocks5DomainAddr(destHost, destPort);
            this.masterKey = evpMd5(pw.getBytes(StandardCharsets.UTF_8), keyLen);
            this.txSalt = new byte[keyLen];
            RNG.nextBytes(txSalt);
            byte[] txSub = hkdfSha1(masterKey, txSalt, SS_SUBKEY_INFO, keyLen);
            this.txKeySpec = new SecretKeySpec(txSub, isChaCha ? "ChaCha20" : "AES");
            this.txCipher = Cipher.getInstance(isChaCha ? CHACHA_ALG : "AES/GCM/NoPadding");
            this.rawIn = new DataInputStream(new BufferedInputStream(base.getInputStream(), 16384));
            this.rawOut = base.getOutputStream();

            this.sOut = new OutputStream() {
                @Override public void write(int b) throws IOException { write(new byte[]{(byte) b}, 0, 1); }
                @Override public void write(byte[] b, int off, int len) throws IOException {
                    if (len <= 0) return;
                    synchronized (wLock) {
                        if (!hdrSent) {
                            hdrSent = true;
                            int fp = Math.min(len, 0x3FFF - addrHdr.length);
                            byte[] m = new byte[addrHdr.length + fp];
                            System.arraycopy(addrHdr, 0, m, 0, addrHdr.length);
                            System.arraycopy(b, off, m, addrHdr.length, fp);
                            writeChunk(m, 0, m.length, true);
                            int pos = off + fp, end = off + len;
                            while (pos < end) { int ch = Math.min(0x3FFF, end - pos); writeChunk(b, pos, ch, false); pos += ch; }
                            return;
                        }
                        int pos = off, end = off + len;
                        while (pos < end) { int ch = Math.min(0x3FFF, end - pos); writeChunk(b, pos, ch, false); pos += ch; }
                    }
                }
                @Override public void flush() throws IOException { synchronized (wLock) { rawOut.flush(); } }
                @Override public void close() throws IOException { SsSocket.this.close(); }
            };
            this.sIn = new InputStream() {
                private SecretKeySpec rxKeySpec = null;
                private Cipher rxCipher = null;
                private final byte[] rxNonce = new byte[12];
                private byte[] pBuf = null;
                private int pPos = 0, pLen = 0;
                @Override public int read() throws IOException {
                    byte[] one = new byte[1];
                    int r = read(one, 0, 1);
                    return r == -1 ? -1 : (one[0] & 0xFF);
                }
                @Override public int read(byte[] b, int off, int len) throws IOException {
                    if (len <= 0) return 0;
                    if (!hdrSent) { synchronized (wLock) { if (!hdrSent) { hdrSent = true; writeChunk(addrHdr, 0, addrHdr.length, true); rawOut.flush(); } } }
                    while (pPos >= pLen) {
                        try {
                            if (rxKeySpec == null) {
                                byte[] rs = new byte[keyLen];
                                rawIn.readFully(rs);
                                byte[] rSub = hkdfSha1(masterKey, rs, SS_SUBKEY_INFO, keyLen);
                                rxKeySpec = new SecretKeySpec(rSub, isChaCha ? "ChaCha20" : "AES");
                                rxCipher = Cipher.getInstance(isChaCha ? CHACHA_ALG : "AES/GCM/NoPadding");
                            }
                            byte[] eLen = new byte[18];
                            rawIn.readFully(eLen);
                            byte[] dLen = aead(rxCipher, Cipher.DECRYPT_MODE, rxKeySpec, rxNonce, eLen, 0, 18);
                            incNonceLE(rxNonce);
                            int pl = ((dLen[0] & 0x3F) << 8) | (dLen[1] & 0xFF);
                            if (pl <= 0 || pl > 0x3FFF) return -1;
                            byte[] ePay = new byte[pl + 16];
                            rawIn.readFully(ePay);
                            pBuf = aead(rxCipher, Cipher.DECRYPT_MODE, rxKeySpec, rxNonce, ePay, 0, ePay.length);
                            incNonceLE(rxNonce);
                            pPos = 0; pLen = pBuf.length;
                        } catch (EOFException e) { return -1; }
                        catch (Throwable t) { throw new IOException(t); }
                    }
                    int cp = Math.min(pLen - pPos, len);
                    System.arraycopy(pBuf, pPos, b, off, cp);
                    pPos += cp;
                    return cp;
                }
                @Override public void close() throws IOException { SsSocket.this.close(); }
            };
        }

        private byte[] aead(Cipher c, int mode, SecretKeySpec k, byte[] n, byte[] in, int off, int len) throws Exception {
            if (isChaCha) c.init(mode, k, new IvParameterSpec(n));
            else c.init(mode, k, new GCMParameterSpec(128, n));
            return c.doFinal(in, off, len);
        }

        private void writeChunk(byte[] pt, int off, int len, boolean withSalt) throws IOException {
            try {
                byte[] lb = {(byte) ((len >> 8) & 0x3F), (byte) (len & 0xFF)};
                byte[] eLen = aead(txCipher, Cipher.ENCRYPT_MODE, txKeySpec, txNonce, lb, 0, 2);
                incNonceLE(txNonce);
                byte[] ePay = aead(txCipher, Cipher.ENCRYPT_MODE, txKeySpec, txNonce, pt, off, len);
                incNonceLE(txNonce);
                int sLen = withSalt ? txSalt.length : 0;
                byte[] wire = new byte[sLen + eLen.length + ePay.length];
                if (withSalt) System.arraycopy(txSalt, 0, wire, 0, sLen);
                System.arraycopy(eLen, 0, wire, sLen, eLen.length);
                System.arraycopy(ePay, 0, wire, sLen + eLen.length, ePay.length);
                rawOut.write(wire);
            } catch (Throwable t) { throw new IOException(t); }
        }
        @Override public InputStream getInputStream() { return sIn; }
        @Override public OutputStream getOutputStream() { return sOut; }
    }

    private static final class VmessSocket extends BaseWrapSocket {
        private final byte[] reqHdrWire, txIv, rxKey, rxIv;
        private final SecretKeySpec txKeySpec, rxKeySpec;
        private final Cipher txCipher, rxCipher;
        private final byte respAuthV;
        private final DataInputStream rawIn;
        private final OutputStream rawOut;
        private final Object wLock = new Object();
        private volatile boolean hdrSent = false;
        private int txCnt = 0, rxCnt = 0;
        private final InputStream vIn;
        private final OutputStream vOut;

        VmessSocket(Socket base, byte[] uuidBytes, String destHost, int destPort) throws Exception {
            super(base);
            this.rawIn = new DataInputStream(new BufferedInputStream(base.getInputStream(), 16384));
            this.rawOut = base.getOutputStream();

            MessageDigest md5 = MessageDigest.getInstance("MD5");
            md5.update(uuidBytes); md5.update(VMESS_MAGIC);
            byte[] cmdKey = md5.digest();

            byte[] txKey = new byte[16]; this.txIv = new byte[16];
            RNG.nextBytes(txKey); RNG.nextBytes(txIv);
            byte[] vb = new byte[1]; RNG.nextBytes(vb); this.respAuthV = vb[0];
            this.txKeySpec = new SecretKeySpec(txKey, "AES");
            this.txCipher = Cipher.getInstance("AES/GCM/NoPadding");

            MessageDigest sha256 = MessageDigest.getInstance("SHA-256");
            this.rxKey = Arrays.copyOf(sha256.digest(txKey), 16);
            sha256.reset();
            this.rxIv = Arrays.copyOf(sha256.digest(txIv), 16);
            this.rxKeySpec = new SecretKeySpec(rxKey, "AES");
            this.rxCipher = Cipher.getInstance("AES/GCM/NoPadding");

            long nowSec = System.currentTimeMillis() / 1000L;
            byte[] ap = new byte[16];
            for (int i = 0; i < 8; i++) ap[7 - i] = (byte) ((nowSec >>> (i * 8)) & 0xFF);
            byte[] ar = new byte[4]; RNG.nextBytes(ar); System.arraycopy(ar, 0, ap, 8, 4);
            CRC32 crc = new CRC32(); crc.update(ap, 0, 12); long cv = crc.getValue();
            ap[12] = (byte)(cv>>>24); ap[13] = (byte)(cv>>>16); ap[14] = (byte)(cv>>>8); ap[15] = (byte)cv;

            Cipher ecb = Cipher.getInstance("AES/ECB/NoPadding");
            ecb.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(Arrays.copyOf(vmessKdf(cmdKey, KDF_AUTH_ID), 16), "AES"));
            byte[] authId = ecb.doFinal(ap);

            ByteArrayOutputStream hp = new ByteArrayOutputStream(128);
            hp.write(1); hp.write(txIv); hp.write(txKey); hp.write(respAuthV & 0xFF); hp.write(1);
            int padLen = RNG.nextInt(16);
            hp.write(((padLen & 0x0F) << 4) | 0x03); hp.write(0); hp.write(1);
            hp.write((destPort >> 8) & 0xFF); hp.write(destPort & 0xFF);
            byte[] hb = destHost.getBytes(StandardCharsets.US_ASCII);
            hp.write(2); hp.write(hb.length & 0xFF); hp.write(hb);
            if (padLen > 0) { byte[] pad = new byte[padLen]; RNG.nextBytes(pad); hp.write(pad); }
            byte[] bf = hp.toByteArray();
            int fh = fnv1a32(bf, bf.length);
            hp.write(fh>>>24); hp.write(fh>>>16); hp.write(fh>>>8); hp.write(fh);
            byte[] hPlain = hp.toByteArray();

            byte[] n8 = new byte[8]; RNG.nextBytes(n8);
            byte[] lb = {(byte)((hPlain.length >> 8) & 0xFF), (byte)(hPlain.length & 0xFF)};
            byte[] lEnc = aesGcm(txCipher, Cipher.ENCRYPT_MODE,
                    new SecretKeySpec(Arrays.copyOf(vmessKdf(cmdKey, KDF_HLEN_K, authId, n8), 16), "AES"),
                    Arrays.copyOf(vmessKdf(cmdKey, KDF_HLEN_N, authId, n8), 12), authId, lb, 0, 2);
            byte[] hEnc = aesGcm(txCipher, Cipher.ENCRYPT_MODE,
                    new SecretKeySpec(Arrays.copyOf(vmessKdf(cmdKey, KDF_HDR_K, authId, n8), 16), "AES"),
                    Arrays.copyOf(vmessKdf(cmdKey, KDF_HDR_N, authId, n8), 12), authId, hPlain, 0, hPlain.length);

            ByteArrayOutputStream wire = new ByteArrayOutputStream(16 + lEnc.length + 8 + hEnc.length);
            wire.write(authId); wire.write(lEnc); wire.write(n8); wire.write(hEnc);
            this.reqHdrWire = wire.toByteArray();

            this.vOut = new OutputStream() {
                @Override public void write(int b) throws IOException { write(new byte[]{(byte) b}, 0, 1); }
                @Override public void write(byte[] b, int off, int len) throws IOException {
                    if (len <= 0) return;
                    synchronized (wLock) {
                        int pos = off, end = off + len;
                        while (pos < end) {
                            int ch = Math.min(16300, end - pos);
                            writeEncChunk(b, pos, ch);
                            pos += ch;
                        }
                    }
                }
                @Override public void flush() throws IOException { synchronized (wLock) { rawOut.flush(); } }
                @Override public void close() throws IOException { VmessSocket.this.close(); }
            };
            this.vIn = new InputStream() {
                private boolean respOk = false;
                private byte[] pBuf = null;
                private int pPos = 0, pLen = 0;
                @Override public int read() throws IOException {
                    byte[] one = new byte[1];
                    int r = read(one, 0, 1);
                    return r == -1 ? -1 : (one[0] & 0xFF);
                }
                @Override public int read(byte[] b, int off, int len) throws IOException {
                    if (len <= 0) return 0;
                    if (!hdrSent) { synchronized (wLock) { if (!hdrSent) { hdrSent = true; rawOut.write(reqHdrWire); rawOut.flush(); } } }
                    if (!respOk) {
                        try {
                            byte[] rlEnc = new byte[18]; rawIn.readFully(rlEnc);
                            byte[] rlP = aesGcm(rxCipher, Cipher.DECRYPT_MODE,
                                    new SecretKeySpec(Arrays.copyOf(vmessKdf(rxKey, KDF_RLEN_K), 16), "AES"),
                                    Arrays.copyOf(vmessKdf(rxIv, KDF_RLEN_N), 12), null, rlEnc, 0, 18);
                            int rhLen = ((rlP[0] & 0xFF) << 8) | (rlP[1] & 0xFF);
                            if (rhLen < 4 || rhLen > 512) return -1;
                            byte[] rhEnc = new byte[rhLen + 16]; rawIn.readFully(rhEnc);
                            byte[] rhP = aesGcm(rxCipher, Cipher.DECRYPT_MODE,
                                    new SecretKeySpec(Arrays.copyOf(vmessKdf(rxKey, KDF_RHDR_K), 16), "AES"),
                                    Arrays.copyOf(vmessKdf(rxIv, KDF_RHDR_N), 12), null, rhEnc, 0, rhEnc.length);
                            if (rhP.length < 4 || rhP[0] != respAuthV) return -1;
                            respOk = true;
                        } catch (EOFException e) { return -1; }
                        catch (Throwable t) { throw new IOException(t); }
                    }
                    while (pPos >= pLen) {
                        try {
                            int ctLen = rawIn.readUnsignedShort();
                            if (ctLen < 16) return -1;
                            byte[] ct = new byte[ctLen]; rawIn.readFully(ct);
                            int c = rxCnt++;
                            byte[] iv = new byte[12];
                            iv[0] = (byte)(c >> 8); iv[1] = (byte)c;
                            System.arraycopy(rxIv, 2, iv, 2, 10);
                            pBuf = aesGcm(rxCipher, Cipher.DECRYPT_MODE, rxKeySpec, iv, null, ct, 0, ctLen);
                            if (pBuf.length == 0) return -1;
                            pPos = 0; pLen = pBuf.length;
                        } catch (EOFException e) { return -1; }
                        catch (Throwable t) { throw new IOException(t); }
                    }
                    int cp = Math.min(pLen - pPos, len);
                    System.arraycopy(pBuf, pPos, b, off, cp);
                    pPos += cp;
                    return cp;
                }
                @Override public void close() throws IOException { VmessSocket.this.close(); }
            };
        }

        private void writeEncChunk(byte[] pt, int off, int len) throws IOException {
            try {
                int c = txCnt++;
                byte[] iv = new byte[12];
                iv[0] = (byte)(c >> 8); iv[1] = (byte)c;
                System.arraycopy(txIv, 2, iv, 2, 10);
                byte[] ct = aesGcm(txCipher, Cipher.ENCRYPT_MODE, txKeySpec, iv, null, pt, off, len);
                if (!hdrSent) {
                    hdrSent = true;
                    byte[] m = new byte[reqHdrWire.length + 2 + ct.length];
                    System.arraycopy(reqHdrWire, 0, m, 0, reqHdrWire.length);
                    m[reqHdrWire.length] = (byte)(ct.length >> 8);
                    m[reqHdrWire.length + 1] = (byte)ct.length;
                    System.arraycopy(ct, 0, m, reqHdrWire.length + 2, ct.length);
                    rawOut.write(m);
                } else {
                    byte[] f = new byte[2 + ct.length];
                    f[0] = (byte)(ct.length >> 8); f[1] = (byte)ct.length;
                    System.arraycopy(ct, 0, f, 2, ct.length);
                    rawOut.write(f);
                }
            } catch (Throwable t) { throw new IOException(t); }
        }
        @Override public InputStream getInputStream() { return vIn; }
        @Override public OutputStream getOutputStream() { return vOut; }
    }


    // ---- Pure-Java X25519 + TLS 1.3 REALITY + xtls-rprx-vision Engine ----
    private static final BigInteger P25519 = BigInteger.ONE.shiftLeft(255).subtract(BigInteger.valueOf(19));
    private static final BigInteger P25519_M2 = P25519.subtract(BigInteger.valueOf(2));
    private static final BigInteger A24 = BigInteger.valueOf(121665);
    private static final byte[] X25519_BASE = new byte[32];
    static { X25519_BASE[0] = 9; }

    private static byte[] decodeB64Url32(String b64) {
        if (b64 == null || b64.trim().isEmpty()) return null;
        try {
            String s = b64.trim().replace('+', '-').replace('/', '_');
            int mod = s.length() % 4;
            if (mod == 2) s += "==";
            else if (mod == 3) s += "=";
            else if (mod == 1) return null;
            byte[] r = Base64.getUrlDecoder().decode(s);
            return (r != null && r.length == 32) ? r : null;
        } catch (Throwable ignored) { return null; }
    }

    private static byte[] decodeHexSid(String hex) {
        byte[] out = new byte[8];
        if (hex == null || hex.trim().isEmpty()) return out;
        String clean = hex.trim().toLowerCase(Locale.ROOT);
        if ((clean.length() & 1) != 0 || clean.length() > 16) return null;
        int n = clean.length() / 2;
        for (int i = 0; i < n; i++) {
            int hi = Character.digit(clean.charAt(i * 2), 16);
            int lo = Character.digit(clean.charAt(i * 2 + 1), 16);
            if (hi < 0 || lo < 0) return null;
            out[i] = (byte) ((hi << 4) | lo);
        }
        return out;
    }

    private static BigInteger decLeModP(byte[] u) {
        byte[] be = new byte[33];
        for (int i = 0; i < 32; i++) be[32 - i] = u[i];
        be[1] &= 0x7F;
        return new BigInteger(be).mod(P25519);
    }

    private static byte[] encLe32(BigInteger v) {
        byte[] be = v.mod(P25519).toByteArray();
        byte[] out = new byte[32];
        for (int i = 0, p = be.length - 1; i < 32 && p >= 0; i++, p--) out[i] = be[p];
        return out;
    }

    private static byte[] x25519(byte[] scalarIn, byte[] uIn) {
        byte[] k = Arrays.copyOf(scalarIn, 32);
        k[0] &= (byte) 248; k[31] &= (byte) 127; k[31] |= (byte) 64;
        BigInteger x1 = decLeModP(uIn), x2 = BigInteger.ONE, z2 = BigInteger.ZERO, x3 = x1, z3 = BigInteger.ONE;
        int swap = 0;
        for (int t = 254; t >= 0; t--) {
            int kt = (k[t >>> 3] >>> (t & 7)) & 1;
            swap ^= kt;
            if (swap != 0) { BigInteger tx = x2; x2 = x3; x3 = tx; BigInteger tz = z2; z2 = z3; z3 = tz; }
            swap = kt;
            BigInteger A = x2.add(z2).mod(P25519), AA = A.multiply(A).mod(P25519);
            BigInteger B = x2.subtract(z2).mod(P25519), BB = B.multiply(B).mod(P25519);
            BigInteger E = AA.subtract(BB).mod(P25519);
            BigInteger C = x3.add(z3).mod(P25519), D = x3.subtract(z3).mod(P25519);
            BigInteger DA = D.multiply(A).mod(P25519), CB = C.multiply(B).mod(P25519);
            BigInteger x3p = DA.add(CB).mod(P25519); x3 = x3p.multiply(x3p).mod(P25519);
            BigInteger z3p = DA.subtract(CB).mod(P25519); z3 = x1.multiply(z3p.multiply(z3p).mod(P25519)).mod(P25519);
            x2 = AA.multiply(BB).mod(P25519);
            z2 = E.multiply(AA.add(A24.multiply(E).mod(P25519)).mod(P25519)).mod(P25519);
        }
        if (swap != 0) { BigInteger tx = x2; x2 = x3; x3 = tx; BigInteger tz = z2; z2 = z3; z3 = tz; }
        return encLe32(x2.multiply(z2.modPow(P25519_M2, P25519)).mod(P25519));
    }

    private static byte[] hmacBytes(String alg, byte[] key, byte[] data) throws Exception {
        Mac m = Mac.getInstance(alg);
        m.init(new SecretKeySpec(key, alg));
        return m.doFinal(data);
    }

    private static byte[] hkdfExtract(String alg, int hLen, byte[] salt, byte[] ikm) throws Exception {
        byte[] s = (salt == null || salt.length == 0) ? new byte[hLen] : salt;
        byte[] i = (ikm == null || ikm.length == 0) ? new byte[hLen] : ikm;
        return hmacBytes(alg, s, i);
    }

    private static byte[] hkdfExpand(String alg, byte[] prk, byte[] info, int outLen) throws Exception {
        Mac m = Mac.getInstance(alg);
        byte[] out = new byte[outLen], t = new byte[0];
        int pos = 0; byte ctr = 1;
        while (pos < outLen) {
            m.init(new SecretKeySpec(prk, alg));
            if (t.length > 0) m.update(t);
            if (info != null && info.length > 0) m.update(info);
            m.update(ctr++);
            t = m.doFinal();
            int cp = Math.min(t.length, outLen - pos);
            System.arraycopy(t, 0, out, pos, cp);
            pos += cp;
        }
        return out;
    }

    private static byte[] hkdfLabel(String alg, byte[] secret, String label, byte[] ctx, int outLen) throws Exception {
        byte[] lb = ("tls13 " + label).getBytes(StandardCharsets.US_ASCII);
        byte[] c = (ctx == null) ? new byte[0] : ctx;
        ByteArrayOutputStream b = new ByteArrayOutputStream(4 + lb.length + c.length);
        b.write((outLen >>> 8) & 0xFF); b.write(outLen & 0xFF);
        b.write(lb.length & 0xFF); b.write(lb);
        b.write(c.length & 0xFF); b.write(c);
        return hkdfExpand(alg, secret, b.toByteArray(), outLen);
    }

    private static byte[] deriveSec(String hAlg, String mAlg, int hLen, byte[] sec, String lbl, byte[] th) throws Exception {
        byte[] h = (th != null) ? th : MessageDigest.getInstance(hAlg).digest(new byte[0]);
        return hkdfLabel(mAlg, sec, lbl, h, hLen);
    }

    private static byte[] tls13Nonce(byte[] iv12, long seq) {
        byte[] n = Arrays.copyOf(iv12, 12);
        for (int i = 0; i < 8; i++) n[11 - i] ^= (byte) ((seq >>> (i * 8)) & 0xFF);
        return n;
    }

    private static byte[] tls13Aead(Cipher c, int mode, boolean isChaCha, SecretKeySpec k, byte[] n, byte[] aad, byte[] in, int off, int len) throws Exception {
        if (isChaCha) c.init(mode, k, new IvParameterSpec(n));
        else c.init(mode, k, new GCMParameterSpec(128, n));
        c.updateAAD(aad);
        return c.doFinal(in, off, len);
    }

    private static void wU16(OutputStream o, int v) throws IOException { o.write((v >>> 8) & 0xFF); o.write(v & 0xFF); }

    private static void wTlsRec(OutputStream o, int ct, int ver, byte[] d, int off, int len) throws IOException {
        o.write(new byte[]{(byte) ct, (byte) (ver >>> 8), (byte) ver, (byte) (len >>> 8), (byte) len});
        o.write(d, off, len);
    }

    private static byte[] buildRealityCH(String sni, byte[] ephPriv, byte[] ephPub, byte[] pbk, byte[] sid8) throws Exception {
        byte[] rnd = new byte[32]; RNG.nextBytes(rnd);
        byte[] sh = x25519(ephPriv, pbk);
        byte[] prk = hkdfExtract("HmacSHA256", 32, Arrays.copyOfRange(rnd, 0, 20), sh);
        byte[] authKey = hkdfExpand("HmacSHA256", prk, "REALITY".getBytes(StandardCharsets.US_ASCII), 32);

        ByteArrayOutputStream ex = new ByteArrayOutputStream(256);
        byte[] sb = sni.getBytes(StandardCharsets.US_ASCII);
        wU16(ex, 0x0000); wU16(ex, 5 + sb.length); wU16(ex, 3 + sb.length); ex.write(0); wU16(ex, sb.length); ex.write(sb);
        wU16(ex, 0x000a); wU16(ex, 6); wU16(ex, 4); wU16(ex, 0x001d); wU16(ex, 0x0017);
        int[] sa = {0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601};
        wU16(ex, 0x000d); wU16(ex, 2 + sa.length * 2); wU16(ex, sa.length * 2); for (int v : sa) wU16(ex, v);
        wU16(ex, 0x002b); wU16(ex, 3); ex.write(2); wU16(ex, 0x0304);
        wU16(ex, 0x0033); wU16(ex, 38); wU16(ex, 36); wU16(ex, 0x001d); wU16(ex, 32); ex.write(ephPub);
        byte[] exB = ex.toByteArray();

        ByteArrayOutputStream bd = new ByteArrayOutputStream(256 + exB.length);
        wU16(bd, 0x0303); bd.write(rnd); bd.write(32);
        int sidOff = bd.size(); bd.write(new byte[32]);
        if (CHACHA_ALG != null) { wU16(bd, 6); wU16(bd, 0x1301); wU16(bd, 0x1303); wU16(bd, 0x1302); }
        else { wU16(bd, 4); wU16(bd, 0x1301); wU16(bd, 0x1302); }
        bd.write(1); bd.write(0); wU16(bd, exB.length); bd.write(exB);
        byte[] bArr = bd.toByteArray();

        byte[] hs = new byte[4 + bArr.length];
        hs[0] = 1; hs[1] = (byte) (bArr.length >>> 16); hs[2] = (byte) (bArr.length >>> 8); hs[3] = (byte) bArr.length;
        System.arraycopy(bArr, 0, hs, 4, bArr.length);

        byte[] pl = new byte[16]; pl[0] = 1; pl[1] = 8;
        long sec = System.currentTimeMillis() / 1000L;
        pl[4] = (byte) (sec >>> 24); pl[5] = (byte) (sec >>> 16); pl[6] = (byte) (sec >>> 8); pl[7] = (byte) sec;
        if (sid8 != null) System.arraycopy(sid8, 0, pl, 8, Math.min(8, sid8.length));
        Cipher gcm = Cipher.getInstance("AES/GCM/NoPadding");
        gcm.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(authKey, "AES"), new GCMParameterSpec(128, Arrays.copyOfRange(rnd, 20, 32)));
        gcm.updateAAD(hs);
        byte[] encSid = gcm.doFinal(pl);
        System.arraycopy(encSid, 0, hs, 4 + sidOff, 32);
        return hs;
    }

    private static Socket wrapRealityTls13(Socket raw, String sni, String pbkStr, String sidStr, int timeoutMs) throws Exception {
        byte[] pbk = decodeB64Url32(pbkStr), sid = decodeHexSid(sidStr);
        if (pbk == null || sid == null) return null;
        raw.setSoTimeout(timeoutMs);
        byte[] ephPriv = new byte[32]; RNG.nextBytes(ephPriv);
        byte[] ephPub = x25519(ephPriv, X25519_BASE);
        byte[] chHs = buildRealityCH(sni, ephPriv, ephPub, pbk, sid);

        OutputStream rOut = raw.getOutputStream();
        DataInputStream rIn = new DataInputStream(new BufferedInputStream(raw.getInputStream(), 16384));
        wTlsRec(rOut, 22, 0x0301, chHs, 0, chHs.length);
        rOut.flush();

        // Read ServerHello
        ByteArrayOutputStream shAcc = new ByteArrayOutputStream(256);
        byte[] shHs = null; int need = -1;
        for (int tries = 0; tries < 8 && shHs == null; tries++) {
            int rt = rIn.readUnsignedByte(); rIn.readUnsignedShort(); int rl = rIn.readUnsignedShort();
            if (rl <= 0 || rl > 16384) return null;
            byte[] rb = new byte[rl]; rIn.readFully(rb);
            if (rt == 21) return null;
            if (rt != 22) continue;
            shAcc.write(rb);
            byte[] cur = shAcc.toByteArray();
            if (cur.length >= 4 && need < 0) {
                if ((cur[0] & 0xFF) != 2) return null;
                need = 4 + (((cur[1] & 0xFF) << 16) | ((cur[2] & 0xFF) << 8) | (cur[3] & 0xFF));
            }
            if (need > 0 && cur.length >= need) shHs = Arrays.copyOf(cur, need);
        }
        if (shHs == null || shHs.length < 44) return null;

        int pos = 38; int sidL = shHs[pos++] & 0xFF; pos += sidL;
        if (pos + 5 > shHs.length) return null;
        int cs = ((shHs[pos] & 0xFF) << 8) | (shHs[pos + 1] & 0xFF); pos += 3;
        int extLen = ((shHs[pos] & 0xFF) << 8) | (shHs[pos + 1] & 0xFF); pos += 2;
        int extEnd = Math.min(shHs.length, pos + extLen);
        byte[] srvPub = null; boolean tls13Ok = false;
        while (pos + 4 <= extEnd) {
            int et = ((shHs[pos] & 0xFF) << 8) | (shHs[pos + 1] & 0xFF);
            int el = ((shHs[pos + 2] & 0xFF) << 8) | (shHs[pos + 3] & 0xFF); pos += 4;
            if (pos + el > extEnd) break;
            if (et == 0x002b && el == 2 && (((shHs[pos] & 0xFF) << 8) | (shHs[pos + 1] & 0xFF)) == 0x0304) tls13Ok = true;
            else if (et == 0x0033 && el >= 36 && (((shHs[pos] & 0xFF) << 8) | (shHs[pos + 1] & 0xFF)) == 0x001d
                    && (((shHs[pos + 2] & 0xFF) << 8) | (shHs[pos + 3] & 0xFF)) == 32) {
                srvPub = Arrays.copyOfRange(shHs, pos + 4, pos + 36);
            }
            pos += el;
        }
        if (!tls13Ok || srvPub == null) return null;
        boolean is384 = (cs == 0x1302), isCC = (cs == 0x1303);
        if (cs != 0x1301 && !is384 && !(isCC && CHACHA_ALG != null)) return null;
        String hAlg = is384 ? "SHA-384" : "SHA-256", mAlg = is384 ? "HmacSHA384" : "HmacSHA256";
        int hLen = is384 ? 48 : 32, kLen = (cs == 0x1301) ? 16 : 32;

        byte[] sharedTls = x25519(ephPriv, srvPub);
        MessageDigest tr = MessageDigest.getInstance(hAlg); tr.update(chHs); tr.update(shHs);
        byte[] chShH = ((MessageDigest) tr.clone()).digest();
        byte[] early = hkdfExtract(mAlg, hLen, null, null);
        byte[] hsSec = hkdfExtract(mAlg, hLen, deriveSec(hAlg, mAlg, hLen, early, "derived", null), sharedTls);
        byte[] cHsT = deriveSec(hAlg, mAlg, hLen, hsSec, "c hs traffic", chShH);
        byte[] sHsT = deriveSec(hAlg, mAlg, hLen, hsSec, "s hs traffic", chShH);
        byte[] sHsK = hkdfLabel(mAlg, sHsT, "key", null, kLen), sHsIv = hkdfLabel(mAlg, sHsT, "iv", null, 12);
        byte[] cHsK = hkdfLabel(mAlg, cHsT, "key", null, kLen), cHsIv = hkdfLabel(mAlg, cHsT, "iv", null, 12);

        Cipher decC = Cipher.getInstance(isCC ? CHACHA_ALG : "AES/GCM/NoPadding");
        SecretKeySpec sHsKS = new SecretKeySpec(sHsK, isCC ? "ChaCha20" : "AES");
        long sHsSeq = 0L;
        ByteArrayOutputStream hsBuf = new ByteArrayOutputStream(4096);
        boolean gotFin = false;
        for (int recs = 0; !gotFin && recs < 32; recs++) {
            int rt = rIn.readUnsignedByte(), rv = rIn.readUnsignedShort(), rl = rIn.readUnsignedShort();
            if (rl <= 0 || rl > 18432) return null;
            byte[] rb = new byte[rl]; rIn.readFully(rb);
            if (rt == 20) continue;
            if (rt != 23) return null;
            byte[] aad = {(byte) rt, (byte) (rv >>> 8), (byte) rv, (byte) (rl >>> 8), (byte) rl};
            byte[] pt = tls13Aead(decC, Cipher.DECRYPT_MODE, isCC, sHsKS, tls13Nonce(sHsIv, sHsSeq++), aad, rb, 0, rl);
            int end = pt.length - 1; while (end >= 0 && pt[end] == 0) end--;
            if (end < 0) return null;
            int it = pt[end] & 0xFF;
            if (it == 21) return null;
            if (it == 22) {
                hsBuf.write(pt, 0, end);
                byte[] acc = hsBuf.toByteArray(); int p = 0;
                while (p + 4 <= acc.length) {
                    int mt = acc[p] & 0xFF;
                    int ml = ((acc[p + 1] & 0xFF) << 16) | ((acc[p + 2] & 0xFF) << 8) | (acc[p + 3] & 0xFF);
                    if (p + 4 + ml > acc.length) break;
                    if (mt == 20) {
                        byte[] bfH = ((MessageDigest) tr.clone()).digest();
                        byte[] expV = hmacBytes(mAlg, hkdfLabel(mAlg, sHsT, "finished", null, hLen), bfH);
                        if (!MessageDigest.isEqual(expV, Arrays.copyOfRange(acc, p + 4, p + 4 + ml))) return null;
                        tr.update(acc, p, 4 + ml); gotFin = true; p += 4 + ml; break;
                    }
                    tr.update(acc, p, 4 + ml); p += 4 + ml;
                }
                hsBuf.reset(); if (p < acc.length) hsBuf.write(acc, p, acc.length - p);
            }
        }
        if (!gotFin) return null;

        byte[] sfH = ((MessageDigest) tr.clone()).digest();
        byte[] mSec = hkdfExtract(mAlg, hLen, deriveSec(hAlg, mAlg, hLen, hsSec, "derived", null), null);
        byte[] cApT = deriveSec(hAlg, mAlg, hLen, mSec, "c ap traffic", sfH);
        byte[] sApT = deriveSec(hAlg, mAlg, hLen, mSec, "s ap traffic", sfH);

        byte[] cFinV = hmacBytes(mAlg, hkdfLabel(mAlg, cHsT, "finished", null, hLen), sfH);
        byte[] cFinInner = new byte[4 + cFinV.length + 1];
        cFinInner[0] = 20; cFinInner[2] = (byte) (cFinV.length >>> 8); cFinInner[3] = (byte) cFinV.length;
        System.arraycopy(cFinV, 0, cFinInner, 4, cFinV.length); cFinInner[cFinInner.length - 1] = 22;
        int eLen = cFinInner.length + 16;
        byte[] cAad = {23, 0x03, 0x03, (byte) (eLen >>> 8), (byte) eLen};
        Cipher encC = Cipher.getInstance(isCC ? CHACHA_ALG : "AES/GCM/NoPadding");
        byte[] cFinEnc = tls13Aead(encC, Cipher.ENCRYPT_MODE, isCC, new SecretKeySpec(cHsK, isCC ? "ChaCha20" : "AES"),
                tls13Nonce(cHsIv, 0L), cAad, cFinInner, 0, cFinInner.length);
        rOut.write(new byte[]{20, 0x03, 0x03, 0x00, 0x01, 0x01});
        wTlsRec(rOut, 23, 0x0303, cFinEnc, 0, cFinEnc.length);
        rOut.flush();

        return new Tls13Socket(raw, rIn, rOut, isCC,
                hkdfLabel(mAlg, cApT, "key", null, kLen), hkdfLabel(mAlg, cApT, "iv", null, 12),
                hkdfLabel(mAlg, sApT, "key", null, kLen), hkdfLabel(mAlg, sApT, "iv", null, 12));
    }

    private static final class Tls13Socket extends BaseWrapSocket {
        private final DataInputStream rawIn; private final OutputStream rawOut;
        private final boolean isCC; private final byte[] txIv, rxIv;
        private final SecretKeySpec txK, rxK; private final Cipher txC, rxC;
        private final Object txLk = new Object(), rxLk = new Object();
        private long txSeq = 0L, rxSeq = 0L; private volatile boolean closed = false;
        private final InputStream in; private final OutputStream out;

        Tls13Socket(Socket base, DataInputStream rawIn, OutputStream rawOut, boolean isCC,
                    byte[] cK, byte[] cIv, byte[] sK, byte[] sIv) throws Exception {
            super(base); this.rawIn = rawIn; this.rawOut = rawOut; this.isCC = isCC;
            this.txIv = cIv; this.rxIv = sIv;
            this.txK = new SecretKeySpec(cK, isCC ? "ChaCha20" : "AES");
            this.rxK = new SecretKeySpec(sK, isCC ? "ChaCha20" : "AES");
            this.txC = Cipher.getInstance(isCC ? CHACHA_ALG : "AES/GCM/NoPadding");
            this.rxC = Cipher.getInstance(isCC ? CHACHA_ALG : "AES/GCM/NoPadding");

            this.out = new OutputStream() {
                private final byte[] ib = new byte[16385];
                @Override public void write(int b) throws IOException { write(new byte[]{(byte) b}, 0, 1); }
                @Override public void write(byte[] b, int off, int len) throws IOException {
                    if (len <= 0) return;
                    synchronized (txLk) {
                        if (closed) throw new IOException("closed");
                        for (int p = off, end = off + len; p < end; ) {
                            int ch = Math.min(16384, end - p);
                            System.arraycopy(b, p, ib, 0, ch); ib[ch] = 23;
                            int cl = ch + 17;
                            byte[] aad = {23, 0x03, 0x03, (byte) (cl >>> 8), (byte) cl};
                            try {
                                byte[] enc = tls13Aead(txC, Cipher.ENCRYPT_MODE, isCC, txK, tls13Nonce(txIv, txSeq++), aad, ib, 0, ch + 1);
                                wTlsRec(rawOut, 23, 0x0303, enc, 0, enc.length);
                            } catch (Exception e) { throw new IOException(e); }
                            p += ch;
                        }
                    }
                }
                @Override public void flush() throws IOException { synchronized (txLk) { if (!closed) rawOut.flush(); } }
                @Override public void close() throws IOException { Tls13Socket.this.close(); }
            };

            this.in = new InputStream() {
                private byte[] buf = null; private int pos = 0, len = 0;
                @Override public int read() throws IOException { byte[] o = new byte[1]; int r = read(o, 0, 1); return r == -1 ? -1 : (o[0] & 0xFF); }
                @Override public int read(byte[] b, int off, int l) throws IOException {
                    if (l <= 0) return 0;
                    synchronized (rxLk) {
                        while (pos >= len) { if (closed || !nextRec()) return -1; }
                        int cp = Math.min(len - pos, l); System.arraycopy(buf, pos, b, off, cp); pos += cp; return cp;
                    }
                }
                private boolean nextRec() throws IOException {
                    while (!closed) {
                        int rt; try { rt = rawIn.readUnsignedByte(); } catch (EOFException e) { closed = true; return false; }
                        int rv = rawIn.readUnsignedShort(), rl = rawIn.readUnsignedShort();
                        if (rl <= 0 || rl > 18432) throw new IOException("bad tls13 len");
                        byte[] rb = new byte[rl]; rawIn.readFully(rb);
                        if (rt == 20) continue;
                        if (rt == 21) { closed = true; return false; }
                        if (rt != 23) continue;
                        byte[] aad = {(byte) rt, (byte) (rv >>> 8), (byte) rv, (byte) (rl >>> 8), (byte) rl};
                        byte[] pt;
                        try { pt = tls13Aead(rxC, Cipher.DECRYPT_MODE, isCC, rxK, tls13Nonce(rxIv, rxSeq++), aad, rb, 0, rl); }
                        catch (Exception e) { throw new IOException(e); }
                        int end = pt.length - 1; while (end >= 0 && pt[end] == 0) end--;
                        if (end < 0) continue;
                        int it = pt[end] & 0xFF;
                        if (it == 21) { closed = true; return false; }
                        if (it == 22) continue;
                        if (it == 23 && end > 0) { buf = pt; pos = 0; len = end; return true; }
                    }
                    return false;
                }
                @Override public void close() throws IOException { Tls13Socket.this.close(); }
            };
        }
        @Override public InputStream getInputStream() { return in; }
        @Override public OutputStream getOutputStream() { return out; }
        @Override public void close() throws IOException { closed = true; super.close(); }
    }

    private static final class VisionSocket extends BaseWrapSocket {
        private final byte[] uuid, hdr; private final InputStream rawIn; private final OutputStream rawOut;
        private final Object txLk = new Object(); private volatile boolean hdrSent = false;
        private boolean txDirect = false; private int txPads = 0;
        private final InputStream in; private final OutputStream out;

        VisionSocket(Socket base, byte[] u, byte[] hdr) throws IOException {
            super(base); this.uuid = Arrays.copyOf(u, 16); this.hdr = hdr;
            this.rawIn = new BufferedInputStream(base.getInputStream(), 16384);
            this.rawOut = base.getOutputStream();

            this.out = new OutputStream() {
                @Override public void write(int b) throws IOException { write(new byte[]{(byte) b}, 0, 1); }
                @Override public void write(byte[] b, int off, int len) throws IOException {
                    if (len <= 0) return;
                    synchronized (txLk) {
                        if (txDirect) { rawOut.write(b, off, len); return; }
                        boolean first = !hdrSent; hdrSent = true;
                        for (int p = off, end = off + len; p < end; ) {
                            int ch = Math.min(8192, end - p);
                            boolean sw = (txPads >= 2) || (ch >= 6 && (b[p] & 0xFF) == 23 && (b[p + 1] & 0xFF) == 3);
                            int cmd = sw ? 2 : 0, pl = sw ? 0 : (16 + RNG.nextInt(64));
                            ByteArrayOutputStream fr = new ByteArrayOutputStream(hdr.length + 32 + ch + pl);
                            if (first) { fr.write(hdr); fr.write(uuid); first = false; }
                            fr.write(cmd); fr.write(ch >>> 8); fr.write(ch); fr.write(pl >>> 8); fr.write(pl);
                            fr.write(b, p, ch);
                            if (pl > 0) { byte[] pd = new byte[pl]; RNG.nextBytes(pd); fr.write(pd); }
                            rawOut.write(fr.toByteArray()); txPads++; p += ch;
                            if (sw) { txDirect = true; if (p < end) rawOut.write(b, p, end - p); break; }
                        }
                    }
                }
                @Override public void flush() throws IOException { synchronized (txLk) { rawOut.flush(); } }
                @Override public void close() throws IOException { VisionSocket.this.close(); }
            };

            this.in = new InputStream() {
                private boolean stripped = false, rxDirect = false, rxEndBlock = false, uuidChk = false;
                private int remC = 0, remP = 0;
                private void skipN(int n) throws IOException {
                    byte[] tmp = new byte[Math.min(512, Math.max(1, n))];
                    for (int left = n; left > 0; ) {
                        int r = rawIn.read(tmp, 0, Math.min(tmp.length, left));
                        if (r <= 0) throw new EOFException();
                        left -= r;
                    }
                }
                @Override public int read() throws IOException { byte[] o = new byte[1]; int r = read(o, 0, 1); return r == -1 ? -1 : (o[0] & 0xFF); }
                @Override public int read(byte[] b, int off, int len) throws IOException {
                    if (len <= 0) return 0;
                    if (!stripped) {
                        if (!hdrSent) { synchronized (txLk) { if (!hdrSent) { hdrSent = true; rawOut.write(hdr); rawOut.flush(); } } }
                        int v = rawIn.read(); if (v != 0) return -1;
                        int al = rawIn.read(); if (al < 0) return -1;
                        for (int i = 0; i < al; i++) if (rawIn.read() < 0) return -1;
                        stripped = true;
                    }
                    if (rxDirect && remC <= 0 && remP <= 0) return rawIn.read(b, off, len);
                    while (remC <= 0) {
                        if (remP > 0) { try { skipN(remP); } catch (EOFException e) { return -1; } remP = 0; }
                        if (rxEndBlock) { rxDirect = true; return rawIn.read(b, off, len); }
                        if (!uuidChk) {
                            uuidChk = true; rawIn.mark(24);
                            byte[] pr = new byte[16]; int g = 0;
                            while (g < 16) { int r = rawIn.read(pr, g, 16 - g); if (r <= 0) break; g += r; }
                            if (g != 16 || !Arrays.equals(pr, uuid)) { rawIn.reset(); rxDirect = true; return rawIn.read(b, off, len); }
                        }
                        byte[] h5 = new byte[5]; int g = 0;
                        while (g < 5) { int r = rawIn.read(h5, g, 5 - g); if (r <= 0) return -1; g += r; }
                        int cmd = h5[0] & 0xFF;
                        remC = ((h5[1] & 0xFF) << 8) | (h5[2] & 0xFF);
                        remP = ((h5[3] & 0xFF) << 8) | (h5[4] & 0xFF);
                        if (cmd == 1 || cmd == 2) rxEndBlock = true;
                    }
                    int r = rawIn.read(b, off, Math.min(len, remC));
                    if (r <= 0) return -1;
                    remC -= r;
                    if (remC == 0) {
                        if (remP > 0) { try { skipN(remP); } catch (EOFException ignored) {} remP = 0; }
                        if (rxEndBlock) rxDirect = true;
                    }
                    return r;
                }
                @Override public void close() throws IOException { VisionSocket.this.close(); }
            };
        }
        @Override public InputStream getInputStream() { return in; }
        @Override public OutputStream getOutputStream() { return out; }
    }

    private static Socket openProxyChannel(String proto, String ip, int port, String auth,
                                           String sni, String wsHost, String wsPath, String net,
                                           String destHost, int destPort, int[] rttOut, boolean isNear) throws Exception {
        Socket raw = new Socket();
        try {
            int cTo = isNear ? 4500 : 2400;
            int rTo = isNear ? 5500 : 3400;
            raw.setTcpNoDelay(true);
            long t0 = System.nanoTime();
            raw.connect(new InetSocketAddress(ip, port), cTo);
            rttOut[0] = (int) Math.max(1L, (System.nanoTime() - t0) / 1_000_000L);
            raw.setSoTimeout(rTo);

            boolean isReality = "VLESS-REALITY".equals(proto) || "VLESS-REALITY-VISION".equals(proto);
            boolean outerTls = "TROJAN-TLS".equals(proto) || "VLESS-TLS".equals(proto) || "VMESS-TLS".equals(proto);
            Socket carrier = isReality ? wrapRealityTls13(raw, sni, wsHost, wsPath, Math.max(rTo, 4800))
                    : (outerTls ? wrapStrictTls(raw, sni, port, rTo) : raw);
            if (carrier == null) { raw.close(); return null; }

            if ("ws".equals(net)) {
                String path = (wsPath == null || wsPath.isEmpty()) ? "/" : (wsPath.startsWith("/") ? wsPath : "/" + wsPath);
                byte[] kb = new byte[16]; RNG.nextBytes(kb);
                String wsKey = Base64.getEncoder().encodeToString(kb);
                String expAcc = Base64.getEncoder().encodeToString(
                        MessageDigest.getInstance("SHA-1").digest((wsKey + WS_GUID).getBytes(StandardCharsets.US_ASCII)));
                String req = "GET " + path + " HTTP/1.1\r\nHost: " + wsHost + "\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: " + wsKey + "\r\nSec-WebSocket-Version: 13\r\nUser-Agent: Mozilla/5.0\r\n\r\n";
                OutputStream os = carrier.getOutputStream();
                os.write(req.getBytes(StandardCharsets.US_ASCII)); os.flush();
                BufferedInputStream bis = new BufferedInputStream(carrier.getInputStream(), 16384);
                String hdr = readHeaderBlock(bis);
                if (hdr == null || !hdr.split("\r?\n", 2)[0].toUpperCase(Locale.ROOT).startsWith("HTTP/1.1 101")) {
                    carrier.close(); return null;
                }
                boolean okAcc = false;
                for (String ln : hdr.split("\r?\n")) {
                    if (ln.toLowerCase(Locale.ROOT).startsWith("sec-websocket-accept:")) {
                        okAcc = expAcc.equals(ln.substring(21).trim());
                        break;
                    }
                }
                if (!okAcc) { carrier.close(); return null; }
                carrier = new WsSocket(carrier, bis, os);
            } else if ("httpupgrade".equals(net)) {
                String path = (wsPath == null || wsPath.isEmpty()) ? "/" : (wsPath.startsWith("/") ? wsPath : "/" + wsPath);
                String req = "GET " + path + " HTTP/1.1\r\nHost: " + wsHost + "\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nUser-Agent: Mozilla/5.0\r\n\r\n";
                OutputStream os = carrier.getOutputStream();
                os.write(req.getBytes(StandardCharsets.US_ASCII)); os.flush();
                BufferedInputStream bis = new BufferedInputStream(carrier.getInputStream(), 16384);
                String hdr = readHeaderBlock(bis);
                if (hdr == null || !hdr.split("\r?\n", 2)[0].toUpperCase(Locale.ROOT).startsWith("HTTP/1.1 101")) {
                    carrier.close(); return null;
                }
                carrier = new BufSocket(carrier, bis);
            }

            if (proto.startsWith("SS-")) {
                return new SsSocket(carrier, proto, auth, destHost, destPort);
            }
            if ("TROJAN-TLS".equals(proto)) {
                byte[] addr = buildSocks5DomainAddr(destHost, destPort);
                ByteArrayOutputStream h = new ByteArrayOutputStream(128);
                h.write(sha224Hex(auth.getBytes(StandardCharsets.UTF_8)).getBytes(StandardCharsets.US_ASCII));
                h.write('\r'); h.write('\n'); h.write(1); h.write(addr); h.write('\r'); h.write('\n');
                return new DeferredSocket(carrier, h.toByteArray(), false);
            }
            if ("VLESS-TLS".equals(proto) || isReality) {
                byte[] u = parseUuid(auth);
                if (u == null) { carrier.close(); return null; }
                boolean useVision = "VLESS-REALITY-VISION".equals(proto);
                byte[] hb = destHost.getBytes(StandardCharsets.US_ASCII);
                ByteArrayOutputStream h = new ByteArrayOutputStream(96);
                h.write(0); h.write(u);
                if (useVision) {
                    byte[] fb = "xtls-rprx-vision".getBytes(StandardCharsets.US_ASCII);
                    h.write((2 + fb.length) & 0xFF); h.write(0x0A); h.write(fb.length & 0xFF); h.write(fb);
                } else {
                    h.write(0);
                }
                h.write(1);
                h.write((destPort >> 8) & 0xFF); h.write(destPort & 0xFF);
                h.write(2); h.write(hb.length & 0xFF); h.write(hb);
                return useVision ? new VisionSocket(carrier, u, h.toByteArray())
                        : new DeferredSocket(carrier, h.toByteArray(), true);
            }
            if (proto.startsWith("VMESS-")) {
                byte[] u = parseUuid(auth);
                if (u == null) { carrier.close(); return null; }
                return new VmessSocket(carrier, u, destHost, destPort);
            }
            carrier.close();
            return null;
        } catch (Throwable t) {
            try { raw.close(); } catch (Throwable ignored) {}
            return null;
        }
    }

    private static String queryGeoViaProxy(String[] f, String geoHost, String path, int mode, int[] rttOut, String[] exitIpOut) {
        Socket proxy = null;
        SSLSocket ssl = null;
        boolean tlsDone = false;
        try {
            String ip = resolvePublicIpv4(f[2]);
            if (ip == null) return "DEAD";
            boolean isNear = f.length >= 10 && ("NEAR".equals(f[9]) || "RARE".equals(f[9]));
            proxy = openProxyChannel(f[1], ip, Integer.parseInt(f[3]), f[4], f[5], f[6], f[7], f[8], geoHost, 443, rttOut, isNear);
            if (proxy == null) return "DEAD";
            ssl = wrapStrictTls(proxy, geoHost, 443, isNear ? 4800 : 3200);
            tlsDone = true;
            OutputStream out = ssl.getOutputStream();
            out.write(("GET " + path + " HTTP/1.1\r\nHost: " + geoHost + "\r\nUser-Agent: Mozilla/5.0\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n")
                    .getBytes(StandardCharsets.US_ASCII));
            out.flush();
            ByteArrayOutputStream baos = new ByteArrayOutputStream(1024);
            byte[] buf = new byte[1024];
            InputStream in = ssl.getInputStream();
            long rdEnd = System.currentTimeMillis() + (isNear ? 4000L : 3000L);
            try {
                while (baos.size() < 4096 && System.currentTimeMillis() < rdEnd) {
                    int r = in.read(buf);
                    if (r <= 0) break;
                    baos.write(buf, 0, r);
                }
            } catch (Throwable ignored) {}
            if (baos.size() == 0) return null;
            String full = new String(baos.toByteArray(), StandardCharsets.US_ASCII);
            int sep = full.indexOf("\r\n\r\n");
            if (sep < 0) return null;
            String hdr = full.substring(0, sep);
            if (!hdr.contains(" 200")) return null;
            String body = full.substring(sep + 4);
            if (hdr.toLowerCase(Locale.ROOT).contains("transfer-encoding: chunked")) {
                body = decodeChunkedBody(body);
            }
            body = body.trim();
            if (mode == 1) {
                Matcher m = TRACE_LOC.matcher(body);
                if (m.find()) {
                    if (exitIpOut != null && exitIpOut.length > 0 && exitIpOut[0].isEmpty()) {
                        Matcher ipm = TRACE_IP.matcher(body);
                        if (ipm.find()) {
                            String eip = ipm.group(1).trim();
                            if (eip.length() >= 7 && eip.length() <= 45) exitIpOut[0] = eip;
                        }
                    }
                    return m.group(1).toUpperCase(Locale.ROOT);
                }
                return null;
            }
            if (mode == 2) {
                Matcher cm = JSON_CC.matcher(body);
                if (cm.find()) {
                    if (exitIpOut != null && exitIpOut.length > 0 && exitIpOut[0].isEmpty()) {
                        Matcher ipm = JSON_IP.matcher(body);
                        if (ipm.find()) {
                            String eip = ipm.group(1).trim();
                            if (eip.length() >= 7 && eip.length() <= 45) exitIpOut[0] = eip;
                        }
                    }
                    return cm.group(1).toUpperCase(Locale.ROOT);
                }
                return null;
            }
            for (String ln : body.split("\r?\n")) {
                String t = ln.trim().toUpperCase(Locale.ROOT);
                if (t.length() == 2 && t.charAt(0) >= 'A' && t.charAt(0) <= 'Z' && t.charAt(1) >= 'A' && t.charAt(1) <= 'Z') {
                    return t;
                }
            }
            return null;
        } catch (Throwable ignored) {
            return tlsDone ? null : "TLS_FAIL";
        } finally {
            try { if (ssl != null) ssl.close(); } catch (Throwable ignored) {}
            try { if (proxy != null) proxy.close(); } catch (Throwable ignored) {}
        }
    }

    // Combined Real 64KB Speed Micro-Probe + Cloudflare WAF Cleanliness Check (1 TLS round-trip!)
    // Returns int[2]: [0] = speedKBps (0 if failed), [1] = cfClean (1 or 0)
    private static int[] querySpeedAndCfViaProxy(String[] f, String[] exitIpOut) {
        int[] out = {0, 0};
        boolean cfExplicitBlocked = false;
        Socket proxy = null;
        SSLSocket ssl = null;
        try {
            String ip = resolvePublicIpv4(f[2]);
            if (ip == null) return out;
            int[] dummyRtt = {0};
            boolean isNear = f.length >= 10 && ("NEAR".equals(f[9]) || "RARE".equals(f[9]));
            String host = "speed.cloudflare.com";
            proxy = openProxyChannel(f[1], ip, Integer.parseInt(f[3]), f[4], f[5], f[6], f[7], f[8], host, 443, dummyRtt, isNear);
            if (proxy != null) {
                ssl = wrapStrictTls(proxy, host, 443, isNear ? 4200 : 3800);
                OutputStream os = ssl.getOutputStream();
                long tStart = System.nanoTime();
                os.write(("GET /__down?bytes=65536 HTTP/1.1\r\n"
                        + "Host: " + host + "\r\n"
                        + "User-Agent: Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Mobile Safari/537.36\r\n"
                        + "Accept-Encoding: identity\r\n"
                        + "Connection: close\r\n\r\n").getBytes(StandardCharsets.US_ASCII));
                os.flush();
                BufferedInputStream bis = new BufferedInputStream(ssl.getInputStream(), 16384);
                String hdr = readHeaderBlock(bis);
                if (hdr != null && !hdr.isEmpty()) {
                    String lowerH = hdr.toLowerCase(Locale.ROOT);
                    String first = lowerH.split("\r?\n", 2)[0];
                    if (exitIpOut != null && exitIpOut.length > 0 && exitIpOut[0].isEmpty()) {
                        for (String hln : hdr.split("\r?\n")) {
                            int col = hln.indexOf(':');
                            if (col > 0 && hln.substring(0, col).trim().equalsIgnoreCase("cf-meta-ip")) {
                                String mip = hln.substring(col + 1).trim();
                                if (mip.length() >= 7 && mip.length() <= 15 && mip.indexOf('.') > 0 && mip.indexOf(':') < 0) {
                                    exitIpOut[0] = mip;
                                }
                                break;
                            }
                        }
                    }
                    if (lowerH.contains("cf-mitigated:")
                            || first.contains(" 403")
                            || first.contains(" 503")
                            || first.contains(" 429")
                            || first.contains(" 451")) {
                        cfExplicitBlocked = true;
                    } else if (first.contains(" 200")) {
                        tStart = System.nanoTime();
                        byte[] buf = new byte[8192];
                        int total = 0;
                        long deadline = System.currentTimeMillis() + (isNear ? 4000L : 3600L);
                        try {
                            while (total < 65536 && System.currentTimeMillis() < deadline) {
                                int r = bis.read(buf);
                                if (r <= 0) break;
                                total += r;
                            }
                        } catch (Throwable ignored) {}
                        long durMs = Math.max(15L, (System.nanoTime() - tStart) / 1_000_000L);
                        if (total >= 4096) {
                            out[0] = (int) Math.max(1L, (total * 1000L) / (durMs * 1024L));
                            out[1] = 1;
                            return out;
                        }
                    }
                }
            }
        } catch (Throwable ignored) {
        } finally {
            try { if (ssl != null) ssl.close(); } catch (Throwable ignored) {}
            try { if (proxy != null) proxy.close(); } catch (Throwable ignored) {}
        }

        // Fallback Bandwidth Probe via jsDelivr CDN (if speed.cloudflare.com failed or blocked)
        proxy = null;
        ssl = null;
        try {
            String ip = resolvePublicIpv4(f[2]);
            if (ip == null) return out;
            int[] dummyRtt = {0};
            boolean isNear = f.length >= 10 && ("NEAR".equals(f[9]) || "RARE".equals(f[9]));
            String host = "cdn.jsdelivr.net";
            proxy = openProxyChannel(f[1], ip, Integer.parseInt(f[3]), f[4], f[5], f[6], f[7], f[8], host, 443, dummyRtt, isNear);
            if (proxy != null) {
                ssl = wrapStrictTls(proxy, host, 443, isNear ? 3800 : 3000);
                OutputStream os = ssl.getOutputStream();
                long tStart = System.nanoTime();
                os.write(("GET /npm/jquery@3.7.1/dist/jquery.min.js HTTP/1.1\r\n"
                        + "Host: " + host + "\r\n"
                        + "User-Agent: Mozilla/5.0\r\n"
                        + "Accept-Encoding: identity\r\n"
                        + "Connection: close\r\n\r\n").getBytes(StandardCharsets.US_ASCII));
                os.flush();
                BufferedInputStream bis = new BufferedInputStream(ssl.getInputStream(), 16384);
                String hdr = readHeaderBlock(bis);
                if (hdr != null && hdr.split("\r?\n", 2)[0].contains(" 200")) {
                    tStart = System.nanoTime();
                    byte[] buf = new byte[8192];
                    int total = 0;
                    long deadline = System.currentTimeMillis() + (isNear ? 3600L : 2800L);
                    try {
                        while (total < 65536 && System.currentTimeMillis() < deadline) {
                            int r = bis.read(buf);
                            if (r <= 0) break;
                            total += r;
                        }
                    } catch (Throwable ignored) {}
                    long durMs = Math.max(15L, (System.nanoTime() - tStart) / 1_000_000L);
                    if (total >= 4096) {
                        out[0] = (int) Math.max(1L, (total * 1000L) / (durMs * 1024L));
                    }
                }
            }
        } catch (Throwable ignored) {
        } finally {
            try { if (ssl != null) ssl.close(); } catch (Throwable ignored) {}
            try { if (proxy != null) proxy.close(); } catch (Throwable ignored) {}
        }

        if (!cfExplicitBlocked && out[0] > 0 && out[1] == 0) {
            if (queryCloudflareRobotsViaProxy(f)) {
                out[1] = 1;
            }
        }
        return out;
    }

    private static boolean queryCloudflareRobotsViaProxy(String[] f) {
        Socket proxy = null;
        SSLSocket ssl = null;
        try {
            String ip = resolvePublicIpv4(f[2]);
            if (ip == null) return false;
            int[] dummyRtt = {0};
            boolean isNear = f.length >= 10 && ("NEAR".equals(f[9]) || "RARE".equals(f[9]));
            String host = "www.cloudflare.com";
            proxy = openProxyChannel(f[1], ip, Integer.parseInt(f[3]), f[4], f[5], f[6], f[7], f[8], host, 443, dummyRtt, isNear);
            if (proxy == null) return false;
            ssl = wrapStrictTls(proxy, host, 443, 3000);
            OutputStream out = ssl.getOutputStream();
            out.write(("GET /robots.txt HTTP/1.1\r\nHost: " + host + "\r\nUser-Agent: Mozilla/5.0\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n")
                    .getBytes(StandardCharsets.US_ASCII));
            out.flush();
            String hdr = readHeaderBlock(new BufferedInputStream(ssl.getInputStream(), 2048));
            if (hdr == null) return false;
            String low = hdr.toLowerCase(Locale.ROOT);
            String first = low.split("\r?\n", 2)[0];
            if (low.contains("cf-mitigated:") || first.contains(" 403") || first.contains(" 503") || first.contains(" 429")) {
                return false;
            }
            return first.contains(" 200") || first.contains(" 301") || first.contains(" 302");
        } catch (Throwable ignored) {
            return false;
        } finally {
            try { if (ssl != null) ssl.close(); } catch (Throwable ignored) {}
            try { if (proxy != null) proxy.close(); } catch (Throwable ignored) {}
        }
    }

    private static boolean queryGeminiApiCleanViaProxy(String[] f) {
        Socket proxy = null;
        SSLSocket ssl = null;
        try {
            String ip = resolvePublicIpv4(f[2]);
            if (ip == null) return false;
            int[] dummyRtt = {0};
            boolean isNear = f.length >= 10 && ("NEAR".equals(f[9]) || "RARE".equals(f[9]));
            String host = "generativelanguage.googleapis.com";
            proxy = openProxyChannel(f[1], ip, Integer.parseInt(f[3]), f[4], f[5], f[6], f[7], f[8], host, 443, dummyRtt, isNear);
            if (proxy == null) return false;
            ssl = wrapStrictTls(proxy, host, 443, 3800);
            OutputStream out = ssl.getOutputStream();
            out.write(("GET /v1beta/models?key=MW_LOCATION_VERIFICATION HTTP/1.1\r\n"
                    + "Host: " + host + "\r\n"
                    + "User-Agent: Mozilla/5.0 (Linux; Android 14)\r\n"
                    + "Accept: application/json\r\n"
                    + "Accept-Encoding: identity\r\n"
                    + "Connection: close\r\n\r\n").getBytes(StandardCharsets.US_ASCII));
            out.flush();
            ByteArrayOutputStream baos = new ByteArrayOutputStream(2048);
            byte[] buf = new byte[1024];
            InputStream in = ssl.getInputStream();
            long rdDeadline = System.currentTimeMillis() + 3800L;
            try {
                while (baos.size() < 6144 && System.currentTimeMillis() < rdDeadline) {
                    int r = in.read(buf);
                    if (r <= 0) break;
                    baos.write(buf, 0, r);
                    String cur = new String(baos.toByteArray(), StandardCharsets.UTF_8).toLowerCase(Locale.ROOT);
                    if (cur.contains("api_key_invalid")
                            || cur.contains("api key not valid")
                            || cur.contains("failed_precondition")
                            || cur.contains("user location is not supported")) {
                        break;
                    }
                }
            } catch (Throwable ignored) {}
            if (baos.size() == 0) return false;
            String lower = new String(baos.toByteArray(), StandardCharsets.UTF_8).toLowerCase(Locale.ROOT);
            if (lower.contains("user location is not supported")
                    || lower.contains("failed_precondition")
                    || lower.contains("location is not supported")
                    || lower.contains("not available in your country")
                    || lower.contains("google.com/sorry")
                    || lower.contains(" 451")
                    || lower.contains(" 429")) {
                return false;
            }
            return lower.contains("api key not valid")
                    || lower.contains("api_key_invalid")
                    || lower.contains("invalid_argument");
        } catch (Throwable ignored) {
            return false;
        } finally {
            try { if (ssl != null) ssl.close(); } catch (Throwable ignored) {}
            try { if (proxy != null) proxy.close(); } catch (Throwable ignored) {}
        }
    }

    private static boolean isAllowedAiGl(String cc) {
        if (cc == null || cc.length() != 2) return false;
        return "US".equals(cc) || "CA".equals(cc) || "SG".equals(cc)
                || "JP".equals(cc) || "AU".equals(cc) || "AE".equals(cc) || "SA".equals(cc);
    }

    private static boolean queryGeminiAppCleanViaProxy(String[] f) {
        String ip = resolvePublicIpv4(f[2]);
        if (ip == null) return false;
        boolean isNear = f.length >= 10 && ("NEAR".equals(f[9]) || "RARE".equals(f[9]));
        String curHost = "gemini.google.com";
        String curPath = "/app";

        for (int hop = 0; hop < 3; hop++) {
            Socket proxy = null;
            SSLSocket ssl = null;
            try {
                int[] dummyRtt = {0};
                proxy = openProxyChannel(f[1], ip, Integer.parseInt(f[3]), f[4], f[5], f[6], f[7], f[8], curHost, 443, dummyRtt, isNear);
                if (proxy == null) return false;
                ssl = wrapStrictTls(proxy, curHost, 443, 4000);
                OutputStream out = ssl.getOutputStream();
                out.write(("GET " + curPath + " HTTP/1.1\r\n"
                        + "Host: " + curHost + "\r\n"
                        + "User-Agent: Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Mobile Safari/537.36\r\n"
                        + "Accept-Language: en-US,en;q=0.9\r\n"
                        + "Accept-Encoding: identity\r\n"
                        + "Connection: close\r\n\r\n").getBytes(StandardCharsets.US_ASCII));
                out.flush();
                ByteArrayOutputStream baos = new ByteArrayOutputStream(8192);
                byte[] buf = new byte[4096];
                InputStream in = ssl.getInputStream();
                long rdDeadline = System.currentTimeMillis() + 3800L;
                try {
                    while (baos.size() < 40960 && System.currentTimeMillis() < rdDeadline) {
                        int r = in.read(buf);
                        if (r <= 0) break;
                        baos.write(buf, 0, r);
                        if (baos.size() >= 4096) {
                            String headChk = new String(baos.toByteArray(), 0, Math.min(baos.size(), 2048), StandardCharsets.US_ASCII);
                            if (headChk.contains("\r\n\r\n") && !headChk.startsWith("HTTP/1.1 200") && !headChk.startsWith("HTTP/1.0 200")) {
                                break;
                            }
                        }
                    }
                } catch (Throwable ignored) {}
                if (baos.size() == 0) return false;
                String sample = new String(baos.toByteArray(), StandardCharsets.UTF_8);
                String lower = sample.toLowerCase(Locale.ROOT);
                String first = lower.split("\r?\n", 2)[0];
                String loc = "";
                for (String ln : sample.split("\r?\n")) {
                    if (ln.isEmpty()) break;
                    if (ln.toLowerCase(Locale.ROOT).startsWith("location:")) {
                        loc = ln.substring(9).trim();
                        break;
                    }
                }
                String locLow = loc.toLowerCase(Locale.ROOT);
                if (locLow.contains("consent.")) {
                    Matcher cGlM = CONSENT_GL_PAT.matcher(loc);
                    if (cGlM.find() && !isAllowedAiGl(cGlM.group(1).toUpperCase(Locale.ROOT))) {
                        return false;
                    }
                }
                if (first.contains(" 403") || first.contains(" 451") || first.contains(" 429") || first.contains(" 503")
                        || locLow.contains("/faq") || locLow.contains("support.google.com")
                        || locLow.contains("consent.google.com") || locLow.contains("unsupported")
                        || locLow.contains("sorry") || locLow.contains("not_available")
                        || lower.contains("google.com/sorry") || lower.contains("unsupported_country")
                        || lower.contains("country_not_supported")
                        || lower.contains("location is not supported") || lower.contains("isn't currently supported")
                        || lower.contains("isn&#39;t currently supported") || lower.contains("isn&#x27;t currently supported")
                        || lower.contains("not currently supported in your country")
                        || lower.contains("not supported in your country")
                        || lower.contains("not available in your country")
                        || lower.contains("unavailable in your country")
                        || lower.contains("not available in your region")) {
                    return false;
                }
                if (first.contains(" 200")) {
                    return baos.size() >= 1024 && (lower.contains("gemini") || lower.contains("wiz_global_data") || lower.contains("bard"));
                }
                if (first.contains(" 301") || first.contains(" 302") || first.contains(" 303") || first.contains(" 307") || first.contains(" 308")) {
                    if (locLow.contains("accounts.google.com")) {
                        return true;
                    }
                    if (loc.startsWith("/")) {
                        curPath = loc;
                        continue;
                    }
                    if (locLow.equals("https://gemini.google.com")) {
                        curHost = "gemini.google.com";
                        curPath = "/";
                        continue;
                    }
                    if (locLow.startsWith("https://gemini.google.com/")) {
                        curHost = "gemini.google.com";
                        curPath = loc.substring("https://gemini.google.com".length());
                        if (curPath.isEmpty()) curPath = "/";
                        continue;
                    }
                    return false;
                }
                return false;
            } catch (Throwable ignored) {
                return false;
            } finally {
                try { if (ssl != null) ssl.close(); } catch (Throwable ignored) {}
                try { if (proxy != null) proxy.close(); } catch (Throwable ignored) {}
            }
        }
        return false;
    }

    private static boolean queryYoutubeGeoCleanViaProxy(String[] f) {
        Socket proxy = null;
        SSLSocket ssl = null;
        try {
            String ip = resolvePublicIpv4(f[2]);
            if (ip == null) return false;
            int[] dummyRtt = {0};
            boolean isNear = f.length >= 10 && ("NEAR".equals(f[9]) || "RARE".equals(f[9]));
            String host = "m.youtube.com";
            proxy = openProxyChannel(f[1], ip, Integer.parseInt(f[3]), f[4], f[5], f[6], f[7], f[8], host, 443, dummyRtt, isNear);
            if (proxy == null) return false;
            ssl = wrapStrictTls(proxy, host, 443, 4200);
            OutputStream out = ssl.getOutputStream();
            out.write(("GET /?hl=en&persist_hl=1 HTTP/1.1\r\n"
                    + "Host: " + host + "\r\n"
                    + "User-Agent: Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Mobile Safari/537.36\r\n"
                    + "Accept-Language: en-US,en;q=0.9\r\n"
                    + "Accept-Encoding: identity\r\n"
                    + "Cookie: CONSENT=YES+cb\r\n"
                    + "Connection: close\r\n\r\n").getBytes(StandardCharsets.US_ASCII));
            out.flush();
            byte[] ytArr = new byte[196608];
            int ytLen = 0;
            boolean headerChecked = false;
            InputStream in = ssl.getInputStream();
            long rdDeadline = System.currentTimeMillis() + 4200L;
            try {
                while (ytLen < ytArr.length && System.currentTimeMillis() < rdDeadline) {
                    int r = in.read(ytArr, ytLen, Math.min(8192, ytArr.length - ytLen));
                    if (r <= 0) break;
                    int scanFrom = Math.max(0, ytLen - 96);
                    ytLen += r;
                    if (!headerChecked) {
                        String hdrScan = new String(ytArr, 0, Math.min(ytLen, 4096), StandardCharsets.US_ASCII);
                        int hEnd = hdrScan.indexOf("\r\n\r\n");
                        if (hEnd > 0) {
                            headerChecked = true;
                            String hdrBlock = hdrScan.substring(0, hEnd);
                            for (String hln : hdrBlock.split("\r?\n")) {
                                String hl = hln.toLowerCase(Locale.ROOT);
                                if (hl.startsWith("location:") && hl.contains("consent.")) {
                                    Matcher glM = CONSENT_GL_PAT.matcher(hln);
                                    if (glM.find()) {
                                        return isAllowedAiGl(glM.group(1).toUpperCase(Locale.ROOT));
                                    }
                                    return false;
                                }
                            }
                        }
                    }
                    String win = new String(ytArr, scanFrom, ytLen - scanFrom, StandardCharsets.UTF_8);
                    Matcher ytM = YT_GL_PAT.matcher(win);
                    if (ytM.find()) {
                        String ytCc = ytM.group(1).toUpperCase(Locale.ROOT);
                        return isAllowedAiGl(ytCc);
                    }
                }
            } catch (Throwable ignored) {}
            // STRICT FAIL-CLOSED: if Google's true GL country cannot be positively confirmed, reject |AI
            return false;
        } catch (Throwable ignored) {
            return false;
        } finally {
            try { if (ssl != null) ssl.close(); } catch (Throwable ignored) {}
            try { if (proxy != null) proxy.close(); } catch (Throwable ignored) {}
        }
    }

    private static int tcpFastPrefilter(String host, int port, int timeoutMs) {
        String ip = resolvePublicIpv4(host);
        if (ip == null) return -1;
        Socket s = new Socket();
        try {
            long t0 = System.nanoTime();
            s.connect(new InetSocketAddress(ip, port), timeoutMs);
            return (int) Math.max(1L, (System.nanoTime() - t0) / 1_000_000L);
        } catch (Throwable ignored) {
            return -1;
        } finally {
            try { s.close(); } catch (Throwable ignored) {}
        }
    }

    public static void main(String[] args) throws Exception {
        SSLContext ctx = SSLContext.getInstance("TLS");
        ctx.init(null, null, null);
        SSL_FACTORY = ctx.getSocketFactory();

        List<String[]> rows = new ArrayList<>();
        try (BufferedReader br = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8))) {
            String ln;
            while ((ln = br.readLine()) != null) {
                String[] parts = ln.split("\t", -1);
                if (parts.length >= 9) rows.add(parts);
            }
        }
        if (rows.isEmpty()) return;

        // ===== STAGE 1: Ultra-Fast 280-Thread TCP Pre-Filter (Eliminates 80%+ dead nodes in <=65s) =====
        final long s1DeadlineNs = System.nanoTime() + TimeUnit.SECONDS.toNanos(105);
        int s1Workers = Math.min(450, Math.max(16, rows.size()));
        ExecutorService s1Pool = Executors.newFixedThreadPool(s1Workers, new ThreadFactory() {
            @Override public Thread newThread(Runnable r) {
                Thread t = new Thread(r);
                t.setDaemon(true);
                return t;
            }
        });
        final ConcurrentHashMap<String, ConcurrentLinkedQueue<String[]>> aliveByCc = new ConcurrentHashMap<>();
        final AtomicInteger s1AliveCount = new AtomicInteger(0);
        final CountDownLatch s1Latch = new CountDownLatch(rows.size());
        for (final String[] f : rows) {
            s1Pool.execute(new Runnable() {
                @Override public void run() {
                    try {
                        if (System.nanoTime() > s1DeadlineNs) return;
                        int port;
                        try { port = Integer.parseInt(f[3]); } catch (Throwable t) { return; }
                        boolean isPrio = f.length >= 10 && ("NEAR".equals(f[9]) || "RARE".equals(f[9]));
                        int tcpMs = tcpFastPrefilter(f[2], port, isPrio ? 2200 : 1650);
                        if (tcpMs > 0) {
                            String hcc = (f.length >= 11 && f[10] != null && !f[10].isEmpty()) ? f[10] : "ZZ";
                            aliveByCc.computeIfAbsent(hcc, k -> new ConcurrentLinkedQueue<String[]>()).add(f);
                            s1AliveCount.incrementAndGet();
                        }
                    } finally {
                        s1Latch.countDown();
                    }
                }
            });
        }
        s1Latch.await(110, TimeUnit.SECONDS);
        s1Pool.shutdownNow();

        // Stratified Round-Robin Selection for Stage 2 (guarantees EVERY country gets verified!)
        int maxStage2 = 4200;
        try {
            String ms2 = System.getenv("MW_MAX_STAGE2");
            if (ms2 != null && !ms2.trim().isEmpty()) maxStage2 = Integer.parseInt(ms2.trim());
        } catch (Throwable ignored) {}

        Set<String> arabSet = new HashSet<>(Arrays.asList("AE", "SA", "QA", "KW", "BH", "OM", "JO", "EG", "LB", "MA", "TN", "DZ", "PS"));
        Set<String> megaSet = new HashSet<>(Arrays.asList("US", "DE", "FR", "NL", "GB", "JP", "SG", "CA", "ZZ"));
        List<String> ccKeys = new ArrayList<>(aliveByCc.keySet());
        Collections.sort(ccKeys, new Comparator<String>() {
            @Override public int compare(String a, String b) {
                int pa = arabSet.contains(a) ? 0 : ("ZZ".equals(a) ? 3 : (megaSet.contains(a) ? 2 : 1));
                int pb = arabSet.contains(b) ? 0 : ("ZZ".equals(b) ? 3 : (megaSet.contains(b) ? 2 : 1));
                if (pa != pb) return Integer.compare(pa, pb);
                return a.compareTo(b);
            }
        });

        Map<String, List<String[]>> ccLists = new HashMap<>();
        int maxListLen = 0;
        for (String ck : ccKeys) {
            List<String[]> lst = new ArrayList<>(aliveByCc.get(ck));
            int cap = arabSet.contains(ck) ? 260 : ("ZZ".equals(ck) ? 2600 : (megaSet.contains(ck) ? 160 : 180));
            if (lst.size() > cap) lst = lst.subList(0, cap);
            ccLists.put(ck, lst);
            if (lst.size() > maxListLen) maxListLen = lst.size();
        }

        List<String[]> stage2Rows = new ArrayList<>(Math.min(maxStage2, s1AliveCount.get()));
        for (int i = 0; i < maxListLen && stage2Rows.size() < maxStage2; i++) {
            for (String ck : ccKeys) {
                List<String[]> lst = ccLists.get(ck);
                if (i < lst.size()) {
                    stage2Rows.add(lst.get(i));
                    if (stage2Rows.size() >= maxStage2) break;
                }
            }
        }

        System.out.println("META_S1\t" + rows.size() + "\t" + s1AliveCount.get() + "\t" + stage2Rows.size() + "\t" + ccKeys.size());
        System.out.flush();
        if (stage2Rows.isEmpty()) return;

        // ===== STAGE 2: Deep Real-Exit GeoIP (4 Fallbacks + Fast TLS-Fail Cut) + 64KB Speed + CF WAF + AI =====
        int workers = Math.min(220, Math.max(16, stage2Rows.size()));
        ExecutorService pool = Executors.newFixedThreadPool(workers, new ThreadFactory() {
            @Override public Thread newThread(Runnable r) {
                Thread t = new Thread(r);
                t.setDaemon(true);
                return t;
            }
        });
        final Object outLock = new Object();
        final Set<String> routedCcSet = new HashSet<>();
        String envRouted = System.getenv("MW_ROUTED_CC");
        if (envRouted != null && !envRouted.trim().isEmpty()) {
            for (String rc : envRouted.split(",")) {
                String cleanRc = rc.trim().toUpperCase(Locale.ROOT);
                if (cleanRc.length() == 2) routedCcSet.add(cleanRc);
            }
        }
        final AtomicInteger nearRoutedBwProbes = new AtomicInteger(0);
        final AtomicInteger bwProbes = new AtomicInteger(0);
        final AtomicInteger aiUsProbes = new AtomicInteger(0);
        final AtomicInteger aiOtherProbes = new AtomicInteger(0);
        final CountDownLatch latch = new CountDownLatch(stage2Rows.size());
        final long deadlineNs = System.nanoTime() + TimeUnit.SECONDS.toNanos(335);
        final long deepDeadlineNs = System.nanoTime() + TimeUnit.SECONDS.toNanos(305);

        for (final String[] f : stage2Rows) {
            pool.execute(new Runnable() {
                @Override public void run() {
                    try {
                        if (System.nanoTime() > deadlineNs) return;
                        int[] rtt = {0};
                        String[] exitIpOut = {""};
                        int tlsFails = 0;

                        // Probe #1: Cloudflare Trace (fast CC + exitIP for direct VPS)
                        String cc = queryGeoViaProxy(f, "www.cloudflare.com", "/cdn-cgi/trace", 1, rtt, exitIpOut);
                        if ("DEAD".equals(cc)) return;
                        if ("TLS_FAIL".equals(cc)) { tlsFails++; cc = null; }

                        // Probe #2: Non-Cloudflare ipinfo.io/json (rescues CF-fronted WS/TLS proxies in EG/MENA/World!)
                        if (cc == null && System.nanoTime() < deadlineNs) {
                            cc = queryGeoViaProxy(f, "ipinfo.io", "/json", 2, rtt, exitIpOut);
                            if ("DEAD".equals(cc)) return;
                            if ("TLS_FAIL".equals(cc)) { tlsFails++; cc = null; }
                        }
                        if (tlsFails >= 2) return;

                        // Probe #3: api.country.is (JSON CC + exitIP fallback)
                        if (cc == null && System.nanoTime() < deadlineNs) {
                            cc = queryGeoViaProxy(f, "api.country.is", "/", 2, rtt, exitIpOut);
                            if ("DEAD".equals(cc)) return;
                            if ("TLS_FAIL".equals(cc)) { tlsFails++; cc = null; }
                        }
                        if (tlsFails >= 2) return;

                        // Probe #4: get.geojs.io fallback
                        if (cc == null && System.nanoTime() < deadlineNs) {
                            cc = queryGeoViaProxy(f, "get.geojs.io", "/v1/ip/country", 0, rtt, exitIpOut);
                            if ("DEAD".equals(cc) || "TLS_FAIL".equals(cc)) return;
                        }
                        if (cc != null && cc.length() == 2 && rtt[0] > 0 && !BLOCKED_CC.contains(cc)) {
                            int kbps = -1;
                            int cfOk = 0;
                            boolean isNearRow = (f.length >= 10 && ("NEAR".equals(f[9]) || "RARE".equals(f[9])));
                            boolean isPriorityBw = isNearRow || routedCcSet.contains(cc);
                            boolean bwAllowed = isPriorityBw
                                    ? (nearRoutedBwProbes.incrementAndGet() <= 4500 || bwProbes.incrementAndGet() <= 8500)
                                    : (bwProbes.incrementAndGet() <= 8500);
                            if (System.nanoTime() < deepDeadlineNs && bwAllowed) {
                                int[] bwCf = querySpeedAndCfViaProxy(f, exitIpOut);
                                kbps = bwCf[0];
                                cfOk = bwCf[1];
                            }

                            int aiOk = 0;
                            boolean isUs = "US".equals(cc);
                            boolean isOtherAiCc = "CA".equals(cc) || "SG".equals(cc) || "JP".equals(cc)
                                    || "AU".equals(cc) || "AE".equals(cc) || "SA".equals(cc);
                            if ((isUs || isOtherAiCc)
                                    && rtt[0] <= 440
                                    && (kbps < 0 || kbps >= 50)
                                    && System.nanoTime() < deepDeadlineNs) {
                                boolean quotaOk = isUs
                                        ? (aiUsProbes.incrementAndGet() <= 140)
                                        : (aiOtherProbes.incrementAndGet() <= 220);
                                if (quotaOk && queryGeminiApiCleanViaProxy(f) && queryYoutubeGeoCleanViaProxy(f) && queryGeminiAppCleanViaProxy(f)) {
                                    aiOk = 1;
                                }
                            }
                            synchronized (outLock) {
                                System.out.println("OK\t" + f[0] + "\t" + cc + "\t" + rtt[0] + "\t" + aiOk + "\t" + cfOk + "\t" + kbps + "\t" + exitIpOut[0]);
                                System.out.flush();
                            }
                        }
                    } finally {
                        latch.countDown();
                    }
                }
            });
        }
        latch.await(350, TimeUnit.SECONDS);
        pool.shutdownNow();
    }
}
"""


def b64_decode_flex(raw: str) -> str:
    compact = re.sub(r"\s+", "", raw or "")
    if len(compact) < 8:
        return ""
    mod = len(compact) % 4
    if mod == 1:
        return ""
    if mod:
        compact += "=" * (4 - mod)
    for fn in (base64.b64decode, base64.urlsafe_b64decode):
        try:
            return fn(compact).decode("utf-8", errors="ignore")
        except Exception:
            pass
    return ""


def is_public_host(host: str) -> bool:
    if not host or len(host) > 253 or " " in host or "[" in host or ":" in host:
        return False
    h = host.lower().strip()
    if "." not in h or h in ("localhost", "0.0.0.0") or h.endswith(
        (".localhost", ".local", ".lan", ".home", ".internal", ".nip.io", ".sslip.io", ".xip.io")
    ):
        return False
    if IPV4_RE.match(h):
        try:
            p = [int(x) for x in h.split(".")]
            if any(x < 0 or x > 255 for x in p):
                return False
            b0, b1 = p[0], p[1]
            if b0 in (0, 10, 127) or b0 >= 224:
                return False
            if b0 == 192 and b1 == 168:
                return False
            if b0 == 172 and 16 <= b1 <= 31:
                return False
            if b0 == 169 and b1 == 254:
                return False
            if b0 == 100 and 64 <= b1 <= 127:
                return False
            if b0 == 198 and b1 in (18, 19):
                return False
        except Exception:
            return False
    return True


def sanitize_token(val: str) -> str:
    return (val or "").replace("\r", "").replace("\n", "").replace("\t", "").replace("\0", "").strip()


def node_fingerprint(n: dict) -> str:
    ah = hashlib.sha256(n.get("auth", "").encode("utf-8", errors="ignore")).hexdigest()[:8]
    return f"{n['j_proto']}|{n['host'].lower()}|{n['port']}|{n['sni'].lower()}|{n.get('ws_host', '').lower()}|{n['ws_path']}|{ah}"


def subnet24_key(host: str) -> str:
    h = (host or "").lower().strip()
    if IPV4_RE.match(h):
        parts = h.split(".")
        return f"{parts[0]}.{parts[1]}.{parts[2]}"
    return h


RARE_TAG_RE = re.compile(
    r"(?<![A-Z0-9])(AU|NZ|TW|VN|PH|KR|KZ|BR|MX|CL|AR|ZA|NG|KE|GH|MU|MA|TN|DZ|UZ|PK|BD|LK|KH|"
    r"CZ|FI|IE|PT|HU|UA|MD|RS|HR|SK|SI|LT|LV|EE|DK|LU|CH|ES|PL|SE|AL|BA|MK|ME|MT|PE|PA|EC|UY|CR|"
    r"AUSTRALIA|SYDNEY|ZEALAND|TAIWAN|MALAYSIA|THAILAND|VIETNAM|PHILIPPINES|INDONESIA|"
    r"KOREA|SEOUL|INDIA|MUMBAI|KAZAKHSTAN|UZBEKISTAN|PAKISTAN|BANGLADESH|CAMBODIA|"
    r"BRAZIL|MEXICO|CHILE|ARGENTINA|COLOMBIA|PERU|PANAMA|ECUADOR|URUGUAY|COSTA|"
    r"AFRICA|MOROCCO|TUNISIA|ALGERIA|NIGERIA|KENYA|GHANA|MAURITIUS|EGYPT|"
    r"CZECH|FINLAND|NORWAY|IRELAND|PORTUGAL|HUNGARY|UKRAINE|MOLDOVA|SERBIA|CROATIA|"
    r"SLOVAKIA|SLOVENIA|LITHUANIA|LATVIA|ESTONIA|DENMARK|BELGIUM|ICELAND|LUXEMBOURG|"
    r"SWITZERLAND|AUSTRIA|SPAIN|POLAND|SWEDEN|ITALY|ALBANIA|BOSNIA|MACEDONIA|MONTENEGRO|MALTA)(?![A-Z0-9])"
)


def infer_cc_from_path(path_or_name: str) -> str:
    s = urllib.parse.unquote(str(path_or_name or "")).strip()
    if not s:
        return ""
    # Match both "configs/ke/all.txt" (GitHub Trees API) and ".../configs/ke/all.txt" (full URL)
    m_dir = re.search(r"(?:^|/)configs/([a-z]{2})/all\.txt$", s, re.I)
    if m_dir:
        cc = m_dir.group(1).upper()
        return cc if cc in VALID_ISO2_SET else ""
    base = s.rsplit("/", 1)[-1]
    for i in range(len(base) - 1):
        c1, c2 = ord(base[i]), ord(base[i + 1])
        if 0x1F1E6 <= c1 <= 0x1F1FF and 0x1F1E6 <= c2 <= 0x1F1FF:
            cc = chr(65 + c1 - 0x1F1E6) + chr(65 + c2 - 0x1F1E6)
            if cc in VALID_ISO2_SET:
                return cc
    stem = re.sub(r"\.(?:txt|sub|list|conf)$", "", base, flags=re.I)
    stem_clean = re.sub(r"^(?:v2ray-base64-|v2ray-|sub-|country-|configs?-)", "", stem, flags=re.I)
    stem_clean = re.sub(r"(?:[_-](?:configs?|sub|all|v2ray|nodes?|proxies))+$", "", stem_clean, flags=re.I)
    norm_full = re.sub(r"[\s\-]+", "_", stem_clean.strip().lower()).strip("_")
    if norm_full in COUNTRY_NAME_TO_ISO2:
        cc = COUNTRY_NAME_TO_ISO2[norm_full]
        return cc if cc in VALID_ISO2_SET else ""
    if len(norm_full) == 2 and norm_full.upper() in VALID_ISO2_SET:
        return norm_full.upper()
    m_pre = re.match(r"^([A-Z]{2})[_\-]", stem_clean.upper())
    if m_pre and m_pre.group(1) in VALID_ISO2_SET:
        return m_pre.group(1)
    m_suf = re.search(r"(?:^|[_\-])([A-Z]{2})$", stem_clean.upper())
    if m_suf and m_suf.group(1) in VALID_ISO2_SET:
        return m_suf.group(1)
    norm_prefix = re.sub(r"_\d+$", "", norm_full)
    if norm_prefix in COUNTRY_NAME_TO_ISO2:
        cc = COUNTRY_NAME_TO_ISO2[norm_prefix]
        return cc if cc in VALID_ISO2_SET else ""
    return ""


def extract_hint_cc(line: str, feed_cc: str = "", feed_name: str = "") -> str:
    if feed_cc and len(feed_cc) == 2 and feed_cc.upper() in VALID_ISO2_SET:
        return feed_cc.upper()
    if feed_name and not feed_name.startswith(("Meta-", "Auto-")):
        fn_cc = infer_cc_from_path(feed_name)
        if fn_cc:
            return fn_cc
    h_idx = line.rfind("#")
    if h_idx >= 0 and h_idx + 1 < len(line):
        tag = urllib.parse.unquote(line[h_idx + 1:])
        for i in range(len(tag) - 1):
            c1, c2 = ord(tag[i]), ord(tag[i + 1])
            if 0x1F1E6 <= c1 <= 0x1F1FF and 0x1F1E6 <= c2 <= 0x1F1FF:
                cc = chr(65 + c1 - 0x1F1E6) + chr(65 + c2 - 0x1F1E6)
                if cc in VALID_ISO2_SET:
                    return cc
        low = re.sub(r"[^a-z]+", "_", tag.lower()).strip("_")
        for cname, iso in COUNTRY_NAME_TO_ISO2.items():
            if len(cname) >= 5 and f"_{cname}_" in f"_{low}_":
                if iso in VALID_ISO2_SET:
                    return iso
        up = tag.upper()
        m_iso = re.search(r"(?<![A-Z0-9])(AE|SA|QA|KW|BH|OM|JO|EG|TR|CY|GE|AM|LB|AZ|GR|BG|RO|US|DE|FR|NL|GB|CA|JP|SG|AU|NZ|TW|VN|PH|KR|KZ|BR|MX|CL|AR|ZA|NG|KE|CZ|FI|IE|PT|HU|UA|MD|RS|HR|SK|SI|LT|LV|EE|DK|LU|CH|ES|PL|SE)(?![A-Z0-9])", up)
        if m_iso and m_iso.group(1) in VALID_ISO2_SET:
            return m_iso.group(1)
    return "ZZ"


def classify_hint_bucket(line: str, feed_bucket: str, feed_name: str = "", hint_cc: str = "") -> str:
    if hint_cc and hint_cc != "ZZ":
        if hint_cc in NEAR_LOW_PING_COUNTRIES:
            return "NEAR"
        if hint_cc not in MEGA_COUNTRIES and hint_cc not in BLOCKED_COUNTRIES:
            return "RARE"
        if hint_cc in EU_LOW_PING_COUNTRIES:
            return "EU"
        return "GLOBAL"
    if feed_bucket in ("NEAR", "RARE"):
        return feed_bucket
    h_idx = line.rfind("#")
    if h_idx >= 0 and h_idx + 1 < len(line):
        up = urllib.parse.unquote(line[h_idx + 1:]).upper()
        if NEAR_TAG_RE.search(up):
            return "NEAR"
        if RARE_TAG_RE.search(up):
            return "RARE"
        if EU_TAG_RE.search(up):
            return "EU"
    return "EU" if feed_bucket == "EU" else "GLOBAL"


def parse_compatible_node(line: str):
    line = sanitize_token(line)
    if not line or line.startswith("#") or "://" not in line:
        return None
    lo = line.lower()

    try:
        if lo.startswith("ss://"):
            body = line[5:].split("#", 1)[0].strip()
            if "?" in body:
                body, q = body.split("?", 1)
                if "plugin=" in q.lower():
                    return None
                body = body.strip()
            if not body:
                return None
            if "@" in body:
                ui, hp = body.rsplit("@", 1)
                ui = urllib.parse.unquote(ui.strip())
                if ":" not in ui:
                    ui = b64_decode_flex(ui)
            else:
                full = b64_decode_flex(body).strip()
                if "@" not in full:
                    return None
                ui, hp = full.rsplit("@", 1)
            if ":" not in ui:
                return None
            method, pwd = ui.split(":", 1)
            j_proto = SS_CIPHER_MAP.get(method.lower().strip())
            pwd = sanitize_token(pwd)
            if not j_proto or not pwd or len(pwd) > 160:
                return None
            hp = hp.strip().rstrip("/")
            if hp.startswith("[") or ":" not in hp:
                return None
            host, port_s = hp.rsplit(":", 1)
            host = sanitize_token(host)
            port = int(port_s.strip())
            if not is_public_host(host) or not (1 <= port <= 65535):
                return None
            return {
                "proto": "SS-AEAD", "j_proto": j_proto, "host": host, "port": port,
                "auth": pwd, "outer_tls": False, "transport": "tcp",
                "sni": "", "ws_host": "", "ws_path": "", "uri": line, "direct": True,
            }

        if lo.startswith("trojan://"):
            body = line[9:].split("#", 1)[0]
            q = ""
            if "?" in body:
                body, q = body.split("?", 1)
            if "@" not in body:
                return None
            pwd, hp = body.rsplit("@", 1)
            pwd = sanitize_token(urllib.parse.unquote(pwd))
            if not pwd or len(pwd) > 160:
                return None
            hp = hp.strip().rstrip("/")
            if hp.startswith("[") or ":" not in hp:
                return None
            host, port_s = hp.rsplit(":", 1)
            host = sanitize_token(host)
            port = int(port_s.strip())
            if not is_public_host(host) or not (1 <= port <= 65535):
                return None
            qs = {k.lower(): v[0] for k, v in urllib.parse.parse_qs(q).items()}
            sec = qs.get("security", "tls").lower().strip()
            if sec not in ("", "tls"):
                return None
            typ = qs.get("type", "tcp").lower().strip() or "tcp"
            if typ == "raw":
                typ = "tcp"
                line = re.sub(r"(?i)([?&]type=)raw(?=&|#|$)", r"\1tcp", line)
            if typ not in ("tcp", "ws", "httpupgrade"):
                return None
            sni = sanitize_token(qs.get("sni") or qs.get("peer") or qs.get("host") or host)
            ws_host = sanitize_token(qs.get("host") or sni or host)
            ws_path = sanitize_token(qs.get("path") or "/") if typ in ("ws", "httpupgrade") else ""
            if IPV4_RE.match(sni) or not sni:
                return None
            return {
                "proto": "TROJAN-TLS", "j_proto": "TROJAN-TLS", "host": host, "port": port,
                "auth": pwd, "outer_tls": True, "transport": typ,
                "sni": sni, "ws_host": ws_host, "ws_path": (ws_path or "/") if typ in ("ws", "httpupgrade") else "", "uri": line,
                "direct": (typ == "tcp"),
            }

        if lo.startswith("vless://"):
            body = line[8:].split("#", 1)[0]
            q = ""
            if "?" in body:
                body, q = body.split("?", 1)
            if "@" not in body:
                return None
            uuid, hp = body.rsplit("@", 1)
            uuid = sanitize_token(uuid)
            if not UUID_HEX_RE.match(uuid.replace("-", "")):
                return None
            hp = hp.strip().rstrip("/")
            if hp.startswith("[") or ":" not in hp:
                return None
            host, port_s = hp.rsplit(":", 1)
            host = sanitize_token(host)
            port = int(port_s.strip())
            if not is_public_host(host) or not (1 <= port <= 65535):
                return None
            qs = {k.lower(): v[0] for k, v in urllib.parse.parse_qs(q).items()}
            sec = qs.get("security", "").lower().strip()
            typ = qs.get("type", "tcp").lower().strip() or "tcp"
            flow = qs.get("flow", "").lower().strip()

            if sec == "reality":
                if qs.get("pqv", "").strip():
                    return None
                if typ == "raw":
                    typ = "tcp"
                    line = re.sub(r"(?i)([?&]type=)raw(?=&|#|$)", r"\1tcp", line)
                if flow == "xtls-rprx-vision-udp443":
                    flow = "xtls-rprx-vision"
                    line = re.sub(r"(?i)([?&]flow=)xtls-rprx-vision-udp443(?=&|#|$)", r"\1xtls-rprx-vision", line)
                if typ not in ("tcp", "") or flow not in ("", "xtls-rprx-vision"):
                    return None
                pbk = sanitize_token(qs.get("pbk", ""))
                sid = sanitize_token(qs.get("sid", ""))
                sni = sanitize_token(qs.get("sni", ""))
                if not pbk or not sni or IPV4_RE.match(sni):
                    return None
                try:
                    pbk_pad = pbk.replace("+", "-").replace("/", "_")
                    pbk_pad += "=" * (-len(pbk_pad) % 4)
                    if len(base64.urlsafe_b64decode(pbk_pad)) != 32:
                        return None
                except Exception:
                    return None
                if sid and (len(sid) > 16 or (len(sid) & 1) != 0 or not re.fullmatch(r"[0-9a-fA-F]+", sid)):
                    return None
                j_proto = "VLESS-REALITY-VISION" if "vision" in flow else "VLESS-REALITY"
                return {
                    "proto": "VLESS-REALITY", "j_proto": j_proto, "host": host, "port": port,
                    "auth": uuid, "outer_tls": True, "transport": "tcp",
                    "sni": sni, "ws_host": pbk, "ws_path": sid, "uri": line,
                    "direct": True,
                }

            if sec != "tls":
                return None
            if "vision" in flow:
                return None
            if typ == "raw":
                typ = "tcp"
                line = re.sub(r"(?i)([?&]type=)raw(?=&|#|$)", r"\1tcp", line)
            if typ not in ("tcp", "ws", "httpupgrade"):
                return None
            sni = sanitize_token(qs.get("sni") or qs.get("host") or host)
            ws_host = sanitize_token(qs.get("host") or sni or host)
            ws_path = sanitize_token(qs.get("path") or "/") if typ in ("ws", "httpupgrade") else ""
            if IPV4_RE.match(sni) or not sni:
                return None
            return {
                "proto": "VLESS-TLS", "j_proto": "VLESS-TLS", "host": host, "port": port,
                "auth": uuid, "outer_tls": True, "transport": typ,
                "sni": sni, "ws_host": ws_host, "ws_path": (ws_path or "/") if typ in ("ws", "httpupgrade") else "", "uri": line,
                "direct": (typ == "tcp"),
            }

        if lo.startswith("vmess://"):
            b64 = line[8:].split("#", 1)[0].strip()
            if len(b64) < 16 or len(b64) > 4096:
                return None
            decoded = b64_decode_flex(b64)
            if not decoded:
                return None
            obj = json.loads(decoded)
            aid_val = obj.get("aid", 0)
            if aid_val is not None:
                aid_str = str(aid_val).strip()
                if aid_str and aid_str.lower() != "null" and int(aid_str) != 0:
                    return None
            tls_val = str(obj.get("tls", "")).lower().strip()
            use_tls = tls_val == "tls"
            if not use_tls and tls_val not in ("", "none"):
                return None
            host = sanitize_token(str(obj.get("add", "")))
            port = int(str(obj.get("port", "0")).strip())
            uuid = sanitize_token(str(obj.get("id", "")))
            if not UUID_HEX_RE.match(uuid.replace("-", "")) or not is_public_host(host) or not (1 <= port <= 65535):
                return None
            net = str(obj.get("net", "tcp")).lower().strip() or "tcp"
            if net in ("ws", "httpupgrade"):
                if not use_tls:
                    return None
                ws_path = sanitize_token(str(obj.get("path", "/") or "/")) or "/"
            elif net == "tcp":
                hdr_type = str(obj.get("type", "none")).lower().strip()
                if hdr_type not in ("", "none"):
                    return None
                ws_path = ""
            else:
                return None
            sni = sanitize_token(str(obj.get("sni", "") or obj.get("host", "") or host)) if use_tls else ""
            ws_host = sanitize_token(str(obj.get("host", "") or sni or host))
            if use_tls and (not sni or IPV4_RE.match(sni)):
                return None
            p_name = "VMESS-TLS" if use_tls else "VMESS-AEAD"
            return {
                "proto": p_name, "j_proto": p_name, "host": host, "port": port,
                "auth": uuid, "outer_tls": use_tls, "transport": net,
                "sni": sni, "ws_host": ws_host, "ws_path": (ws_path or "/") if net in ("ws", "httpupgrade") else "", "uri": line,
                "direct": (net == "tcp"),
            }
    except Exception:
        return None
    return None


def load_json_safe(path: str, default):
    if not os.path.isfile(path):
        return default
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return default


def _load_admin_network_obj() -> dict:
    for fname, key in (("network.json", "net_b64"), ("update.json", "ext_b64")):
        if not os.path.isfile(fname):
            continue
        try:
            man = load_json_safe(fname, {})
            b64s = str(man.get(key, "")).strip()
            if not b64s:
                continue
            dec = b64_decode_flex(b64s)
            if not dec:
                continue
            obj = json.loads(dec)
            if isinstance(obj, dict) and (obj.get("routing") or obj.get("feeds")):
                return obj
        except Exception:
            continue
    return {}


def load_admin_feeds_from_update_json() -> list:
    out = []
    try:
        ext = _load_admin_network_obj()
        feeds = ext.get("feeds", [])
        if isinstance(feeds, list):
            for idx, u in enumerate(feeds):
                us = str(u).strip()
                if us.startswith("https://") and "vip_clean.txt" not in us and "vip_clean.enc" not in us:
                    out.append(("GLOBAL", f"AdminFeed-{idx + 1}", us, 180))
    except Exception:
        pass
    return out


def load_admin_routed_countries_from_update_json() -> set:
    out = set()
    try:
        ext = _load_admin_network_obj()
        rt = ext.get("routing", {})
        if isinstance(rt, dict):
            for key in ("domain_routes", "app_routes"):
                mp = rt.get(key, {})
                if isinstance(mp, dict):
                    for raw_rule in mp.values():
                        cc = str(raw_rule or "").strip().upper().lstrip("!").strip()
                        if len(cc) == 2 and cc.isalpha() and cc != "AI" and cc not in BLOCKED_COUNTRIES:
                            out.add(cc)
            for pcc in (rt.get("ui_pinned_cc") or []):
                cc = str(pcc or "").strip().upper()
                if len(cc) == 2 and cc.isalpha() and cc not in BLOCKED_COUNTRIES:
                    out.add(cc)
    except Exception:
        pass
    return out


def _is_cdn_ip_v7(ip_str: str) -> bool:
    if not ip_str:
        return False
    try:
        addr = ipaddress.ip_address(ip_str)
        return any(addr in net for net in GHOST_CDN_NETS)
    except ValueError:
        return False


def _extract_uri_id_v7(uri: str):
    uri = (uri or "").strip()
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
            return ("vmess", h, p, auth)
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
            return ("ss", h.strip("[]").lower(), int(p), pwd)
        u = urllib.parse.urlsplit(uri)
        h = (u.hostname or "").strip().lower()
        p = int(u.port or 0)
        auth = urllib.parse.unquote(u.username or "").strip().lower()
        return (scheme, h, p, auth)
    except Exception:
        return None


def _decrypt_v1_ghost_pool(raw_text: str) -> str:
    s = (raw_text or "").lstrip("\ufeff").strip()
    if not s:
        return ""
    if s.startswith("S1:"):
        c2 = s.find(":", 3)
        if c2 <= 3:
            return ""
        s = s[c2 + 1:].strip()
    if not s.startswith("V1:"):
        return s
    parts = s.split(":", 2)
    if len(parts) != 3:
        return ""
    import base64 as _b64, hashlib as _hl
    pub_b64 = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEqYswGYsF0bZHJSnUXCbqfJFNOrzOeeU7CzwZhuPdAauuvVLlXGpg1lXgc3ApkjsWjoIuVsAxXBaIlIZxBhXBGQ=="
    cert_sha = "0bc74d4ca06ae6c0fe94d5f183e343dde52b132e27dfe0f9b8eaeb3e5102b6da"
    key = _hl.sha256(f"MW_VIP_AES256_V1|{pub_b64}|{cert_sha}".encode("ascii")).digest()
    p_iv = parts[1].strip()
    p_ct = parts[2].strip()
    iv = _b64.urlsafe_b64decode(p_iv + "=" * (-len(p_iv) % 4))
    ct = _b64.urlsafe_b64decode(p_ct + "=" * (-len(p_ct) % 4))
    if len(iv) != 12 or len(ct) < 17:
        return ""

    _AESGCM = None
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM as _AESGCM
    except Exception:
        _AESGCM = None

    if _AESGCM is not None:
        pt = _AESGCM(key).decrypt(iv, ct, b"MW_VIP_ENC_V1")
        return pt.decode("utf-8", errors="ignore").lstrip("\ufeff").strip()

    import subprocess as _sp, tempfile as _tf
    j_src = (
        'import java.nio.charset.StandardCharsets;\n'
        'import java.nio.file.*;\n'
        'import java.util.Base64;\n'
        'import javax.crypto.Cipher;\n'
        'import javax.crypto.spec.*;\n'
        'public class MwDecV1 {\n'
        '  public static void main(String[] a) throws Exception {\n'
        '    byte[] k = Base64.getDecoder().decode(a[0]);\n'
        '    byte[] iv = Base64.getDecoder().decode(a[1]);\n'
        '    byte[] ct = Files.readAllBytes(Paths.get(a[2]));\n'
        '    Cipher c = Cipher.getInstance("AES/GCM/NoPadding");\n'
        '    c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(k, "AES"), new GCMParameterSpec(128, iv));\n'
        '    c.updateAAD("MW_VIP_ENC_V1".getBytes(StandardCharsets.US_ASCII));\n'
        '    System.out.write(c.doFinal(ct));\n'
        '    System.out.flush();\n'
        '  }\n'
        '}\n'
    )
    with _tf.TemporaryDirectory(prefix="mw_decv1_") as td:
        jf = os.path.join(td, "MwDecV1.java")
        ctf = os.path.join(td, "ct.bin")
        with open(jf, "w", encoding="ascii") as fh:
            fh.write(j_src)
        with open(ctf, "wb") as cfh:
            cfh.write(ct)
        _sp.run(["javac", jf], check=True, stdout=_sp.DEVNULL, stderr=_sp.DEVNULL, timeout=20)
        pt = _sp.check_output(
            [
                "java", "-cp", td, "MwDecV1",
                _b64.b64encode(key).decode("ascii"),
                _b64.b64encode(iv).decode("ascii"),
                ctf,
            ],
            timeout=20,
        )
        return pt.decode("utf-8", errors="ignore").lstrip("\ufeff").strip()


def load_ghost_route_exclusions(prefer_remote: bool = False) -> dict:
    """Bidirectional Zero-Overlap Link: loads & decrypts live route-pool/route_pool.enc so main feeds NEVER overlap."""
    import time as _time
    ex = {"uris": set(), "exact": set(), "direct_hosts": set(), "direct_ips": set(), "all_hosts": set(), "pool_count": 0}
    pool_obj = None
    last_err = ""

    # 1) Local fresh encrypted cache (skipped when prefer_remote=True for pre-publish live verification)
    if (not prefer_remote) and os.path.isfile("prev_route_pool.enc"):
        try:
            with open("prev_route_pool.enc", "r", encoding="utf-8", errors="ignore") as lf:
                dec_loc = _decrypt_v1_ghost_pool(lf.read(2_000_000))
            obj_loc = json.loads(dec_loc) if dec_loc.startswith("{") else None
            if isinstance(obj_loc, dict) and "countries" in obj_loc:
                pool_obj = obj_loc
        except Exception as ex_loc:
            last_err = str(ex_loc)

    # 2) Live remote encrypted route_pool.enc (GitHub raw -> CF Mirror -> jsDelivr)
    if not isinstance(pool_obj, dict):
        repo = os.environ.get("GITHUB_REPOSITORY", "").strip() or "ali259516-sys/mw-vpn-updates"
        bust = int(_time.time() // 30)
        for u in (
            f"https://raw.githubusercontent.com/{repo}/route-pool/route_pool.enc?t={bust}",
            f"https://mw-ctrl-mirror.ali259516.workers.dev/route_pool.enc?t={bust}",
            f"https://cdn.jsdelivr.net/gh/{repo}@route-pool/route_pool.enc",
            f"https://raw.githubusercontent.com/{repo}/route-pool/route_pool.json?t={bust}",
        ):
            try:
                req = urllib.request.Request(u, headers={"User-Agent": "MW-CloudHunter/7.3"})
                with urllib.request.urlopen(req, timeout=14) as r:
                    raw_rem = r.read(2_000_000).decode("utf-8", errors="ignore")
                dec_rem = _decrypt_v1_ghost_pool(raw_rem)
                obj_rem = json.loads(dec_rem) if dec_rem.startswith("{") else None
                if isinstance(obj_rem, dict) and "countries" in obj_rem:
                    pool_obj = obj_rem
                    break
            except Exception as ex_rem:
                last_err = str(ex_rem)
                continue

    # 3) Last-resort fallback to local legacy prev_route_pool.json ONLY if all live .enc mirrors failed
    if not isinstance(pool_obj, dict) and os.path.isfile(PREV_GHOST_POOL_FILE):
        try:
            with open(PREV_GHOST_POOL_FILE, "r", encoding="utf-8", errors="ignore") as lf:
                dec_leg = _decrypt_v1_ghost_pool(lf.read(2_000_000))
            obj_leg = json.loads(dec_leg) if dec_leg.startswith("{") else None
            if isinstance(obj_leg, dict) and "countries" in obj_leg:
                pool_obj = obj_leg
        except Exception as ex_leg:
            last_err = str(ex_leg)

    if not isinstance(pool_obj, dict) and last_err:
        print(f"[WARN] load_ghost_route_exclusions: could not load route_pool.enc ({last_err})")
    if not isinstance(pool_obj, dict):
        return ex
    countries = pool_obj.get("countries") or {}
    if not isinstance(countries, dict):
        return ex
    hosts_to_res = set()
    for arr in countries.values():
        if not isinstance(arr, list):
            continue
        for item in arr:
            if not isinstance(item, dict):
                continue
            ex["pool_count"] += 1
            exit_ip = str(item.get("ip", "")).strip()
            if exit_ip and not _is_cdn_ip_v7(exit_ip):
                ex["direct_ips"].add(exit_ip)
            uri = str(item.get("uri", "")).strip()
            if "://" not in uri:
                continue
            ex["uris"].add(uri.split("#", 1)[0].strip())
            ident = _extract_uri_id_v7(uri)
            if ident:
                ex["exact"].add(ident)
                if ident[1]:
                    hosts_to_res.add(ident[1])
                    ex["all_hosts"].add(ident[1].strip().lower().rstrip("."))

    def _res_ip(h):
        try:
            socket.inet_aton(h)
            return h, h
        except OSError:
            pass
        try:
            return h, socket.gethostbyname(h)
        except Exception:
            return h, ""

    if hosts_to_res:
        with concurrent.futures.ThreadPoolExecutor(max_workers=24) as pool:
            for h, ip in pool.map(_res_ip, list(hosts_to_res)):
                h_norm = h.strip().lower().rstrip(".")
                if not ip:
                    if h_norm:
                        ex["direct_hosts"].add(h_norm)
                elif not _is_cdn_ip_v7(ip):
                    if h_norm:
                        ex["direct_hosts"].add(h_norm)
                    ex["direct_ips"].add(ip)
    return ex


def is_node_overlapping_ghost(node: dict, ghost_ex: dict) -> bool:
    if not ghost_ex or ghost_ex.get("pool_count", 0) <= 0:
        return False
    uri = str(node.get("uri", "")).strip()
    if uri and uri.split("#", 1)[0].strip() in ghost_ex["uris"]:
        return True
    host = str(node.get("host", "")).strip().lower().rstrip(".")
    if host and (host in ghost_ex["direct_hosts"] or host in ghost_ex.get("all_hosts", ())):
        return True
    exit_ip = str(node.get("exit_ip", "")).strip()
    if exit_ip and exit_ip in ghost_ex["direct_ips"]:
        return True
    ident = _extract_uri_id_v7(uri)
    if ident:
        if ident in ghost_ex["exact"]:
            return True
        if ident[1] in ghost_ex["direct_hosts"]:
            return True
        if ident[1] in ghost_ex["direct_ips"]:
            return True
    return False


def discover_github_feeds(sources_state: dict, now_ts: int) -> int:
    """v7.0 Global Meta-Crawler: crawls 7 live 2026 Meta-Directories + GitHub Live Search."""
    last_disc = int(sources_state.get("last_discovery_ts", 0))
    auto_map = sources_state.setdefault("auto_sources", {})
    if len(auto_map) >= 120 and (now_ts - last_disc) < DISCOVERY_INTERVAL_SEC:
        return 0

    existing_urls = {f[2] for f in SEED_FEEDS} | set(auto_map.keys())
    seed_repos = {
        m.group(1).lower()
        for _, _, u, _ in SEED_FEEDS
        for m in [re.search(r"(?:/gh/|raw\.githubusercontent\.com/)([^/@]+/[^/@]+)(?:@|/)", u)]
        if m
    }
    own_repo = os.environ.get("GITHUB_REPOSITORY", "").lower()
    added = 0

    raw_url_re = re.compile(r"https://(?:raw\.githubusercontent\.com|cdn\.jsdelivr\.net/gh)/[A-Za-z0-9_.\-/@%+]+")
    skip_kw = (
        ".yaml", ".yml", ".json", ".md", ".py", ".sh", ".js", ".ts", ".png", ".jpg", ".svg", ".zip", ".gz",
        "clash", "mihomo", "singbox", "sing-box", "wireguard", "warp", "hysteria", "hy2", "tuic",
        "/ssr", "ssr.txt", "archive", "broken", "dead", "readme", "license", "vip_clean.txt", "route_pool",
    )

    def _to_jsdelivr(u: str) -> str:
        u = u.strip().rstrip(".,;)>\"'`]").replace("/refs/heads/", "/")
        m = re.match(r"^https://raw\.githubusercontent\.com/([^/]+/[^/]+)/([^/]+)/(.+)$", u)
        if m:
            return f"https://cdn.jsdelivr.net/gh/{m.group(1)}@{m.group(2)}/{m.group(3)}"
        return u

    def _register_discovered(raw_u: str, max_per_repo: int = 4) -> bool:
        nonlocal added
        if len(auto_map) >= MAX_AUTO_DISCOVERED_SOURCES:
            return False
        low = raw_u.lower()
        if len(raw_u) < 35 or len(raw_u) > 260 or any(k in low for k in skip_kw):
            return False
        cdn_url = _to_jsdelivr(raw_u)
        if cdn_url in existing_urls:
            return False
        m_repo = re.search(r"/gh/([^/@]+/[^/@]+)@", cdn_url)
        if not m_repo:
            return False
        rk = m_repo.group(1).lower()
        if rk == own_repo or rk in seed_repos:
            return False
        repo_cnt = sum(1 for u in auto_map.keys() if f"/gh/{rk}@" in u.lower())
        if repo_cnt >= max_per_repo:
            return False
        existing_urls.add(cdn_url)
        short_name = f"Meta-{rk.split('/')[-1][:10]}"
        bucket = "NEAR" if re.search(r"/(?:ae|tr|cy|gr|bg|ro|sa|qa|kw|bh|om|jo|eg|ge|am|az|united_arab|saudi|qatar|kuwait|bahrain|oman|egypt|jordan|turkey)\.", cdn_url, re.I) else "GLOBAL"
        auto_map[cdn_url] = {
            "name": short_name,
            "bucket": bucket,
            "added_ts": now_ts,
            "zero_runs": 0,
            "ok_runs": 0,
            "quarantine_until": 0,
        }
        added += 1
        return True

    # 1) Crawl live 2026 Meta-Directories (hundreds of active subscription URLs)
    def _pull_meta(murl):
        try:
            req = urllib.request.Request(murl, headers={"User-Agent": "MW-CloudHunter/7.0"})
            with urllib.request.urlopen(req, timeout=12) as r:
                txt = r.read(1_800_000).decode("utf-8", errors="ignore")
            return raw_url_re.findall(txt)
        except Exception:
            return []

    with concurrent.futures.ThreadPoolExecutor(max_workers=7) as ex:
        for url_list in ex.map(_pull_meta, META_DIRECTORIES_V7):
            for u in url_list:
                if len(auto_map) >= MAX_AUTO_DISCOVERED_SOURCES:
                    break
                _register_discovered(u, max_per_repo=4)

    # 2) GitHub Live API Search (recently pushed repos in last 10 days)
    token = os.environ.get("GITHUB_TOKEN", "").strip()
    if token and len(auto_map) < MAX_AUTO_DISCOVERED_SOURCES:
        headers = {
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "User-Agent": "MW-CloudHunter/7.0",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        cutoff = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=10)).strftime("%Y-%m-%d")
        queries = [
            f"v2ray configs pushed:>={cutoff}",
            f"shadowsocks vless trojan subscription pushed:>={cutoff}",
            f"free v2ray nodes pushed:>={cutoff}",
            f"v2ray-configs countries pushed:>={cutoff}",
            f"proxypool v2ray sub pushed:>={cutoff}",
        ]
        good_file_re = re.compile(
            r"(?:^|/)(?:all|sub\d*|best|merged|valid|verified|ss|shadowsocks|trojan|vmess|vless|configs?|"
            r"ae|sa|qa|kw|bh|om|jo|eg|tr|cy|ge|am|az|gr|bg|ro|de|it|fr|nl|gb|us|ca|sg|jp|au|nz|"
            r"br|mx|cl|ar|co|pe|pa|in|kr|my|th|vn|ph|id|tw|kz|za|ma|ke|ng)\.(?:txt|sub)$",
            re.IGNORECASE,
        )
        for q in queries:
            if len(auto_map) >= MAX_AUTO_DISCOVERED_SOURCES:
                break
            try:
                url = f"https://api.github.com/search/repositories?q={urllib.parse.quote(q)}&sort=updated&order=desc&per_page=12"
                with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=14) as r:
                    data = json.loads(r.read().decode("utf-8", errors="ignore"))
                for repo in data.get("items", []):
                    if len(auto_map) >= MAX_AUTO_DISCOVERED_SOURCES:
                        break
                    full_name = str(repo.get("full_name", "")).strip()
                    if not full_name or full_name.lower() == own_repo or full_name.lower() in seed_repos:
                        continue
                    if repo.get("archived") or repo.get("disabled"):
                        continue
                    branch = str(repo.get("default_branch", "main")).strip() or "main"
                    try:
                        t_url = f"https://api.github.com/repos/{full_name}/git/trees/{branch}?recursive=1"
                        with urllib.request.urlopen(urllib.request.Request(t_url, headers=headers), timeout=12) as tr:
                            tdata = json.loads(tr.read().decode("utf-8", errors="ignore"))
                        picked = 0
                        for item in tdata.get("tree", []):
                            if picked >= 3 or len(auto_map) >= MAX_AUTO_DISCOVERED_SOURCES:
                                break
                            if item.get("type") != "blob":
                                continue
                            fpath = str(item.get("path", ""))
                            fsize = int(item.get("size", 0))
                            if fsize < 1500 or fsize > 1_800_000 or not good_file_re.search(fpath):
                                continue
                            cdn_u = f"https://cdn.jsdelivr.net/gh/{full_name}@{branch}/{urllib.parse.quote(fpath, safe='/')}"
                            if _register_discovered(cdn_u, max_per_repo=4):
                                picked += 1
                    except Exception:
                        continue
            except Exception:
                continue

    sources_state["last_discovery_ts"] = now_ts
    return added

def discover_country_hub_feeds(sources_state: dict, now_ts: int) -> int:
    """v8.0 Autonomous Per-Country Super-Hub Crawler: enumerates 80-130+ live countries via GitHub Trees API."""
    hub_map = sources_state.setdefault("country_hub_feeds", {})
    last_hub_ts = int(sources_state.get("last_country_hub_ts", 0) or 0)
    if len(hub_map) >= 120 and (now_ts - last_hub_ts) < COUNTRY_HUB_DISCOVERY_INTERVAL_SEC:
        return 0

    token = os.environ.get("GITHUB_TOKEN", "").strip()
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "MW-CloudHunter/8.0",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"

    own_repo = os.environ.get("GITHUB_REPOSITORY", "").lower()
    repos_to_scan = list(COUNTRY_HUB_REPOS)
    seen_repos = {r[0].lower() for r in repos_to_scan}

    # Self-evolving 5-year guard: discover newly active per-country repos via GitHub Search
    if token:
        cutoff = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=10)).strftime("%Y-%m-%d")
        for q in (
            f'"Splitted-By-Country" v2ray pushed:>={cutoff}',
            f'"Countries" v2ray configs pushed:>={cutoff}',
        ):
            try:
                s_url = f"https://api.github.com/search/repositories?q={urllib.parse.quote(q)}&sort=updated&order=desc&per_page=8"
                with urllib.request.urlopen(urllib.request.Request(s_url, headers=headers), timeout=12) as r:
                    sdata = json.loads(r.read().decode("utf-8", errors="ignore"))
                for repo in sdata.get("items", []):
                    fn = str(repo.get("full_name", "")).strip()
                    if not fn or fn.lower() == own_repo or fn.lower() in seen_repos:
                        continue
                    if repo.get("archived") or repo.get("disabled"):
                        continue
                    br = str(repo.get("default_branch", "main")).strip() or "main"
                    seen_repos.add(fn.lower())
                    repos_to_scan.append((fn, br, ("countries/", "splitted-by-country/", "output/country/", "country/")))
                    if len(repos_to_scan) >= 14:
                        break
            except Exception:
                continue

    per_cc_cnt = {}
    for u, m in hub_map.items():
        cc0 = str((m or {}).get("cc", "")).upper()
        if cc0:
            per_cc_cnt[cc0] = per_cc_cnt.get(cc0, 0) + 1

    added = 0
    bad_kw = ("clash", "mihomo", "singbox", "sing-box", "wireguard", "warp", "hysteria", "hy2", "tuic", ".yaml", ".yml", ".json", ".md", "index")

    def _add_hub_url(raw_url: str, cc: str, label: str):
        nonlocal added
        if len(hub_map) >= MAX_COUNTRY_HUB_FEEDS:
            return
        if raw_url in hub_map or cc not in VALID_ISO2_SET:
            return
        cc_cap = 18 if cc in ARAB_COUNTRIES else (4 if cc in MEGA_COUNTRIES else 12)
        if per_cc_cnt.get(cc, 0) >= cc_cap:
            return
        bucket = "NEAR" if cc in NEAR_LOW_PING_COUNTRIES else ("EU" if cc in MEGA_COUNTRIES else "RARE")
        hub_map[raw_url] = {
            "name": f"{label[:10]}-{cc}",
            "cc": cc,
            "bucket": bucket,
            "zero_runs": 0,
            "ok_runs": 0,
            "quarantine_until": 0,
        }
        per_cc_cnt[cc] = per_cc_cnt.get(cc, 0) + 1
        added += 1

    for full_name, branch, prefixes in repos_to_scan:
        if len(hub_map) >= MAX_COUNTRY_HUB_FEEDS:
            break
        tdata = None
        used_branch = branch
        for try_br in (branch, "master" if branch != "master" else "main"):
            try:
                t_url = f"https://api.github.com/repos/{full_name}/git/trees/{try_br}?recursive=1"
                with urllib.request.urlopen(urllib.request.Request(t_url, headers=headers), timeout=14) as tr:
                    tdata = json.loads(tr.read().decode("utf-8", errors="ignore"))
                used_branch = try_br
                break
            except Exception:
                continue
        if not isinstance(tdata, dict):
            continue
        short_repo = full_name.split("/")[-1]
        cand_entries = []
        for item in tdata.get("tree", []):
            if item.get("type") != "blob":
                continue
            fpath = str(item.get("path", ""))
            fl = fpath.lower()
            if not any(p in fl for p in prefixes):
                continue
            if any(bk in fl for bk in bad_kw):
                continue
            if "itsyebekhe/psg" in full_name.lower() and "/base64/" in fl:
                continue
            fname_only = fl.rsplit("/", 1)[-1]
            if not (fl.endswith((".txt", ".sub")) or ("." not in fname_only and 2 <= len(fname_only) <= 24)):
                continue
            fsize = int(item.get("size", 0) or 0)
            if fsize < 45 or fsize > 1_800_000:
                continue
            cc = infer_cc_from_path(fpath)
            if not cc:
                continue
            raw_u = f"https://raw.githubusercontent.com/{full_name}/{used_branch}/{urllib.parse.quote(fpath, safe='/')}"
            cand_entries.append((cc in MEGA_COUNTRIES, cc, raw_u))
        cand_entries.sort(key=lambda x: (x[1] not in ARAB_COUNTRIES, x[0], x[1]))
        for _, cc, raw_u in cand_entries:
            _add_hub_url(raw_u, cc, short_repo)

    # Direct fallback for 0xRadikal Countries/index.json (no GitHub API token required)
    if len(hub_map) < 80:
        try:
            idx_url = "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/Countries/index.json"
            with urllib.request.urlopen(urllib.request.Request(idx_url, headers={"User-Agent": "MW-CloudHunter/8.0"}), timeout=12) as r:
                idx_obj = json.loads(r.read().decode("utf-8", errors="ignore"))
            items = idx_obj if isinstance(idx_obj, list) else (idx_obj.get("countries") or idx_obj.values() if isinstance(idx_obj, dict) else [])
            for ent in items:
                fpath = ""
                if isinstance(ent, str):
                    fpath = ent
                elif isinstance(ent, dict):
                    fpath = str(ent.get("file") or ent.get("path") or ent.get("code") or "")
                if not fpath:
                    continue
                if not fpath.lower().endswith(".txt"):
                    fpath = f"{fpath}.txt"
                if not fpath.lower().startswith("countries/"):
                    fpath = f"Countries/{fpath}"
                cc = infer_cc_from_path(fpath)
                if cc:
                    _add_hub_url(f"https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/{fpath}", cc, "Radikal")
        except Exception:
            pass

    sources_state["last_country_hub_ts"] = now_ts
    return added



def _alt_github_url(url: str) -> str:
    m = re.match(r"^https://cdn\.jsdelivr\.net/gh/([^/@]+/[^/@]+)@([^/]+)/(.+)$", url)
    if m:
        return f"https://raw.githubusercontent.com/{m.group(1)}/{m.group(2)}/{m.group(3)}"
    m2 = re.match(r"^https://raw\.githubusercontent\.com/([^/]+/[^/]+)/(?:refs/heads/)?([^/]+)/(.+)$", url)
    if m2:
        return f"https://cdn.jsdelivr.net/gh/{m2.group(1)}@{m2.group(2)}/{m2.group(3)}"
    return ""


_FAST_ARAB_NAME_RE = re.compile(
    r"(?:egypt|cairo|saudi|riyadh|dubai|emirates|qatar|doha|kuwait|bahrain|oman|muscat|jordan|amman|lebanon|beirut|morocco|tunisia|algeria|palestine)",
    re.I,
)
_FAST_ARAB_ISO_RE = re.compile(
    r"(?<![A-Za-z0-9])(AE|SA|QA|KW|BH|OM|JO|EG|LB|MA|TN|DZ|PS)(?![A-Za-z0-9])"
)
_FAST_RARE_NAME_RE = re.compile(
    r"(?:turkey|istanbul|cyprus|greece|bulgaria|romania|georgia|armenia|azerbaijan|"
    r"brazil|mexico|chile|argentina|colombia|peru|panama|ecuador|uruguay|costa|"
    r"australia|sydney|zealand|taiwan|malaysia|thailand|vietnam|philippines|indonesia|india|korea|kazakhstan|uzbekistan|pakistan|bangladesh|"
    r"africa|nigeria|kenya|ghana|mauritius|finland|norway|ireland|czech|poland|austria|switzerland|spain|portugal|hungary|ukraine|moldova|serbia|croatia|slovakia|slovenia|estonia|latvia|lithuania|denmark|belgium|iceland|luxembourg|sweden|italy)",
    re.I,
)


def _scan_tag_tier(ln: str):
    """Returns (tier, key): tier 0=Arab, 1=Rare non-mega, 2=Mega/Other."""
    h_idx = ln.rfind("#")
    if h_idx < 0 or h_idx + 1 >= len(ln):
        return 2, ""
    tag = urllib.parse.unquote(ln[h_idx + 1:])
    for i in range(len(tag) - 1):
        c1, c2 = ord(tag[i]), ord(tag[i + 1])
        if 0x1F1E6 <= c1 <= 0x1F1FF and 0x1F1E6 <= c2 <= 0x1F1FF:
            cc = chr(65 + c1 - 0x1F1E6) + chr(65 + c2 - 0x1F1E6)
            if cc in ARAB_COUNTRIES:
                return 0, cc
            if cc in VALID_ISO2_SET and cc not in MEGA_COUNTRIES:
                return 1, cc
            return 2, cc
    m_ai = _FAST_ARAB_ISO_RE.search(tag)
    if m_ai:
        return 0, m_ai.group(1)
    m_an = _FAST_ARAB_NAME_RE.search(tag)
    if m_an:
        return 0, m_an.group(0).lower()
    m_r = _FAST_RARE_NAME_RE.search(tag)
    if m_r:
        return 1, m_r.group(0).lower()
    return 2, ""


def fetch_feed(feed_tuple):
    if len(feed_tuple) >= 5:
        bucket, name, url, limit, feed_cc = feed_tuple[:5]
    else:
        bucket, name, url, limit = feed_tuple[:4]
        feed_cc = "" if str(name).startswith(("Meta-", "Auto-")) else (infer_cc_from_path(name) or infer_cc_from_path(url))
    try_urls = [url]
    alt = _alt_github_url(url)
    if alt and alt != url:
        if "raw.githubusercontent.com" in alt:
            try_urls = [alt, url]
        else:
            try_urls.append(alt)

    for u_try in try_urls:
        out = []
        try:
            req = urllib.request.Request(
                u_try,
                headers={
                    "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) MaintenanceWorldVPN-Hunter/8.2",
                    "Accept-Encoding": "identity",
                },
            )
            with urllib.request.urlopen(req, timeout=9) as resp:
                raw = resp.read(2 * 1024 * 1024).decode("utf-8", errors="ignore").strip()
            if "://" not in raw:
                raw = b64_decode_flex(raw)
            if not raw or "://" not in raw:
                continue

            all_lines = [ln for ln in raw.splitlines() if "://" in ln]
            if not all_lines:
                continue

            # For big aggregator files (> 2*limit lines), scan ENTIRE file in RAM:
            # 1) Balanced Arab-tagged lines first (<=25 per Arab CC so AE never starves EG/SA/JO/MA),
            # 2) Balanced non-mega Rare countries (<=18 per CC), 3) Evenly sampled rest
            if (not feed_cc) and len(all_lines) > limit * 2:
                scan_lines = all_lines[:25000]
                arab_lines = []
                rare_lines = []
                other_lines = []
                for ln in scan_lines:
                    tier, tkey = _scan_tag_tier(ln)
                    if tier == 0:
                        arab_lines.append((ln, tkey))
                    elif tier == 1:
                        rare_lines.append((ln, tkey))
                    else:
                        other_lines.append(ln)

                arab_added = 0
                arab_key_cnt = {}
                for ln, tkey in arab_lines:
                    if arab_added >= 150:
                        break
                    if arab_key_cnt.get(tkey, 0) >= 25:
                        continue
                    parsed = parse_compatible_node(ln)
                    if parsed:
                        hcc = extract_hint_cc(ln, feed_cc, name)
                        parsed["src"] = name
                        parsed["is_prev"] = False
                        parsed["hint_cc"] = hcc
                        parsed["hint_bucket"] = classify_hint_bucket(ln, bucket, name, hcc)
                        out.append(parsed)
                        arab_added += 1
                        arab_key_cnt[tkey] = arab_key_cnt.get(tkey, 0) + 1

                rare_cap = max(limit, 360)
                per_key_cnt = {}
                for ln, tkey in rare_lines:
                    if len(out) >= rare_cap:
                        break
                    if per_key_cnt.get(tkey, 0) >= 18:
                        continue
                    parsed = parse_compatible_node(ln)
                    if parsed:
                        hcc = extract_hint_cc(ln, feed_cc, name)
                        parsed["src"] = name
                        parsed["is_prev"] = False
                        parsed["hint_cc"] = hcc
                        parsed["hint_bucket"] = classify_hint_bucket(ln, bucket, name, hcc)
                        out.append(parsed)
                        per_key_cnt[tkey] = per_key_cnt.get(tkey, 0) + 1

                rem_budget = max(40, limit - min(len(out), limit // 2))
                if other_lines and rem_budget > 0:
                    step = max(1, len(other_lines) // (rem_budget * 2))
                    added_other = 0
                    for ln in other_lines[::step]:
                        if added_other >= rem_budget:
                            break
                        parsed = parse_compatible_node(ln)
                        if parsed:
                            hcc = extract_hint_cc(ln, feed_cc, name)
                            parsed["src"] = name
                            parsed["is_prev"] = False
                            parsed["hint_cc"] = hcc
                            parsed["hint_bucket"] = classify_hint_bucket(ln, bucket, name, hcc)
                            out.append(parsed)
                            added_other += 1
            else:
                if len(all_lines) > limit:
                    # Tri-Zone Interleaved Sampling: Head (ping-sorted repos) + Tail reversed (append repos) + Middle
                    third = max(20, limit // 2)
                    head_part = all_lines[:third * 2]
                    tail_part = list(reversed(all_lines[-third * 2:]))
                    mid_slice = all_lines[third:-third] if len(all_lines) > third * 2 else []
                    mid_step = max(1, len(mid_slice) // max(1, third)) if mid_slice else 1
                    mid_part = mid_slice[::mid_step] if mid_slice else []
                    pick_pool = []
                    seen_ln = set()
                    max_z = max(len(head_part), len(tail_part), len(mid_part))
                    for _zi in range(max_z):
                        for _zarr in (head_part, tail_part, mid_part):
                            if _zi < len(_zarr):
                                _cand = _zarr[_zi]
                                if _cand not in seen_ln:
                                    seen_ln.add(_cand)
                                    pick_pool.append(_cand)
                else:
                    pick_pool = all_lines
                for ln in pick_pool:
                    if len(out) >= limit:
                        break
                    parsed = parse_compatible_node(ln)
                    if parsed:
                        hcc = extract_hint_cc(ln, feed_cc, name)
                        parsed["src"] = name
                        parsed["is_prev"] = False
                        parsed["hint_cc"] = hcc
                        parsed["hint_bucket"] = classify_hint_bucket(ln, bucket, name, hcc)
                        out.append(parsed)
            if out:
                return bucket, name, url, out
        except urllib.error.HTTPError as he:
            if he.code == 404 and "raw.githubusercontent.com" in u_try:
                break
            continue
        except Exception:
            continue
    return bucket, name, url, []


def load_previous_candidates(prev_registry: dict, seen_keys: set) -> list:
    prev_nodes = []
    # 1) Prioritize high-reputation nodes from registry.json (including golden nodes in 1-run grace)
    reg_entries = list(prev_registry.values()) if isinstance(prev_registry, dict) else []
    reg_entries.sort(
        key=lambda e: (
            int(e.get("fails", 0)),
            -int(e.get("streak", 0)),
            -int(e.get("kbps", 0)),
            int(e.get("rtt", 999)),
        )
    )
    for ent in reg_entries:
        if len(prev_nodes) >= MAX_PREV_CANDIDATES:
            break
        uri = str(ent.get("uri", "")).strip()
        parsed = parse_compatible_node(uri)
        if not parsed:
            continue
        fp = node_fingerprint(parsed)
        if fp not in seen_keys:
            seen_keys.add(fp)
            parsed["src"] = "REGISTRY"
            parsed["is_prev"] = True
            parsed["prev_streak"] = int(ent.get("streak", 1))
            cc_hint = str(ent.get("cc", "")).upper()
            parsed["hint_cc"] = cc_hint if cc_hint in VALID_ISO2_SET else extract_hint_cc(uri)
            if cc_hint in NEAR_LOW_PING_COUNTRIES:
                parsed["hint_bucket"] = "NEAR"
            elif cc_hint and len(cc_hint) == 2 and cc_hint not in MEGA_COUNTRIES and cc_hint not in BLOCKED_COUNTRIES:
                parsed["hint_bucket"] = "RARE"
            elif cc_hint in EU_LOW_PING_COUNTRIES:
                parsed["hint_bucket"] = "EU"
            else:
                parsed["hint_bucket"] = classify_hint_bucket(uri, "GLOBAL")
            prev_nodes.append(parsed)

    # 2) Fallback / supplement from prev_vip_clean.txt
    if os.path.isfile(PREV_FEED_FILE) and len(prev_nodes) < MAX_PREV_CANDIDATES:
        try:
            with open(PREV_FEED_FILE, "r", encoding="utf-8", errors="ignore") as f:
                for ln in f:
                    if len(prev_nodes) >= MAX_PREV_CANDIDATES:
                        break
                    parsed = parse_compatible_node(ln)
                    if not parsed:
                        continue
                    fp = node_fingerprint(parsed)
                    if fp not in seen_keys:
                        seen_keys.add(fp)
                        parsed["src"] = "PREV-FEED"
                        parsed["is_prev"] = True
                        parsed["prev_streak"] = 1
                        parsed["hint_cc"] = extract_hint_cc(ln)
                        parsed["hint_bucket"] = classify_hint_bucket(ln, "GLOBAL", "", parsed["hint_cc"])
                        prev_nodes.append(parsed)
        except Exception:
            pass
    return prev_nodes


def verify_candidates_java_real_exit(candidates, routed_ccs=None):
    javac = shutil.which("javac")
    java = shutil.which("java")
    if not javac or not java:
        return None
    tmp_dir = tempfile.mkdtemp(prefix="mw_hunter_v6_")
    try:
        src_p = os.path.join(tmp_dir, "RealExitVerifier.java")
        with open(src_p, "w", encoding="utf-8") as f:
            f.write(JAVA_VERIFIER_SRC)
        subprocess.check_call([javac, "-Xlint:-options", "-encoding", "UTF-8", src_p], cwd=tmp_dir)

        tsv_lines = []
        for idx, n in enumerate(candidates):
            row = "\t".join([
                str(idx), n["j_proto"], n["host"], str(n["port"]), n["auth"],
                n["sni"], n["ws_host"], n["ws_path"], n["transport"],
                n.get("hint_bucket", "GLOBAL"), n.get("hint_cc", "ZZ")
            ])
            tsv_lines.append(row)
        stdin_data = ("\n".join(tsv_lines) + "\n").encode("utf-8")

        env_java = dict(os.environ)
        if routed_ccs:
            env_java["MW_ROUTED_CC"] = ",".join(sorted(routed_ccs))
        try:
            proc = subprocess.run(
                [java, "-Xmx512m", "-cp", tmp_dir, "RealExitVerifier"],
                input=stdin_data,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=env_java,
                timeout=560,
            )
            out_bytes = proc.stdout or b""
        except subprocess.TimeoutExpired as te:
            out_bytes = te.stdout or b""
        results = {}
        for line in out_bytes.decode("utf-8", errors="ignore").splitlines():
            parts = line.split("\t")
            if len(parts) >= 4 and parts[0] == "OK":
                try:
                    idx = int(parts[1])
                    cc = parts[2].strip().upper()
                    rtt = int(parts[3])
                    ai_ok = (len(parts) >= 5 and parts[4].strip() == "1")
                    cf_ok = (len(parts) >= 6 and parts[5].strip() == "1")
                    kbps = int(parts[6]) if len(parts) >= 7 else 0
                    exit_ip = parts[7].strip() if len(parts) >= 8 else ""
                    if len(cc) == 2 and rtt > 0:
                        results[idx] = (cc, rtt, ai_ok, cf_ok, kbps, exit_ip)
                except Exception:
                    pass
        return results
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


def verify_node_python_fallback(node: dict):
    host, port = node["host"], node["port"]
    raw_sock = sock = None
    try:
        t0 = time.monotonic()
        raw_sock = socket.create_connection((host, port), timeout=2.5)
        rtt_ms = max(1, int((time.monotonic() - t0) * 1000))
        raw_sock.settimeout(3.2)
        if node["outer_tls"]:
            ctx = ssl.create_default_context()
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            sock = ctx.wrap_socket(raw_sock, server_hostname=node["sni"])
            sock.settimeout(3.2)
            if node["transport"] in ("ws", "httpupgrade"):
                path = node["ws_path"] if node["ws_path"].startswith("/") else ("/" + node["ws_path"])
                ws_host = node["ws_host"] or node["sni"] or host
                if node["transport"] == "ws":
                    ws_key = base64.b64encode(os.urandom(16)).decode("ascii")
                    req = (
                        f"GET {path} HTTP/1.1\r\nHost: {ws_host}\r\nUpgrade: websocket\r\n"
                        f"Connection: Upgrade\r\nSec-WebSocket-Key: {ws_key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
                    )
                else:
                    req = f"GET {path} HTTP/1.1\r\nHost: {ws_host}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n"
                sock.sendall(req.encode("ascii", errors="ignore"))
                head = sock.recv(1024).decode("ascii", errors="ignore")
                if not head.split("\r\n", 1)[0].upper().startswith("HTTP/1.1 101"):
                    return None
        node["rtt"] = rtt_ms
        node["real_cc"] = "UN"
        node["ai_ok"] = False
        node["cf_ok"] = False
        node["kbps"] = 0
        return node
    except Exception:
        return None
    finally:
        for s in (sock, raw_sock):
            if s is not None:
                try: s.close()
                except Exception: pass


def rewrite_clean_uri_tag(uri: str, real_cc: str, rtt_ms: int, ai_ok: bool, cf_ok: bool = False) -> str:
    if not real_cc or len(real_cc) != 2 or real_cc == "UN":
        return uri
    base = uri.rsplit("#", 1)[0] if "#" in uri else uri
    suffix = ("|AI" if ai_ok else "") + ("|CF" if cf_ok else "")
    return f"{base}#MW-{real_cc}-{rtt_ms}ms{suffix}"


def run_self_test() -> int:
    javac = shutil.which("javac")
    java = shutil.which("java")
    if not javac or not java:
        print("[ERROR] javac/java غير متوفر!")
        return 1
    assert subnet24_key("151.241.19.29") == "151.241.19"
    assert rewrite_clean_uri_tag("ss://abc@1.2.3.4:443#old", "AE", 88, True, True).endswith("#MW-AE-88ms|AI|CF")
    sample = parse_compatible_node("ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ=@1.1.1.1:443#AE")
    assert sample is not None and sample["j_proto"] == "SS-AES256"
    r_sample = parse_compatible_node("vless://11111111-2222-3333-4444-555555555555@1.1.1.1:443?security=reality&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=a1b2&sni=www.microsoft.com&flow=xtls-rprx-vision#DE")
    assert r_sample is not None and r_sample["j_proto"] == "VLESS-REALITY-VISION"

    tmp_dir = tempfile.mkdtemp(prefix="mw_selftest_v6_")
    try:
        src_p = os.path.join(tmp_dir, "RealExitVerifier.java")
        with open(src_p, "w", encoding="utf-8") as f:
            f.write(JAVA_VERIFIER_SRC)
        subprocess.check_call([javac, "-Xlint:-options", "-encoding", "UTF-8", src_p], cwd=tmp_dir)
        subprocess.run([java, "-cp", tmp_dir, "RealExitVerifier"], input=b"", check=True, timeout=15)
        print("[OK] اجتاز Cloud Hunter v6.6 الفحص الذاتي الأوفلاين (Self-Evolving + Registry + 64KB Speed + CF/AI + World-First) بـ 0 أخطاء!")
        return 0
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


def send_telegram(text: str) -> None:
    tok = os.environ.get("TG_BOT_TOKEN", "").strip()
    cid = os.environ.get("TG_CHAT_ID", "").strip()
    if not tok or not cid:
        return
    try:
        data = urllib.parse.urlencode({"chat_id": cid, "text": text[:3900]}).encode("utf-8")
        req = urllib.request.Request(f"https://api.telegram.org/bot{tok}/sendMessage", data=data, method="POST")
        urllib.request.urlopen(req, timeout=15).read()
    except Exception as e:
        print(f"[TG] Skip: {e}")


def main() -> int:
    if "--self-test" in sys.argv:
        return run_self_test()

    t_start = time.monotonic()
    now_ts = int(time.time())

    prev_registry = load_json_safe(PREV_REGISTRY_FILE, {})
    if not isinstance(prev_registry, dict):
        prev_registry = {}
    sources_state = load_json_safe(PREV_SOURCES_FILE, {"seed_health": {}, "auto_sources": {}, "last_discovery_ts": 0})
    if not isinstance(sources_state, dict):
        sources_state = {"seed_health": {}, "auto_sources": {}, "last_discovery_ts": 0}
    seed_health = sources_state.setdefault("seed_health", {})
    auto_sources = sources_state.setdefault("auto_sources", {})
    _active_seed_urls = {u for _, _, u, _ in SEED_FEEDS}
    for _su in list(seed_health.keys()):
        if _su not in _active_seed_urls:
            del seed_health[_su]
    if not sources_state.get("v77_raw_fallback_reset"):
        for _sm in seed_health.values():
            if isinstance(_sm, dict):
                _sm["quarantine_until"] = 0
                _sm["zero_runs"] = 0
        for _au_u in list(auto_sources.keys()):
            _am = auto_sources[_au_u]
            if isinstance(_am, dict) and int(_am.get("zero_runs", 0) or 0) >= 2:
                del auto_sources[_au_u]
        sources_state["last_discovery_ts"] = 0
        sources_state["v77_raw_fallback_reset"] = True
    _seed_repos = {m.group(1).lower() for _, _, u, _ in SEED_FEEDS for m in [re.search(r"(?:/gh/|raw\.githubusercontent\.com/)([^/@]+/[^/@]+)(?:@|/)", u)] if m}
    _repo_cnt = {}
    for _u in list(auto_sources.keys()):
        _m = re.search(r"/gh/([^/@]+/[^/@]+)@", _u)
        if _m:
            _rk = _m.group(1).lower()
            if _rk in _seed_repos:
                del auto_sources[_u]
                continue
            _repo_cnt[_rk] = _repo_cnt.get(_rk, 0) + 1
            if _repo_cnt[_rk] > 4:
                del auto_sources[_u]

    # 0) Load Isolated Ghost Route Pool Exclusions (Bidirectional Zero-Overlap Link)
    ghost_exclusions = load_ghost_route_exclusions()
    ghost_overlap_excluded = 0

    # 1) Autonomous Country-Hub Tree Crawler + Global Meta-Crawler (v8.0)
    country_hub_feeds = sources_state.setdefault("country_hub_feeds", {})
    if not sources_state.get("v84_high_ceiling_reset"):
        sources_state["last_country_hub_ts"] = 0
        sources_state["v84_high_ceiling_reset"] = True
    if not sources_state.get("v83_tri_zone_reset"):
        for _old_u in [u for u in list(country_hub_feeds.keys()) if "V2RayScrapeByCountry/main/output_configs/" in u]:
            del country_hub_feeds[_old_u]
        sources_state["last_country_hub_ts"] = 0
        sources_state["v83_tri_zone_reset"] = True
    if not sources_state.get("v82_anti_decay_reset"):
        for _m_dict in (country_hub_feeds, seed_health, auto_sources):
            for _sm in _m_dict.values():
                if isinstance(_sm, dict):
                    _sm["quarantine_until"] = 0
                    _sm["zero_runs"] = 0
        sources_state["last_country_hub_ts"] = 0
        sources_state["v82_anti_decay_reset"] = True
    if not sources_state.get("v81_arab_boost_reset"):
        sources_state["last_country_hub_ts"] = 0
        sources_state["v81_arab_boost_reset"] = True
    if not sources_state.get("v80_ultra_global_reset"):
        for _sm in seed_health.values():
            if isinstance(_sm, dict):
                _sm["quarantine_until"] = 0
                _sm["zero_runs"] = 0
        sources_state["last_country_hub_ts"] = 0
        sources_state["v80_ultra_global_reset"] = True

    newly_discovered_hubs = discover_country_hub_feeds(sources_state, now_ts)
    newly_discovered_sources = discover_github_feeds(sources_state, now_ts)

    # 2) Build active feed list (Country Super-Hubs + Admin + Seed + Auto-discovered)
    active_feeds = []
    seen_feed_urls = set()
    seen_norm_urls = set()
    quarantined_count = 0

    def _norm_feed_u(u: str) -> str:
        return re.sub(
            r"^https://raw\.githubusercontent\.com/([^/]+/[^/]+)/(?:refs/heads/)?([^/]+)/",
            r"https://cdn.jsdelivr.net/gh/\1@\2/",
            u,
        ).lower()

    for item in load_admin_feeds_from_update_json():
        nu = _norm_feed_u(item[2])
        if item[2] not in seen_feed_urls and nu not in seen_norm_urls:
            seen_feed_urls.add(item[2])
            seen_norm_urls.add(nu)
            active_feeds.append((item[0], item[1], item[2], item[3], ""))

    # Priority A: Auto-crawled Per-Country Super-Hubs (80-130+ live countries!)
    for url, meta in list(country_hub_feeds.items()):
        nu = _norm_feed_u(url)
        if url in seen_feed_urls or nu in seen_norm_urls:
            continue
        if int((meta or {}).get("quarantine_until", 0) or 0) > now_ts:
            quarantined_count += 1
            continue
        seen_feed_urls.add(url)
        seen_norm_urls.add(nu)
        cc_h = str((meta or {}).get("cc", "")).upper()
        hub_lim = 360 if cc_h in ARAB_COUNTRIES else (140 if cc_h in MEGA_COUNTRIES else 240)
        active_feeds.append(((meta or {}).get("bucket", "RARE"), (meta or {}).get("name", f"Hub-{cc_h}"), url, hub_lim, cc_h))

    # Extra verified high-volume aggregators (scanned end-to-end by Full-File Rare Scanner)
    for _eb, _en, _eu, _el in (
        ("GLOBAL", "BarryFar-All", "https://raw.githubusercontent.com/barry-far/V2ray-Config/main/All_Configs_Sub.txt", 320),
        ("GLOBAL", "MatinGhanbari-All", "https://raw.githubusercontent.com/MatinGhanbari/v2ray-configs/main/subscriptions/base64/all_sub.txt", 320),
    ):
        _enu = _norm_feed_u(_eu)
        if _eu not in seen_feed_urls and _enu not in seen_norm_urls:
            seen_feed_urls.add(_eu)
            seen_norm_urls.add(_enu)
            active_feeds.append((_eb, _en, _eu, _el, ""))

    # Priority B: Curated Seed Feeds
    for bucket, name, url, limit in SEED_FEEDS:
        nu = _norm_feed_u(url)
        if url in seen_feed_urls or nu in seen_norm_urls:
            continue
        sh = seed_health.get(url, {})
        if int(sh.get("quarantine_until", 0)) > now_ts:
            quarantined_count += 1
            continue
        seen_feed_urls.add(url)
        seen_norm_urls.add(nu)
        active_feeds.append((bucket, name, url, limit, infer_cc_from_path(name) or infer_cc_from_path(url)))

    # Priority C: Auto-discovered Global Aggregators
    for url, meta in list(auto_sources.items()):
        nu = _norm_feed_u(url)
        if url in seen_feed_urls or nu in seen_norm_urls:
            continue
        if int(meta.get("quarantine_until", 0)) > now_ts:
            quarantined_count += 1
            continue
        seen_feed_urls.add(url)
        seen_norm_urls.add(nu)
        active_feeds.append((meta.get("bucket", "GLOBAL"), meta.get("name", "AutoFeed"), url, 130, infer_cc_from_path(url)))

    # 3) Load previous high-reputation nodes FIRST
    seen_keys = set()
    prev_cands = load_previous_candidates(prev_registry, seen_keys)

    # 4) Fetch all active feeds in parallel & stratify by exact hint_cc
    feed_stats = []
    cc_source_lists = {}
    fp_source_count = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=48) as ex:
        for bucket, name, url, items in ex.map(fetch_feed, active_feeds):
            per_cc_local = {}
            uniq_tot = 0
            for item in items:
                fp = node_fingerprint(item)
                fp_source_count[fp] = fp_source_count.get(fp, 0) + 1
                if fp not in seen_keys:
                    seen_keys.add(fp)
                    hcc = item.get("hint_cc") or "ZZ"
                    per_cc_local.setdefault(hcc, []).append(item)
                    uniq_tot += 1
            for hcc, arr in per_cc_local.items():
                cc_source_lists.setdefault(hcc, []).append(arr)
            feed_stats.append((name, len(items), uniq_tot))

            if url in country_hub_feeds:
                m = country_hub_feeds[url]
                if len(items) > 0:
                    m["zero_runs"] = 0
                    m["ok_runs"] = int(m.get("ok_runs", 0)) + 1
                    m["quarantine_until"] = 0
                else:
                    m["zero_runs"] = int(m.get("zero_runs", 0)) + 1
                    if m["zero_runs"] >= 12:
                        del country_hub_feeds[url]
                    elif m["zero_runs"] >= 4:
                        m["quarantine_until"] = now_ts + SOURCE_QUARANTINE_SEC
            elif url in auto_sources:
                m = auto_sources[url]
                if len(items) > 0:
                    m["zero_runs"] = 0
                    m["ok_runs"] = int(m.get("ok_runs", 0)) + 1
                    m["quarantine_until"] = 0
                else:
                    m["zero_runs"] = int(m.get("zero_runs", 0)) + 1
                    if m["zero_runs"] >= 5:
                        del auto_sources[url]
                    elif m["zero_runs"] >= 2:
                        m["quarantine_until"] = now_ts + SOURCE_QUARANTINE_SEC
            else:
                sh = seed_health.setdefault(url, {"zero_runs": 0, "ok_runs": 0, "quarantine_until": 0})
                if len(items) > 0:
                    sh["zero_runs"] = 0
                    sh["ok_runs"] = int(sh.get("ok_runs", 0)) + 1
                    sh["quarantine_until"] = 0
                else:
                    sh["zero_runs"] = int(sh.get("zero_runs", 0)) + 1
                    if sh["zero_runs"] >= 5:
                        sh["quarantine_until"] = now_ts + SOURCE_QUARANTINE_SEC

    def round_robin_pick(buckets, limit):
        picked = []
        max_len = max((len(b) for b in buckets), default=0)
        for i in range(max_len):
            for b in buckets:
                if i < len(b):
                    picked.append(b[i])
                    if len(picked) >= limit:
                        return picked
        return picked

    # Balance candidates INSIDE each country across sources, then interleave 1-per-country for Stage 1!
    cc_balanced = {}
    for hcc, src_buckets in cc_source_lists.items():
        cap = 8000 if hcc == "ZZ" else (650 if hcc in ARAB_COUNTRIES else (300 if hcc in MEGA_COUNTRIES else 300))
        cc_balanced[hcc] = round_robin_pick(src_buckets, cap)

    arab_hint_counts = {c: len(cc_balanced[c]) for c in sorted(cc_balanced) if c in ARAB_COUNTRIES}
    ordered_hint_ccs = sorted(
        cc_balanced.keys(),
        key=lambda c: (
            4 if c == "ZZ" else (0 if c in ARAB_COUNTRIES else (1 if c in NEAR_LOW_PING_COUNTRIES else (2 if c not in MEGA_COUNTRIES else 3))),
            c,
        ),
    )
    fresh_budget = max(2000, MAX_STAGE1_RAW - len(prev_cands))
    fresh_cands = round_robin_pick([cc_balanced[c] for c in ordered_hint_ccs], fresh_budget)
    candidates = prev_cands + fresh_cands
    hint_cc_count = len([c for c in ordered_hint_ccs if c != "ZZ"])

    print(
        f"[INFO] Cloud Hunter v8.4 High-Ceiling + Rare-Shield verifying {len(candidates)} candidates "
        f"(Prev={len(prev_cands)}, Fresh={len(fresh_cands)}, HintCCs={hint_cc_count}) "
        f"from {len(active_feeds)} active feeds (hubs={len(country_hub_feeds)} +{newly_discovered_hubs}, "
        f"auto={len(auto_sources)} +{newly_discovered_sources}, quarantined={quarantined_count})."
    )
    if not candidates:
        print("[WARN] No compatible candidates fetched.")
        return 0

    verified = []
    blocked_dropped = 0
    slow_dropped = 0
    fake_near_dropped = 0
    kept_from_prev = 0
    newly_verified = 0
    mode_label = "Autonomous Hunter + 64KB Speed + CF/AI (Java Engine)"

    arab_verified_counts = {}
    routed_ccs = load_admin_routed_countries_from_update_json()
    java_res = verify_candidates_java_real_exit(candidates, routed_ccs)
    verified_fps = set()

    if java_res is not None:
        raw_by_cc = {}
        for idx, (cc, rtt_ms, ai_ok, cf_ok, kbps, exit_ip) in java_res.items():
            node = candidates[idx]
            if cc in BLOCKED_COUNTRIES:
                blocked_dropped += 1
                continue
            if node.get("hint_bucket") == "NEAR" and cc not in NEAR_LOW_PING_COUNTRIES:
                fake_near_dropped += 1
            fp = node_fingerprint(node)
            old_reg = prev_registry.get(fp, {})
            streak = int(old_reg.get("streak", 0)) + 1
            node["fp"] = fp
            node["real_cc"] = cc
            node["rtt"] = rtt_ms
            node["ai_ok"] = ai_ok
            node["cf_ok"] = cf_ok
            node["kbps"] = kbps
            node["streak"] = streak
            node["exit_ip"] = exit_ip
            node["src_count"] = fp_source_count.get(fp, 1)
            node["uri"] = rewrite_clean_uri_tag(node["uri"], cc, rtt_ms, ai_ok, cf_ok)
            raw_by_cc.setdefault(cc, []).append(node)

        arab_verified_counts = {k: len(v) for k, v in sorted(raw_by_cc.items()) if k in ARAB_COUNTRIES}
        for cc, cc_nodes in raw_by_cc.items():
            is_arab_cc = cc in ARAB_COUNTRIES
            min_speed = 15 if is_arab_cc else (25 if cc in NEAR_LOW_PING_COUNTRIES else MIN_ACCEPTABLE_KBPS)
            fast_list = [n for n in cc_nodes if n["kbps"] < 0 or n["kbps"] >= min_speed]
            slow_list = sorted(
                [n for n in cc_nodes if 15 <= n["kbps"] < min_speed],
                key=lambda x: (-x["kbps"], x["rtt"]),
            )
            is_rare_cc = cc not in MEGA_COUNTRIES
            max_fb_rtt = 4200 if is_arab_cc else (850 if cc in MEGA_COUNTRIES else 3800)
            fallback_list = sorted(
                [n for n in cc_nodes if 0 <= n["kbps"] < 15 and n["rtt"] <= max_fb_rtt],
                key=lambda x: (-x["kbps"], x["rtt"]),
            )
            dropped_ultra = sum(1 for n in cc_nodes if 0 <= n["kbps"] < 15 and n["rtt"] > max_fb_rtt)
            kept_list = list(fast_list)
            slow_target = 18 if is_arab_cc else (6 if is_rare_cc else 4)
            fb_target = 14 if is_arab_cc else (5 if is_rare_cc else 3)
            if len(kept_list) < slow_target and slow_list:
                need = slow_target - len(kept_list)
                kept_list.extend(slow_list[:need])
                slow_dropped += max(0, len(slow_list) - need)
            else:
                slow_dropped += len(slow_list)
            if len(kept_list) < fb_target and fallback_list:
                need_fb = fb_target - len(kept_list)
                kept_list.extend(fallback_list[:need_fb])
                slow_dropped += max(0, len(fallback_list) - need_fb) + dropped_ultra
            else:
                slow_dropped += len(fallback_list) + dropped_ultra
            # Zero-Extinction Rare Shield: last-resort rescue (up to 6000ms, kbps>0 first) so distant verified rare CCs never drop to 0
            if not kept_list and is_rare_cc:
                usable_cands = [n for n in cc_nodes if n["rtt"] <= 6000]
                if usable_cands:
                    best_surv = min(
                        usable_cands,
                        key=lambda x: (0 if x["kbps"] > 0 else (1 if x["kbps"] < 0 else 2), -x["kbps"], x["rtt"]),
                    )
                    kept_list.append(best_surv)
                    if slow_dropped > 0:
                        slow_dropped -= 1
            for node in kept_list:
                verified_fps.add(node["fp"])
                if node.get("is_prev"):
                    kept_from_prev += 1
                else:
                    newly_verified += 1
                verified.append(node)
    else:
        mode_label = "Python Fallback (TCP+TLS)"
        with concurrent.futures.ThreadPoolExecutor(max_workers=64) as ex:
            for res in ex.map(verify_node_python_fallback, candidates):
                if res is not None:
                    res["fp"] = node_fingerprint(res)
                    res["streak"] = 1
                    verified.append(res)

    # Anti-Turnstile v6.7: Batch ISP/ASN classification + Real Exit-IP deduplication
    _HIGH_ABUSE_DC_RE = re.compile(
        r"(hetzner|ovh|digitalocean|contabo|m247|vultr|choopa|linode|akamai connected|"
        r"stark industries|amazon|aws|oracle|google cloud|microsoft corporation|scaleway|"
        r"hostinger|frantech|buyvm|leaseweb|datacamp|cdn77|melbicom|aeza|vdsina|selectel|"
        r"quadranet|colocrossing|psychz|tzulo|g-core|claw|alibaba|tencent|huawei|servers\.com)",
        re.I,
    )
    _unique_exit_ips = []
    _seen_lookup_ips = set()
    for _n in sorted(verified, key=lambda x: 0 if x.get("ai_ok") else 1):
        _eip = (_n.get("exit_ip") or "").strip().lower()
        if not _eip:
            _h_cand = (_n.get("host") or "").strip().lower()
            if IPV4_RE.match(_h_cand):
                _eip = _h_cand
        if _eip and _eip not in _seen_lookup_ips and ("." in _eip or ":" in _eip):
            _seen_lookup_ips.add(_eip)
            _unique_exit_ips.append(_eip)

    _AI_TOXIC_ASN_RE = re.compile(
        r"(alibaba|aliyun|tencent|huawei|claw|ucloud|baidu|bytedance|volcengine|chinanet|"
        r"china telecom|china unicom|china mobile|cmi|cmhk|zenlayer|hong kong|pccw|hkbn|"
        r"stark industries|aeza|vdsina|selectel|melbicom)",
        re.I,
    )
    _AI_ALLOWED_CCS = {"US", "CA", "SG", "JP", "AU", "AE", "SA"}
    _ip_rep_map = {}
    _ai_toxic_ips = set()
    _ai_split_geo_ips = set()
    if _unique_exit_ips:
        import json as _json, urllib.request as _ureq
        for _off in range(0, min(len(_unique_exit_ips), 900), 100):
            _chunk = _unique_exit_ips[_off:_off + 100]
            try:
                _payload = _json.dumps([{"query": _ip} for _ip in _chunk]).encode("utf-8")
                _req = _ureq.Request(
                    "http://ip-api.com/batch?fields=status,query,countryCode,as,isp,org,hosting,proxy",
                    data=_payload,
                    headers={"Content-Type": "application/json", "User-Agent": "MW-Hunter/6.7"},
                    method="POST",
                )
                with _ureq.urlopen(_req, timeout=6) as _resp:
                    _rows = _json.loads(_resp.read().decode("utf-8", errors="replace"))
                if isinstance(_rows, list):
                    for _row in _rows:
                        if isinstance(_row, dict) and _row.get("status") == "success":
                            _q = (_row.get("query") or "").strip().lower()
                            _meta_str = f"{_row.get('as', '')} {_row.get('isp', '')} {_row.get('org', '')}"
                            _ip_cc = (_row.get("countryCode") or "").strip().upper()
                            if _AI_TOXIC_ASN_RE.search(_meta_str):
                                _ai_toxic_ips.add(_q)
                            if _ip_cc and _ip_cc not in _AI_ALLOWED_CCS:
                                _ai_split_geo_ips.add(_q)
                            if _row.get("proxy") or _HIGH_ABUSE_DC_RE.search(_meta_str):
                                _ip_rep_map[_q] = 2  # High-Abuse Datacenter / Proxy
                            elif not _row.get("hosting"):
                                _ip_rep_map[_q] = 0  # Clean ISP / Residential
                            else:
                                _ip_rep_map[_q] = 1  # Standard / Niche Cloud
            except Exception:
                break

    _cnt_isp = _cnt_cloud = _cnt_dc = 0
    _ai_asn_stripped = 0
    for _n in verified:
        _eip = (_n.get("exit_ip") or "").strip().lower()
        _hk_l = (_n.get("host") or "").strip().lower()
        _lookup_k = _eip if _eip else (_hk_l if IPV4_RE.match(_hk_l) else "")
        _tier = _ip_rep_map.get(_lookup_k, 1)
        _n["cf_rep_tier"] = _tier
        if _n.get("ai_ok") and _lookup_k and (
            _lookup_k in _ai_toxic_ips
            or _lookup_k in _ai_split_geo_ips
        ):
            _n["ai_ok"] = False
            _n["uri"] = rewrite_clean_uri_tag(_n["uri"], _n.get("real_cc", "UN"), int(_n.get("rtt", 100) or 100), False, bool(_n.get("cf_ok")))
            _ai_asn_stripped += 1
        if _tier == 0:
            _cnt_isp += 1
        elif _tier == 2:
            _cnt_dc += 1
        else:
            _cnt_cloud += 1

    proto_priority = {"VLESS-REALITY": 0, "SS-AEAD": 1, "TROJAN-TLS": 2, "VMESS-AEAD": 3, "VLESS-TLS": 4, "VMESS-TLS": 4}

    def quality_sort_key(n):
        # Turbo Composite Score v8: CF-Clean -> ISP/ASN -> Rarity -> Direct VPS -> High-Speed Tier -> Proto -> Unclamped Effective Latency
        cf_rep = int(n.get("cf_rep_tier", 1))
        src_cnt = int(n.get("src_count", 1))
        rarity_tier = 0 if src_cnt <= 1 else (1 if src_cnt <= 2 else 2)
        kbps = max(0, int(n.get("kbps", 0) or 0))
        rtt = max(1, int(n.get("rtt", 999) or 999))
        speed_tier = (
            0 if kbps >= 1500 else
            (1 if kbps >= 600 else
            (2 if kbps >= 220 else
            (3 if kbps >= 90 else 4)))
        )
        direct_pen = 0 if n.get("direct") else 45
        streak_bonus = min(60, int(n.get("streak", 1) or 1) * 6)
        speed_bonus = min(90, kbps // 45)
        cc = str(n.get("real_cc", "") or "").upper()
        geo_bonus = (
            28 if cc in ("TR", "CY", "LB", "JO", "GR", "BG", "RO", "AE", "EG") else
            (18 if cc in NEAR_LOW_PING_COUNTRIES else
            (12 if cc in ("DE", "IT", "AT", "NL", "CH", "FR") else 0))
        )
        effective_ms = 1000 + rtt + direct_pen - streak_bonus - speed_bonus - geo_bonus
        return (
            0 if n.get("cf_ok") else 1,
            cf_rep,
            rarity_tier,
            0 if n.get("direct") else 1,
            speed_tier,
            proto_priority.get(n.get("proto", ""), 4),
            effective_ms,
        )

    _raw_sorted = sorted(verified, key=quality_sort_key)
    all_sorted = []
    _exit_ip_counts = {}
    _exit_ip_dups = 0
    for _n in _raw_sorted:
        if ghost_exclusions.get("pool_count", 0) > 0 and is_node_overlapping_ghost(_n, ghost_exclusions):
            ghost_overlap_excluded += 1
            continue
        _eip = (_n.get("exit_ip") or "").strip()
        if _eip:
            _cap = 3 if _n.get("real_cc") in ARAB_COUNTRIES else (2 if _n.get("real_cc") in NEAR_LOW_PING_COUNTRIES else 1)
            _cur = _exit_ip_counts.get(_eip, 0)
            if _cur >= _cap:
                _exit_ip_dups += 1
                continue
            _exit_ip_counts[_eip] = _cur + 1
        all_sorted.append(_n)

    print(
        f"[INFO] Anti-Turnstile v6.7: ISP-Clean={_cnt_isp} | Niche-Cloud={_cnt_cloud} "
        f"| HighAbuse-DC={_cnt_dc} | AI-Stripped={_ai_asn_stripped} | ExitIP-DupDropped={_exit_ip_dups} (LookedUp={len(_ip_rep_map)}/{len(_unique_exit_ips)})"
    )
    near_verified = [n for n in all_sorted if n.get("real_cc") in NEAR_LOW_PING_COUNTRIES]
    eu_verified = [n for n in all_sorted if n.get("real_cc") in EU_LOW_PING_COUNTRIES]
    global_verified = [
        n for n in all_sorted
        if n.get("real_cc") not in NEAR_LOW_PING_COUNTRIES and n.get("real_cc") not in EU_LOW_PING_COUNTRIES
    ]

    near_verified.sort(key=lambda n: (0 if n.get("real_cc") in MENA_COUNTRIES else 1, quality_sort_key(n)))
    global_verified.sort(key=lambda n: (0 if n.get("ai_ok") else 1, quality_sort_key(n)))

    final_nodes = []
    added_ids = set()
    host_counts = {}
    subnet_counts = {}
    proto_counts = {}
    cc_counts = {}
    ai_published = 0
    cf_published = 0
    reality_published = 0

    def try_add(n, max_per_host, max_per_subnet, bypass_reality_cap=False):
        nonlocal ai_published, cf_published, reality_published
        nid = id(n)
        if nid in added_ids or len(final_nodes) >= MAX_FINAL_NODES:
            return False
        if (not bypass_reality_cap) and n.get("proto") == "VLESS-REALITY" and reality_published >= 380:
            return False
        hk = n["host"].lower()
        if host_counts.get(hk, 0) >= max_per_host:
            return False
        subk = subnet24_key(hk)
        if subnet_counts.get(subk, 0) >= max_per_subnet:
            return False
        added_ids.add(nid)
        host_counts[hk] = host_counts.get(hk, 0) + 1
        subnet_counts[subk] = subnet_counts.get(subk, 0) + 1
        final_nodes.append(n)
        if n.get("ai_ok"):
            ai_published += 1
        if n.get("cf_ok"):
            cf_published += 1
        if n.get("proto") == "VLESS-REALITY":
            reality_published += 1
        proto_counts[n["proto"]] = proto_counts.get(n["proto"], 0) + 1
        cc = n.get("real_cc", "UN")
        cc_counts[cc] = cc_counts.get(cc, 0) + 1
        return True

    # Seat Block 0 (World-First Global Diversity): guarantee top 2 servers from EVERY unique country found!
    by_cc = {}
    for n in all_sorted:
        cc = n.get("real_cc", "UN")
        if cc != "UN":
            by_cc.setdefault(cc, []).append(n)
    # Order countries: Near/MENA -> Non-EU World -> Europe
    ordered_ccs = sorted(
        by_cc.keys(),
        key=lambda c: (0 if c in NEAR_LOW_PING_COUNTRIES else (1 if c not in EU_LOW_PING_COUNTRIES else 2), c),
    )
    for cc in ordered_ccs:
        seated = 0
        for n in by_cc[cc]:
            if seated >= 3:
                break
            is_near = cc in NEAR_LOW_PING_COUNTRIES
            if try_add(n, MAX_PER_HOST_NEAR if is_near else MAX_PER_HOST_GLOBAL,
                       MAX_PER_SUBNET_NEAR if is_near else MAX_PER_SUBNET_GLOBAL,
                       bypass_reality_cap=True):
                seated += 1

    # Seat Block 0.5 (Smart-Route Priority): guarantee up to 14 top CF-Clean Direct nodes per routed country!
    for rcc in sorted(routed_ccs):
        for n in by_cc.get(rcc, []):
            if cc_counts.get(rcc, 0) >= 14:
                break
            is_near = rcc in NEAR_LOW_PING_COUNTRIES
            try_add(n, MAX_PER_HOST_NEAR if is_near else MAX_PER_HOST_GLOBAL,
                    MAX_PER_SUBNET_NEAR if is_near else MAX_PER_SUBNET_GLOBAL)

    # Seat Block 1: Tier 0 (MENA + Near Balkans — lowest real ping to Syria)
    near_added = sum(v for k, v in cc_counts.items() if k in NEAR_LOW_PING_COUNTRIES)
    for n in near_verified:
        if near_added >= NEAR_RESERVED_SLOTS:
            break
        if try_add(n, MAX_PER_HOST_NEAR, MAX_PER_SUBNET_NEAR):
            near_added += 1

    # Seat Block 2: Top Verified |AI Bridge Nodes (US/CA/SG/JP/AU/AE/SA)
    ai_bridge_added = sum(1 for n in final_nodes if n.get("ai_ok"))
    for n in global_verified:
        if ai_bridge_added >= AI_BRIDGE_RESERVED_SLOTS:
            break
        if n.get("ai_ok") and try_add(n, MAX_PER_HOST_GLOBAL, MAX_PER_SUBNET_GLOBAL):
            ai_bridge_added += 1

    # Seat Block 3: Tier 1 (Fast Central & Med Europe)
    eu_added = sum(v for k, v in cc_counts.items() if k in EU_LOW_PING_COUNTRIES)
    eu_overflow = []
    for n in eu_verified:
        if eu_added >= EU_RESERVED_SLOTS:
            eu_overflow.append(n)
            continue
        cc = n.get("real_cc", "UN")
        if cc_counts.get(cc, 0) >= EU_COUNTRY_CAP:
            eu_overflow.append(n)
            continue
        if try_add(n, MAX_PER_HOST_GLOBAL, MAX_PER_SUBNET_GLOBAL):
            eu_added += 1

    # Seat Block 4: Tier 2 (Global diversity)
    global_overflow = []
    for n in global_verified:
        if len(final_nodes) >= MAX_FINAL_NODES:
            break
        cc = n.get("real_cc", "UN")
        cap = US_COUNTRY_CAP if cc == "US" else OTHER_COUNTRY_CAP
        if cc_counts.get(cc, 0) >= cap:
            global_overflow.append(n)
            continue
        try_add(n, MAX_PER_HOST_GLOBAL, MAX_PER_SUBNET_GLOBAL)

    # Seat Block 5: Balanced Backfill with hard per-country & /24 caps
    for n in near_verified + eu_overflow + global_overflow:
        if len(final_nodes) >= MAX_FINAL_NODES:
            break
        cc = n.get("real_cc", "UN")
        hard_cap = 45 if cc == "US" else (48 if cc in ("DE", "FR", "NL", "GB", "CH", "IT", "ES", "AT", "SE", "FI", "PL", "JP", "SG", "KR", "IN") else (50 if cc in NEAR_LOW_PING_COUNTRIES else 30))
        if cc_counts.get(cc, 0) >= hard_cap:
            continue
        is_near = cc in NEAR_LOW_PING_COUNTRIES
        try_add(n, MAX_PER_HOST_NEAR if is_near else MAX_PER_HOST_GLOBAL,
                MAX_PER_SUBNET_NEAR if is_near else MAX_PER_SUBNET_GLOBAL)

    prev_line_cnt = sum(1 for _ in open(PREV_FEED_FILE, "r", encoding="utf-8", errors="ignore")) if os.path.isfile(PREV_FEED_FILE) else 0
    _fresh_ghost = load_ghost_route_exclusions(prefer_remote=True)
    if _fresh_ghost.get("pool_count", 0) > 0:
        for _gk in ("uris", "exact", "direct_hosts", "direct_ips", "all_hosts"):
            ghost_exclusions.setdefault(_gk, set()).update(_fresh_ghost.get(_gk, ()))
        ghost_exclusions["pool_count"] = max(int(ghost_exclusions.get("pool_count", 0)), int(_fresh_ghost.get("pool_count", 0)))
    if ghost_exclusions.get('pool_count', 0) > 0:
        _clean_final = []
        for _fn in final_nodes:
            if is_node_overlapping_ghost(_fn, ghost_exclusions):
                ghost_overlap_excluded += 1
            else:
                _clean_final.append(_fn)
        final_nodes = _clean_final
        cc_counts = {}
        proto_counts = {}
        ai_published = 0
        cf_published = 0
        near_added = 0
        eu_added = 0
        for _fn in final_nodes:
            _cc = _fn.get('real_cc', 'UN')
            cc_counts[_cc] = cc_counts.get(_cc, 0) + 1
            proto_counts[_fn['proto']] = proto_counts.get(_fn['proto'], 0) + 1
            if _fn.get('ai_ok'):
                ai_published += 1
            if _fn.get('cf_ok'):
                cf_published += 1
            if _cc in NEAR_LOW_PING_COUNTRIES:
                near_added += 1
            elif _cc in EU_LOW_PING_COUNTRIES:
                eu_added += 1

    if not final_nodes or (prev_line_cnt >= 30 and len(final_nodes) < 15):
        print(f"[WARN] Safety Floor triggered (found={len(final_nodes)}, prev={prev_line_cnt}) — preserving previous feed.")
        send_telegram(f"⚠️ صمّام أمان الراصد الرئيسي: عدد السيرفرات الجدد ({len(final_nodes)}) قليل مقارنة بالسابق ({prev_line_cnt}) — تم الإبقاء على القائمة السليمة السابقة.")
        return 0

    # Re-order final vip_clean.txt cleanly: NEAR -> Top AI -> EU -> Global (each sorted by quality)
    final_near = [n for n in final_nodes if n.get("real_cc") in NEAR_LOW_PING_COUNTRIES]
    final_ai_top = [n for n in final_nodes if n.get("ai_ok") and n.get("real_cc") not in NEAR_LOW_PING_COUNTRIES][:24]
    ai_top_ids = {id(n) for n in final_ai_top}
    final_eu = [n for n in final_nodes if n.get("real_cc") in EU_LOW_PING_COUNTRIES and id(n) not in ai_top_ids]
    final_rest = [
        n for n in final_nodes
        if n.get("real_cc") not in NEAR_LOW_PING_COUNTRIES
        and n.get("real_cc") not in EU_LOW_PING_COUNTRIES
        and id(n) not in ai_top_ids
    ]
    ordered_final = final_near + final_ai_top + final_eu + final_rest

    # Dynamic Encrypted Size Guard: keep raw <= MAX_RAW_BYTES (so vip_clean.enc stays <= 340KB < 393KB Android limit)
    def _raw_bytes_len(nodes_list):
        return sum(len(x["uri"].encode("utf-8")) + 1 for x in nodes_list)

    trimmed_any = False
    while len(ordered_final) > 60 and _raw_bytes_len(ordered_final) > MAX_RAW_BYTES:
        cur_cc_cnt = {}
        for _x in ordered_final:
            _c = _x.get("real_cc", "UN")
            cur_cc_cnt[_c] = cur_cc_cnt.get(_c, 0) + 1
        drop_idx = -1
        best_score = (-1, -1)
        for idx_i in range(len(ordered_final) - 1, -1, -1):
            _c = ordered_final[idx_i].get("real_cc", "UN")
            cnt_c = cur_cc_cnt.get(_c, 0)
            min_keep = 12 if _c in ARAB_COUNTRIES else (8 if _c in MEGA_COUNTRIES else 4)
            if cnt_c > min_keep:
                sc = (1 if _c in MEGA_COUNTRIES else 0, cnt_c)
                if sc > best_score:
                    best_score = sc
                    drop_idx = idx_i
        if drop_idx < 0:
            break
        ordered_final.pop(drop_idx)
        trimmed_any = True

    if trimmed_any:
        cc_counts = {}
        proto_counts = {}
        ai_published = 0
        cf_published = 0
        near_added = 0
        eu_added = 0
        for _fn in ordered_final:
            _cc = _fn.get("real_cc", "UN")
            cc_counts[_cc] = cc_counts.get(_cc, 0) + 1
            proto_counts[_fn["proto"]] = proto_counts.get(_fn["proto"], 0) + 1
            if _fn.get("ai_ok"):
                ai_published += 1
            if _fn.get("cf_ok"):
                cf_published += 1
            if _cc in NEAR_LOW_PING_COUNTRIES:
                near_added += 1
            elif _cc in EU_LOW_PING_COUNTRIES:
                eu_added += 1

    with open("vip_clean.txt", "w", encoding="utf-8") as f:
        for n in ordered_final:
            f.write(n["uri"] + "\n")

    # Build updated Reputation Registry (all currently verified + 1-run grace for golden nodes)
    new_registry = {}
    for n in ordered_final:
        fp = n["fp"]
        old_e = prev_registry.get(fp, {})
        new_registry[fp] = {
            "uri": n["uri"],
            "cc": n.get("real_cc", "UN"),
            "rtt": n["rtt"],
            "kbps": n.get("kbps", 0),
            "ai_ok": bool(n.get("ai_ok")),
            "cf_ok": bool(n.get("cf_ok")),
            "streak": int(n.get("streak", 1)),
            "fails": 0,
            "first_seen": int(old_e.get("first_seen", now_ts)),
            "last_seen": now_ts,
        }

    grace_kept = 0
    for fp, old_e in prev_registry.items():
        if fp in new_registry or fp in verified_fps or len(new_registry) >= 1200:
            continue
        streak = int(old_e.get("streak", 0))
        fails = int(old_e.get("fails", 0)) + 1
        _occ = str(old_e.get("cc", "")).upper()
        is_arab_cc = _occ in ARAB_COUNTRIES
        is_rare_cc = _occ not in MEGA_COUNTRIES
        if (streak >= 3 and fails <= 1) or (is_arab_cc and fails <= 5) or (is_rare_cc and fails <= 5):
            e_copy = dict(old_e)
            e_copy["fails"] = fails
            new_registry[fp] = e_copy
            grace_kept += 1

    with open("registry.json", "w", encoding="utf-8") as f:
        json.dump(new_registry, f, ensure_ascii=False, separators=(",", ":"))

    with open("sources_state.json", "w", encoding="utf-8") as f:
        json.dump(sources_state, f, ensure_ascii=False, indent=2)

    elapsed = round(time.monotonic() - t_start, 1)
    now_utc = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    rtts = [n["rtt"] for n in ordered_final]
    speeds = [n.get("kbps", 0) for n in ordered_final if n.get("kbps", 0) > 0]
    avg_rtt = int(sum(rtts) / max(1, len(rtts)))
    avg_kbps = int(sum(speeds) / max(1, len(speeds))) if speeds else 0
    near_cc_str = ", ".join(f"{k}={v}" for k, v in sorted(cc_counts.items()) if k in NEAR_LOW_PING_COUNTRIES) or "None"
    top_cc_str = ", ".join(f"{k}={v}" for k, v in sorted(cc_counts.items(), key=lambda kv: -kv[1])[:24])
    dead_prev = max(0, len(prev_cands) - kept_from_prev)

    lines = [
        "==========================================================",
        f"MaintenanceWorld VPN — Cloud Hunter Stats (v8.4 High-Ceiling + Rare-Shield + Non-CF GeoIP {mode_label})",
        f"Updated: {now_utc} | Scan Duration: {elapsed}s",
        f"Candidates: {len(candidates)} | Real-Verified: {len(verified)} | Published: {len(ordered_final)} | Countries: {len(cc_counts)} | AI-Clean: {ai_published} | CF-Clean: {cf_published}",
        f"Reputation: Prev-Kept={kept_from_prev} | Golden-Grace={grace_kept} | Dead-Purged={dead_prev} | Newly-Found={newly_verified}",
        f"Sources: Active={len(active_feeds)} | Auto-Discovered={len(auto_sources)} (+{newly_discovered_sources}) | Quarantined={quarantined_count}",
        f"Tier-0 Near/MENA Published: {near_added} ({near_cc_str})",
        "Arab-Funnel: HintCands=" + (",".join(f"{k}:{v}" for k, v in sorted(arab_hint_counts.items())) or "0") + " | RealVerified=" + (",".join(f"{k}:{v}" for k, v in sorted(arab_verified_counts.items())) or "0") + " | Published=" + (",".join(f"{k}:{cc_counts[k]}" for k in sorted(cc_counts) if k in ARAB_COUNTRIES) or "0"),
        f"Tier-1 Europe Published: {eu_added} | Filtered: Blocked-CC={blocked_dropped} | Slow-Drop={slow_dropped} | Fake-Near={fake_near_dropped}",
        f"Performance: RTT min={min(rtts)}ms avg={avg_rtt}ms | Real Speed avg={avg_kbps} KB/s (tested={len(speeds)})",
        "Protocols: " + ", ".join(f"{k}={v}" for k, v in sorted(proto_counts.items())),
        "Smart-Route Priority: " + (", ".join(f"{c}={cc_counts.get(c, 0)}" for c in sorted(routed_ccs)) or "None"),
        f"Linked Ghost Pool: {ghost_exclusions.get('pool_count', 0)} isolated nodes | Ghost-Overlap-Excluded: {ghost_overlap_excluded} (Zero-Overlap: GUARANTEED)",
        "Top Exit Countries: " + top_cc_str,
        "==========================================================",
        "Source Breakdown (parsed / unique):",
    ]
    for name, parsed_c, uniq_c in feed_stats:
        if parsed_c > 0:
            lines.append(f"  - {name:<14}: {parsed_c:>3} parsed / {uniq_c:>3} unique")

    stats_text = "\n".join(lines) + "\n"
    with open("stats.txt", "w", encoding="utf-8") as f:
        f.write(stats_text)

    meta_obj = {
        "version": "8.4",
        "ghost_pool_linked": ghost_exclusions.get("pool_count", 0),
        "ghost_overlap_excluded": ghost_overlap_excluded,
        "zero_overlap_guaranteed": True,
        "updated_utc": now_utc,
        "scan_duration_s": elapsed,
        "candidates": len(candidates),
        "verified": len(verified),
        "published": len(ordered_final),
        "countries": len(cc_counts),
        "ai_clean": ai_published,
        "cf_clean": cf_published,
        "avg_rtt_ms": avg_rtt,
        "avg_kbps": avg_kbps,
        "routed_countries": sorted(routed_ccs),
        "by_cc": dict(sorted(cc_counts.items(), key=lambda kv: -kv[1])),
    }
    with open("feeds_meta.json", "w", encoding="utf-8") as mf:
        json.dump(meta_obj, mf, ensure_ascii=False, separators=(",", ":"))

    print(stats_text)

    ev_name = os.environ.get("GITHUB_EVENT_NAME", "").strip()
    utc_hour = datetime.datetime.now(datetime.timezone.utc).hour
    if ev_name == "workflow_dispatch" or len(ordered_final) < 80 or (utc_hour % 4 == 0):
        protos_str = ", ".join(f"{k}={v}" for k, v in sorted(proto_counts.items()))
        top12_str = ", ".join(f"{k}={v}" for k, v in sorted(cc_counts.items(), key=lambda kv: -kv[1])[:12])
        tg_msg = (
            f"🌍⚡ تقرير الراصد الرئيسي (Cloud Hunter v8.4 High-Ceiling + Rare-Shield)\n"
            f"⏱ {now_utc} | المدة: {elapsed}s\n"
            f"========================================\n"
            f"• المنشور: {len(ordered_final)} سيرفر ({len(cc_counts)} دولة)\n"
            f"• الفحص: {len(candidates)} مرشح ⟶ {len(verified)} شغّال\n"
            f"• السرعة: متوسط {avg_kbps} KB/s | البنغ: {min(rtts)}–{avg_rtt}ms\n"
            f"• النظافة: CF={cf_published} | AI={ai_published} | قريب/عربي={near_added}\n"
            f"• البروتوكولات: {protos_str}\n"
            f"• أعلى الدول: {top12_str}\n"
            f"• الدول العربية: " + (", ".join(f"{k}={cc_counts[k]}" for k in sorted(cc_counts) if k in ARAB_COUNTRIES) or "لا يوجد") + "\n"
            f"• العزل الصفري: Ghost={ghost_exclusions.get('pool_count', 0)} | مستبعد={ghost_overlap_excluded} ✓"
        )
        send_telegram(tg_msg)

    return 0


if __name__ == "__main__":
    sys.exit(main())
