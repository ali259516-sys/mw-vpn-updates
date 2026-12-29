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
    # --- Dedicated VIP Regional Feeds (Egypt, Gulf no-AE, Jordan) ---
    ("NEAR",   "HuntRef2-BH", "https://cdn.jsdelivr.net/gh/cybersecplayground/V2Hive@main/by-country/BH.txt", 160),
    ("NEAR",   "HuntRef2-EG", "https://cdn.jsdelivr.net/gh/cybersecplayground/V2Hive@main/by-country/EG.txt", 160),
    ("NEAR",   "HuntRef2-JO", "https://cdn.jsdelivr.net/gh/cybersecplayground/V2Hive@main/by-country/JO.txt", 160),
    ("NEAR",   "HuntRef2-KW", "https://cdn.jsdelivr.net/gh/cybersecplayground/V2Hive@main/by-country/KW.txt", 160),
    ("NEAR",   "HuntRef2-OM", "https://cdn.jsdelivr.net/gh/cybersecplayground/V2Hive@main/by-country/OM.txt", 160),
    ("NEAR",   "HuntRef2-QA", "https://cdn.jsdelivr.net/gh/cybersecplayground/V2Hive@main/by-country/QA.txt", 160),
    ("NEAR",   "HuntRef2-SA", "https://cdn.jsdelivr.net/gh/cybersecplayground/V2Hive@main/by-country/SA.txt", 160),
    ("NEAR",   "HuntRef3-BH", "https://cdn.jsdelivr.net/gh/alireza786786/V2RAY-BREACHING-THE-BARRIERS@main/sub/split/countries/BH.txt", 160),
    ("NEAR",   "HuntRef3-EG", "https://cdn.jsdelivr.net/gh/alireza786786/V2RAY-BREACHING-THE-BARRIERS@main/sub/split/countries/EG.txt", 160),
    ("NEAR",   "HuntRef3-JO", "https://cdn.jsdelivr.net/gh/alireza786786/V2RAY-BREACHING-THE-BARRIERS@main/sub/split/countries/JO.txt", 160),
    ("NEAR",   "HuntRef3-OM", "https://cdn.jsdelivr.net/gh/alireza786786/V2RAY-BREACHING-THE-BARRIERS@main/sub/split/countries/OM.txt", 160),
    ("NEAR",   "HuntRef3-QA", "https://cdn.jsdelivr.net/gh/alireza786786/V2RAY-BREACHING-THE-BARRIERS@main/sub/split/countries/QA.txt", 160),
    ("NEAR",   "HuntRef3-SA", "https://cdn.jsdelivr.net/gh/alireza786786/V2RAY-BREACHING-THE-BARRIERS@main/sub/split/countries/SA.txt", 160),
    ("NEAR",   "OpenRay-OM", "https://cdn.jsdelivr.net/gh/sakha1370/OpenRay@main/output/country/OM.txt", 160),
    # --- MW_ARAB_ULTRA_V95: All-Arab Equal Boost (AE + Gulf + Levant + Maghreb) ---
    ("NEAR",   "HuntRef2-AE", "https://cdn.jsdelivr.net/gh/cybersecplayground/V2Hive@main/by-country/AE.txt", 160),
    ("NEAR",   "HuntRef2-LB", "https://cdn.jsdelivr.net/gh/cybersecplayground/V2Hive@main/by-country/LB.txt", 140),
    ("NEAR",   "HuntRef2-MA", "https://cdn.jsdelivr.net/gh/cybersecplayground/V2Hive@main/by-country/MA.txt", 140),
    ("NEAR",   "HuntRef2-TN", "https://cdn.jsdelivr.net/gh/cybersecplayground/V2Hive@main/by-country/TN.txt", 140),
    ("NEAR",   "HuntRef2-DZ", "https://cdn.jsdelivr.net/gh/cybersecplayground/V2Hive@main/by-country/DZ.txt", 140),
    ("NEAR",   "HuntRef3-AE", "https://cdn.jsdelivr.net/gh/alireza786786/V2RAY-BREACHING-THE-BARRIERS@main/sub/split/countries/AE.txt", 160),
    ("NEAR",   "HuntRef3-KW", "https://cdn.jsdelivr.net/gh/alireza786786/V2RAY-BREACHING-THE-BARRIERS@main/sub/split/countries/KW.txt", 160),
    ("NEAR",   "HuntRef3-LB", "https://cdn.jsdelivr.net/gh/alireza786786/V2RAY-BREACHING-THE-BARRIERS@main/sub/split/countries/LB.txt", 140),
    ("NEAR",   "HuntRef3-MA", "https://cdn.jsdelivr.net/gh/alireza786786/V2RAY-BREACHING-THE-BARRIERS@main/sub/split/countries/MA.txt", 140),
    ("NEAR",   "HuntRef3-TN", "https://cdn.jsdelivr.net/gh/alireza786786/V2RAY-BREACHING-THE-BARRIERS@main/sub/split/countries/TN.txt", 140),
    ("NEAR",   "HuntRef3-DZ", "https://cdn.jsdelivr.net/gh/alireza786786/V2RAY-BREACHING-THE-BARRIERS@main/sub/split/countries/DZ.txt", 140),
    ("NEAR",   "Forge-LB",    "https://cdn.jsdelivr.net/gh/ShatakVPN/ConfigForge-V2Ray@main/configs/lb/all.txt", 120),
    ("NEAR",   "Forge-MA",    "https://cdn.jsdelivr.net/gh/ShatakVPN/ConfigForge-V2Ray@main/configs/ma/all.txt", 120),
    ("NEAR",   "Forge-TN",    "https://cdn.jsdelivr.net/gh/ShatakVPN/ConfigForge-V2Ray@main/configs/tn/all.txt", 120),
    ("NEAR",   "Forge-DZ",    "https://cdn.jsdelivr.net/gh/ShatakVPN/ConfigForge-V2Ray@main/configs/dz/all.txt", 120),
    ("NEAR",   "OpenRay-BH",  "https://cdn.jsdelivr.net/gh/sakha1370/OpenRay@main/output/country/BH.txt", 140),
    ("NEAR",   "OpenRay-JO",  "https://cdn.jsdelivr.net/gh/sakha1370/OpenRay@main/output/country/JO.txt", 140),
    ("NEAR",   "OpenRay-LB",  "https://cdn.jsdelivr.net/gh/sakha1370/OpenRay@main/output/country/LB.txt", 120),
    ("NEAR",   "OpenRay-MA",  "https://cdn.jsdelivr.net/gh/sakha1370/OpenRay@main/output/country/MA.txt", 120),
    ("NEAR",   "OpenRay-TN",  "https://cdn.jsdelivr.net/gh/sakha1370/OpenRay@main/output/country/TN.txt", 120),
    ("NEAR",   "OpenRay-DZ",  "https://cdn.jsdelivr.net/gh/sakha1370/OpenRay@main/output/country/DZ.txt", 120),
    ("NEAR",   "Soli-LB",     "https://cdn.jsdelivr.net/gh/SoliSpirit/v2ray-configs@main/Countries/Lebanon.txt", 120),
    ("NEAR",   "Soli-TN",     "https://cdn.jsdelivr.net/gh/SoliSpirit/v2ray-configs@main/Countries/Tunisia.txt", 120),
    ("NEAR",   "Soli-DZ",     "https://cdn.jsdelivr.net/gh/SoliSpirit/v2ray-configs@main/Countries/Algeria.txt", 120),
    ("NEAR",   "Epo-AE",      "https://cdn.jsdelivr.net/gh/Epodonios/v2ray-configs@main/Splitted-By-Country/AE.txt", 140),
    ("NEAR",   "Epo-SA",      "https://cdn.jsdelivr.net/gh/Epodonios/v2ray-configs@main/Splitted-By-Country/SA.txt", 140),
    ("NEAR",   "Epo-QA",      "https://cdn.jsdelivr.net/gh/Epodonios/v2ray-configs@main/Splitted-By-Country/QA.txt", 120),
    ("NEAR",   "Epo-KW",      "https://cdn.jsdelivr.net/gh/Epodonios/v2ray-configs@main/Splitted-By-Country/KW.txt", 120),
    ("NEAR",   "Epo-EG",      "https://cdn.jsdelivr.net/gh/Epodonios/v2ray-configs@main/Splitted-By-Country/EG.txt", 120),
    ("NEAR",   "Barry-AE",    "https://cdn.jsdelivr.net/gh/barry-far/V2ray-Config@main/Splitted-By-Country/AE.txt", 140),
    ("NEAR",   "Barry-SA",    "https://cdn.jsdelivr.net/gh/barry-far/V2ray-Config@main/Splitted-By-Country/SA.txt", 140),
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
    "2022-blake3-aes-128-gcm": "SS2022-AES128",
    "2022-blake3-aes-256-gcm": "SS2022-AES256",
    "2022-blake3-chacha20-poly1305": "SS2022-CHACHA",
}

IPV4_RE = re.compile(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$")
UUID_HEX_RE = re.compile(r"^[0-9a-fA-F]{32}$")

PREV_FEED_FILE = "prev_vip_clean.txt"
PREV_REGISTRY_FILE = "prev_registry.json"
PREV_SOURCES_FILE = "prev_sources_state.json"

MAX_PREV_CANDIDATES = 1000
MAX_NEAR_CANDIDATES = 3200
MAX_EU_CANDIDATES = 1400
MAX_GLOBAL_CANDIDATES = 4200

MAX_FINAL_NODES = 600
MIN_ACCEPTABLE_KBPS = 50
NEAR_RESERVED_SLOTS = 155
AI_BRIDGE_RESERVED_SLOTS = 36
EU_RESERVED_SLOTS = 170
EU_COUNTRY_CAP = 30
US_COUNTRY_CAP = 30
OTHER_COUNTRY_CAP = 24
MAX_PER_SUBNET_NEAR = 10
MAX_PER_SUBNET_GLOBAL = 8
MAX_PER_HOST_NEAR = 5
MAX_PER_HOST_GLOBAL = 3

MAX_AUTO_DISCOVERED_SOURCES = 340
DISCOVERY_INTERVAL_SEC = 3 * 3600
PREV_GHOST_POOL_FILE = "prev_route_pool.json"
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
SOURCE_QUARANTINE_SEC = 24 * 3600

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
    // MW_GOOGLE_GEO_POISON_GUARD_V3
    private static final Pattern GOOGLE_GL_CI_PAT = Pattern.compile("[?&]gl=([A-Za-z]{2})");
    private static final Set<String> GOOGLE_POISON_CC = new HashSet<>(Arrays.asList(
            "CN","HK","MO","RU","BY","IR","SY","KP","CU"
    ));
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
        return wrapStrictTls(raw, sni, port, timeoutMs, false);
    }

    private static SSLSocket wrapStrictTls(Socket raw, String sni, int port, int timeoutMs, boolean alpnH2) throws Exception {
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
        if (alpnH2) {
            sp.setApplicationProtocols(new String[]{"h2"});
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

    private static final byte[] SS2022_SESSION_CTX = "shadowsocks 2022 session subkey".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] SS2022_IDENTITY_CTX = "shadowsocks 2022 identity subkey".getBytes(StandardCharsets.US_ASCII);
    private static final int[] B3_IV = {
        0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
        0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19
    };
    private static final int[] B3_PERM = {2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8};

    private static void b3G(int[] s, int a, int b, int c, int d, int mx, int my) {
        s[a] = s[a] + s[b] + mx; s[d] = Integer.rotateRight(s[d] ^ s[a], 16);
        s[c] = s[c] + s[d];      s[b] = Integer.rotateRight(s[b] ^ s[c], 12);
        s[a] = s[a] + s[b] + my; s[d] = Integer.rotateRight(s[d] ^ s[a], 8);
        s[c] = s[c] + s[d];      s[b] = Integer.rotateRight(s[b] ^ s[c], 7);
    }

    private static int[] b3Compress(int[] cv, int[] bw, long ctr, int bLen, int fl) {
        int[] s = new int[16];
        System.arraycopy(cv, 0, s, 0, 8);
        s[8] = B3_IV[0]; s[9] = B3_IV[1]; s[10] = B3_IV[2]; s[11] = B3_IV[3];
        s[12] = (int) ctr; s[13] = (int) (ctr >>> 32); s[14] = bLen; s[15] = fl;
        int[] m = bw.clone(), nm = new int[16];
        for (int r = 0; r < 7; r++) {
            b3G(s, 0, 4, 8, 12, m[0], m[1]);   b3G(s, 1, 5, 9, 13, m[2], m[3]);
            b3G(s, 2, 6, 10, 14, m[4], m[5]);  b3G(s, 3, 7, 11, 15, m[6], m[7]);
            b3G(s, 0, 5, 10, 15, m[8], m[9]);  b3G(s, 1, 6, 11, 12, m[10], m[11]);
            b3G(s, 2, 7, 8, 13, m[12], m[13]); b3G(s, 3, 4, 9, 14, m[14], m[15]);
            if (r < 6) {
                for (int i = 0; i < 16; i++) nm[i] = m[B3_PERM[i]];
                int[] t = m; m = nm; nm = t;
            }
        }
        for (int i = 0; i < 8; i++) { s[i] ^= s[i + 8]; s[i + 8] ^= cv[i]; }
        return s;
    }

    private static byte[] b3Chunk(int[] kw, byte[] in, int baseFl, int outLen) {
        int[] cv = kw.clone(), bw = new int[16], st = null;
        int tot = in.length, nB = (tot == 0) ? 1 : ((tot + 63) / 64);
        for (int b = 0; b < nB; b++) {
            int off = b * 64, bLen = Math.min(64, tot - off);
            Arrays.fill(bw, 0);
            for (int i = 0; i < bLen; i++) bw[i >>> 2] |= (in[off + i] & 0xFF) << ((i & 3) * 8);
            int fl = baseFl | (b == 0 ? 1 : 0) | (b == nB - 1 ? 10 : 0);
            st = b3Compress(cv, bw, 0L, bLen, fl);
            if (b < nB - 1) System.arraycopy(st, 0, cv, 0, 8);
        }
        byte[] out = new byte[outLen];
        for (int i = 0; i < outLen; i++) out[i] = (byte) (st[i >>> 2] >>> ((i & 3) * 8));
        return out;
    }

    private static byte[] b3Hash(byte[] in, int outLen) { return b3Chunk(B3_IV, in, 0, outLen); }

    private static byte[] b3DeriveKey(byte[] ctx, byte[] mat, int outLen) {
        byte[] ck = b3Chunk(B3_IV, ctx, 32, 32);
        int[] kw = new int[8];
        for (int i = 0; i < 8; i++) {
            int o = i * 4;
            kw[i] = (ck[o] & 0xFF) | ((ck[o + 1] & 0xFF) << 8) | ((ck[o + 2] & 0xFF) << 16) | ((ck[o + 3] & 0xFF) << 24);
        }
        return b3Chunk(kw, mat, 64, outLen);
    }

    private static byte[] ss2022Subkey(byte[] ctx, byte[] psk, byte[] salt, int keyLen) {
        byte[] mat = new byte[psk.length + salt.length];
        System.arraycopy(psk, 0, mat, 0, psk.length);
        System.arraycopy(salt, 0, mat, psk.length, salt.length);
        return b3DeriveKey(ctx, mat, keyLen);
    }

    private static byte[] decodeB64Flex(String s) {
        String c = s.trim().replace('-', '+').replace('_', '/');
        int mod = c.length() % 4;
        if (mod == 1) return null;
        if (mod == 2) c += "==";
        else if (mod == 3) c += "=";
        try { return Base64.getDecoder().decode(c); } catch (Throwable t) { return null; }
    }

    private static final class Ss2022Socket extends BaseWrapSocket {
        private final boolean isChaCha;
        private final int keyLen;
        private final byte[][] psks;
        private final byte[] uPsk, txSalt, addrHdr;
        private final SecretKeySpec txKeySpec;
        private final Cipher txCipher;
        private final byte[] txNonce = new byte[12];
        private final DataInputStream rawIn;
        private final OutputStream rawOut;
        private final Object wLock = new Object();
        private volatile boolean hdrSent = false;
        private final InputStream sIn;
        private final OutputStream sOut;

        Ss2022Socket(Socket base, String proto, String pw, String destHost, int destPort) throws Exception {
            super(base);
            this.isChaCha = "SS2022-CHACHA".equals(proto);
            if (isChaCha && CHACHA_ALG == null) throw new IOException("No ChaCha20");
            this.keyLen = "SS2022-AES128".equals(proto) ? 16 : 32;
            String[] parts = pw.split(":", -1);
            if (parts.length < 1 || parts.length > 5 || (isChaCha && parts.length != 1)) {
                throw new IOException("Bad SS2022 PSK parts");
            }
            this.psks = new byte[parts.length][];
            for (int i = 0; i < parts.length; i++) {
                byte[] d = decodeB64Flex(parts[i]);
                if (d == null || d.length != keyLen) throw new IOException("Bad SS2022 PSK len");
                this.psks[i] = d;
            }
            this.uPsk = this.psks[this.psks.length - 1];
            this.addrHdr = buildSocks5DomainAddr(destHost, destPort);
            this.txSalt = new byte[keyLen];
            RNG.nextBytes(txSalt);
            byte[] txSub = ss2022Subkey(SS2022_SESSION_CTX, uPsk, txSalt, keyLen);
            this.txKeySpec = new SecretKeySpec(txSub, isChaCha ? "ChaCha20" : "AES");
            this.txCipher = Cipher.getInstance(isChaCha ? CHACHA_ALG : "AES/GCM/NoPadding");
            this.rawIn = new DataInputStream(new BufferedInputStream(base.getInputStream(), 32768));
            this.rawOut = base.getOutputStream();

            this.sOut = new OutputStream() {
                @Override public void write(int b) throws IOException { write(new byte[]{(byte) b}, 0, 1); }
                @Override public void write(byte[] b, int off, int len) throws IOException {
                    if (len <= 0) return;
                    synchronized (wLock) {
                        if (!hdrSent) {
                            hdrSent = true;
                            int taken = sendInitHeaders(b, off, len);
                            int pos = off + taken, end = off + len;
                            while (pos < end) { int ch = Math.min(0x3FFF, end - pos); writeChunk(b, pos, ch); pos += ch; }
                            return;
                        }
                        int pos = off, end = off + len;
                        while (pos < end) { int ch = Math.min(0x3FFF, end - pos); writeChunk(b, pos, ch); pos += ch; }
                    }
                }
                @Override public void flush() throws IOException { synchronized (wLock) { rawOut.flush(); } }
                @Override public void close() throws IOException { Ss2022Socket.this.close(); }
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
                    if (!hdrSent) { synchronized (wLock) { if (!hdrSent) { hdrSent = true; sendInitHeaders(null, 0, 0); rawOut.flush(); } } }
                    while (pPos >= pLen) {
                        try {
                            if (rxKeySpec == null) {
                                byte[] rs = new byte[keyLen];
                                rawIn.readFully(rs);
                                if (MessageDigest.isEqual(rs, txSalt)) return -1;
                                byte[] rSub = ss2022Subkey(SS2022_SESSION_CTX, uPsk, rs, keyLen);
                                rxKeySpec = new SecretKeySpec(rSub, isChaCha ? "ChaCha20" : "AES");
                                rxCipher = Cipher.getInstance(isChaCha ? CHACHA_ALG : "AES/GCM/NoPadding");
                                byte[] encFixed = new byte[11 + keyLen + 16];
                                rawIn.readFully(encFixed);
                                byte[] decFixed = aead(rxCipher, Cipher.DECRYPT_MODE, rxKeySpec, rxNonce, encFixed, 0, encFixed.length);
                                incNonceLE(rxNonce);
                                if (decFixed.length != 11 + keyLen || decFixed[0] != 1) return -1;
                                long srvTs = 0L;
                                for (int i = 0; i < 8; i++) srvTs = (srvTs << 8) | (decFixed[1 + i] & 0xFFL);
                                if (Math.abs((System.currentTimeMillis() / 1000L) - srvTs) > 60L) return -1;
                                byte[] echoed = Arrays.copyOfRange(decFixed, 9, 9 + keyLen);
                                if (!MessageDigest.isEqual(echoed, txSalt)) return -1;
                                int initLen = ((decFixed[9 + keyLen] & 0xFF) << 8) | (decFixed[10 + keyLen] & 0xFF);
                                if (initLen < 0 || initLen > 0xFFFF) return -1;
                                if (initLen > 0) {
                                    byte[] eInit = new byte[initLen + 16];
                                    rawIn.readFully(eInit);
                                    pBuf = aead(rxCipher, Cipher.DECRYPT_MODE, rxKeySpec, rxNonce, eInit, 0, eInit.length);
                                    incNonceLE(rxNonce);
                                    pPos = 0; pLen = pBuf.length;
                                }
                                continue;
                            }
                            byte[] eLen = new byte[18];
                            rawIn.readFully(eLen);
                            byte[] dLen = aead(rxCipher, Cipher.DECRYPT_MODE, rxKeySpec, rxNonce, eLen, 0, 18);
                            incNonceLE(rxNonce);
                            int pl = ((dLen[0] & 0xFF) << 8) | (dLen[1] & 0xFF);
                            if (pl <= 0 || pl > 0xFFFF) return -1;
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
                @Override public void close() throws IOException { Ss2022Socket.this.close(); }
            };
        }

        private byte[] aead(Cipher c, int mode, SecretKeySpec k, byte[] n, byte[] in, int off, int len) throws Exception {
            if (isChaCha) c.init(mode, k, new IvParameterSpec(n));
            else c.init(mode, k, new GCMParameterSpec(128, n));
            return c.doFinal(in, off, len);
        }

        private int sendInitHeaders(byte[] initBuf, int initOff, int initLen) throws IOException {
            try {
                ByteArrayOutputStream baos = new ByteArrayOutputStream(1024);
                baos.write(txSalt);
                if (psks.length > 1) {
                    Cipher ecb = Cipher.getInstance("AES/ECB/NoPadding");
                    for (int i = 0; i < psks.length - 1; i++) {
                        byte[] idSub = ss2022Subkey(SS2022_IDENTITY_CTX, psks[i], txSalt, keyLen);
                        byte[] nh16 = b3Hash(psks[i + 1], 16);
                        ecb.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(idSub, "AES"));
                        baos.write(ecb.doFinal(nh16));
                    }
                }
                int padLen = 16 + RNG.nextInt(64);
                int maxInit = Math.max(0, 0x3FFF - addrHdr.length - 2 - padLen);
                int take = (initBuf != null && initLen > 0) ? Math.min(initLen, maxInit) : 0;
                int varLen = addrHdr.length + 2 + padLen + take;
                byte[] varP = new byte[varLen];
                int vp = 0;
                System.arraycopy(addrHdr, 0, varP, vp, addrHdr.length); vp += addrHdr.length;
                varP[vp++] = (byte) ((padLen >>> 8) & 0xFF);
                varP[vp++] = (byte) (padLen & 0xFF);
                byte[] pad = new byte[padLen]; RNG.nextBytes(pad);
                System.arraycopy(pad, 0, varP, vp, padLen); vp += padLen;
                if (take > 0) System.arraycopy(initBuf, initOff, varP, vp, take);

                byte[] fixP = new byte[11];
                fixP[0] = 0;
                long nowSec = System.currentTimeMillis() / 1000L;
                for (int i = 0; i < 8; i++) fixP[1 + i] = (byte) ((nowSec >>> (56 - i * 8)) & 0xFFL);
                fixP[9] = (byte) ((varLen >>> 8) & 0xFF);
                fixP[10] = (byte) (varLen & 0xFF);

                byte[] eFix = aead(txCipher, Cipher.ENCRYPT_MODE, txKeySpec, txNonce, fixP, 0, 11);
                incNonceLE(txNonce);
                byte[] eVar = aead(txCipher, Cipher.ENCRYPT_MODE, txKeySpec, txNonce, varP, 0, varLen);
                incNonceLE(txNonce);
                baos.write(eFix);
                baos.write(eVar);
                rawOut.write(baos.toByteArray());
                return take;
            } catch (Throwable t) { throw new IOException(t); }
        }

        private void writeChunk(byte[] pt, int off, int len) throws IOException {
            try {
                byte[] lb = {(byte) ((len >>> 8) & 0xFF), (byte) (len & 0xFF)};
                byte[] eLen = aead(txCipher, Cipher.ENCRYPT_MODE, txKeySpec, txNonce, lb, 0, 2);
                incNonceLE(txNonce);
                byte[] ePay = aead(txCipher, Cipher.ENCRYPT_MODE, txKeySpec, txNonce, pt, off, len);
                incNonceLE(txNonce);
                byte[] wire = new byte[eLen.length + ePay.length];
                System.arraycopy(eLen, 0, wire, 0, eLen.length);
                System.arraycopy(ePay, 0, wire, eLen.length, ePay.length);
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

    private static byte[] buildRealityCH(String sni, byte[] ephPriv, byte[] ephPub, byte[] pbk, byte[] sid8, boolean alpnH2) throws Exception {
        byte[] rnd = new byte[32]; RNG.nextBytes(rnd);
        byte[] sh = x25519(ephPriv, pbk);
        byte[] prk = hkdfExtract("HmacSHA256", 32, Arrays.copyOfRange(rnd, 0, 20), sh);
        byte[] authKey = hkdfExpand("HmacSHA256", prk, "REALITY".getBytes(StandardCharsets.US_ASCII), 32);

        ByteArrayOutputStream ex = new ByteArrayOutputStream(256);
        byte[] sb = sni.getBytes(StandardCharsets.US_ASCII);
        wU16(ex, 0x0000); wU16(ex, 5 + sb.length); wU16(ex, 3 + sb.length); ex.write(0); wU16(ex, sb.length); ex.write(sb);
        if (alpnH2) {
            wU16(ex, 0x0010); wU16(ex, 5); wU16(ex, 3); ex.write(2); ex.write('h'); ex.write('2');
        }
        wU16(ex, 0x000a); wU16(ex, 6); wU16(ex, 4); wU16(ex, 0x001d); wU16(ex, 0x0017);
        int[] sa = {0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601, 0x0807};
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

        byte[] pl = new byte[16]; pl[0] = 25; pl[1] = 1;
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

    private static Socket wrapRealityTls13(Socket raw, String sni, String pbkStr, String sidStr, int timeoutMs, boolean alpnH2) throws Exception {
        byte[] pbk = decodeB64Url32(pbkStr), sid = decodeHexSid(sidStr);
        if (pbk == null || sid == null) return null;
        raw.setSoTimeout(timeoutMs);
        byte[] ephPriv = new byte[32]; RNG.nextBytes(ephPriv);
        byte[] ephPub = x25519(ephPriv, X25519_BASE);
        byte[] chHs = buildRealityCH(sni, ephPriv, ephPub, pbk, sid, alpnH2);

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
        private long txSeq = 0L, rxSeq = 0L; private volatile boolean closed = false, rxDirectCopy = false;
        private final InputStream in; private final OutputStream out;
        void enableRxDirectCopy() { this.rxDirectCopy = true; }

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
                        if (pos < len) {
                            int cp = Math.min(len - pos, l); System.arraycopy(buf, pos, b, off, cp); pos += cp; return cp;
                        }
                        if (rxDirectCopy) return closed ? -1 : rawIn.read(b, off, l);
                        while (pos >= len) {
                            if (closed) return -1;
                            if (rxDirectCopy) return rawIn.read(b, off, l);
                            if (!nextRec()) return -1;
                        }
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
                            int cmd = sw ? 1 : 0, pl = sw ? 0 : (16 + RNG.nextInt(64));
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
                private boolean stripped = false, rxDirect = false, rxEndBlock = false, rxSpliceTls = false, uuidChk = false;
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
                        if (rxEndBlock) { rxDirect = true; if (rxSpliceTls && base instanceof Tls13Socket) ((Tls13Socket) base).enableRxDirectCopy(); return rawIn.read(b, off, len); }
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
                        if (cmd == 1 || cmd == 2) { rxEndBlock = true; if (cmd == 2) rxSpliceTls = true; }
                    }
                    int r = rawIn.read(b, off, Math.min(len, remC));
                    if (r <= 0) return -1;
                    remC -= r;
                    if (remC == 0) {
                        if (remP > 0) { try { skipN(remP); } catch (EOFException ignored) {} remP = 0; }
                        if (rxEndBlock) { rxDirect = true; if (rxSpliceTls && base instanceof Tls13Socket) ((Tls13Socket) base).enableRxDirectCopy(); }
                    }
                    return r;
                }
                @Override public void close() throws IOException { VisionSocket.this.close(); }
            };
        }
        @Override public InputStream getInputStream() { return in; }
        @Override public OutputStream getOutputStream() { return out; }
    }

    private static final class GrpcGunSocket extends Socket {
        private static final byte[] H2_PREFACE = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".getBytes(StandardCharsets.US_ASCII);
        private static final int LOCAL_WIN = 4 * 1024 * 1024;
        private static final int WU_THRESH = 1024 * 1024;
        private static final int MAX_RX_DATA_FRAME = 65536;
        private final Socket carrier;
        private final InputStream rawIn;
        private final OutputStream rawOut;
        private final String authority;
        private final String tunPath;
        private final Object wLock = new Object();
        private final Object winLock = new Object();
        private volatile boolean closed = false;
        private boolean prefaceSent = false;
        private long txConnWin = 65535L, txStreamWin = 65535L;
        private int peerInitWin = 65535, rxUnackedC = 0, rxUnackedS = 0;
        private final InputStream gIn;
        private final OutputStream gOut;

        GrpcGunSocket(Socket carrier, String authority, String serviceName) throws IOException {
            this.carrier = carrier;
            this.rawIn = new BufferedInputStream(carrier.getInputStream(), 32768);
            this.rawOut = carrier.getOutputStream();
            this.authority = (authority == null || authority.trim().isEmpty()) ? "localhost" : authority.trim();
            String s = (serviceName == null) ? "" : serviceName.trim();
            int qi = s.indexOf('?'); if (qi >= 0) s = s.substring(0, qi);
            int hi = s.indexOf('#'); if (hi >= 0) s = s.substring(0, hi);
            s = s.replace("|", "").replace(" ", "");
            while (s.startsWith("/")) s = s.substring(1);
            while (s.endsWith("/")) s = s.substring(0, s.length() - 1);
            if (s.isEmpty()) s = "GunService";
            this.tunPath = s.endsWith("/Tun") ? ("/" + s) : ("/" + s + "/Tun");
            this.gIn = new GIn();
            this.gOut = new GOut();
        }

        private static void wHpackInt(ByteArrayOutputStream o, int v, int bits, int mask) {
            int m = (1 << bits) - 1;
            if (v < m) { o.write(mask | v); }
            else {
                o.write(mask | m); v -= m;
                while (v >= 128) { o.write((v & 0x7F) | 0x80); v >>>= 7; }
                o.write(v);
            }
        }
        private static void wHpackLit(ByteArrayOutputStream o, int idx, String name, String val) {
            byte[] vb = val.getBytes(StandardCharsets.US_ASCII);
            if (idx > 0) { wHpackInt(o, idx, 4, 0x00); }
            else {
                byte[] nb = name.getBytes(StandardCharsets.US_ASCII);
                o.write(0x00); wHpackInt(o, nb.length, 7, 0x00); o.write(nb, 0, nb.length);
            }
            wHpackInt(o, vb.length, 7, 0x00); o.write(vb, 0, vb.length);
        }
        private void wFrameL(int type, int flags, int sid, byte[] p, int off, int len) throws IOException {
            byte[] h = new byte[9];
            h[0] = (byte) ((len >>> 16) & 0xFF); h[1] = (byte) ((len >>> 8) & 0xFF); h[2] = (byte) (len & 0xFF);
            h[3] = (byte) type; h[4] = (byte) flags;
            h[5] = (byte) ((sid >>> 24) & 0x7F); h[6] = (byte) ((sid >>> 16) & 0xFF);
            h[7] = (byte) ((sid >>> 8) & 0xFF); h[8] = (byte) (sid & 0xFF);
            rawOut.write(h);
            if (len > 0 && p != null) rawOut.write(p, off, len);
        }
        private static void putSet(byte[] b, int o, int id, int v) {
            b[o] = (byte) (id >>> 8); b[o + 1] = (byte) id;
            b[o + 2] = (byte) (v >>> 24); b[o + 3] = (byte) (v >>> 16); b[o + 4] = (byte) (v >>> 8); b[o + 5] = (byte) v;
        }
        private void ensurePrefaceL() throws IOException {
            if (prefaceSent) return;
            rawOut.write(H2_PREFACE);
            byte[] st = new byte[24];
            putSet(st, 0, 1, 0); putSet(st, 6, 2, 0); putSet(st, 12, 4, LOCAL_WIN); putSet(st, 18, 5, 16384);
            wFrameL(4, 0, 0, st, 0, 24);
            int ci = LOCAL_WIN - 65535;
            wFrameL(8, 0, 0, new byte[]{(byte)(ci>>>24),(byte)(ci>>>16),(byte)(ci>>>8),(byte)ci}, 0, 4);
            ByteArrayOutputStream hb = new ByteArrayOutputStream(160);
            hb.write(0x83); hb.write(0x87);
            wHpackLit(hb, 4, null, tunPath);
            wHpackLit(hb, 1, null, authority);
            wHpackLit(hb, 0, "content-type", "application/grpc");
            wHpackLit(hb, 0, "te", "trailers");
            wHpackLit(hb, 0, "user-agent", "grpc-go/1.64.0");
            byte[] hBytes = hb.toByteArray();
            wFrameL(1, 4, 1, hBytes, 0, hBytes.length);
            prefaceSent = true;
        }
        private void sendWU(int sid, int inc) {
            if (inc <= 0 || closed) return;
            byte[] w = new byte[]{(byte)((inc>>>24)&0x7F),(byte)(inc>>>16),(byte)(inc>>>8),(byte)inc};
            synchronized (wLock) { if (!closed) try { ensurePrefaceL(); wFrameL(8, 0, sid, w, 0, 4); rawOut.flush(); } catch (IOException ignored) {} }
        }
        private int takeWin(int want) throws IOException {
            long dl = System.currentTimeMillis() + 5000L;
            synchronized (winLock) {
                while (!closed) {
                    long av = Math.min(txConnWin, txStreamWin);
                    if (av >= 64L || av >= want) { int t = (int) Math.min(want, av); txConnWin -= t; txStreamWin -= t; return t; }
                    long rem = dl - System.currentTimeMillis();
                    if (rem <= 0) throw new IOException("H2 TX window timeout");
                    try { winLock.wait(Math.min(200L, rem)); } catch (InterruptedException e) { throw new IOException(e); }
                }
                throw new IOException("closed");
            }
        }
        private final class GOut extends OutputStream {
            @Override public void write(int b) throws IOException { write(new byte[]{(byte) b}, 0, 1); }
            @Override public void write(byte[] b, int off, int len) throws IOException {
                if (b == null || len <= 0) return;
                int pos = off, left = len;
                while (left > 0) {
                    int chunk = Math.min(left, 16300);
                    int vl = (chunk < 128) ? 1 : ((chunk < 16384) ? 2 : 3);
                    int want = 6 + vl + chunk;
                    int got = takeWin(want);
                    if (got < want) {
                        chunk = Math.max(1, got - 9);
                        vl = (chunk < 128) ? 1 : ((chunk < 16384) ? 2 : 3);
                        int ref = got - (6 + vl + chunk);
                        if (ref != 0) synchronized (winLock) { txConnWin += ref; txStreamWin += ref; }
                    }
                    int pLen = 1 + vl + chunk;
                    byte[] pl = new byte[5 + pLen];
                    pl[1] = (byte)(pLen>>>24); pl[2] = (byte)(pLen>>>16); pl[3] = (byte)(pLen>>>8); pl[4] = (byte)pLen;
                    int p = 5; pl[p++] = 0x0A;
                    int v = chunk; while (v >= 0x80) { pl[p++] = (byte)((v & 0x7F) | 0x80); v >>>= 7; } pl[p++] = (byte) v;
                    System.arraycopy(b, pos, pl, p, chunk);
                    synchronized (wLock) { if (closed) throw new IOException("closed"); ensurePrefaceL(); wFrameL(0, 0, 1, pl, 0, pl.length); rawOut.flush(); }
                    pos += chunk; left -= chunk;
                }
            }
            @Override public void flush() throws IOException { synchronized (wLock) { if (!closed) { ensurePrefaceL(); rawOut.flush(); } } }
            @Override public void close() throws IOException { GrpcGunSocket.this.close(); }
        }
        private final class GIn extends InputStream {
            private final byte[] h9 = new byte[9], g5 = new byte[5];
            private byte[] dBuf = new byte[16384];
            private int dPos = 0, dEnd = 0, st = 0, gPos = 0, gRem = 0, vSh = 0, fNum = 0, wType = 0, pbRem = 0;
            private long vAcc = 0L;
            private boolean eof = false;
            private void rf(byte[] dst, int o, int l) throws IOException {
                int g = 0; while (g < l) { int n = rawIn.read(dst, o + g, l - g); if (n < 0) throw new EOFException(); g += n; }
            }
            private void sk(int l) throws IOException {
                byte[] t = new byte[Math.min(l, 512)]; int rem = l;
                while (rem > 0) { int n = rawIn.read(t, 0, Math.min(rem, t.length)); if (n < 0) throw new EOFException(); rem -= n; }
            }
            private boolean nextData() throws IOException {
                if (eof) return false;
                while (!closed) {
                    int b0 = rawIn.read(); if (b0 < 0) return false;
                    h9[0] = (byte) b0; rf(h9, 1, 8);
                    int fl = ((h9[0]&0xFF)<<16)|((h9[1]&0xFF)<<8)|(h9[2]&0xFF);
                    int ft = h9[3]&0xFF, ff = h9[4]&0xFF;
                    int fs = ((h9[5]&0x7F)<<24)|((h9[6]&0xFF)<<16)|((h9[7]&0xFF)<<8)|(h9[8]&0xFF);
                    if (ft == 0) {
                        if (fl > MAX_RX_DATA_FRAME) throw new IOException("big h2 data");
                        int pad = 0, pay = fl;
                        if ((ff & 8) != 0) { int pb = rawIn.read(); if (pb < 0) return false; pad = pb & 0xFF; pay -= (1 + pad); if (pay < 0) throw new IOException("pad"); }
                        if (fs == 1 && pay > 0) {
                            if (pay > dBuf.length) dBuf = new byte[pay];
                            rf(dBuf, 0, pay); dPos = 0; dEnd = pay;
                        } else if (pay > 0) sk(pay);
                        if (pad > 0) sk(pad);
                        if (fl > 0) {
                            rxUnackedC += fl; if (rxUnackedC >= WU_THRESH) { int i = rxUnackedC; rxUnackedC = 0; sendWU(0, i); }
                            if (fs == 1) { rxUnackedS += fl; if (rxUnackedS >= WU_THRESH) { int i = rxUnackedS; rxUnackedS = 0; sendWU(1, i); } }
                        }
                        if (fs == 1 && (ff & 1) != 0) eof = true;
                        if (dEnd > dPos) return true;
                        if (eof) return false;
                    } else if (ft == 4) {
                        if (fl > 0) {
                            if (fl > 4096) throw new IOException("big h2 settings");
                            byte[] sb = new byte[fl]; rf(sb, 0, fl);
                            if ((ff & 1) == 0 && (fl % 6) == 0) {
                                for (int i = 0; i + 6 <= fl; i += 6) {
                                    int id = ((sb[i]&0xFF)<<8)|(sb[i+1]&0xFF);
                                    int val = ((sb[i+2]&0xFF)<<24)|((sb[i+3]&0xFF)<<16)|((sb[i+4]&0xFF)<<8)|(sb[i+5]&0xFF);
                                    if (id == 4 && val >= 0) synchronized (winLock) { txStreamWin += (long)val - peerInitWin; peerInitWin = val; winLock.notifyAll(); }
                                }
                            }
                        }
                        if ((ff & 1) == 0) synchronized (wLock) { if (!closed) try { ensurePrefaceL(); wFrameL(4, 1, 0, null, 0, 0); rawOut.flush(); } catch (IOException ignored) {} }
                    } else if (ft == 6) {
                        if (fl == 8) { byte[] p8 = new byte[8]; rf(p8, 0, 8); if ((ff & 1) == 0) synchronized (wLock) { if (!closed) try { ensurePrefaceL(); wFrameL(6, 1, 0, p8, 0, 8); rawOut.flush(); } catch (IOException ignored) {} } }
                        else if (fl > 0) sk(fl);
                    } else if (ft == 8) {
                        if (fl == 4) {
                            byte[] w4 = new byte[4]; rf(w4, 0, 4);
                            int inc = ((w4[0]&0x7F)<<24)|((w4[1]&0xFF)<<16)|((w4[2]&0xFF)<<8)|(w4[3]&0xFF);
                            if (inc > 0) synchronized (winLock) { if (fs == 0) txConnWin += inc; else if (fs == 1) txStreamWin += inc; winLock.notifyAll(); }
                        } else if (fl > 0) sk(fl);
                    } else if (ft == 1) {
                        if (fl > 0) sk(fl);
                        if (fs == 1 && (ff & 1) != 0) { eof = true; return false; }
                    } else if (ft == 3 || ft == 7) {
                        if (fl > 0) sk(fl);
                        if (ft == 7 || fs == 1) { eof = true; return false; }
                    } else { if (fl > 0) sk(fl); }
                }
                return false;
            }
            @Override public int read() throws IOException { byte[] b = new byte[1]; int n = read(b, 0, 1); return n < 0 ? -1 : (b[0] & 0xFF); }
            @Override public int read(byte[] b, int off, int len) throws IOException {
                if (len <= 0) return 0;
                synchronized (wLock) { if (!prefaceSent && !closed) { ensurePrefaceL(); rawOut.flush(); } }
                while (!closed) {
                    if (dPos >= dEnd && !nextData()) return -1;
                    if (st == 0) {
                        int t = Math.min(5 - gPos, dEnd - dPos);
                        System.arraycopy(dBuf, dPos, g5, gPos, t); dPos += t; gPos += t;
                        if (gPos == 5) {
                            gPos = 0; if (g5[0] != 0) throw new IOException("cmp grpc");
                            int ml = ((g5[1]&0xFF)<<24)|((g5[2]&0xFF)<<16)|((g5[3]&0xFF)<<8)|(g5[4]&0xFF);
                            if (ml < 0 || ml > 4*1024*1024) throw new IOException("ml");
                            if (ml > 0) { gRem = ml; vAcc = 0; vSh = 0; st = 1; }
                        }
                    } else if (st == 1) {
                        if (gRem <= 0) { st = 0; continue; }
                        int bv = dBuf[dPos++] & 0xFF; gRem--;
                        vAcc |= ((long)(bv & 0x7F)) << vSh; vSh += 7;
                        if (vSh > 63) throw new IOException("tag varint");
                        if ((bv & 0x80) == 0) {
                            fNum = (int)(vAcc >>> 3); wType = (int)(vAcc & 7L); vAcc = 0; vSh = 0;
                            if (wType == 2) st = 2; else if (wType == 0) st = 5;
                            else if (wType == 5) { pbRem = 4; st = 4; } else if (wType == 1) { pbRem = 8; st = 4; }
                            else throw new IOException("wt");
                        }
                    } else if (st == 2) {
                        if (gRem <= 0) throw new IOException("trunc");
                        int bv = dBuf[dPos++] & 0xFF; gRem--;
                        vAcc |= ((long)(bv & 0x7F)) << vSh; vSh += 7;
                        if (vSh > 35) throw new IOException("len varint");
                        if ((bv & 0x80) == 0) {
                            int fl = (int) vAcc; vAcc = 0; vSh = 0;
                            if (fl < 0 || fl > gRem) throw new IOException("flen");
                            if (fl == 0) st = (gRem == 0) ? 0 : 1;
                            else { pbRem = fl; st = (fNum == 1) ? 3 : 4; }
                        }
                    } else if (st == 3) {
                        int t = Math.min(len, Math.min(dEnd - dPos, pbRem));
                        System.arraycopy(dBuf, dPos, b, off, t); dPos += t; pbRem -= t; gRem -= t;
                        if (pbRem == 0) st = (gRem == 0) ? 0 : 1;
                        return t;
                    } else if (st == 4) {
                        int t = Math.min(dEnd - dPos, pbRem); dPos += t; pbRem -= t; gRem -= t;
                        if (pbRem == 0) st = (gRem == 0) ? 0 : 1;
                    } else if (st == 5) {
                        if (gRem <= 0) throw new IOException("trunc");
                        int bv = dBuf[dPos++] & 0xFF; gRem--;
                        if ((bv & 0x80) == 0) st = (gRem == 0) ? 0 : 1;
                    }
                }
                return -1;
            }
            @Override public void close() throws IOException { GrpcGunSocket.this.close(); }
        }
        @Override public InputStream getInputStream() { return gIn; }
        @Override public OutputStream getOutputStream() { return gOut; }
        @Override public boolean isConnected() { return carrier.isConnected(); }
        @Override public boolean isBound() { return carrier.isBound(); }
        @Override public boolean isClosed() { return closed || carrier.isClosed(); }
        @Override public InetAddress getInetAddress() { return carrier.getInetAddress(); }
        @Override public InetAddress getLocalAddress() { return carrier.getLocalAddress(); }
        @Override public int getPort() { return carrier.getPort(); }
        @Override public int getLocalPort() { return carrier.getLocalPort(); }
        @Override public SocketAddress getRemoteSocketAddress() { return carrier.getRemoteSocketAddress(); }
        @Override public SocketAddress getLocalSocketAddress() { return carrier.getLocalSocketAddress(); }
        @Override public void setSoTimeout(int t) throws java.net.SocketException { carrier.setSoTimeout(t); }
        @Override public int getSoTimeout() throws java.net.SocketException { return carrier.getSoTimeout(); }
        @Override public void setTcpNoDelay(boolean on) throws java.net.SocketException { carrier.setTcpNoDelay(on); }
        @Override public synchronized void close() throws IOException {
            if (!closed) { closed = true; synchronized (winLock) { winLock.notifyAll(); } try { carrier.close(); } catch (Throwable ignored) {} }
        }
    }

    private static Socket openProxyChannel(String proto, String ip, int port, String auth,
                                           String sni, String wsHost, String wsPath, String net,
                                           String destHost, int destPort, int[] rttOut, boolean isNear) throws Exception {
        Socket raw = new Socket();
        try {
            int cTo = isNear ? 4300 : 2800;
            int rTo = isNear ? 5400 : 3900;
            raw.setTcpNoDelay(true);
            long t0 = System.nanoTime();
            raw.connect(new InetSocketAddress(ip, port), cTo);
            rttOut[0] = (int) Math.max(1L, (System.nanoTime() - t0) / 1_000_000L);
            raw.setSoTimeout(rTo);

            boolean isReality = "VLESS-REALITY".equals(proto) || "VLESS-REALITY-VISION".equals(proto);
            boolean outerTls = "TROJAN-TLS".equals(proto) || "VLESS-TLS".equals(proto) || "VMESS-TLS".equals(proto);
            boolean isGrpc = "grpc".equals(net);
            String realSid = wsPath;
            String grpcSvc = wsPath;
            String grpcAuth = wsHost;
            if (isReality && isGrpc) {
                int b1 = wsPath != null ? wsPath.indexOf('|') : -1;
                if (b1 >= 0) {
                    realSid = wsPath.substring(0, b1);
                    int b2 = wsPath.indexOf('|', b1 + 1);
                    grpcSvc = (b2 >= 0) ? wsPath.substring(b1 + 1, b2) : wsPath.substring(b1 + 1);
                    String customAuth = (b2 >= 0) ? wsPath.substring(b2 + 1).trim() : "";
                    grpcAuth = customAuth.isEmpty() ? sni : customAuth;
                } else {
                    grpcSvc = "GunService";
                    grpcAuth = sni;
                }
            }
            Socket carrier = isReality ? wrapRealityTls13(raw, sni, wsHost, realSid, Math.max(rTo, 4800), isGrpc)
                    : (outerTls ? wrapStrictTls(raw, sni, port, rTo, isGrpc) : raw);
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
            } else if (isGrpc) {
                carrier = new GrpcGunSocket(carrier, grpcAuth, grpcSvc);
            }

            if (proto.startsWith("SS2022-")) {
                return new Ss2022Socket(carrier, proto, auth, destHost, destPort);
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

    private static String queryGeoViaProxy(String[] f, String geoHost, String path, boolean trace, int[] rttOut) {
        Socket proxy = null;
        SSLSocket ssl = null;
        try {
            String ip = resolvePublicIpv4(f[2]);
            if (ip == null) return "DEAD";
            boolean isPriority = f.length >= 10 && ("NEAR".equals(f[9]) || "RARE".equals(f[9]));
            proxy = openProxyChannel(f[1], ip, Integer.parseInt(f[3]), f[4], f[5], f[6], f[7], f[8], geoHost, 443, rttOut, isPriority);
            if (proxy == null) return "DEAD";
            ssl = wrapStrictTls(proxy, geoHost, 443, isPriority ? 5400 : 3400);
            OutputStream out = ssl.getOutputStream();
            out.write(("GET " + path + " HTTP/1.1\r\nHost: " + geoHost + "\r\nUser-Agent: Mozilla/5.0\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n")
                    .getBytes(StandardCharsets.US_ASCII));
            out.flush();
            ByteArrayOutputStream baos = new ByteArrayOutputStream(1024);
            byte[] buf = new byte[1024];
            InputStream in = ssl.getInputStream();
            long rdEnd = System.currentTimeMillis() + (isPriority ? 4800L : 3400L);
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
            if (trace) {
                Matcher m = TRACE_LOC.matcher(body);
                return m.find() ? m.group(1).toUpperCase(Locale.ROOT) : null;
            }
            for (String ln : body.split("\r?\n")) {
                String t = ln.trim().toUpperCase(Locale.ROOT);
                if (t.length() == 2 && t.charAt(0) >= 'A' && t.charAt(0) <= 'Z' && t.charAt(1) >= 'A' && t.charAt(1) <= 'Z') {
                    return t;
                }
            }
            return null;
        } catch (Throwable ignored) {
            return null;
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
                        if (total >= 8192) {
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
                    if (total >= 16384) {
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

    private static boolean queryGeminiAppCleanViaProxy(String[] f) {
        Socket proxy = null;
        SSLSocket ssl = null;
        try {
            String ip = resolvePublicIpv4(f[2]);
            if (ip == null) return false;
            int[] dummyRtt = {0};
            boolean isNear = f.length >= 10 && ("NEAR".equals(f[9]) || "RARE".equals(f[9]));
            String host = "gemini.google.com";
            proxy = openProxyChannel(f[1], ip, Integer.parseInt(f[3]), f[4], f[5], f[6], f[7], f[8], host, 443, dummyRtt, isNear);
            if (proxy == null) return false;
            ssl = wrapStrictTls(proxy, host, 443, 3800);
            OutputStream out = ssl.getOutputStream();
            out.write(("GET /app HTTP/1.1\r\n"
                    + "Host: " + host + "\r\n"
                    + "User-Agent: Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Mobile Safari/537.36\r\n"
                    + "Accept-Language: en-US,en;q=0.9\r\n"
                    + "Accept-Encoding: identity\r\n"
                    + "Connection: close\r\n\r\n").getBytes(StandardCharsets.US_ASCII));
            out.flush();
            ByteArrayOutputStream baos = new ByteArrayOutputStream(2048);
            byte[] buf = new byte[1024];
            InputStream in = ssl.getInputStream();
            long rdDeadline = System.currentTimeMillis() + 3600L;
            try {
                while (baos.size() < 8192 && System.currentTimeMillis() < rdDeadline) {
                    int r = in.read(buf);
                    if (r <= 0) break;
                    baos.write(buf, 0, r);
                    if (baos.size() >= 4096) {
                        String cur = new String(baos.toByteArray(), StandardCharsets.UTF_8);
                        if (cur.contains("\r\n\r\n") && !cur.startsWith("HTTP/1.1 200")) break;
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
                    loc = ln.substring(9).trim().toLowerCase(Locale.ROOT);
                    break;
                }
            }
            Matcher cGlM = CONSENT_GL_PAT.matcher(sample);
            if (cGlM.find()) {
                String cGl = cGlM.group(1).toUpperCase(Locale.ROOT);
                if (BLOCKED_CC.contains(cGl) || EU_CC.contains(cGl)) return false;
            }
            if (first.contains(" 403") || first.contains(" 451") || first.contains(" 429")
                    || loc.contains("/faq") || loc.contains("unsupported") || loc.contains("sorry")
                    || lower.contains("google.com/sorry") || lower.contains("unsupported_country")
                    || lower.contains("location is not supported")) {
                return false;
            }
            return first.contains(" 200")
                    || ((first.contains(" 301") || first.contains(" 302") || first.contains(" 307"))
                        && (loc.contains("gemini.google.com") || loc.contains("accounts.google.com") || loc.startsWith("/")));
        } catch (Throwable ignored) {
            return false;
        } finally {
            try { if (ssl != null) ssl.close(); } catch (Throwable ignored) {}
            try { if (proxy != null) proxy.close(); } catch (Throwable ignored) {}
        }
    }

    private static boolean isGoogleGeoPoisonedViaProxy(String[] f) {
        Socket proxy = null;
        SSLSocket ssl = null;
        try {
            String ip = resolvePublicIpv4(f[2]);
            if (ip == null) return false;
            int[] dummyRtt = {0};
            boolean isNear = f.length >= 10 && ("NEAR".equals(f[9]) || "RARE".equals(f[9]));
            String host = "www.google.com";
            proxy = openProxyChannel(f[1], ip, Integer.parseInt(f[3]), f[4], f[5], f[6], f[7], f[8], host, 443, dummyRtt, isNear);
            if (proxy == null) return false;
            ssl = wrapStrictTls(proxy, host, 443, 2800);
            OutputStream out = ssl.getOutputStream();
            out.write(("GET /search?q=a HTTP/1.1\r\n"
                    + "Host: www.google.com\r\n"
                    + "User-Agent: Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Mobile Safari/537.36\r\n"
                    + "Accept-Language: en-US,en;q=0.9\r\n"
                    + "Accept-Encoding: identity\r\n"
                    + "Connection: close\r\n\r\n").getBytes(StandardCharsets.US_ASCII));
            out.flush();
            ByteArrayOutputStream baos = new ByteArrayOutputStream(2048);
            byte[] buf = new byte[1024];
            InputStream in = ssl.getInputStream();
            long rdDeadline = System.currentTimeMillis() + 2600L;
            try {
                while (baos.size() < 4096 && System.currentTimeMillis() < rdDeadline) {
                    int r = in.read(buf);
                    if (r <= 0) break;
                    baos.write(buf, 0, r);
                    String cur = new String(baos.toByteArray(), StandardCharsets.UTF_8);
                    if (cur.contains("\r\n\r\n")) break;
                }
            } catch (Throwable ignored) {}
            if (baos.size() == 0) return false;
            String sample = new String(baos.toByteArray(), StandardCharsets.UTF_8);
            String first = sample.toLowerCase(Locale.ROOT).split("\r?\n", 2)[0];
            if (first.contains(" 451")) return true;
            String loc = "";
            for (String ln : sample.split("\r?\n")) {
                if (ln.isEmpty()) break;
                if (ln.toLowerCase(Locale.ROOT).startsWith("location:")) {
                    loc = ln.substring(9).trim().toLowerCase(Locale.ROOT);
                    break;
                }
            }
            if (loc.contains("pref=hkredirect") || loc.contains("google.com.hk")
                    || loc.contains("google.cn") || loc.contains("hl=zh-cn")
                    || loc.contains("google.ru") || loc.contains("google.by")
                    || loc.contains("google.com.cu") || loc.contains("google.ir")
                    || loc.contains("google.com.sy")) {
                return true;
            }
            Matcher glM = GOOGLE_GL_CI_PAT.matcher(sample);
            if (glM.find()) {
                String cGl = glM.group(1).toUpperCase(Locale.ROOT);
                if (GOOGLE_POISON_CC.contains(cGl)) return true;
            }
            return false;
        } catch (Throwable ignored) {
            return false;
        } finally {
            try { if (ssl != null) ssl.close(); } catch (Throwable ignored) {}
            try { if (proxy != null) proxy.close(); } catch (Throwable ignored) {}
        }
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
            ssl = wrapStrictTls(proxy, host, 443, 3500);
            OutputStream out = ssl.getOutputStream();
            out.write(("GET / HTTP/1.1\r\n"
                    + "Host: " + host + "\r\n"
                    + "User-Agent: Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Mobile Safari/537.36\r\n"
                    + "Accept-Language: en-US,en;q=0.9\r\n"
                    + "Accept-Encoding: identity\r\n"
                    + "Connection: close\r\n\r\n").getBytes(StandardCharsets.US_ASCII));
            out.flush();
            byte[] ytArr = new byte[98304];
            int ytLen = 0;
            InputStream in = ssl.getInputStream();
            long rdDeadline = System.currentTimeMillis() + 3000L;
            boolean checkedGl = false;
            try {
                while (ytLen < ytArr.length && System.currentTimeMillis() < rdDeadline) {
                    int r = in.read(ytArr, ytLen, Math.min(4096, ytArr.length - ytLen));
                    if (r <= 0) break;
                    int scanFrom = Math.max(0, ytLen - 64);
                    ytLen += r;
                    String win = new String(ytArr, scanFrom, ytLen - scanFrom, StandardCharsets.UTF_8);
                    if (!checkedGl) {
                        Matcher glM = CONSENT_GL_PAT.matcher(win);
                        if (glM.find()) {
                            checkedGl = true;
                            String cGl = glM.group(1).toUpperCase(Locale.ROOT);
                            if (BLOCKED_CC.contains(cGl) || EU_CC.contains(cGl)) return false;
                        }
                    }
                    Matcher ytM = YT_GL_PAT.matcher(win);
                    if (ytM.find()) {
                        String ytCc = ytM.group(1).toUpperCase(Locale.ROOT);
                        return !BLOCKED_CC.contains(ytCc) && !EU_CC.contains(ytCc);
                    }
                }
            } catch (Throwable ignored) {}
            /* MW_YT_STRICT_FAIL_CLOSED_V2 */
            if (ytLen < 128) return false;
            String headChk = new String(ytArr, 0, Math.min(ytLen, 256), StandardCharsets.US_ASCII).toLowerCase(Locale.ROOT);
            int nlIdx = headChk.indexOf(10);
            String statusLn = (nlIdx > 0) ? headChk.substring(0, nlIdx) : headChk;
            if (!statusLn.startsWith("http/1.") || statusLn.contains(" 403") || statusLn.contains(" 429") || statusLn.contains(" 451")) {
                return false;
            }
            return true;
        } catch (Throwable ignored) {
            return false;
        } finally {
            try { if (ssl != null) ssl.close(); } catch (Throwable ignored) {}
            try { if (proxy != null) proxy.close(); } catch (Throwable ignored) {}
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

        final long runStartNs = System.nanoTime();
        final ThreadFactory daemonFactory = new ThreadFactory() {
            @Override public Thread newThread(Runnable r) {
                Thread t = new Thread(r);
                t.setDaemon(true);
                return t;
            }
        };

        // Stage 1: Ultra-Fast Parallel DNS + Raw TCP Pre-Filter (eliminates ~85% dead nodes in ~30-45s)
        List<String[]> activeRows = rows;
        if (rows.size() > 2500) {
            final int totalIn = rows.size();
            final java.util.concurrent.atomic.AtomicReferenceArray<String[]> liveSlots =
                    new java.util.concurrent.atomic.AtomicReferenceArray<>(totalIn);
            int preWorkers = Math.min(640, Math.max(64, totalIn));
            ExecutorService prePool = Executors.newFixedThreadPool(preWorkers, daemonFactory);
            final CountDownLatch preLatch = new CountDownLatch(totalIn);
            final long preDeadlineNs = runStartNs + TimeUnit.SECONDS.toNanos(72);
            for (int rIdx = 0; rIdx < totalIn; rIdx++) {
                final int slotIdx = rIdx;
                final String[] row = rows.get(rIdx);
                prePool.execute(new Runnable() {
                    @Override public void run() {
                        Socket probeSock = null;
                        try {
                            if (System.nanoTime() > preDeadlineNs) return;
                            String ip = resolvePublicIpv4(row[2]);
                            if (ip == null) return;
                            int port = Integer.parseInt(row[3]);
                            boolean isPrio = row.length >= 10 && ("NEAR".equals(row[9]) || "RARE".equals(row[9]));
                            int preTo = isPrio ? 2200 : 1350;
                            probeSock = new Socket();
                            probeSock.connect(new InetSocketAddress(ip, port), preTo);
                            liveSlots.set(slotIdx, row);
                        } catch (Throwable ignored) {
                        } finally {
                            if (probeSock != null) {
                                try { probeSock.close(); } catch (Throwable ignored) {}
                            }
                            preLatch.countDown();
                        }
                    }
                });
            }
            preLatch.await(76, TimeUnit.SECONDS);
            prePool.shutdownNow();

            List<String[]> survivors = new ArrayList<>(Math.min(totalIn, 4096));
            for (int rIdx = 0; rIdx < totalIn && survivors.size() < 9000; rIdx++) {
                String[] okRow = liveSlots.get(rIdx);
                if (okRow != null) {
                    survivors.add(okRow);
                }
            }
            long preMs = (System.nanoTime() - runStartNs) / 1_000_000L;
            System.err.println("[PREFILTER] " + totalIn + " -> " + survivors.size() + " TCP-alive in " + preMs + "ms");
            activeRows = survivors;
            if (activeRows.isEmpty()) return;
        }

        // Stage 2: Deep Real-Exit + 64KB Speed + CF/AI Verification on TCP-alive nodes only
        int workers = Math.min(260, Math.max(8, activeRows.size()));
        ExecutorService pool = Executors.newFixedThreadPool(workers, daemonFactory);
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
        final CountDownLatch latch = new CountDownLatch(activeRows.size());
        final long deadlineNs = runStartNs + TimeUnit.SECONDS.toNanos(255);
        final long deepDeadlineNs = runStartNs + TimeUnit.SECONDS.toNanos(225);

        for (final String[] f : activeRows) {
            pool.execute(new Runnable() {
                @Override public void run() {
                    try {
                        if (System.nanoTime() > deadlineNs) return;
                        int[] rtt = {0};
                        String cc = queryGeoViaProxy(f, "get.geojs.io", "/v1/ip/country", false, rtt);
                        if ("DEAD".equals(cc)) return;
                        if (cc == null && System.nanoTime() < deadlineNs) {
                            cc = queryGeoViaProxy(f, "www.cloudflare.com", "/cdn-cgi/trace", true, rtt);
                            if ("DEAD".equals(cc)) return;
                        }
                        if (cc == null && System.nanoTime() < deadlineNs) {
                            cc = queryGeoViaProxy(f, "ipinfo.io", "/country", false, rtt);
                            if ("DEAD".equals(cc)) return;
                        }
                        if (cc != null && cc.length() == 2 && rtt[0] > 0 && !BLOCKED_CC.contains(cc)) {
                            int kbps = -1;
                            int cfOk = 0;
                            boolean isPriorityRow = (f.length >= 10 && ("NEAR".equals(f[9]) || "RARE".equals(f[9])));
                            boolean isPriorityBw = isPriorityRow || routedCcSet.contains(cc);
                            boolean bwAllowed = isPriorityBw
                                    ? (nearRoutedBwProbes.incrementAndGet() <= 2200 || bwProbes.incrementAndGet() <= 3800)
                                    : (bwProbes.incrementAndGet() <= 3800);
                            String[] exitIpOut = {""};
                            if (System.nanoTime() < deepDeadlineNs && bwAllowed) {
                                int[] bwCf = querySpeedAndCfViaProxy(f, exitIpOut);
                                kbps = bwCf[0];
                                cfOk = bwCf[1];
                            }
                            if (System.nanoTime() < deepDeadlineNs && isGoogleGeoPoisonedViaProxy(f)) {
                                return;
                            }

                            int aiOk = 0;
                            boolean isUs = "US".equals(cc);
                            boolean isOtherAiCc = "CA".equals(cc) || "SG".equals(cc) || "JP".equals(cc)
                                    || "AU".equals(cc) || "AE".equals(cc) || "SA".equals(cc);
                            if ((isUs || isOtherAiCc)
                                    && rtt[0] <= 420
                                    && (kbps < 0 || kbps >= 50)
                                    && System.nanoTime() < deepDeadlineNs) {
                                boolean quotaOk = isUs
                                        ? (aiUsProbes.incrementAndGet() <= 90)
                                        : (aiOtherProbes.incrementAndGet() <= 140);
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
        long elapsedSec = TimeUnit.NANOSECONDS.toSeconds(System.nanoTime() - runStartNs);
        latch.await(Math.max(30L, 265L - elapsedSec), TimeUnit.SECONDS);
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


# MW_RARE_COUNTRY_ENGINE_V4_2
_MW_SATURATED_CCS = {"US", "DE", "NL", "FR", "GB", "CA", "SG", "JP"}
MAX_RARE_CANDIDATES = 4800  # MW_WORLD_EQUAL_RARE_V11

def _mw_kw(pat: str):
    return re.compile(r"(?<![A-Za-z])(?:" + pat + r")(?![A-Za-z])", re.I)

_MW_KW_CC_PATTERNS = [
    ("AE", _mw_kw(r"UAE|DUBAI|ABU[\s_-]*DHABI|EMIRATES")),
    ("SA", _mw_kw(r"SAUDI|RIYADH|JEDDAH|DAMMAM")),
    ("QA", _mw_kw(r"QATAR|DOHA")),
    ("KW", _mw_kw(r"KUWAIT")),
    ("BH", _mw_kw(r"BAHRAIN|MANAMA")),
    ("OM", _mw_kw(r"OMAN|MUSCAT")),
    ("JO", _mw_kw(r"JORDAN|AMMAN")),
    ("LB", _mw_kw(r"LEBANON|BEIRUT")),
    ("EG", _mw_kw(r"EGYPT|CAIRO")),
    ("TR", _mw_kw(r"TURKEY|TURKIYE|ISTANBUL|ANKARA|IZMIR")),
    ("CY", _mw_kw(r"CYPRUS|NICOSIA|LIMASSOL")),
    ("GE", _mw_kw(r"GEORGIA|TBILISI")),
    ("AM", _mw_kw(r"ARMENIA|YEREVAN")),
    ("AZ", _mw_kw(r"AZERBAIJAN|BAKU")),
    ("GR", _mw_kw(r"GREECE|ATHENS")),
    ("BG", _mw_kw(r"BULGARIA|SOFIA")),
    ("RO", _mw_kw(r"ROMANIA|BUCHAREST")),
    ("HU", _mw_kw(r"HUNGARY|BUDAPEST")),
    ("CZ", _mw_kw(r"CZECHIA|CZECH|PRAGUE")),
    ("SK", _mw_kw(r"SLOVAKIA|BRATISLAVA")),
    ("SI", _mw_kw(r"SLOVENIA|LJUBLJANA")),
    ("HR", _mw_kw(r"CROATIA|ZAGREB")),
    ("RS", _mw_kw(r"SERBIA|BELGRADE")),
    ("AL", _mw_kw(r"ALBANIA|TIRANA")),
    ("BA", _mw_kw(r"BOSNIA|SARAJEVO")),
    ("MK", _mw_kw(r"MACEDONIA|SKOPJE")),
    ("MT", _mw_kw(r"MALTA")),
    ("UA", _mw_kw(r"UKRAINE|KYIV|KIEV")),
    ("MD", _mw_kw(r"MOLDOVA|CHISINAU")),
    ("PT", _mw_kw(r"PORTUGAL|LISBON")),
    ("ES", _mw_kw(r"SPAIN|MADRID|BARCELONA")),
    ("IE", _mw_kw(r"IRELAND|DUBLIN")),
    ("DK", _mw_kw(r"DENMARK|COPENHAGEN")),
    ("NO", _mw_kw(r"NORWAY|OSLO")),
    ("FI", _mw_kw(r"FINLAND|HELSINKI")),
    ("SE", _mw_kw(r"SWEDEN|STOCKHOLM")),
    ("PL", _mw_kw(r"POLAND|WARSAW")),
    ("AT", _mw_kw(r"AUSTRIA|VIENNA")),
    ("BE", _mw_kw(r"BELGIUM|BRUSSELS")),
    ("LU", _mw_kw(r"LUXEMBOURG")),
    ("IS", _mw_kw(r"ICELAND|REYKJAVIK")),
    ("LT", _mw_kw(r"LITHUANIA|VILNIUS")),
    ("LV", _mw_kw(r"LATVIA|RIGA")),
    ("EE", _mw_kw(r"ESTONIA|TALLINN")),
    ("IT", _mw_kw(r"ITALY|MILAN|ROME")),
    ("CH", _mw_kw(r"SWITZERLAND|ZURICH|GENEVA")),
    ("AU", _mw_kw(r"AUSTRALIA|SYDNEY|MELBOURNE|PERTH|BRISBANE")),
    ("NZ", _mw_kw(r"NEW[\s_-]*ZEALAND|AUCKLAND")),
    ("BR", _mw_kw(r"BRAZIL|BRASIL|SAO[\s_-]*PAULO|RIO[\s_-]*DE")),
    ("AR", _mw_kw(r"ARGENTINA|BUENOS[\s_-]*AIRES")),
    ("MX", _mw_kw(r"MEXICO|QUERETARO")),
    ("CL", _mw_kw(r"CHILE|SANTIAGO")),
    ("CO", _mw_kw(r"COLOMBIA|BOGOTA")),
    ("PE", _mw_kw(r"PERU|LIMA")),
    ("IN", _mw_kw(r"INDIA|MUMBAI|BANGALORE|CHENNAI|DELHI|HYDERABAD")),
    ("KR", _mw_kw(r"KOREA|SEOUL|BUSAN")),
    ("TW", _mw_kw(r"TAIWAN|TAIPEI")),
    ("ID", _mw_kw(r"INDONESIA|JAKARTA")),
    ("TH", _mw_kw(r"THAILAND|BANGKOK")),
    ("VN", _mw_kw(r"VIETNAM|HANOI|HO[\s_-]*CHI")),
    ("MY", _mw_kw(r"MALAYSIA|KUALA[\s_-]*LUMPUR")),
    ("PH", _mw_kw(r"PHILIPPINES|MANILA")),
    ("ZA", _mw_kw(r"SOUTH[\s_-]*AFRICA|JOHANNESBURG|CAPE[\s_-]*TOWN")),
    ("KZ", _mw_kw(r"KAZAKHSTAN|ALMATY|ASTANA")),
    ("UZ", _mw_kw(r"UZBEKISTAN|TASHKENT")),
    ("PK", _mw_kw(r"PAKISTAN|KARACHI|LAHORE")),
    ("MA", _mw_kw(r"MOROCCO|CASABLANCA")),
    ("TN", _mw_kw(r"TUNISIA|TUNIS")),
    ("DZ", _mw_kw(r"ALGERIA|ALGIERS")),
    ("NG", _mw_kw(r"NIGERIA|LAGOS")),
    ("KE", _mw_kw(r"KENYA|NAIROBI")),
    ("ME", _mw_kw(r"MONTENEGRO|PODGORICA")),
    ("BD", _mw_kw(r"BANGLADESH|DHAKA")),
    ("LK", _mw_kw(r"SRI[\s_-]*LANKA|COLOMBO")),
    ("KH", _mw_kw(r"CAMBODIA|PHNOM[\s_-]*PENH")),
    ("NP", _mw_kw(r"NEPAL|KATHMANDU")),
    ("MN", _mw_kw(r"MONGOLIA|ULAANBAATAR")),
    ("EC", _mw_kw(r"ECUADOR|QUITO|GUAYAQUIL")),
    ("UY", _mw_kw(r"URUGUAY|MONTEVIDEO")),
    ("PA", _mw_kw(r"PANAMA")),
    ("CR", _mw_kw(r"COSTA[\s_-]*RICA|SAN[\s_-]*JOSE[\s_-]*CR")),
    ("PR", _mw_kw(r"PUERTO[\s_-]*RICO|SAN[\s_-]*JUAN")),
    ("DO", _mw_kw(r"DOMINICAN|SANTO[\s_-]*DOMINGO")),
    ("GT", _mw_kw(r"GUATEMALA")),
    ("BO", _mw_kw(r"BOLIVIA|LA[\s_-]*PAZ")),
    ("PY", _mw_kw(r"PARAGUAY|ASUNCION")),
    ("GH", _mw_kw(r"GHANA|ACCRA")),
    ("TZ", _mw_kw(r"TANZANIA|DAR[\s_-]*ES")),
    ("MU", _mw_kw(r"MAURITIUS|PORT[\s_-]*LOUIS")),
    ("SN", _mw_kw(r"SENEGAL|DAKAR")),
    ("AO", _mw_kw(r"ANGOLA|LUANDA")),
    ("KG", _mw_kw(r"KYRGYZSTAN|BISHKEK")),
    ("TJ", _mw_kw(r"TAJIKISTAN|DUSHANBE")),
    ("BN", _mw_kw(r"BRUNEI")),
    ("LA", _mw_kw(r"LAOS|VIENTIANE")),
    ("BZ", _mw_kw(r"BELIZE")),
    ("NE", _mw_kw(r"NIGER|NIAMEY")),
    ("IL", _mw_kw(r"ISRAEL|TEL[\s_-]*AVIV")),
    ("US", _mw_kw(r"USA|UNITED[\s_-]*STATES|AMERICA|NEW[\s_-]*YORK|LOS[\s_-]*ANGELES|DALLAS|MIAMI|SEATTLE|CHICAGO|ASHBURN|SAN[\s_-]*JOSE")),
    ("DE", _mw_kw(r"GERMANY|FRANKFURT|NUREMBERG|FALKENSTEIN|MUNICH|BERLIN")),
    ("NL", _mw_kw(r"NETHERLANDS|AMSTERDAM|HOLLAND")),
    ("FR", _mw_kw(r"FRANCE|PARIS|MARSEILLE|GRAVELINES")),
    ("GB", _mw_kw(r"UNITED[\s_-]*KINGDOM|BRITAIN|LONDON|ENGLAND")),
    ("CA", _mw_kw(r"CANADA|TORONTO|MONTREAL|VANCOUVER")),
    ("SG", _mw_kw(r"SINGAPORE")),
    ("JP", _mw_kw(r"JAPAN|TOKYO|OSAKA")),
]

_MW_SAFE_PREFIX_CCS = {
    "AE", "SA", "QA", "KW", "BH", "OM", "JO", "LB", "EG", "TR", "CY", "GE", "AZ",
    "GR", "BG", "RO", "HU", "CZ", "SK", "SI", "HR", "RS", "BA", "MK", "MT", "UA",
    "MD", "PT", "ES", "IE", "DK", "FI", "SE", "PL", "LU", "LT", "LV", "EE", "CH",
    "AU", "NZ", "BR", "MX", "CL", "CO", "PE", "KR", "TW", "TH", "VN", "PH", "ZA",
    "KZ", "UZ", "PK", "MA", "TN", "DZ", "NG", "KE", "IL",
    "BD", "LK", "KH", "NP", "MN", "UY", "GT", "BO", "TZ", "MU", "SN", "AO", "KG", "BN",
    "US", "DE", "NL", "FR", "GB", "UK", "CA", "SG", "JP",
}
_MW_RE_TAG_PREFIX_CC = re.compile(r"^[^A-Za-z0-9@]{0,6}([A-Z]{2})(?=[\s\]\)\|\-_\d]|$)")


def _mw_cc_from_text(tag: str) -> str:
    if not tag:
        return ""
    flags = []
    i = 0
    n_len = len(tag)
    while i < n_len - 1:
        c1, c2 = ord(tag[i]), ord(tag[i + 1])
        if 0x1F1E6 <= c1 <= 0x1F1FF and 0x1F1E6 <= c2 <= 0x1F1FF:
            cc = chr(65 + c1 - 0x1F1E6) + chr(65 + c2 - 0x1F1E6)
            flags.append("GB" if cc == "UK" else cc)
            i += 2
            continue
        i += 1
    if flags:
        for cc in flags:
            if cc not in BLOCKED_COUNTRIES:
                return cc
        return flags[0]
    for cc, pat in _MW_KW_CC_PATTERNS:
        if pat.search(tag):
            return cc
    m_pre = _MW_RE_TAG_PREFIX_CC.match(tag.upper())
    if m_pre and m_pre.group(1) in _MW_SAFE_PREFIX_CCS:
        code = m_pre.group(1)
        return "GB" if code == "UK" else code
    return ""


_MW_VALID_FEED_CCS = (
    _MW_SAFE_PREFIX_CCS
    | _MW_SATURATED_CCS
    | NEAR_LOW_PING_COUNTRIES
    | EU_LOW_PING_COUNTRIES
    | {
        "AM", "IN", "ID", "MY", "IT", "AT", "NO", "IS", "BE", "AL", "AR",
        "ME", "PA", "CR", "PR", "DO", "EC", "PY", "GH", "TJ", "LA", "BZ", "NE",
    }
)
_MW_RE_URL_COUNTRY_NAME = re.compile(r"/countries/([^/?#]+?)(?:\.txt)?(?:$|[?#])", re.I)
_MW_RE_URL_COUNTRY_CC = re.compile(
    r"(?:/(?:configs|country|countries|splitted-by-country)/|v2ray-base64-)([a-zA-Z]{2})(?:/|\.txt|$)",
    re.I,
)
_MW_RE_NAME_SUFFIX_CC = re.compile(r"-([A-Z]{2})$")


def _mw_cc_from_feed_meta(name: str, url: str) -> str:
    if url:
        if "t.me/" in url.lower():
            return ""
        m_cc = _MW_RE_URL_COUNTRY_CC.search(url)
        if m_cc:
            code = m_cc.group(1).upper()
            code = "GB" if code == "UK" else code
            if code in _MW_VALID_FEED_CCS and code not in BLOCKED_COUNTRIES:
                return code
        m_nm = _MW_RE_URL_COUNTRY_NAME.search(url)
        if m_nm:
            slug = urllib.parse.unquote(m_nm.group(1)).replace("_", " ").replace("-", " ")
            code = _mw_cc_from_text(slug)
            if code and code not in BLOCKED_COUNTRIES:
                return code
    if name:
        clean_name = name.strip()
        if not clean_name.startswith(("TG-", "Sub-", "Auto")):
            m_sf = _MW_RE_NAME_SUFFIX_CC.search(clean_name)
            if m_sf:
                code = m_sf.group(1).upper()
                code = "GB" if code == "UK" else code
                if code in _MW_VALID_FEED_CCS and code not in BLOCKED_COUNTRIES:
                    return code
    return ""


def _mw_extract_hint_cc(line: str) -> str:
    h_idx = line.rfind("#")
    if h_idx >= 0 and h_idx + 1 < len(line):
        cc = _mw_cc_from_text(urllib.parse.unquote(line[h_idx + 1:]))
        if cc:
            return cc
    if line.lower().startswith("vmess://"):
        b64_part = line[8:].split("#", 1)[0].strip()
        if len(b64_part) >= 16:
            dec = b64_decode_flex(b64_part)
            if dec and '"ps"' in dec:
                try:
                    obj = json.loads(dec)
                    if isinstance(obj, dict) and obj.get("ps"):
                        return _mw_cc_from_text(str(obj["ps"]))
                except Exception:
                    pass
    return ""


# ============================================================================
# Global 3-Tier CIDR Radar (Cloud Exact AWS/OCI/GCP + Global IPv4 Binary Search)
# Rescues hidden/untagged/mislabeled EG, Gulf (no AE), and Rare Global servers
# ============================================================================
import bisect as _mw_bisect
import gzip as _mw_gzip
import heapq as _mw_heapq
import socket as _mw_sock
import struct as _mw_struct

_MW_CLOUD_REGION_TO_CC = {
    # AWS (Global Rare & Non-Saturated Regions)
    "il-central-1": "IL",
    "me-south-1": "BH", "me-central-1": "AE", "me-central-2": "SA",
    "eu-central-2": "CH", "eu-north-1": "SE", "eu-south-1": "IT", "eu-south-2": "ES", "eu-west-1": "IE",
    "sa-east-1": "BR", "af-south-1": "ZA", "ca-central-1": "CA", "ca-west-1": "CA", "mx-central-1": "MX",
    "ap-south-1": "IN", "ap-south-2": "IN", "ap-northeast-2": "KR",
    "ap-southeast-2": "AU", "ap-southeast-3": "ID", "ap-southeast-4": "AU",
    "ap-southeast-5": "MY", "ap-southeast-6": "NZ", "ap-southeast-7": "TH", "ap-east-2": "TW",
    # Oracle Cloud (OCI)
    "il-jerusalem-1": "IL",
    "me-jeddah-1": "SA", "me-riyadh-1": "SA", "me-neom-1": "SA", "me-dubai-1": "AE", "me-abudhabi-1": "AE",
    "eu-zurich-1": "CH", "eu-stockholm-1": "SE", "eu-milan-1": "IT",
    "eu-madrid-1": "ES", "eu-madrid-3": "ES", "eu-jovanovac-1": "RS",
    "sa-saopaulo-1": "BR", "sa-vinhedo-1": "BR", "sa-santiago-1": "CL",
    "sa-valparaiso-1": "CL", "sa-bogota-1": "CO", "af-johannesburg-1": "ZA",
    "ca-toronto-1": "CA", "ca-montreal-1": "CA", "mx-queretaro-1": "MX", "mx-monterrey-1": "MX",
    "ap-mumbai-1": "IN", "ap-hyderabad-1": "IN", "ap-seoul-1": "KR", "ap-chuncheon-1": "KR",
    "ap-sydney-1": "AU", "ap-melbourne-1": "AU", "ap-batam-1": "ID",
    # Google Cloud (GCP)
    "me-west1": "IL", "me-central1": "QA", "me-central2": "SA",
    "europe-north1": "FI", "europe-north2": "SE", "europe-west6": "CH",
    "europe-west8": "IT", "europe-west12": "IT", "europe-southwest1": "ES",
    "europe-central2": "PL", "europe-west1": "BE",
    "southamerica-east1": "BR", "southamerica-west1": "CL", "africa-south1": "ZA",
    "northamerica-northeast1": "CA", "northamerica-northeast2": "CA", "northamerica-south1": "MX",
    "asia-south1": "IN", "asia-south2": "IN", "asia-east1": "TW",
    "asia-northeast3": "KR", "asia-southeast2": "ID",
    "australia-southeast1": "AU", "australia-southeast2": "AU",
    # Azure / Alibaba / Huawei / Multi-Cloud Arab Regions (MW_ARAB_OMNI_HUNTER_V10)
    "uaenorth": "AE", "uaecentral": "AE", "qatarcentral": "QA", "saudiarabiacentral": "SA",
    "me-east-1": "AE", "me-riyadh": "SA", "me-saudi-arabia": "SA",
}

_MW_CLOUD_HOST_REGION_RE = re.compile(
    r"(?:^|[.\-_])(" + "|".join(sorted((re.escape(k) for k in _MW_CLOUD_REGION_TO_CC), key=len, reverse=True)) + r")(?:$|[.\-_])",
    re.I,
)

# Built-in offline fallback CIDRs (Cloud Gulf + Regional RIR blocks for EG/SA/QA/KW/BH/OM)
_MW_STATIC_CLOUD_CIDRS = (
    # AWS Bahrain (me-south-1)
    ("15.184.0.0/15", "BH"), ("157.175.0.0/16", "BH"), ("16.24.0.0/16", "BH"),
    # Oracle Cloud Saudi Arabia (Jeddah / Riyadh)
    ("158.101.224.0/20", "SA"), ("193.123.64.0/19", "SA"), ("129.151.128.0/19", "SA"),
    ("140.238.128.0/19", "SA"),
    # GCP Qatar (me-central1) & Dammam (me-central2)
    ("34.18.0.0/16", "QA"), ("34.166.0.0/16", "SA"),
    # MW_ARAB_CLOUD_CIDRS_V95: AWS UAE, Oracle UAE, Azure UAE & Qatar
    ("3.28.0.0/15", "AE"), ("51.112.0.0/16", "AE"),
    ("129.151.144.0/20", "AE"), ("144.24.208.0/20", "AE"), ("193.123.80.0/20", "AE"),
    ("20.46.128.0/18", "AE"), ("20.74.128.0/17", "AE"), ("20.21.0.0/16", "QA"),
)

_MW_STATIC_GLOBAL_CIDRS = (
    # Egypt (TE Data / WE, Vodafone EG, Orange EG, Etisalat EG)
    ("41.32.0.0/12", "EG"), ("156.192.0.0/11", "EG"), ("197.32.0.0/11", "EG"),
    ("41.128.0.0/12", "EG"), ("196.128.0.0/11", "EG"), ("102.40.0.0/13", "EG"),
    # Saudi Arabia (STC, Mobily, Zain)
    ("2.88.0.0/14", "SA"), ("5.41.0.0/16", "SA"), ("37.216.0.0/14", "SA"),
    ("188.48.0.0/13", "SA"), ("93.168.0.0/14", "SA"), ("51.36.0.0/14", "SA"),
    # Qatar (Ooredoo, Vodafone QA)
    ("37.210.0.0/15", "QA"), ("78.100.0.0/15", "QA"), ("82.148.96.0/19", "QA"),
    # Kuwait (Zain, Ooredoo, stc KW)
    ("37.36.0.0/14", "KW"), ("188.70.0.0/15", "KW"), ("94.128.0.0/15", "KW"),
    # Bahrain (Batelco, Zain, stc BH)
    ("37.131.0.0/16", "BH"), ("77.69.128.0/17", "BH"), ("89.148.0.0/17", "BH"),
    # Oman (Omantel, Ooredoo OM)
    ("5.36.0.0/15", "OM"), ("37.40.0.0/14", "OM"), ("85.154.0.0/16", "OM"),
    # MW_ARAB_ISP_CIDRS_V95: AE, JO, LB, MA, TN, DZ, PS
    ("2.48.0.0/14", "AE"), ("5.30.0.0/15", "AE"), ("86.96.0.0/14", "AE"), ("94.200.0.0/13", "AE"),
    ("37.17.192.0/18", "JO"), ("46.185.128.0/17", "JO"), ("176.29.0.0/16", "JO"),
    ("77.42.128.0/17", "LB"), ("178.135.0.0/16", "LB"), ("185.12.244.0/22", "LB"),
    ("41.140.0.0/14", "MA"), ("105.66.0.0/15", "MA"), ("160.176.0.0/14", "MA"),
    ("41.224.0.0/13", "TN"), ("197.0.0.0/13", "TN"),
    ("41.96.0.0/12", "DZ"), ("105.96.0.0/12", "DZ"), ("154.121.0.0/16", "DZ"),
    ("82.213.32.0/19", "PS"), ("188.161.0.0/16", "PS"),
)

_MW_INVALID_GEO_CCS = {"ZZ", "XX", "EU", "AP", "A1", "A2", "T1"}


def _mw_ipv4_to_u32(ip_s: str, allow_int: bool = False) -> int:
    if not ip_s:
        return -1
    if allow_int and ip_s.isdigit():
        val = int(ip_s)
        return val if 0 <= val <= 0xFFFFFFFF else -1
    if ip_s.count(".") != 3:
        return -1
    try:
        return _mw_struct.unpack("!I", _mw_sock.inet_aton(ip_s))[0]
    except OSError:
        return -1


def _mw_cidr_to_range(cidr_s: str):
    if "/" not in cidr_s:
        return None
    ip_part, pfx_part = cidr_s.split("/", 1)
    u = _mw_ipv4_to_u32(ip_part.strip(), allow_int=False)
    if u < 0:
        return None
    try:
        pfx = int(pfx_part.strip())
    except ValueError:
        return None
    if pfx < 0 or pfx > 32:
        return None
    if pfx == 0:
        return (0, 0xFFFFFFFF)
    mask = (0xFFFFFFFF << (32 - pfx)) & 0xFFFFFFFF
    start = u & mask
    end = start | (~mask & 0xFFFFFFFF)
    return (start, end)


def _mw_flatten_cidr_intervals(raw_intervals: list):
    """Flatten arbitrary overlapping (start, end, cc) intervals into strictly disjoint sorted arrays (most-specific wins)."""
    if not raw_intervals:
        return [], [], []
    raw_intervals.sort(key=lambda x: (x[0], -x[1]))

    disjoint = True
    prev_e = -1
    for s, e, _ in raw_intervals:
        if s <= prev_e:
            disjoint = False
            break
        prev_e = e

    if disjoint:
        starts, ends, ccs = [], [], []
        for s, e, cc in raw_intervals:
            if starts and ccs[-1] == cc and s == ends[-1] + 1:
                ends[-1] = e
            else:
                starts.append(s)
                ends.append(e)
                ccs.append(cc)
        return starts, ends, ccs

    pts = set()
    by_start = {}
    for s, e, cc in raw_intervals:
        pts.add(s)
        pts.add(e + 1)
        by_start.setdefault(s, []).append((e - s, e, cc))

    sorted_pts = sorted(pts)
    heap = []
    starts, ends, ccs = [], [], []
    for i in range(len(sorted_pts) - 1):
        p = sorted_pts[i]
        nxt = sorted_pts[i + 1]
        for item in by_start.get(p, ()):
            _mw_heapq.heappush(heap, item)
        while heap and heap[0][1] < p:
            _mw_heapq.heappop(heap)
        if heap and p <= nxt - 1:
            cc = heap[0][2]
            seg_e = nxt - 1
            if starts and ccs[-1] == cc and p == ends[-1] + 1:
                ends[-1] = seg_e
            else:
                starts.append(p)
                ends.append(seg_e)
                ccs.append(cc)
    return starts, ends, ccs


# MW_ARAB_OMNI_HUNTER_V10 — Non-blocked Arab target set & strict boundary domain/ccTLD detectors
_MW_ARAB_OMNI_CCS = frozenset({
    "AE", "SA", "QA", "KW", "BH", "OM", "JO", "EG",
    "LB", "MA", "TN", "DZ", "MR", "DJ", "KM", "PS",
})
_MW_ARAB_CCTLD_RE = re.compile(r"\.(ae|sa|qa|kw|bh|om|jo|eg|lb|ma|tn|dz)$", re.I)
_MW_ARAB_DOMAIN_HINT_RE = re.compile(
    r"(?:(?:^|[^a-z])(?:uae|dubai|abudhabi|saudi|riyadh|jeddah|dammam|qatar|doha|kuwait|bahrain|manama|"
    r"oman|muscat|jordan|amman|egypt|cairo|lebanon|beirut|morocco|tunisia|algeria|"
    r"arab|gulf|mena|me-central|me-south|uaenorth|qatarcentral)(?:$|[^a-z])|"
    r"\.(?:ae|sa|qa|kw|bh|om|jo|eg|lb|ma|tn|dz)(?:[:/?#]|$)|"
    r"🇦🇪|🇸🇦|🇶🇦|🇰🇼|🇧🇭|🇴🇲|🇯🇴|🇪🇬|🇱🇧|🇲🇦|🇹🇳|🇩🇿|"
    r"الإمارات|الامارات|دبي|السعودية|السعوديه|الرياض|جدة|الدمام|قطر|الدوحة|البحرين|المنامة|الكويت|عمان|مسقط|الأردن|الاردن|مصر|القاهرة|لبنان|بيروت|المغرب|تونس|الجزائر)",
    re.I,
)


def _mw_parse_rir_arab_text(txt: str) -> list:
    out = []
    for ln in txt.splitlines():
        if not ln or ln.startswith("#"):
            continue
        parts = ln.split("|")
        if len(parts) < 7:
            continue
        cc = parts[1].strip().upper()
        if parts[2] != "ipv4" or cc not in _MW_ARAB_OMNI_CCS or cc in BLOCKED_COUNTRIES:
            continue
        if parts[6].strip().lower() not in ("allocated", "assigned"):
            continue
        s_u = _mw_ipv4_to_u32(parts[3].strip(), allow_int=False)
        if s_u < 0:
            continue
        try:
            cnt = int(parts[4].strip())
        except Exception:
            continue
        if cnt > 0:
            e_u = min(0xFFFFFFFF, s_u + cnt - 1)
            out.append((s_u, e_u, cc))
    return out


def _mw_parse_rfc8805_geofeed_text(txt: str) -> list:
    out = []
    for ln in txt.splitlines():
        s = ln.strip()
        if not s or s.startswith("#"):
            continue
        parts = s.split(",")
        if len(parts) < 2:
            continue
        cidr_s = parts[0].strip()
        if not cidr_s or ":" in cidr_s:
            continue
        cc = parts[1].strip().upper()
        if len(cc) != 2 or not cc.isalpha() or cc in _MW_INVALID_GEO_CCS or cc in BLOCKED_COUNTRIES:
            continue
        if cc in _MW_SATURATED_CCS:
            continue
        rng = _mw_cidr_to_range(cidr_s)
        if rng:
            out.append((rng[0], rng[1], cc))
    return out


class _MwGlobalCidrRadar:
    def __init__(self, cloud_raw: list, global_raw: list, arab_rir_raw: list = None):
        self.c_starts, self.c_ends, self.c_ccs = _mw_flatten_cidr_intervals(cloud_raw)
        self.g_starts, self.g_ends, self.g_ccs = _mw_flatten_cidr_intervals(global_raw)
        self.a_starts, self.a_ends, self.a_ccs = _mw_flatten_cidr_intervals(arab_rir_raw or [])
        self._cache = {}

    @staticmethod
    def _bsearch(starts: list, ends: list, ccs: list, ip_u32: int) -> str:
        if not starts:
            return ""
        idx = _mw_bisect.bisect_right(starts, ip_u32) - 1
        if idx >= 0 and ip_u32 <= ends[idx]:
            return ccs[idx]
        return ""

    def lookup_host(self, host: str):
        """Return (cc, tier) where tier is 'cloud', 'global', or '' (skips CDN/Anycast & non-global IPs)."""
        h = (host or "").strip().lower().strip("[]").rstrip(".")
        if not h:
            return "", ""
        hit = self._cache.get(h)
        if hit is not None:
            return hit

        res = ("", "")
        u32 = _mw_ipv4_to_u32(h, allow_int=False)
        if u32 >= 0:
            try:
                addr = ipaddress.IPv4Address(u32)
                if addr.is_global and not _is_cdn_ip_v7(h):
                    cc = self._bsearch(self.c_starts, self.c_ends, self.c_ccs, u32)
                    if cc:
                        res = (cc, "cloud")
                    else:
                        cc = self._bsearch(self.g_starts, self.g_ends, self.g_ccs, u32)
                        if cc:
                            res = (cc, "global")
                        else:
                            cc = self._bsearch(self.a_starts, self.a_ends, self.a_ccs, u32)
                            if cc:
                                res = (cc, "global")
            except Exception:
                res = ("", "")
        else:
            m = _MW_CLOUD_HOST_REGION_RE.search(h)
            if m:
                cc = _MW_CLOUD_REGION_TO_CC.get(m.group(1).lower(), "")
                if cc:
                    res = (cc, "cloud")
            if not res[0]:
                mt = _MW_ARAB_CCTLD_RE.search(h)
                if mt:
                    cc = mt.group(1).upper()
                    if cc in _MW_ARAB_OMNI_CCS and cc not in BLOCKED_COUNTRIES:
                        res = (cc, "global")

        if len(self._cache) < 50000:
            self._cache[h] = res
        return res

    def lookup_candidate(self, cand: dict):
        rip = str(cand.get("resolved_ip") or "").strip()
        if rip:
            rc, rt = self.lookup_host(rip)
            if rc:
                return rc, rt
        h = str(cand.get("host") or "").strip()
        if not h:
            u = str(cand.get("uri") or "").strip()
            if u and not u.lower().startswith("vmess://"):
                try:
                    h = urllib.parse.urlsplit(u).hostname or ""
                except Exception:
                    h = ""
        return self.lookup_host(h)


def _mw_fetch_text_quick(url: str, timeout: int = 8) -> str:
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "MW-CIDR-Radar/1.0", "Accept-Encoding": "gzip, identity"},
    )
    with urllib.request.urlopen(req, timeout=timeout) as r:
        raw = r.read()
        if (r.headers.get("Content-Encoding") or "").lower() == "gzip" or raw[:2] == b"\x1f\x8b":
            raw = _mw_gzip.decompress(raw)
        return raw.decode("utf-8", "ignore")


def _mw_load_global_cidr_radar(offline: bool = False) -> _MwGlobalCidrRadar:
    t0 = time.time()
    cloud_raw = []
    global_raw = []

    for cidr, cc in _MW_STATIC_CLOUD_CIDRS:
        rng = _mw_cidr_to_range(cidr)
        if rng:
            cloud_raw.append((rng[0], rng[1], cc))

    if offline or os.environ.get("MW_CIDR_OFFLINE") == "1":
        for cidr, cc in _MW_STATIC_GLOBAL_CIDRS:
            rng = _mw_cidr_to_range(cidr)
            if rng:
                global_raw.append((rng[0], rng[1], cc))
        return _MwGlobalCidrRadar(cloud_raw, global_raw)

    def _pull_aws():
        out = []
        try:
            obj = json.loads(_mw_fetch_text_quick("https://ip-ranges.amazonaws.com/ip-ranges.json", 8))
            for p in (obj.get("prefixes") or []):
                cc = _MW_CLOUD_REGION_TO_CC.get(str(p.get("region") or "").lower())
                if not cc:
                    continue
                rng = _mw_cidr_to_range(str(p.get("ip_prefix") or ""))
                if rng:
                    out.append((rng[0], rng[1], cc))
        except Exception:
            pass
        return out

    def _pull_oci():
        out = []
        try:
            obj = json.loads(_mw_fetch_text_quick("https://docs.oracle.com/en-us/iaas/tools/public_ip_ranges.json", 8))
            for reg in (obj.get("regions") or []):
                cc = _MW_CLOUD_REGION_TO_CC.get(str(reg.get("region") or "").lower())
                if not cc:
                    continue
                for c in (reg.get("cidrs") or []):
                    rng = _mw_cidr_to_range(str(c.get("cidr") or ""))
                    if rng:
                        out.append((rng[0], rng[1], cc))
        except Exception:
            pass
        return out

    def _pull_gcp():
        out = []
        try:
            obj = json.loads(_mw_fetch_text_quick("https://www.gstatic.com/ipranges/cloud.json", 8))
            for p in (obj.get("prefixes") or []):
                cc = _MW_CLOUD_REGION_TO_CC.get(str(p.get("scope") or "").lower())
                if not cc:
                    continue
                rng = _mw_cidr_to_range(str(p.get("ipv4Prefix") or ""))
                if rng:
                    out.append((rng[0], rng[1], cc))
        except Exception:
            pass
        return out

    def _pull_global_csv():
        # 2026 Distribution: prioritize physical server-country (RIR + Global BGP + RFC 8805/9632 Geofeeds)
        urls = (
            ("https://github.com/sapics/ip-location-db/releases/latest/download/server-country-ipv4.csv", 6),
            ("https://github.com/sapics/ip-location-db/releases/latest/download/user-country-ipv4.csv", 6),
            ("https://cdn.jsdelivr.net/npm/@ip-location-db/geo-whois-asn-country/geo-whois-asn-country-ipv4.csv", 9),
            ("https://raw.githubusercontent.com/sapics/ip-location-db/main/geo-whois-asn-country/geo-whois-asn-country-ipv4.csv", 9),
            ("https://raw.githubusercontent.com/sapics/ip-location-db/main/iptoasn-country/iptoasn-country-ipv4.csv", 9),
        )
        for u, to_s in urls:
            try:
                txt = _mw_fetch_text_quick(u, to_s)
                if len(txt) < 10000:
                    continue
                out = []
                for ln in txt.splitlines():
                    parts = ln.split(",")
                    if len(parts) < 3:
                        continue
                    cc = parts[2].strip().upper()
                    if len(cc) != 2 or not cc.isalpha() or cc in _MW_INVALID_GEO_CCS:
                        continue
                    s_u = _mw_ipv4_to_u32(parts[0].strip(), allow_int=True)
                    e_u = _mw_ipv4_to_u32(parts[1].strip(), allow_int=True)
                    if 0 <= s_u <= e_u:
                        out.append((s_u, e_u, cc))
                if len(out) > 10000:
                    return out
            except Exception:
                continue
        return []

    def _pull_geofeeds():
        out = []
        for u in ("https://geofeed.gcore.lu/IP-Range.csv",):
            try:
                txt = _mw_fetch_text_quick(u, 6)
                if txt:
                    out.extend(_mw_parse_rfc8805_geofeed_text(txt))
            except Exception:
                continue
        return out

    def _pull_rir_url(u):
        try:
            txt = _mw_fetch_text_quick(u, 11)
            if txt:
                return _mw_parse_rir_arab_text(txt)
        except Exception:
            pass
        return []

    arab_rir_raw = []
    ex = None
    try:
        from concurrent.futures import ThreadPoolExecutor as _TPE, as_completed as _r_as_comp
        ex = _TPE(max_workers=7)
        fut_to_target = {
            ex.submit(_pull_aws): cloud_raw,
            ex.submit(_pull_oci): cloud_raw,
            ex.submit(_pull_gcp): cloud_raw,
            ex.submit(_pull_geofeeds): cloud_raw,
            ex.submit(_pull_global_csv): global_raw,
            ex.submit(_pull_rir_url, "https://ftp.ripe.net/pub/stats/ripencc/delegated-ripencc-extended-latest"): arab_rir_raw,
            ex.submit(_pull_rir_url, "https://ftp.afrinic.net/stats/afrinic/delegated-afrinic-extended-latest"): arab_rir_raw,
        }
        try:
            for fut in _r_as_comp(fut_to_target, timeout=18.0):
                try:
                    res_arr = fut.result(timeout=0.05)
                    if res_arr:
                        fut_to_target[fut].extend(res_arr)
                except Exception:
                    pass
        except Exception:
            pass
    except Exception:
        pass
    finally:
        if ex is not None:
            try:
                ex.shutdown(wait=False, cancel_futures=True)
            except TypeError:
                ex.shutdown(wait=False)

    # Keep global_raw strictly disjoint for O(N) fast-path; inject static RIR blocks only on live CSV failure
    if not global_raw:
        for cidr, cc in _MW_STATIC_GLOBAL_CIDRS:
            rng = _mw_cidr_to_range(cidr)
            if rng:
                global_raw.append((rng[0], rng[1], cc))

    radar = _MwGlobalCidrRadar(cloud_raw, global_raw, arab_rir_raw)
    print(
        f"[CIDR-RADAR] Index ready in {time.time() - t0:.2f}s "
        f"(Cloud+Geofeed={len(radar.c_starts)} | Global={len(radar.g_starts)} | ArabRIR={len(radar.a_starts)})"
    )
    return radar


def classify_hint_bucket(line: str, feed_bucket: str) -> str:
    cc = _mw_extract_hint_cc(line)
    if cc and cc not in BLOCKED_COUNTRIES:
        if cc in NEAR_LOW_PING_COUNTRIES:
            return "NEAR"
        if cc in EU_LOW_PING_COUNTRIES:
            return "EU"
        return "GLOBAL"
    if feed_bucket == "NEAR":
        return "NEAR"
    return "EU" if feed_bucket == "EU" else "GLOBAL"


def _parse_qs_raw(q: str) -> dict:
    out = {}
    for pair in (q or "").split("&"):
        if "=" not in pair:
            continue
        k, v = pair.split("=", 1)
        kl = urllib.parse.unquote(k).strip().lower()
        if kl and kl not in out:
            out[kl] = urllib.parse.unquote(v).strip()
    return out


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
            if not j_proto or not pwd or len(pwd) > 256:
                return None
            proto_lbl = "SS-AEAD"
            if j_proto.startswith("SS2022-"):
                need_klen = 16 if j_proto == "SS2022-AES128" else 32
                allow_eih = (j_proto != "SS2022-CHACHA")
                psk_parts = pwd.split(":")
                if not (1 <= len(psk_parts) <= 5) or (not allow_eih and len(psk_parts) != 1):
                    return None
                for _pp in psk_parts:
                    _c = re.sub(r"\s+", "", _pp).replace("-", "+").replace("_", "/")
                    if not _c or (len(_c) % 4) == 1:
                        return None
                    if len(_c) % 4:
                        _c += "=" * (4 - (len(_c) % 4))
                    try:
                        _dec_k = base64.b64decode(_c, validate=True)
                    except Exception:
                        return None
                    if len(_dec_k) != need_klen:
                        return None
                proto_lbl = "SS-2022"
            hp = hp.strip().rstrip("/")
            if hp.startswith("[") or ":" not in hp:
                return None
            host, port_s = hp.rsplit(":", 1)
            host = sanitize_token(host)
            port = int(port_s.strip())
            if not is_public_host(host) or not (1 <= port <= 65535):
                return None
            return {
                "proto": proto_lbl, "j_proto": j_proto, "host": host, "port": port,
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
            qs = _parse_qs_raw(q)
            sec = qs.get("security", "tls").lower().strip()
            if sec not in ("", "tls"):
                return None
            typ = qs.get("type", "tcp").lower().strip() or "tcp"
            if typ == "raw":
                typ = "tcp"
            if typ not in ("tcp", "ws", "httpupgrade", "grpc"):
                return None
            if typ == "grpc" and qs.get("mode", "").lower().strip() == "multi":
                return None
            if typ == "grpc":
                _g_auth = sanitize_token(qs.get("authority") or qs.get("host") or "")
                if _g_auth and not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]{0,250}(?::\d{1,5})?", _g_auth):
                    return None
                sni = sanitize_token(qs.get("sni") or qs.get("peer") or _g_auth or host)
                ws_host = _g_auth or sni or host
                _svc_raw = sanitize_token(qs.get("servicename") or qs.get("path") or "")
                _svc = _svc_raw.split("?", 1)[0].split("#", 1)[0].replace("|", "").replace(" ", "").strip("/")
                ws_path = _svc or "GunService"
            else:
                sni = sanitize_token(qs.get("sni") or qs.get("peer") or qs.get("host") or host)
                ws_host = sanitize_token(qs.get("host") or sni or host)
                ws_path = (sanitize_token(qs.get("path") or "/") or "/") if typ in ("ws", "httpupgrade") else ""
            if IPV4_RE.match(sni) or not sni:
                return None
            return {
                "proto": "TROJAN-TLS", "j_proto": "TROJAN-TLS", "host": host, "port": port,
                "auth": pwd, "outer_tls": True, "transport": typ,
                "sni": sni, "ws_host": ws_host, "ws_path": ws_path, "uri": line,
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
            qs = _parse_qs_raw(q)
            sec = qs.get("security", "").lower().strip()
            typ = qs.get("type", "tcp").lower().strip() or "tcp"
            if typ == "raw":
                typ = "tcp"
            flow = qs.get("flow", "").lower().strip()

            if sec == "reality":
                is_r_grpc = (typ == "grpc")
                if not is_r_grpc and typ not in ("tcp", ""):
                    return None
                if is_r_grpc:
                    if qs.get("mode", "").lower().strip() == "multi" or (flow and flow != "none"):
                        return None
                elif flow not in ("", "xtls-rprx-vision", "xtls-rprx-vision-udp443"):
                    return None
                pbk = sanitize_token(qs.get("pbk", "").strip().replace(" ", "+"))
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
                if is_r_grpc:
                    _svc_raw = sanitize_token(qs.get("servicename") or qs.get("path") or "")
                    _svc = _svc_raw.split("?", 1)[0].split("#", 1)[0].replace("|", "").replace(" ", "").strip("/") or "GunService"
                    _gauth = sanitize_token(qs.get("authority") or "").replace("|", "")
                    if _gauth and not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]{0,250}(?::\d{1,5})?", _gauth):
                        return None
                    packed_path = f"{sid}|{_svc}|{_gauth}" if _gauth else f"{sid}|{_svc}"
                    return {
                        "proto": "VLESS-REALITY", "j_proto": "VLESS-REALITY", "host": host, "port": port,
                        "auth": uuid, "outer_tls": True, "transport": "grpc",
                        "sni": sni, "ws_host": pbk, "ws_path": packed_path, "uri": line,
                        "direct": True,
                    }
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
            if typ not in ("tcp", "ws", "httpupgrade", "grpc"):
                return None
            if typ == "grpc" and qs.get("mode", "").lower().strip() == "multi":
                return None
            if typ == "grpc":
                _g_auth = sanitize_token(qs.get("authority") or qs.get("host") or "")
                if _g_auth and not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]{0,250}(?::\d{1,5})?", _g_auth):
                    return None
                sni = sanitize_token(qs.get("sni") or _g_auth or host)
                ws_host = _g_auth or sni or host
                _svc_raw = sanitize_token(qs.get("servicename") or qs.get("path") or "")
                _svc = _svc_raw.split("?", 1)[0].split("#", 1)[0].replace("|", "").replace(" ", "").strip("/")
                ws_path = _svc or "GunService"
            else:
                sni = sanitize_token(qs.get("sni") or qs.get("host") or host)
                ws_host = sanitize_token(qs.get("host") or sni or host)
                ws_path = (sanitize_token(qs.get("path") or "/") or "/") if typ in ("ws", "httpupgrade") else ""
            if IPV4_RE.match(sni) or not sni:
                return None
            return {
                "proto": "VLESS-TLS", "j_proto": "VLESS-TLS", "host": host, "port": port,
                "auth": uuid, "outer_tls": True, "transport": typ,
                "sni": sni, "ws_host": ws_host, "ws_path": ws_path, "uri": line,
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
            if net == "raw":
                net = "tcp"
            if net in ("ws", "httpupgrade"):
                if not use_tls:
                    return None
                ws_path = sanitize_token(str(obj.get("path", "/") or "/")) or "/"
            elif net == "grpc":
                if not use_tls or str(obj.get("type", "")).lower().strip() == "multi":
                    return None
                _svc_raw = sanitize_token(str(obj.get("path", "") or ""))
                ws_path = _svc_raw.split("?", 1)[0].split("#", 1)[0].replace("|", "").replace(" ", "").strip("/") or "GunService"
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
                "sni": sni, "ws_host": ws_host, "ws_path": ws_path, "uri": line,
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


def _load_admin_network_payload() -> dict:
    # MW_NETWORK_JSON_LOADER_V2: Unified ECDSA-verified loader for both local & remote network.json
    def _decode_verified_net(net_man):
        # MW_VERIFY_NET_ECDSA_V2
        if not isinstance(net_man, dict):
            return None
        net_b64 = str(net_man.get("net_b64", "")).strip()
        sig_net = str(net_man.get("sig_net", "")).strip()
        seq_net = int(net_man.get("seq", 0) or 0)
        if not (net_b64 and sig_net and seq_net > 0):
            return None
        try:
            import tempfile as _mw_tf
            _pub_b64 = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEqYswGYsF0bZHJSnUXCbqfJFNOrzOeeU7CzwZhuPdAauuvVLlXGpg1lXgc3ApkjsWjoIuVsAxXBaIlIZxBhXBGQ=="
            _pub_pem = "-----BEGIN PUBLIC KEY-----\n" + "\n".join(_pub_b64[i:i+64] for i in range(0, len(_pub_b64), 64)) + "\n-----END PUBLIC KEY-----\n"
            _sig_der = base64.urlsafe_b64decode(sig_net + "=" * (-len(sig_net) % 4))
            with _mw_tf.TemporaryDirectory(prefix="mw_net_sig_") as _td:
                _pp, _mp, _sp = os.path.join(_td, "p.pem"), os.path.join(_td, "m.bin"), os.path.join(_td, "s.der")
                with open(_pp, "w", encoding="ascii") as _f: _f.write(_pub_pem)
                with open(_mp, "wb") as _f: _f.write(f"MWVPN_NET_V1|{seq_net}|{net_b64}".encode("utf-8"))
                with open(_sp, "wb") as _f: _f.write(_sig_der)
                _vr = subprocess.run(["openssl", "dgst", "-sha256", "-verify", _pp, "-signature", _sp, _mp], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            if _vr.returncode != 0:
                return None
            dec_net = b64_decode_flex(net_b64)
            if dec_net:
                obj = json.loads(dec_net)
                if isinstance(obj, dict):
                    return obj
        except Exception:
            return None
        return None

    if os.path.isfile("network.json"):
        obj_loc = _decode_verified_net(load_json_safe("network.json", {}))
        if obj_loc is not None:
            return obj_loc
    elif os.environ.get("GITHUB_ACTIONS", "").strip().lower() == "true":
        repo = os.environ.get("GITHUB_REPOSITORY", "").strip() or "ali259516-sys/mw-vpn-updates"
        for u in (
            f"https://raw.githubusercontent.com/{repo}/main/network.json?t={int(time.time() // 30)}",
            "https://mw-ctrl-mirror.ali259516.workers.dev/network.json",
            "https://mw-ctrl-mirror2.syria148421.workers.dev/network.json",
        ):
            try:
                req = urllib.request.Request(u, headers={"User-Agent": "MW-CloudHunter/7.5"})
                with urllib.request.urlopen(req, timeout=8) as r:
                    net_man = json.loads(r.read(262144).decode("utf-8", errors="ignore"))
                obj_rem = _decode_verified_net(net_man)
                if obj_rem is not None:
                    return obj_rem
            except Exception:
                continue
    if os.path.isfile("update.json"):
        try:
            man = load_json_safe("update.json", {})
            ext_b64 = str(man.get("ext_b64", "")).strip() if isinstance(man, dict) else ""
            if ext_b64:
                dec = b64_decode_flex(ext_b64)
                if dec:
                    obj = json.loads(dec)
                    if isinstance(obj, dict):
                        return obj
        except Exception:
            pass
    return {}


def load_admin_feeds_from_update_json() -> list:
    # MW_ADMIN_FEEDS_NEAR_TAG_V2: Tag Gulf/MENA admin feeds as NEAR so BH/SA/KW/QA never starve in cloud feeder
    out = []
    near_names = {
        "bahrain": "BH", "bh": "BH", "saudi": "SA", "saudi_arabia": "SA", "sa": "SA",
        "kuwait": "KW", "kw": "KW", "qatar": "QA", "qa": "QA",
        "united_arab_emirates": "AE", "uae": "AE", "emirates": "AE", "ae": "AE",
        "oman": "OM", "om": "OM", "egypt": "EG", "eg": "EG",
        "jordan": "JO", "jo": "JO", "lebanon": "LB", "lb": "LB", "turkey": "TR", "tr": "TR",
    }
    try:
        ext = _load_admin_network_payload()
        feeds = ext.get("feeds", [])
        if isinstance(feeds, list):
            for idx, u in enumerate(feeds):
                us = str(u).strip()
                if us.startswith("https://") and "vip_clean.txt" not in us and "vip_clean.enc" not in us:
                    path = us.split("?", 1)[0].split("#", 1)[0]
                    segs = [s for s in path.split("/") if s]
                    stem = segs[-1].rsplit(".", 1)[0].lower().replace("%20", "_").replace("-", "_") if segs else ""
                    parent = segs[-2].lower().replace("%20", "_").replace("-", "_") if len(segs) >= 2 else ""
                    cc = near_names.get(stem) or (near_names.get(parent) if stem in ("all", "nodes", "sub", "configs") else None)
                    if cc:
                        out.append(("NEAR", f"AdminFeed-{idx + 1}-{cc}", us, 240))
                    else:
                        out.append(("GLOBAL", f"AdminFeed-{idx + 1}", us, 180))
    except Exception:
        pass
    return out


def load_admin_routed_countries_from_update_json() -> set:
    out = set()
    try:
        ext = _load_admin_network_payload()
        rt = ext.get("routing", {})
        if isinstance(rt, dict):
            for key in ("domain_routes", "app_routes"):
                mp = rt.get(key, {})
                if isinstance(mp, dict):
                    for raw_rule in mp.values():
                        cc = str(raw_rule or "").strip().upper().lstrip("!").strip()
                        if len(cc) == 2 and cc.isalpha() and cc != "AI" and cc not in BLOCKED_COUNTRIES:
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


# MW_PHASE1_ZERO_OVERLAP_V1
def load_ghost_route_exclusions(prefer_live: bool = False) -> dict:
    """Bidirectional Zero-Overlap Link: loads & decrypts live route-pool/route_pool.enc so main feeds NEVER overlap."""
    import time as _time
    ex = {"uris": set(), "exact": set(), "direct_hosts": set(), "direct_ips": set(), "pool_count": 0}
    pool_obj = None
    last_err = ""

    # 1) Local fresh encrypted cache (skipped when prefer_live=True for Pre-Publish Fast-Prune)
    if (not prefer_live) and os.path.isfile("prev_route_pool.enc"):
        try:
            with open("prev_route_pool.enc", "r", encoding="utf-8", errors="ignore") as lf:
                dec_loc = _decrypt_v1_ghost_pool(lf.read(2_000_000))
            obj_loc = json.loads(dec_loc) if dec_loc.startswith("{") else None
            if isinstance(obj_loc, dict) and "countries" in obj_loc:
                pool_obj = obj_loc
        except Exception as ex_loc:
            last_err = str(ex_loc)

    # 2a) Zero-cache GitHub Contents API when token is available (eliminates Fastly/raw CDN lag)
    if not isinstance(pool_obj, dict):
        repo = os.environ.get("GITHUB_REPOSITORY", "").strip() or "ali259516-sys/mw-vpn-updates"
        _gh_tok = (os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN") or "").strip()
        if _gh_tok:
            try:
                _api_u = f"https://api.github.com/repos/{repo}/contents/route_pool.enc?ref=route-pool"
                _api_req = urllib.request.Request(
                    _api_u,
                    headers={
                        "Accept": "application/vnd.github.raw+json",
                        "Authorization": f"Bearer {_gh_tok}",
                        "X-GitHub-Api-Version": "2022-11-28",
                        "User-Agent": "MW-CloudHunter/7.3",
                        "Cache-Control": "no-cache",
                    },
                )
                with urllib.request.urlopen(_api_req, timeout=14) as _ar:
                    _raw_api = _ar.read(2_000_000).decode("utf-8", errors="ignore")
                _dec_api = _decrypt_v1_ghost_pool(_raw_api)
                _obj_api = json.loads(_dec_api) if _dec_api.startswith("{") else None
                if isinstance(_obj_api, dict) and "countries" in _obj_api:
                    pool_obj = _obj_api
            except Exception as _ex_api:
                last_err = str(_ex_api)

    # 2b) Live remote encrypted route_pool.enc fallback (GitHub raw -> CF Mirror -> jsDelivr)
    if not isinstance(pool_obj, dict):
        repo = os.environ.get("GITHUB_REPOSITORY", "").strip() or "ali259516-sys/mw-vpn-updates"
        bust = int(_time.time())
        for u in (
            f"https://raw.githubusercontent.com/{repo}/route-pool/route_pool.enc?t={bust}",
            f"https://mw-ctrl-mirror.ali259516.workers.dev/route_pool.enc?t={bust}",
            f"https://mw-ctrl-mirror2.syria148421.workers.dev/route_pool.enc?t={bust}",
            f"https://cdn.jsdelivr.net/gh/{repo}@route-pool/route_pool.enc",
            f"https://fastly.jsdelivr.net/gh/{repo}@route-pool/route_pool.enc",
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

    # 2c) Fallback to local prev_route_pool.enc if prefer_live remote fetch failed
    if prefer_live and not isinstance(pool_obj, dict) and os.path.isfile("prev_route_pool.enc"):
        try:
            with open("prev_route_pool.enc", "r", encoding="utf-8", errors="ignore") as lf:
                dec_fb = _decrypt_v1_ghost_pool(lf.read(2_000_000))
            obj_fb = json.loads(dec_fb) if dec_fb.startswith("{") else None
            if isinstance(obj_fb, dict) and "countries" in obj_fb:
                pool_obj = obj_fb
        except Exception as ex_fb:
            last_err = str(ex_fb)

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
        import ipaddress as _ipaddr
        with concurrent.futures.ThreadPoolExecutor(max_workers=24) as pool:
            for h, ip in pool.map(_res_ip, list(hosts_to_res)):
                h_norm = h.strip().lower().rstrip(".")
                is_ipv4_lit = False
                if h_norm:
                    try:
                        is_ipv4_lit = (_ipaddr.ip_address(h_norm).version == 4)
                    except ValueError:
                        is_ipv4_lit = False
                # Watchdog parity: always exclude domain hostnames, IPv6 & non-CDN direct IPv4s
                if h_norm and (not is_ipv4_lit or not _is_cdn_ip_v7(h_norm)):
                    ex["direct_hosts"].add(h_norm)
                if ip and not _is_cdn_ip_v7(ip):
                    ex["direct_ips"].add(ip)
    return ex


def is_node_overlapping_ghost(node: dict, ghost_ex: dict) -> bool:
    if not ghost_ex or ghost_ex.get("pool_count", 0) <= 0:
        return False
    uri = str(node.get("uri", "")).strip()
    if uri and uri.split("#", 1)[0].strip() in ghost_ex["uris"]:
        return True
    host = str(node.get("host", "")).strip().lower().rstrip(".")
    if host and host in ghost_ex["direct_hosts"]:
        return True
    exit_ip = str(node.get("exit_ip", "")).strip()
    if exit_ip and exit_ip in ghost_ex["direct_ips"]:
        return True
    ident = _extract_uri_id_v7(uri)
    if ident:
        if ident in ghost_ex["exact"]:
            return True
        _id_h = str(ident[1] or "").strip().lower().rstrip(".")
        if _id_h in ghost_ex["direct_hosts"]:
            return True
        if _id_h in ghost_ex["direct_ips"]:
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
        ".json", ".md", ".py", ".sh", ".js", ".ts", ".png", ".jpg", ".svg", ".zip", ".gz",
        "singbox", "sing-box", "wireguard", "warp", "hysteria", "hy2", "tuic",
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
        bucket = "NEAR" if re.search(r"/(?:ae|tr|cy|gr|bg|ro|sa|qa|kw|bh|om|jo|eg|lb|ge|am|az|united_arab|uae|dubai|saudi|riyadh|qatar|doha|kuwait|bahrain|manama|oman|muscat|egypt|cairo|jordan|amman|lebanon|beirut|arab|gulf|turkey)\.", cdn_url, re.I) else "GLOBAL"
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
            f"ss2022 OR 2022-blake3 v2ray pushed:>={cutoff}",
            f"vless grpc reality configs pushed:>={cutoff}",
            f"free v2ray nodes pushed:>={cutoff}",
            f"v2ray-configs countries pushed:>={cutoff}",
            f"proxypool v2ray sub pushed:>={cutoff}",
            f"v2ray (uae OR dubai OR saudi OR qatar OR bahrain OR oman OR egypt) pushed:>={cutoff}",
            f"clash proxies (uae OR saudi OR middle-east OR arab OR egypt OR gulf) pushed:>={cutoff}",
            f"vless OR trojan (me-central OR me-south OR dubai OR riyadh OR doha) pushed:>={cutoff}",
        ]
        good_file_re = re.compile(
            r"(?:(?:^|/)(?:all|sub\d*|best|merged|valid|verified|tested|clash(?:_configs(?:_tested)?)?|proxy_configs(?:_tested)?|ss|ss2022|ss-2022|shadowsocks|grpc|reality|trojan|vmess|vless|configs?|"
            r"ae|sa|qa|kw|bh|om|jo|eg|lb|ma|tn|dz|uae|dubai|saudi|riyadh|qatar|kuwait|bahrain|oman|jordan|egypt|lebanon|morocco|tunisia|algeria|"
            r"tr|cy|ge|am|az|gr|bg|ro|de|it|fr|nl|gb|us|ca|sg|jp|au|nz|"
            r"br|mx|cl|ar|co|pe|pa|in|kr|my|th|vn|ph|id|tw|kz|za|ke|ng)\.(?:txt|sub|yaml|yml)$|"
            r"(?:^|/)(?:countries|country|splitted-by-country|location)/[^/]+(?:/proxy_configs)?\.(?:txt|sub|yaml|yml)$)",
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
                            if picked >= 8 or len(auto_map) >= MAX_AUTO_DISCOVERED_SOURCES:
                                break
                            if item.get("type") != "blob":
                                continue
                            fpath = str(item.get("path", ""))
                            fsize = int(item.get("size", 0))
                            if fsize < 600 or fsize > 1_800_000 or not good_file_re.search(fpath):
                                continue
                            cdn_u = f"https://cdn.jsdelivr.net/gh/{full_name}@{branch}/{urllib.parse.quote(fpath, safe='/')}"
                            if _register_discovered(cdn_u, max_per_repo=8):
                                picked += 1
                    except Exception:
                        continue
            except Exception:
                continue

    sources_state["last_discovery_ts"] = now_ts
    return added


_MW_DEAD_SEED_REPOS = (
    "au1rxx/free-vpn-subscriptions",
    "delta-kronecker/v2ray-config",
    "mrmohebi/xray-proxy-grabber-telegram",
    "nakutenshi/v2forge",
    "lagzian/new-configs-collector",
    "rtwo2/fastnodes",
    "soroushmirzaei/telegram-configs-collector",
)

_MW_LIVE_TREE_SOURCES = (
    # MW_LIVE_TREES_V95: Expanded multi-repo country trees
    ("SoliSpirit/v2ray-configs", "main", "Countries/", "Soli"),
    ("sakha1370/OpenRay", "main", "output/country/", "OpenRay"),
    ("ShatakVPN/ConfigForge-V2Ray", "main", "configs/", "Forge"),
    ("Danialsamadi/v2go", "main", "Splitted-By-Country/", "v2go"),
    ("cybersecplayground/V2Hive", "main", "by-country/", "V2Hive"),
    ("alireza786786/V2RAY-BREACHING-THE-BARRIERS", "main", "sub/split/countries/", "Breach"),
    ("Epodonios/v2ray-configs", "main", "Splitted-By-Country/", "Epo"),
    ("barry-far/V2ray-Config", "main", "Splitted-By-Country/", "Barry"),
)

_MW_LIVE_TREE_URL_PREFIXES = (
    "/gh/solispirit/v2ray-configs@main/countries/",
    "/gh/sakha1370/openray@main/output/country/",
    "/gh/shatakvpn/configforge-v2ray@main/configs/",
    "/gh/danialsamadi/v2go@main/splitted-by-country/",
)


def sync_live_country_trees(sources_state: dict, now_ts: int) -> list:
    '''Dynamically harvests ALL live non-blocked country files from proven GitHub repos (cached 6h).'''
    cached = sources_state.get("live_country_feeds")
    last_ts = int(sources_state.get("live_trees_ts", 0))
    if isinstance(cached, list) and cached and (now_ts - last_ts) < 6 * 3600:
        return [tuple(x) for x in cached if isinstance(x, (list, tuple)) and len(x) == 4]

    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "MW-CloudHunter/9.0",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    tok = os.environ.get("GITHUB_TOKEN", "").strip()
    if tok:
        headers["Authorization"] = f"Bearer {tok}"

    harvested = []
    seen_u = set()

    curated_extra = [
        ("GLOBAL", "4n0n-Tested", "https://cdn.jsdelivr.net/gh/4n0nymou3/multi-proxy-config-fetcher@main/configs/proxy_configs_tested.txt", 240),
        ("GLOBAL", "4n0n-Clash", "https://cdn.jsdelivr.net/gh/4n0nymou3/multi-proxy-config-fetcher@main/configs/clash_configs_tested.yaml", 220),
    ]
    for item in curated_extra:
        seen_u.add(item[2].lower())
        harvested.append(item)

    def _scan_repo(spec):
        repo, branch, prefix, label = spec
        found = []
        try:
            url = f"https://api.github.com/repos/{repo}/git/trees/{branch}?recursive=1"
            with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=14) as r:
                tree = json.loads(r.read().decode("utf-8", errors="ignore")).get("tree", [])
            for it in tree:
                if it.get("type") != "blob":
                    continue
                fpath = str(it.get("path", ""))
                fsize = int(it.get("size", 0))
                if not fpath.startswith(prefix) or fsize < 45 or fsize > 2_000_000:
                    continue
                low_p = fpath.lower()
                if label == "Forge":
                    if not re.fullmatch(r"configs/[a-z]{2}/all\.txt", low_p):
                        continue
                else:
                    if not low_p.endswith(".txt"):
                        continue
                cdn_u = f"https://cdn.jsdelivr.net/gh/{repo}@{branch}/{urllib.parse.quote(fpath, safe='/')}"
                cc = _mw_cc_from_feed_meta("", cdn_u)
                if not cc or cc in BLOCKED_COUNTRIES:
                    continue
                is_sat = cc in _MW_SATURATED_CCS
                bucket = "NEAR" if cc in NEAR_LOW_PING_COUNTRIES else ("EU" if cc in EU_LOW_PING_COUNTRIES else "GLOBAL")
                lim = 70 if is_sat else (110 if bucket == "NEAR" else 100)
                found.append((bucket, f"{label}-{cc}", cdn_u, lim))
        except Exception:
            return []
        return found

    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:
        for batch in ex.map(_scan_repo, _MW_LIVE_TREE_SOURCES):
            for item in batch:
                low_u = item[2].lower()
                if low_u not in seen_u:
                    seen_u.add(low_u)
                    harvested.append(item)

    if len(harvested) >= 40:
        sources_state["live_country_feeds"] = [list(x) for x in harvested]
        sources_state["live_trees_ts"] = now_ts
        print(f"[LIVE-TREES] Dynamically harvested {len(harvested)} live country feeds across proven repos")
        return harvested
    if isinstance(cached, list) and cached:
        return [tuple(x) for x in cached if isinstance(x, (list, tuple)) and len(x) == 4]
    return harvested



# MW_EXTERNAL_SOURCES_ENGINE_V3_2
import html as _mw_html
import threading as _mw_threading

EXTERNAL_NON_GH_FEEDS = [
    # --- Live-Verified High-Yield Telegram Channels & Non-GitHub Subscriptions (Curated V3.2.1) ---
    ("GLOBAL", "TG-PrrofilePurple", "https://t.me/s/prrofile_purple", 140),  # uniq=103/114
    ("NEAR", "TG-OutlineVpn", "https://t.me/s/outline_vpn", 140),  # uniq=101/132
    ("GLOBAL", "TG-V2rayNG3", "https://t.me/s/v2rayng3", 140),  # uniq=66/81
    ("GLOBAL", "TG-V2rayMatsuri", "https://t.me/s/v2rayng_matsuri", 140),  # uniq=46/73
    ("GLOBAL", "TG-HopeNet", "https://t.me/s/hope_net", 140),  # uniq=41/49
    ("NEAR", "TG-V2rayAlpha", "https://t.me/s/v2ray_alpha", 140),  # uniq=40/65
    ("NEAR", "TG-meliproxyy", "https://t.me/s/meliproxyy", 140),  # uniq=39/112
    ("GLOBAL", "TG-V2raySwhil", "https://t.me/s/v2ray_swhil", 140),  # uniq=36/36
    ("NEAR", "TG-MeliProxyy", "https://t.me/s/meli_proxyy", 140),  # uniq=29/46
    ("EU", "TG-SurfboardV2ray", "https://t.me/s/surfboardv2ray", 140),  # uniq=24/48
    ("GLOBAL", "TG-proxymtalpha", "https://t.me/s/proxymtalpha", 140),  # uniq=23/72
    ("GLOBAL", "TG-FreeV2rays", "https://t.me/s/freev2rays", 140),  # uniq=18/19
    ("EU", "TG-FreakConfig", "https://t.me/s/freakconfig", 140),  # uniq=14/31
    ("NEAR", "TG-V2rayOutlineIr", "https://t.me/s/v2ray_outlineir", 120),  # uniq=8/8
    ("NEAR", "TG-V2rayFreeConf", "https://t.me/s/v2ray_free_conf", 120),  # uniq=7/14
]

MAX_RECURSIVE_SUBS_PER_RUN = 45
MAX_AUTO_TG_CHANNELS = 30

_MW_HARVEST_LOCK = _mw_threading.Lock()
_MW_HARVESTED_SUBS = set()
_MW_HARVESTED_TG_CHANNELS = set()

_RE_URI_EXTRACT = re.compile(r"(?:vless|trojan|vmess|ss)://[^\s<>\"'\\`]+", re.I)
_RE_HTTP_URL = re.compile(r"https?://[^\s<>\"'\\`]+", re.I)
_RE_TG_CHAN = re.compile(r"(?:https?://)?(?:t\.me|telegram\.me)/(?:s/)?([A-Za-z][A-Za-z0-9_]{4,31})(?:/\d+)?(?![A-Za-z0-9_])", re.I)
_RE_CLASH_PROXIES = re.compile(r"^proxies\s*:", re.M)

_SUB_URL_HINTS = (
    "workers.dev/", "pages.dev/", "gitlab.com/", "codeberg.org/",
    "bitbucket.org/", "pastebin.com/raw/", "rentry.co/", "rentry.org/",
    "dpaste.com/", "paste.rs/", "/sub", "subscribe", "clash", "v2ray",
    "xray", "singbox", "sing-box", ".yaml", ".yml", ".txt", "base64",
)
_SUB_URL_BAD = (
    "t.me/", "telegram.me/", "telegram.org", "cdn-telegram", "telesco.pe",
    "youtube.com", "youtu.be", "instagram.com", "twitter.com", "x.com/",
    "facebook.com", "tiktok.com", "google.com", "play.google", "apple.com",
    "whatsapp.com", "discord.gg", "github.com/", "raw.githubusercontent.com/",
    "cdn.jsdelivr.net/", ".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg",
    ".mp4", ".mp3", ".apk", ".exe", ".zip", ".rar", ".pdf", ".css", ".js",
    "hysteria", "hy2.txt", "/hy2", "hy2.", "tuic", "/ssr", "ssr.txt", "wireguard", "/warp", "warp.txt", "juicity",
)
_TG_BAD_NAMES = {
    "share", "proxy", "socks", "addstickers", "addemoji", "addtheme",
    "joinchat", "login", "iv", "c", "s", "setlanguage", "boost", "invoice",
    "telegram", "durov", "contest", "premium", "wallet",
}
_TG_VPN_HINTS = (
    "v2ray", "vpn", "conf", "vless", "vmess", "trojan", "xray", "shadow",
    "outline", "clash", "sing", "sub", "node", "tunnel", "v2line", "nekoray",
    "hiddify", "matsuri", "mahsa", "proxy",
)


def _mw_is_safe_external_sub_url(u: str) -> bool:
    if not u or len(u) < 16 or len(u) > 260:
        return False
    if "\u2026" in u or "..." in u:
        return False
    low = u.lower()
    if not low.startswith("https://"):
        return False
    if any(b in low for b in _SUB_URL_BAD):
        return False
    if not any(h in low for h in _SUB_URL_HINTS):
        return False
    try:
        pu = urllib.parse.urlparse(u)
        host = (pu.hostname or "").lower()
        if not host or "." not in host or host in ("localhost", "127.0.0.1", "0.0.0.0"):
            return False
        try:
            ip_obj = ipaddress.ip_address(host)
            if not ip_obj.is_global or ip_obj.is_multicast:
                return False
        except ValueError:
            pass
    except Exception:
        return False
    return True


def _mw_unquote_yaml_val(v: str) -> str:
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
    if m_cmt:
        v = v[:m_cmt.start()].rstrip()
    return v


def _mw_split_flow_items(s: str) -> list:
    parts = []
    cur = []
    depth = 0
    in_q = None
    esc = False
    for ch in s:
        if esc:
            cur.append(ch)
            esc = False
            continue
        if ch == "\\" and in_q == '"':
            cur.append(ch)
            esc = True
            continue
        if in_q:
            cur.append(ch)
            if ch == in_q:
                in_q = None
            continue
        if ch in ('"', "'"):
            in_q = ch
            cur.append(ch)
            continue
        if ch in "{[":
            depth += 1
            cur.append(ch)
        elif ch in "}]":
            depth = max(0, depth - 1)
            cur.append(ch)
        elif ch == "," and depth == 0:
            parts.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
    if cur:
        parts.append("".join(cur).strip())
    return parts


def _mw_parse_flow_dict(s: str) -> dict:
    s = s.strip()
    if s.startswith("{") and s.endswith("}"):
        s = s[1:-1].strip()
    out = {}
    for item in _mw_split_flow_items(s):
        if ":" not in item:
            continue
        k, v = item.split(":", 1)
        k = _mw_unquote_yaml_val(k).strip().lower()
        v_str = v.strip()
        if v_str.startswith("{") and v_str.endswith("}"):
            out[k] = _mw_parse_flow_dict(v_str)
        else:
            out[k] = _mw_unquote_yaml_val(v_str)
    return out


def _mw_bool_val(v) -> bool:
    if isinstance(v, bool):
        return v
    return str(v or "").strip().lower() in ("true", "1", "yes", "tls")


def _mw_proxy_dict_to_uri(p: dict):
    if not isinstance(p, dict):
        return None
    ptype = str(p.get("type") or "").strip().lower()
    server = str(p.get("server") or "").strip()
    port = str(p.get("port") or "").strip()
    if not server or not port.isdigit():
        return None
    raw_name = str(p.get("name") or f"{ptype}-{server}").strip()[:48]
    name = urllib.parse.quote(raw_name, safe="")
    host_fmt = f"[{server}]" if (":" in server and not server.startswith("[")) else server

    ws_opts = p.get("ws-opts") if isinstance(p.get("ws-opts"), dict) else {}
    ws_hdrs = ws_opts.get("headers") if isinstance(ws_opts.get("headers"), dict) else {}
    grpc_opts = p.get("grpc-opts") if isinstance(p.get("grpc-opts"), dict) else {}
    reality_opts = p.get("reality-opts") if isinstance(p.get("reality-opts"), dict) else {}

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
        pbk = str(reality_opts.get("public-key") or "").strip()
        sid = str(reality_opts.get("short-id") or "").strip()
        if pbk:
            q["security"] = "reality"
            q["pbk"] = pbk
            if sid:
                q["sid"] = sid
        elif _mw_bool_val(p.get("tls")):
            q["security"] = "tls"
        else:
            q["security"] = "none"
        if sni:
            q["sni"] = sni
        if fp:
            q["fp"] = fp
        flow = str(p.get("flow") or "").strip()
        if flow:
            q["flow"] = flow
        if net == "ws":
            q["path"] = ws_path
            if ws_host:
                q["host"] = ws_host
        elif net == "grpc":
            sn = str(grpc_opts.get("grpc-service-name") or "").strip()
            if sn:
                q["serviceName"] = sn
        return f"vless://{uid}@{host_fmt}:{port}?{urllib.parse.urlencode(q)}#{name}"

    if ptype == "trojan":
        pwd = str(p.get("password") or "").strip()
        if not pwd:
            return None
        q = {"security": "tls", "type": net}
        if sni:
            q["sni"] = sni
        if fp:
            q["fp"] = fp
        if net == "ws":
            q["path"] = ws_path
            if ws_host:
                q["host"] = ws_host
        elif net == "grpc":
            sn = str(grpc_opts.get("grpc-service-name") or "").strip()
            if sn:
                q["serviceName"] = sn
        return f"trojan://{urllib.parse.quote(pwd, safe='')}@{host_fmt}:{port}?{urllib.parse.urlencode(q)}#{name}"

    if ptype == "vmess":
        uid = str(p.get("uuid") or "").strip()
        if not uid:
            return None
        aid_raw = str(p.get("alterid") if p.get("alterid") is not None else (p.get("alterId") or 0)).strip()
        obj = {
            "v": "2",
            "ps": raw_name,
            "add": server,
            "port": int(port),
            "id": uid,
            "aid": int(aid_raw) if aid_raw.isdigit() else 0,
            "scy": str(p.get("cipher") or "auto"),
            "net": net,
            "type": "none",
            "host": ws_host or sni,
            "path": ws_path if net == "ws" else str(grpc_opts.get("grpc-service-name") or ""),
            "tls": "tls" if _mw_bool_val(p.get("tls")) else "",
            "sni": sni,
        }
        b64 = base64.b64encode(json.dumps(obj, separators=(",", ":")).encode("utf-8")).decode("ascii")
        return f"vmess://{b64}"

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


def parse_clash_yaml_to_uris(raw: str, max_items: int = 400) -> list:
    uris = []
    if not raw:
        return uris
    raw = raw.lstrip("\ufeff")
    if not _RE_CLASH_PROXIES.search(raw):
        return uris
    in_proxies = False
    proxy_indent = None
    key_indent = None
    cur = None
    sub_sec = None
    sub_sec_indent = None
    sub_sub = None
    sub_sub_indent = None

    def flush_cur():
        nonlocal cur
        if cur:
            u = _mw_proxy_dict_to_uri(cur)
            if u:
                uris.append(u)
            cur = None

    for raw_ln in raw.splitlines():
        if len(uris) >= max_items:
            break
        ln = raw_ln.rstrip()
        st = ln.strip()
        if not st or st.startswith("#"):
            continue
        indent = len(ln) - len(ln.lstrip(" "))
        if not in_proxies:
            if indent == 0 and st.startswith("proxies:"):
                in_proxies = True
            continue
        if indent == 0 and not st.startswith("-"):
            flush_cur()
            break

        is_list_item = st.startswith("- ") or st == "-"
        if is_list_item:
            if proxy_indent is None:
                proxy_indent = indent
            if indent > proxy_indent:
                continue
            flush_cur()
            key_indent = None
            sub_sec = sub_sub = None
            sub_sec_indent = sub_sub_indent = None
            rest = st[2:].strip() if st.startswith("- ") else ""
            if rest.startswith("{") and rest.endswith("}"):
                d = _mw_parse_flow_dict(rest)
                u = _mw_proxy_dict_to_uri(d)
                if u:
                    uris.append(u)
                continue
            cur = {}
            if ":" in rest:
                k, v = rest.split(":", 1)
                cur[k.strip().lower()] = _mw_unquote_yaml_val(v)
            continue

        if cur is not None and ":" in st:
            k, v = st.split(":", 1)
            kl = k.strip().lower()
            vl = v.strip()
            if key_indent is None:
                key_indent = indent

            if indent <= key_indent:
                sub_sec = sub_sub = None
                sub_sec_indent = sub_sub_indent = None
                if not vl:
                    cur[kl] = {}
                    sub_sec = kl
                    sub_sec_indent = indent
                elif vl.startswith("{") and vl.endswith("}"):
                    cur[kl] = _mw_parse_flow_dict(vl)
                else:
                    cur[kl] = _mw_unquote_yaml_val(vl)
            elif sub_sec and isinstance(cur.get(sub_sec), dict):
                if sub_sub is not None and sub_sub_indent is not None and indent > sub_sub_indent and isinstance(cur[sub_sec].get(sub_sub), dict):
                    cur[sub_sec][sub_sub][kl] = _mw_unquote_yaml_val(vl)
                else:
                    sub_sub = None
                    sub_sub_indent = None
                    if not vl:
                        cur[sub_sec][kl] = {}
                        sub_sub = kl
                        sub_sub_indent = indent
                    elif vl.startswith("{") and vl.endswith("}"):
                        cur[sub_sec][kl] = _mw_parse_flow_dict(vl)
                    else:
                        cur[sub_sec][kl] = _mw_unquote_yaml_val(vl)

    flush_cur()
    return uris


def parse_singbox_json_to_uris(raw: str, max_items: int = 400) -> list:
    uris = []
    st = (raw or "").lstrip("\ufeff").strip()
    if not (st.startswith("{") and '"outbounds"' in st):
        return uris
    try:
        obj = json.loads(st)
    except Exception:
        return uris
    outbounds = obj.get("outbounds")
    if not isinstance(outbounds, list):
        return uris
    for ob in outbounds:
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
        p = {
            "name": ob.get("tag") or f"{t}-{ob.get('server', '')}",
            "type": "ss" if t == "shadowsocks" else t,
            "server": ob.get("server") or "",
            "port": ob.get("server_port") or "",
            "uuid": ob.get("uuid") or "",
            "password": ob.get("password") or "",
            "plugin": ob.get("plugin") or "",
            "cipher": ob.get("method") or ob.get("security") or "auto",
            "alterid": ob.get("alter_id", 0),
            "flow": ob.get("flow") or "",
            "network": tr.get("type") or "tcp",
            "tls": bool(tls.get("enabled", False)),
            "servername": tls.get("server_name") or "",
            "client-fingerprint": ut.get("fingerprint") or "",
            "ws-opts": {"path": tr.get("path") or "/", "headers": tr.get("headers") or {}},
            "grpc-opts": {"grpc-service-name": tr.get("service_name") or ""},
            "reality-opts": {"public-key": rl.get("public_key") or "", "short-id": rl.get("short_id") or ""},
        }
        u = _mw_proxy_dict_to_uri(p)
        if u:
            uris.append(u)
    return uris


def extract_uris_and_harvest_from_telegram_html(raw_html: str) -> list:
    if not raw_html:
        return []
    found_subs = set()
    found_tgs = set()

    for m in _RE_HTTP_URL.findall(raw_html):
        u = _mw_html.unescape(m).rstrip(").,;:]'\"")
        if _mw_is_safe_external_sub_url(u):
            found_subs.add(u)
    for ch_name in _RE_TG_CHAN.findall(raw_html):
        cl = ch_name.lower()
        if (
            cl in _TG_BAD_NAMES
            or cl.endswith("bot")
            or any(b in cl for b in ("mtproto", "adsvpn", "vpnads", "_ads", "ads_", "group", "chat", "amozesh", "shop", "store", "buy", "sell", "support", "admin", "tabligh", "panel", "_gap", "gap_"))
        ):
            continue
        if any(h in cl for h in _TG_VPN_HINTS):
            found_tgs.add(f"https://t.me/s/{cl}")

    if found_subs or found_tgs:
        with _MW_HARVEST_LOCK:
            _MW_HARVESTED_SUBS.update(found_subs)
            _MW_HARVESTED_TG_CHANNELS.update(found_tgs)

    txt = re.sub(r"<br\s*/?>", "\n", raw_html, flags=re.I)
    txt = re.sub(r"</(?:p|div|code|pre|li)>", "\n", txt, flags=re.I)
    txt = re.sub(r"<[^>]+>", "", txt)
    txt = _mw_html.unescape(txt)
    uris = []
    seen = set()
    for m in _RE_URI_EXTRACT.findall(txt):
        u = m.strip().rstrip(".,;)]}")
        if u and u not in seen:
            seen.add(u)
            uris.append(u)
    return uris


# MW_STABILITY_SHIELD_V5_2
import threading as _mw_st_threading

CIRCUIT_BREAKER_MIN_NODES = 80
CIRCUIT_BREAKER_MIN_COUNTRIES = 12
IP_REP_CACHE_TTL_SEC = 7 * 86400
IP_REP_CACHE_MAX_ENTRIES = 2500
TG_QUARANTINE_STRIKES = 3
TG_QUARANTINE_SEC = 72 * 3600
TG_AUTO_PROMOTE_MIN_NODES = 20

_MW_TG_HEALTH_LOCK = _mw_st_threading.Lock()
_MW_TG_STATS = {"checked": 0, "ok": 0, "html_anomaly": 0}
_MW_TG_RUN_RESULTS = {}  # url -> (parsed_cnt, raw_len)


def _mw_tg_reset_run_stats() -> None:
    with _MW_TG_HEALTH_LOCK:
        _MW_TG_STATS["checked"] = 0
        _MW_TG_STATS["ok"] = 0
        _MW_TG_STATS["html_anomaly"] = 0
        _MW_TG_RUN_RESULTS.clear()


def _mw_tg_record_result(url: str, parsed_cnt: int, raw_len: int) -> None:
    with _MW_TG_HEALTH_LOCK:
        if url in _MW_TG_RUN_RESULTS:
            return
        _MW_TG_STATS["checked"] += 1
        if parsed_cnt > 0:
            _MW_TG_STATS["ok"] += 1
        elif raw_len >= 30000:
            _MW_TG_STATS["html_anomaly"] += 1
        _MW_TG_RUN_RESULTS[url] = (int(parsed_cnt), int(raw_len))


# MW_PHASE3_REALITY_SNI_V11: VLESS-Reality/Vision/XHTTP Priority & SNI Diversity Shield (<=12%/SNI)
import ipaddress as _mw_p3_ipaddr
SNI_MAX_SHARE_RATIO = 0.12
REALITY_MAX_PUBLISHED = 260


def _mw_norm_sni_key(node: dict) -> str:
    """Return normalized domain SNI key for TLS/Reality diversity capping; empty for IPs/non-TLS."""
    if not isinstance(node, dict):
        return ""
    sni = str(node.get("sni") or "").strip().lower().rstrip(".")
    if not sni:
        return ""
    if sni.startswith("["):
        return ""
    if ":" in sni:
        sni = sni.split(":", 1)[0].strip().rstrip(".")
    if not sni or "." not in sni:
        return ""
    try:
        _mw_p3_ipaddr.ip_address(sni)
        return ""
    except ValueError:
        pass
    if sni.startswith("www.") and sni.count(".") >= 2:
        sni = sni[4:]
    return sni


def _mw_dpi_proto_bonus(node: dict) -> int:
    """Return effective_ms bonus (negative = preferred) for DPI-resistant transports/protocols."""
    if not isinstance(node, dict):
        return 0
    proto = str(node.get("proto") or "").upper()
    j_proto = str(node.get("j_proto") or "").upper()
    trans = str(node.get("transport") or "").lower()
    if proto == "VLESS-REALITY" and trans in ("xhttp", "splithttp"):
        return -26
    if j_proto == "VLESS-REALITY-VISION":
        return -24
    if proto in ("VLESS-REALITY", "HYSTERIA2", "VLESS-XHTTP"):
        return -14
    if trans in ("xhttp", "splithttp", "httpupgrade"):
        return -12
    if proto == "SS-2022":
        return -8
    return 0


# MW_PHASE2_GEO_ASN_TELEMETRY_V10
BEACON_TELEMETRY_URL = os.environ.get("MW_BEACON_TELEMETRY_URL", "https://mw-beacon.syria148421.workers.dev/v1/telemetry/summary").strip()
ASN_MAX_SHARE_RATIO = 0.15
ASN_CACHE_BACKFILL_BATCH = 100
BEACON_TEL_MAX_AGE_SEC = 72 * 3600
GEO_CORRIDOR_T0_CCS = frozenset({"TR", "CY", "LB", "JO", "GR", "BG", "RO", "AE", "EG", "SA", "QA", "KW", "BH", "OM", "GE", "AM", "AZ"})
GEO_CORRIDOR_T1_CCS = frozenset({"DE", "NL", "FR", "IT", "CH", "AT", "GB", "BE", "LU", "CZ", "HU", "PL", "SI", "HR", "SK"})
GEO_FAR_AMERICAS_OCEANIA_CCS = frozenset({"US", "CA", "MX", "BR", "AR", "CL", "CO", "PE", "AU", "NZ", "JP", "KR"})
_ASN_TOKEN_RE = re.compile(r"\b(AS\d{1,10})\b", re.I)


def _mw_safe_int(val, default: int = 0) -> int:
    if isinstance(val, bool) or val is None:
        return default
    try:
        return int(val)
    except Exception:
        return default


def _mw_safe_float(val, default: float = 0.0) -> float:
    if isinstance(val, bool) or val is None:
        return default
    try:
        f = float(val)
        return f if (f == f and abs(f) != float("inf")) else default
    except Exception:
        return default


def _mw_extract_asn(as_field: str) -> str:
    m = _ASN_TOKEN_RE.search(str(as_field or ""))
    return m.group(1).upper() if m else ""


def _mw_parse_ip_cache_asn(val) -> str:
    if isinstance(val, str) and ":" in val:
        parts = val.split(":")
        if len(parts) >= 3:
            return _mw_extract_asn(parts[2])
    return ""


def _mw_load_beacon_telemetry() -> dict:
    """Fetch anonymized regional RTT/success aggregates from Beacon Worker (safe silent fallback)."""
    empty = {"cc": {}, "hosts": {}, "samples": 0}
    if not BEACON_TELEMETRY_URL:
        return empty
    try:
        import urllib.request as _ureq
        req = _ureq.Request(BEACON_TELEMETRY_URL, headers={"User-Agent": "MW-CloudHunter/7.4", "Accept": "application/json", "Cache-Control": "no-cache"})
        with _ureq.urlopen(req, timeout=6) as r:
            obj = json.loads(r.read(512_000).decode("utf-8", errors="ignore"))
        if isinstance(obj, dict) and obj.get("ok"):
            cc_map = obj.get("cc") if isinstance(obj.get("cc"), dict) else {}
            h_map = obj.get("hosts") if isinstance(obj.get("hosts"), dict) else {}
            tot = max(0, _mw_safe_int(obj.get("samples"), 0))
            return {"cc": cc_map, "hosts": h_map, "samples": tot}
    except Exception:
        pass
    return empty


def _mw_geo_telemetry_adjust(cc: str, host: str, ai_ok: bool, telemetry: dict, now_sec: int | None = None) -> int:
    """Return clamped effective_ms delta (negative = preferred for Levant/MENA users, positive = penalty)."""
    import hashlib as _hl, time as _tm
    cc_u = str(cc or "").strip().upper()
    # 1) Submarine Geo-Corridor calibration countering US-runner RTT bias
    if cc_u in GEO_CORRIDOR_T0_CCS:
        delta = -95
    elif cc_u in GEO_CORRIDOR_T1_CCS:
        delta = -65
    elif cc_u in EU_LOW_PING_COUNTRIES:
        delta = -40
    elif (cc_u in GEO_FAR_AMERICAS_OCEANIA_CCS) and (not ai_ok):
        delta = 25
    else:
        delta = 0
    # 2) Real-world client telemetry loop from Beacon (safe parsing + <=72h freshness + clamp)
    if isinstance(telemetry, dict):
        cur_s = _mw_safe_int(now_sec, int(_tm.time())) if now_sec is not None else int(_tm.time())
        h_clean = str(host or "").strip().lower().rstrip(".")
        h_rec = None
        if h_clean:
            hh = _hl.sha256(h_clean.encode("utf-8", errors="ignore")).hexdigest()[:12]
            h_map = telemetry.get("hosts")
            if isinstance(h_map, dict):
                h_rec = h_map.get(hh)
        cc_map = telemetry.get("cc")
        cc_rec = cc_map.get(cc_u) if (cc_u and isinstance(cc_map, dict)) else None
        for rec, weight in ((h_rec, 1.0), (cc_rec, 0.55)):
            if not isinstance(rec, dict):
                continue
            rts = _mw_safe_int(rec.get("ts"), 0)
            if rts > 0 and cur_s > 0 and (cur_s - rts) > BEACON_TEL_MAX_AGE_SEC:
                continue
            cnt = _mw_safe_int(rec.get("n"), 0)
            if cnt < 3:
                continue
            ok_r = _mw_safe_float(rec.get("ok"), -1.0)
            avg_rtt = _mw_safe_float(rec.get("rtt"), 0.0)
            if ok_r < 0.0 or ok_r > 1.0:
                continue
            if ok_r >= 0.75 and 0.0 < avg_rtt <= 180.0:
                delta -= int(round(55 * weight))
            elif ok_r >= 0.65 and 0.0 < avg_rtt <= 280.0:
                delta -= int(round(25 * weight))
            elif ok_r < 0.35 and cnt >= 5:
                delta += int(round(120 * weight))
            elif avg_rtt >= 450.0 and cnt >= 5:
                delta += int(round(50 * weight))
    return max(-180, min(180, int(delta)))


def _mw_parse_ip_cache_val(val):
    if isinstance(val, str) and ":" in val:
        parts = val.split(":")
        if len(parts) >= 2 and parts[0] in ("0", "1", "2") and parts[1].isdigit():
            return int(parts[0]), int(parts[1])
    elif isinstance(val, (list, tuple)) and len(val) == 2:
        if not isinstance(val[0], bool) and not isinstance(val[1], bool):
            try:
                t_v, ts_v = int(val[0]), int(val[1])
                if t_v in (0, 1, 2):
                    return t_v, ts_v
            except Exception:
                return None
    return None


def _mw_prune_ip_rep_cache(cache_obj, now_ts: int) -> dict:
    if not isinstance(cache_obj, dict):
        return {}
    parsed_fresh = []
    for ip_k, val in cache_obj.items():
        if not isinstance(ip_k, str) or ip_k.count(".") != 3:
            continue
        pair = _mw_parse_ip_cache_val(val)
        if not pair:
            continue
        tier, ts = pair
        if (now_ts - ts) <= IP_REP_CACHE_TTL_SEC and ts <= now_ts + 3600:
            parsed_fresh.append((ts, ip_k, tier))
    if len(parsed_fresh) > IP_REP_CACHE_MAX_ENTRIES:
        parsed_fresh.sort(reverse=True)
        parsed_fresh = parsed_fresh[:IP_REP_CACHE_MAX_ENTRIES]
    return {ip_k: f"{tier}:{ts}" for ts, ip_k, tier in parsed_fresh}


# MW_P0_PACK1_FEEDER
def _mw_check_circuit_breaker(pub_cnt: int, cc_cnt: int, prev_lines: list, force_flag: bool = False) -> bool:
    if force_flag:
        return False
    if len(prev_lines) > 0 and pub_cnt == 0:
        return True
    if len(prev_lines) >= 30 and pub_cnt < 15:
        return True
    if len(prev_lines) < CIRCUIT_BREAKER_MIN_NODES:
        return False
    return (pub_cnt < CIRCUIT_BREAKER_MIN_NODES) or (cc_cnt < CIRCUIT_BREAKER_MIN_COUNTRIES)


def _mw_apply_tg_self_healing(sources_state: dict, seed_health: dict, auto_sources: dict, now_ts: int) -> tuple:
    """
    Returns (quarantined_now, promoted_now, html_anomaly_alert: bool).
    Protects against false quarantine if Telegram blocks the runner globally.
    """
    with _MW_TG_HEALTH_LOCK:
        tg_stats = dict(_MW_TG_STATS)
        run_res = dict(_MW_TG_RUN_RESULTS)

    ext_tg_urls = {u.lower(): u for _, _, u, _ in EXTERNAL_NON_GH_FEEDS if "t.me/s/" in u.lower()}
    auto_by_low = {u.lower(): u for u in auto_sources}
    html_anomaly_alert = (
        tg_stats["checked"] >= 5
        and tg_stats["ok"] == 0
        and tg_stats["html_anomaly"] >= 3
    )
    if html_anomaly_alert or (tg_stats["checked"] >= 5 and tg_stats["ok"] == 0):
        # Undo any quarantine set by generic loops during a runner-wide Telegram outage
        for url in run_res:
            ulow = url.lower()
            canon = ext_tg_urls.get(ulow)
            if canon and canon in seed_health and isinstance(seed_health[canon], dict):
                seed_health[canon]["quarantine_until"] = 0
                seed_health[canon]["zero_runs"] = 0
            acanon = auto_by_low.get(ulow)
            if acanon and acanon in auto_sources and isinstance(auto_sources[acanon], dict):
                auto_sources[acanon]["quarantine_until"] = 0
                auto_sources[acanon]["zero_runs"] = 0
        sources_state["seed_health"] = seed_health
        sources_state["auto_sources"] = auto_sources
        return 0, 0, html_anomaly_alert

    quarantined_now = 0
    promoted_now = 0

    for url, (cnt, _raw_len) in run_res.items():
        ulow = url.lower()
        if "t.me/s/" not in ulow:
            continue
        if ulow in ext_tg_urls:
            canon = ext_tg_urls[ulow]
            sh = dict(seed_health.get(canon, {}))
            if cnt > 0:
                sh["tg_zero_streak"] = 0
                sh["zero_runs"] = 0
                sh["quarantine_until"] = 0
                sh["last_ok"] = now_ts
            else:
                z = int(sh.get("tg_zero_streak", 0) or 0) + 1
                sh["tg_zero_streak"] = z
                if z >= TG_QUARANTINE_STRIKES:
                    sh["quarantine_until"] = now_ts + TG_QUARANTINE_SEC
                    sh["tg_zero_streak"] = 0
                    quarantined_now += 1
            seed_health[canon] = sh
        elif cnt >= TG_AUTO_PROMOTE_MIN_NODES and ulow not in auto_by_low:
            if len(auto_sources) >= MAX_AUTO_DISCOVERED_SOURCES:
                victims = [
                    (int(m.get("quarantine_until", 0) or 0), k)
                    for k, m in auto_sources.items()
                    if isinstance(m, dict) and int(m.get("quarantine_until", 0) or 0) > now_ts
                ]
                if victims:
                    victims.sort(reverse=True)
                    evicted = victims[0][1]
                    auto_sources.pop(evicted, None)
                    auto_by_low.pop(evicted.lower(), None)
            if len(auto_sources) < MAX_AUTO_DISCOVERED_SOURCES:
                ch = url.rstrip("/").rsplit("/", 1)[-1]
                lbl = "TG-Auto-" + re.sub(r"[^A-Za-z0-9]", "", ch)[:14]
                bkt = "NEAR" if any(k in ch.lower() for k in ("iran", "meli", "farsi", "arab", "turk")) else "GLOBAL"
                auto_sources[url] = {
                    "bucket": bkt,
                    "name": lbl,
                    "zero_runs": 0,
                    "ok_runs": 1,
                    "quarantine_until": 0,
                    "promoted_ts": now_ts,
                    "last_ok": now_ts,
                }
                auto_by_low[ulow] = url
                promoted_now += 1

    sources_state["seed_health"] = seed_health
    sources_state["auto_sources"] = auto_sources
    return quarantined_now, promoted_now, False


def fetch_feed(feed_tuple):
    bucket, name, url, limit = feed_tuple
    out = []
    is_tg = "t.me/s/" in url.lower()
    _tg_logged = False
    timeout_sec = 9 if is_tg else (7 if name.startswith("Sub-") else 14)
    try:
        req = urllib.request.Request(
            url,
            headers={
                "User-Agent": (
                    "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 "
                    "(KHTML, like Gecko) Chrome/126.0.0.0 Mobile Safari/537.36"
                    if is_tg
                    else "Mozilla/5.0 (X11; Linux x86_64) MaintenanceWorldVPN-Hunter/7.4"
                ),
                "Accept-Encoding": "identity",
            },
        )
        with urllib.request.urlopen(req, timeout=timeout_sec) as resp:
            raw = resp.read(2 * 1024 * 1024).decode("utf-8", errors="ignore").lstrip("\ufeff").strip()
        if not raw:
            if is_tg and not _tg_logged:
                _mw_tg_record_result(url, 0, 0)
                _tg_logged = True
            return bucket, name, url, []

        parse_cap = max(2400, limit * 12)
        lines = None
        if is_tg:
            lines = extract_uris_and_harvest_from_telegram_html(raw)
            _mw_tg_record_result(url, len(lines), len(raw))
            _tg_logged = True
        else:
            if _RE_CLASH_PROXIES.search(raw):
                lines = parse_clash_yaml_to_uris(raw, max_items=parse_cap)
            elif raw.startswith("{") and '"outbounds"' in raw:
                lines = parse_singbox_json_to_uris(raw, max_items=parse_cap)

            if not lines:
                work_raw = raw
                if "://" not in work_raw:
                    decoded = b64_decode_flex(work_raw)
                    if decoded:
                        work_raw = decoded.lstrip("\ufeff")
                if _RE_CLASH_PROXIES.search(work_raw):
                    lines = parse_clash_yaml_to_uris(work_raw, max_items=parse_cap)
                elif work_raw.lstrip().startswith("{") and '"outbounds"' in work_raw:
                    lines = parse_singbox_json_to_uris(work_raw, max_items=parse_cap)
                elif "://" in work_raw:
                    lines = work_raw.splitlines()
                else:
                    lines = []

        if not lines:
            return bucket, name, url, []

        total_lines = len(lines)
        if total_lines > 12000:
            step = total_lines / 12000.0
            scan_lines = [lines[int(i * step)] for i in range(12000)]
        else:
            scan_lines = lines

        feed_cc = _mw_cc_from_feed_meta(name, url)
        is_dedicated_rare_feed = bool(feed_cc and feed_cc not in _MW_SATURATED_CCS)
        per_rare_cc_cap = min(max(limit, 180), 260) if is_dedicated_rare_feed else 45
        per_sat_cc_cap = 32 if (feed_cc in _MW_SATURATED_CCS) else 16
        max_unk_compatible = max(1800, limit * 8)

        import html as _html_unesc
        _ext_cdn_fn = globals().get("_is_cdn_ip_v7")

        def _is_cf_cdn_ipv4(ip_s: str) -> bool:
            if not IPV4_RE.match(ip_s):
                return False
            if callable(_ext_cdn_fn):
                try:
                    if _ext_cdn_fn(ip_s):
                        return True
                except Exception:
                    pass
            try:
                p0, p1 = int(ip_s.split(".", 2)[0]), int(ip_s.split(".", 2)[1])
            except Exception:
                return False
            return (
                (p0 == 104 and 16 <= p1 <= 31)
                or (p0 == 172 and 64 <= p1 <= 71)
                or (p0 == 162 and p1 in (158, 159))
                or (p0 == 188 and p1 == 114)
                or (p0 == 198 and p1 == 41)
                or (p0 == 141 and p1 == 101)
                or (p0 == 108 and p1 == 162)
                or (p0 == 173 and p1 == 245)
                or (p0 == 190 and p1 == 93)
                or (p0 == 197 and p1 == 234)
                or (p0 == 103 and p1 in (21, 22, 31))
            )

        def _extract_backend_host(pn: dict, raw_uri: str) -> str:
            for _k in ("j_wshost", "ws_host", "wshost", "wsHost", "j_sni", "sni"):
                _v = str(pn.get(_k, "") or "").lower().strip()
                if _v and not IPV4_RE.match(_v):
                    return _v
            _m = re.search(r"[?&](?:host|sni|peer)=([^&#]+)", raw_uri, re.I)
            if _m:
                _v = urllib.parse.unquote(_m.group(1)).lower().strip()
                if _v and not IPV4_RE.match(_v):
                    return _v
            return ""

        def _is_cf_worker_node(pn: dict, raw_uri: str) -> bool:
            for _k, _v in pn.items():
                if _k == "uri" or not isinstance(_v, str):
                    continue
                _vl = _v.lower().strip()
                if ".workers.dev" in _vl or ".pages.dev" in _vl:
                    return True
            _lo_u = raw_uri.split("#", 1)[0].lower()
            return ".workers.dev" in _lo_u or ".pages.dev" in _lo_u

        def _cdn_clone_key(pn: dict, raw_uri: str):
            _h = str(pn.get("host", "") or "").lower().strip()
            if not (_h and _is_cf_cdn_ipv4(_h)):
                return None
            _bhost = _extract_backend_host(pn, raw_uri)
            if not _bhost:
                return None
            _auth = ""
            for _ak in ("j_auth", "auth", "uuid", "id", "password"):
                _av = str(pn.get(_ak, "") or "").strip()
                if _av:
                    _auth = _av
                    break
            if not _auth and "@" in raw_uri:
                _auth = raw_uri.split("://", 1)[-1].split("@", 1)[0].strip()
            return (str(pn.get("proto") or ""), _auth[:40], _bhost)

        proto_fast_lines = []
        ss22_fast_cnt = 0
        grpc_fast_cnt = 0
        rare_by_cc = {}
        sat_by_cc = {}
        unknown_lines = []
        blocked_hint_lines = []
        parsed_cache = {}
        seen_scan_lns = set()
        cdn_backend_counts = {}
        worker_demoted_cnt = 0
        for raw_ln in scan_lines:
            ln = raw_ln.strip().lstrip("\ufeff")
            if not ln:
                continue
            if "&amp;" in ln:
                ln = _html_unesc.unescape(ln)
            if ln in seen_scan_lns:
                continue
            lo_ln = ln.lower()
            if not lo_ln.startswith(("vless://", "trojan://", "vmess://", "ss://")):
                continue
            seen_scan_lns.add(ln)
            cc = _mw_extract_hint_cc(ln)
            if (not cc or cc in BLOCKED_COUNTRIES) and feed_cc:
                cc = feed_cc
            # Priority-0 Fast Capture: never drop SS-2022 or gRPC due to saturated-country caps
            _is_ss22_hit = lo_ln.startswith("ss://") and ("2022-blake3-" in lo_ln or "MjAyMi1ibGFrZTMt" in ln)
            _is_grpc_hit = ("type=grpc" in lo_ln) and lo_ln.startswith(("vless://", "trojan://"))
            if (_is_ss22_hit or _is_grpc_hit) and cc not in BLOCKED_COUNTRIES:
                if (_is_ss22_hit and ss22_fast_cnt < 45) or (_is_grpc_hit and grpc_fast_cnt < 45):
                    p_node = parse_compatible_node(ln)
                    if p_node is not None and not _is_cf_worker_node(p_node, ln):
                        _ck = _cdn_clone_key(p_node, ln)
                        if _ck is not None:
                            _cnt = cdn_backend_counts.get(_ck, 0)
                            if _cnt >= 2:
                                continue
                            cdn_backend_counts[_ck] = _cnt + 1
                        parsed_cache[ln] = p_node
                        proto_fast_lines.append((ln, cc or ""))
                        if p_node.get("proto") == "SS-2022":
                            ss22_fast_cnt += 1
                        elif p_node.get("transport") == "grpc":
                            grpc_fast_cnt += 1
                        continue
            if cc in BLOCKED_COUNTRIES:
                if len(blocked_hint_lines) >= 30:
                    continue
                p_node = parse_compatible_node(ln)
                if p_node is None:
                    continue
                parsed_cache[ln] = p_node
                blocked_hint_lines.append((ln, ""))
            elif cc:
                if cc not in _MW_SATURATED_CCS:
                    lst = rare_by_cc.setdefault(cc, [])
                    if len(lst) >= per_rare_cc_cap:
                        continue
                    p_node = parse_compatible_node(ln)
                    if p_node is None:
                        continue
                    if _is_cf_worker_node(p_node, ln):
                        # Workers/Pages always exit near the runner (US/EU), never hog RARE-LANE
                        if worker_demoted_cnt < 24 and len(unknown_lines) < max_unk_compatible:
                            worker_demoted_cnt += 1
                            parsed_cache[ln] = p_node
                            unknown_lines.append((ln, ""))
                        continue
                    _ck = _cdn_clone_key(p_node, ln)
                    if _ck is not None:
                        _cnt = cdn_backend_counts.get(_ck, 0)
                        if _cnt >= 2:
                            continue
                        cdn_backend_counts[_ck] = _cnt + 1
                    parsed_cache[ln] = p_node
                    lst.append((ln, cc))
                else:
                    lst = sat_by_cc.setdefault(cc, [])
                    if len(lst) >= per_sat_cc_cap:
                        continue
                    p_node = parse_compatible_node(ln)
                    if p_node is None:
                        continue
                    _ck = _cdn_clone_key(p_node, ln)
                    if _ck is not None:
                        _cnt = cdn_backend_counts.get(_ck, 0)
                        if _cnt >= 2:
                            continue
                        cdn_backend_counts[_ck] = _cnt + 1
                    parsed_cache[ln] = p_node
                    lst.append((ln, cc))
            else:
                if len(unknown_lines) >= max_unk_compatible:
                    continue
                p_node = parse_compatible_node(ln)
                if p_node is None:
                    continue
                if _is_cf_worker_node(p_node, ln):
                    if worker_demoted_cnt >= 36:
                        continue
                    worker_demoted_cnt += 1
                else:
                    _ck = _cdn_clone_key(p_node, ln)
                    if _ck is not None:
                        _cnt = cdn_backend_counts.get(_ck, 0)
                        if _cnt >= 2:
                            continue
                        cdn_backend_counts[_ck] = _cnt + 1
                parsed_cache[ln] = p_node
                unknown_lines.append((ln, ""))

        ordered = []
        # Priority 0: High-value SS-2022 & gRPC nodes captured before caps
        if proto_fast_lines:
            ordered.extend(proto_fast_lines)
        # Priority 1: Round-robin across ALL rare countries found anywhere in the feed
        if rare_by_cc:
            r_keys = sorted(
                rare_by_cc.keys(),
                key=lambda c: (0 if c in NEAR_LOW_PING_COUNTRIES else (1 if c not in EU_LOW_PING_COUNTRIES else 2), c),
            )
            r_idx = {k: 0 for k in r_keys}
            progressed = True
            while progressed:
                progressed = False
                for k in r_keys:
                    idx = r_idx[k]
                    if idx < len(rare_by_cc[k]):
                        ordered.append(rare_by_cc[k][idx])
                        r_idx[k] = idx + 1
                        progressed = True

        # Priority 2: Evenly sampled untagged lines (may hide rare countries)
        if unknown_lines:
            u_cap = max(40, limit)
            if len(unknown_lines) > u_cap:
                u_step = len(unknown_lines) / float(u_cap)
                ordered.extend(unknown_lines[int(i * u_step)] for i in range(u_cap))
            else:
                ordered.extend(unknown_lines)

        # Priority 3: Saturated giants (US/DE/NL/FR/GB/CA/SG/JP) capped per country per feed
        if sat_by_cc:
            s_keys = sorted(sat_by_cc.keys())
            s_cap_per_cc = max(8, limit // 10)
            s_idx = {k: 0 for k in s_keys}
            progressed = True
            while progressed:
                progressed = False
                for k in s_keys:
                    idx = s_idx[k]
                    if idx < len(sat_by_cc[k]) and idx < s_cap_per_cc:
                        ordered.append(sat_by_cc[k][idx])
                        s_idx[k] = idx + 1
                        progressed = True

        # Priority 4: Lines with a single blocked-country flag only if room left
        if blocked_hint_lines:
            ordered.extend(blocked_hint_lines)

        eff_limit = limit + min(480, sum(len(v) for v in rare_by_cc.values())) + len(proto_fast_lines)
        for ln, hint_cc in ordered:
            if len(out) >= eff_limit:
                break
            parsed = parsed_cache.pop(ln, None)
            if parsed is None:
                parsed = parse_compatible_node(ln)
            if parsed:
                parsed["src"] = name
                parsed["is_prev"] = False
                parsed["hint_cc"] = hint_cc
                parsed["hint_bucket"] = (
                    "NEAR" if hint_cc in NEAR_LOW_PING_COUNTRIES else
                    ("EU" if hint_cc in EU_LOW_PING_COUNTRIES else
                    ("GLOBAL" if hint_cc else ("NEAR" if bucket == "NEAR" else ("EU" if bucket == "EU" else "GLOBAL"))))
                )
                out.append(parsed)
    except Exception:
        if is_tg and not _tg_logged:
            _mw_tg_record_result(url, 0, 0)
        return bucket, name, url, []
    return bucket, name, url, out


def compute_mtbf_score(ok_runs: int, fail_runs: int, streak: int, age_hours: float, cur_fails: int = 0) -> int:
    ok_r = max(0, int(ok_runs or 0))
    fail_r = max(0, int(fail_runs or 0))
    st = max(0, int(streak or 0))
    cf = max(0, int(cur_fails or 0))
    age_h = max(0.0, float(age_hours or 0.0))
    # Bayesian-smoothed uptime ratio (new node ok=1,fail=0 starts at 0.50, not 1.00)
    uptime = (ok_r + 1.0) / (ok_r + fail_r + 3.0)
    uptime_pts = uptime * 45.0
    streak_pts = min(30.0, st * 5.0)
    age_pts = min(25.0, (age_h / 48.0) * 25.0) if st >= 2 else min(6.0, (age_h / 48.0) * 6.0)
    flap_pen = min(28.0, fail_r * 6.0) + (cf * 12.0)
    return int(round(max(0.0, min(100.0, uptime_pts + streak_pts + age_pts - flap_pen))))


def load_previous_candidates(prev_registry: dict, seen_keys: set) -> list:
    prev_nodes = []
    # 1) Prioritize high-MTBF / high-reputation nodes from registry.json (including veteran/golden grace)
    reg_entries = list(prev_registry.values()) if isinstance(prev_registry, dict) else []
    now_ref = int(time.time())
    def _reg_sort_key(e):
        st = int(e.get("streak", 0) or 0)
        cf = int(e.get("fails", 0) or 0)
        ok_r = int(e.get("ok_runs", max(1, st)) or max(1, st))
        fail_r = int(e.get("fail_runs", cf) or cf)
        fs = int(e.get("first_seen", now_ref) or now_ref)
        mtbf = int(e.get("mtbf_score", compute_mtbf_score(ok_r, fail_r, st, max(0.0, (now_ref - fs) / 3600.0), cf)) or 0)
        ek = int(e.get("ewma_kbps", e.get("kbps", 0)) or 0)
        er = int(e.get("ewma_rtt", e.get("rtt", 999)) or 999)
        return (cf, -mtbf, -st, -ek, er)
    reg_entries.sort(key=_reg_sort_key)
    # Pass 1: Always preserve up to 6 golden nodes per unique rare country before major giants fill the cap
    _reg_rare_counts = {}
    _deferred_entries = []
    for ent in reg_entries:
        cc_hint = str(ent.get("cc", "")).upper()
        if cc_hint and cc_hint not in _MW_SATURATED_CCS and cc_hint not in BLOCKED_COUNTRIES and _reg_rare_counts.get(cc_hint, 0) < 6:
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
                parsed["hint_cc"] = cc_hint
                parsed["hint_bucket"] = "NEAR" if cc_hint in NEAR_LOW_PING_COUNTRIES else "RARE"
                prev_nodes.append(parsed)
                _reg_rare_counts[cc_hint] = _reg_rare_counts.get(cc_hint, 0) + 1
        else:
            _deferred_entries.append(ent)

    # Pass 2: Fill remaining registry slots by overall reputation
    for ent in _deferred_entries:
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
            if cc_hint in NEAR_LOW_PING_COUNTRIES:
                parsed["hint_bucket"] = "NEAR"
            elif cc_hint and cc_hint not in _MW_SATURATED_CCS and cc_hint not in BLOCKED_COUNTRIES:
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
                        parsed["hint_bucket"] = classify_hint_bucket(ln, "GLOBAL")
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
                n["sni"], n["ws_host"], n["ws_path"], n["transport"], n.get("hint_bucket", "GLOBAL")
            ])
            tsv_lines.append(row)
        stdin_data = ("\n".join(tsv_lines) + "\n").encode("utf-8")

        env_java = dict(os.environ)
        if routed_ccs:
            env_java["MW_ROUTED_CC"] = ",".join(sorted(routed_ccs))
        try:
            proc = subprocess.run(
                [java, "-Xmx512m", "-Xss512k", "-cp", tmp_dir, "RealExitVerifier"],
                input=stdin_data,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=env_java,
                timeout=290,
            )
            out_bytes = proc.stdout or b""
            for _err_ln in (proc.stderr or b"").decode("utf-8", errors="ignore").splitlines():
                if _err_ln.startswith("[PREFILTER]"):
                    print(_err_ln)
        except subprocess.TimeoutExpired as te:
            out_bytes = te.stdout or b""
            for _err_ln in (te.stderr or b"").decode("utf-8", errors="ignore").splitlines():
                if _err_ln.startswith("[PREFILTER]"):
                    print(_err_ln)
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
    # Verify MTBF scoring invariants (Veteran > Proven > New > Flapping)
    _m_vet = compute_mtbf_score(ok_runs=10, fail_runs=0, streak=8, age_hours=48.0, cur_fails=0)
    _m_prv = compute_mtbf_score(ok_runs=3, fail_runs=0, streak=3, age_hours=12.0, cur_fails=0)
    _m_new = compute_mtbf_score(ok_runs=1, fail_runs=0, streak=1, age_hours=0.0, cur_fails=0)
    _m_flp = compute_mtbf_score(ok_runs=5, fail_runs=5, streak=1, age_hours=24.0, cur_fails=0)
    assert _m_vet >= 80 and _m_vet > _m_prv > _m_new > _m_flp, (_m_vet, _m_prv, _m_new, _m_flp)
    # Verify gRPC (gun) parsing for Reality-gRPC, VLESS-TLS-gRPC, and Trojan-gRPC
    _rg = parse_compatible_node("vless://11111111-2222-3333-4444-555555555555@1.1.1.1:443?security=reality&type=grpc&serviceName=myGrpc&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=a1b2&sni=www.microsoft.com#DE")
    assert _rg is not None and _rg["transport"] == "grpc" and _rg["ws_path"] == "a1b2|myGrpc", _rg
    _vg = parse_compatible_node("vless://11111111-2222-3333-4444-555555555555@1.1.1.1:443?security=tls&type=grpc&serviceName=/gun&sni=example.com#US")
    assert _vg is not None and _vg["transport"] == "grpc" and _vg["ws_path"] == "gun", _vg
    _tg = parse_compatible_node("trojan://secretpass@1.1.1.1:443?security=tls&type=grpc&serviceName=trsvc&sni=example.com#NL")
    assert _tg is not None and _tg["transport"] == "grpc" and _tg["ws_path"] == "trsvc", _tg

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


def send_telegram(text: str, parse_mode: str = "") -> None:
    tok = os.environ.get("TG_BOT_TOKEN", "").strip()
    cid = os.environ.get("TG_CHAT_ID", "").strip()
    if not tok or not cid:
        return
    payload = {"chat_id": cid, "text": text if parse_mode else text[:3900]}
    if parse_mode:
        payload["parse_mode"] = parse_mode
        payload["disable_web_page_preview"] = "true"
    data = urllib.parse.urlencode(payload).encode("utf-8")
    for _att in range(3):
        try:
            req = urllib.request.Request(f"https://api.telegram.org/bot{tok}/sendMessage", data=data, method="POST")
            with urllib.request.urlopen(req, timeout=15) as _r:
                _r.read()
            return
        except urllib.error.HTTPError as e:
            if e.code in (429, 500, 502, 503, 504) and _att < 2:
                time.sleep(2.0 * (_att + 1))
                continue
            print(f"[TG] Skip: HTTP {e.code}")
            return
        except Exception as e:
            if _att < 2:
                time.sleep(1.5 * (_att + 1))
                continue
            print(f"[TG] Skip: {e}")


# MW_ARAB_EQUAL_ALERT_V95 (All Arab Countries including AE)
_EG_GULF_ALERT_CC = {
    "AE": ("🇦🇪", "الإمارات"),
    "SA": ("🇸🇦", "السعودية"),
    "QA": ("🇶🇦", "قطر"),
    "KW": ("🇰🇼", "الكويت"),
    "BH": ("🇧🇭", "البحرين"),
    "OM": ("🇴🇲", "عُمان"),
    "EG": ("🇪🇬", "مصر"),
    "JO": ("🇯🇴", "الأردن"),
    "IQ": ("🇮🇶", "العراق"),
    "LB": ("🇱🇧", "لبنان"),
    "SY": ("🇸🇾", "سوريا"),
    "PS": ("🇵🇸", "فلسطين"),
    "YE": ("🇾🇪", "اليمن"),
    "MA": ("🇲🇦", "المغرب"),
    "TN": ("🇹🇳", "تونس"),
    "DZ": ("🇩🇿", "الجزائر"),
    "LY": ("🇱🇾", "ليبيا"),
    "SD": ("🇸🇩", "السودان"),
    "MR": ("🇲🇷", "موريتانيا"),
    "SO": ("🇸🇴", "الصومال"),
    "DJ": ("🇩🇯", "جيبوتي"),
    "KM": ("🇰🇲", "جزر القمر"),
}


def _format_eg_gulf_copy_uri(n: dict) -> str:
    raw_u = str(n.get("uri") or "").strip()
    if not raw_u:
        return ""
    cc = str(n.get("real_cc") or "").strip().upper()
    proto = str(n.get("proto") or "VPN")
    tr = "+gRPC" if str(n.get("transport") or "").lower() == "grpc" else ""
    rtt = int(n.get("rtt") or n.get("rtt_ms") or 0)
    kbps = int(n.get("kbps") or n.get("speed_kbps") or 0)
    badges = []
    if n.get("cf_ok"):
        badges.append("CF")
    if n.get("ai_ok"):
        badges.append("AI")
    b_str = ("|" + "+".join(badges)) if badges else ""
    flag = _EG_GULF_ALERT_CC.get(cc, ("🌐", cc))[0]
    label = f"{flag} {cc} VIP | {proto}{tr} | {rtt}ms | {kbps}KB/s{b_str}"

    base_u = raw_u.split("#", 1)[0].strip()
    if base_u.lower().startswith("vmess://"):
        try:
            c = re.sub(r"\s+", "", base_u[8:]).replace("-", "+").replace("_", "/")
            if not c or (len(c) % 4) == 1:
                return base_u
            if len(c) % 4:
                c += "=" * (4 - (len(c) % 4))
            obj = json.loads(base64.b64decode(c).decode("utf-8", "ignore"))
            if isinstance(obj, dict):
                obj["ps"] = label
                enc = base64.b64encode(
                    json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
                ).decode("ascii")
                return f"vmess://{enc}"
        except Exception:
            return base_u
    return f"{base_u}#{urllib.parse.quote(label, safe='')}"


def _arab_provider_dedup_keys(n: dict) -> tuple:
    """MW_ARAB_DEDUP_V95: Extracts (cc, auth_or_uuid, sni) and (cc, subnet24) to stop same-provider floods."""
    cc = str(n.get("real_cc") or "").strip().upper()
    host = str(n.get("host") or "").strip().lower()
    auth = str(n.get("auth") or "").strip().lower()
    sni = str(n.get("sni") or "").strip().lower()
    raw_u = str(n.get("uri") or "").strip()
    if raw_u.lower().startswith("vmess://"):
        try:
            c = re.sub(r"\s+", "", raw_u.split("#", 1)[0][8:]).replace("-", "+").replace("_", "/")
            if len(c) % 4:
                c += "=" * (4 - (len(c) % 4))
            obj = json.loads(base64.b64decode(c).decode("utf-8", "ignore"))
            if isinstance(obj, dict):
                auth = str(obj.get("id") or auth).strip().lower()
                sni = str(obj.get("sni") or obj.get("host") or sni).strip().lower()
                host = str(obj.get("add") or host).strip().lower()
        except Exception:
            pass
    elif "://" in raw_u:
        try:
            pr = urllib.parse.urlsplit(raw_u)
            if pr.username:
                auth = pr.username.strip().lower()
            qs = urllib.parse.parse_qs(pr.query)
            sni = str((qs.get("sni") or qs.get("host") or [sni])[0]).strip().lower()
        except Exception:
            pass
    sub24 = subnet24_key(host) if host else ""
    prov_key = (cc, auth, sni) if (auth and sni) else (cc, auth, host)
    sub_key = (cc, sub24) if sub24 else None
    return prov_key, sub_key


def notify_eg_gulf_no_ae_telegram(ordered_final: list, now_utc: str, ev_name: str) -> int:
    """MW_ARAB_FAIR_RR_V95: Instant Telegram alert for ALL Arab countries (incl. AE) with strict provider/subnet dedup & equal Round-Robin."""
    import html as _html

    raw_arab = [
        n for n in (ordered_final or [])
        if isinstance(n, dict) and str(n.get("real_cc") or "").strip().upper() in _EG_GULF_ALERT_CC
    ]
    if not raw_arab:
        return 0

    is_manual = (ev_name == "workflow_dispatch")
    pool = raw_arab if is_manual else [n for n in raw_arab if not n.get("is_prev")]
    if not pool:
        print(f"[TG-ARAB] {len(raw_arab)} live Arab node(s) already alerted in previous runs; skipping repeat.")
        return 0

    # Sort best first so dedup ALWAYS keeps the fastest/cleanest node per provider & /24 subnet
    pool.sort(key=lambda n: (
        0 if not n.get("is_prev") else 1,
        0 if n.get("cf_ok") else 1,
        0 if n.get("ai_ok") else 1,
        -(int(n.get("kbps") or n.get("speed_kbps") or 0)),
        int(n.get("rtt") or n.get("rtt_ms") or 9999),
    ))

    seen_fp = set()
    seen_prov = set()
    seen_sub = set()
    by_cc = {}
    for n in pool:
        cc = str(n.get("real_cc") or "").strip().upper()
        try:
            fp = node_fingerprint(n)
        except Exception:
            fp = (str(n.get("host") or ""), int(n.get("port") or 0), str(n.get("auth") or ""))
        prov_key, sub_key = _arab_provider_dedup_keys(n)
        if fp in seen_fp or prov_key in seen_prov or (sub_key and sub_key in seen_sub):
            continue
        seen_fp.add(fp)
        seen_prov.add(prov_key)
        if sub_key:
            seen_sub.add(sub_key)
        by_cc.setdefault(cc, []).append(n)

    if not by_cc:
        return 0

    # Fair Equal Round-Robin across all detected Arab countries (max 2 per country, max 24 total)
    PER_CC_CAP = 2
    MAX_ALERT_TOTAL = 24
    to_send = []
    ordered_ccs = sorted(by_cc.keys())
    for rnd in range(PER_CC_CAP):
        for cc in ordered_ccs:
            arr = by_cc[cc]
            if rnd < len(arr) and len(to_send) < MAX_ALERT_TOTAL:
                to_send.append(arr[rnd])

    cc_summary = {}
    for n in to_send:
        c = str(n.get("real_cc") or "").upper()
        cc_summary[c] = cc_summary.get(c, 0) + 1
    sum_txt = " | ".join(
        f"{_EG_GULF_ALERT_CC[c][0]} {_EG_GULF_ALERT_CC[c][1]}={cnt}"
        for c, cnt in sorted(cc_summary.items())
    )

    header = (
        f"🚨🎯 <b>صيد فوري VIP — الوطن العربي</b>\n"
        f"⏱ {_html.escape(str(now_utc))} | العدد: <b>{len(to_send)}</b>\n"
        f"📍 {_html.escape(sum_txt)}\n"
        f"<i>اضغط على أي رابط لنسخه مباشرة لتطبيق الإدارة:</i>"
    )

    # MW_VIP_INBOX_AUTO_V2
    _vip_badges = {}
    _prep_rows = []
    for n in to_send:
        cu = (_format_eg_gulf_copy_uri(n) or "").strip()
        if cu:
            _prep_rows.append((n, cu))
    try:
        try:
            from mw_vip_inbox import sync_arab_candidates as _sync_vip_inbox
        except ImportError:
            from scripts.mw_vip_inbox import sync_arab_candidates as _sync_vip_inbox
        _vip_cands = [
            {"uri": cu, "cc": str(n.get("real_cc") or "").upper(), "kbps": int(n.get("kbps") or n.get("speed_kbps") or 0), "rtt": int(n.get("rtt") or n.get("rtt_ms") or 0)}
            for n, cu in _prep_rows
        ]
        _vip_badges = _sync_vip_inbox(_vip_cands, source_tag="auto_feeder_arab")
    except Exception as _ve:
        print(f"[VIP-INBOX] skip: {_ve}", flush=True)
    entries = []
    for idx, (n, copy_uri) in enumerate(_prep_rows, 1):
        cc = str(n.get("real_cc") or "").upper()
        flag, cname = _EG_GULF_ALERT_CC[cc]
        proto = str(n.get("proto") or "VPN")
        tr = "+gRPC" if str(n.get("transport") or "").lower() == "grpc" else ""
        rtt = int(n.get("rtt") or n.get("rtt_ms") or 0)
        kbps = int(n.get("kbps") or n.get("speed_kbps") or 0)
        badges = []
        if n.get("cf_ok"):
            badges.append("CF")
        if n.get("ai_ok"):
            badges.append("AI")
        b_str = (" | " + "+".join(badges)) if badges else ""
        status_tag = "♻️ مستمر" if n.get("is_prev") else "🆕 جديد"
        vb = _vip_badges.get(copy_uri, "")
        vb_tag = f" | {_html.escape(vb)}" if vb else ""
        entries.append(
            f"\n\n<b>[{idx}] {flag} {cname} ({cc})</b> [{status_tag}{vb_tag}]\n"
            f"⚡ {_html.escape(proto + tr)} | {rtt}ms | {kbps}KB/s{_html.escape(b_str)}\n"
            f"<code>{_html.escape(copy_uri)}</code>"
        )

    if not entries:
        return 0

    chunks = []
    cur = header
    for ent in entries:
        if len(cur) + len(ent) > 3500 and cur != header:
            chunks.append(cur)
            cur = f"🎯 <b>تابع صيد الوطن العربي ({_html.escape(str(now_utc))})</b>" + ent
        else:
            cur += ent
    if cur:
        chunks.append(cur)

    for idx_c, ch in enumerate(chunks):
        if idx_c > 0:
            time.sleep(0.35)
        send_telegram(ch, parse_mode="HTML")

    print(f"[TG-EG-GULF] Sent instant Telegram alert for {len(entries)} node(s) in {len(chunks)} message(s): {sum_txt}")
    return len(entries)


def main() -> int:
    if "--self-test" in sys.argv:
        return run_self_test()

    t_start = time.monotonic()
    now_ts = int(time.time())

    _mw_tg_reset_run_stats()
    prev_registry = load_json_safe(PREV_REGISTRY_FILE, {})
    if not isinstance(prev_registry, dict):
        prev_registry = {}
    sources_state = load_json_safe(PREV_SOURCES_FILE, {"seed_health": {}, "auto_sources": {}, "last_discovery_ts": 0})
    if not isinstance(sources_state, dict):
        sources_state = {"seed_health": {}, "auto_sources": {}, "last_discovery_ts": 0}
    seed_health = sources_state.setdefault("seed_health", {})
    auto_sources = sources_state.setdefault("auto_sources", {})
    if not sources_state.get("v10_unquar_done"):
        _cc_markers = ("/countries/", "/country/", "/configs/", "splitted-by-country", "/location/")
        for _tbl in (seed_health, auto_sources):
            for _hk, _hv in _tbl.items():
                if isinstance(_hv, dict) and any(k in _hk.lower() for k in _cc_markers):
                    _hv["quarantine_until"] = 0
                    _hv["zero_runs"] = 0
        sources_state["v10_unquar_done"] = 1
    if not sources_state.get("v11_world_rare_unquar"):
        _cc_markers_v11 = ("/countries/", "/country/", "/by-country/", "/configs/", "splitted-by-country", "/location/")
        for _tbl in (seed_health, auto_sources):
            for _hk, _hv in _tbl.items():
                if isinstance(_hv, dict) and any(k in _hk.lower() for k in _cc_markers_v11):
                    _hv["quarantine_until"] = 0
                    _hv["zero_runs"] = 0
        sources_state["live_trees_ts"] = 0
        sources_state["v11_world_rare_unquar"] = 1
    _cached_live_urls = {
        x[2] for x in (sources_state.get("live_country_feeds") or [])
        if isinstance(x, (list, tuple)) and len(x) == 4
    }
    _active_seed_urls = {u for _, _, u, _ in SEED_FEEDS} | {u for _, _, u, _ in EXTERNAL_NON_GH_FEEDS} | _cached_live_urls
    for _su in list(seed_health.keys()):
        if _su not in _active_seed_urls:
            del seed_health[_su]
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
            if _repo_cnt[_rk] > 8:
                del auto_sources[_u]

    # 0) Load Isolated Ghost Route Pool Exclusions (Bidirectional Zero-Overlap Link)
    ghost_exclusions = load_ghost_route_exclusions()
    ghost_overlap_excluded = 0

    # MW_CRAWLER_AUTO_PRUNE_V1: Evict dead/stale auto_sources so the 340 cap never stalls discovery
    _pruned_auto = 0
    for _u in list(auto_sources.keys()):
        _info = auto_sources.get(_u)
        if not isinstance(_info, dict):
            del auto_sources[_u]
            _pruned_auto += 1
            continue
        _zr = int(_info.get("zero_runs", 0) or 0)
        _ok = int(_info.get("ok_runs", 0) or 0)
        if (_ok == 0 and _zr >= 6) or (_zr >= 10):
            del auto_sources[_u]
            _pruned_auto += 1
    _last_disc_ts = int(sources_state.get("last_discovery_ts", 0) or 0)
    _target_cap = max(120, MAX_AUTO_DISCOVERED_SOURCES - 25)
    if len(auto_sources) > _target_cap and (now_ts - _last_disc_ts) >= DISCOVERY_INTERVAL_SEC:
        _ranked = sorted(
            auto_sources.items(),
            key=lambda kv: (
                -int((kv[1] or {}).get("zero_runs", 0) or 0),
                int((kv[1] or {}).get("ok_runs", 0) or 0),
                int((kv[1] or {}).get("added_ts", 0) or 0),
            ),
        )
        for _u, _ in _ranked[: len(auto_sources) - _target_cap]:
            auto_sources.pop(_u, None)
            _pruned_auto += 1
    if _pruned_auto > 0:
        print(f"[CRAWLER-PRUNE] Freed {_pruned_auto} dead/stale slots (remaining={len(auto_sources)}/{MAX_AUTO_DISCOVERED_SOURCES})")

    # 1) Autonomous Global Meta-Crawler & GitHub discovery (v7.0)
    newly_discovered_sources = discover_github_feeds(sources_state, now_ts)

    # 2) Build active feed list (Seed + Admin update.json feeds + Auto-discovered, skipping quarantined)
    active_feeds = []
    seen_feed_urls = set()
    quarantined_count = 0

    for item in load_admin_feeds_from_update_json():
        if item[2] not in seen_feed_urls:
            seen_feed_urls.add(item[2])
            active_feeds.append(item)

    _live_tree_feeds = sync_live_country_trees(sources_state, now_ts)
    _live_tree_ready = len(_live_tree_feeds) >= 40
    seen_norm_seeds = set()
    for bucket, name, url, limit in SEED_FEEDS:
        _low_seed_u = url.lower()
        if any(_dead_rk in _low_seed_u for _dead_rk in _MW_DEAD_SEED_REPOS):
            continue
        if _live_tree_ready and any(_pfx in _low_seed_u for _pfx in _MW_LIVE_TREE_URL_PREFIXES):
            continue
        _norm_u = re.sub(r"^https://raw\.githubusercontent\.com/([^/]+/[^/]+)/(?:refs/heads/)?([^/]+)/", r"https://cdn.jsdelivr.net/gh/\1@\2/", url).lower()
        if url in seen_feed_urls or _norm_u in seen_norm_seeds:
            continue
        seen_norm_seeds.add(_norm_u)
        sh = seed_health.get(url, {})
        if int(sh.get("quarantine_until", 0)) > now_ts:
            quarantined_count += 1
            continue
        seen_feed_urls.add(url)
        active_feeds.append((bucket, name, url, limit))

    _seen_urls_lower = {u.lower() for u in seen_feed_urls}
    for bucket, name, url, limit in _live_tree_feeds:
        if url.lower() in _seen_urls_lower:
            continue
        sh = seed_health.get(url, {})
        if int(sh.get("quarantine_until", 0)) > now_ts:
            quarantined_count += 1
            continue
        seen_feed_urls.add(url)
        _seen_urls_lower.add(url.lower())
        active_feeds.append((bucket, name, url, limit))

    for bucket, name, url, limit in EXTERNAL_NON_GH_FEEDS:
        if url.lower() in _seen_urls_lower:
            continue
        sh = seed_health.get(url, {})
        if int(sh.get("quarantine_until", 0)) > now_ts:
            quarantined_count += 1
            continue
        seen_feed_urls.add(url)
        _seen_urls_lower.add(url.lower())
        active_feeds.append((bucket, name, url, limit))

    for url, meta in list(auto_sources.items()):
        if url in seen_feed_urls:
            continue
        if int(meta.get("quarantine_until", 0)) > now_ts:
            quarantined_count += 1
            continue
        seen_feed_urls.add(url)
        active_feeds.append((meta.get("bucket", "GLOBAL"), meta.get("name", "AutoFeed"), url, 120))

    # 3) Load previous high-reputation nodes FIRST
    seen_keys = set()
    prev_cands = load_previous_candidates(prev_registry, seen_keys)

    # 4) Fetch all active feeds in parallel and update source health
    feed_stats = []
    near_buckets, eu_buckets, global_buckets = [], [], []
    fp_source_count = {}
    _tg_failed_wave1 = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=48) as ex:
        for bucket, name, url, items in ex.map(fetch_feed, active_feeds):
            u_near, u_eu, u_glob = [], [], []
            for item in items:
                fp = node_fingerprint(item)
                fp_source_count[fp] = fp_source_count.get(fp, 0) + 1
                if fp not in seen_keys:
                    seen_keys.add(fp)
                    hb = item["hint_bucket"]
                    if hb == "NEAR":
                        u_near.append(item)
                    elif hb == "EU":
                        u_eu.append(item)
                    else:
                        u_glob.append(item)
            if u_near:
                near_buckets.append(u_near)
            if u_eu:
                eu_buckets.append(u_eu)
            if u_glob:
                global_buckets.append(u_glob)
            feed_stats.append((name, len(items), len(u_near) + len(u_eu) + len(u_glob)))

            # Track source health & quarantine dead sources automatically
            _is_tg_src = "t.me/s/" in url.lower()
            if url in auto_sources:
                m = auto_sources[url]
                if len(items) > 0:
                    m["zero_runs"] = 0
                    m["ok_runs"] = int(m.get("ok_runs", 0)) + 1
                    m["quarantine_until"] = 0
                elif _is_tg_src:
                    _tg_failed_wave1.append(url)
                else:
                    m["zero_runs"] = int(m.get("zero_runs", 0)) + 1
                    _aq_cc = _mw_cc_from_feed_meta(name, url)
                    _is_rare_aq = bool(_aq_cc and _aq_cc not in _MW_SATURATED_CCS)
                    _aq_del = 12 if _is_rare_aq else 6
                    _aq_quar = 6 if _is_rare_aq else 3
                    _aq_dur = min(SOURCE_QUARANTINE_SEC, 4 * 3600) if _is_rare_aq else SOURCE_QUARANTINE_SEC
                    if m["zero_runs"] >= _aq_del:
                        del auto_sources[url]
                    elif m["zero_runs"] >= _aq_quar:
                        m["quarantine_until"] = now_ts + _aq_dur
            else:
                sh = seed_health.setdefault(url, {"zero_runs": 0, "ok_runs": 0, "quarantine_until": 0})
                if len(items) > 0:
                    sh["zero_runs"] = 0
                    sh["ok_runs"] = int(sh.get("ok_runs", 0)) + 1
                    sh["quarantine_until"] = 0
                elif _is_tg_src:
                    _tg_failed_wave1.append(url)
                else:
                    sh["zero_runs"] = int(sh.get("zero_runs", 0)) + 1
                    _q_cc = _mw_cc_from_feed_meta(name, url)
                    _is_rare_feed_q = bool(_q_cc and _q_cc not in _MW_SATURATED_CCS)
                    _q_limit = 10 if _is_rare_feed_q else 5
                    _q_dur = min(SOURCE_QUARANTINE_SEC, 4 * 3600) if _is_rare_feed_q else SOURCE_QUARANTINE_SEC
                    if sh["zero_runs"] >= _q_limit:
                        sh["quarantine_until"] = now_ts + _q_dur

    if _tg_failed_wave1:
        with _MW_TG_HEALTH_LOCK:
            _tg_wave1_outage = (_MW_TG_STATS["checked"] >= 5 and _MW_TG_STATS["ok"] == 0)
        if not _tg_wave1_outage:
            for _tu in _tg_failed_wave1:
                if _tu in auto_sources:
                    _m = auto_sources[_tu]
                    _m["zero_runs"] = int(_m.get("zero_runs", 0)) + 1
                    if _m["zero_runs"] >= 6:
                        del auto_sources[_tu]
                    elif _m["zero_runs"] >= 3:
                        _m["quarantine_until"] = now_ts + SOURCE_QUARANTINE_SEC
                else:
                    _sh = seed_health.setdefault(_tu, {"zero_runs": 0, "ok_runs": 0, "quarantine_until": 0})
                    _sh["zero_runs"] = int(_sh.get("zero_runs", 0)) + 1


    # 4b) Wave 2: Recursive Sub-Link Harvester (workers.dev / pages.dev / GitLab / YAML) + Auto TG Discovery
    with _MW_HARVEST_LOCK:
        _raw_subs = list(_MW_HARVESTED_SUBS)
        _raw_tgs = list(_MW_HARVESTED_TG_CHANNELS)
        _MW_HARVESTED_SUBS.clear()
        _MW_HARVESTED_TG_CHANNELS.clear()

    _all_seen_lower = {u.lower() for u in seen_feed_urls} | {u.lower() for u in auto_sources}
    wave2_feeds = []
    for _su in _raw_subs:
        if len(wave2_feeds) >= MAX_RECURSIVE_SUBS_PER_RUN:
            break
        if _su.lower() in _all_seen_lower:
            continue
        seen_feed_urls.add(_su)
        _all_seen_lower.add(_su.lower())
        _host_lbl = (urllib.parse.urlparse(_su).hostname or "ext")[:22]
        wave2_feeds.append(("GLOBAL", f"Sub-{_host_lbl}", _su, 120))

    if wave2_feeds:
        _w2_ok = 0
        with concurrent.futures.ThreadPoolExecutor(max_workers=24) as ex2:
            for bucket, name, url, items in ex2.map(fetch_feed, wave2_feeds):
                if not items:
                    continue
                _w2_ok += 1
                u_near, u_eu, u_glob = [], [], []
                for item in items:
                    fp = node_fingerprint(item)
                    fp_source_count[fp] = fp_source_count.get(fp, 0) + 1
                    if fp not in seen_keys:
                        seen_keys.add(fp)
                        hb = item["hint_bucket"]
                        if hb == "NEAR":
                            u_near.append(item)
                        elif hb == "EU":
                            u_eu.append(item)
                        else:
                            u_glob.append(item)
                if u_near:
                    near_buckets.append(u_near)
                if u_eu:
                    eu_buckets.append(u_eu)
                if u_glob:
                    global_buckets.append(u_glob)
                feed_stats.append((name, len(items), len(u_near) + len(u_eu) + len(u_glob)))
                if url not in auto_sources and len(auto_sources) < MAX_AUTO_DISCOVERED_SOURCES:
                    auto_sources[url] = {
                        "name": name,
                        "bucket": "GLOBAL",
                        "ok_runs": 1,
                        "zero_runs": 0,
                        "quarantine_until": 0,
                    }
                    newly_discovered_sources += 1
        print(f"[WAVE2-SUBS] Harvested {len(wave2_feeds)} non-GH sub links -> {_w2_ok} yielded valid nodes")

    _cur_auto_tgs = sum(1 for _k in auto_sources if "t.me/s/" in _k.lower())
    _added_tgs = 0
    for _tg_u in _raw_tgs:
        if _cur_auto_tgs + _added_tgs >= MAX_AUTO_TG_CHANNELS or len(auto_sources) >= MAX_AUTO_DISCOVERED_SOURCES:
            break
        if _tg_u.lower() in _all_seen_lower:
            continue
        _all_seen_lower.add(_tg_u.lower())
        _ch_lbl = _tg_u.rsplit("/", 1)[-1][:18]
        auto_sources[_tg_u] = {
            "name": f"TG-Auto-{_ch_lbl}",
            "bucket": "GLOBAL",
            "ok_runs": 0,
            "zero_runs": 0,
            "quarantine_until": 0,
        }
        _added_tgs += 1
        newly_discovered_sources += 1
    if _added_tgs:
        print(f"[WAVE2-TG] Auto-discovered {_added_tgs} new Telegram channels for next runs")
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

    # 4b.5) Global 3-Tier CIDR Radar (World-Equal): uncover hidden/disguised servers for ALL countries equally
    _all_feed_buckets = [b for b in (near_buckets + eu_buckets + global_buckets) if b]
    _radar_rescued = 0
    _radar_sat_mismatch = 0
    _radar_ccs = set()
    _cidr_radar = None
    if _all_feed_buckets:
        try:
            _cidr_radar = _mw_load_global_cidr_radar()
            # MW_ARAB_OMNI_HUNTER_V10: Round-Robin Arab-focused DNS pre-resolve (unquote + unified host extraction + as_completed)
            if os.environ.get("MW_CIDR_OFFLINE") != "1":
                def _extract_cand_host(_cand):
                    _h = str(_cand.get("host") or "").strip().lower().strip("[]").rstrip(".")
                    if not _h:
                        _u = str(_cand.get("uri") or "").strip()
                        if _u and not _u.lower().startswith("vmess://"):
                            try:
                                _h = (urllib.parse.urlsplit(_u).hostname or "").strip().lower().strip("[]").rstrip(".")
                            except Exception:
                                _h = ""
                    return _h

                _arab_dns_hosts = []
                _arab_dns_seen = set()
                _dns_max_blen = max((len(_b) for _b in _all_feed_buckets), default=0)
                for _pos in range(_dns_max_blen):
                    if len(_arab_dns_hosts) >= 160:
                        break
                    for _b in _all_feed_buckets:
                        if _pos >= len(_b):
                            continue
                        _it = _b[_pos]
                        _dh = _extract_cand_host(_it)
                        if not _dh or ":" in _dh or _mw_ipv4_to_u32(_dh, allow_int=False) >= 0 or _dh in _arab_dns_seen:
                            continue
                        if _MW_CLOUD_HOST_REGION_RE.search(_dh):
                            continue
                        _hc = (_it.get("hint_cc") or "").upper()
                        _uri_tail = str(_it.get("uri") or "")[-220:]
                        if "%" in _uri_tail:
                            try:
                                _uri_tail = urllib.parse.unquote(_uri_tail)
                            except Exception:
                                pass
                        if (
                            _hc in _MW_ARAB_OMNI_CCS
                            or _MW_ARAB_DOMAIN_HINT_RE.search(_dh)
                            or _MW_ARAB_DOMAIN_HINT_RE.search(_uri_tail)
                        ):
                            _arab_dns_seen.add(_dh)
                            _arab_dns_hosts.append(_dh)
                            if len(_arab_dns_hosts) >= 160:
                                break
                if _arab_dns_hosts:
                    import socket as _mw_dns_sock
                    _dns_map = {}
                    def _resolve_one_v4(_h):
                        try:
                            infos = _mw_dns_sock.getaddrinfo(_h, None, _mw_dns_sock.AF_INET, _mw_dns_sock.SOCK_STREAM)
                            if infos and infos[0][4]:
                                return _h, infos[0][4][0]
                        except Exception:
                            pass
                        return _h, ""
                    _dex = None
                    try:
                        from concurrent.futures import ThreadPoolExecutor as _DTPE, as_completed as _d_as_comp
                        _dex = _DTPE(max_workers=24)
                        _dfuts = [_dex.submit(_resolve_one_v4, _h) for _h in _arab_dns_hosts]
                        try:
                            for _df in _d_as_comp(_dfuts, timeout=2.4):
                                try:
                                    _rh, _rip = _df.result(timeout=0.05)
                                    if _rip and not _is_cdn_ip_v7(_rip):
                                        if ipaddress.IPv4Address(_rip).is_global:
                                            _dns_map[_rh] = _rip
                                except Exception:
                                    pass
                        except Exception:
                            pass
                    except Exception:
                        pass
                    finally:
                        if _dex is not None:
                            try:
                                _dex.shutdown(wait=False, cancel_futures=True)
                            except TypeError:
                                _dex.shutdown(wait=False)
                    if _dns_map:
                        _dns_tagged = 0
                        for _b in _all_feed_buckets:
                            for _it in _b:
                                _dh = _extract_cand_host(_it)
                                _rip = _dns_map.get(_dh)
                                if _rip:
                                    _it["resolved_ip"] = _rip
                                    _dns_tagged += 1
                        print(f"[ARAB-OMNI-DNS] Resolved {len(_dns_map)}/{len(_arab_dns_hosts)} Arab domains ({_dns_tagged} candidates)")
            for _b in _all_feed_buckets:
                for _it in _b:
                    _rcc, _rtier = _cidr_radar.lookup_candidate(_it)
                    if not _rcc:
                        continue
                    _old_cc = (_it.get("hint_cc") or "").upper()
                    if _rcc in BLOCKED_COUNTRIES:
                        if _old_cc and _old_cc not in _MW_SATURATED_CCS:
                            _it["cidr_sat_mismatch"] = True
                            _it["cidr_cc"] = _rcc
                            _it["cidr_tier"] = _rtier
                            _radar_sat_mismatch += 1
                        continue
                    if _rcc not in _MW_SATURATED_CCS:
                        # Any real non-saturated country IP confirmed by CIDR overrides missing or wrong tags equally
                        if not _old_cc or _old_cc != _rcc:
                            _it["hint_cc"] = _rcc
                            _it["cidr_cc"] = _rcc
                            _it["cidr_tier"] = _rtier
                            if _rcc in NEAR_LOW_PING_COUNTRIES:
                                _it["hint_bucket"] = "NEAR"
                            else:
                                _it["hint_bucket"] = "RARE"
                            _radar_rescued += 1
                            _radar_ccs.add(_rcc)
                        else:
                            _it["cidr_cc"] = _rcc
                            _it["cidr_tier"] = _rtier
                    else:
                        if not _old_cc:
                            _it["hint_cc"] = _rcc
                            _it["cidr_cc"] = _rcc
                            _it["cidr_tier"] = _rtier
                        elif _old_cc not in _MW_SATURATED_CCS:
                            # Likely fake flag (e.g., US/NL/JP IP wearing a rare-country tag): demote behind real IPs
                            _it["cidr_sat_mismatch"] = True
                            _it["cidr_cc"] = _rcc
                            _it["cidr_tier"] = _rtier
                            _radar_sat_mismatch += 1
                        else:
                            _it["cidr_cc"] = _rcc
                            _it["cidr_tier"] = _rtier
            print(
                f"[CIDR-RADAR] Rescued {_radar_rescued} hidden/disguised rare candidates across {len(_radar_ccs)} countries "
                f"(World-Equal | FakeFlag-Demoted={_radar_sat_mismatch})"
            )
        except Exception as _rad_err:
            print(f"[CIDR-RADAR] Skip: {_rad_err}")

    # 4c) World-Equal Rare-Country Fast-Lane: EVERY non-saturated country gets equal 2-Pass priority
    rare_by_cc_pool = {}
    if _all_feed_buckets:
        _max_blen = max(len(b) for b in _all_feed_buckets)
        for _pos in range(_max_blen):
            for _b in _all_feed_buckets:
                if _pos < len(_b):
                    _it = _b[_pos]
                    _hcc = (_it.get("hint_cc") or "").upper()
                    if _hcc and _hcc not in _MW_SATURATED_CCS and _hcc not in BLOCKED_COUNTRIES:
                        rare_by_cc_pool.setdefault(_hcc, []).append(_it)
        # Inside EVERY country equally: Cloud-CIDR -> Global-CIDR -> Unverified Domain/CDN -> Fake-Flag Mismatch last
        for _kcc, _arr in rare_by_cc_pool.items():
            if len(_arr) > 1:
                _arr.sort(key=lambda x: (
                    0 if (x.get("cidr_cc") == _kcc and x.get("cidr_tier") == "cloud") else (
                        1 if x.get("cidr_cc") == _kcc else (
                            3 if x.get("cidr_sat_mismatch") else 2
                        )
                    )
                ))

    rare_cidr_cands = []
    rare_tag_cands = []
    rare_cands = []
    _rare_picked_ids = set()
    if rare_by_cc_pool:
        # Equal rotation across ALL rare countries (eliminates even alphabetical A->Z bias across runs)
        _base_keys = sorted(rare_by_cc_pool.keys())
        _rot = (now_ts // 3600) % len(_base_keys)
        _r_keys = _base_keys[_rot:] + _base_keys[:_rot]

        # Pass 1 (Global CIDR-Confirmed Express + Arab Express Quota): real IP-verified rare nodes go FIRST
        _cidr_cap = min(2800, int(MAX_RARE_CANDIDATES * 0.6))
        _per_cc_cidr_cap = 30
        _arab_cc_cidr_cap = 65
        _cidr_idx = {k: 0 for k in _r_keys}
        _cidr_taken = {k: 0 for k in _r_keys}
        while len(rare_cidr_cands) < _cidr_cap:
            progressed = False
            for k in _r_keys:
                if _cidr_taken[k] >= (_arab_cc_cidr_cap if k in _MW_ARAB_OMNI_CCS else _per_cc_cidr_cap):
                    continue
                arr = rare_by_cc_pool[k]
                idx = _cidr_idx[k]
                while idx < len(arr) and arr[idx].get("cidr_cc") != k:
                    idx += 1
                _cidr_idx[k] = idx
                if idx < len(arr):
                    node_c = arr[idx]
                    _cidr_idx[k] = idx + 1
                    nid = id(node_c)
                    if nid not in _rare_picked_ids:
                        _rare_picked_ids.add(nid)
                        if node_c.get("hint_bucket") != "NEAR":
                            node_c["hint_bucket"] = "RARE"
                        rare_cidr_cands.append(node_c)
                        _cidr_taken[k] += 1
                        progressed = True
                        if len(rare_cidr_cands) >= _cidr_cap:
                            break
            if not progressed:
                break

        # Pass 2 (Global Fair Round-Robin + Arab Tag Boost): remaining rare candidates equally
        _per_cc_tag_cap = 35
        _arab_cc_tag_cap = 55
        _per_cc_mismatch_cap = 8
        _tag_idx = {k: 0 for k in _r_keys}
        _tag_taken = {k: 0 for k in _r_keys}
        _mis_taken = {k: 0 for k in _r_keys}
        while (len(rare_cidr_cands) + len(rare_tag_cands)) < MAX_RARE_CANDIDATES:
            progressed = False
            for k in _r_keys:
                if _tag_taken[k] >= (_arab_cc_tag_cap if k in _MW_ARAB_OMNI_CCS else _per_cc_tag_cap):
                    continue
                arr = rare_by_cc_pool[k]
                idx = _tag_idx[k]
                while idx < len(arr):
                    _cand = arr[idx]
                    if id(_cand) in _rare_picked_ids:
                        idx += 1
                        continue
                    if _cand.get("cidr_sat_mismatch") and _mis_taken[k] >= _per_cc_mismatch_cap:
                        idx += 1
                        continue
                    break
                _tag_idx[k] = idx
                if idx < len(arr):
                    node_r = arr[idx]
                    _tag_idx[k] = idx + 1
                    nid = id(node_r)
                    _rare_picked_ids.add(nid)
                    if node_r.get("hint_bucket") != "NEAR":
                        node_r["hint_bucket"] = "RARE"
                    rare_tag_cands.append(node_r)
                    _tag_taken[k] += 1
                    if node_r.get("cidr_sat_mismatch"):
                        _mis_taken[k] += 1
                    progressed = True
                    if (len(rare_cidr_cands) + len(rare_tag_cands)) >= MAX_RARE_CANDIDATES:
                        break
            if not progressed:
                break

        rare_cands = rare_cidr_cands + rare_tag_cands
    # 4d) High-Value Protocol Fast-Lane: reserve dedicated Java verification slots for SS-2022 & gRPC
    proto_cands = []
    _proto_picked_ids = set()
    _ss22_reserved = 0
    _grpc_reserved = 0
    if _all_feed_buckets:
        _max_plen = max(len(b) for b in _all_feed_buckets)
        for _pos in range(_max_plen):
            if _ss22_reserved >= 750 and _grpc_reserved >= 750:
                break
            for _b in _all_feed_buckets:
                if _pos < len(_b):
                    _it = _b[_pos]
                    _nid = id(_it)
                    if _nid in _rare_picked_ids or _nid in _proto_picked_ids:
                        continue
                    _is_s22 = (_it.get("proto") == "SS-2022")
                    _is_grp = (_it.get("transport") == "grpc")
                    if _is_s22 and _ss22_reserved < 750:
                        _proto_picked_ids.add(_nid)
                        proto_cands.append(_it)
                        _ss22_reserved += 1
                    elif _is_grp and _grpc_reserved < 750:
                        _proto_picked_ids.add(_nid)
                        proto_cands.append(_it)
                        _grpc_reserved += 1

    _reserved_ids = _rare_picked_ids | _proto_picked_ids

    def _strip_rare(buckets):
        out_b = []
        for _b in buckets:
            rem = [_it for _it in _b if id(_it) not in _reserved_ids]
            if rem:
                out_b.append(rem)
        return out_b

    near_cands = round_robin_pick(_strip_rare(near_buckets), 1600)
    eu_cands = round_robin_pick(_strip_rare(eu_buckets), 1400)
    global_cands = round_robin_pick(_strip_rare(global_buckets), 3200)
    # MW_ARAB_EXPRESS_LANE_V95: Guarantee equal top-priority verification slots for ALL Arab countries FIRST
    arab_express_cands = []
    _arab_seen_ids = set()
    _arab_ccs_avail = [c for c in sorted(_EG_GULF_ALERT_CC.keys()) if c in rare_by_cc_pool]
    if _arab_ccs_avail:
        _arab_per_cc_cap = 45
        _arab_total_cap = 900
        for _r_idx in range(_arab_per_cc_cap):
            if len(arab_express_cands) >= _arab_total_cap:
                break
            for _acc in _arab_ccs_avail:
                _arr = rare_by_cc_pool[_acc]
                if _r_idx < len(_arr):
                    _an = _arr[_r_idx]
                    _anid = id(_an)
                    if _anid not in _arab_seen_ids:
                        _arab_seen_ids.add(_anid)
                        arab_express_cands.append(_an)
                        if len(arab_express_cands) >= _arab_total_cap:
                            break
    if arab_express_cands:
        rare_cidr_cands = [x for x in rare_cidr_cands if id(x) not in _arab_seen_ids]
        rare_tag_cands = [x for x in rare_tag_cands if id(x) not in _arab_seen_ids]
        print(f"[ARAB-EXPRESS] Reserved {len(arab_express_cands)} top-priority slots across {len(_arab_ccs_avail)} Arab countries: {','.join(_arab_ccs_avail)}")

    # World-Equal Express Ordering: Arab-Equal Express -> CIDR-confirmed rare -> Prev -> Tag-Fair -> Proto -> Near/EU/Global
    _raw_cands = arab_express_cands + rare_cidr_cands + prev_cands + rare_tag_cands + proto_cands + near_cands + eu_cands + global_cands
    _seen_cids = set()
    candidates = []
    for _c in _raw_cands:
        _ck = (_c.get("key") or _c.get("id_key") or _c.get("uri") or id(_c)) if isinstance(_c, dict) else id(_c)
        if _ck not in _seen_cids:
            _seen_cids.add(_ck)
            candidates.append(_c)
    print(f"[RARE-LANE-DETAIL] CIDR-Express={len(rare_cidr_cands)} | Tag-Fair={len(rare_tag_cands)}")
    print(f"[RARE-LANE] Reserved {len(rare_cands)} verification slots across {len(rare_by_cc_pool)} unique rare countries")
    print(f"[PROTO-LANE] Reserved {len(proto_cands)} verification slots (SS-2022={_ss22_reserved}, gRPC={_grpc_reserved})")

    print(
        f"[INFO] Cloud Hunter v7.5 (Reality+Vision+gRPC+SS-2022+MTBF) Global Meta-Crawler verifying {len(candidates)} candidates "
        f"(Prev={len(prev_cands)}, Rare={len(rare_cands)}, Near={len(near_cands)}, EU={len(eu_cands)}, Global={len(global_cands)}) "
        f"from {len(active_feeds)} active feeds (auto={len(auto_sources)}, new_auto={newly_discovered_sources}, quarantined={quarantined_count})."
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

    routed_ccs = load_admin_routed_countries_from_update_json()
    java_res = verify_candidates_java_real_exit(candidates, routed_ccs)
    verified_fps = set()

    if java_res is not None:
        raw_by_cc = {}
        _arab_exit_corrected = 0
        for idx, (cc, rtt_ms, ai_ok, cf_ok, kbps, exit_ip) in java_res.items():
            node = candidates[idx]
            if _cidr_radar is not None and exit_ip:
                _ecc, _etier = _cidr_radar.lookup_host(exit_ip)
                if _etier == "cloud" and _ecc in _MW_ARAB_OMNI_CCS and _ecc not in BLOCKED_COUNTRIES and _ecc != cc:
                    cc = _ecc
                    _arab_exit_corrected += 1
            if cc in BLOCKED_COUNTRIES:
                blocked_dropped += 1
                continue
            if node.get("hint_bucket") == "NEAR" and cc not in NEAR_LOW_PING_COUNTRIES:
                fake_near_dropped += 1
            fp = node_fingerprint(node)
            old_reg = prev_registry.get(fp, {})
            old_streak = int(old_reg.get("streak", 0) or 0)
            old_cur_fails = int(old_reg.get("fails", 0) or 0)
            old_ok_runs = int(old_reg.get("ok_runs", old_streak) or old_streak)
            old_fail_runs = int(old_reg.get("fail_runs", old_cur_fails) or old_cur_fails)
            first_seen = int(old_reg.get("first_seen", now_ts) or now_ts)
            # Recovery from grace halves prior streak so outages leave a real stability trace
            streak = (old_streak + 1) if old_cur_fails == 0 else max(1, (old_streak // 2) + 1)
            ok_runs = old_ok_runs + 1
            age_hours = max(0.0, (now_ts - first_seen) / 3600.0)
            old_ek = int(old_reg.get("ewma_kbps", old_reg.get("kbps", 0)) or 0)
            if kbps > 0:
                ewma_kbps = int(round(old_ek * 0.65 + kbps * 0.35)) if old_ek > 0 else kbps
            else:
                ewma_kbps = old_ek if old_ek > 0 else kbps
            old_er = int(old_reg.get("ewma_rtt", old_reg.get("rtt", 0)) or 0)
            ewma_rtt = int(round(old_er * 0.60 + rtt_ms * 0.40)) if old_er > 0 else rtt_ms
            mtbf_score = compute_mtbf_score(ok_runs, old_fail_runs, streak, age_hours, 0)
            node["fp"] = fp
            node["real_cc"] = cc
            node["rtt"] = rtt_ms
            node["ai_ok"] = ai_ok
            node["cf_ok"] = cf_ok
            node["kbps"] = kbps
            node["streak"] = streak
            node["ok_runs"] = ok_runs
            node["fail_runs"] = old_fail_runs
            node["first_seen"] = first_seen
            node["age_hours"] = round(age_hours, 1)
            node["ewma_kbps"] = ewma_kbps
            node["ewma_rtt"] = ewma_rtt
            node["mtbf_score"] = mtbf_score
            node["exit_ip"] = exit_ip
            node["src_count"] = fp_source_count.get(fp, 1)
            node["uri"] = rewrite_clean_uri_tag(node["uri"], cc, rtt_ms, ai_ok, cf_ok)
            raw_by_cc.setdefault(cc, []).append(node)

        if _arab_exit_corrected > 0:
            print(f"[ARAB-OMNI-EXIT] Corrected {_arab_exit_corrected} Arab Cloud/Geofeed exits against Anycast mismatch")
        for cc, cc_nodes in raw_by_cc.items():
            is_rare_cc = cc not in _MW_SATURATED_CCS
            min_speed = 25 if (cc in NEAR_LOW_PING_COUNTRIES or is_rare_cc) else MIN_ACCEPTABLE_KBPS
            max_fb_rtt = 1800 if is_rare_cc else 900
            fast_list = [n for n in cc_nodes if n["kbps"] < 0 or n["kbps"] >= min_speed]
            slow_list = sorted(
                [n for n in cc_nodes if 12 <= n["kbps"] < min_speed],
                key=lambda x: (-x["kbps"], x["rtt"]),
            )
            fallback_list = sorted(
                [n for n in cc_nodes if 0 <= n["kbps"] < 12 and n["rtt"] <= max_fb_rtt],
                key=lambda x: (-x["kbps"], x["rtt"]),
            )
            dropped_ultra = sum(1 for n in cc_nodes if 0 <= n["kbps"] < 12 and n["rtt"] > max_fb_rtt)
            kept_list = list(fast_list)
            # Protect rare countries: rescue up to 6 slow nodes, then up to 3 responsive fallback nodes
            slow_target = 6 if is_rare_cc else 4
            fb_target = 3 if is_rare_cc else 2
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
    for _n in verified:
        _eip = (_n.get("exit_ip") or "").strip()
        if _eip and _eip not in _seen_lookup_ips and _eip.count(".") == 3:
            _seen_lookup_ips.add(_eip)
            _unique_exit_ips.append(_eip)

    _ip_rep_cache = _mw_prune_ip_rep_cache(sources_state.get("ip_rep_cache", {}), now_ts)
    _ip_rep_map = {}
    _ip_asn_map = {}
    _uncached_exit_ips = []
    _legacy_no_asn_ips = []
    for _ip_chk in _unique_exit_ips:
        _raw_cv = _ip_rep_cache.get(_ip_chk)
        _hit = _mw_parse_ip_cache_val(_raw_cv)
        if _hit is not None:
            _ip_rep_map[_ip_chk] = _hit[0]
            _c_asn = _mw_parse_ip_cache_asn(_raw_cv)
            if _c_asn:
                _ip_asn_map[_ip_chk] = _c_asn
            else:
                _legacy_no_asn_ips.append(_ip_chk)
        else:
            _uncached_exit_ips.append(_ip_chk)
    _ip_cache_hits = len(_ip_rep_map)
    if _legacy_no_asn_ips and len(_uncached_exit_ips) < 500:
        _bf_slots = min(ASN_CACHE_BACKFILL_BATCH, 500 - len(_uncached_exit_ips))
        _uncached_exit_ips.extend(_legacy_no_asn_ips[:_bf_slots])

    if _uncached_exit_ips:
        import json as _json, urllib.request as _ureq
        for _off in range(0, min(len(_uncached_exit_ips), 600), 100):
            _chunk = _uncached_exit_ips[_off:_off + 100]
            try:
                _payload = _json.dumps([{"query": _ip} for _ip in _chunk]).encode("utf-8")
                _req = _ureq.Request(
                    "http://ip-api.com/batch?fields=status,query,as,isp,org,hosting,proxy",
                    data=_payload,
                    headers={"Content-Type": "application/json", "User-Agent": "MW-Hunter/7.4"},
                    method="POST",
                )
                with _ureq.urlopen(_req, timeout=6) as _resp:
                    _rows = _json.loads(_resp.read().decode("utf-8", errors="replace"))
                if isinstance(_rows, list):
                    for _row in _rows:
                        if isinstance(_row, dict) and _row.get("status") == "success":
                            _q = _row.get("query", "")
                            _meta_str = f"{_row.get('as', '')} {_row.get('isp', '')} {_row.get('org', '')}"
                            if _row.get("proxy") or _HIGH_ABUSE_DC_RE.search(_meta_str):
                                _t_val = 2
                            elif not _row.get("hosting"):
                                _t_val = 0
                            else:
                                _t_val = 1
                            _asn_code = _mw_extract_asn(_row.get("as", ""))
                            _ip_rep_map[_q] = _t_val
                            if _asn_code:
                                _ip_asn_map[_q] = _asn_code
                                _ip_rep_cache[_q] = f"{_t_val}:{now_ts}:{_asn_code}"
                            else:
                                _ip_rep_cache[_q] = f"{_t_val}:{now_ts}"
            except Exception:
                break

    _pruned_rep_cache = _mw_prune_ip_rep_cache(_ip_rep_cache, now_ts)
    for _pk in list(_pruned_rep_cache.keys()):
        _orig_cv = _ip_rep_cache.get(_pk)
        if isinstance(_orig_cv, str) and _mw_parse_ip_cache_asn(_orig_cv) and not _mw_parse_ip_cache_asn(_pruned_rep_cache[_pk]):
            _pruned_rep_cache[_pk] = _orig_cv
    sources_state["ip_rep_cache"] = _pruned_rep_cache
    print(f"[IP-CACHE] Exit-IP Reputation Cache: Hits={_ip_cache_hits}/{len(_unique_exit_ips)} | API-Queried={len(_uncached_exit_ips)} | Stored={len(sources_state['ip_rep_cache'])}")

    _beacon_telemetry = _mw_load_beacon_telemetry()
    _cnt_isp = _cnt_cloud = _cnt_dc = 0
    _seen_asns_verified = set()
    for _n in verified:
        _eip = (_n.get("exit_ip") or "").strip()
        _tier = _ip_rep_map.get(_eip, 1)
        _n["cf_rep_tier"] = _tier
        _asn = _ip_asn_map.get(_eip, "")
        _n["asn"] = _asn
        if _asn:
            _seen_asns_verified.add(_asn)
        if _tier == 0:
            _cnt_isp += 1
        elif _tier == 2:
            _cnt_dc += 1
        else:
            _cnt_cloud += 1
    print(f"[GEO-TELEMETRY] Unique ASNs={len(_seen_asns_verified)} | Beacon samples={_beacon_telemetry.get('samples', 0)} (cc={len(_beacon_telemetry.get('cc', {}))}, hosts={len(_beacon_telemetry.get('hosts', {}))})")

    proto_priority = {"VLESS-REALITY": 0, "VLESS-XHTTP": 0, "HYSTERIA2": 0, "SS-2022": 0, "SS-AEAD": 1, "TROJAN-TLS": 2, "VMESS-AEAD": 3, "VLESS-TLS": 4, "VMESS-TLS": 4}

    def quality_sort_key(n):
        # Turbo Composite Score v9 (MTBF-Aware): CF-Clean -> ISP/ASN -> Rarity -> Direct -> Effective Speed -> MTBF Tier -> Proto -> Effective Latency
        cf_rep = int(n.get("cf_rep_tier", 1))
        src_cnt = int(n.get("src_count", 1))
        rarity_tier = 0 if src_cnt <= 1 else (1 if src_cnt <= 2 else 2)
        raw_kbps = max(0, int(n.get("kbps", 0) or 0))
        ewma_kbps = max(0, int(n.get("ewma_kbps", raw_kbps) or raw_kbps))
        eff_kbps = ewma_kbps if ewma_kbps > 0 else raw_kbps
        raw_rtt = max(1, int(n.get("rtt", 999) or 999))
        ewma_rtt = max(1, int(n.get("ewma_rtt", raw_rtt) or raw_rtt))
        eff_rtt = int(round(raw_rtt * 0.55 + ewma_rtt * 0.45))
        streak = int(n.get("streak", 1) or 1)
        mtbf = int(n.get("mtbf_score", compute_mtbf_score(streak, 0, streak, 0.0, 0)) or 0)
        # MTBF tiers: 0=Veteran (multi-run rock-solid), 1=Proven, 2=New/Volatile
        if mtbf >= 65 and streak >= 4 and eff_kbps >= 220:
            mtbf_tier = 0
        elif mtbf >= 42 and streak >= 2 and eff_kbps >= 150:
            mtbf_tier = 1
        else:
            mtbf_tier = 2
        speed_tier = (
            0 if eff_kbps >= 1500 else
            (1 if eff_kbps >= 600 else
            (2 if eff_kbps >= 220 else
            (3 if eff_kbps >= 90 else 4)))
        )
        # Veteran stability promotion: a proven multi-day 280+ KB/s node outranks a transient 650 KB/s newcomer
        if mtbf_tier == 0 and speed_tier == 2 and eff_kbps >= 280:
            speed_tier = 1
        is_direct_like = bool(n.get("direct")) or (str(n.get("transport") or "").lower() in ("grpc", "xhttp", "splithttp", "httpupgrade"))
        direct_pen = 0 if is_direct_like else 45
        mtbf_bonus = min(115, int(round(mtbf * 1.15)))
        speed_bonus = min(90, eff_kbps // 45)
        cc = str(n.get("real_cc", "") or "").upper()
        geo_tel_delta = _mw_geo_telemetry_adjust(cc, n.get("host", ""), bool(n.get("ai_ok")), _beacon_telemetry, now_sec=now_ts)
        dpi_proto_delta = _mw_dpi_proto_bonus(n)
        effective_ms = 1000 + eff_rtt + direct_pen - mtbf_bonus - speed_bonus + geo_tel_delta + dpi_proto_delta
        return (
            0 if n.get("cf_ok") else 1,
            cf_rep,
            rarity_tier,
            0 if is_direct_like else 1,
            speed_tier,
            mtbf_tier,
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
            _cap = 2 if (_n.get("real_cc") not in _MW_SATURATED_CCS) else 1
            _cur = _exit_ip_counts.get(_eip, 0)
            if _cur >= _cap:
                _exit_ip_dups += 1
                continue
            _exit_ip_counts[_eip] = _cur + 1
        all_sorted.append(_n)

    print(
        f"[INFO] Anti-Turnstile v6.7: ISP-Clean={_cnt_isp} | Niche-Cloud={_cnt_cloud} "
        f"| HighAbuse-DC={_cnt_dc} | ExitIP-DupDropped={_exit_ip_dups} (LookedUp={len(_ip_rep_map)}/{len(_unique_exit_ips)})"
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
    asn_counts = {}
    ASN_MAX_CAP = max(25, int(MAX_FINAL_NODES * ASN_MAX_SHARE_RATIO))
    asn_cap_dropped = 0
    sni_counts = {}
    SNI_MAX_CAP = max(24, int(MAX_FINAL_NODES * SNI_MAX_SHARE_RATIO))
    sni_cap_dropped = 0
    proto_counts = {}
    cc_counts = {}
    ai_published = 0
    cf_published = 0
    reality_published = 0

    def try_add(n, max_per_host, max_per_subnet, ignore_asn_cap=False, ignore_sni_cap=False):
        nonlocal ai_published, cf_published, reality_published, asn_cap_dropped, sni_cap_dropped
        nid = id(n)
        if nid in added_ids or len(final_nodes) >= MAX_FINAL_NODES:
            return False
        if n.get("proto") == "VLESS-REALITY" and reality_published >= REALITY_MAX_PUBLISHED:
            return False
        hk = n["host"].lower()
        if host_counts.get(hk, 0) >= max_per_host:
            return False
        subk = subnet24_key(hk)
        if subnet_counts.get(subk, 0) >= max_per_subnet:
            return False
        asnk = str(n.get("asn") or "").strip().upper()
        if asnk and (not ignore_asn_cap) and asn_counts.get(asnk, 0) >= ASN_MAX_CAP:
            asn_cap_dropped += 1
            return False
        snik = _mw_norm_sni_key(n)
        if snik and (not ignore_sni_cap) and sni_counts.get(snik, 0) >= SNI_MAX_CAP:
            sni_cap_dropped += 1
            return False
        added_ids.add(nid)
        host_counts[hk] = host_counts.get(hk, 0) + 1
        subnet_counts[subk] = subnet_counts.get(subk, 0) + 1
        if asnk:
            asn_counts[asnk] = asn_counts.get(asnk, 0) + 1
        if snik:
            sni_counts[snik] = sni_counts.get(snik, 0) + 1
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

    # Seat Block 0 (World-Equal Global Diversity): guarantee top seats for EVERY unique country equally (rarest first!)
    by_cc = {}
    for n in all_sorted:
        cc = n.get("real_cc", "UN")
        if cc != "UN":
            by_cc.setdefault(cc, []).append(n)
    ordered_ccs = sorted(
        by_cc.keys(),
        key=lambda c: (0 if c not in _MW_SATURATED_CCS else 1, len(by_cc[c]), c),
    )
    for cc in ordered_ccs:
        seat_quota = 3 if cc not in _MW_SATURATED_CCS else 2
        seated = 0
        for n in by_cc[cc]:
            if seated >= seat_quota:
                break
            # Relax host/subnet/ASN/SNI caps for guaranteed diversity seats (prevents shared-CDN drops)
            if try_add(n, 12, 24, ignore_asn_cap=True, ignore_sni_cap=True):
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

    _top_asns = sorted(asn_counts.items(), key=lambda kv: (-kv[1], kv[0]))[:3]
    _top_asn_str = ", ".join(f"{k}={v}" for k, v in _top_asns) or "None"
    print(f"[ASN-DIVERSITY] UniqueFinalASNs={len(asn_counts)} | Cap={ASN_MAX_CAP} (15%) | CapDropped={asn_cap_dropped} | Top3={_top_asn_str}")
    _top_snis = sorted(sni_counts.items(), key=lambda kv: (-kv[1], kv[0]))[:3]
    _top_sni_str = ", ".join(f"{k}={v}" for k, v in _top_snis) or "None"
    print(f"[SNI-DIVERSITY] UniqueFinalSNIs={len(sni_counts)} | Cap={SNI_MAX_CAP} (12%) | Reality={reality_published}/{REALITY_MAX_PUBLISHED} | CapDropped={sni_cap_dropped} | Top3={_top_sni_str}")

    prev_line_cnt = 0
    if os.path.isfile(PREV_FEED_FILE):
        with open(PREV_FEED_FILE, "r", encoding="utf-8", errors="ignore") as _pf_cnt:
            prev_line_cnt = sum(1 for _ in _pf_cnt)
    # MW_PHASE1_PRE_PUB_FAST_PRUNE: Refresh live route_pool.enc right before publish to eliminate cron race overlap
    try:
        _live_ghost_ex = load_ghost_route_exclusions(prefer_live=True)
        if _live_ghost_ex.get("pool_count", 0) > 0:
            for _gk in ("uris", "exact", "direct_hosts", "direct_ips"):
                ghost_exclusions[_gk].update(_live_ghost_ex.get(_gk, set()))
            ghost_exclusions["pool_count"] = max(
                int(ghost_exclusions.get("pool_count", 0)),
                int(_live_ghost_ex.get("pool_count", 0)),
            )
    except Exception as _ge_live:
        print(f"[WARN] Pre-publish live ghost refresh failed (using initial snapshot): {_ge_live}")
    if ghost_exclusions.get('pool_count', 0) > 0:
        _clean_final = []
        _pre_pub_drop = 0
        for _fn in final_nodes:
            if is_node_overlapping_ghost(_fn, ghost_exclusions):
                ghost_overlap_excluded += 1
                _pre_pub_drop += 1
            else:
                _clean_final.append(_fn)
        if _pre_pub_drop > 0:
            print(f"[ZERO-OVERLAP] Pre-publish Fast-Prune removed {_pre_pub_drop} late-overlap node(s) (live ghost={ghost_exclusions.get('pool_count', 0)}).")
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

    if not final_nodes and prev_line_cnt == 0:
        print("[WARN] No verified servers found and no previous feed to preserve.")
        return 0

    # World-Head First Ordering: top 2 nodes of EVERY unique country sit at the VERY TOP of vip_clean.txt
    # so even clients with smaller read limits immediately receive ALL rare countries!
    _final_by_cc = {}
    for _fn in final_nodes:
        _fcc = _fn.get("real_cc", "UN")
        _final_by_cc.setdefault(_fcc, []).append(_fn)
    _head_ccs = sorted(
        _final_by_cc.keys(),
        key=lambda c: (0 if c in NEAR_LOW_PING_COUNTRIES else (1 if (c not in EU_LOW_PING_COUNTRIES and c not in _MW_SATURATED_CCS) else (2 if c not in _MW_SATURATED_CCS else 3)), c),
    )
    world_head = []
    head_ids = set()
    for _hcc in _head_ccs:
        for _hn in _final_by_cc[_hcc][:2]:
            world_head.append(_hn)
            head_ids.add(id(_hn))

    rem_nodes = [n for n in final_nodes if id(n) not in head_ids]
    final_near = [n for n in rem_nodes if n.get("real_cc") in NEAR_LOW_PING_COUNTRIES]
    final_ai_top = [n for n in rem_nodes if n.get("ai_ok") and n.get("real_cc") not in NEAR_LOW_PING_COUNTRIES][:24]
    ai_top_ids = {id(n) for n in final_ai_top}
    final_rare_rest = [
        n for n in rem_nodes
        if n.get("real_cc") not in NEAR_LOW_PING_COUNTRIES
        and n.get("real_cc") not in EU_LOW_PING_COUNTRIES
        and n.get("real_cc") not in _MW_SATURATED_CCS
        and id(n) not in ai_top_ids
    ]
    final_eu = [
        n for n in rem_nodes
        if n.get("real_cc") in EU_LOW_PING_COUNTRIES
        and n.get("real_cc") not in NEAR_LOW_PING_COUNTRIES
        and id(n) not in ai_top_ids
    ]
    final_major_rest = [
        n for n in rem_nodes
        if n.get("real_cc") not in NEAR_LOW_PING_COUNTRIES
        and n.get("real_cc") not in EU_LOW_PING_COUNTRIES
        and n.get("real_cc") in _MW_SATURATED_CCS
        and id(n) not in ai_top_ids
    ]
    ordered_final = world_head + final_near + final_ai_top + final_rare_rest + final_eu + final_major_rest

    # Stability Shield V5.2: Publish Circuit Breaker (never overwrite healthy feed with degraded outage scan)
    _prev_feed_lines = []
    if os.path.exists(PREV_FEED_FILE):
        try:
            with open(PREV_FEED_FILE, "r", encoding="utf-8", errors="ignore") as _pf:
                _prev_feed_lines = [
                    ln.strip() for ln in _pf
                    if ln.strip() and not ln.strip().startswith("#") and "://" in ln
                ]
        except Exception:
            _prev_feed_lines = []

    _force_pub = os.environ.get("MW_FORCE_PUBLISH", "").strip() == "1"
    if _mw_check_circuit_breaker(len(ordered_final), len(cc_counts), _prev_feed_lines, _force_pub):
        with open("vip_clean.txt", "w", encoding="utf-8") as f:
            for _ln in _prev_feed_lines:
                f.write(_ln + "\n")
        with open("registry.json", "w", encoding="utf-8") as f:
            json.dump(prev_registry, f, ensure_ascii=False, separators=(",", ":"))
        _prev_ss = load_json_safe(PREV_SOURCES_FILE, {})
        if not isinstance(_prev_ss, dict):
            _prev_ss = {}
        _prev_ss["ip_rep_cache"] = sources_state.get("ip_rep_cache", _prev_ss.get("ip_rep_cache", {}))
        with open("sources_state.json", "w", encoding="utf-8") as f:
            json.dump(_prev_ss, f, ensure_ascii=False, indent=2)
        _cb_elapsed = round(time.monotonic() - t_start, 1)
        _cb_utc = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
        with _MW_TG_HEALTH_LOCK:
            _cb_tg_ok = _MW_TG_STATS["ok"]
            _cb_tg_chk = _MW_TG_STATS["checked"]
        _cb_msg = (
            f"⚠️🛡️ [صمّام الأمان] تم إيقاف نشر دورة متدهورة لحماية القائمة!\n"
            f"⏱ {_cb_utc} | المدة: {_cb_elapsed}s | تيليغرام: {_cb_tg_ok}/{_cb_tg_chk}\n"
            f"• نتيجة الفحص الهابطة: {len(ordered_final)} سيرفر ({len(cc_counts)} دولة)\n"
            f"• الإجراء: الإبقاء على القائمة السليمة السابقة ({len(_prev_feed_lines)} سيرفر) دون تعديل ✓"
        )
        with open("stats.txt", "w", encoding="utf-8") as f:
            f.write(_cb_msg + "\n")
        if not os.path.exists("feeds_meta.json"):
            with open("feeds_meta.json", "w", encoding="utf-8") as _mf:
                json.dump(
                    {
                        "version": "7.3",
                        "updated_utc": _cb_utc,
                        "published": len(_prev_feed_lines),
                        "circuit_breaker_triggered": True,
                        "degraded_published": len(ordered_final),
                        "degraded_countries": len(cc_counts),
                    },
                    _mf,
                    ensure_ascii=False,
                    separators=(",", ":"),
                )
        print(_cb_msg)
        send_telegram(_cb_msg)
        return 0

    with open("vip_clean.txt", "w", encoding="utf-8") as f:
        for n in ordered_final:
            f.write(n["uri"] + "\n")

    # Build updated MTBF Reputation Registry (published + verified reserve + adaptive grace for golden/veteran nodes)
    new_registry = {}
    def _build_reg_entry(n):
        fp_k = n["fp"]
        old_e = prev_registry.get(fp_k, {})
        fs = int(n.get("first_seen", old_e.get("first_seen", now_ts)) or now_ts)
        st = int(n.get("streak", 1) or 1)
        ok_r = int(n.get("ok_runs", int(old_e.get("ok_runs", max(0, st - 1)) or 0) + 1))
        fail_r = int(n.get("fail_runs", old_e.get("fail_runs", 0)) or 0)
        ek = int(n.get("ewma_kbps", n.get("kbps", 0)) or 0)
        er = int(n.get("ewma_rtt", n["rtt"]) or n["rtt"])
        mtbf = int(n.get("mtbf_score", compute_mtbf_score(ok_r, fail_r, st, max(0.0, (now_ts - fs) / 3600.0), 0)) or 0)
        return {
            "uri": n["uri"],
            "cc": n.get("real_cc", "UN"),
            "rtt": n["rtt"],
            "kbps": n.get("kbps", 0),
            "ewma_rtt": er,
            "ewma_kbps": ek,
            "ai_ok": bool(n.get("ai_ok")),
            "cf_ok": bool(n.get("cf_ok")),
            "streak": st,
            "ok_runs": ok_r,
            "fail_runs": fail_r,
            "mtbf_score": mtbf,
            "fails": 0,
            "first_seen": fs,
            "last_seen": now_ts,
        }

    for n in ordered_final:
        new_registry[n["fp"]] = _build_reg_entry(n)

    # Also track top verified reserve nodes (not published this cycle) so their MTBF history isn't lost
    for n in all_sorted:
        if len(new_registry) >= 720:
            break
        fp_r = n.get("fp")
        if fp_r and fp_r not in new_registry:
            new_registry[fp_r] = _build_reg_entry(n)

    grace_kept = 0
    for fp, old_e in prev_registry.items():
        if fp in new_registry or fp in verified_fps or len(new_registry) >= 900:
            continue
        streak = int(old_e.get("streak", 0) or 0)
        ok_r = int(old_e.get("ok_runs", streak) or streak)
        fails = int(old_e.get("fails", 0) or 0) + 1
        fail_r = int(old_e.get("fail_runs", max(0, fails - 1)) or 0) + 1
        fs = int(old_e.get("first_seen", now_ts) or now_ts)
        age_h = max(0.0, (now_ts - fs) / 3600.0)
        pre_outage_mtbf = compute_mtbf_score(ok_r, max(0, fail_r - fails), streak, age_h, 0)
        # Adaptive Grace: Veterans (pre-outage mtbf>=65 & ok>=6) get 2 grace cycles; Golden (streak>=3) get 1 cycle (never published while down)
        max_grace = 2 if (pre_outage_mtbf >= 65 and ok_r >= 6) else (1 if streak >= 3 else 0)
        if max_grace > 0 and fails <= max_grace:
            e_copy = dict(old_e)
            e_copy["fails"] = fails
            e_copy["ok_runs"] = ok_r
            e_copy["fail_runs"] = fail_r
            e_copy["mtbf_score"] = compute_mtbf_score(ok_r, fail_r, streak, age_h, fails)
            new_registry[fp] = e_copy
            grace_kept += 1

    with open("registry.json", "w", encoding="utf-8") as f:
        json.dump(new_registry, f, ensure_ascii=False, separators=(",", ":"))

    _tg_quar_now, _tg_prom_now, _tg_html_anomaly = _mw_apply_tg_self_healing(
        sources_state, seed_health, auto_sources, now_ts
    )
    if _tg_quar_now or _tg_prom_now or _tg_html_anomaly:
        print(
            f"[TG-SELF-HEAL] Quarantined72h={_tg_quar_now} | PromotedWave2={_tg_prom_now} "
            f"| HtmlAnomaly={_tg_html_anomaly}"
        )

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
    mtbf_scores = [int(n.get("mtbf_score", 0) or 0) for n in ordered_final]
    avg_mtbf = int(sum(mtbf_scores) / max(1, len(mtbf_scores)))
    veteran_cnt = sum(1 for n in ordered_final if int(n.get("mtbf_score", 0) or 0) >= 65 and int(n.get("streak", 0) or 0) >= 4)
    proven_cnt = sum(1 for n in ordered_final if int(n.get("mtbf_score", 0) or 0) >= 42 and int(n.get("streak", 0) or 0) >= 2)
    grpc_nodes = [n for n in ordered_final if n.get("transport") == "grpc" or "type=grpc" in str(n.get("uri", "")).lower()]
    grpc_published = len(grpc_nodes)
    grpc_by_proto = {}
    for _gn in grpc_nodes:
        _gp = str(_gn.get("proto") or "OTHER")
        grpc_by_proto[_gp] = grpc_by_proto.get(_gp, 0) + 1
    grpc_detail = ", ".join(f"{k}={v}" for k, v in sorted(grpc_by_proto.items()))
    grpc_stats_suffix = f" | gRPC={grpc_published} ({grpc_detail})" if grpc_detail else f" | gRPC={grpc_published}"

    lines = [
        "==========================================================",
        f"MaintenanceWorld VPN — Cloud Hunter Stats (v7.5 Reality+Vision+gRPC+SS-2022+MTBF Global Meta-Crawler {mode_label})",
        f"Updated: {now_utc} | Scan Duration: {elapsed}s",
        f"Candidates: {len(candidates)} | Real-Verified: {len(verified)} | Published: {len(ordered_final)} | Countries: {len(cc_counts)} | AI-Clean: {ai_published} | CF-Clean: {cf_published}",
        f"Reputation: Prev-Kept={kept_from_prev} | Golden-Grace={grace_kept} | Dead-Purged={dead_prev} | Newly-Found={newly_verified} | MTBF avg={avg_mtbf} (Veteran={veteran_cnt}, Proven={proven_cnt})",
        f"Sources: Active={len(active_feeds)} | Auto-Discovered={len(auto_sources)} (+{newly_discovered_sources}) | Quarantined={quarantined_count}",
        f"Tier-0 Near/MENA Published: {near_added} ({near_cc_str})",
        f"Tier-1 Europe Published: {eu_added} | Filtered: Blocked-CC={blocked_dropped} | Slow-Drop={slow_dropped} | Fake-Near={fake_near_dropped}",
        f"Performance: RTT min={(min(rtts) if rtts else 0)}ms avg={avg_rtt}ms | Real Speed avg={avg_kbps} KB/s (tested={len(speeds)})",
        "Protocols: " + ", ".join(f"{k}={v}" for k, v in sorted(proto_counts.items())) + grpc_stats_suffix,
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
        "version": "7.5",
        "grpc_published": grpc_published,
        "mtbf_avg": avg_mtbf,
        "mtbf_veteran": veteran_cnt,
        "mtbf_proven": proven_cnt,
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
    if _tg_html_anomaly:
        send_telegram(
            f"🚨 [تنبيه بنية تيليغرام] كل قنوات t.me/s/ أعادت صفحات HTML كبيرة بـ 0 روابط ({_MW_TG_STATS['html_anomaly']}/{_MW_TG_STATS['checked']})!\n"
            f"• تم منع الحجر الخاطئ تلقائياً — راجع صيغة HTML تيليغرام أو IP الـ Runner."
        )
    if ev_name == "workflow_dispatch" or len(ordered_final) < 80 or (utc_hour % 4 == 0):
        protos_str = ", ".join(f"{k}={v}" for k, v in sorted(proto_counts.items()))
        top12_str = ", ".join(f"{k}={v}" for k, v in sorted(cc_counts.items(), key=lambda kv: -kv[1])[:12])
        tg_msg = (
            f"🌍⚡ تقرير الراصد الرئيسي (Cloud Hunter v7.5)\n"
            f"⏱ {now_utc} | المدة: {elapsed}s\n"
            f"========================================\n"
            f"• المنشور: {len(ordered_final)} سيرفر ({len(cc_counts)} دولة)\n"
            f"• الفحص: {len(candidates)} مرشح ⟶ {len(verified)} شغّال\n"
            f"• السرعة: متوسط {avg_kbps} KB/s | البنغ: {(min(rtts) if rtts else 0)}–{avg_rtt}ms\n"
            f"• النظافة: CF={cf_published} | AI={ai_published} | قريب/عربي={near_added}\n"
            f"• البروتوكولات: {protos_str} | gRPC={grpc_published}\n"
            f"• الاستقرار (MTBF): avg={avg_mtbf} (Veteran={veteran_cnt} | Proven={proven_cnt})\n"
            f"• أعلى الدول: {top12_str}\n"
            f"• العزل الصفري: Ghost={ghost_exclusions.get('pool_count', 0)} | مستبعد={ghost_overlap_excluded} ✓"
        )
        send_telegram(tg_msg)

    try:
        notify_eg_gulf_no_ae_telegram(ordered_final, now_utc, ev_name)
    except Exception as _eg_err:
        print(f"[TG-EG-GULF] Skip: {_eg_err}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
