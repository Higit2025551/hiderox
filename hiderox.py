import os
import requests, base64
import re
from datetime import datetime

try:
    with open(".env") as f:
        for line in f:
            if "=" in line and not line.startswith("#"):
                k, v = line.strip().split("=", 1)
                os.environ.setdefault(k, v.strip().strip('"').strip("'"))
except:
    pass

VT_KEY = os.environ.get("VT_API_KEY")
OTX_KEY = os.environ.get("OTX_KEY")
THREATFOX_KEY = os.environ.get("THREATFOX_KEY")
ABUSE_KEY = os.environ.get("ABUSEIPDB_KEY")
SHODAN_KEY = os.environ.get("SHODAN_API_KEY") or os.environ.get("SHODAN_KEY")

def detect_type(ioc):
    if re.match(r"^\d+\.\d+\.\d+\.\d+$", ioc):
        return "ip"
    if re.match(r"^[a-fA-F0-9]{32}$|^[a-fA-F0-9]{40}$|^[a-fA-F0-9]{64}$", ioc):
        return "hash"
    if ioc.startswith("http"):
        return "url"
    if "." in ioc and " " not in ioc:
        return "domain"
    return "unknown"

def check_vt(ioc):
    print("\n--- [ VirusTotal ] ---")
    if not VT_KEY:
        print("No VT_API_KEY found")
        return 0
    t = detect_type(ioc)
    if t == "ip":
        url = f"https://www.virustotal.com/api/v3/ip_addresses/{ioc}"
    elif t == "domain":
        url = f"https://www.virustotal.com/api/v3/domains/{ioc}"
    elif t == "hash":
        url = f"https://www.virustotal.com/api/v3/files/{ioc}"
    elif t == "url":
        uid = base64.urlsafe_b64encode(ioc.encode()).decode().strip("=")
        url = f"https://www.virustotal.com/api/v3/urls/{uid}"
    else:
        print("VirusTotal: IP, Domain, URL or Hash required")
        return 0
    try:
        r = requests.get(url, headers={"x-apikey": VT_KEY}, timeout=15)
        stats = r.json().get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
        m = stats.get('malicious', 0)
        print(f"Malicious: {m} | Suspicious: {stats.get('suspicious', 0)} | Harmless: {stats.get('harmless', 0)}")
        return m
    except Exception as e:
        print(f"VirusTotal Error: {e}")
        return 0

def check_otx(ioc):
    print("\n--- [ AlienVault OTX ] ---")
    if not OTX_KEY:
        print("No OTX_KEY found")
        return 0
    t = detect_type(ioc)
    types = {"ip": "IPv4", "domain": "domain", "hash": "file", "url": "URL"}
    if t not in types:
        print("OTX: Unsupported IOC type")
        return 0
    try:
        url = f"https://otx.alienvault.com/api/v1/indicators/{types[t]}/{ioc}/general"
        r = requests.get(url, headers={"X-OTX-API-KEY": OTX_KEY}, timeout=15)
        if r.status_code == 404:
            print("OTX: Not found in OTX")
            return 0
        if r.status_code != 200:
            print(f"OTX Error: {r.status_code}")
            return 0
        d = r.json()
        pulses = d.get("pulse_info", {}).get("count", 0)
        print(f"Pulses: {pulses}")
        print(f"Reputation: {d.get('reputation', 0)}")
        if d.get("country_name"):
            print(f"Country: {d.get('country_name')}")
        return pulses
    except Exception as e:
        print(f"OTX Error: {e}")
        return 0

def check_threatfox(ioc):
    print("\n--- [ ThreatFox ] ---")
    if not THREATFOX_KEY:
        print("No THREATFOX_KEY found")
        return 0
    try:
        r = requests.post(
            "https://threatfox-api.abuse.ch/api/v1/",
            headers={"Auth-Key": THREATFOX_KEY},
            json={"query": "search_ioc", "search_term": ioc},
            timeout=15
        )
        d = r.json()
        if d.get("query_status") != "ok":
            print("Not found in ThreatFox")
            return 0
        data = d.get("data", [])
        print(f"Found: {len(data)} result(s)")
        for item in data[:3]:
            print(f"Malware: {item.get('malware_printable')} | Type: {item.get('threat_type')} | Confidence: {item.get('confidence_level')}%")
        return len(data)
    except Exception as e:
        print(f"ThreatFox Error: {e}")
        return 0

def check_abuse(ioc):
    print("\n--- [ AbuseIPDB ] ---")
    if detect_type(ioc) != "ip":
        print("AbuseIPDB: IP only")
        return 0
    if not ABUSE_KEY:
        print("No ABUSEIPDB_KEY found")
        return 0
    try:
        r = requests.get(
            "https://api.abuseipdb.com/api/v2/check",
            headers={"Key": ABUSE_KEY, "Accept": "application/json"},
            params={"ipAddress": ioc, "maxAgeInDays": 90},
            timeout=15
        )
        d = r.json().get("data", {})
        score = d.get("abuseConfidenceScore", 0)
        print(f"Abuse Score: {score}% | Reports: {d.get('totalReports')}")
        print(f"Country: {d.get('countryCode')} | ISP: {d.get('isp')}")
        return score
    except Exception as e:
        print(f"AbuseIPDB Error: {e}")
        return 0

def check_shodan(ioc):
    print("\n--- [ Shodan ] ---")
    if detect_type(ioc) != "ip":
        print("Shodan: IP only")
        return 0
    if not SHODAN_KEY:
        print("No SHODAN_API_KEY found in .env")
        return 0
    try:
        r = requests.get(f"https://api.shodan.io/shodan/host/{ioc}", params={"key": SHODAN_KEY}, timeout=15)
        if r.status_code in (403, 404):
            print("No Shodan data for this IP")
            return 0
        if r.status_code != 200:
            print(f"Shodan Error: {r.status_code}")
            return 0
        d = r.json()
        print(f"Org: {d.get('org')} | ISP: {d.get('isp')}")
        print(f"Country: {d.get('country_name')} | City: {d.get('city')}")
        print(f"OS: {d.get('os')}")
        print(f"Open Ports: {d.get('ports')}")
        print(f"Hostnames: {d.get('hostnames')}")
        globals()["is_tor_host"] = any("tor" in h.lower() for h in d.get("hostnames", []))
        vulns = list(d.get("vulns", []))
        print(f"Vulns: {vulns[:10] if vulns else 'None found'}")
        return len(vulns)
    except Exception as e:
        print(f"Shodan Error: {e}")
        return 0

def save_blocked(ioc, ioc_type, vt_mal, abuse_score):
    try:
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        with open("blocked.txt", "a") as f:
            f.write(f"{now} | {ioc_type} | {ioc} | VT Malicious: {vt_mal} | AbuseIPDB: {abuse_score}%\n")
        print("Saved to blocked.txt")
    except Exception as e:
        print(f"Could not save to blocked.txt: {e}")

def show_verdict(vt_mal, fox_found, otx_pulses, abuse_score, ioc, shodan_vulns=0, is_tor=False):
    print("\n================ FINAL VERDICT ================")
    if vt_mal >= 10 or abuse_score >= 80 or (vt_mal >= 5 and fox_found) or (abuse_score >= 50 and is_tor):
        print(f"VERDICT: MALICIOUS - BLOCK {ioc}")
        print("Reason: AbuseIPDB 50%+ on Tor hostname" if (is_tor and abuse_score >= 50 and vt_mal < 10) else "Reason: High malicious score across multiple engines")
        save_blocked(ioc, detect_type(ioc), vt_mal, abuse_score)
    elif vt_mal >= 1 or abuse_score >= 20 or fox_found or otx_pulses >= 10 or shodan_vulns >= 1:
        print(f"VERDICT: SUSPICIOUS - MONITOR {ioc}")
        print("Reason: Some engines flagged this indicator, but it is not confirmed as malware")
    else:
        print(f"VERDICT: CLEAN - SAFE {ioc}")
        print("Reason: No engine confirmed this indicator as malicious")
    print("===============================================")


def main():
    print("=" * 50)
    print("  HIDEROX - IOC Enrichment Tool")
    print("  VT | OTX | ThreatFox | AbuseIPDB | Shodan")
    print("=" * 50)
    print(datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
    while True:
        ioc = input("\nEnter IOC (IP/domain/hash/url) or 'q' to quit: ").strip()
        if ioc.lower() in ("q", "quit", "exit"):
            break
        if not ioc:
            continue
        print(f"\n[*] IOC: {ioc} | Type: {detect_type(ioc)}")
        globals()["is_tor_host"] = False
        vt_mal = check_vt(ioc)
        otx_pulses = check_otx(ioc)
        fox_found = check_threatfox(ioc)
        m = re.search(r"[0-9]+[.][0-9]+[.][0-9]+[.][0-9]+", ioc)
        ip_ioc = m.group(0) if detect_type(ioc) == "url" and m else ioc
        abuse_score = check_abuse(ip_ioc)
        shodan_vulns = check_shodan(ip_ioc)
        show_verdict(vt_mal, fox_found, otx_pulses, abuse_score, ioc, shodan_vulns, globals().get("is_tor_host", False))
        print("\n" + "-" * 50)

if __name__ == "__main__":
    main()
