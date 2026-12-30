import os

import requests

from hiderox import THREATFOX_KEY


def main() -> None:
    key = THREATFOX_KEY or os.environ.get("THREATFOX_KEY")
    if not key:
        print("Error: THREATFOX_KEY not found. Set it in .env or your environment.")
        raise SystemExit(1)

    url = "https://threatfox-api.abuse.ch/api/v1/"
    headers = {"Auth-Key": key}
    try:
        r = requests.post(url, json={"query": "get_iocs", "days": 7}, headers=headers, timeout=30)
        if r.status_code != 200:
            print(f"ThreatFox Error: HTTP {r.status_code}")
            raise SystemExit(1)
        j = r.json()
    except (requests.RequestException, ValueError) as e:
        print(f"ThreatFox Error: {e}")
        raise SystemExit(1)

    if not isinstance(j, dict):
        print("ThreatFox Error: Unexpected response format")
        raise SystemExit(1)

    data = j.get("data")
    print("Status:", j.get("query_status"))
    print("Total:", len(data) if isinstance(data, list) else 0)
    if isinstance(data, list) and data:
        ioc = data[0]["ioc"]
        print(f"[*] Fresh IOC: {ioc}")
        try:
            r2 = requests.post(
                url,
                json={"query": "search_ioc", "search_term": ioc},
                headers=headers,
                timeout=15,
            )
            if r2.status_code != 200:
                print(f"ThreatFox Error: HTTP {r2.status_code}")
                raise SystemExit(1)
            j2 = r2.json()
        except (requests.RequestException, ValueError) as e:
            print(f"ThreatFox Error: {e}")
            raise SystemExit(1)

        if not isinstance(j2, dict):
            print("ThreatFox Error: Unexpected response format")
            raise SystemExit(1)

        print("Check:", j2.get("query_status"))
        matches = j2.get("data")
        if isinstance(matches, list):
            for item in matches[:2]:
                print(
                    f" - {item.get('threat_type')} | {item.get('malware')} | "
                    f"{item.get('confidence_level')}%"
                )
    else:
        print(j)


if __name__ == "__main__":
    main()
