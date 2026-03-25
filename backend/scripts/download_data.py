#!/usr/bin/env python3
"""Download Splunk attack_data subset from GitHub via LFS media URLs.

Downloads 3 technique folders:
- T1059.001/malicious_cmd_line_samples — Sysmon XML (Execution phase)
- T1110.001/rdp_brute_sysmon — Sysmon XML (Credential Access)
- T1071.001/http_user_agents — Suricata NDJSON (C2 phase)
"""

import httpx
from pathlib import Path

BASE_URL = "https://media.githubusercontent.com/media/splunk/attack_data/master/datasets/attack_techniques"

DATASETS = [
    {
        "technique": "T1059.001",
        "folder": "malicious_cmd_line_samples",
        "files": [
            "malicious_cmd_line_samples.yml",
            "windows-sysmon.log",
        ],
    },
    {
        "technique": "T1110.001",
        "folder": "rdp_brute_sysmon",
        "files": [
            "rdp_brute_sysmon.yml",
            "sysmon.log",
        ],
    },
    {
        "technique": "T1071.001",
        "folder": "http_user_agents",
        "files": [
            "http_user_agents.yml",
            "suricata_c2.log",
            "suricata_malware.log",
            "suricata_pua.log",
            "suricata_rmm.log",
        ],
    },
]


def download_file(url: str, dest_path: Path) -> bool:
    print(f"  Downloading: {url}")
    try:
        with httpx.stream("GET", url, follow_redirects=True, timeout=120.0) as response:
            if response.status_code != 200:
                print(f"    ERROR: HTTP {response.status_code}")
                return False
            dest_path.parent.mkdir(parents=True, exist_ok=True)
            with open(dest_path, "wb") as f:
                for chunk in response.iter_bytes(chunk_size=8192):
                    f.write(chunk)
            size = dest_path.stat().st_size
            if size < 200:
                print(f"    WARNING: {size} bytes (likely LFS pointer, need git lfs pull)")
            else:
                print(f"    OK: {size} bytes")
            return True
    except Exception as e:
        print(f"    ERROR: {e}")
        return False


def main():
    data_dir = Path(__file__).parent.parent / "data"
    data_dir.mkdir(parents=True, exist_ok=True)

    total_files = 0
    successful_files = 0

    for dataset in DATASETS:
        technique = dataset["technique"]
        folder = dataset["folder"]
        print(f"\n[{technique}/{folder}]")

        technique_dir = data_dir / technique / folder
        technique_dir.mkdir(parents=True, exist_ok=True)

        for filename in dataset["files"]:
            total_files += 1
            url = f"{BASE_URL}/{technique}/{folder}/{filename}"
            dest_path = technique_dir / filename
            if download_file(url, dest_path):
                successful_files += 1

    print(f"\n{'='*50}")
    print(f"Downloaded {successful_files}/{total_files} files")
    print(f"Data directory: {data_dir}")


if __name__ == "__main__":
    main()