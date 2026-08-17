import json
from scanner.parser import normalize_networks


def load_sample_data(file_path):
    with open(file_path, "r") as file:
        return json.load(file)


def scan_sample():

    networks = load_sample_data(
        "data/sample_scan.json"
    )

    return normalize_networks(networks)


if __name__ == "__main__":
    networks = scan_sample()

    print(f"Networks found: {len(networks)}")

    for network in networks:
        print(
            network["ssid"],
            network["bssid"],
            network["security"]
        )