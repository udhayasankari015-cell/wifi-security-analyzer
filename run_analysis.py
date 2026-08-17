import json

from scanner.scanner import scan_sample
from analyzer.security import analyze_security
from analyzer.vulnerability import detect_vulnerabilities
from analyzer.scoring import calculate_score, get_rating
from analyzer.fingerprint import signal_quality, detect_band, possible_randomized_mac

networks = scan_sample()

results = []

for network in networks:

    security_result = analyze_security(network)

    vulnerabilities = detect_vulnerabilities(
        network
    )

    score = calculate_score(
        vulnerabilities
    )

    rating = get_rating(score)

    signal = network.get("signal")

    signal_status = signal_quality(signal)

    frequency = network.get("frequency")

    band = detect_band(frequency)

    mac = network.get("bssid")

    mac_randomized = possible_randomized_mac(mac)

    result = {
        "ssid": network.get("ssid"),
        "bssid": network.get("bssid"),
        "channel": network.get("channel"),
        "frequency": network.get("frequency"),
        "band": band,
        "signal": network.get("signal"),
        "signal_quality": signal_status,
        "security": security_result.get("security"),
        "cipher": security_result.get("cipher"),
        "possible_mac_randomization": mac_randomized,
        "score": score,
        "rating": rating,
        "vulnerabilities": vulnerabilities
    }

    results.append(result)

    print("\n----------------------------")

    print(
        "SSID:",
        network["ssid"]
    )

    print(
        "BSSID:",
        network["bssid"]
    )

    print(
        "Possible MAC Randomization:",
        mac_randomized
    )

    print(
        "Security:",
        security_result["security"]
    )

    print("Frequency:", network["frequency"], "MHz")
    print("Band:", band)

    print(
        "Signal:",
        network["signal"]
    )

    print("Signal Quality:", signal_status)

    print(
        "Score:",
        score
    )

    print(
        "Rating:",
        rating
    )

    print("Vulnerabilities:")

    if vulnerabilities:

        for vulnerability in vulnerabilities:

            print(
                "-",
                vulnerability["severity"],
                vulnerability["name"]
            )

    else:

        print(
            "- No major vulnerabilities detected"
        )

with open(
    "output/scan_results.json",
    "w"
) as file:

    json.dump(
        results,
        file,
        indent=4
    )

print("\nResults saved to output/scan_results.json")