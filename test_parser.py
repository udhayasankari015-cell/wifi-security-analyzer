from scanner.parser import normalize_network


test_network = {
    "ssid": "TestWiFi",
    "bssid": "AA:BB:CC:11:22:33",
    "channel": "6",
    "frequency": "2437",
    "signal": "-45",
    "security": "WPA2-PSK",
    "cipher": "CCMP"
}


result = normalize_network(test_network)

print(result)