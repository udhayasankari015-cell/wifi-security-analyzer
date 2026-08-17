from analyzer.security import analyze_security


network = {
    "ssid": "TestWiFi",
    "security": "OPEN",
    "cipher": ""
}

result = analyze_security(network)

print(result)