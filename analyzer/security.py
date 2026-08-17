def analyze_security(network):

    security = network.get(
        "security",
        "UNKNOWN"
    ).upper()

    cipher = network.get(
        "cipher",
        ""
    ).upper()

    result = {
        "security": security,
        "cipher": cipher,
        "risk": "LOW",
        "findings": []
    }

    if security == "OPEN":

        result["risk"] = "HIGH"

        result["findings"].append(
            "Open network detected"
        )

    elif security == "WPA/TKIP":

        result["risk"] = "HIGH"

        result["findings"].append(
            "Weak TKIP encryption detected"
        )

    elif security == "WPA2-PSK":

        result["risk"] = "LOW"

    elif security == "WPA3-SAE":

        result["risk"] = "LOW"

    else:

        result["risk"] = "MEDIUM"

        result["findings"].append(
            "Unknown security configuration"
        )

    return result