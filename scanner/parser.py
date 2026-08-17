def normalize_network(network):
    """
    Convert one scanned network into a standard format.
    """

    return {
        "ssid": network.get("ssid", "Unknown"),
        "bssid": network.get("bssid", ""),
        "channel": network.get("channel", ""),
        "frequency": network.get("frequency", ""),
        "signal": network.get("signal", ""),
        "security": network.get("security", "UNKNOWN"),
        "cipher": network.get("cipher", "")
    }


def normalize_networks(networks):
    """
    Normalize a list of Wi-Fi networks.
    """

    return [
        normalize_network(network)
        for network in networks
    ]