def signal_quality(signal):

    try:
        signal = float(signal)
    except (ValueError, TypeError):
        return "UNKNOWN"

    if signal >= -50:
        return "EXCELLENT"

    if signal >= -60:
        return "GOOD"

    if signal >= -70:
        return "FAIR"

    return "WEAK"

def possible_randomized_mac(mac):

    if not mac:
        return False

    try:
        first_octet = int(
            mac.split(":")[0],
            16
        )
    except ValueError:
        return False

    # Locally administered address bit
    return bool(first_octet & 2)

def detect_band(frequency):

    try:
        frequency = int(frequency)
    except (ValueError, TypeError):
        return "UNKNOWN"

    if 2400 <= frequency < 2500:
        return "2.4 GHz"

    if 5000 <= frequency < 5900:
        return "5 GHz"

    if 5900 <= frequency <= 7100:
        return "6 GHz"

    return "UNKNOWN"