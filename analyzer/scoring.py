SEVERITY_DEDUCTIONS = {
    "CRITICAL": 25,
    "HIGH": 15,
    "MEDIUM": 8,
    "LOW": 3,
    "INFORMATIONAL": 1
}


def calculate_score(vulnerabilities):

    score = 100

    for vulnerability in vulnerabilities:

        severity = vulnerability[
            "severity"
        ].upper()

        deduction = SEVERITY_DEDUCTIONS.get(
            severity,
            0
        )

        score -= deduction

    return max(0, score)


def get_rating(score):

    if score >= 90:
        return "STRONG"

    elif score >= 75:
        return "GOOD"

    elif score >= 60:
        return "FAIR"

    elif score >= 40:
        return "WEAK"

    else:
        return "CRITICAL"