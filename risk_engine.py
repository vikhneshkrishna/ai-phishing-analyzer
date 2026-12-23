
# PhishGuard AI
# Risk classification module


def classify_risk(raw_score):

    score = max(0, min(raw_score, 100))

    if score >= 80:
        level = "CRITICAL"

    elif score >= 60:
        level = "HIGH"

    elif score >= 30:
        level = "MEDIUM"

    else:
        level = "LOW"

    return score, level


def recommend_action(level):

    if level == "CRITICAL":

        return "Escalate immediately to the security team."

    elif level == "HIGH":

        return "Investigate sender, links and email headers."

    elif level == "MEDIUM":

        return "Perform additional manual analysis."

    else:

        return (
            "Review any detected indicators and email context. "
            "A low risk score does not guarantee safety."
        )
