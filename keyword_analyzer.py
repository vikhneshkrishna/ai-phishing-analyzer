
# PhishGuard AI
# Keyword detection module

from config import KEYWORD_RULES


def analyze_keywords(subject, body):

    score = 0
    findings = []

    email_text = (subject + " " + body).lower()

    for keyword, points in KEYWORD_RULES.items():

        if keyword in email_text:

            score += points

            findings.append(
                f"Detected keyword: {keyword}"
            )

    return score, findings
