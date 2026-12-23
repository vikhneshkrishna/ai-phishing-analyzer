
# PhishGuard AI
# Sender and header analysis module

import re

from email.utils import parseaddr
from config import TRUSTED_BRANDS


def extract_domain(address):

    if "@" in address:
        return address.rsplit("@", 1)[-1].lower()

    return ""


def analyze_sender(sender, reply_to="", return_path=""):

    score = 0
    findings = []

    display_name, sender_address = parseaddr(sender)

    _, reply_address = parseaddr(reply_to)
    _, return_address = parseaddr(return_path)

    sender_domain = extract_domain(sender_address)
    reply_domain = extract_domain(reply_address)
    return_domain = extract_domain(return_address)

    # Missing sender domain

    if not sender_domain:

        score += 10

        findings.append(
            "Missing or unparseable sender address"
        )

    # Reply-To mismatch

    if sender_domain and reply_domain:

        if sender_domain != reply_domain:

            score += 15

            findings.append(
                "Reply-To domain mismatch"
            )

    # Return-Path mismatch

    if sender_domain and return_domain:

        if sender_domain != return_domain:

            score += 5

            findings.append(
                "Return-Path domain mismatch"
            )

    # Display name impersonation

    for brand, official_domain in TRUSTED_BRANDS.items():

        is_official = (
            sender_domain == official_domain
            or sender_domain.endswith(
                "." + official_domain
            )
        )

        if brand in display_name.lower() and not is_official:

            score += 25

            findings.append(
                f"Potential {brand} display name impersonation"
            )

            break

    # Sender domain impersonation

    normalized_domain = (
        sender_domain
        .replace("0", "o")
        .replace("1", "l")
    )

    for brand, official_domain in TRUSTED_BRANDS.items():

        is_official = (
            sender_domain == official_domain
            or sender_domain.endswith(
                "." + official_domain
            )
        )

        if brand in normalized_domain and not is_official:

            score += 25

            findings.append(
                f"Potential {brand} sender domain impersonation"
            )

            break

    return score, findings


def analyze_authentication(auth_headers):

    results = []

    for header in auth_headers:

        matches = re.findall(
            r"\b(spf|dkim|dmarc)\s*=\s*([a-z]+)",
            header.lower()
        )

        for method, result in matches:

            results.append({
                "method": method.upper(),
                "result": result.upper()
            })

    return results
