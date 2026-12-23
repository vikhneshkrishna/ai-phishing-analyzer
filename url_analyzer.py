
# PhishGuard AI
# URL analysis module

import re
import ipaddress

from urllib.parse import urlparse
from config import TRUSTED_BRANDS, SUSPICIOUS_PATHS


def extract_urls(text):

    urls = re.findall(
        r"https?://[^\s<>\"']+",
        text,
        flags=re.IGNORECASE
    )

    urls = list(dict.fromkeys(urls))

    return urls


def analyze_urls(subject, body):

    score = 0
    findings = []

    urls = extract_urls(subject + " " + body)

    for url in urls:

        try:

            parsed_url = urlparse(url)
            hostname = parsed_url.hostname

        except ValueError:

            findings.append(f"Malformed URL: {url}")

            continue

        if not hostname:

            findings.append(f"Missing hostname: {url}")

            continue

        # Unencrypted HTTP

        if parsed_url.scheme == "http":

            score += 10

            findings.append(
                f"Unencrypted HTTP link: {url}"
            )

        # IP-based hostname

        try:

            ipaddress.ip_address(hostname)

            score += 20

            findings.append(
                f"IP-based URL: {url}"
            )

        except ValueError:

            pass

        # Suspicious URL path

        for keyword in SUSPICIOUS_PATHS:

            if keyword in parsed_url.path.lower():

                score += 10

                findings.append(
                    f"Login-related URL path: {url}"
                )

                break

        # Brand impersonation

        normalized_hostname = (
            hostname
            .replace("0", "o")
            .replace("1", "l")
        )

        for brand, official_domain in TRUSTED_BRANDS.items():

            is_official = (
                hostname == official_domain
                or hostname.endswith(
                    "." + official_domain
                )
            )

            if brand in normalized_hostname and not is_official:

                score += 30

                findings.append(
                    f"Potential {brand} URL impersonation: {url}"
                )

                break

        # User information in URL

        if parsed_url.username is not None:

            score += 15

            findings.append(
                f"User information in URL: {url}"
            )

    return score, findings, urls
