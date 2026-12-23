
# PhishGuard AI
# Investigation report generator

import json
import re

from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4


def defang_text(text):

    text = re.sub(
        r"https://",
        "hxxps://",
        text,
        flags=re.IGNORECASE
    )

    text = re.sub(
        r"http://",
        "hxxp://",
        text,
        flags=re.IGNORECASE
    )

    return text


def create_report(
    email_data,
    keyword_score,
    sender_score,
    url_score,
    raw_score,
    final_score,
    risk_level,
    findings,
    urls,
    auth_results,
    action
):

    current_time = datetime.now(timezone.utc)

    timestamp = current_time.strftime(
        "%Y%m%d-%H%M%S"
    )

    unique_id = uuid4().hex[:8]

    incident_id = f"PHISH-{timestamp}-{unique_id}"

    report = {
        "application": "PhishGuard AI",
        "version": "0.8",
        "incident_id": incident_id,
        "analysis_timestamp": current_time.isoformat(),

        "email": {
            "sender": email_data["sender"],
            "subject": email_data["subject"],
            "reply_to": email_data["reply_to"],
            "return_path": email_data["return_path"]
        },

        "risk_analysis": {
            "keyword_score": keyword_score,
            "sender_score": sender_score,
            "url_score": url_score,
            "raw_score": raw_score,
            "final_score": final_score,
            "risk_level": risk_level
        },

        "authentication_results": auth_results,

        "urls": urls,

        "findings": findings,

        "recommended_action": action,

        "status": "Pending analyst review",

        "limitations": [
            "Risk score is heuristic, not a probability.",
            "Authentication results are not independently verified.",
            "URLs are analyzed without visiting them.",
            "Attachments are not analyzed."
        ]
    }

    return report


def save_json_report(report):

    project_folder = Path(__file__).resolve().parent

    report_folder = project_folder / "reports"

    report_folder.mkdir(exist_ok=True)

    filename = report["incident_id"] + ".json"

    file_path = report_folder / filename

    with open(file_path, "x", encoding="utf-8") as file:

        json.dump(
            report,
            file,
            indent=4,
            ensure_ascii=False
        )

    return file_path


def save_text_report(report):

    project_folder = Path(__file__).resolve().parent

    report_folder = project_folder / "reports"

    report_folder.mkdir(exist_ok=True)

    filename = report["incident_id"] + ".txt"

    file_path = report_folder / filename

    email = report["email"]

    risk = report["risk_analysis"]

    with open(file_path, "x", encoding="utf-8") as file:

        file.write("=" * 50 + "\n")
        file.write("PHISHGUARD AI\n")
        file.write("PHISHING INVESTIGATION REPORT\n")
        file.write("=" * 50 + "\n\n")

        file.write(
            f"Incident ID: {report['incident_id']}\n"
        )

        file.write(
            f"Analysis time: {report['analysis_timestamp']}\n"
        )

        file.write(
            f"Status: {report['status']}\n"
        )

        file.write("\n--- EMAIL DETAILS ---\n")

        file.write(
            f"Sender: {defang_text(email['sender'])}\n"
        )

        file.write(
            f"Subject: {defang_text(email['subject'])}\n"
        )

        file.write(
            f"Reply-To: {defang_text(email['reply_to'])}\n"
        )

        file.write(
            f"Return-Path: {defang_text(email['return_path'])}\n"
        )

        file.write("\n--- RISK ANALYSIS ---\n")

        file.write(
            f"Keyword score: {risk['keyword_score']}\n"
        )

        file.write(
            f"Sender score: {risk['sender_score']}\n"
        )

        file.write(
            f"URL score: {risk['url_score']}\n"
        )

        file.write(
            f"Raw score: {risk['raw_score']}\n"
        )

        file.write(
            f"Final score: {risk['final_score']}/100\n"
        )

        file.write(
            f"Risk classification: {risk['risk_level']}\n"
        )

        file.write("\n--- AUTHENTICATION RESULTS ---\n")

        file.write(
            "Reported results only - not independently verified.\n"
        )

        if report["authentication_results"]:

            for result in report["authentication_results"]:

                file.write(
                    f"{result['method']}: "
                    f"{result['result']}\n"
                )

        else:

            file.write("No results available.\n")

        file.write("\n--- DETECTED INDICATORS ---\n")

        if report["findings"]:

            for finding in report["findings"]:

                file.write(
                    f"- {defang_text(finding)}\n"
                )

        else:

            file.write(
                "No matching indicators detected.\n"
            )

        file.write("\n--- DETECTED URLS ---\n")

        if report["urls"]:

            for url in report["urls"]:

                safe_url = defang_text(url).replace(
                    ".", "[.]"
                )

                file.write(f"- {safe_url}\n")

        else:

            file.write("No URLs detected.\n")

        file.write("\n--- RECOMMENDED ACTION ---\n")

        file.write(
            report["recommended_action"] + "\n"
        )

        file.write("\n--- LIMITATIONS ---\n")

        for limitation in report["limitations"]:

            file.write(f"- {limitation}\n")

        file.write("\n" + "=" * 50 + "\n")

        file.write("END OF REPORT\n")

    return file_path
