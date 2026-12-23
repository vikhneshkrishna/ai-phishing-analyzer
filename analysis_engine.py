from keyword_analyzer import analyze_keywords

from sender_analyzer import (
    analyze_sender,
    analyze_authentication
)

from url_analyzer import analyze_urls

from risk_engine import (
    classify_risk,
    recommend_action
)

from report_generator import create_report


def analyze_email(email_data):

    keyword_score, keyword_findings = analyze_keywords(
        email_data["subject"],
        email_data["body"]
    )

    sender_score, sender_findings = analyze_sender(
        email_data["sender"],
        email_data.get("reply_to", ""),
        email_data.get("return_path", "")
    )

    auth_results = analyze_authentication(
        email_data.get("auth_headers", [])
    )

    url_score, url_findings, urls = analyze_urls(
        email_data["subject"],
        email_data["body"]
    )

    raw_score = (
        keyword_score
        + sender_score
        + url_score
    )

    all_findings = (
        keyword_findings
        + sender_findings
        + url_findings
    )

    final_score, risk_level = classify_risk(
        raw_score
    )

    action = recommend_action(risk_level)

    report = create_report(
        email_data,
        keyword_score,
        sender_score,
        url_score,
        raw_score,
        final_score,
        risk_level,
        all_findings,
        urls,
        auth_results,
        action
    )

    report["version"] = "1.0"

    return report