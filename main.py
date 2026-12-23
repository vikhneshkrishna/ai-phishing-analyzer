
# PhishGuard AI
# Version 0.8 - Investigation reporting

from email_parser import load_email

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

from report_generator import (
    create_report,
    save_json_report,
    save_text_report
)


def collect_email():

    print("\n1. Enter email manually")
    print("2. Load an EML file")

    choice = input("Select an option: ").strip()

    if choice == "1":

        return {
            "sender": input("Enter sender email: "),
            "subject": input("Enter email subject: "),
            "body": input("Enter email content: "),
            "reply_to": "",
            "return_path": "",
            "auth_headers": []
        }

    elif choice == "2":

        filename = input("Enter EML filename: ")

        return load_email(filename)

    else:

        raise ValueError("Invalid menu option")


def main():

    print("================================")
    print("       PHISHGUARD AI")
    print("    Phishing Email Analyzer")
    print("         Version 0.8")
    print("================================")

    # Collect email information

    try:

        email_data = collect_email()

    except (OSError, ValueError) as error:

        print(f"Unable to load email: {error}")

        return

    # Display email details

    print("\n--- EMAIL DETAILS ---")

    print(f"Sender: {email_data['sender']}")
    print(f"Subject: {email_data['subject']}")
    print(f"Reply-To: {email_data['reply_to']}")
    print(f"Return-Path: {email_data['return_path']}")
    print(f"Body:\n{email_data['body']}")

    # Keyword analysis

    keyword_score, keyword_findings = analyze_keywords(
        email_data["subject"],
        email_data["body"]
    )

    # Sender analysis

    sender_score, sender_findings = analyze_sender(
        email_data["sender"],
        email_data["reply_to"],
        email_data["return_path"]
    )

    # Authentication analysis

    auth_results = analyze_authentication(
        email_data["auth_headers"]
    )

    # URL analysis

    url_score, url_findings, urls = analyze_urls(
        email_data["subject"],
        email_data["body"]
    )

    # Combine risk scores

    raw_score = (
        keyword_score
        + sender_score
        + url_score
    )

    # Combine findings

    all_findings = (
        keyword_findings
        + sender_findings
        + url_findings
    )

    # Risk classification

    final_score, risk_level = classify_risk(raw_score)

    # Recommended action

    action = recommend_action(risk_level)

    # Display authentication results

    print("\n--- AUTHENTICATION RESULTS ---")

    if not auth_results:

        print("No authentication results available.")

    else:

        print(
            "Reported results only - not independently verified."
        )

        for result in auth_results:

            print(
                f"{result['method']}: "
                f"{result['result']}"
            )

    # Display category scores

    print("\n--- RISK BREAKDOWN ---")

    print(f"Keyword analysis: {keyword_score}")
    print(f"Sender analysis: {sender_score}")
    print(f"URL analysis: {url_score}")

    # Display investigation summary

    print("\n--- INVESTIGATION SUMMARY ---")

    print(f"Raw risk points: {raw_score}")
    print(f"Risk score: {final_score}/100")
    print(f"Risk classification: {risk_level}")
    print(f"URLs detected: {len(urls)}")
    print(f"Findings: {len(all_findings)}")

    # Display findings

    print("\n--- DETECTED INDICATORS ---")

    if not all_findings:

        print("No matching indicators detected.")

    else:

        for finding in all_findings:

            print(f"- {finding}")

    # Display URLs

    print("\n--- DETECTED URLS ---")

    if not urls:

        print("No URLs detected.")

    else:

        for url in urls:

            print(f"- {url}")

    # Display recommendations

    print("\n--- RECOMMENDED ACTION ---")

    print(action)

    # Generate investigation report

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

    # Save investigation reports

    print("\n--- REPORT GENERATION ---")

    try:

        json_path = save_json_report(report)

        print(f"JSON report saved: {json_path}")

        text_path = save_text_report(report)

        print(f"Text report saved: {text_path}")

        print(
            "Investigation reports generated successfully."
        )

    except OSError as error:

        print(
            f"Unable to complete report saving: {error}"
        )

    print("\n================================")
    print("       ANALYSIS COMPLETE")
    print("================================")


if __name__ == "__main__":

    main()
