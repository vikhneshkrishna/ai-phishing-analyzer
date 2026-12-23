import json
import re
import streamlit as st

from email import policy
from email.parser import BytesParser

from analysis_engine import analyze_email

from ai_analyzer import (
    check_ollama,
    generate_ai_analysis
)

from report_generator import (
    save_json_report,
    save_text_report
)


# =====================================
# PAGE CONFIGURATION
# =====================================

st.set_page_config(
    page_title="PhishGuard AI",
    page_icon="🛡️",
    layout="wide"
)


# =====================================
# SESSION STATE
# =====================================

if "report" not in st.session_state:
    st.session_state["report"] = None


# =====================================
# HELPER FUNCTIONS
# =====================================

def defang(text):

    text = re.sub(
        r"https://",
        "hxxps://",
        str(text),
        flags=re.IGNORECASE
    )

    text = re.sub(
        r"http://",
        "hxxp://",
        text,
        flags=re.IGNORECASE
    )

    return text.replace(".", "[.]")


def parse_uploaded_email(raw_bytes):

    message = BytesParser(
        policy=policy.default
    ).parsebytes(raw_bytes)

    body_part = message.get_body(
        preferencelist=("plain", "html")
    )

    if body_part is not None:
        body = body_part.get_content()
    else:
        body = ""

    return {
        "sender": str(message.get("From", "")),

        "subject": str(message.get("Subject", "")),

        "reply_to": str(message.get("Reply-To", "")),

        "return_path": str(
            message.get("Return-Path", "")
        ),

        "auth_headers": [
            str(header)
            for header in message.get_all(
                "Authentication-Results", []
            )
        ],

        "body": body
    }


def run_investigation(email_data):

    st.session_state["report"] = None

    try:

        with st.spinner("Analyzing email..."):

            report = analyze_email(email_data)

            st.session_state["report"] = report

        st.success("Email analysis completed.")

    except Exception as error:

        st.error(f"Analysis failed: {error}")


# =====================================
# SIDEBAR
# =====================================

with st.sidebar:

    st.title("🛡️ PhishGuard AI")

    st.caption("Version 1.0")

    st.divider()

    st.subheader("Detection Engines")

    st.write("✓ Keyword analysis")
    st.write("✓ Sender analysis")
    st.write("✓ URL analysis")
    st.write("✓ Email authentication parsing")
    st.write("✓ Risk scoring")
    st.write("✓ Local AI analysis")

    st.divider()

    st.subheader("AI Technology")

    st.write("Ollama")
    st.write("Qwen2.5")
    st.write("Local inference")

    st.info(
        "Educational cybersecurity prototype. "
        "Human verification is required."
    )

    if st.button("Clear investigation"):

        st.session_state["report"] = None

        st.rerun()


# =====================================
# APPLICATION HEADER
# =====================================

st.title("🛡️ PhishGuard AI")

st.subheader(
    "AI-Assisted Phishing Investigation Platform"
)

st.caption(
    "Analyze suspicious emails using rule-based "
    "detection and local artificial intelligence."
)

st.divider()


# =====================================
# EMAIL INPUT
# =====================================

st.header("1. Submit Email")

input_method = st.radio(
    "Select input method",
    [
        "Manual email entry",
        "Upload EML file"
    ],
    horizontal=True
)


# =====================================
# MANUAL EMAIL ENTRY
# =====================================

if input_method == "Manual email entry":

    with st.form("manual_email_form"):

        sender = st.text_input(
            "Sender email address"
        )

        subject = st.text_input(
            "Email subject"
        )

        reply_to = st.text_input(
            "Reply-To address (optional)"
        )

        return_path = st.text_input(
            "Return-Path address (optional)"
        )

        body = st.text_area(
            "Email content",
            height=200
        )

        submitted = st.form_submit_button(
            "Analyze Email",
            type="primary"
        )

    if submitted:

        st.session_state["report"] = None

        if not sender.strip() or not body.strip():

            st.warning(
                "Enter a sender address and email content."
            )

        elif len(body) > 100000:

            st.warning("Email content is too large.")

        else:

            email_data = {
                "sender": sender,
                "subject": subject,
                "body": body,
                "reply_to": reply_to,
                "return_path": return_path,
                "auth_headers": []
            }

            run_investigation(email_data)


# =====================================
# EML FILE UPLOAD
# =====================================

else:

    uploaded_file = st.file_uploader(
        "Upload an email file",
        type=["eml"]
    )

    if st.button(
        "Analyze Uploaded Email",
        type="primary"
    ):

        st.session_state["report"] = None

        if uploaded_file is None:

            st.warning("Upload an EML file first.")

        elif uploaded_file.size > 2 * 1024 * 1024:

            st.warning(
                "The maximum email file size is 2 MB."
            )

        else:

            try:

                email_data = parse_uploaded_email(
                    uploaded_file.getvalue()
                )

                run_investigation(email_data)

            except Exception as error:

                st.error(
                    f"Unable to parse email: {error}"
                )


# =====================================
# INVESTIGATION RESULTS
# =====================================

report = st.session_state["report"]

if report is not None:

    st.divider()

    st.header("2. Investigation Results")

    risk = report["risk_analysis"]

    final_score = risk["final_score"]

    risk_level = risk["risk_level"]

    col1, col2, col3, col4 = st.columns(4)

    col1.metric(
        "Risk Score",
        f"{final_score}/100"
    )

    col2.metric(
        "Risk Level",
        risk_level
    )

    col3.metric(
        "Indicators",
        len(report["findings"])
    )

    col4.metric(
        "Detected URLs",
        len(report["urls"])
    )

    st.progress(final_score / 100)

    if risk_level == "CRITICAL":

        st.error(
            "CRITICAL: Immediate security review recommended."
        )

    elif risk_level == "HIGH":

        st.error(
            "HIGH: Investigate this email carefully."
        )

    elif risk_level == "MEDIUM":

        st.warning(
            "MEDIUM: Additional analysis recommended."
        )

    else:

        st.info(
            "LOW: No strong matching indicators detected. "
            "This does not guarantee that the email is safe."
        )


    # =================================
    # INVESTIGATION TABS
    # =================================

    tab1, tab2, tab3, tab4, tab5 = st.tabs([
        "Overview",
        "Detected Indicators",
        "Authentication",
        "Reports",
        "AI Analysis"
    ])


    # =================================
    # TAB 1 - OVERVIEW
    # =================================

    with tab1:

        st.subheader("Email Information")

        st.text(
            f"Sender: {report['email']['sender']}"
        )

        st.text(
            f"Subject: {report['email']['subject']}"
        )

        st.text(
            f"Reply-To: {report['email']['reply_to']}"
        )

        st.text(
            f"Return-Path: {report['email']['return_path']}"
        )

        st.divider()

        st.subheader("Risk Score Breakdown")

        score_data = {
            "Keywords": risk["keyword_score"],
            "Sender": risk["sender_score"],
            "URLs": risk["url_score"]
        }

        st.bar_chart(score_data)

        st.write(
            f"Raw risk points: {risk['raw_score']}"
        )

        st.caption(
            "The risk score is heuristic, "
            "not a probability of phishing."
        )

        st.subheader("Recommended Action")

        st.info(report["recommended_action"])


    # =================================
    # TAB 2 - DETECTED INDICATORS
    # =================================

    with tab2:

        st.subheader("Suspicious Indicators")

        if report["findings"]:

            for index, finding in enumerate(
                report["findings"], start=1
            ):

                st.text(
                    f"{index}. {defang(finding)}"
                )

        else:

            st.info(
                "No matching indicators detected."
            )

        st.divider()

        st.subheader("Extracted URLs")

        if report["urls"]:

            for url in report["urls"]:

                st.code(
                    defang(url),
                    language="text"
                )

        else:

            st.info("No URLs detected.")

        st.caption(
            "URLs are analyzed as text and are never visited."
        )


    # =================================
    # TAB 3 - AUTHENTICATION
    # =================================

    with tab3:

        st.subheader(
            "Email Authentication Results"
        )

        st.warning(
            "These are reported authentication results. "
            "They have not been independently verified."
        )

        if report["authentication_results"]:

            for result in report[
                "authentication_results"
            ]:

                st.text(
                    f"{result['method']}: "
                    f"{result['result']}"
                )

        else:

            st.info(
                "No authentication results available."
            )


    # =================================
    # TAB 4 - REPORTS
    # =================================

    with tab4:

        st.subheader("Investigation Reports")

        st.text(
            f"Incident ID: {report['incident_id']}"
        )

        st.text(
            f"Timestamp: {report['analysis_timestamp']}"
        )

        st.text(
            f"Status: {report['status']}"
        )

        st.warning(
            "Reports may contain sensitive information "
            "and original suspicious URLs."
        )

        json_report = json.dumps(
            report,
            indent=4,
            ensure_ascii=False
        )

        st.download_button(
            label="Download JSON Report",
            data=json_report,
            file_name=(
                report["incident_id"] + ".json"
            ),
            mime="application/json"
        )

        text_lines = [
            "PHISHGUARD AI",
            "PHISHING INVESTIGATION REPORT",
            "=" * 50,
            "",
            f"Incident ID: {report['incident_id']}",
            f"Timestamp: {report['analysis_timestamp']}",
            f"Sender: {report['email']['sender']}",
            f"Subject: {report['email']['subject']}",
            f"Risk Score: {final_score}/100",
            f"Risk Level: {risk_level}",
            "",
            "DETECTED INDICATORS"
        ]

        for finding in report["findings"]:
            text_lines.append(
                "- " + defang(finding)
            )

        text_lines.append("")
        text_lines.append("AUTHENTICATION RESULTS")
        text_lines.append(
            "Reported values only; not independently verified."
        )

        for result in report["authentication_results"]:
            text_lines.append(
                f"{result['method']}: {result['result']}"
            )

        text_lines.append("")
        text_lines.append("DETECTED URLS")

        for url in report["urls"]:
            text_lines.append(defang(url))

        text_lines.append("")
        text_lines.append("RECOMMENDED ACTION")
        text_lines.append(report["recommended_action"])

        text_lines.append("")
        text_lines.append("LIMITATIONS")

        for limitation in report["limitations"]:
            text_lines.append("- " + limitation)

        if "ai_analysis" in report:

            text_lines.append("")
            text_lines.append("AI ANALYSIS")
            text_lines.append(
                "Unverified AI-generated content."
            )
            text_lines.append(
                f"Model: {report['ai_analysis']['model']}"
            )
            text_lines.append(
                report["ai_analysis"]["analysis"]
            )

        text_report = "\n".join(text_lines)

        st.download_button(
            label="Download Text Report",
            data=text_report,
            file_name=(
                report["incident_id"] + ".txt"
            ),
            mime="text/plain"
        )

        if st.button("Save Reports Locally"):

            try:

                json_path = save_json_report(report)

                text_path = save_text_report(report)

                st.success("Reports saved successfully.")

                st.text(str(json_path))

                st.text(str(text_path))

                if "ai_analysis" in report:

                    st.caption(
                        "AI analysis is included in the "
                        "saved JSON report. Download the "
                        "text report above for AI-inclusive text."
                    )

            except FileExistsError:

                st.warning(
                    "A report file already exists. "
                    "Use the download buttons for the "
                    "latest version."
                )

            except OSError as error:

                st.error(
                    f"Unable to save reports: {error}"
                )

        with st.expander("View JSON Report"):

            st.json(report)


    # =================================
    # TAB 5 - AI ANALYSIS
    # =================================

        # =================================
    # TAB 5 - AI ANALYSIS
    # =================================

    @st.fragment
    def render_ai_analysis():

        report = st.session_state["report"]

        st.subheader("AI-Assisted Investigation")

        st.warning(
            "AI-generated analysis may contain errors. "
            "Verify all conclusions against the evidence."
        )

        st.caption(
            "AI does not modify the original risk score."
        )

        available, models = check_ollama()

        if not available:

            st.error(
                "Ollama is unavailable. "
                "Make sure Ollama is running."
            )

        elif not models:

            st.warning(
                "No compatible local models detected."
            )

        else:

            st.success("Connected to local Ollama server.")

            selected_model = st.selectbox(
                "Select AI Model",
                models,
                key="ai_model_selector"
            )

            generate = st.button(
                "Generate AI Analysis",
                type="primary",
                key="generate_ai_button"
            )

            result_container = st.empty()

            if generate:

                with result_container.container():

                    with st.spinner(
                        "AI is reviewing the investigation..."
                    ):

                        ai_result = generate_ai_analysis(
                            report,
                            model=selected_model
                        )

                result_container.empty()

                if ai_result["success"]:

                    report["ai_analysis"] = {
                        "model": ai_result["model"],
                        "analysis": ai_result["analysis"],
                        "status": "Pending human review"
                    }

                    st.session_state["report"] = report

                    st.success("AI analysis completed.")

                else:

                    st.error(ai_result["error"])

        if "ai_analysis" in report:

            ai_data = report["ai_analysis"]

            st.divider()

            st.caption(
                f"AI Model: {ai_data['model']}"
            )

            st.subheader("AI Investigation Report")

            st.text(ai_data["analysis"])

            st.info("Status: Pending human review")

            st.download_button(
                label="Download AI Analysis",
                data=ai_data["analysis"],
                file_name=report["incident_id"] + "-AI.txt",
                mime="text/plain",
                key="download_ai_report"
            )

    with tab5:

        render_ai_analysis()


# =====================================
# FOOTER
# =====================================

st.divider()

st.caption(
    "PhishGuard AI v1.0 | "
    "Educational Cybersecurity Project | "
    "Local AI-Assisted Threat Investigation"
)