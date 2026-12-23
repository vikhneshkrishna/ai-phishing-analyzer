
# PhishGuard AI
# Report generation tests

import json

from report_generator import (
    create_report,
    save_json_report,
    save_text_report
)


email_data = {
    "sender": "test@example.com",
    "subject": "Test email",
    "reply_to": "",
    "return_path": ""
}


report = create_report(
    email_data,
    keyword_score=15,
    sender_score=0,
    url_score=0,
    raw_score=15,
    final_score=15,
    risk_level="LOW",
    findings=["Test indicator"],
    urls=["https://example.com"],
    auth_results=[],
    action="Perform manual review."
)


# Test 1 - Report structure

assert report["risk_analysis"]["final_score"] == 15

assert report["risk_analysis"]["risk_level"] == "LOW"

print("Test 1 passed: Report structure")


# Test 2 - JSON file creation

json_path = save_json_report(report)

assert json_path.exists()

print("Test 2 passed: JSON file created")


# Test 3 - JSON file contents

with open(json_path, "r", encoding="utf-8") as file:

    loaded_report = json.load(file)

assert loaded_report == report

print("Test 3 passed: JSON contents verified")


# Test 4 - Text file creation

text_path = save_text_report(report)

assert text_path.exists()

print("Test 4 passed: Text file created")


# Test 5 - Text report contents

contents = text_path.read_text(encoding="utf-8")

assert "PHISHGUARD AI" in contents

assert "Risk classification: LOW" in contents

assert "hxxps://example[.]com" in contents

print("Test 5 passed: Text contents verified")


# Remove the generated test files

json_path.unlink()

text_path.unlink()


print("\nAll report generation tests passed!")
