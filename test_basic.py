
# PhishGuard AI
# Basic detection engine tests

from keyword_analyzer import analyze_keywords

from risk_engine import classify_risk

from sender_analyzer import (
    extract_domain,
    analyze_sender,
    analyze_authentication
)

from url_analyzer import (
    extract_urls,
    analyze_urls
)


# Test 1 - Keyword detection

score, findings = analyze_keywords(
    "URGENT",
    "Please verify your password"
)

assert score == 60

print("Test 1 passed: Keyword detection")


# Test 2 - Normal email

score, findings = analyze_keywords(
    "Lunch tomorrow",
    "Would you like to meet?"
)

assert score == 0
assert findings == []

print("Test 2 passed: Normal email")


# Test 3 - Risk score cap

assert classify_risk(150) == (100, "CRITICAL")
assert classify_risk(-10) == (0, "LOW")

print("Test 3 passed: Risk score limits")


# Test 4 - Risk classification boundaries

assert classify_risk(29) == (29, "LOW")
assert classify_risk(30) == (30, "MEDIUM")
assert classify_risk(59) == (59, "MEDIUM")
assert classify_risk(60) == (60, "HIGH")
assert classify_risk(79) == (79, "HIGH")
assert classify_risk(80) == (80, "CRITICAL")

print("Test 4 passed: Risk boundaries")


# Test 5 - Domain extraction

assert extract_domain(
    "admin@example.com"
) == "example.com"

print("Test 5 passed: Domain extraction")


# Test 6 - Duplicate URL removal

urls = extract_urls(
    "https://example.com https://example.com"
)

assert len(urls) == 1

print("Test 6 passed: Duplicate URL removal")


# Test 7 - Sender impersonation

score, findings = analyze_sender(
    "Microsoft Security <security@micros0ft-support.example>",
    "collection@other.example",
    "bounce@other.example"
)

assert score == 70
assert len(findings) == 4

print("Test 7 passed: Sender analysis")


# Test 8 - Suspicious URL analysis

score, findings, urls = analyze_urls(
    "Account notification",
    "Visit http://micros0ft-support.example/login"
)

assert score == 50
assert len(findings) == 3
assert len(urls) == 1

print("Test 8 passed: URL analysis")


# Test 9 - Authentication result extraction

results = analyze_authentication([
    "mx.example; spf=fail; dkim=fail; dmarc=fail"
])

assert len(results) == 3

assert results[0]["method"] == "SPF"
assert results[0]["result"] == "FAIL"

print("Test 9 passed: Authentication analysis")


# Test 10 - Trusted domain boundary

score, findings = analyze_sender(
    "Microsoft Security <security@microsoft.com.example>"
)

assert score == 50

print("Test 10 passed: Domain boundary detection")


print("\nAll basic tests passed!")
