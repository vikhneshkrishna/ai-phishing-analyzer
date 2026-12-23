from analysis_engine import analyze_email

from email_parser import load_email

from ai_analyzer import (
    prepare_evidence,
    check_ollama,
    generate_ai_analysis
)


# Test 1 - Existing detection engine

email_data = load_email("sample_email.eml")

report = analyze_email(email_data)

assert report["risk_analysis"]["final_score"] == 100

assert report["risk_analysis"]["risk_level"] == "CRITICAL"

print("Test 1 passed: Detection engine")


# Test 2 - Evidence preparation

evidence = prepare_evidence(report)

assert "email" not in evidence

assert "body" not in evidence

assert "risk_analysis" in evidence

print("Test 2 passed: Data minimization")


# Test 3 - Ollama connection

available, models = check_ollama()

if not available:

    print("Live AI tests skipped: Ollama unavailable.")

elif not models:

    print("Live AI tests skipped: No compatible models.")

else:

    print("Test 3 passed: Ollama connection")

    print(f"Available models: {models}")

    # Test 4 - Generate AI response

    original_risk = report["risk_analysis"].copy()

    result = generate_ai_analysis(
        report,
        model=models[0]
    )

    if result["success"]:

        assert len(result["analysis"]) > 0

        print("Test 4 passed: AI response received")

        # Test 5 - Original score integrity

        assert report["risk_analysis"] == original_risk

        print("Test 5 passed: Original risk preserved")

        print("\n--- AI ANALYSIS ---\n")

        print(result["analysis"])

    else:

        print(f"AI failed: {result['error']}")

        raise SystemExit(1)