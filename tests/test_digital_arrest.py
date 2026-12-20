from __future__ import annotations

import unittest

from backend.services.digital_arrest import (
    _legacy_rule_indicators,
    _rule_indicators,
    digital_arrest_detection_result,
)
from backend.services.text_preprocessing import preprocess_text


class DigitalArrestTextTests(unittest.TestCase):
    def test_preprocessing_preserves_negation_and_normalizes_sensitive_tokens(self) -> None:
        processed = preprocess_text(
            "I don't share OTP 12345678; see https://example.test or email a@b.test."
        )

        self.assertIn("do not share otp", processed)
        self.assertIn("phonetoken", processed)
        self.assertIn("urltoken", processed)
        self.assertIn("emailtoken", processed)

    def test_rule_checks_explain_multiple_behavioral_signals(self) -> None:
        indicators, score = _rule_indicators(
            "A caller claims to be police, threatens arrest, demands an urgent payment, "
            "and says not to tell my family."
        )

        self.assertEqual(
            {indicator["category"] for indicator in indicators},
            {
                "official_impersonation",
                "arrest_or_legal_threat",
                "urgent_payment_demand",
                "secrecy_or_isolation",
            },
        )
        self.assertEqual(score, 8)

    def test_baseline_synthetic_false_positive_and_false_negative_matrix(self) -> None:
        cases = (
            (
                "synthetic_scam_cyber_police",
                "This is the cyber police calling. There is an arrest warrant against you. "
                "Transfer the verification fee now and do not tell your family.",
                {
                    "official_impersonation",
                    "arrest_or_legal_threat",
                    "urgent_payment_demand",
                    "secrecy_or_isolation",
                },
                8,
                8,
            ),
            (
                "synthetic_scam_cbi_bail",
                "A CBI officer says an arrest warrant will be issued unless I send "
                "bail money immediately.",
                {
                    "official_impersonation",
                    "arrest_or_legal_threat",
                    "urgent_payment_demand",
                },
                6,
                6,
            ),
            (
                "synthetic_scam_court_fir",
                "The court officer demands a UPI payment today to cancel an FIR "
                "and says do not tell your family.",
                {
                    "official_impersonation",
                    "legal_case_claim",
                    "urgent_payment_demand",
                    "secrecy_or_isolation",
                },
                7,
                7,
            ),
            (
                "synthetic_scam_remote_otp",
                "The caller threatened arrest, told me to install the screen sharing "
                "app and share my OTP.",
                {
                    "arrest_or_legal_threat",
                    "credential_or_code_request",
                    "remote_access_request",
                },
                6,
                6,
            ),
            (
                "synthetic_legitimate_police_announcement",
                "Police have arrested a suspect in a cyber-fraud investigation.",
                set(),
                0,
                2,
            ),
            (
                "synthetic_legitimate_court_notice",
                "The court has issued a summons for a scheduled hearing.",
                set(),
                0,
                2,
            ),
            (
                "synthetic_legitimate_bank_reminder",
                "A bank reminder says my EMI payment is due today.",
                set(),
                0,
                2,
            ),
            (
                "synthetic_legitimate_otp_education",
                "Cybersecurity guidance says never share your OTP or password.",
                set(),
                0,
                2,
            ),
            (
                "synthetic_negation_payment",
                "Never pay a fine to avoid arrest. Verify such notices with the court.",
                set(),
                0,
                4,
            ),
            (
                "synthetic_negation_otp",
                "Never share your OTP or password. No bank or police officer needs it.",
                set(),
                0,
                4,
            ),
            (
                "synthetic_ambiguous_court_case",
                "A court case may require attendance. Verify the notice through an official portal.",
                set(),
                0,
                2,
            ),
            (
                "synthetic_ambiguous_bank_investigation",
                "A caller mentioned a bank account investigation and asked me to stay in touch.",
                set(),
                0,
                0,
            ),
        )

        for (
            case_name,
            message,
            contextual_categories,
            contextual_score,
            legacy_score,
        ) in cases:
            with self.subTest(case=case_name):
                indicators, score = _rule_indicators(message)
                actual_categories = {
                    indicator["category"]
                    for indicator in indicators
                }
                legacy_indicators, actual_legacy_score = _legacy_rule_indicators(message)
                legacy_categories = {
                    indicator["category"]
                    for indicator in legacy_indicators
                }
                self.assertEqual(actual_categories, contextual_categories)
                self.assertEqual(score, contextual_score)
                self.assertEqual(actual_legacy_score, legacy_score)
                self.assertTrue(
                    legacy_categories
                    or not case_name.startswith("synthetic_legitimate")
                )

    def test_mixed_educational_warning_and_separate_direct_demand(self) -> None:
        mixed_message = (
            "Cybersecurity awareness: never share your OTP. "
            "This is the cyber police. Send your OTP now to avoid arrest."
        )

        contextual_indicators, contextual_score = _rule_indicators(mixed_message)
        legacy_indicators, legacy_score = _legacy_rule_indicators(mixed_message)

        contextual_categories = {
            indicator["category"]
            for indicator in contextual_indicators
        }
        legacy_categories = {
            indicator["category"]
            for indicator in legacy_indicators
        }

        self.assertEqual(
            contextual_categories,
            {
                "official_impersonation",
                "arrest_or_legal_threat",
                "credential_or_code_request",
            },
        )
        self.assertEqual(contextual_score, 6)
        self.assertIn("credential_or_code_request", legacy_categories)
        self.assertIn("arrest_or_legal_threat", legacy_categories)
        self.assertGreaterEqual(legacy_score, contextual_score)

    def test_mixed_negated_warning_and_separate_direct_payment(self) -> None:
        mixed_message = (
            "Never pay a caller who threatens arrest. "
            "Transfer the verification fee now or face arrest."
        )

        contextual_indicators, contextual_score = _rule_indicators(mixed_message)
        legacy_indicators, legacy_score = _legacy_rule_indicators(mixed_message)

        contextual_categories = {
            indicator["category"]
            for indicator in contextual_indicators
        }

        self.assertEqual(
            contextual_categories,
            {
                "arrest_or_legal_threat",
                "urgent_payment_demand",
            },
        )
        self.assertEqual(contextual_score, 4)
        self.assertTrue(
            legacy_indicators
            and legacy_score >= contextual_score
        )

    def test_ordinary_educational_context_is_not_enough_for_rule_risk(self) -> None:
        indicators, score = _rule_indicators(
            "The police website says never send money to callers and report fake arrest scams."
        )

        self.assertEqual(indicators, [])
        self.assertEqual(score, 0)

    def test_trained_model_keeps_benign_awareness_text_at_low_risk(self) -> None:
        result = digital_arrest_detection_result(
            "The police website says never send money to callers and report fake arrest scams."
        )

        self.assertEqual(result["prediction"], "ordinary_message_pattern")
        self.assertEqual(result["risk_level"], "low")
        self.assertEqual(result["probability_status"], "uncalibrated")
        self.assertEqual(result["indicators"], [])

    def test_trained_model_detects_a_scam_pattern_with_multiple_behavioural_signals(self) -> None:
        result = digital_arrest_detection_result(
            "This is the cyber police calling. Your bank account is linked to a criminal case. "
            "Stay on the call and transfer the verification fee now."
        )

        self.assertEqual(result["prediction"], "scam_like_pattern")
        self.assertEqual(result["risk_level"], "high")
        self.assertEqual(result["probability_status"], "uncalibrated")
        self.assertGreaterEqual(len(result["indicators"]), 3)


if __name__ == "__main__":
    unittest.main()
