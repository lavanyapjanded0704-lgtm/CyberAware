from __future__ import annotations

import re
import tempfile
import unittest
from pathlib import Path

from app import create_app
from backend.language_support import LEARNING_LANGUAGES
from backend.ui_translations import APP_UI_TRANSLATIONS


class GovernmentHelpPageTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary_directory = tempfile.TemporaryDirectory()
        self.app = create_app(
            {
                "TESTING": True,
                "DATABASE": str(
                    Path(self.temporary_directory.name) / "government-help.sqlite3"
                ),
            }
        )
        self.client = self.app.test_client()

    def tearDown(self) -> None:
        self.temporary_directory.cleanup()

    def test_help_page_is_public_and_lists_verified_official_contacts(self) -> None:
        response = self.client.get("/government-help")
        page = response.get_data(as_text=True)

        self.assertEqual(response.status_code, 200)
        self.assertIn("Government Cybersecurity", page)
        self.assertIn("1930", page)
        self.assertIn('href="tel:1930"', page)
        self.assertIn(
            "contact the national cyber crime helpline at 1930 promptly",
            page.casefold(),
        )
        self.assertIn("submit a report through the official National Cyber Crime Reporting Portal", page)
        self.assertIn("CyberAware is an independent cybersecurity awareness and detection platform", page)
        self.assertIn("not a government website", page)

        official_urls = (
            "https://cybercrime.gov.in/",
            "https://i4c.mha.gov.in/",
            "https://www.cert-in.org.in/",
            "https://sancharsaathi.gov.in/",
            "https://sancharsaathi.gov.in/sfc/",
        )
        for official_url in official_urls:
            with self.subTest(url=official_url):
                self.assertIn(
                    f'href="{official_url}" target="_blank" rel="noopener noreferrer"',
                    page,
                )

    def test_chakshu_is_distinguished_from_completed_financial_fraud_reporting(self) -> None:
        response = self.client.get("/government-help")
        page = response.get_data(as_text=True)

        self.assertIn("Chakshu is for suspected communications", page)
        self.assertIn(
            "not reporting a completed financial fraud",
            page,
        )
        self.assertIn(
            "If money has already been lost, report through 1930 and cybercrime.gov.in instead.",
            page,
        )

    def test_all_supported_language_catalogs_and_awareness_responses_cover_page_keys(self) -> None:
        template = Path("templates/government_help.html").read_text(encoding="utf-8")
        template_keys = set(
            re.findall(r'data-i18n(?:-[a-z-]+)?="government_help\.([^"]+)"', template)
        )
        self.assertTrue(template_keys)
        english = APP_UI_TRANSLATIONS["en"]["government_help"]
        self.assertTrue(template_keys.issubset(english))

        for language in LEARNING_LANGUAGES:
            with self.subTest(language=language):
                catalog = APP_UI_TRANSLATIONS[language]["government_help"]
                self.assertEqual(set(catalog), set(english))
                self.assertTrue(all(value.strip() for value in catalog.values()))
                self.assertTrue(template_keys.issubset(catalog))

                response = self.client.get(f"/api/awareness?language={language}")
                self.assertEqual(response.status_code, 200)
                response_catalog = response.get_json()["app_ui"]["government_help"]
                self.assertEqual(set(response_catalog), set(english))
                self.assertEqual(response_catalog, catalog)

        for language in ("hi", "kn", "ta", "te"):
            self.assertNotEqual(
                APP_UI_TRANSLATIONS[language]["government_help"]["hero_title_primary"],
                english["hero_title_primary"],
            )

    def test_language_selector_uses_shared_persistence_and_csrf_contract(self) -> None:
        page = self.client.get("/government-help").get_data(as_text=True)
        self.assertIn('id="learning-language"', page)
        self.assertIn('data-persist-language="false"', page)
        self.assertIn('name="csrf-token"', page)
        for language in ("en", "hi", "kn", "ta", "te"):
            self.assertIn(f'value="{language}"', page)

        script = Path("static/js/main.js").read_text(encoding="utf-8")
        self.assertIn('`/api/awareness?language=${encodeURIComponent(language)}`', script)
        self.assertIn("requestId !== languageRequestSequence", script)
        initializer_start = script.index("async function initializeGovernmentHelp() {")
        initializer_end = script.index("async function initializeLearningHub() {", initializer_start)
        initializer = script[initializer_start:initializer_end]
        self.assertIn("const requestId = ++languageRequestSequence;", initializer)
        self.assertLess(
            initializer.index("requestId !== languageRequestSequence"),
            initializer.index("applyGovernmentHelpUi("),
        )
        self.assertIn("const isGovernmentHelpPage = Boolean(governmentHelpStatus);", script)
        self.assertIn("await loadGovernmentHelpUi(requestedLanguage)", script)

    def test_existing_home_and_auth_pages_link_to_the_public_help_page(self) -> None:
        with self.client.session_transaction() as session:
            session["user_id"] = 1
        homepage = self.client.get("/")
        self.assertEqual(homepage.status_code, 200)
        self.assertIn(
            b'href="/government-help" data-i18n="navigation.footer_government_help">Government help</a>',
            homepage.data,
        )

        with self.client.session_transaction() as session:
            session.clear()
        for path in ("/login", "/register"):
            with self.subTest(path=path):
                response = self.client.get(path)
                self.assertEqual(response.status_code, 200)
                self.assertIn(
                    b'href="/government-help" data-i18n="auth.government_help_link">Visit Government Help</a>',
                    response.data,
                )


if __name__ == "__main__":
    unittest.main()
