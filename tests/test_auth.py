from __future__ import annotations

import re
import tempfile
import unittest
from pathlib import Path

from app import create_app
from backend.language_support import LEARNING_LANGUAGES
from backend.ui_translations import APP_UI_TRANSLATIONS


class AuthenticationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary_directory = tempfile.TemporaryDirectory()
        database_path = Path(self.temporary_directory.name) / "auth.sqlite3"
        self.app = create_app(
            {
                "TESTING": True,
                "DATABASE": str(database_path),
                "SECRET_KEY": "test-secret",
            }
        )
        self.client = self.app.test_client()

    def tearDown(self) -> None:
        self.temporary_directory.cleanup()

    def register(
        self,
        name="Dhanya",
        email="dhanya@example.com",
        password="Secure123!",
        language="en",
    ) -> object:
        return self.client.post(
            "/register",
            data={
                "name": name,
                "email": email,
                "password": password,
                "language": language,
            },
        )

    def test_registration_logs_in_and_hashes_password(self) -> None:
        response = self.register()
        self.assertEqual(response.status_code, 302)
        with self.app.app_context():
            from backend.database import get_db
            row = get_db().execute(
                "SELECT name, email, password_hash FROM users"
            ).fetchone()
        self.assertEqual(row["name"], "Dhanya")
        self.assertEqual(row["email"], "dhanya@example.com")
        self.assertNotEqual(row["password_hash"], "Secure123!")
        self.assertTrue(row["password_hash"].startswith("scrypt:"))

    def test_duplicate_email_is_rejected(self) -> None:
        self.assertEqual(self.register().status_code, 302)
        self.client.post("/logout")
        response = self.register(
            name="Another Name",
            password="Another123!",
            language="hi",
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn(
            APP_UI_TRANSLATIONS["hi"]["auth"]["registration_failed"],
            response.get_data(as_text=True),
        )
        self.assertNotIn(b"account already exists", response.data.lower())
        self.assertNotIn(b"dhanya@example.com", response.data.lower())

    def test_auth_catalogs_cover_both_templates_in_all_languages(self) -> None:
        template_keys = set()
        for template_name in ("login.html", "register.html"):
            template = Path("templates", template_name).read_text(encoding="utf-8")
            template_keys.update(
                re.findall(
                    r'data-i18n(?:-[a-z-]+)?="auth\.([A-Za-z_][A-Za-z0-9_]*)"',
                    template,
                )
            )
        english = APP_UI_TRANSLATIONS["en"]["auth"]
        self.assertTrue(template_keys)
        self.assertTrue(template_keys.issubset(english))

        for language in LEARNING_LANGUAGES:
            with self.subTest(language=language):
                catalog = APP_UI_TRANSLATIONS[language]["auth"]
                self.assertEqual(set(catalog), set(english))
                self.assertTrue(all(value.strip() for value in catalog.values()))
                self.assertTrue(template_keys.issubset(catalog))
                response = self.client.get(f"/api/awareness?language={language}")
                self.assertEqual(response.status_code, 200)
                self.assertEqual(response.get_json()["app_ui"]["auth"], catalog)

        script = Path("static/js/auth.js").read_text(encoding="utf-8")
        self.assertIn("requestId !== authLanguageRequestSequence", script)
        self.assertIn("updateAuthLanguageLinks(requestedLanguage)", script)
        self.assertIn("authLanguageField.value = language", script)

    def test_login_and_registration_pages_render_selected_language_and_links(self) -> None:
        login = self.client.get("/login?language=hi&next=%2Faccount")
        login_page = login.get_data(as_text=True)
        self.assertEqual(login.status_code, 200)
        self.assertIn('<html lang="hi">', login_page)
        self.assertIn(
            APP_UI_TRANSLATIONS["hi"]["auth"]["login_heading"],
            login_page,
        )
        self.assertIn(
            f'aria-label="{APP_UI_TRANSLATIONS["hi"]["auth"]["home_aria"]}"',
            login_page,
        )
        self.assertIn('href="/register?language=hi"', login_page)
        self.assertIn('value="hi" selected', login_page)
        self.assertIn('name="csrf_token"', login_page)
        self.assertIn('name="language" value="hi"', login_page)
        self.assertIn('action="/login?next=/account"', login_page)

        register = self.client.get("/register?language=ta")
        register_page = register.get_data(as_text=True)
        self.assertEqual(register.status_code, 200)
        self.assertIn('<html lang="ta">', register_page)
        self.assertIn(
            APP_UI_TRANSLATIONS["ta"]["auth"]["register_heading"],
            register_page,
        )
        self.assertIn(
            f'aria-label="{APP_UI_TRANSLATIONS["ta"]["auth"]["home_aria"]}"',
            register_page,
        )
        self.assertIn('href="/login?language=ta"', register_page)
        self.assertIn('value="ta" selected', register_page)

    def test_authentication_errors_are_localized_without_email_enumeration(self) -> None:
        missing_login = self.client.post(
            "/login",
            data={"language": "kn", "email": "", "password": ""},
        )
        self.assertIn(
            APP_UI_TRANSLATIONS["kn"]["auth"]["missing_credentials"],
            missing_login.get_data(as_text=True),
        )

        invalid_registration = self.client.post(
            "/register",
            data={
                "language": "te",
                "name": "A",
                "email": "not-an-email",
                "password": "short",
            },
        )
        page = invalid_registration.get_data(as_text=True)
        self.assertIn(
            APP_UI_TRANSLATIONS["te"]["auth"]["name_length"],
            page,
        )

        invalid_password = self.client.post(
            "/register",
            data={
                "language": "te",
                "name": "Valid Name",
                "email": "new@example.com",
                "password": "short",
            },
        )
        self.assertIn(
            APP_UI_TRANSLATIONS["te"]["auth"]["password_length"],
            invalid_password.get_data(as_text=True),
        )

        invalid_login = self.client.post(
            "/login",
            data={
                "language": "ta",
                "email": "unknown@example.com",
                "password": "WrongPass1",
            },
        )
        invalid_login_page = invalid_login.get_data(as_text=True)
        self.assertIn(
            APP_UI_TRANSLATIONS["ta"]["auth"]["invalid_credentials"],
            invalid_login_page,
        )
        self.assertNotIn("unknown@example.com", invalid_login_page)

    def test_login_rejects_wrong_password_and_accepts_correct_password(self) -> None:
        self.register()
        self.client.post("/logout")
        wrong = self.client.post(
            "/login",
            data={"email": "dhanya@example.com", "password": "WrongPass1"},
        )
        self.assertIn(b"Invalid email or password", wrong.data)
        correct = self.client.post(
            "/login",
            data={"email": "dhanya@example.com", "password": "Secure123!"},
        )
        self.assertEqual(correct.status_code, 302)

    def test_homepage_is_public_but_dashboard_and_detection_require_login(self) -> None:
        homepage = self.client.get("/")
        self.assertEqual(homepage.status_code, 200)
        self.assertIn(b'data-persist-language="false"', homepage.data)
        self.assertIn(b'id="history"', homepage.data)
        self.assertNotIn(b'id="dashboard-total-scans"', homepage.data)

        dashboard = self.client.get("/api/dashboard")
        report = self.client.get("/api/dashboard/scans/1")
        self.assertEqual(dashboard.status_code, 401)
        self.assertEqual(report.status_code, 401)
        scan = self.client.post(
            "/api/detect/digital-arrest",
            json={"message": "A test message for authentication"},
        )
        self.assertEqual(scan.status_code, 401)

    def test_logout_clears_session(self) -> None:
        self.register()
        response = self.client.post("/logout")
        self.assertEqual(response.status_code, 302)
        homepage = self.client.get("/")
        self.assertEqual(homepage.status_code, 200)


if __name__ == "__main__":
    unittest.main()
