from __future__ import annotations

import re
import sqlite3
import tempfile
import unittest
import uuid
from copy import deepcopy
from pathlib import Path
from unittest.mock import patch

from app import create_app
from backend.awareness_content import LEARNING_MODULES, grade_quiz
from backend.database import get_db
from backend.language_support import LEARNING_LANGUAGES
from backend.learning_translations import learning_ui
from backend.ui_translations import (
    APP_UI_TRANSLATIONS,
    UI_NAMESPACES,
    get_app_ui,
)


class ApplicationUiTranslationTests(unittest.TestCase):
    def test_navigation_and_dashboard_catalogs_exist_for_all_languages(self) -> None:
        for language in ("en", "hi", "kn", "ta", "te"):
            with self.subTest(language=language):
                app_ui = get_app_ui(language)
                self.assertIn("home", app_ui["navigation"])
                self.assertIn("scans_recorded", app_ui["dashboard"])
                self.assertIn("recent_activity", app_ui["dashboard"])

    def test_homepage_copy_and_accessibility_labels_are_translated(self) -> None:
        template = Path("templates/index.html").read_text(encoding="utf-8")
        script = Path("static/js/main.js").read_text(encoding="utf-8")
        navigation_keys = set(
            re.findall(r'data-i18n(?:-[a-z-]+)?="navigation\.([^"]+)"', template)
        )
        required_keys = {
            "page_title",
            "page_description",
            "hero_description",
            "learning_privacy_note",
            "footer_tagline",
            "footer_threat_checks",
            "footer_government_help",
            "footer_note",
            "home_aria",
            "open_navigation_menu",
            "main_navigation",
        }
        self.assertTrue(required_keys.issubset(navigation_keys))
        self.assertIn("data-i18n-content^=\"navigation.\"", script)
        self.assertIn("data-i18n-aria-label^=\"navigation.\"", script)

        english = APP_UI_TRANSLATIONS["en"]["navigation"]
        for language in LEARNING_LANGUAGES:
            with self.subTest(language=language):
                catalog = get_app_ui(language)["navigation"]
                self.assertTrue(navigation_keys.issubset(catalog))
                self.assertTrue(all(catalog[key].strip() for key in navigation_keys))
        for language in ("hi", "kn", "ta", "te"):
            localized = APP_UI_TRANSLATIONS[language]["navigation"]
            for key in required_keys:
                self.assertNotEqual(localized[key], english[key], f"{language}.{key}")

    def test_dashboard_markup_and_new_copy_are_translated_in_all_languages(self) -> None:
        template = Path("templates/index.html").read_text(encoding="utf-8")
        dashboard_keys = set(
            re.findall(r'data-i18n(?:-aria-label)?="dashboard\.([^"]+)"', template)
        )
        required_keys = {
            "account_information",
            "account_history",
            "url_sources",
            "qr_images",
            "low_risk_note",
            "review_band",
            "high_risk_band",
            "loading_account",
            "loading_stored_activity",
            "loading_recent_scans",
            "loading_scan_history",
            "loading_learning_progress",
            "loading_quiz_scores",
            "loading_report",
            "dashboard_privacy",
            "report_privacy",
            "guest_account",
            "guest_heading",
            "guest_description",
            "close_scan_history",
            "close_report",
        }
        self.assertTrue(required_keys.issubset(dashboard_keys))

        english = APP_UI_TRANSLATIONS["en"]["dashboard"]
        for language in ("en", "hi", "kn", "ta", "te"):
            with self.subTest(language=language):
                catalog = get_app_ui(language)["dashboard"]
                self.assertTrue(dashboard_keys.issubset(catalog))
                self.assertTrue(
                    all(catalog[key].strip() for key in dashboard_keys),
                    language,
                )
                self.assertTrue(
                    all(catalog[key].strip() for key in required_keys),
                    language,
                )
        for language in ("hi", "kn", "ta", "te"):
            localized = APP_UI_TRANSLATIONS[language]["dashboard"]
            for key in ("guest_heading", "dashboard_privacy", "risk_prefix"):
                self.assertNotEqual(localized[key], english[key], f"{language}.{key}")

    def test_dashboard_dynamic_labels_use_localized_keys_and_keep_saved_summaries(self) -> None:
        script = Path("static/js/main.js").read_text(encoding="utf-8")
        self.assertIn(
            """querySelectorAll('[data-i18n-aria-label^="dashboard."]')""",
            script,
        )
        for translated_label in (
            'dashboardText("risk_prefix"',
            'dashboardText("result_prefix"',
            'dashboardText("url_assessments"',
            'dashboardText("reasons_indicators"',
            'dashboardText("safety_recommendations"',
            'dashboardText("loading_scan_history"',
            'progress.quiz_attempts === 1 ? "quiz_attempt"',
            'dashboardText("best"',
            'dashboardText("latest"',
            "dashboardScanTypeLabel(scan.scan_type)",
            "dashboardScanTypeLabel(\n          analysis.source,",
        ):
            self.assertIn(translated_label, script)
        self.assertIn(
            "summary.textContent = report.summary || scan.result_summary ||",
            script,
        )

        history_start = script.index("async function loadDashboardHistory(")
        history_end = script.index("if (dashboardHistoryViewAll", history_start)
        history_renderer = script[history_start:history_end]
        self.assertNotIn(
            '"No scans have been recorded yet."',
            history_renderer,
        )

    def test_out_of_order_language_response_cannot_override_new_selection(self) -> None:
        script = Path("static/js/main.js").read_text(encoding="utf-8")
        initial_start = script.index("async function initializeLearningHub() {")
        selector_start = script.index(
            'if (learningLanguageSelector) {',
            initial_start,
        )
        selector_end = script.index(
            'document.addEventListener("click", (event) => {',
            selector_start,
        )
        initial_loader = script[initial_start:selector_start]
        language_handler = script[selector_start:selector_end]
        guard = "if (requestId !== languageRequestSequence) {"

        self.assertIn("let languageRequestSequence = 0;", script)
        self.assertIn("const requestId = ++languageRequestSequence;", initial_loader)
        self.assertIn(guard, initial_loader)
        self.assertLess(
            initial_loader.index(guard),
            initial_loader.index("renderLearningModules("),
        )
        self.assertIn("const requestId = ++languageRequestSequence;", language_handler)
        self.assertIn(guard, language_handler)
        self.assertLess(
            language_handler.index(guard),
            language_handler.index("renderLearningModules("),
        )

    def test_catalogs_have_matching_namespaces_keys_and_placeholders(self) -> None:
        self.assertEqual(set(APP_UI_TRANSLATIONS), set(LEARNING_LANGUAGES))
        english = APP_UI_TRANSLATIONS["en"]
        placeholder_pattern = re.compile(r"\{([A-Za-z_][A-Za-z0-9_]*)\}")

        for language, catalog in APP_UI_TRANSLATIONS.items():
            self.assertEqual(set(catalog), set(UI_NAMESPACES), language)
            for namespace in UI_NAMESPACES:
                self.assertEqual(
                    set(catalog[namespace]),
                    set(english[namespace]),
                    f"{language}.{namespace} keys do not match English",
                )
                for key, english_value in english[namespace].items():
                    self.assertEqual(
                        set(placeholder_pattern.findall(catalog[namespace][key])),
                        set(placeholder_pattern.findall(english_value)),
                        f"{language}.{namespace}.{key} placeholders do not match",
                    )

    def test_missing_translation_falls_back_to_english(self) -> None:
        incomplete_catalog = deepcopy(APP_UI_TRANSLATIONS)
        del incomplete_catalog["hi"]["common"]["try_again"]
        del incomplete_catalog["hi"]["phishing"]["title"]
        del incomplete_catalog["hi"]["digital_arrest"]["title"]
        with patch(
            "backend.ui_translations.APP_UI_TRANSLATIONS",
            incomplete_catalog,
        ):
            localized = get_app_ui("hi")

        self.assertEqual(
            localized["common"]["try_again"],
            APP_UI_TRANSLATIONS["en"]["common"]["try_again"],
        )
        self.assertEqual(
            localized["phishing"]["title"],
            APP_UI_TRANSLATIONS["en"]["phishing"]["title"],
        )
        self.assertEqual(
            localized["digital_arrest"]["title"],
            APP_UI_TRANSLATIONS["en"]["digital_arrest"]["title"],
        )

    def test_phishing_interface_copy_is_translated_for_all_supported_languages(self) -> None:
        english = APP_UI_TRANSLATIONS["en"]["phishing"]
        for language in LEARNING_LANGUAGES:
            localized = APP_UI_TRANSLATIONS[language]["phishing"]
            self.assertEqual(set(localized), set(english), language)
            for key, value in localized.items():
                self.assertTrue(value.strip(), f"{language}.phishing.{key} is empty")

        for language in ("hi", "kn", "ta", "te"):
            self.assertNotEqual(
                APP_UI_TRANSLATIONS[language]["phishing"]["title"],
                english["title"],
            )
            self.assertNotEqual(
                APP_UI_TRANSLATIONS[language]["phishing"]["validation_no_input"],
                english["validation_no_input"],
            )

    def test_digital_arrest_interface_copy_is_translated_for_all_languages(self) -> None:
        template = Path("templates/index.html").read_text(encoding="utf-8")
        arrest_start = template.index('id="arrest-tool"')
        arrest_end = template.index('id="app-tool"', arrest_start)
        arrest_markup = template[arrest_start:arrest_end]
        required_keys = {
            key
            for key in re.findall(
                r'data-i18n(?:-[a-z-]+)?="digital_arrest\.([^"]+)"',
                arrest_markup,
            )
        }
        required_keys.update({
            "badge",
            "title",
            "description",
            "message_label",
            "placeholder",
            "field_hint",
            "input_hint",
            "submit",
        })

        for language in LEARNING_LANGUAGES:
            localized = get_app_ui(language)["digital_arrest"]
            self.assertTrue(required_keys.issubset(set(localized)), language)
            for key in required_keys:
                self.assertTrue(localized[key].strip(), f"{language}.digital_arrest.{key}")

    def test_apk_catalog_covers_tool_and_analysis_content_in_all_languages(self) -> None:
        template = Path("templates/index.html").read_text(encoding="utf-8")
        apk_start = template.index('id="app-tool"')
        apk_end = template.index('id="learning-content"', apk_start)
        apk_markup = template[apk_start:apk_end]
        required_keys = set(
            re.findall(
                r'data-i18n(?:-[a-z-]+)?="apk\.([^"]+)"',
                apk_markup,
            )
        )
        required_keys.update(
            {
                "title",
                "description",
                "risk_prefix",
                "risk_low",
                "risk_medium",
                "risk_high",
                "summary_permissions",
                "summary_static",
                "permission_read_contacts",
                "explanation_read_contacts",
                "combination_messages_contacts",
                "combination_messages_contacts_explanation",
                "static_debuggable",
                "static_debuggable_explanation",
                "guidance_permissions",
                "guidance_static",
                "limitations_permissions",
                "limitations_static",
                "validation_file_type",
                "api_invalid_file",
                "api_model_unavailable",
                "api_service_unavailable",
            }
        )
        permission_keys = (
            "read_contacts",
            "precise_location",
            "approximate_location",
            "background_location",
            "camera",
            "microphone",
            "read_sms",
            "receive_sms",
            "send_sms",
            "call_log",
            "phone_state",
            "photos",
            "videos",
            "overlay",
            "accessibility",
            "notification_listener",
            "install_packages",
        )
        required_keys.update(
            f"{prefix}_{key}"
            for key in permission_keys
            for prefix in ("permission", "explanation")
        )
        required_keys.update(
            f"category_{key}"
            for key in (
                "personal_data",
                "location",
                "sensors",
                "messages_calls",
                "device_info",
                "media",
                "special_access",
            )
        )
        required_keys.update(
            f"combination_{key}{suffix}"
            for key in (
                "messages_contacts",
                "messages_accessibility",
                "accessibility_overlay",
                "location_sensors",
                "package_special_access",
                "notifications_messages",
            )
            for suffix in ("", "_explanation")
        )
        required_keys.update(
            f"static_{key}{suffix}"
            for key in ("debuggable", "cleartext", "exported", "dex_assets", "backup")
            for suffix in ("", "_explanation")
        )
        english = APP_UI_TRANSLATIONS["en"]["apk"]
        self.assertEqual(english["risk_low"], "low")
        self.assertEqual(english["risk_medium"], "medium")
        self.assertEqual(english["risk_high"], "high")

        for language in LEARNING_LANGUAGES:
            with self.subTest(language=language):
                catalog = get_app_ui(language)["apk"]
                self.assertTrue(required_keys.issubset(catalog), language)
                self.assertTrue(all(catalog[key].strip() for key in required_keys), language)

        for language in ("hi", "kn", "ta", "te"):
            localized = APP_UI_TRANSLATIONS[language]["apk"]
            for key in (
                "title",
                "description",
                "risk_high",
                "explanation_read_contacts",
                "static_debuggable_explanation",
                "validation_file_type",
                "api_invalid_file",
                "api_model_unavailable",
            ):
                self.assertNotEqual(localized[key], english[key], f"{language}.apk.{key}")

    def test_apk_results_are_rerendered_from_response_when_language_changes(self) -> None:
        script = Path("static/js/main.js").read_text(encoding="utf-8")
        self.assertIn("currentAppResponse = responseData;", script)
        self.assertIn("renderAppResponse(currentAppResponse);", script)
        self.assertIn("rerenderAppUiForLanguage = () =>", script)
        self.assertIn("if (rerenderAppUiForLanguage)", script)
        self.assertIn("applyApkUi(appUi, language);", script)
        for dynamic_translation in (
            'apkText(titleKey, titleFallback)',
            'apkText(`permission_${key}`, permission.label)',
            'apkText(`combination_${key}`, finding.title)',
            'apkText(`static_${key}`, finding.title)',
            'apkText("risk_prefix", "Risk: {risk}"',
            'isApkAnalysis ? "summary_static" : "summary_permissions"',
        ):
            self.assertIn(dynamic_translation, script)

        english = get_app_ui("en")["digital_arrest"]
        for language in ("hi", "kn", "ta", "te"):
            localized = get_app_ui(language)["digital_arrest"]
            self.assertNotEqual(localized["title"], english["title"], language)
            self.assertNotEqual(localized["validation_too_short"], english["validation_too_short"], language)
            for key in (
                "indicator_official_impersonation",
                "indicator_arrest_or_legal_threat",
                "indicator_urgent_payment_demand",
                "indicator_legal_case_claim",
                "indicator_secrecy_or_isolation",
                "indicator_credential_or_code_request",
                "indicator_remote_access_request",
                "recommendation_1",
                "recommendation_5",
                "limitations",
            ):
                self.assertTrue(localized[key].strip(), f"{language}.digital_arrest.{key}")

    def test_digital_arrest_javascript_updates_language_without_changing_message(self) -> None:
        template = Path("templates/index.html").read_text(encoding="utf-8")
        script = Path("static/js/main.js").read_text(encoding="utf-8")

        self.assertIn('data-i18n="digital_arrest.title"', template)
        self.assertIn('data-i18n="digital_arrest.message_label"', template)
        self.assertIn("applyArrestUi(appUi, language)", script)
        self.assertIn("renderArrestResponse(currentArrestResponse)", script)
        self.assertIn("body: JSON.stringify({ message: arrestMessage.value })", script)

    def test_qr_template_copy_has_translations_in_every_supported_language(self) -> None:
        template = Path("templates/index.html").read_text(encoding="utf-8")
        qr_start = template.index('id="qr-tool"')
        qr_end = template.index('id="arrest-tool"', qr_start)
        qr_markup = template[qr_start:qr_end]
        required_keys = {
            key
            for key in re.findall(
                r'data-i18n(?:-[a-z-]+)?="qr\.([^"]+)"',
                qr_markup,
            )
        }
        main_js = Path("static/js/main.js").read_text(encoding="utf-8")
        qr_script_start = main_js.index('const qrForm = document.querySelector("#qr-form")')
        qr_script_end = main_js.index('const arrestForm = document.querySelector("#arrest-form")')
        qr_script = main_js[qr_script_start:qr_script_end]
        dynamic_keys = {
            key
            for key in re.findall(r'["\']([a-z][a-z0-9_]+)["\']', qr_script)
            if key.startswith(
                (
                    "camera_",
                    "decoded_",
                    "disclaimer_",
                    "error_",
                    "file_",
                    "indicator_",
                    "kicker_",
                    "learning_",
                    "recommendation_",
                    "risk_",
                    "summary_",
                    "title_",
                )
            )
            and not key.endswith("_")
        }
        required_keys.update(dynamic_keys)
        required_keys.add("sending")

        self.assertTrue(required_keys)
        for language in LEARNING_LANGUAGES:
            catalog = APP_UI_TRANSLATIONS[language]["qr"]
            self.assertTrue(required_keys.issubset(catalog), language)
            for key in required_keys:
                self.assertTrue(catalog[key].strip(), f"{language}.qr.{key} is empty")

    def test_unsupported_language_is_rejected(self) -> None:
        with self.assertRaises(ValueError):
            get_app_ui("xx")


class AwarenessApiTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary_directory = tempfile.TemporaryDirectory()
        database_path = f"{self.temporary_directory.name}\\awareness.sqlite3"
        self.app = create_app(
            {
                "TESTING": True,
                "DATABASE": database_path,
            }
        )
        self.client = self.app.test_client()
        with self.client.session_transaction() as session:
            session["user_id"] = 1
        self.learner_id = str(uuid.uuid4())

    def tearDown(self) -> None:
        self.temporary_directory.cleanup()

    def test_logged_in_home_uses_one_shared_language_selector(self) -> None:
        with self.app.app_context():
            connection = get_db()
            connection.execute(
                """
                INSERT INTO users (
                    id, name, email, password_hash, preferred_language,
                    created_at, updated_at
                )
                VALUES (
                    1, 'Learner', 'learner@example.test', 'test-hash', 'ta',
                    'now', 'now'
                )
                """
            )
            connection.commit()

        response = self.client.get("/")
        page = response.get_data(as_text=True)

        self.assertEqual(response.status_code, 200)
        self.assertIn('<html lang="ta">', page)
        self.assertIn('id="learning-language"', page)
        self.assertEqual(page.count('id="learning-language"'), 1)
        self.assertIn('data-i18n="navigation.home"', page)
        self.assertIn('data-i18n="dashboard.scans_recorded"', page)

    def test_awareness_modules_hide_answer_keys_and_include_all_categories(self) -> None:
        response = self.client.get("/api/awareness")

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json["app_ui"], get_app_ui("en"))
        modules = response.json["modules"]
        self.assertEqual(
            {module["id"] for module in modules},
            {"phishing", "digital-arrest", "malicious-application"},
        )
        for module in modules:
            self.assertTrue(module["sections"])
            self.assertTrue(module["example"]["text"])
            self.assertTrue(module["prevention"])
            self.assertTrue(module["safety_guidelines"])
            self.assertTrue(module["quiz"])
            self.assertFalse(module["progress"]["article_viewed"])
            self.assertEqual(module["progress"]["quiz_attempts"], 0)
            for question in module["quiz"]:
                self.assertNotIn("correct_index", question)
                self.assertNotIn("explanation", question)

    def test_supported_languages_translate_lessons_and_quiz_content(self) -> None:
        languages = ("en", "hi", "kn", "ta", "te")
        localized_modules = {}
        for language in languages:
            response = self.client.get(
                "/api/awareness",
                query_string={"language": language},
            )
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.json["language"], language)
            self.assertEqual(response.json["app_ui"], get_app_ui(language))
            self.assertEqual(response.json["ui"], learning_ui(language))
            localized_modules[language] = {
                module["id"]: module for module in response.json["modules"]
            }

        for category, source_module in LEARNING_MODULES.items():
            english_questions = source_module["quiz"]
            correct_answers = {
                question["id"]: question["correct_index"]
                for question in english_questions
            }
            english_result = grade_quiz(category, correct_answers, "en")
            for language in languages:
                localized = localized_modules[language][category]
                questions = localized["quiz"]
                self.assertEqual(
                    [question["id"] for question in questions],
                    [question["id"] for question in english_questions],
                )
                self.assertTrue(localized["sections"][0]["paragraphs"][0])
                self.assertNotIn("correct_index", questions[0])
                localized_result = grade_quiz(category, correct_answers, language)
                self.assertEqual(localized_result["score"], english_result["score"])
                self.assertEqual(localized_result["total"], english_result["total"])
                self.assertTrue(localized_result["feedback"])
                self.assertTrue(localized_result["answers"][0]["explanation"])
                if language != "en":
                    self.assertNotEqual(localized["title"], source_module["title"])
                    self.assertNotEqual(localized["eyebrow"], source_module["eyebrow"])
                    self.assertNotEqual(localized["summary"], source_module["summary"])
                    for example_key, source_text in source_module["example"].items():
                        self.assertNotEqual(
                            localized["example"][example_key],
                            source_text,
                        )
                    for list_key in ("prevention", "safety_guidelines"):
                        for localized_text, source_text in zip(
                            localized[list_key],
                            source_module[list_key],
                            strict=True,
                        ):
                            self.assertNotEqual(localized_text, source_text)
                    self.assertNotEqual(
                        questions[0]["prompt"],
                        english_questions[0]["prompt"],
                    )
                    self.assertNotEqual(
                        localized_result["feedback"],
                        english_result["feedback"],
                    )
                    for localized_section, source_section in zip(
                        localized["sections"],
                        source_module["sections"],
                        strict=True,
                    ):
                        self.assertNotEqual(
                            localized_section["heading"],
                            source_section["heading"],
                        )
                        for localized_paragraph, source_paragraph in zip(
                            localized_section["paragraphs"],
                            source_section["paragraphs"],
                            strict=True,
                        ):
                            self.assertNotEqual(localized_paragraph, source_paragraph)
                    localized_questions = zip(
                        questions,
                        english_questions,
                        strict=True,
                    )
                    for question_index, question_pair in enumerate(localized_questions):
                        localized_question, source_question = question_pair
                        self.assertNotEqual(
                            localized_result["answers"][question_index]["explanation"],
                            source_question["explanation"],
                        )
                        for localized_option, source_option in zip(
                            localized_question["options"],
                            source_question["options"],
                            strict=True,
                        ):
                            self.assertNotEqual(localized_option, source_option)

    def test_selected_language_is_saved_to_authenticated_account(self) -> None:
        with self.app.app_context():
            connection = get_db()
            connection.execute(
                """
                INSERT INTO users (
                    id, name, email, password_hash, created_at, updated_at
                )
                VALUES (1, 'Learner', 'learner@example.test', 'test-hash', 'now', 'now')
                """
            )
            connection.commit()

        preference = self.client.post(
            "/api/awareness/language",
            json={"language": "ta"},
        )
        modules = self.client.get(
            "/api/awareness",
            query_string={"learner_id": self.learner_id},
        )

        self.assertEqual(preference.status_code, 200)
        self.assertEqual(preference.json["language"], "ta")
        self.assertEqual(preference.json["app_ui"], get_app_ui("ta"))
        self.assertEqual(modules.json["language"], "ta")
        self.assertIn("ஃபிஷிங்", modules.json["modules"][0]["title"])
        with self.app.app_context():
            stored = get_db().execute(
                "SELECT preferred_language FROM users WHERE id = 1"
            ).fetchone()
        self.assertEqual(stored["preferred_language"], "ta")

    def test_language_selection_requires_login_and_rejects_unknown_codes(self) -> None:
        with self.client.session_transaction() as session:
            session.pop("user_id")
        unauthorized = self.client.post(
            "/api/awareness/language",
            json={"language": "hi"},
        )
        self.assertEqual(unauthorized.status_code, 401)

        with self.client.session_transaction() as session:
            session["user_id"] = 1
        invalid = self.client.post(
            "/api/awareness/language",
            json={"language": "xx"},
        )
        invalid_query = self.client.get(
            "/api/awareness",
            query_string={"language": "xx"},
        )
        self.assertEqual(invalid.status_code, 400)
        self.assertEqual(invalid.json["error"]["code"], "invalid_language")
        self.assertEqual(invalid_query.status_code, 400)

    def test_guest_language_selector_uses_temporary_selection(self) -> None:
        with self.client.session_transaction() as session:
            session.pop("user_id")
        homepage = self.client.get("/")

        self.assertEqual(homepage.status_code, 200)
        self.assertIn(b'data-persist-language="false"', homepage.data)

    def test_legacy_user_schema_gains_english_language_preference(self) -> None:
        legacy_directory = tempfile.TemporaryDirectory()
        self.addCleanup(legacy_directory.cleanup)
        database_path = f"{legacy_directory.name}\\legacy.sqlite3"
        connection = sqlite3.connect(database_path)
        connection.execute(
            """
            CREATE TABLE users (
                id INTEGER PRIMARY KEY,
                name TEXT NOT NULL,
                email TEXT NOT NULL,
                password_hash TEXT NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
            """
        )
        connection.execute(
            "INSERT INTO users VALUES (1, 'Learner', 'learner@example.test', 'hash', 'now', 'now')"
        )
        connection.commit()
        connection.close()

        migrated_app = create_app(
            {"TESTING": True, "DATABASE": database_path}
        )
        with migrated_app.app_context():
            preference = get_db().execute(
                "SELECT preferred_language FROM users WHERE id = 1"
            ).fetchone()
        self.assertEqual(preference["preferred_language"], "en")

    def test_article_and_quiz_progress_persist_without_storing_answers(self) -> None:
        mark_read = self.client.post(
            "/api/awareness/phishing/viewed",
            json={"learner_id": self.learner_id},
        )
        self.assertEqual(mark_read.status_code, 200)
        self.assertTrue(mark_read.json["progress"]["article_viewed"])

        quiz_response = self.client.post(
            "/api/awareness/phishing/quiz",
            json={
                "learner_id": self.learner_id,
                "answers": {
                    "phishing-q1": 1,
                    "phishing-q2": 2,
                    "phishing-q3": 1,
                },
            },
        )
        self.assertEqual(quiz_response.status_code, 200)
        self.assertEqual(quiz_response.json["app_ui"], get_app_ui("en"))
        self.assertEqual(quiz_response.json["result"]["score"], 3)
        self.assertEqual(quiz_response.json["result"]["total"], 3)
        self.assertEqual(quiz_response.json["result"]["percentage"], 100)
        self.assertTrue(quiz_response.json["result"]["answers"][0]["is_correct"])
        self.assertTrue(quiz_response.json["result"]["answers"][0]["explanation"])
        self.assertEqual(quiz_response.json["progress"]["quiz_attempts"], 1)

        overview = self.client.get(
            "/api/awareness",
            query_string={"learner_id": self.learner_id},
        )
        progress = next(
            module["progress"]
            for module in overview.json["modules"]
            if module["id"] == "phishing"
        )
        self.assertTrue(progress["article_viewed"])
        self.assertEqual(progress["quiz_attempts"], 1)
        self.assertEqual(progress["best_percentage"], 100)
        with self.app.app_context():
            from backend.database import get_db

            columns = {
                row["name"]
                for row in get_db().execute("PRAGMA table_info(quiz_attempts)")
            }
        self.assertNotIn("answers", columns)

    def test_best_score_is_retained_across_attempts(self) -> None:
        url = "/api/awareness/digital-arrest/quiz"
        common = {"learner_id": self.learner_id}
        first = self.client.post(
            url,
            json={
                **common,
                "answers": {
                    "arrest-q1": 2,
                    "arrest-q2": 0,
                    "arrest-q3": 1,
                },
            },
        )
        second = self.client.post(
            url,
            json={
                **common,
                "answers": {
                    "arrest-q1": 0,
                    "arrest-q2": 1,
                    "arrest-q3": 2,
                },
            },
        )

        self.assertEqual(first.status_code, 200)
        self.assertEqual(second.status_code, 200)
        self.assertEqual(second.json["progress"]["quiz_attempts"], 2)
        self.assertEqual(second.json["progress"]["best_percentage"], 100)
        self.assertEqual(second.json["progress"]["latest_percentage"], 0)

    def test_quiz_requires_a_complete_set_of_valid_answers(self) -> None:
        incomplete = self.client.post(
            "/api/awareness/malicious-application/quiz",
            json={
                "learner_id": self.learner_id,
                "answers": {"app-q1": 2},
            },
        )
        invalid_option = self.client.post(
            "/api/awareness/malicious-application/quiz",
            json={
                "learner_id": self.learner_id,
                "answers": {
                    "app-q1": 2,
                    "app-q2": True,
                    "app-q3": 2,
                },
            },
        )

        self.assertEqual(incomplete.status_code, 400)
        self.assertEqual(incomplete.json["error"]["code"], "incomplete_answers")
        self.assertEqual(invalid_option.status_code, 400)
        self.assertEqual(invalid_option.json["error"]["field"], "answers")

    def test_invalid_learner_and_category_are_rejected(self) -> None:
        invalid_learner = self.client.post(
            "/api/awareness/phishing/viewed",
            json={"learner_id": "not-a-uuid"},
        )
        empty_learner = self.client.get(
            "/api/awareness",
            query_string={"learner_id": ""},
        )
        invalid_category = self.client.post(
            "/api/awareness/unknown/viewed",
            json={"learner_id": self.learner_id},
        )

        self.assertEqual(invalid_learner.status_code, 400)
        self.assertEqual(invalid_learner.json["error"]["field"], "learner_id")
        self.assertEqual(empty_learner.status_code, 400)
        self.assertEqual(empty_learner.json["error"]["field"], "learner_id")
        self.assertEqual(invalid_category.status_code, 400)
        self.assertEqual(invalid_category.json["error"]["field"], "category")

    def test_detector_results_link_to_matching_awareness_modules(self) -> None:
        homepage = self.client.get("/")

        self.assertEqual(homepage.status_code, 200)
        self.assertIn(b'data-learning-category="phishing"', homepage.data)
        self.assertIn(b'data-learning-category="digital-arrest"', homepage.data)
        self.assertIn(b'data-learning-category="malicious-application"', homepage.data)
        phishing_template_keys = set(
            re.findall(
                rb'data-i18n(?:-[a-z-]+)?="phishing\.([a-z_]+)"',
                homepage.data,
            )
        )
        self.assertTrue(phishing_template_keys)
        self.assertLessEqual(
            phishing_template_keys,
            {key.encode("ascii") for key in APP_UI_TRANSLATIONS["en"]["phishing"]},
        )
        for language in (b'value="en"', b'value="hi"', b'value="kn"', b'value="ta"', b'value="te"'):
            self.assertIn(language, homepage.data)


if __name__ == "__main__":
    unittest.main()
