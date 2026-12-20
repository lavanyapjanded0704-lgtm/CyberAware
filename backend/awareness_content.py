from __future__ import annotations

from backend.errors import InputValidationError

LEARNING_MODULES: dict[str, dict[str, object]] = {
    "phishing": {
        "id": "phishing",
        "title": "Phishing awareness",
        "eyebrow": "LINKS, EMAILS & QR CODES",
        "summary": "Recognize deceptive links and requests before sharing information or signing in.",
        "sections": [
            {
                "heading": "How phishing works",
                "paragraphs": [
                    "Phishing messages impersonate organizations or people to steer you toward a fake sign-in page, payment, download, or disclosure of personal information.",
                    "A familiar logo or a secure connection does not prove that a sender or website is genuine. Attackers can use lookalike domains, compromised accounts, shortened links, and QR codes.",
                ],
            },
            {
                "heading": "Check the destination, not just the display text",
                "paragraphs": [
                    "Inspect the complete hostname carefully. If a message claims to be from a bank, delivery company, or workplace, use its known app or type its official address yourself rather than following an unexpected link.",
                    "QR codes can contain ordinary web links too. Preview the destination and verify who supplied the code before opening it.",
                ],
            },
        ],
        "example": {
            "label": "Fictional example based on a common pattern",
            "text": "“Your parcel is waiting. Pay a small redelivery fee within 30 minutes: example.invalid/track”",
            "explanation": "An unexpected fee, urgency, and a link that is not independently verified are reasons to pause. This example is not a real message or domain.",
        },
        "prevention": [
            "Navigate to important services using a bookmark, official app, or address you already know.",
            "Check the full sender address and hostname; be wary of misspellings and unrelated domains.",
            "Do not enter passwords, payment details, or one-time codes after following an unexpected message link.",
            "Report suspicious messages using your provider's official reporting tools and enable multi-factor authentication.",
        ],
        "safety_guidelines": [
            "If you entered a password, change it through the official site and review active sessions.",
            "If you shared payment information, contact your bank using a trusted number or app.",
            "Do not forward suspicious links as clickable links; share a redacted screenshot or report instead.",
        ],
        "quiz": [
            {
                "id": "phishing-q1",
                "prompt": "A message says your account will be closed unless you sign in immediately. What is the safest next step?",
                "options": [
                    "Open its link because the message uses the company's logo.",
                    "Open the service's known app or type its official address yourself.",
                    "Reply with your password to confirm your identity.",
                ],
                "correct_index": 1,
                "explanation": "Use a trusted route you initiate yourself. Logos, sender names, and urgency are easy to imitate.",
            },
            {
                "id": "phishing-q2",
                "prompt": "A QR code on an unexpected flyer asks you to claim a prize. What should you do?",
                "options": [
                    "Scan it and follow the first instruction.",
                    "Send it to friends to see if it works.",
                    "Verify who placed it and preview the destination before deciding whether to open it.",
                ],
                "correct_index": 2,
                "explanation": "A QR code can conceal a link. Check its source and destination; never treat scanning as proof of safety.",
            },
            {
                "id": "phishing-q3",
                "prompt": "You entered your password on a page opened from an unexpected email. What is the best first response?",
                "options": [
                    "Wait for the sender to contact you again.",
                    "Change the password from the official site or app and review account sessions.",
                    "Use the same link to check whether the page still works.",
                ],
                "correct_index": 1,
                "explanation": "Use a trusted route to secure the account, change reused passwords, and review sessions or recovery settings.",
            },
        ],
    },
    "digital-arrest": {
        "id": "digital-arrest",
        "title": "Digital arrest scam awareness",
        "eyebrow": "IMPERSONATION, THREATS & PRESSURE",
        "summary": "Recognize fake authority claims and coercive demands made by phone or messaging apps.",
        "sections": [
            {
                "heading": "What scammers may do",
                "paragraphs": [
                    "A caller may claim to be police, a court, a courier investigator, or another authority and invent a case involving your identity, bank account, or parcel.",
                    "They may threaten immediate arrest, demand secrecy, keep you on a video call, or ask for money, an OTP, bank details, screen sharing, or remote-access software. These are pressure tactics, not proof that a case exists.",
                ],
            },
            {
                "heading": "Pause and verify independently",
                "paragraphs": [
                    "Do not rely on caller ID, badges shown on video, documents sent in chat, or phone numbers supplied by the caller. End the interaction and contact the relevant organization using details you find independently.",
                    "Legitimate legal processes vary by place, but a demand to transfer money to avoid an instant arrest or to keep an investigation secret should be treated as a serious warning sign.",
                ],
            },
        ],
        "example": {
            "label": "Fictional example based on a common pattern",
            "text": "“This is the cyber police. Stay on video, do not tell your family, and transfer a verification deposit now to avoid arrest.”",
            "explanation": "Impersonation, isolation, urgency, and payment demands appear together. The example is illustrative and does not establish that any real caller committed a crime.",
        },
        "prevention": [
            "End unexpected calls that use threats or demand immediate action; do not stay on a caller's video call.",
            "Never transfer money, share an OTP or password, or install remote-control software because a caller requests it.",
            "Verify claims using an official public contact channel that you locate independently.",
            "Talk to a trusted person before taking action and preserve messages, numbers, and payment details.",
        ],
        "safety_guidelines": [
            "If you transferred money or shared account access, contact your bank promptly through an official channel.",
            "Report the incident to your local police or cybercrime reporting service; procedures vary by jurisdiction.",
            "Do not confront or continue engaging with the caller. Preserve evidence and seek trusted help.",
        ],
        "quiz": [
            {
                "id": "arrest-q1",
                "prompt": "A caller claims to be an officer and says you must pay immediately to avoid arrest. What should you do?",
                "options": [
                    "Transfer a small amount first to prove cooperation.",
                    "Stay on the call so you do not miss instructions.",
                    "End the call and independently verify the claim through an official channel.",
                ],
                "correct_index": 2,
                "explanation": "Threats and urgent payments are pressure tactics. End contact and verify independently; do not use caller-provided details.",
            },
            {
                "id": "arrest-q2",
                "prompt": "The caller asks you to share an OTP and install a screen-sharing app for “verification.” What is safest?",
                "options": [
                    "Refuse, end the interaction, and do not install or share anything.",
                    "Share only the OTP, not your password.",
                    "Install the app but keep the caller muted.",
                ],
                "correct_index": 0,
                "explanation": "An OTP can authorize account access, and screen sharing can expose sensitive information. Do not comply with an unsolicited request.",
            },
            {
                "id": "arrest-q3",
                "prompt": "A message says not to tell anyone about an investigation. What is a safer response?",
                "options": [
                    "Keep it secret until the sender calls again.",
                    "Discuss it with someone you trust and verify using contact details you find yourself.",
                    "Reply asking the sender to provide a badge photo.",
                ],
                "correct_index": 1,
                "explanation": "Isolation is a common coercion tactic. A trusted person can help you pause and independently verify the claim.",
            },
        ],
    },
    "malicious-application": {
        "id": "malicious-application",
        "title": "Malicious application awareness",
        "eyebrow": "ANDROID PERMISSIONS & APP SOURCES",
        "summary": "Review what access an app requests and whether that access fits its purpose.",
        "sections": [
            {
                "heading": "Permissions are context, not a verdict",
                "paragraphs": [
                    "Camera, location, contacts, SMS, microphone, and accessibility capabilities can have legitimate uses. A single sensitive permission does not prove that an app is malicious.",
                    "Consider the app's purpose, developer, requested access, Android version, and whether access is requested only when needed. Combinations such as SMS plus contacts or accessibility plus display overlays deserve closer review because together they can expose more information or affect other screens.",
                ],
            },
            {
                "heading": "Install and review apps carefully",
                "paragraphs": [
                    "Prefer official app stores, check the developer and recent reviews, and keep Android and apps updated. Be cautious of messages prompting you to install an APK or enable special access.",
                    "Review permissions in Android settings and revoke access an app does not need. Static permission lists cannot reveal all runtime behavior, and permission-analysis results are not malware determinations.",
                ],
            },
        ],
        "example": {
            "label": "Fictional example based on a common pattern",
            "text": "A simple wallpaper app requests contacts, SMS, background location, and permission to display over other apps.",
            "explanation": "This mismatch is worth investigating with the developer and app-store information. The permission list alone cannot prove malicious intent.",
        },
        "prevention": [
            "Install apps from trusted stores and verify the developer, app identity, and requested purpose.",
            "Grant runtime permissions only when a feature needs them; review or revoke access later in Android settings.",
            "Treat accessibility, notification access, overlays, package installation, and background location as special capabilities requiring careful review.",
            "Keep Android's security updates and built-in app protections enabled; avoid installing APKs sent by unknown contacts.",
        ],
        "safety_guidelines": [
            "If an app behaves unexpectedly, disconnect from sensitive accounts, revoke unneeded permissions, and uninstall it if appropriate.",
            "If you installed an unknown APK or entered credentials, use a trusted device to secure affected accounts and seek reputable support.",
            "Do not label an app malicious from a permission alone; compare the request with its purpose and obtain reliable evidence.",
        ],
        "quiz": [
            {
                "id": "app-q1",
                "prompt": "A flashlight app requests SMS and contacts access. What is the most balanced response?",
                "options": [
                    "The app is definitely malware because it asks for one sensitive permission.",
                    "Grant everything because apps always need broad access.",
                    "Treat the mismatch as a warning sign, deny unnecessary access, and verify the app and developer.",
                ],
                "correct_index": 2,
                "explanation": "A mismatch merits review, but permissions alone do not prove malicious behavior. Deny access that is not needed.",
            },
            {
                "id": "app-q2",
                "prompt": "An app requests accessibility service and display-over-other-apps access. What should you consider?",
                "options": [
                    "These capabilities can interact with other screens, so verify their purpose and whether you intentionally enabled them.",
                    "The app is safe if it has many downloads.",
                    "These capabilities are harmless because Android shows a prompt.",
                ],
                "correct_index": 0,
                "explanation": "Special access can be legitimate but powerful. Review the app's purpose and enablement; a prompt is not a safety guarantee.",
            },
            {
                "id": "app-q3",
                "prompt": "A stranger sends an APK and asks you to disable security checks to install it. What is safest?",
                "options": [
                    "Install it if the file icon looks familiar.",
                    "Ask the sender to promise it is safe, then install it.",
                    "Do not install it; verify the app through a trusted source instead.",
                ],
                "correct_index": 2,
                "explanation": "APK files can contain harmful code. Do not install unsolicited files or disable protections; use a trusted source.",
            },
        ],
    },
}


def get_learning_module(category: str) -> dict[str, object]:
    module = LEARNING_MODULES.get(category)
    if module is None:
        raise InputValidationError("Unknown awareness category.", "category", "invalid_category")
    return module


def public_learning_module(category: str) -> dict[str, object]:
    module = get_learning_module(category)
    public_questions = [
        {
            "id": question["id"],
            "prompt": question["prompt"],
            "options": list(question["options"]),
        }
        for question in module["quiz"]
    ]
    return {
        key: value
        for key, value in module.items()
        if key != "quiz"
    } | {"quiz": public_questions}


def grade_quiz(
    category: str,
    answers_value: object,
    language: str = "en",
) -> dict[str, object]:
    from backend.learning_translations import learning_ui, localized_module

    module = localized_module(category, language)
    questions = module["quiz"]
    if not isinstance(answers_value, dict):
        raise InputValidationError("answers must be an object.", "answers")
    expected_ids = {question["id"] for question in questions}
    if set(answers_value) != expected_ids:
        raise InputValidationError(
            "Submit one answer for every quiz question.",
            "answers",
            "incomplete_answers",
        )

    graded_answers = []
    score = 0
    for question in questions:
        selected = answers_value[question["id"]]
        options = question["options"]
        if isinstance(selected, bool) or not isinstance(selected, int):
            raise InputValidationError(
                "Each answer must be an option number.",
                "answers",
            )
        if selected < 0 or selected >= len(options):
            raise InputValidationError(
                "An answer references an option that does not exist.",
                "answers",
            )
        correct_index = question["correct_index"]
        is_correct = selected == correct_index
        score += int(is_correct)
        graded_answers.append(
            {
                "question_id": question["id"],
                "prompt": question["prompt"],
                "selected_index": selected,
                "correct_index": correct_index,
                "correct_answer": options[correct_index],
                "is_correct": is_correct,
                "explanation": question["explanation"],
            }
        )

    total = len(questions)
    percentage = round(score * 100 / total)
    return {
        "score": score,
        "total": total,
        "percentage": percentage,
        "feedback": learning_ui(language)[
            "excellent_feedback" if percentage >= 80 else "review_feedback"
        ],
        "answers": graded_answers,
    }
