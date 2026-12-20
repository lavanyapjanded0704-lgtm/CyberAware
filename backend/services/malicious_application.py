from __future__ import annotations

from dataclasses import dataclass

from backend.errors import InputValidationError

MAX_APPLICATION_NAME_LENGTH = 80
MAX_PERMISSION_COUNT = 64

READ_CONTACTS = "android.permission.READ_CONTACTS"
ACCESS_FINE_LOCATION = "android.permission.ACCESS_FINE_LOCATION"
ACCESS_COARSE_LOCATION = "android.permission.ACCESS_COARSE_LOCATION"
ACCESS_BACKGROUND_LOCATION = "android.permission.ACCESS_BACKGROUND_LOCATION"
CAMERA = "android.permission.CAMERA"
RECORD_AUDIO = "android.permission.RECORD_AUDIO"
READ_SMS = "android.permission.READ_SMS"
RECEIVE_SMS = "android.permission.RECEIVE_SMS"
SEND_SMS = "android.permission.SEND_SMS"
READ_CALL_LOG = "android.permission.READ_CALL_LOG"
READ_PHONE_STATE = "android.permission.READ_PHONE_STATE"
READ_MEDIA_IMAGES = "android.permission.READ_MEDIA_IMAGES"
READ_MEDIA_VIDEO = "android.permission.READ_MEDIA_VIDEO"
SYSTEM_ALERT_WINDOW = "android.permission.SYSTEM_ALERT_WINDOW"
BIND_ACCESSIBILITY_SERVICE = "android.permission.BIND_ACCESSIBILITY_SERVICE"
BIND_NOTIFICATION_LISTENER_SERVICE = (
    "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE"
)
REQUEST_INSTALL_PACKAGES = "android.permission.REQUEST_INSTALL_PACKAGES"


@dataclass(frozen=True)
class PermissionInfo:
    label: str
    category: str
    points: int
    explanation: str


PERMISSION_CATALOG: dict[str, PermissionInfo] = {
    READ_CONTACTS: PermissionInfo(
        "Read contacts",
        "Personal data",
        5,
        "Can access names and contact details stored on the device.",
    ),
    ACCESS_FINE_LOCATION: PermissionInfo(
        "Precise location",
        "Location",
        7,
        "Can access precise device location while the app has permission.",
    ),
    ACCESS_COARSE_LOCATION: PermissionInfo(
        "Approximate location",
        "Location",
        4,
        "Can access an approximate device location while the app has permission.",
    ),
    ACCESS_BACKGROUND_LOCATION: PermissionInfo(
        "Background location",
        "Location",
        10,
        "Can access location in the background when separately granted.",
    ),
    CAMERA: PermissionInfo(
        "Camera",
        "Sensors",
        5,
        "Can capture images or video while camera access is granted.",
    ),
    RECORD_AUDIO: PermissionInfo(
        "Microphone",
        "Sensors",
        6,
        "Can record audio while microphone access is granted.",
    ),
    READ_SMS: PermissionInfo(
        "Read SMS",
        "Messages and calls",
        8,
        "Can read SMS content, which may include private messages or verification codes.",
    ),
    RECEIVE_SMS: PermissionInfo(
        "Receive SMS",
        "Messages and calls",
        7,
        "Can receive SMS broadcasts; actual access is subject to Android rules and user consent.",
    ),
    SEND_SMS: PermissionInfo(
        "Send SMS",
        "Messages and calls",
        9,
        "Can send SMS messages, which could create charges or contact others.",
    ),
    READ_CALL_LOG: PermissionInfo(
        "Read call log",
        "Messages and calls",
        8,
        "Can access call history and associated phone numbers.",
    ),
    READ_PHONE_STATE: PermissionInfo(
        "Read phone state",
        "Device information",
        4,
        "Can access some phone and network state information.",
    ),
    READ_MEDIA_IMAGES: PermissionInfo(
        "Read photos",
        "Media",
        3,
        "Can access selected or shared images, subject to Android version and access mode.",
    ),
    READ_MEDIA_VIDEO: PermissionInfo(
        "Read videos",
        "Media",
        3,
        "Can access selected or shared videos, subject to Android version and access mode.",
    ),
    SYSTEM_ALERT_WINDOW: PermissionInfo(
        "Display over other apps",
        "Special access",
        8,
        "Can draw overlays over other apps after the user grants special access.",
    ),
    BIND_ACCESSIBILITY_SERVICE: PermissionInfo(
        "Accessibility service declared",
        "Special access",
        9,
        "May declare an accessibility service; inspect its purpose and user-enabled status.",
    ),
    BIND_NOTIFICATION_LISTENER_SERVICE: PermissionInfo(
        "Notification listener declared",
        "Special access",
        8,
        "May declare a notification listener that can access posted notifications when enabled.",
    ),
    REQUEST_INSTALL_PACKAGES: PermissionInfo(
        "Install packages",
        "Special access",
        7,
        "Can request package installation; Android requires additional user approval.",
    ),
}

_SMS_PERMISSIONS = frozenset({READ_SMS, RECEIVE_SMS, SEND_SMS})
_SENSOR_PERMISSIONS = frozenset({CAMERA, RECORD_AUDIO})


def _permission_combination_findings(
    permissions: frozenset[str],
) -> list[dict[str, object]]:
    findings: list[dict[str, object]] = []

    def add_finding(
        code: str,
        title: str,
        required_permissions: set[str],
        points: int,
        explanation: str,
    ) -> None:
        if required_permissions.issubset(permissions):
            findings.append(
                {
                    "code": code,
                    "title": title,
                    "permissions": sorted(required_permissions),
                    "points": points,
                    "explanation": explanation,
                }
            )

    if permissions.intersection(_SMS_PERMISSIONS) and READ_CONTACTS in permissions:
        add_finding(
            "messages_and_contacts",
            "Message access combined with contacts",
            set(permissions.intersection(_SMS_PERMISSIONS) | {READ_CONTACTS}),
            18,
            "Together these capabilities can expose private conversations and the people they involve; check that both are needed for the app's core function.",
        )
    if permissions.intersection(_SMS_PERMISSIONS) and BIND_ACCESSIBILITY_SERVICE in permissions:
        add_finding(
            "messages_and_accessibility",
            "Message access combined with an accessibility service",
            set(permissions.intersection(_SMS_PERMISSIONS) | {BIND_ACCESSIBILITY_SERVICE}),
            22,
            "Messaging access plus an enabled accessibility service can expose sensitive screen or message content. Accessibility services have legitimate assistive uses, so review their declared purpose and enablement.",
        )
    if (
        BIND_ACCESSIBILITY_SERVICE in permissions
        and SYSTEM_ALERT_WINDOW in permissions
    ):
        add_finding(
            "accessibility_and_overlay",
            "Accessibility service combined with screen overlays",
            {BIND_ACCESSIBILITY_SERVICE, SYSTEM_ALERT_WINDOW},
            20,
            "These capabilities can interact with screens in other apps. Verify the app's purpose and whether the user explicitly enabled each special access.",
        )
    if (
        ACCESS_BACKGROUND_LOCATION in permissions
        and permissions.intersection(_SENSOR_PERMISSIONS)
    ):
        add_finding(
            "background_location_and_sensors",
            "Background location combined with camera or microphone",
            {ACCESS_BACKGROUND_LOCATION}
            | set(permissions.intersection(_SENSOR_PERMISSIONS)),
            18,
            "Continuous location combined with sensor access increases privacy exposure; check whether the app needs both outside active use.",
        )
    if REQUEST_INSTALL_PACKAGES in permissions and permissions.intersection(
        {SYSTEM_ALERT_WINDOW, BIND_ACCESSIBILITY_SERVICE}
    ):
        add_finding(
            "package_install_and_special_access",
            "Package installation combined with powerful special access",
            {REQUEST_INSTALL_PACKAGES}
            | set(
                permissions.intersection(
                    {SYSTEM_ALERT_WINDOW, BIND_ACCESSIBILITY_SERVICE}
                )
            ),
            18,
            "Installing packages alongside overlay or accessibility capability deserves careful review because these features can affect other apps or install flows.",
        )
    if (
        BIND_NOTIFICATION_LISTENER_SERVICE in permissions
        and permissions.intersection(_SMS_PERMISSIONS)
    ):
        add_finding(
            "notifications_and_messages",
            "Notification access combined with SMS access",
            {BIND_NOTIFICATION_LISTENER_SERVICE}
            | set(permissions.intersection(_SMS_PERMISSIONS)),
            18,
            "Notifications and SMS can both contain private content or one-time codes; confirm the app's purpose and the user-enabled access.",
        )
    return findings


def malicious_application_result(
    application_name_value: object,
    permissions_value: object,
) -> dict[str, object]:
    if not isinstance(application_name_value, str):
        raise InputValidationError("application_name must be a string.", "application_name")

    application_name = application_name_value.strip()
    if len(application_name) < 2:
        raise InputValidationError(
            "application_name must contain at least 2 non-space characters.",
            "application_name",
            "input_too_short",
        )
    if len(application_name) > MAX_APPLICATION_NAME_LENGTH:
        raise InputValidationError(
            f"application_name must be no longer than {MAX_APPLICATION_NAME_LENGTH} characters.",
            "application_name",
            "input_too_long",
        )

    if not isinstance(permissions_value, list):
        raise InputValidationError("permissions must be a list.", "permissions")
    if len(permissions_value) > MAX_PERMISSION_COUNT:
        raise InputValidationError(
            f"permissions must contain no more than {MAX_PERMISSION_COUNT} entries.",
            "permissions",
            "too_many_permissions",
        )
    if any(not isinstance(permission, str) for permission in permissions_value):
        raise InputValidationError("Each permission must be a string.", "permissions")

    permissions = frozenset(permission.strip() for permission in permissions_value)
    unsupported = sorted(permissions - PERMISSION_CATALOG.keys())
    if unsupported:
        raise InputValidationError(
            "One or more selected permissions are not supported.",
            "permissions",
            "unsupported_permission",
        )

    findings = _permission_combination_findings(permissions)
    individual_points = sum(PERMISSION_CATALOG[item].points for item in permissions)
    combination_points = sum(int(finding["points"]) for finding in findings)
    risk_score = min(100, individual_points + combination_points)
    if risk_score >= 50:
        risk_level = "high"
        title = "Multiple elevated permission-risk indicators"
    elif risk_score >= 25:
        risk_level = "medium"
        title = "Permissions warrant a closer review"
    else:
        risk_level = "low"
        title = "No high-risk permission combination detected"

    permission_assessments = [
        {
            "permission": permission,
            "label": PERMISSION_CATALOG[permission].label,
            "category": PERMISSION_CATALOG[permission].category,
            "points": PERMISSION_CATALOG[permission].points,
            "explanation": PERMISSION_CATALOG[permission].explanation,
        }
        for permission in sorted(permissions)
    ]
    return {
        "application_name": application_name,
        "risk_score": risk_score,
        "risk_level": risk_level,
        "title": title,
        "summary": (
            f"Permission-exposure score: {risk_score}/100. This is a review aid, "
            "not a malware verdict. A single sensitive permission does not prove malicious behaviour."
        ),
        "permissions": sorted(permissions),
        "permission_assessments": permission_assessments,
        "suspicious_combinations": findings,
        "combination_summary": (
            "Review these combinations against the app's expected features."
            if findings
            else "No listed combination pattern was identified; this is not a safety guarantee."
        ),
        "scoring": {
            "individual_permission_points": individual_points,
            "combination_points": combination_points,
            "risk_bands": {"low": "0-24", "medium": "25-49", "high": "50-100"},
        },
        "guidance": (
            "Compare each permission with the app's stated purpose, developer, and expected features. "
            "Android access may require separate user approval and varies by OS version. "
            "A low score does not establish that an app is safe."
        ),
        "limitations": (
            "This score evaluates only the permissions supplied by the user. It does not inspect an installed app, "
            "verify an APK, observe runtime behaviour, or determine intent. Legitimate apps may need sensitive "
            "permissions; review purpose and context before drawing conclusions."
        ),
        "apk_analysis": "not_supported",
    }
