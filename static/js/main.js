"use strict";

const csrfToken = document.querySelector('meta[name="csrf-token"]')?.content || "";
let applicationUi = {};
let qrUiTranslations = {};
let governmentHelpTranslations = {};
let currentPhishingError = null;
let currentPhishingResponse = null;
let renderPhishingResponseForLanguage = null;
let currentQrError = null;
let currentQrResponse = null;
let rerenderQrUiForLanguage = null;
let rerenderArrestUiForLanguage = null;
let currentAppResponse = null;
let currentAppError = null;
let rerenderAppUiForLanguage = null;
const phishingDefaultText = new WeakMap();
const phishingDefaultAttributes = new WeakMap();
const qrDefaultText = new WeakMap();
const qrDefaultAttributes = new WeakMap();
const arrestDefaultText = new WeakMap();
const arrestDefaultAttributes = new WeakMap();
const navigationDefaultText = new WeakMap();
const navigationDefaultAttributes = new WeakMap();
const governmentHelpDefaultText = new WeakMap();
const governmentHelpDefaultAttributes = new WeakMap();
const dashboardDefaultText = new WeakMap();
const dashboardDefaultAttributes = new WeakMap();
const apkDefaultText = new WeakMap();
const apkDefaultAttributes = new WeakMap();

function phishingText(key, fallback, parameters = {}) {
  const translation = applicationUi?.phishing?.[key];
  const template = typeof translation === "string" ? translation : fallback;
  return template.replace(/\{([A-Za-z_][A-Za-z0-9_]*)\}/g, (match, name) =>
    Object.prototype.hasOwnProperty.call(parameters, name)
      ? String(parameters[name])
      : match
  );
}

function applyPhishingUi(appUi, language) {
  applicationUi = appUi && typeof appUi === "object" ? appUi : {};
  const translations = applicationUi.phishing || {};
  const phishingTool = document.querySelector("#phishing-tool");
  if (phishingTool && typeof language === "string") {
    phishingTool.lang = language;
  }

  document.querySelectorAll('[data-i18n^="phishing."]').forEach((element) => {
    if (!phishingDefaultText.has(element)) {
      phishingDefaultText.set(element, element.textContent);
    }
    const key = element.dataset.i18n.slice("phishing.".length);
    const translation = translations[key];
    element.textContent = typeof translation === "string"
      ? translation
      : phishingDefaultText.get(element);
  });

  [
    ["placeholder", "data-i18n-placeholder"],
    ["aria-label", "data-i18n-aria-label"]
  ].forEach(([attribute, selectorAttribute]) => {
    document.querySelectorAll(`[${selectorAttribute}^="phishing."]`).forEach((element) => {
      let defaults = phishingDefaultAttributes.get(element);
      if (!defaults) {
        defaults = new Map();
        phishingDefaultAttributes.set(element, defaults);
      }
      if (!defaults.has(attribute)) {
        defaults.set(attribute, element.getAttribute(attribute) || "");
      }
      const key = element.getAttribute(selectorAttribute).slice("phishing.".length);
      const translation = translations[key];
      element.setAttribute(
        attribute,
        typeof translation === "string" ? translation : defaults.get(attribute)
      );
    });
  });

  const submitButton = phishingTool?.querySelector(".tool-submit");
  if (submitButton?.disabled) {
    const label = submitButton.querySelector(".button-label");
    if (label) {
      label.textContent = phishingText("sending", "Sending...");
    }
  }

  if (currentPhishingResponse && renderPhishingResponseForLanguage) {
    renderPhishingResponseForLanguage(currentPhishingResponse);
  }
  const phishingError = document.querySelector("#phishing-error");
  if (currentPhishingError && phishingError && !phishingError.hidden) {
    showError(
      phishingError,
      phishingText(
        currentPhishingError.key,
        currentPhishingError.fallback,
        currentPhishingError.parameters
      )
    );
  }
}

function setPhishingFormError(element, message, key, parameters = {}) {
  currentPhishingError = key
    ? { key, fallback: message, parameters }
    : null;
  showError(element, key ? phishingText(key, message, parameters) : message);
}

function clearPhishingFormError(element) {
  currentPhishingError = null;
  hideError(element);
}

function qrText(key, fallback, parameters = {}) {
  const translation = qrUiTranslations?.[key];
  const template = typeof translation === "string" ? translation : fallback;
  return template.replace(/\{([A-Za-z_][A-Za-z0-9_]*)\}/g, (match, name) =>
    Object.prototype.hasOwnProperty.call(parameters, name)
      ? String(parameters[name])
      : match
  );
}

function applyQrUi(appUi, language) {
  qrUiTranslations =
    appUi && appUi.qr && typeof appUi.qr === "object" ? appUi.qr : {};
  const qrTool = document.querySelector("#qr-tool");
  if (qrTool && typeof language === "string") {
    qrTool.lang = language;
  }

  document.querySelectorAll('[data-i18n^="qr."]').forEach((element) => {
    if (!qrDefaultText.has(element)) {
      qrDefaultText.set(element, element.textContent);
    }
    const key = element.dataset.i18n.slice("qr.".length);
    const translation = qrUiTranslations[key];
    element.textContent = typeof translation === "string"
      ? translation
      : qrDefaultText.get(element);
  });

  [
    ["aria-label", "data-i18n-aria-label"],
    ["alt", "data-i18n-alt"]
  ].forEach(([attribute, selectorAttribute]) => {
    document.querySelectorAll(`[${selectorAttribute}^="qr."]`).forEach((element) => {
      let defaults = qrDefaultAttributes.get(element);
      if (!defaults) {
        defaults = new Map();
        qrDefaultAttributes.set(element, defaults);
      }
      if (!defaults.has(attribute)) {
        defaults.set(attribute, element.getAttribute(attribute) || "");
      }
      const key = element.getAttribute(selectorAttribute).slice("qr.".length);
      const translation = qrUiTranslations[key];
      element.setAttribute(
        attribute,
        typeof translation === "string" ? translation : defaults.get(attribute)
      );
    });
  });

  const submitButton = qrTool?.querySelector(".tool-submit");
  if (submitButton?.disabled) {
    const label = submitButton.querySelector(".button-label");
    if (label) {
      label.textContent = qrText("sending", "Scanning…");
    }
  }
  if (rerenderQrUiForLanguage) {
    rerenderQrUiForLanguage();
  }
}

function applyNavigationUi(appUi, language) {
  applicationUi = appUi && typeof appUi === "object" ? appUi : applicationUi;
  const translations = applicationUi.navigation || {};
  document.documentElement.lang = typeof language === "string" ? language : "en";

  document.querySelectorAll('[data-i18n^="navigation."]').forEach((element) => {
    if (!navigationDefaultText.has(element)) {
      navigationDefaultText.set(element, element.textContent);
    }
    const key = element.dataset.i18n.slice("navigation.".length);
    element.textContent = typeof translations[key] === "string"
      ? translations[key]
      : navigationDefaultText.get(element);
  });

  document.querySelectorAll(
    '[data-i18n-content^="navigation."], [data-i18n-aria-label^="navigation."]'
  ).forEach((element) => {
    if (!navigationDefaultAttributes.has(element)) {
      navigationDefaultAttributes.set(element, {
        content: element.getAttribute("content"),
        ariaLabel: element.getAttribute("aria-label"),
      });
    }

    ["content", "aria-label"].forEach((attribute) => {
      const datasetKey = attribute === "aria-label" ? "i18nAriaLabel" : "i18nContent";
      const translationKey = element.dataset[datasetKey];
      if (!translationKey || !translationKey.startsWith("navigation.")) {
        return;
      }

      const key = translationKey.slice("navigation.".length);
      const fallback = attribute === "content"
        ? navigationDefaultAttributes.get(element).content
        : navigationDefaultAttributes.get(element).ariaLabel;
      element.setAttribute(
        attribute,
        typeof translations[key] === "string" ? translations[key] : fallback || ""
      );
    });
  });
}

function applyGovernmentHelpUi(appUi, language) {
  applicationUi = appUi && typeof appUi === "object" ? appUi : applicationUi;
  governmentHelpTranslations =
    applicationUi.government_help && typeof applicationUi.government_help === "object"
      ? applicationUi.government_help
      : {};
  document.documentElement.lang = typeof language === "string" ? language : "en";

  document.querySelectorAll('[data-i18n^="government_help."]').forEach((element) => {
    if (!governmentHelpDefaultText.has(element)) {
      governmentHelpDefaultText.set(element, element.textContent);
    }
    const key = element.dataset.i18n.slice("government_help.".length);
    const template = governmentHelpTranslations[key];
    if (typeof template !== "string") {
      element.textContent = governmentHelpDefaultText.get(element);
      return;
    }
    element.textContent = template.replace(
      /\{([A-Za-z_][A-Za-z0-9_]*)\}/g,
      (match, name) => element.dataset[`i18nParam${name[0].toUpperCase()}${name.slice(1)}`] ?? match
    );
  });

  [
    ["aria-label", "data-i18n-aria-label"],
    ["content", "data-i18n-content"]
  ].forEach(([attribute, selectorAttribute]) => {
    document.querySelectorAll(`[${selectorAttribute}^="government_help."]`).forEach((element) => {
      let defaults = governmentHelpDefaultAttributes.get(element);
      if (!defaults) {
        defaults = new Map();
        governmentHelpDefaultAttributes.set(element, defaults);
      }
      if (!defaults.has(attribute)) {
        defaults.set(attribute, element.getAttribute(attribute) || "");
      }
      const key = element.getAttribute(selectorAttribute).slice("government_help.".length);
      const translation = governmentHelpTranslations[key];
      const value = typeof translation === "string"
        ? translation.replace(
          /\{([A-Za-z_][A-Za-z0-9_]*)\}/g,
          (match, name) => element.dataset[`i18nParam${name[0].toUpperCase()}${name.slice(1)}`] ?? match
        )
        : defaults.get(attribute);
      element.setAttribute(attribute, value);
    });
  });
}

function applyDashboardUi(appUi, language) {
  applicationUi = appUi && typeof appUi === "object" ? appUi : applicationUi;
  const translations = applicationUi.dashboard || {};
  dashboardUiTranslations = translations;
  document.documentElement.lang = typeof language === "string" ? language : "en";

  document.querySelectorAll('[data-i18n^="dashboard."]').forEach((element) => {
    if (!dashboardDefaultText.has(element)) {
      dashboardDefaultText.set(element, element.textContent);
    }
    const key = element.dataset.i18n.slice("dashboard.".length);
    element.textContent = typeof translations[key] === "string"
      ? translations[key]
      : dashboardDefaultText.get(element);
  });

  document.querySelectorAll('[data-i18n-aria-label^="dashboard."]').forEach((element) => {
    let defaults = dashboardDefaultAttributes.get(element);
    if (!defaults) {
      defaults = new Map();
      dashboardDefaultAttributes.set(element, defaults);
    }
    if (!defaults.has("aria-label")) {
      defaults.set("aria-label", element.getAttribute("aria-label") || "");
    }
    const key = element.getAttribute("data-i18n-aria-label").slice("dashboard.".length);
    const translation = translations[key];
    element.setAttribute(
      "aria-label",
      typeof translation === "string"
        ? translation
        : defaults.get("aria-label")
    );
  });

  void refreshDashboard();
}

function applyArrestUi(appUi, language) {
  applicationUi = appUi && typeof appUi === "object" ? appUi : applicationUi;
  const translations =
    applicationUi.digital_arrest && typeof applicationUi.digital_arrest === "object"
      ? applicationUi.digital_arrest
      : {};
  const arrestTool = document.querySelector("#arrest-tool");
  if (arrestTool && typeof language === "string") {
    arrestTool.lang = language;
  }

  document.querySelectorAll('[data-i18n^="digital_arrest."]').forEach((element) => {
    if (!arrestDefaultText.has(element)) {
      arrestDefaultText.set(element, element.textContent);
    }
    const key = element.dataset.i18n.slice("digital_arrest.".length);
    element.textContent = typeof translations[key] === "string"
      ? translations[key]
      : arrestDefaultText.get(element);
  });

  document.querySelectorAll('[data-i18n-placeholder^="digital_arrest."]').forEach((element) => {
    let defaults = arrestDefaultAttributes.get(element);
    if (!defaults) {
      defaults = new Map();
      arrestDefaultAttributes.set(element, defaults);
    }
    if (!defaults.has("placeholder")) {
      defaults.set("placeholder", element.getAttribute("placeholder") || "");
    }
    const key = element.getAttribute("data-i18n-placeholder").slice("digital_arrest.".length);
    element.setAttribute(
      "placeholder",
      typeof translations[key] === "string"
        ? translations[key]
        : defaults.get("placeholder")
    );
  });

  if (rerenderArrestUiForLanguage) {
    rerenderArrestUiForLanguage();
  }
}

function apkText(key, fallback, parameters = {}) {
  const translation = applicationUi?.apk?.[key];
  const template = typeof translation === "string" ? translation : fallback;
  return template.replace(/\{([A-Za-z_][A-Za-z0-9_]*)\}/g, (match, name) =>
    Object.prototype.hasOwnProperty.call(parameters, name)
      ? String(parameters[name])
      : match
  );
}

function applyApkUi(appUi, language) {
  applicationUi = appUi && typeof appUi === "object" ? appUi : applicationUi;
  const translations =
    applicationUi.apk && typeof applicationUi.apk === "object"
      ? applicationUi.apk
      : {};
  const apkTool = document.querySelector("#app-tool");
  if (apkTool && typeof language === "string") {
    apkTool.lang = language;
  }

  document.querySelectorAll('[data-i18n^="apk."]').forEach((element) => {
    if (!apkDefaultText.has(element)) {
      apkDefaultText.set(element, element.textContent);
    }
    const key = element.dataset.i18n.slice("apk.".length);
    const translation = translations[key];
    element.textContent = typeof translation === "string"
      ? translation
      : apkDefaultText.get(element);
  });

  document.querySelectorAll('[data-i18n-placeholder^="apk."]').forEach((element) => {
    let defaults = apkDefaultAttributes.get(element);
    if (!defaults) {
      defaults = new Map();
      apkDefaultAttributes.set(element, defaults);
    }
    if (!defaults.has("placeholder")) {
      defaults.set("placeholder", element.getAttribute("placeholder") || "");
    }
    const key = element.getAttribute("data-i18n-placeholder").slice("apk.".length);
    element.setAttribute(
      "placeholder",
      typeof translations[key] === "string"
        ? translations[key]
        : defaults.get("placeholder")
    );
  });

  const submitButton = apkTool?.querySelector(".tool-submit");
  if (submitButton?.disabled) {
    const label = submitButton.querySelector(".button-label");
    if (label) {
      label.textContent = apkText("sending", "Analysing...");
    }
  }
  if (rerenderAppUiForLanguage) {
    rerenderAppUiForLanguage();
  }
  const error = document.querySelector("#app-error");
  if (currentAppError && error && !error.hidden) {
    showError(
      error,
      apkText(
        currentAppError.key,
        currentAppError.fallback,
        currentAppError.parameters
      )
    );
  }
}

function arrestText(key, fallback, parameters = {}) {
  const template =
    typeof applicationUi?.digital_arrest?.[key] === "string"
      ? applicationUi.digital_arrest[key]
      : fallback;
  return template.replace(/\{([A-Za-z_][A-Za-z0-9_]*)\}/g, (match, name) =>
    Object.prototype.hasOwnProperty.call(parameters, name)
      ? String(parameters[name])
      : match
  );
}

function phishingApiErrorMessage(apiError) {
  const fallbackError = {
    key: "api_request_failed",
    fallback: APP_UI_ENGLISH_FALLBACK.api_request_failed,
    parameters: {}
  };
  if (!apiError || typeof apiError !== "object") {
    return fallbackError;
  }
  const code = apiError.code;
  const field = apiError.field;
  let key = null;
  let parameters = {};

  if (code === "missing_input") {
    key = "api_missing_input";
  } else if (code === "url_not_found") {
    key = "api_url_not_found";
  } else if (code === "too_many_urls") {
    key = "api_too_many_urls";
    parameters = { max: 5 };
  } else if (code === "invalid_input") {
    key = field === "url"
      ? "api_invalid_url"
      : field === "message"
        ? "api_invalid_message"
        : field === "qr-image"
          ? "api_invalid_qr"
          : field === "check_external_reputation"
            ? "api_invalid_external"
            : null;
  } else if (code === "model_unavailable" || code === "database_unavailable") {
    key = "api_unavailable";
  } else if (code === "authentication_required") {
    key = "api_authentication";
  } else if (code === "csrf_validation_failed") {
    key = "api_csrf";
  } else if (code === "http_error") {
    key = "api_http";
  } else if (code === "invalid_json") {
    key = "api_invalid_json";
  }

  if (!key) {
    return fallbackError;
  }
  return {
    key,
    fallback: APP_UI_ENGLISH_FALLBACK[key],
    parameters
  };
}

const APP_UI_ENGLISH_FALLBACK = {
  api_missing_input: "Add a URL, a message containing a web link, or a QR image containing a web URL.",
  api_url_not_found: "No web URL was found in the message. This checker analyzes URLs, not message text.",
  api_too_many_urls: "Analyze no more than {max} unique URLs in one check.",
  api_invalid_url: "Enter a full HTTP or HTTPS URL with a hostname and no embedded credentials.",
  api_invalid_message: "Enter message text of no more than 3,000 characters.",
  api_invalid_qr: "The QR image could not be read. Choose a PNG, JPG, or WebP image up to 5 MB containing a QR code.",
  api_invalid_external: "The external-check option is invalid. Refresh the page and try again.",
  api_unavailable: "The phishing analysis service is temporarily unavailable. Please try again later.",
  api_authentication: "Log in to analyze a URL.",
  api_csrf: "Your session expired or the request could not be verified. Refresh the page and try again.",
  api_http: "The server could not process this request. Check the URL and image, then try again.",
  api_invalid_json: "The request could not be read. Refresh the page and try again.",
  api_request_failed: "The request could not be completed. Review the input and try again."
};

function addCsrfHeader(options = {}) {
  const headers = new Headers(options.headers || {});
  if (csrfToken) {
    headers.set("X-CSRF-Token", csrfToken);
  }
  return { ...options, headers };
}

const menuToggle = document.querySelector(".menu-toggle");
const primaryNavigation = document.querySelector("#primary-navigation");
const currentYear = document.querySelector("#current-year");
const arrestMessage = document.querySelector("#arrest-message");
const arrestCount = document.querySelector("#arrest-count");

if (currentYear) {
  currentYear.textContent = String(new Date().getFullYear());
}

if (menuToggle && primaryNavigation) {
  menuToggle.addEventListener("click", () => {
    const isExpanded = menuToggle.getAttribute("aria-expanded") === "true";
    menuToggle.setAttribute("aria-expanded", String(!isExpanded));
    menuToggle.setAttribute("aria-label", isExpanded ? "Open navigation menu" : "Close navigation menu");
    primaryNavigation.classList.toggle("is-open", !isExpanded);
  });

  primaryNavigation.querySelectorAll("a").forEach((link) => {
    link.addEventListener("click", () => {
      menuToggle.setAttribute("aria-expanded", "false");
      menuToggle.setAttribute("aria-label", "Open navigation menu");
      primaryNavigation.classList.remove("is-open");
    });
  });
}

const navigationSections = [
  ["home", document.querySelector("#home")],
  ["detection", document.querySelector("#detection")],
  ["awareness", document.querySelector("#awareness")],
  ["quiz", document.querySelector("#learning-modules")],
  ["history", document.querySelector("#history")]
];
const navigationLinks = Array.from(
  document.querySelectorAll("[data-nav-section]")
);
if ("IntersectionObserver" in window && navigationLinks.length) {
  const sectionObserver = new IntersectionObserver(
    (entries) => {
      const visibleSections = entries.filter((entry) => entry.isIntersecting);
      if (!visibleSections.length) {
        return;
      }
      const visibleTargets = new Set(visibleSections.map((entry) => entry.target));
      const activeSection = [...navigationSections].reverse().find(
        ([, section]) => visibleTargets.has(section)
      );
      if (!activeSection) {
        return;
      }
      navigationLinks.forEach((link) => {
        const isActive = link.dataset.navSection === activeSection[0];
        link.classList.toggle("is-active", isActive);
        if (isActive) {
          link.setAttribute("aria-current", "page");
        } else {
          link.removeAttribute("aria-current");
        }
      });
    },
    { rootMargin: "-20% 0px -65% 0px", threshold: [0, 0.1, 0.25, 0.5] }
  );
  navigationSections.forEach(([, section]) => {
    if (section) {
      sectionObserver.observe(section);
    }
  });
}

if (arrestMessage && arrestCount) {
  const updateCharacterCount = () => {
    arrestCount.textContent = String(arrestMessage.value.length);
  };
  arrestMessage.addEventListener("input", updateCharacterCount);
  updateCharacterCount();
}

function showError(element, message) {
  element.textContent = message;
  element.hidden = false;
}

function hideError(element) {
  element.textContent = "";
  element.hidden = true;
}

function renderList(list, values) {
  list.replaceChildren();
  values.forEach((value) => {
    const item = document.createElement("li");
    item.textContent = value;
    list.append(item);
  });
  list.hidden = values.length === 0;
}

function formatRiskLevel(value) {
  return String(value || "unknown").replaceAll("_", " ");
}

function renderCommonResult(elements, responseData) {
  const result = responseData.result;
  if (!result || typeof result !== "object") {
    throw new Error("The API response did not contain a result object.");
  }

  elements.kicker.textContent = responseData.mode === "model"
    ? "XGBOOST MODEL · BASELINE"
    : responseData.mode === "rules"
      ? "PERMISSION RISK ENGINE · RULE-BASED"
      : responseData.mode === "static_analysis"
        ? "ANDROID APK · STATIC ANALYSIS ONLY"
        : `BACKEND RESPONSE · ${String(responseData.mode || "DEMO").toUpperCase()} ONLY`;
  elements.risk.textContent = result.risk_level === "not_assessed"
    ? "Risk not assessed"
    : `Risk: ${formatRiskLevel(result.risk_level)}`;
  elements.risk.dataset.riskLevel = String(result.risk_level || "unknown");
  elements.title.textContent = String(result.title || "Demo response");
  elements.summary.textContent = String(result.summary || "No analysis was performed.");
}

function bindApiForm({
  form,
  error,
  result,
  buttonText,
  buttonTextKey,
  validate,
  requestOptions,
  render,
  getText,
  setLocalizedError,
  clearLocalizedError,
  localizeApiError
}) {
  const localizedText = (key, fallback, parameters = {}) =>
    typeof getText === "function" ? getText(key, fallback, parameters) : fallback;
  const showFormError = (message, key, parameters = {}) => {
    if (typeof setLocalizedError === "function" && key) {
      setLocalizedError(error, message, key, parameters);
      return;
    }
    if (typeof clearLocalizedError === "function") {
      clearLocalizedError(error);
    }
    showError(error, message);
  };
  const hideFormError = () => {
    if (typeof clearLocalizedError === "function") {
      clearLocalizedError(error);
    } else {
      hideError(error);
    }
  };

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    hideFormError();
    result.hidden = true;

    const validationMessage = validate();
    if (validationMessage) {
      if (typeof validationMessage === "object" && validationMessage.key) {
        showFormError(
          validationMessage.fallback,
          validationMessage.key,
          validationMessage.parameters
        );
      } else {
        showFormError(validationMessage);
      }
      return;
    }

    const options = requestOptions();
    const button = form.querySelector(".tool-submit");
    const label = button.querySelector(".button-label");
    const spinner = button.querySelector(".loading-spinner");
    const controls = Array.from(form.querySelectorAll("input, textarea, button"));
    controls.forEach((control) => {
      control.disabled = true;
    });
    label.textContent = localizedText("sending", "Sending...");
    spinner.hidden = false;

    try {
      let response;
      try {
        response = await fetch(form.action, addCsrfHeader(options));
      } catch (networkError) {
        console.error("CyberAware API request failed.", networkError);
        showFormError(
          typeof getText === "function"
            ? "Unable to reach CyberAware. Check your connection and try again."
            : "Unable to reach the CyberAware server. Check that Flask is running and try again.",
          "api_network"
        );
        return;
      }

      let responseData;
      try {
        responseData = await response.json();
      } catch (parseError) {
        console.error("CyberAware API returned invalid JSON.", parseError);
        showFormError(
          "The server returned an unreadable response. Please try again.",
          "api_unreadable_response"
        );
        return;
      }

      if (!responseData || typeof responseData !== "object" || Array.isArray(responseData)) {
        showFormError(
          "The server returned an unexpected response. Please try again.",
          "api_unexpected_response"
        );
        return;
      }

      if (!response.ok || responseData.ok !== true) {
        const apiError = responseData.error;
        const localizedError = typeof localizeApiError === "function"
          ? localizeApiError(apiError)
          : null;
        if (localizedError) {
          showFormError(
            localizedError.fallback,
            localizedError.key,
            localizedError.parameters
          );
        } else {
          showFormError(
            apiError && typeof apiError.message === "string"
              ? apiError.message
              : "The request could not be completed. Please review the information and try again."
          );
        }
        return;
      }

      try {
        render(responseData);
      } catch (renderError) {
        console.error("CyberAware API response could not be displayed.", renderError);
        showFormError(
          "The server response could not be displayed. Please try again.",
          "api_display_failed"
        );
        return;
      }
      result.hidden = false;
      void refreshDashboard();
    } finally {
      controls.forEach((control) => {
        control.disabled = false;
      });
      label.textContent = localizedText(buttonTextKey, buttonText);
      spinner.hidden = true;
    }
  });

  form.addEventListener("input", () => {
    result.hidden = true;
    hideFormError();
  });
  form.addEventListener("change", () => {
    result.hidden = true;
    hideFormError();
  });
}

const phishingForm = document.querySelector("#phishing-form");
if (phishingForm) {
  const urlInput = document.querySelector("#phishing-url");
  const messageInput = document.querySelector("#phishing-message");
  const qrInput = document.querySelector("#phishing-qr");
  const externalCheck = document.querySelector("#phishing-external");
  const result = document.querySelector("#phishing-result");
  const error = document.querySelector("#phishing-error");
  const analysisList = document.querySelector("#phishing-analyses");
  const reasons = document.querySelector("#phishing-reasons");
  const safetyRecommendations = document.querySelector("#phishing-safety-recommendations");
  const qrDestination = document.querySelector("#phishing-qr-destination");
  const externalStatus = document.querySelector("#phishing-external-status");
  const googleAttribution = document.querySelector("#google-safe-browsing-attribution");

  const validationError = (key, fallback, parameters = {}) => ({
    key,
    fallback,
    parameters
  });
  const riskLabel = (riskLevel) => {
    const normalized = String(riskLevel || "unknown").toLowerCase();
    const knownRisks = ["not_assessed", "low", "medium", "high", "unknown"];
    return knownRisks.includes(normalized)
      ? phishingText(`risk_${normalized}`, formatRiskLevel(normalized))
      : formatRiskLevel(normalized);
  };
  const translatedReason = (reason) => {
    const knownReasons = {
      "The URL uses an IP address instead of a domain name.": "reason_ip_address",
      "The URL does not use HTTPS.": "reason_no_https",
      "The domain contains punycode, which can disguise character lookalikes.": "reason_punycode",
      "The URL uses a shortening service, so the final destination is not visible.": "reason_shortening",
      "The URL uses a non-standard web port.": "reason_nonstandard_port",
      "The URL contains an @ character, which can obscure the actual host.": "reason_at_symbol",
      "The hostname has an unusually large number of subdomains.": "reason_many_subdomains",
      "The URL is unusually long.": "reason_long",
      "The hostname contains several hyphens.": "reason_many_hyphens",
      "The URL contains repeated percent-encoded characters.": "reason_encoded",
      "The rule checks did not find these common suspicious URL patterns.": "reason_no_common_patterns"
    };
    const key = knownReasons[reason];
    if (key) {
      return phishingText(key, reason);
    }
    const tokenPrefix =
      "The URL contains wording often used in credential or payment lures: ";
    if (reason.startsWith(tokenPrefix)) {
      const tokens = reason.slice(tokenPrefix.length).replace(/\.$/, "");
      return phishingText(
        "reason_sensitive_tokens",
        reason,
        { tokens }
      );
    }
    return reason;
  };
  const translatedRecommendation = (recommendation) => {
    const knownRecommendations = {
      "Do not open or visit the URL; analyse the address from this page only.":
        "recommendation_do_not_open",
      "Do not open or visit the URL; analyze the address from this page only.":
        "recommendation_do_not_open",
      "Verify the destination through the organization's official app or website.":
        "recommendation_verify_destination",
      "Treat this URL as suspicious and avoid entering credentials or payment details.":
        "recommendation_avoid_sensitive_data",
      "Pause and independently verify the sender and destination before proceeding.":
        "recommendation_pause_verify",
      "The destination cannot be assessed safely from this URL; do not expand or follow it without independent verification.":
        "recommendation_unknown",
      "A low-risk result is not a guarantee of safety.":
        "recommendation_low_risk"
    };
    const key = knownRecommendations[recommendation];
    return key ? phishingText(key, recommendation) : recommendation;
  };
  const renderPhishingResult = (responseData) => {
    const resultData = responseData.result;
    const prediction = resultData.prediction;
    if (
      typeof prediction !== "string" ||
      !Array.isArray(resultData.analyses)
    ) {
      throw new Error("The phishing API response is missing prediction fields.");
    }
    const reasonValues = Array.isArray(resultData.reasons)
      ? resultData.reasons
      : [];
    const recommendationValues = Array.isArray(resultData.safety_recommendations)
      ? resultData.safety_recommendations
      : [];

    document.querySelector("#phishing-result-kicker").textContent =
      phishingText("demo_badge", "URL-ONLY BASELINE");
    const risk = document.querySelector("#phishing-risk-level");
    risk.textContent = resultData.risk_level === "not_assessed"
      ? phishingText("risk_not_assessed", "Risk not assessed")
      : phishingText(
        "risk_prefix",
        "Risk: {risk}",
        { risk: riskLabel(resultData.risk_level) }
      );
    risk.dataset.riskLevel = String(resultData.risk_level || "unknown");

    const resultTitle = resultData.risk_level === "unknown"
      ? phishingText("result_title_unassessed", "Risk could not be assessed")
      : resultData.risk_basis === "external_reputation_elevated_local_risk"
        ? phishingText(
          "result_title_external",
          "Potential external reputation risk reported"
        )
        : phishingText(
          "result_title_prediction",
          "Model prediction: {prediction}",
          { prediction: prediction === "phishing" ? "Phishing" : "Legitimate" }
        );
    document.querySelector("#phishing-result-title").textContent = resultTitle;
    document.querySelector("#phishing-prediction").textContent =
      prediction === "phishing" ? "Phishing" : "Legitimate";

    const confidence = resultData.confidence;
    document.querySelector("#phishing-probability").textContent =
      confidence && typeof confidence.phishing_probability === "number"
        ? phishingText(
          "probability_calibrated",
          "Calibrated phishing probability: {percent}%",
          { percent: (confidence.phishing_probability * 100).toFixed(1) }
        )
        : phishingText(
          "probability_uncalibrated",
          "Confidence is not displayed because the model probability is not calibrated."
        );
    const riskBasis = resultData.risk_basis === "external_reputation_elevated_local_risk"
      ? phishingText(
        "risk_basis_external",
        "External reputation checks raised the combined risk above the local model and rule-based assessment."
      )
      : resultData.risk_basis === "rules_elevated_model_risk"
        ? phishingText(
          "risk_basis_rules",
          "Rule-based warning signals raised the displayed risk above the model risk band."
        )
        : phishingText(
          "risk_basis_model",
          "Displayed risk combines the model score and rule checks (model band: {risk}).",
          { risk: riskLabel(resultData.model_risk_level) }
        );
    document.querySelector("#phishing-risk-basis").textContent = riskBasis;
    document.querySelector("#phishing-result-summary").textContent =
      phishingText(
        "result_summary",
        "The URL-only model assessed {count} URL(s). The displayed risk uses the higher of model and rule-based risk. Predictions may be wrong and cannot guarantee detection of new threats.",
        { count: resultData.analyses.length }
      );

    renderList(
      analysisList,
      resultData.analyses.map((analysis) =>
        phishingText(
          "analysis_line",
          "URL: {url} — model: {prediction} (model risk: {model_risk}); combined risk: {combined_risk}",
          {
            url: analysis.url,
            prediction: analysis.prediction,
            model_risk: riskLabel(analysis.model_risk_level),
            combined_risk: riskLabel(analysis.risk_level)
          }
        )
      )
    );
    renderList(reasons, reasonValues.map(translatedReason));
    renderList(
      safetyRecommendations,
      recommendationValues.map(translatedRecommendation)
    );

    if (typeof resultData.qr_destination_url === "string" && resultData.qr_destination_url) {
      qrDestination.textContent = phishingText(
        "qr_destination",
        "QR destination decoded (not opened): {url}",
        { url: resultData.qr_destination_url }
      );
      qrDestination.hidden = false;
    } else {
      qrDestination.textContent = "";
      qrDestination.hidden = true;
    }
    document.querySelector("#phishing-disclaimer").textContent =
      phishingText(
        "result_disclaimer",
        String(resultData.disclaimer || "")
      );
    showLearningRecommendation(
      "phishing-learning-recommendation",
      resultData.risk_level
    );

    const external = resultData.external_reputation;
    if (!external || !Array.isArray(external.providers)) {
      throw new Error("The phishing API response is missing external reputation statuses.");
    }
    const scopeKey = external.requested !== true
      ? "external_privacy_not_requested"
      : external.scope === "public_origin_only"
        ? "external_privacy_origin"
        : external.providers.some(
          (provider) => provider.status === "skipped_non_public_host"
        )
          ? "external_privacy_skipped"
          : "external_privacy_not_eligible";
    document.querySelector("#phishing-external-scope").textContent =
      phishingText(
        scopeKey,
        String(external.privacy_notice || "")
      );
    renderList(
      externalStatus,
      external.providers.map((provider) =>
        `${provider.source}: ${phishingText(
          `provider_status_${provider.status}`,
          formatRiskLevel(provider.status)
        )} — ${provider.summary}`
      )
    );
    googleAttribution.hidden = !external.providers.some(
      (provider) =>
        provider.source === "Google Safe Browsing" && provider.status === "flagged"
    );
  };
  renderPhishingResponseForLanguage = renderPhishingResult;

  bindApiForm({
    form: phishingForm,
    error,
    result,
    buttonText: "Analyze safely",
    buttonTextKey: "submit",
    getText: phishingText,
    setLocalizedError: setPhishingFormError,
    clearLocalizedError: clearPhishingFormError,
    localizeApiError: phishingApiErrorMessage,
    validate: () => {
      const url = urlInput.value.trim();
      const message = messageInput.value.trim();
      const image = qrInput.files[0];
      if (!url && !message && !image) {
        return validationError(
          "validation_no_input",
          "Add a URL, a message containing a web link, or a QR image before starting the analysis."
        );
      }
      if (externalCheck.checked && !url) {
        return validationError(
          "validation_external_requires_url",
          "External checks use only the directly entered Website URL field."
        );
      }
      if (url) {
        try {
          const parsedUrl = new URL(url);
          if (parsedUrl.protocol !== "http:" && parsedUrl.protocol !== "https:") {
            return validationError(
              "validation_scheme",
              "Enter a web address that starts with http:// or https://."
            );
          }
        } catch {
          return validationError(
            "validation_full_url",
            "Enter a valid full URL that starts with http:// or https://."
          );
        }
      }
      if (image) {
        const supportedTypes = ["image/png", "image/jpeg", "image/webp"];
        if (!supportedTypes.includes(image.type)) {
          return validationError(
            "validation_image_type",
            "Choose a PNG, JPG, or WebP image file."
          );
        }
        if (image.size > 5 * 1024 * 1024) {
          return validationError(
            "validation_image_size",
            "Choose an image no larger than 5 MB."
          );
        }
      }
      return "";
    },
    requestOptions: () => ({
      method: "POST",
      body: new FormData(phishingForm)
    }),
    render: (responseData) => {
      renderPhishingResult(responseData);
      currentPhishingResponse = responseData;
    }
  });
}

const qrForm = document.querySelector("#qr-form");
if (qrForm) {
  const qrInput = document.querySelector("#qr-image");
  const result = document.querySelector("#qr-result");
  const error = document.querySelector("#qr-error");
  const indicators = document.querySelector("#qr-indicators");
  const recommendations = document.querySelector("#qr-safety-recommendations");
  const cameraPreview = document.querySelector("#qr-camera-preview");
  const cameraStart = document.querySelector("#qr-camera-start");
  const cameraStop = document.querySelector("#qr-camera-stop");
  const cameraStatus = document.querySelector("#qr-camera-status");
  const dropzone = document.querySelector("#qr-dropzone");
  const fileStatus = document.querySelector("#qr-file-status");
  const imagePreview = document.querySelector("#qr-image-preview");
  const imagePreviewImage = document.querySelector("#qr-image-preview-image");
  const selectedFileName = document.querySelector("#qr-selected-file-name");
  const selectedFileSize = document.querySelector("#qr-selected-file-size");
  const clearImageButton = document.querySelector("#qr-clear-image");
  let cameraStream = null;
  let cameraDetector = null;
  let cameraScanTimer = 0;
  let previewObjectUrl = "";
  let cameraStatusMessage = null;

  const qrFileValidationError = (image) => {
    if (!image) {
      return {
        key: "file_required",
        fallback: "Choose a QR image before scanning."
      };
    }
    const extension = image.name.split(".").pop().toLowerCase();
    if (
      !["png", "jpg", "jpeg", "webp"].includes(extension) ||
      (image.type && !["image/png", "image/jpeg", "image/webp"].includes(image.type))
    ) {
      return {
        key: "file_type_error",
        fallback: "Choose a PNG, JPG, JPEG, or WebP QR image."
      };
    }
    if (image.size > 5 * 1024 * 1024) {
      return {
        key: "file_size_error",
        fallback: "Choose a QR image no larger than 5 MB."
      };
    }
    return null;
  };

  const setQrFormError = (element, message, key, parameters = {}) => {
    const localizedKey = qrErrorKeyAliases[key] || key;
    currentQrError = localizedKey
      ? { key: localizedKey, fallback: message, parameters }
      : null;
    showError(
      element,
      localizedKey ? qrText(localizedKey, message, parameters) : message
    );
    if (
      localizedKey &&
      (localizedKey.startsWith("file_") ||
        localizedKey === "no_qr_error" ||
        localizedKey.startsWith("decoded_text_"))
    ) {
      dropzone.classList.add("is-invalid");
    }
  };

  const clearQrFormError = (element) => {
    currentQrError = null;
    hideError(element);
  };

  const setCameraStatus = (key, fallback = "", parameters = {}) => {
    cameraStatusMessage = key ? { key, fallback, parameters } : null;
    cameraStatus.textContent = key ? qrText(key, fallback, parameters) : "";
  };

  const updateImagePreview = () => {
    if (previewObjectUrl) {
      URL.revokeObjectURL(previewObjectUrl);
      previewObjectUrl = "";
    }
    imagePreviewImage.removeAttribute("src");
    imagePreviewImage.hidden = true;
    imagePreview.hidden = true;
    selectedFileName.textContent = "";
    selectedFileSize.textContent = "";
    fileStatus.textContent = "";
    fileStatus.hidden = true;
    fileStatus.removeAttribute("data-state");
    dropzone.classList.remove("is-invalid");

    const image = qrInput.files[0];
    if (!image) {
      return;
    }

    const validationError = qrFileValidationError(image);
    if (validationError) {
      fileStatus.textContent = `${qrText(
        validationError.key,
        validationError.fallback
      )} ${qrText("file_selected", "Selected file: {file}.", { file: image.name })}`;
      fileStatus.dataset.state = "error";
      fileStatus.hidden = false;
      dropzone.classList.add("is-invalid");
      return;
    }

    selectedFileName.textContent = image.name;
    selectedFileSize.textContent = image.size < 1024
      ? `${image.size} B`
      : image.size < 1024 * 1024
        ? `${(image.size / 1024).toFixed(1)} KB`
        : `${(image.size / (1024 * 1024)).toFixed(2)} MB`;
    previewObjectUrl = URL.createObjectURL(image);
    imagePreviewImage.src = previewObjectUrl;
    imagePreviewImage.hidden = false;
    imagePreview.hidden = false;
    fileStatus.textContent = qrText(
      "file_ready",
      "Ready to scan. The preview is shown below; the image is sent only when you scan."
    );
    fileStatus.dataset.state = "ready";
    fileStatus.hidden = false;
  };

  imagePreviewImage.addEventListener("error", () => {
    if (!previewObjectUrl || imagePreviewImage.src !== previewObjectUrl) {
      return;
    }
    imagePreviewImage.hidden = true;
    fileStatus.textContent = qrText(
      "file_preview_error",
      "This file could not be previewed as an image. Choose a valid QR image before scanning."
    );
    fileStatus.dataset.state = "error";
    dropzone.classList.add("is-invalid");
  });

  qrInput.addEventListener("change", updateImagePreview);
  clearImageButton.addEventListener("click", () => {
    qrInput.value = "";
    result.hidden = true;
    clearQrFormError(error);
    updateImagePreview();
    qrInput.focus();
  });

  ["dragenter", "dragover"].forEach((eventName) => {
    dropzone.addEventListener(eventName, (event) => {
      event.preventDefault();
      dropzone.classList.add("is-dragging");
    });
  });
  ["dragleave", "drop"].forEach((eventName) => {
    dropzone.addEventListener(eventName, (event) => {
      event.preventDefault();
      dropzone.classList.remove("is-dragging");
    });
  });
  dropzone.addEventListener("drop", (event) => {
    const droppedFiles = event.dataTransfer?.files;
    if (!droppedFiles || droppedFiles.length === 0) {
      return;
    }
    qrInput.files = droppedFiles;
    qrInput.dispatchEvent(new Event("change", { bubbles: true }));
  });

  const qrIndicatorKeys = new Map([
    ["This QR code contains a Wi-Fi configuration.", "indicator_wifi"],
    ["This QR code contains an email action.", "indicator_email"],
    ["This QR code contains a phone or SMS action.", "indicator_phone_sms"],
    ["This QR code contains contact information.", "indicator_contact"],
    ["This QR code contains a location or map action.", "indicator_location"],
    ["No obvious malicious indicators were found in the decoded text.", "indicator_none"],
    ["The URL uses an IP address instead of a domain name.", "indicator_ip_address"],
    ["The URL does not use HTTPS.", "indicator_no_https"],
    ["The domain contains punycode, which can disguise character lookalikes.", "indicator_punycode"],
    ["The URL uses a shortening service, so the final destination is not visible.", "indicator_shortening"],
    ["The URL uses a non-standard web port.", "indicator_nonstandard_port"],
    ["The URL contains an @ character, which can obscure the actual host.", "indicator_at_symbol"],
    ["The hostname has an unusually large number of subdomains.", "indicator_many_subdomains"],
    ["The URL is unusually long.", "indicator_long_url"],
    ["The hostname contains several hyphens.", "indicator_many_hyphens"],
    ["The URL contains repeated percent-encoded characters.", "indicator_encoded"],
    ["The rule checks did not find these common suspicious URL patterns.", "indicator_no_common_patterns"]
  ]);
  const qrRecommendationKeys = new Map([
    ["Do not open or visit this decoded URL automatically.", "recommendation_do_not_open"],
    ["Verify the organization and destination through a trusted bookmark or official app.", "recommendation_verify_destination"],
    ["Avoid entering passwords, payment details or one-time codes.", "recommendation_avoid_credentials"],
    ["Review the decoded text before performing any action.", "recommendation_review_text"],
    ["Do not share passwords, OTPs or payment information.", "recommendation_do_not_share"],
    ["Connect to a Wi-Fi network or open a contact/location action only after verification.", "recommendation_verify_actions"]
  ]);

  const translateQrIndicator = (indicator) => {
    if (typeof indicator !== "string") {
      return "";
    }
    const key = qrIndicatorKeys.get(indicator);
    if (key) {
      return qrText(key, indicator);
    }
    const sensitiveTextPrefix = "The text contains sensitive or urgency-related wording: ";
    if (indicator.startsWith(sensitiveTextPrefix) && indicator.endsWith(".")) {
      return qrText(
        "indicator_sensitive_text",
        indicator,
        { keywords: indicator.slice(sensitiveTextPrefix.length, -1) }
      );
    }
    const sensitiveUrlPrefix =
      "The URL contains wording often used in credential or payment lures: ";
    if (indicator.startsWith(sensitiveUrlPrefix) && indicator.endsWith(".")) {
      return qrText(
        "indicator_sensitive_tokens",
        indicator,
        { tokens: indicator.slice(sensitiveUrlPrefix.length, -1) }
      );
    }
    const classifierPrefix = "The optional QR-image classifier labeled the image ";
    const classifierSuffix =
      " (uncalibrated); this did not change the URL-based risk rating.";
    if (indicator.startsWith(classifierPrefix) && indicator.endsWith(classifierSuffix)) {
      return qrText(
        "indicator_classifier_prediction",
        indicator,
        {
          prediction: indicator.slice(
            classifierPrefix.length,
            -classifierSuffix.length
          )
        }
      );
    }
    if (
      indicator ===
      "The optional QR-image classifier is unavailable; URL-based analysis completed."
    ) {
      return qrText("indicator_classifier_unavailable", indicator);
    }
    return indicator;
  };

  const translateQrRecommendation = (recommendation) => {
    if (typeof recommendation !== "string") {
      return "";
    }
    const key = qrRecommendationKeys.get(recommendation);
    return key ? qrText(key, recommendation) : recommendation;
  };

  const renderQrResult = (responseData) => {
    const qrResult = responseData.result;
    if (!qrResult || typeof qrResult !== "object") {
      throw new Error("The QR API response did not contain a result.");
    }
    const isWebUrl = qrResult.content_type === "http_url";
    const riskLevel = String(qrResult.risk_level || "unknown").toLowerCase();
    const riskLabels = {
      not_assessed: "risk_not_assessed",
      low: "risk_low",
      medium: "risk_medium",
      high: "risk_high",
      unknown: "risk_unknown"
    };
    const riskLabel = qrText(
      riskLabels[riskLevel] || "risk_unknown",
      formatRiskLevel(riskLevel)
    );
    const riskText = riskLevel === "not_assessed"
      ? qrText("risk_not_assessed", "Risk not assessed")
      : qrText("risk_prefix", "Risk: {risk}", { risk: riskLabel });

    document.querySelector("#qr-result-kicker").textContent = qrText(
      isWebUrl ? "kicker_url" : "kicker_other",
      isWebUrl ? "DECODED WEB URL · SHARED ANALYSIS" : "DECODED QR CONTENT · NOT OPENED"
    );
    const riskElement = document.querySelector("#qr-risk-level");
    riskElement.textContent = riskText;
    riskElement.dataset.riskLevel = riskLevel;
    document.querySelector("#qr-result-title").textContent = qrText(
      isWebUrl ? "title_url" : "title_other",
      isWebUrl
        ? "The QR code contains a web URL"
        : "The QR code contains other content"
    );
    document.querySelector("#qr-decoded-label").textContent = qrText(
      isWebUrl ? "decoded_url_label" : "decoded_content_label",
      isWebUrl ? "Decoded destination URL (not opened)" : "Decoded content (not opened)"
    );
    document.querySelector("#qr-result-summary").textContent = qrText(
      isWebUrl ? "summary_url" : "summary_other",
      isWebUrl
        ? "The decoded web address was checked with the shared phishing URL analyzer. It was not opened or visited."
        : "This QR content was assessed without opening a link or carrying out an action. Review it before taking any action."
    );
    document.querySelector("#qr-decoded-text").textContent =
      typeof qrResult.decoded_text === "string" ? qrResult.decoded_text : "";
    renderList(
      indicators,
      (Array.isArray(qrResult.indicators) ? qrResult.indicators : [])
        .map(translateQrIndicator)
        .filter(Boolean)
    );
    renderList(
      recommendations,
      (Array.isArray(qrResult.safety_recommendations)
        ? qrResult.safety_recommendations
        : [])
        .map(translateQrRecommendation)
        .filter(Boolean)
    );
    document.querySelector("#qr-disclaimer").textContent = qrText(
      isWebUrl ? "disclaimer_url" : "disclaimer_other",
      String(qrResult.disclaimer || "")
    );
    const learningLink = document.querySelector("#qr-learning-recommendation");
    learningLink.textContent = qrText(
      ["high", "critical"].includes(riskLevel)
        ? "learning_link_high_risk"
        : "learning_link",
      ["high", "critical"].includes(riskLevel)
        ? "Recommended next step: review the phishing safety lesson."
        : "Learn practical steps for checking suspicious links."
    );
    learningLink.hidden = false;
  };

  const displayQrResult = (responseData) => {
    renderQrResult(responseData);
    currentQrResponse = responseData;
  };

  const qrServerValidationErrors = new Map([
    ["Upload a PNG, JPG, JPEG, or WebP QR image.", {
      key: "file_required",
      fallback: "Choose a QR image before scanning."
    }],
    ["QR image must be 5 MB or smaller.", {
      key: "file_size_error",
      fallback: "Choose a QR image no larger than 5 MB."
    }],
    ["The uploaded QR image is empty.", {
      key: "file_empty_error",
      fallback: "The selected image is empty. Choose another QR image."
    }],
    ["QR image must be a PNG, JPG, JPEG, or WebP image.", {
      key: "file_type_error",
      fallback: "Choose a PNG, JPG, JPEG, or WebP QR image."
    }],
    ["QR image dimensions are invalid or exceed the safe processing limit.", {
      key: "file_dimensions_error",
      fallback: "The image dimensions exceed the safe processing limit. Choose a smaller image."
    }],
    ["The uploaded QR image is invalid or unreadable.", {
      key: "file_invalid_error",
      fallback: "The image is invalid or unreadable. Choose another QR image."
    }],
    ["No QR code was found in the uploaded image.", {
      key: "no_qr_error",
      fallback: "No QR code was found in this image."
    }],
    ["The QR code does not contain readable text.", {
      key: "decoded_text_empty_error",
      fallback: "The QR code does not contain readable text."
    }],
    ["The decoded QR text is too long to analyze safely.", {
      key: "decoded_text_too_long_error",
      fallback: "The decoded QR text is too long to analyze safely."
    }],
    ["decoded_text must be a string.", {
      key: "decoded_text_invalid_error",
      fallback: "The decoded QR content is invalid."
    }]
  ]);
  const qrErrorKeyAliases = {
    api_network: "error_network",
    api_unreadable_response: "error_unreadable_response",
    api_unexpected_response: "error_unexpected_response",
    api_display_failed: "error_display_failed"
  };
  const qrGetText = (key, fallback, parameters) =>
    qrText(qrErrorKeyAliases[key] || key, fallback, parameters);
  const qrApiErrorMessage = (apiError) => {
    let localizedError = null;
    if (apiError && typeof apiError === "object") {
      if (apiError.code === "missing_input") {
        localizedError = qrServerValidationErrors.get(
          "Upload a PNG, JPG, JPEG, or WebP QR image."
        );
      } else if (apiError.code === "invalid_input") {
        localizedError = qrServerValidationErrors.get(apiError.message);
      } else if (
        apiError.code === "model_unavailable" ||
        apiError.code === "database_unavailable"
      ) {
        localizedError = {
          key: "error_service_unavailable",
          fallback: "QR analysis is temporarily unavailable. Please try again later."
        };
      } else if (apiError.code === "authentication_required") {
        localizedError = {
          key: "error_authentication",
          fallback: "Log in to scan a QR image."
        };
      } else if (apiError.code === "csrf_validation_failed") {
        localizedError = {
          key: "error_csrf",
          fallback: "Your session expired or the request could not be verified. Refresh the page and try again."
        };
      } else if (apiError.code === "http_error") {
        localizedError = {
          key: "error_http",
          fallback: "The server could not process this QR image. Check the file and try again."
        };
      }
    }
    return localizedError || {
      key: "error_request_failed",
      fallback: "The QR scan request could not be completed. Check the image and try again."
    };
  };

  const qrRequestErrorMessage = (requestError) => {
    if (requestError && requestError.apiError) {
      return qrApiErrorMessage(requestError.apiError);
    }
    if (
      requestError &&
      requestError.message ===
        "Unable to reach the CyberAware server. Check that Flask is running and try again."
    ) {
      return {
        key: "error_network",
        fallback: "Unable to reach CyberAware. Check your connection and try again."
      };
    }
    if (
      requestError &&
      requestError.message === "The server returned an unreadable response. Please try again."
    ) {
      return {
        key: "error_unreadable_response",
        fallback: "The server returned an unreadable response. Please try again."
      };
    }
    return qrApiErrorMessage(null);
  };

  const stopCamera = () => {
    window.clearTimeout(cameraScanTimer);
    cameraScanTimer = 0;
    if (cameraStream) {
      cameraStream.getTracks().forEach((track) => track.stop());
      cameraStream = null;
    }
    cameraPreview.srcObject = null;
    cameraPreview.hidden = true;
    cameraStart.hidden = false;
    cameraStop.hidden = true;
  };

  const cameraErrorMessage = (cameraError) => {
    if (cameraError && cameraError.name === "NotAllowedError") {
      return {
        key: "camera_permission_denied",
        fallback: "Camera permission was denied. Allow camera access in your browser settings, or upload a QR image instead."
      };
    }
    if (cameraError && cameraError.name === "NotFoundError") {
      return {
        key: "camera_not_found",
        fallback: "No camera was found on this device. Upload a QR image instead."
      };
    }
    if (cameraError && cameraError.name === "NotReadableError") {
      return {
        key: "camera_busy",
        fallback: "The camera is unavailable or being used by another app. Close other camera apps and try again."
      };
    }
    if (cameraError && cameraError.name === "NotSupportedError") {
      return {
        key: "camera_unsupported",
        fallback: "This browser does not support live QR scanning. Upload a QR image instead."
      };
    }
    return {
      key: "camera_start_error",
      fallback: "The camera could not be started. Check browser permissions and device support, or upload a QR image."
    };
  };

  const analyzeCameraContent = async (decodedText) => {
    clearQrFormError(error);
    result.hidden = true;
    try {
      const responseData = await requestLearningJson("/api/detect/qr/content", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ decoded_text: decodedText })
      });
      displayQrResult(responseData);
      result.hidden = false;
      void refreshDashboard();
    } catch (requestError) {
      const localizedError = qrRequestErrorMessage(requestError);
      setQrFormError(
        error,
        localizedError.fallback,
        localizedError.key,
        localizedError.parameters
      );
    }
  };

  const scanCameraFrame = async () => {
    if (!cameraStream) {
      return;
    }
    try {
      const detectedCodes = await cameraDetector.detect(cameraPreview);
      const decodedText = detectedCodes.find(
        (code) => typeof code.rawValue === "string" && code.rawValue.trim()
      )?.rawValue;
      if (decodedText) {
        stopCamera();
        setCameraStatus(
          "camera_detected",
          "QR code detected. Analyzing its content without opening it…"
        );
        await analyzeCameraContent(decodedText);
        return;
      }
    } catch (detectionError) {
      console.error("CyberAware camera QR decoding failed.", detectionError);
      stopCamera();
      const status = cameraErrorMessage(detectionError);
      setCameraStatus(status.key, status.fallback);
      return;
    }
    cameraScanTimer = window.setTimeout(scanCameraFrame, 250);
  };

  cameraStart.addEventListener("click", async () => {
    clearQrFormError(error);
    setCameraStatus(null);
    if (!window.isSecureContext || !navigator.mediaDevices?.getUserMedia) {
      setCameraStatus(
        "camera_requires_secure",
        "Camera access requires HTTPS or localhost and a browser that supports camera input. Upload an image instead."
      );
      return;
    }
    if (typeof window.BarcodeDetector !== "function") {
      setCameraStatus(
        "camera_no_detector",
        "Live QR scanning is not supported by this browser. Upload a QR image instead."
      );
      return;
    }
    try {
      const supportedFormats = await window.BarcodeDetector.getSupportedFormats();
      if (!supportedFormats.includes("qr_code")) {
        setCameraStatus(
          "camera_no_qr_format",
          "This browser cannot detect QR codes with its camera. Upload an image instead."
        );
        return;
      }
      cameraDetector = new window.BarcodeDetector({ formats: ["qr_code"] });
      cameraStream = await navigator.mediaDevices.getUserMedia({
        video: { facingMode: { ideal: "environment" } },
        audio: false
      });
      cameraPreview.srcObject = cameraStream;
      cameraPreview.hidden = false;
      cameraStart.hidden = true;
      cameraStop.hidden = false;
      await cameraPreview.play();
      setCameraStatus(
        "camera_point",
        "Point the camera at a QR code. It will be analyzed, never opened."
      );
      cameraScanTimer = window.setTimeout(scanCameraFrame, 150);
    } catch (cameraError) {
      if (!cameraError || cameraError.name !== "NotAllowedError") {
        console.error("CyberAware camera could not start or decode.", cameraError);
      }
      stopCamera();
      const status = cameraErrorMessage(cameraError);
      setCameraStatus(status.key, status.fallback);
    }
  });

  cameraStop.addEventListener("click", () => {
    stopCamera();
    setCameraStatus("camera_stopped", "Camera scanner stopped.");
  });

  window.addEventListener("pagehide", () => {
    stopCamera();
    if (previewObjectUrl) {
      URL.revokeObjectURL(previewObjectUrl);
      previewObjectUrl = "";
    }
  });

  rerenderQrUiForLanguage = () => {
    updateImagePreview();
    if (currentQrResponse) {
      renderQrResult(currentQrResponse);
    }
    if (currentQrError && !error.hidden) {
      setQrFormError(
        error,
        currentQrError.fallback,
        currentQrError.key,
        currentQrError.parameters
      );
    }
    if (cameraStatusMessage) {
      setCameraStatus(
        cameraStatusMessage.key,
        cameraStatusMessage.fallback,
        cameraStatusMessage.parameters
      );
    }
  };

  bindApiForm({
    form: qrForm,
    error,
    result,
    buttonText: "Scan QR Code",
    buttonTextKey: "submit",
    getText: qrGetText,
    setLocalizedError: setQrFormError,
    clearLocalizedError: clearQrFormError,
    localizeApiError: qrApiErrorMessage,
    validate: () => qrFileValidationError(qrInput.files[0]),
    requestOptions: () => ({
      method: "POST",
      body: new FormData(qrForm)
    }),
    render: displayQrResult
  });
}

const arrestForm = document.querySelector("#arrest-form");
if (arrestForm) {
  const result = document.querySelector("#arrest-result");
  const error = document.querySelector("#arrest-error");
  const patterns = document.querySelector("#arrest-patterns");
  const guidance = document.querySelector("#arrest-guidance");
  let currentArrestResponse = null;

  const arrestIndicatorLabels = {
    official_impersonation: "indicator_official_impersonation",
    arrest_or_legal_threat: "indicator_arrest_or_legal_threat",
    urgent_payment_demand: "indicator_urgent_payment_demand",
    legal_case_claim: "indicator_legal_case_claim",
    secrecy_or_isolation: "indicator_secrecy_or_isolation",
    credential_or_code_request: "indicator_credential_or_code_request",
    remote_access_request: "indicator_remote_access_request"
  };
  const arrestRecommendationLabels = [
    "recommendation_1",
    "recommendation_2",
    "recommendation_3",
    "recommendation_4",
    "recommendation_5"
  ];
  const renderArrestResponse = (responseData) => {
    const result = responseData.result;
    const riskLevel = String(result.risk_level || "unknown").toLowerCase();
    const riskLabel = arrestText(`risk_${riskLevel}`, formatRiskLevel(riskLevel));
    document.querySelector("#arrest-result-kicker").textContent =
      arrestText("badge", "NLP MODEL · SYNTHETIC BASELINE");
    const riskElement = document.querySelector("#arrest-risk-level");
    riskElement.textContent = arrestText(
      "risk_prefix",
      "Risk: {risk}",
      { risk: riskLabel }
    );
    riskElement.dataset.riskLevel = riskLevel;
    document.querySelector("#arrest-result-title").textContent =
      result.possible_scam === true
        ? arrestText("result_potential", "Potential scam indicators found")
        : String(result.title || "Demo response") === "Potential scam indicators found"
          ? arrestText("result_potential", "Potential scam indicators found")
          : arrestText("result_no_indicators", "No strong scam indicators detected");
    document.querySelector("#arrest-result-summary").textContent =
      arrestText("result_summary", String(result.summary || "No analysis was performed."));
    const predictionLabels = {
      scam_like_pattern: arrestText("scam_like_pattern", "Scam-like language pattern"),
      ordinary_message_pattern: arrestText(
        "ordinary_message_pattern",
        "Ordinary-message pattern"
      )
    };
    document.querySelector("#arrest-result-kicker").textContent =
      arrestText("badge", "NLP MODEL · SYNTHETIC BASELINE");
    document.querySelector("#arrest-prediction").textContent =
      predictionLabels[responseData.result.prediction] ||
      arrestText("unknown_pattern", "Unknown pattern");
    const riskKey = String(responseData.result.rule_risk_level || "unknown").toLowerCase();
    document.querySelector("#arrest-score").textContent = arrestText(
      "score",
      "Raw model score (uncalibrated; not verified confidence): {score}%. Rule-check risk: {risk}.",
      {
        score: (Number(responseData.result.scam_pattern_score) * 100).toFixed(1),
        risk: arrestText(`risk_${riskKey}`, formatRiskLevel(riskKey))
      }
    );
    renderList(
      patterns,
      (responseData.result.indicators || []).map((indicator) =>
        arrestText(
          arrestIndicatorLabels[indicator.category],
          indicator.explanation
        )
      )
    );
    renderList(
      guidance,
      (responseData.result.safety_recommendations || []).map(
        (recommendation, index) =>
          arrestText(
            arrestRecommendationLabels[index] || "",
            recommendation
          )
      )
    );
    document.querySelector("#arrest-limitations").textContent =
      arrestText("limitations", String(responseData.result.limitations || ""));
    showLearningRecommendation(
      "arrest-learning-recommendation",
      responseData.result.risk_level
    );
  };

  rerenderArrestUiForLanguage = () => {
    if (currentArrestResponse) {
      renderArrestResponse(currentArrestResponse);
    }
  };

  bindApiForm({
    form: arrestForm,
    error,
    result,
    buttonText: "Analyse message",
    buttonTextKey: "submit",
    getText: arrestText,
    validate: () => {
      const length = arrestMessage.value.trim().length;
      if (length < 10) {
        return arrestText(
          "validation_too_short",
          "Enter at least 10 characters to screen the message."
        );
      }
      if (length > 5000) {
        return arrestText(
          "validation_too_long",
          "Keep the message under 5,000 characters."
        );
      }
      return "";
    },
    requestOptions: () => ({
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ message: arrestMessage.value })
    }),
    render: (responseData) => {
      currentArrestResponse = responseData;
      renderArrestResponse(responseData);
    }
  });
}

const appForm = document.querySelector("#app-form");
if (appForm) {
  const appName = document.querySelector("#app-name");
  const apkInput = document.querySelector("#app-apk");
  const result = document.querySelector("#app-result");
  const error = document.querySelector("#app-error");
  const permissionsList = document.querySelector("#app-permissions");
  const combinationsList = document.querySelector("#app-combinations");
  const apkMetadataHeading = document.querySelector("#app-apk-metadata-heading");
  const apkMetadataList = document.querySelector("#app-apk-metadata");
  const staticFindingsHeading = document.querySelector("#app-static-findings-heading");
  const staticFindingsList = document.querySelector("#app-static-findings");
  const permissionKeys = {
    "android.permission.READ_CONTACTS": "read_contacts",
    "android.permission.ACCESS_FINE_LOCATION": "precise_location",
    "android.permission.ACCESS_COARSE_LOCATION": "approximate_location",
    "android.permission.ACCESS_BACKGROUND_LOCATION": "background_location",
    "android.permission.CAMERA": "camera",
    "android.permission.RECORD_AUDIO": "microphone",
    "android.permission.READ_SMS": "read_sms",
    "android.permission.RECEIVE_SMS": "receive_sms",
    "android.permission.SEND_SMS": "send_sms",
    "android.permission.READ_CALL_LOG": "call_log",
    "android.permission.READ_PHONE_STATE": "phone_state",
    "android.permission.READ_MEDIA_IMAGES": "photos",
    "android.permission.READ_MEDIA_VIDEO": "videos",
    "android.permission.SYSTEM_ALERT_WINDOW": "overlay",
    "android.permission.BIND_ACCESSIBILITY_SERVICE": "accessibility",
    "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE": "notification_listener",
    "android.permission.REQUEST_INSTALL_PACKAGES": "install_packages"
  };
  const categoryKeys = {
    "Personal data": "personal_data",
    "Location": "location",
    "Sensors": "sensors",
    "Messages and calls": "messages_calls",
    "Device information": "device_info",
    "Media": "media",
    "Special access": "special_access"
  };
  const combinationKeys = {
    messages_and_contacts: "messages_contacts",
    messages_and_accessibility: "messages_accessibility",
    accessibility_and_overlay: "accessibility_overlay",
    background_location_and_sensors: "location_sensors",
    package_install_and_special_access: "package_special_access",
    notifications_and_messages: "notifications_messages"
  };
  const staticFindingKeys = {
    debuggable_build: "debuggable",
    cleartext_traffic: "cleartext",
    unprotected_exported_components: "exported",
    dex_in_assets: "dex_assets",
    backup_allowed: "backup"
  };
  const appValidationError = (key, fallback) => ({ key, fallback });
  const localizeAppApiError = (apiError) => {
    if (!apiError || typeof apiError !== "object") {
      return null;
    }
    if (
      apiError.code === "http_error" &&
      typeof apiError.message === "string" &&
      apiError.message.toLowerCase().includes("larger than")
    ) {
      return { key: "api_file_too_large", fallback: apiError.message };
    }
    let key = {
      missing_input: "api_missing_file",
      invalid_file_type: "api_invalid_file",
      invalid_apk: "api_inspection_failed",
      unsafe_archive_path: "api_inspection_failed",
      archive_limits_exceeded: "api_inspection_failed",
      missing_manifest: "api_inspection_failed",
      file_too_large: "api_file_too_large",
      too_many_permissions: "api_too_many_permissions",
      input_too_short: "api_name_short",
      input_too_long: "api_name_long",
      unsupported_permission: "api_permission_error",
      model_unavailable: "api_model_unavailable",
      database_unavailable: "api_service_unavailable",
      authentication_required: "api_authentication",
      csrf_validation_failed: "api_csrf",
      http_error: "api_service_unavailable"
    }[apiError.code];
    if (!key && apiError.code === "invalid_input") {
      key = apiError.field === "application_name"
        ? "api_name_short"
        : "api_permission_error";
    }
    if (!key && apiError.code === "http_error") {
      key = "api_service_unavailable";
    }
    if (!key && typeof apiError.code === "string") {
      key = "api_request_failed";
    }
    return key ? { key, fallback: String(apiError.message || "") } : null;
  };
  const renderAppResponse = (responseData) => {
    const appResult = responseData.result;
    if (!appResult || typeof appResult !== "object") {
      throw new Error("The API response did not contain a result object.");
    }
    const permissionAssessments = appResult.permission_assessments;
    const combinations = appResult.suspicious_combinations;
    if (!Array.isArray(permissionAssessments) || !Array.isArray(combinations)) {
      throw new Error("The permission API response is missing assessment details.");
    }
    const isApkAnalysis = appResult.assessment_type === "apk_static";
    const riskLevel = String(appResult.risk_level || "unknown").toLowerCase();
    const riskKey = ["low", "medium", "high"].includes(riskLevel)
      ? `risk_${riskLevel}`
      : "risk_unknown";
    const riskLabel = apkText(riskKey, riskLevel.replaceAll("_", " "));
    const titleKey = `${isApkAnalysis ? "title_static" : "title_permission"}_${riskLevel}`;
    const titleFallback = String(appResult.title || "Analysis result");
    const summaryFallback = String(appResult.summary || "No analysis was performed.");
    const score = appResult.risk_score;
    const scoring = appResult.scoring;

    document.querySelector("#app-result-kicker").textContent = apkText(
      isApkAnalysis ? "kicker_static" : "kicker_permissions",
      isApkAnalysis
        ? "ANDROID APK · STATIC ANALYSIS ONLY"
        : "PERMISSION RISK ENGINE · RULE-BASED"
    );
    const riskElement = document.querySelector("#app-risk-level");
    riskElement.textContent = apkText("risk_prefix", "Risk: {risk}", { risk: riskLabel });
    riskElement.dataset.riskLevel = String(appResult.risk_level || "unknown");
    document.querySelector("#app-result-title").textContent =
      apkText(titleKey, titleFallback);
    document.querySelector("#app-result-summary").textContent = apkText(
      isApkAnalysis ? "summary_static" : "summary_permissions",
      summaryFallback,
      { score, risk: riskLabel }
    );
    document.querySelector("#app-score").textContent = apkText(
      isApkAnalysis ? "score_static" : "score_permissions",
      "",
      {
        score,
        individual: scoring.individual_permission_points,
        combinations: scoring.combination_points,
        static: scoring.static_indicator_points
      }
    );

    const permissionLines = permissionAssessments.map((permission) => {
      const key = permissionKeys[permission.permission];
      const label = key
        ? apkText(`permission_${key}`, permission.label)
        : String(permission.label || permission.permission);
      const categoryKey = categoryKeys[permission.category];
      const category = categoryKey
        ? apkText(`category_${categoryKey}`, permission.category)
        : String(permission.category || "");
      const explanation = key
        ? apkText(`explanation_${key}`, permission.explanation)
        : String(permission.explanation || "");
      return `${label} — ${category}; ${explanation}`;
    });
    if (isApkAnalysis) {
      if (!Array.isArray(appResult.unscored_permissions)) {
        throw new Error("The APK response is missing unscored permission details.");
      }
      permissionLines.push(
        ...appResult.unscored_permissions.map((permission) =>
          apkText(
            "unscored_permission",
            "Declared permission not in the local scoring catalog; not scored: {permission}",
            { permission }
          )
        )
      );
    }
    renderList(permissionsList, permissionLines);
    document.querySelector("#app-combination-summary").textContent =
      combinations.length
        ? apkText("combination_summary", appResult.combination_summary)
        : apkText(
            isApkAnalysis ? "no_permission_combinations" : "no_static_combinations",
            appResult.combination_summary
          );
    renderList(
      combinationsList,
      combinations.map((finding) => {
        const key = combinationKeys[finding.code];
        const title = key
          ? apkText(`combination_${key}`, finding.title)
          : String(finding.title || "");
        const explanation = key
          ? apkText(`combination_${key}_explanation`, finding.explanation)
          : String(finding.explanation || "");
        return `${title} (+${finding.points} points) — ${explanation}`;
      })
    );

    apkMetadataHeading.hidden = !isApkAnalysis;
    apkMetadataList.hidden = !isApkAnalysis;
    staticFindingsHeading.hidden = !isApkAnalysis;
    staticFindingsList.hidden = !isApkAnalysis;
    if (isApkAnalysis) {
      const metadata = appResult.apk_metadata;
      const inventory = appResult.archive_inventory;
      if (!metadata || typeof metadata !== "object" || !inventory || typeof inventory !== "object") {
        throw new Error("The APK response is missing static metadata.");
      }
      if (!Array.isArray(appResult.static_findings)) {
        throw new Error("The APK response is missing static indicators.");
      }
      const metadataLines = [
        apkText("package_metadata", "Package: {value}", {
          value: metadata.package_name || apkText("not_available", "not available")
        }),
        apkText("application_label_metadata", "Application label: {value}", {
          value: metadata.application_label || apkText("not_resolved", "not resolved")
        }),
        apkText("version_metadata", "Version: {value}", {
          value: metadata.version_name || metadata.version_code || apkText("not_available", "not available")
        }),
        apkText("target_sdk_metadata", "Target SDK: {value}", {
          value: metadata.target_sdk ?? apkText("not_available", "not available")
        }),
        apkText("sha256_metadata", "SHA-256: {value}", {
          value: appResult.apk_sha256
        }),
        apkText(
          "archive_inventory",
          "Archive inventory: {entries} entries; {dex} DEX file(s); {libraries} native library file(s).",
          {
            entries: inventory.archive_entry_count,
            dex: inventory.dex_file_count,
            libraries: inventory.native_library_count
          }
        )
      ];
      renderList(apkMetadataList, metadataLines);
      renderList(
        staticFindingsList,
        appResult.static_findings.length
          ? appResult.static_findings.map((finding) => {
              const key = staticFindingKeys[finding.code];
              const title = key
                ? apkText(`static_${key}`, finding.title)
                : String(finding.title || "");
              const exportedCount = finding.code === "unprotected_exported_components"
                ? Number(String(finding.explanation).match(/^(\d+)/)?.[1]) || 0
                : 0;
              const explanation = key
                ? apkText(`static_${key}_explanation`, finding.explanation, {
                    count: exportedCount
                  })
                : String(finding.explanation || "");
              return `${title} (+${finding.points} points) — ${explanation}`;
            })
          : [apkText(
              "no_static_findings",
              "No elevated static indicators were identified in the inspected manifest and ZIP structure."
            )]
      );
    } else {
      renderList(apkMetadataList, []);
      renderList(staticFindingsList, []);
    }
    document.querySelector("#app-guidance").textContent = apkText(
      isApkAnalysis ? "guidance_static" : "guidance_permissions",
      String(appResult.guidance || "")
    );
    document.querySelector("#app-limitations").textContent = apkText(
      isApkAnalysis ? "limitations_static" : "limitations_permissions",
      String(appResult.limitations || "")
    );
    showLearningRecommendation(
      "app-learning-recommendation",
      appResult.risk_level
    );
    currentAppResponse = responseData;
  };

  rerenderAppUiForLanguage = () => {
    if (currentAppResponse) {
      renderAppResponse(currentAppResponse);
    }
  };

  bindApiForm({
    form: appForm,
    error,
    result,
    buttonText: "Analyse app",
    buttonTextKey: "submit",
    getText: apkText,
    setLocalizedError: (element, message, key, parameters = {}) => {
      currentAppError = key ? { key, fallback: message, parameters } : null;
      const preserveEnglishApiMessage =
        key && key.startsWith("api_") && document.documentElement.lang === "en";
      showError(
        element,
        key && !preserveEnglishApiMessage
          ? apkText(key, message, parameters)
          : message
      );
    },
    clearLocalizedError: (element) => {
      currentAppError = null;
      hideError(element);
    },
    localizeApiError: localizeAppApiError,
    validate: () => {
      const apk = apkInput.files[0];
      if (apk) {
        if (!apk.name.toLowerCase().endsWith(".apk")) {
          return appValidationError("validation_file_type", "Choose a file with the .apk extension.");
        }
        if (apk.size > 5 * 1024 * 1024) {
          return appValidationError("validation_file_size", "The APK must be no larger than 5 MiB.");
        }
        return "";
      }
      if (appName.value.trim().length < 2) {
        return appValidationError(
          "validation_name_short",
          "Enter an application name with at least 2 characters."
        );
      }
      if (appName.value.trim().length > 80) {
        return appValidationError(
          "validation_name_long",
          "Keep the application name under 80 characters."
        );
      }
      return "";
    },
    requestOptions: () => {
      const apk = apkInput.files[0];
      if (apk) {
        const formData = new FormData();
        formData.append("apk", apk);
        if (appName.value.trim()) {
          formData.append("application_name", appName.value);
        }
        return { method: "POST", body: formData };
      }
      return {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          application_name: appName.value,
          permissions: Array.from(
            appForm.querySelectorAll('input[name="permission"]:checked')
          ).map((permission) => permission.value)
        })
      };
    },
    render: renderAppResponse
  });
}

const learningError = document.querySelector("#learning-error");
const learningModulesContainer = document.querySelector("#learning-module-grid");
const learningProgressSummary = document.querySelector("#learning-progress-summary");
const learningLanguageSelector = document.querySelector("#learning-language");
const governmentHelpStatus = document.querySelector("#government-help-status");
const learningModulesById = new Map();
let learningLearnerId = "";
let learningLanguage = learningLanguageSelector?.value || "en";
let languageRequestSequence = 0;
let learningUi = {};
let learningStorageUnavailable = false;

function showLearningRecommendation(elementId, riskLevel) {
  const link = document.getElementById(elementId);
  if (!link) {
    return;
  }
  const elevatedRisk = ["high", "critical"].includes(String(riskLevel).toLowerCase());
  if (elementId === "phishing-learning-recommendation") {
    link.textContent = phishingText(
      elevatedRisk ? "learning_link_high_risk" : "learning_link",
      elevatedRisk
        ? "Recommended next step: review this topic's safety lesson."
        : "Learn practical safety steps for this topic."
    );
  } else {
    link.textContent = apkText(
      elevatedRisk ? "learning_link_high_risk" : "learning_link",
      elevatedRisk
        ? "Recommended next step: review this topic's safety lesson."
        : "Learn practical safety steps for this topic."
    );
  }
  link.hidden = false;
}

function createBrowserLearnerId() {
  if (typeof crypto.randomUUID === "function") {
    return crypto.randomUUID();
  }
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  bytes[6] = (bytes[6] & 0x0f) | 0x40;
  bytes[8] = (bytes[8] & 0x3f) | 0x80;
  const hex = Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

function getBrowserLearnerId() {
  const validUuid = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
  try {
    const storedId = localStorage.getItem("cyberaware-learner-id");
    if (storedId && validUuid.test(storedId)) {
      return storedId;
    }
    const learnerId = createBrowserLearnerId();
    localStorage.setItem("cyberaware-learner-id", learnerId);
    return learnerId;
  } catch (storageError) {
    console.warn("CyberAware browser storage is unavailable; progress will not persist across reloads.", storageError);
    learningStorageUnavailable = true;
    return createBrowserLearnerId();
  }
}

function setLearningError(message) {
  if (!learningError) {
    return;
  }
  learningError.textContent = message;
  learningError.hidden = !message;
}

async function requestLearningJson(url, options) {
  let response;
  try {
    response = await fetch(url, addCsrfHeader(options));
  } catch (networkError) {
    console.error("CyberAware learning request failed.", networkError);
    throw new Error("Unable to reach the CyberAware server. Check that Flask is running and try again.");
  }

  let responseData;
  try {
    responseData = await response.json();
  } catch (parseError) {
    console.error("CyberAware learning API returned invalid JSON.", parseError);
    throw new Error("The server returned an unreadable response. Please try again.");
  }
  if (!response.ok || !responseData || responseData.ok !== true) {
    const requestError = new Error(
      responseData && responseData.error && typeof responseData.error.message === "string"
        ? responseData.error.message
        : "The learning request could not be completed. Please try again."
    );
    if (responseData && responseData.error && typeof responseData.error === "object") {
      requestError.apiError = responseData.error;
    }
    throw requestError;
  }
  return responseData;
}

function updateLearningProgressSummary() {
  if (!learningProgressSummary) {
    return;
  }
  const modules = Array.from(learningModulesById.values());
  const viewedCount = modules.filter((module) => module.progress.article_viewed).length;
  const attemptCount = modules.reduce(
    (total, module) => total + Number(module.progress.quiz_attempts || 0),
    0
  );
  const bestScores = modules
    .map((module) => module.progress.best_percentage)
    .filter((score) => Number.isInteger(score));
  const attemptLabel = learningUi[attemptCount === 1 ? "quiz_attempt" : "quiz_attempts"] || "";
  const summaryTemplate = learningUi.progress_summary || "{viewed} of {total} lessons completed · {attempts}";
  const summary = summaryTemplate
    .replace("{viewed}", String(viewedCount))
    .replace("{total}", String(modules.length))
    .replace("{attempts}", `${attemptCount} ${attemptLabel}`);
  const bestScore = bestScores.length
    ? ` · ${learningUi.best || "best"} ${Math.max(...bestScores)}%`
    : "";
  const storageNotice = learningStorageUnavailable
    ? learningUi.storage_unavailable || ""
    : "";
  learningProgressSummary.textContent = `${summary}${bestScore}.${storageNotice}`;
}

function updateLearningCardProgress(module) {
  const card = document.querySelector(`[data-awareness-card="${module.id}"]`);
  if (!card) {
    return;
  }
  const status = card.querySelector(".learning-status");
  const progress = module.progress;
  const attempts = Number(progress.quiz_attempts || 0);
  const statusParts = [
    progress.article_viewed
      ? learningUi.lesson_complete || "Lesson complete"
      : learningUi.lesson_incomplete || "Lesson not completed",
    `${attempts} ${learningUi[attempts === 1 ? "quiz_attempt" : "quiz_attempts"] || "quiz attempts"}`
  ];
  if (Number.isInteger(progress.best_percentage)) {
    statusParts.push(`${learningUi.best || "best"} ${progress.best_percentage}%`);
  }
  status.textContent = statusParts.join(" · ");
  status.classList.toggle("is-complete", Boolean(progress.article_viewed));
}

function createLearningList(items) {
  const list = document.createElement("ul");
  list.className = "lesson-list";
  items.forEach((value) => {
    const item = document.createElement("li");
    item.textContent = value;
    list.append(item);
  });
  return list;
}

function renderQuizFeedback(resultContainer, result) {
  resultContainer.replaceChildren();
  const score = document.createElement("p");
  score.className = "quiz-score";
  score.textContent = `${learningUi.your_score || "Your score"}: ${result.score} / ${result.total} (${result.percentage}%)`;
  resultContainer.append(score);

  const feedback = document.createElement("p");
  feedback.className = "quiz-feedback";
  feedback.textContent = result.feedback;
  resultContainer.append(feedback);

  const explanations = document.createElement("ul");
  explanations.className = "quiz-explanations";
  result.answers.forEach((answer) => {
    const item = document.createElement("li");
    const outcome = document.createElement("strong");
    outcome.className = answer.is_correct ? "quiz-correct" : "quiz-incorrect";
    outcome.textContent = answer.is_correct
      ? `${learningUi.correct || "Correct."} `
      : `${learningUi.review || "Review."} `;
    const explanation = document.createElement("span");
    explanation.textContent =
      `${learningUi.answer || "Answer:"} ${answer.correct_answer} — ${answer.explanation}`;
    item.append(outcome, explanation);
    explanations.append(item);
  });
  resultContainer.append(explanations);
}

function renderLearningModule(module) {
  const ui = learningUi;
  const card = document.createElement("article");
  card.className = "learning-card";
  card.id = `awareness-card-${module.id}`;
  card.dataset.awarenessCard = module.id;

  const topline = document.createElement("div");
  topline.className = "learning-card-topline";
  const eyebrow = document.createElement("span");
  eyebrow.className = "learning-eyebrow";
  eyebrow.textContent = module.eyebrow;
  const status = document.createElement("span");
  status.className = "learning-status";
  topline.append(eyebrow, status);

  const title = document.createElement("h3");
  title.textContent = module.title;
  const summary = document.createElement("p");
  summary.className = "learning-card-summary";
  summary.textContent = module.summary;

  const toggleButton = document.createElement("button");
  toggleButton.className = "button button-secondary lesson-toggle";
  toggleButton.type = "button";
  toggleButton.setAttribute("aria-expanded", "false");
  toggleButton.textContent = ui.read_lesson || "Read lesson and take quiz";

  const lesson = document.createElement("div");
  lesson.className = "lesson-content";
  lesson.id = `lesson-panel-${module.id}`;
  lesson.hidden = true;
  toggleButton.setAttribute("aria-controls", lesson.id);
  toggleButton.addEventListener("click", () => {
    const opening = lesson.hidden;
    lesson.hidden = !opening;
    toggleButton.setAttribute("aria-expanded", String(opening));
    toggleButton.textContent = opening
      ? ui.close_lesson || "Close lesson"
      : ui.read_lesson || "Read lesson and take quiz";
  });

  module.sections.forEach((section) => {
    const sectionElement = document.createElement("section");
    sectionElement.className = "lesson-section";
    const heading = document.createElement("h4");
    heading.textContent = section.heading;
    sectionElement.append(heading);
    section.paragraphs.forEach((paragraph) => {
      const text = document.createElement("p");
      text.textContent = paragraph;
      sectionElement.append(text);
    });
    lesson.append(sectionElement);
  });

  const example = document.createElement("aside");
  example.className = "lesson-example";
  const exampleLabel = document.createElement("p");
  exampleLabel.className = "example-label";
  exampleLabel.textContent = module.example.label;
  const exampleText = document.createElement("p");
  exampleText.textContent = module.example.text;
  const exampleExplanation = document.createElement("p");
  exampleExplanation.textContent = module.example.explanation;
  example.append(exampleLabel, exampleText, exampleExplanation);
  lesson.append(example);

  const preventionHeading = document.createElement("p");
  preventionHeading.className = "lesson-list-heading";
  preventionHeading.textContent = ui.prevention || "Prevention techniques";
  lesson.append(preventionHeading, createLearningList(module.prevention));

  const safetyHeading = document.createElement("p");
  safetyHeading.className = "lesson-list-heading";
  safetyHeading.textContent = ui.safety_guidelines || "Safety guidelines";
  lesson.append(safetyHeading, createLearningList(module.safety_guidelines));

  const markReadButton = document.createElement("button");
  markReadButton.type = "button";
  markReadButton.className = "mark-read-button";
  markReadButton.textContent = module.progress.article_viewed
    ? ui.lesson_marked || "Lesson marked as read"
    : ui.mark_lesson || "Mark lesson as read";
  markReadButton.disabled = Boolean(module.progress.article_viewed);
  markReadButton.addEventListener("click", async () => {
    markReadButton.disabled = true;
    markReadButton.textContent = ui.saving_progress || "Saving progress…";
    try {
      const responseData = await requestLearningJson(
        `/api/awareness/${encodeURIComponent(module.id)}/viewed`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ learner_id: learningLearnerId })
        }
      );
      module.progress = { ...module.progress, ...responseData.progress };
      markReadButton.textContent = ui.lesson_marked || "Lesson marked as read";
      updateLearningCardProgress(module);
      updateLearningProgressSummary();
      setLearningError("");
      void refreshDashboard();
    } catch (error) {
      markReadButton.disabled = false;
      markReadButton.textContent = ui.mark_lesson || "Mark lesson as read";
      setLearningError(error.message);
    }
  });
  lesson.append(markReadButton);

  const quizBlock = document.createElement("section");
  quizBlock.className = "quiz-block";
  const quizHeading = document.createElement("h4");
  quizHeading.className = "quiz-heading";
  quizHeading.textContent = ui.knowledge_check || "Knowledge check";
  quizBlock.append(quizHeading);

  const quizForm = document.createElement("form");
  quizForm.noValidate = true;
  const quizProgress = document.createElement("p");
  quizProgress.className = "quiz-progress";
  quizProgress.setAttribute("aria-live", "polite");
  quizForm.append(quizProgress);
  const quizResult = document.createElement("div");
  quizResult.className = "quiz-result";
  quizResult.setAttribute("aria-live", "polite");
  quizResult.hidden = true;

  module.quiz.forEach((question, questionIndex) => {
    const fieldset = document.createElement("fieldset");
    fieldset.className = "quiz-question";
    const legend = document.createElement("legend");
    legend.textContent = `${questionIndex + 1}. ${question.prompt}`;
    fieldset.append(legend);

    question.options.forEach((option, optionIndex) => {
      const label = document.createElement("label");
      label.className = "quiz-option";
      const input = document.createElement("input");
      input.type = "radio";
      input.name = question.id;
      input.value = String(optionIndex);
      input.required = true;
      const text = document.createElement("span");
      text.textContent = option;
      label.append(input, text);
      fieldset.append(label);
    });
    quizForm.append(fieldset);
  });

  const submitQuizButton = document.createElement("button");
  submitQuizButton.className = "quiz-submit";
  submitQuizButton.type = "submit";
  submitQuizButton.textContent = ui.submit_answers || "Submit answers";
  quizForm.append(submitQuizButton);

  const updateQuizProgress = () => {
    const answered = module.quiz.filter((question) =>
      quizForm.querySelector(`input[name="${question.id}"]:checked`)
    ).length;
    quizProgress.textContent = (ui.questions_answered || "{answered} of {total} questions answered")
      .replace("{answered}", String(answered))
      .replace("{total}", String(module.quiz.length));
  };
  quizForm.addEventListener("change", updateQuizProgress);
  updateQuizProgress();

  quizForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    const answers = {};
    for (const question of module.quiz) {
      const selected = quizForm.querySelector(`input[name="${question.id}"]:checked`);
      if (!selected) {
        setLearningError(ui.answer_every_question || "Answer every quiz question before submitting.");
        return;
      }
      answers[question.id] = Number(selected.value);
    }
    submitQuizButton.disabled = true;
    submitQuizButton.textContent = ui.scoring || "Scoring…";
    try {
      const responseData = await requestLearningJson(
        `/api/awareness/${encodeURIComponent(module.id)}/quiz`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            learner_id: learningLearnerId,
            language: learningLanguage,
            answers
          })
        }
      );
      renderQuizFeedback(quizResult, responseData.result);
      quizResult.hidden = false;
      retakeButton.hidden = false;
      module.progress = { ...module.progress, ...responseData.progress };
      updateLearningCardProgress(module);
      updateLearningProgressSummary();
      setLearningError("");
      void refreshDashboard();
    } catch (error) {
      setLearningError(error.message);
    } finally {
      submitQuizButton.disabled = false;
      submitQuizButton.textContent = ui.submit_answers || "Submit answers";
    }
  });
  quizBlock.append(quizForm, quizResult);

  const retakeButton = document.createElement("button");
  retakeButton.className = "quiz-retake";
  retakeButton.type = "button";
  retakeButton.textContent = ui.try_again || "Try the quiz again";
  retakeButton.hidden = true;
  retakeButton.addEventListener("click", () => {
    quizForm.reset();
    updateQuizProgress();
    quizResult.hidden = true;
    quizResult.replaceChildren();
    retakeButton.hidden = true;
    setLearningError("");
  });
  quizBlock.append(retakeButton);
  lesson.append(quizBlock);
  card.append(topline, title, summary, toggleButton, lesson);
  updateLearningCardProgress(module);
  return card;
}

function renderLearningModules(modules, ui, language, appUi) {
  if (!Array.isArray(modules) || modules.length === 0) {
    throw new Error("The server did not return any awareness modules.");
  }
  if (!ui || typeof ui !== "object" || typeof language !== "string") {
    throw new Error("The server did not return language-specific learning labels.");
  }
  learningUi = ui;
  learningLanguage = language;
  if (learningLanguageSelector) {
    learningLanguageSelector.value = language;
  }
  applyPhishingUi(appUi, language);
  applyQrUi(appUi, language);
  applyArrestUi(appUi, language);
  applyApkUi(appUi, language);
  applyNavigationUi(appUi, language);
  applyDashboardUi(appUi, language);
  learningModulesContainer.lang = language;
  learningModulesContainer.replaceChildren();
  learningModulesById.clear();
  modules.forEach((module) => {
    if (!module || typeof module.id !== "string" || !module.progress) {
      throw new Error("The server returned an invalid awareness module.");
    }
    learningModulesById.set(module.id, module);
    learningModulesContainer.append(renderLearningModule(module));
  });
  updateLearningProgressSummary();
}

async function loadLearningModules(language) {
  return requestLearningJson(
    `/api/awareness?learner_id=${encodeURIComponent(learningLearnerId)}&language=${encodeURIComponent(language)}`,
    { headers: { Accept: "application/json" } }
  );
}

function setGovernmentHelpStatus(key) {
  if (!governmentHelpStatus) {
    return;
  }
  const fallbacks = {
    loading: "Loading translations…",
    load_error: "Government Help translations could not be loaded. Please try again.",
    invalid_language: "Choose one of the supported languages."
  };
  const message = key
    ? governmentHelpTranslations[key] || fallbacks[key] || fallbacks.load_error
    : "";
  governmentHelpStatus.textContent = message;
  governmentHelpStatus.hidden = !message;
  if (key) {
    governmentHelpStatus.setAttribute("role", key === "loading" ? "status" : "alert");
  }
}

async function loadGovernmentHelpUi(language) {
  const responseData = await requestLearningJson(
    `/api/awareness?language=${encodeURIComponent(language)}`,
    { headers: { Accept: "application/json" } }
  );
  if (
    responseData.language !== language ||
    !responseData.app_ui ||
    !responseData.app_ui.government_help ||
    typeof responseData.app_ui.government_help !== "object"
  ) {
    const responseError = new Error("The Government Help translation response is invalid.");
    responseError.apiError = { code: "invalid_language" };
    throw responseError;
  }
  return responseData;
}

async function initializeGovernmentHelp() {
  if (!governmentHelpStatus || !learningLanguageSelector) {
    return;
  }
  const requestId = ++languageRequestSequence;
  const requestedLanguage = learningLanguage;
  setGovernmentHelpStatus("loading");
  try {
    const responseData = await loadGovernmentHelpUi(requestedLanguage);
    if (requestId !== languageRequestSequence) {
      return;
    }
    applyGovernmentHelpUi(responseData.app_ui, responseData.language);
    learningLanguage = responseData.language;
    setGovernmentHelpStatus("");
  } catch (error) {
    if (requestId !== languageRequestSequence) {
      return;
    }
    setGovernmentHelpStatus(
      error.apiError?.code === "invalid_language" ? "invalid_language" : "load_error"
    );
  }
}

async function initializeLearningHub() {
  if (!learningModulesContainer || !learningProgressSummary || !learningError) {
    return;
  }
  const requestId = ++languageRequestSequence;
  const requestedLanguage = learningLanguage;
  learningLearnerId = getBrowserLearnerId();
  try {
    const responseData = await loadLearningModules(requestedLanguage);
    if (requestId !== languageRequestSequence) {
      return;
    }
    renderLearningModules(
      responseData.modules,
      responseData.ui,
      responseData.language,
      responseData.app_ui
    );
  } catch (error) {
    if (requestId !== languageRequestSequence) {
      return;
    }
    learningProgressSummary.textContent =
      learningUi.progress_unavailable || "Learning progress is unavailable right now.";
    setLearningError(error.message);
  }
}

if (learningLanguageSelector) {
  learningLanguageSelector.addEventListener("change", async () => {
    const requestedLanguage = learningLanguageSelector.value;
    const previousLanguage = learningLanguage;
    const requestId = ++languageRequestSequence;
    const isGovernmentHelpPage = Boolean(governmentHelpStatus);
    learningLanguageSelector.disabled = true;
    if (isGovernmentHelpPage) {
      setGovernmentHelpStatus("loading");
    }
    try {
      const modulesData = isGovernmentHelpPage
        ? await loadGovernmentHelpUi(requestedLanguage)
        : await loadLearningModules(requestedLanguage);
      if (requestId !== languageRequestSequence) {
        return;
      }
      if (learningLanguageSelector.dataset.persistLanguage === "true") {
        await requestLearningJson("/api/awareness/language", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ language: requestedLanguage })
        });
      }
      if (requestId !== languageRequestSequence) {
        return;
      }
      if (isGovernmentHelpPage) {
        applyGovernmentHelpUi(modulesData.app_ui, modulesData.language);
        learningLanguage = modulesData.language;
        setGovernmentHelpStatus("");
      } else {
        renderLearningModules(
          modulesData.modules,
          modulesData.ui,
          modulesData.language,
          modulesData.app_ui
        );
        setLearningError("");
      }
    } catch (error) {
      if (requestId !== languageRequestSequence) {
        return;
      }
      learningLanguageSelector.value = previousLanguage;
      if (isGovernmentHelpPage) {
        setGovernmentHelpStatus(
          error.apiError?.code === "invalid_language" ? "invalid_language" : "load_error"
        );
      } else {
        setLearningError(error.message);
      }
    } finally {
      if (requestId === languageRequestSequence) {
        learningLanguageSelector.disabled = false;
      }
    }
  });
}

document.addEventListener("click", (event) => {
  if (!(event.target instanceof Element)) {
    return;
  }
  const recommendation = event.target.closest("[data-learning-category]");
  if (!recommendation) {
    return;
  }
  const category = recommendation.getAttribute("data-learning-category");
  const card = document.querySelector(`[data-awareness-card="${category}"]`);
  if (!card) {
    return;
  }
  const toggleButton = card.querySelector(".lesson-toggle");
  const lesson = card.querySelector(".lesson-content");
  if (lesson.hidden) {
    toggleButton.click();
  }
  card.scrollIntoView({ behavior: "smooth", block: "start" });
});

const dashboardError = document.querySelector("#dashboard-error");
const dashboardCategoryStats = document.querySelector("#dashboard-category-stats");
const dashboardRecentScans = document.querySelector("#dashboard-recent-scans");
const dashboardLearningProgress = document.querySelector("#dashboard-learning-progress");
const dashboardQuizScores = document.querySelector("#dashboard-quiz-scores");
const dashboardReportDialog = document.querySelector("#dashboard-report-dialog");
const dashboardReportContent = document.querySelector("#dashboard-report-content");
const dashboardReportError = document.querySelector("#dashboard-report-error");
const dashboardHistoryDialog = document.querySelector("#dashboard-history-dialog");
const dashboardHistoryList = document.querySelector("#dashboard-history-all-list");
const dashboardHistoryError = document.querySelector("#dashboard-history-error");
const dashboardHistoryMore = document.querySelector("#dashboard-history-more");
const dashboardHistoryViewAll = document.querySelector("#dashboard-history-view-all");
let dashboardHistoryNextOffset = 0;
let dashboardUiTranslations = {};
const dashboardRiskLabels = {
  safe: "dashboard-risk-safe",
  suspicious: "dashboard-risk-suspicious",
  high_risk: "dashboard-risk-high-risk",
  unclassified: "dashboard-risk-unclassified"
};

function dashboardText(key, fallback, parameters = {}) {
  const translation = dashboardUiTranslations[key];
  const template = typeof translation === "string" ? translation : fallback;
  return template.replace(/\{([A-Za-z_][A-Za-z0-9_]*)\}/g, (match, name) =>
    Object.prototype.hasOwnProperty.call(parameters, name)
      ? String(parameters[name])
      : match
  );
}

function dashboardRiskLabel(riskGroup) {
  if (riskGroup === "safe") {
    return dashboardUiTranslations.low_risk || "Low risk";
  }
  if (riskGroup === "suspicious") {
    return dashboardUiTranslations.needs_review || "Suspicious";
  }
  if (riskGroup === "high_risk") {
    return dashboardUiTranslations.high_risk || "High risk";
  }
  return dashboardUiTranslations.unclassified || "Unclassified";
}

function dashboardRiskValueLabel(value) {
  const normalized = String(value || "unknown").toLowerCase();
  const key = {
    safe: "low_risk",
    suspicious: "needs_review",
    high_risk: "risk_high",
    unclassified: "risk_unknown"
  }[normalized] || `risk_${normalized}`;
  return dashboardText(key, formatRiskLevel(normalized));
}

function dashboardCategoryLabel(categoryId) {
  const keys = {
    phishing: "phishing_category",
    digital_arrest: "digital_arrest",
    malicious_application: "malicious_application"
  };
  return dashboardUiTranslations[keys[categoryId]]
    || dashboardText("other_category", "Other category");
}

function dashboardScanTypeLabel(
  scanType,
  fallback = dashboardText("other_scan", "Other scan")
) {
  return dashboardUiTranslations[scanType === "url" ? "url_scan"
    : scanType === "qr" ? "qr_scan"
    : scanType === "digital_arrest" ? "digital_arrest"
    : scanType === "malicious_application" ? "malicious_application"
    : scanType === "legacy" ? "legacy_scan"
    : ""]
    || fallback;
}

function setDashboardError(message) {
  if (!dashboardError) {
    return;
  }
  dashboardError.textContent = message;
  dashboardError.hidden = !message;
}

function makeDashboardEmptyState(container, message) {
  const empty = document.createElement("p");
  empty.className = "dashboard-empty-state";
  empty.textContent = message;
  container.replaceChildren(empty);
}

function formatDashboardDate(value) {
  const date = new Date(value);
  return Number.isNaN(date.getTime())
    ? dashboardUiTranslations.date_unavailable || "Date unavailable"
    : date.toLocaleString(document.documentElement.lang || undefined);
}

function renderDashboardCategories(categories) {
  if (!categories.length) {
    makeDashboardEmptyState(
      dashboardCategoryStats,
      dashboardUiTranslations.no_categories || "No detection categories are available."
    );
    return;
  }
  const maximum = Math.max(...categories.map((category) => Number(category.total_scans)), 1);
  dashboardCategoryStats.replaceChildren();
  categories.forEach((category) => {
    const row = document.createElement("div");
    row.className = "dashboard-category-row";
    const label = document.createElement("span");
    label.className = "dashboard-category-label";
    label.textContent = dashboardCategoryLabel(category.id);
    const count = document.createElement("span");
    count.className = "dashboard-category-total";
    count.textContent = String(category.total_scans);
    const meter = document.createElement("div");
    meter.className = "dashboard-meter";
    meter.setAttribute("role", "progressbar");
    meter.setAttribute("aria-label", dashboardText("scan_volume", "Scan volume"));
    meter.setAttribute("aria-valuemin", "0");
    meter.setAttribute("aria-valuemax", String(maximum));
    meter.setAttribute("aria-valuenow", String(category.total_scans));
    const fill = document.createElement("span");
    fill.style.width = `${Number(category.total_scans) / maximum * 100}%`;
    meter.append(fill);
    const breakdown = document.createElement("p");
    breakdown.className = "dashboard-category-breakdown";
    breakdown.textContent =
      `${category.safe_scans} ${dashboardUiTranslations.low_risk || "low risk"} · ` +
      `${category.suspicious_scans} ${dashboardUiTranslations.needs_review || "needs review"} · ` +
      `${category.high_risk_scans} ${dashboardUiTranslations.high_risk || "high risk"}`;
    row.append(label, count, meter, breakdown);
    dashboardCategoryStats.append(row);
  });
}

function renderDashboardScans(scans, container = dashboardRecentScans, append = false) {
  if (!scans.length) {
    if (!append) {
      makeDashboardEmptyState(
        container,
        dashboardUiTranslations.no_scans || "No scans have been recorded yet."
      );
    }
    return;
  }
  if (!append) {
    container.replaceChildren();
  }
  scans.forEach((scan) => {
    const item = document.createElement("article");
    item.className = "dashboard-history-item";
    const main = document.createElement("div");
    main.className = "dashboard-history-main";
    const type = document.createElement("strong");
    type.textContent = dashboardScanTypeLabel(scan.scan_type) ||
      dashboardCategoryLabel(scan.category);
    const date = document.createElement("small");
    date.textContent = formatDashboardDate(scan.created_at);
    main.append(type, date);
    const summary = document.createElement("p");
    summary.className = "dashboard-history-result";
    summary.textContent = scan.result_summary ||
      dashboardUiTranslations.report_unavailable ||
      "Report details are unavailable.";
    const riskClass = dashboardRiskLabels[scan.risk_group] || dashboardRiskLabels.unclassified;
    const badge = document.createElement("span");
    badge.className = `dashboard-risk-badge ${riskClass}`;
    badge.textContent = dashboardRiskLabel(scan.risk_group);
    const actions = document.createElement("div");
    actions.className = "dashboard-history-actions";
    actions.append(badge);
    const reportButton = document.createElement("button");
    reportButton.className = "dashboard-report-button";
    reportButton.type = "button";
    reportButton.dataset.scanReportId = String(scan.id);
    reportButton.disabled = scan.has_report !== true;
    reportButton.textContent = reportButton.disabled
      ? dashboardUiTranslations.unavailable || "Unavailable"
      : dashboardUiTranslations.view_report || "View report";
    actions.append(reportButton);
    item.append(main, summary, actions);
    container.append(item);
  });
}

function renderDashboardUser(user) {
  document.querySelector("#dashboard-user-name").textContent =
    user && typeof user.name === "string"
      ? user.name
      : dashboardUiTranslations.account_unavailable || "Account unavailable";
  document.querySelector("#dashboard-user-email").textContent =
    user && typeof user.email === "string" ? user.email : "";
  document.querySelector("#dashboard-user-since").textContent =
    user && typeof user.created_at === "string"
      ? formatDashboardDate(user.created_at)
      : dashboardUiTranslations.date_unavailable || "Date unavailable";
}

function appendReportSection(parent, headingText, values) {
  if (!Array.isArray(values) || values.length === 0) {
    return;
  }
  const section = document.createElement("section");
  section.className = "dashboard-report-section";
  const heading = document.createElement("h3");
  heading.textContent = headingText;
  const list = document.createElement("ul");
  list.className = "dashboard-report-list";
  values.forEach((value) => {
    const item = document.createElement("li");
    item.textContent = String(value);
    list.append(item);
  });
  section.append(heading, list);
  parent.append(section);
}

function renderIndividualScanReport(scan) {
  const report = scan.report && typeof scan.report === "object" ? scan.report : {};
  const content = document.createElement("div");
  const summary = document.createElement("p");
  summary.className = "dashboard-report-summary";
  summary.textContent = report.summary || scan.result_summary ||
    dashboardText("scan_result_saved", "Scan result saved.");
  const meta = document.createElement("div");
  meta.className = "dashboard-report-meta";
  [
    dashboardScanTypeLabel(scan.scan_type),
    formatDashboardDate(scan.created_at),
    dashboardText("risk_prefix", "Risk: {risk}", {
      risk: dashboardRiskValueLabel(scan.risk_level)
    })
  ].forEach((value) => {
    const item = document.createElement("span");
    item.textContent = value;
    meta.append(item);
  });
  content.append(summary, meta);

  if (typeof report.prediction === "string") {
    const prediction = document.createElement("p");
    prediction.className = "dashboard-report-summary";
    prediction.textContent = dashboardText("result_prefix", "Result: {result}", {
      result: dashboardRiskValueLabel(report.prediction)
    });
    content.append(prediction);
  }
  if (Array.isArray(report.analyses)) {
    appendReportSection(
      content,
      dashboardText("url_assessments", "URL assessments"),
      report.analyses.map((analysis) =>
        `${dashboardScanTypeLabel(
          analysis.source,
          analysis.source || dashboardText("url_scan", "URL scan")
        )}: ` +
        `${analysis.prediction || dashboardText("not_classified", "not classified")} · ` +
        `${dashboardRiskValueLabel(analysis.risk_level)} ${dashboardText("risk_suffix", "risk")}`
      )
    );
  }
  appendReportSection(
    content,
    dashboardText("reasons_indicators", "Reasons and indicators"),
    report.reasons || report.indicators
  );
  appendReportSection(
    content,
    dashboardText("safety_recommendations", "Safety recommendations"),
    report.safety_recommendations
  );
  if (report.qr_image_model && typeof report.qr_image_model.prediction === "string") {
    appendReportSection(
      content,
      dashboardText("optional_qr_classifier", "Optional QR image classifier"),
      [
        `${report.qr_image_model.prediction} (${dashboardText(
          "not_calibrated",
          "not calibrated"
        )})`
      ]
    );
  }
  if (typeof report.disclaimer === "string") {
    appendReportSection(
      content,
      dashboardText("limitations", "Limitations"),
      [report.disclaimer]
    );
  }
  dashboardReportContent.replaceChildren(content);
}

async function openDashboardScanReport(event) {
  if (!(event.target instanceof Element)) {
    return;
  }
  const button = event.target.closest("[data-scan-report-id]");
  if (!button || button.hasAttribute("disabled")) {
    return;
  }
  const scanId = button.getAttribute("data-scan-report-id");
  if (!scanId || !/^\d+$/.test(scanId)) {
    return;
  }
  dashboardReportError.textContent = "";
  dashboardReportError.hidden = true;
  dashboardReportContent.replaceChildren();
  const loading = document.createElement("p");
  loading.className = "dashboard-empty-state";
  loading.textContent = dashboardText("loading_report", "Loading report…");
  dashboardReportContent.append(loading);
  dashboardReportDialog.showModal();
  try {
    const responseData = await requestLearningJson(
      `/api/dashboard/scans/${encodeURIComponent(scanId)}`,
      { headers: { Accept: "application/json" } }
    );
    if (!responseData.scan || typeof responseData.scan !== "object") {
      throw new Error("The scan report response is invalid.");
    }
    renderIndividualScanReport(responseData.scan);
  } catch (error) {
    dashboardReportContent.replaceChildren();
    dashboardReportError.textContent = error.message;
    dashboardReportError.hidden = false;
  }
}

if (dashboardReportDialog) {
  [dashboardRecentScans, dashboardHistoryList].forEach((container) => {
    if (container) {
      container.addEventListener("click", openDashboardScanReport);
    }
  });
  dashboardReportDialog
    .querySelector(".dashboard-report-close")
    .addEventListener("click", () => dashboardReportDialog.close());
}

async function loadDashboardHistory(append = false) {
  if (!dashboardHistoryList || !dashboardHistoryMore || !dashboardHistoryError) {
    return;
  }
  dashboardHistoryError.textContent = "";
  dashboardHistoryError.hidden = true;
  dashboardHistoryMore.disabled = true;
  if (!append) {
    dashboardHistoryNextOffset = 0;
    makeDashboardEmptyState(
      dashboardHistoryList,
      dashboardText("loading_scan_history", "Loading scan history…")
    );
  }
  try {
    const responseData = await requestLearningJson(
      `/api/dashboard/history?limit=20&offset=${dashboardHistoryNextOffset}`,
      { headers: { Accept: "application/json" } }
    );
    if (!Array.isArray(responseData.scans) ||
        typeof responseData.has_more !== "boolean" ||
        (responseData.next_offset !== null &&
         !Number.isInteger(responseData.next_offset))) {
      throw new Error("The scan history response is invalid.");
    }
    renderDashboardScans(responseData.scans, dashboardHistoryList, append);
    dashboardHistoryNextOffset =
      responseData.next_offset === null
        ? dashboardHistoryNextOffset
        : responseData.next_offset;
    dashboardHistoryMore.hidden = !responseData.has_more;
  } catch (error) {
    if (!append) {
      dashboardHistoryList.replaceChildren();
    }
    dashboardHistoryError.textContent = error.message;
    dashboardHistoryError.hidden = false;
    dashboardHistoryMore.hidden = true;
  } finally {
    dashboardHistoryMore.disabled = false;
  }
}

if (dashboardHistoryViewAll && dashboardHistoryDialog) {
  dashboardHistoryViewAll.addEventListener("click", () => {
    dashboardHistoryDialog.showModal();
    void loadDashboardHistory();
  });
  dashboardHistoryMore.addEventListener("click", () => {
    void loadDashboardHistory(true);
  });
  dashboardHistoryDialog
    .querySelector("#dashboard-history-close")
    .addEventListener("click", () => dashboardHistoryDialog.close());
  dashboardHistoryDialog.addEventListener("click", (event) => {
    if (event.target === dashboardHistoryDialog) {
      dashboardHistoryDialog.close();
    }
  });
}

function renderDashboardLearning(progressItems) {
  if (!progressItems.length) {
    makeDashboardEmptyState(
      dashboardLearningProgress,
      dashboardUiTranslations.no_learning || "No learning progress has been saved yet."
    );
    return;
  }
  dashboardLearningProgress.replaceChildren();
  progressItems.forEach((progress) => {
    const item = document.createElement("div");
    item.className = "dashboard-learning-item";
    const category = document.createElement("strong");
    category.textContent = dashboardUiTranslations[
      progress.id === "phishing" ? "phishing_category"
      : progress.id === "digital-arrest" ? "digital_arrest"
      : "malicious_application"
    ] || dashboardText("awareness_module", "Awareness module");
    const completion = document.createElement("span");
    completion.textContent = progress.article_viewed
      ? dashboardUiTranslations.lesson_completed || "Lesson completed"
      : dashboardUiTranslations.lesson_not_completed || "Lesson not completed";
    const detail = document.createElement("small");
    detail.className = "dashboard-category-breakdown";
    const bestScore = Number.isInteger(progress.best_percentage)
      ? ` · ${dashboardText("best", "Best")} ${progress.best_percentage}%`
      : "";
    const latestScore = Number.isInteger(progress.latest_percentage)
      ? ` · ${dashboardText("latest", "Latest")} ${progress.latest_percentage}%`
      : "";
    detail.textContent =
      `${progress.quiz_attempts} ${dashboardText(
        progress.quiz_attempts === 1 ? "quiz_attempt" : "quiz_attempts",
        progress.quiz_attempts === 1 ? "quiz attempt" : "quiz attempts"
      )}` +
      `${bestScore}${latestScore}`;
    item.append(category, completion, detail);
    dashboardLearningProgress.append(item);
  });
}

function renderDashboardQuizScores(scores) {
  if (!scores.length) {
    makeDashboardEmptyState(
      dashboardQuizScores,
      dashboardUiTranslations.no_quizzes || "No quiz attempts have been recorded yet."
    );
    return;
  }
  dashboardQuizScores.replaceChildren();
  scores.forEach((score) => {
    const item = document.createElement("article");
    item.className = "dashboard-quiz-item";
    const main = document.createElement("div");
    main.className = "dashboard-quiz-main";
    const category = document.createElement("strong");
    category.textContent = dashboardUiTranslations[
      score.category === "phishing" ? "phishing_category"
      : score.category === "digital-arrest" ? "digital_arrest"
      : "malicious_application"
    ] || dashboardText("awareness_quiz", "Awareness quiz");
    const date = document.createElement("small");
    date.textContent = formatDashboardDate(score.created_at);
    main.append(category, date);
    const badge = document.createElement("span");
    badge.className = "dashboard-score-badge";
    badge.textContent = `${score.score}/${score.total} · ${score.percentage}%`;
    item.append(main, badge);
    dashboardQuizScores.append(item);
  });
}

function renderDashboard(data) {
  const summary = data.summary;
  if (!summary || !Array.isArray(data.categories) ||
      !Array.isArray(data.recent_scans) ||
      !Array.isArray(data.quiz_scores) ||
      !Array.isArray(data.learning_progress)) {
    throw new Error("The dashboard response is missing required data.");
  }
  renderDashboardUser(data.user);
  document.querySelector("#dashboard-total-scans").textContent = String(summary.total_scans);
  document.querySelector("#dashboard-url-scans").textContent =
    String(summary.total_url_scans);
  document.querySelector("#dashboard-qr-scans").textContent =
    String(summary.total_qr_scans);
  document.querySelector("#dashboard-safe-scans").textContent = String(summary.safe_scans);
  document.querySelector("#dashboard-suspicious-scans").textContent =
    String(summary.suspicious_scans);
  document.querySelector("#dashboard-high-risk-scans").textContent =
    String(summary.high_risk_scans);
  document.querySelector("#dashboard-unclassified-scans").textContent =
    String(summary.unclassified_scans);
  renderDashboardCategories(data.categories);
  renderDashboardScans(data.recent_scans);
  renderDashboardLearning(data.learning_progress);
  renderDashboardQuizScores(data.quiz_scores);
}

async function refreshDashboard() {
  if (!dashboardError || !learningLearnerId) {
    return;
  }
  try {
    const responseData = await requestLearningJson(
      `/api/dashboard?learner_id=${encodeURIComponent(learningLearnerId)}`,
      { headers: { Accept: "application/json" } }
    );
    renderDashboard(responseData);
    setDashboardError("");
  } catch (error) {
    setDashboardError(error.message);
  }
}

const quizEntryLink = document.querySelector("[data-quiz-entry]");
if (quizEntryLink && learningModulesContainer) {
  quizEntryLink.addEventListener("click", (event) => {
    const firstCard = learningModulesContainer.querySelector(".learning-card");
    const toggleButton = firstCard?.querySelector(".lesson-toggle");
    const lesson = firstCard?.querySelector(".lesson-content");
    const quizBlock = lesson?.querySelector(".quiz-block");
    if (!toggleButton || !lesson || !quizBlock) {
      return;
    }

    event.preventDefault();
    if (lesson.hidden) {
      toggleButton.click();
    }
    quizBlock.setAttribute("tabindex", "-1");
    quizBlock.scrollIntoView({ behavior: "smooth", block: "start" });
    quizBlock.focus({ preventScroll: true });
  });
}

initializeLearningHub();
void initializeGovernmentHelp();
void refreshDashboard();
