"use strict";

const authLanguageSelector = document.querySelector("#auth-language");
const authLanguageStatus = document.querySelector("#auth-language-status");
const authTranslationsNode = document.querySelector("#auth-translations");
const authForm = document.querySelector(".auth-form");
const authLanguageField = document.querySelector("[data-auth-language-field]");
let authTranslations = authTranslationsNode
  ? JSON.parse(authTranslationsNode.textContent || "{}")
  : {};
let authLanguageRequestSequence = 0;
const authDefaultText = new WeakMap();
const authDefaultAttributes = new WeakMap();

function authText(key, fallback = "") {
  const translation = authTranslations[key];
  return typeof translation === "string" ? translation : fallback;
}

function applyAuthTranslations(translations, language) {
  authTranslations = translations;
  document.documentElement.lang = language;

  document.querySelectorAll('[data-i18n^="auth."]').forEach((element) => {
    if (!authDefaultText.has(element)) {
      authDefaultText.set(element, element.textContent);
    }
    const key = element.dataset.i18n.slice("auth.".length);
    element.textContent = authText(key, authDefaultText.get(element));
  });

  [
    ["placeholder", "data-i18n-placeholder"],
    ["aria-label", "data-i18n-aria-label"]
  ].forEach(([attribute, selectorAttribute]) => {
    document.querySelectorAll(`[${selectorAttribute}^="auth."]`).forEach((element) => {
      let defaults = authDefaultAttributes.get(element);
      if (!defaults) {
        defaults = new Map();
        authDefaultAttributes.set(element, defaults);
      }
      if (!defaults.has(attribute)) {
        defaults.set(attribute, element.getAttribute(attribute) || "");
      }
      const key = element.getAttribute(selectorAttribute).slice("auth.".length);
      element.setAttribute(attribute, authText(key, defaults.get(attribute)));
    });
  });

  authForm?.querySelectorAll("input").forEach((input) => input.setCustomValidity(""));
}

function updateAuthLanguageLinks(language) {
  document.querySelectorAll('a[href^="/login"], a[href^="/register"]').forEach((link) => {
    const url = new URL(link.getAttribute("href"), window.location.origin);
    url.searchParams.set("language", language);
    link.setAttribute("href", `${url.pathname}${url.search}${url.hash}`);
  });

  if (authLanguageField) {
    authLanguageField.value = language;
  }
  if (authForm) {
    const action = new URL(authForm.action, window.location.origin);
    action.searchParams.set("language", language);
    authForm.action = `${action.pathname}${action.search}${action.hash}`;
  }

  const currentUrl = new URL(window.location.href);
  currentUrl.searchParams.set("language", language);
  window.history.replaceState(null, "", `${currentUrl.pathname}${currentUrl.search}${currentUrl.hash}`);
}

if (authForm) {
  authForm.addEventListener("invalid", (event) => {
    const input = event.target;
    if (!(input instanceof HTMLInputElement)) {
      return;
    }
    let key = "required_field";
    if (
      input.type === "email" &&
      (input.validity.typeMismatch || input.validity.tooLong)
    ) {
      key = "invalid_email";
    } else if (input.validity.tooShort || input.validity.tooLong) {
      key = input.id === "name" ? "name_length" : "password_length";
    }
    input.setCustomValidity(authText(key, input.validationMessage));
  }, true);

  authForm.addEventListener("input", (event) => {
    if (event.target instanceof HTMLInputElement) {
      event.target.setCustomValidity("");
    }
  });
}

if (authLanguageSelector) {
  authLanguageSelector.addEventListener("change", async () => {
    const requestedLanguage = authLanguageSelector.value;
    const previousLanguage = document.documentElement.lang || "en";
    const requestId = ++authLanguageRequestSequence;
    authLanguageSelector.disabled = true;
    updateAuthLanguageLinks(requestedLanguage);
    if (authLanguageStatus) {
      authLanguageStatus.textContent = "";
      authLanguageStatus.hidden = true;
    }

    try {
      const response = await fetch(
        `/api/awareness?language=${encodeURIComponent(requestedLanguage)}`,
        { headers: { Accept: "application/json" } }
      );
      const responseData = await response.json();
      if (
        !response.ok ||
        !responseData ||
        responseData.ok !== true ||
        responseData.language !== requestedLanguage ||
        !responseData.app_ui ||
        !responseData.app_ui.auth ||
        typeof responseData.app_ui.auth !== "object"
      ) {
        throw new Error("The authentication translation response was invalid.");
      }
      if (requestId !== authLanguageRequestSequence) {
        return;
      }
      applyAuthTranslations(responseData.app_ui.auth, responseData.language);
    } catch (error) {
      if (requestId !== authLanguageRequestSequence) {
        return;
      }
      console.error("CyberAware authentication translations could not be loaded.", error);
      authLanguageSelector.value = previousLanguage;
      updateAuthLanguageLinks(previousLanguage);
      if (authLanguageStatus) {
        authLanguageStatus.textContent = authText(
          "language_load_error",
          "Could not load translations. Your current language is unchanged."
        );
        authLanguageStatus.hidden = false;
      }
    } finally {
      if (requestId === authLanguageRequestSequence) {
        authLanguageSelector.disabled = false;
      }
    }
  });
}
