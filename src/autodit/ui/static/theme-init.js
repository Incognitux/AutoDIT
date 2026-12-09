"use strict";

(function () {
  try {
    var stored = window.localStorage.getItem("autodit.ui.theme");
    var prefersLight =
      window.matchMedia && window.matchMedia("(prefers-color-scheme: light)").matches;
    var theme =
      stored === "light" || stored === "dark" ? stored : prefersLight ? "light" : "dark";
    if (theme === "light") document.documentElement.dataset.theme = "light";
  } catch (err) {
    // Ignore storage/matchMedia errors; dark theme remains the default.
  }
})();
