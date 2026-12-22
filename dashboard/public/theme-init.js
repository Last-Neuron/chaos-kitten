// Applies the persisted colour theme before first paint (the device's setting until one is chosen).
// Kept as an external file so a strict Content-Security-Policy (no inline
// scripts) can be used by the server.
(function () {
  var theme = "dark";
  try {
    var stored = window.localStorage.getItem("chaos-kitten.theme");
    if (stored === "light" || stored === "dark") theme = stored;
    else if (window.matchMedia("(prefers-color-scheme: light)").matches) theme = "light";
  } catch (e) {
    /* storage unavailable (privacy mode) — keep the default */
  }
  var root = document.documentElement;
  root.classList.toggle("dark", theme === "dark");
  root.style.colorScheme = theme;
})();
