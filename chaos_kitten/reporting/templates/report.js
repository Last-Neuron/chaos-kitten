(function () {
  "use strict";
  // Progressive enhancement only: the report is complete without JS.
  // Data is read from data-* attributes / textContent; no HTML is ever built from it.
  var root = document.documentElement;
  var THEME_KEY = "chaos-kitten-theme";

  function stored() {
    try { return window.localStorage.getItem(THEME_KEY); } catch (e) { return null; }
  }
  function effectiveTheme() {
    var t = root.getAttribute("data-theme");
    if (t === "light" || t === "dark") { return t; }
    return window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
  }
  var toggle = document.getElementById("theme-toggle");
  function syncToggle() {
    if (!toggle) { return; }
    var dark = effectiveTheme() === "dark";
    toggle.setAttribute("aria-pressed", dark ? "true" : "false");
    var label = dark ? "Switch to light theme" : "Switch to dark theme";
    toggle.setAttribute("aria-label", label);
    toggle.title = label;
  }
  var initial = stored();
  if (initial === "light" || initial === "dark") { root.setAttribute("data-theme", initial); }
  syncToggle();
  if (toggle) {
    toggle.addEventListener("click", function () {
      var next = effectiveTheme() === "dark" ? "light" : "dark";
      root.setAttribute("data-theme", next);
      try { window.localStorage.setItem(THEME_KEY, next); } catch (e) { /* file:// or private mode */ }
      syncToggle();
    });
  }

  // ------------------------------------------------------------- filters
  var findings = Array.prototype.slice.call(document.querySelectorAll("details.finding"));
  var sevButtons = Array.prototype.slice.call(document.querySelectorAll("[data-filter-sev]"));
  var confSelect = document.getElementById("filter-confidence");
  var catSelect = document.getElementById("filter-category");
  var search = document.getElementById("filter-search");
  var countEl = document.getElementById("filter-count");
  var emptyEl = document.getElementById("filter-empty");

  function applyFilters() {
    var sevs = {};
    sevButtons.forEach(function (b) {
      if (b.getAttribute("aria-pressed") === "true") { sevs[b.getAttribute("data-filter-sev")] = true; }
    });
    var minConf = confSelect ? parseInt(confSelect.value, 10) || 0 : 0;
    var cat = catSelect ? catSelect.value : "";
    var terms = search ? search.value.toLowerCase().split(/\s+/).filter(Boolean) : [];
    var shown = 0;
    findings.forEach(function (el) {
      var text = el.getAttribute("data-text") || "";
      var ok = sevs[el.getAttribute("data-sev")] === true &&
        (parseInt(el.getAttribute("data-conf"), 10) || 0) >= minConf &&
        (!cat || el.getAttribute("data-cat") === cat) &&
        terms.every(function (t) { return text.indexOf(t) !== -1; });
      el.hidden = !ok;
      if (ok) { shown += 1; }
    });
    if (countEl) {
      countEl.textContent = "Showing " + shown + " of " + findings.length + " finding" + (findings.length === 1 ? "" : "s");
    }
    if (emptyEl) { emptyEl.hidden = shown !== 0 || findings.length === 0; }
  }
  sevButtons.forEach(function (b) {
    b.addEventListener("click", function () {
      b.setAttribute("aria-pressed", b.getAttribute("aria-pressed") === "true" ? "false" : "true");
      applyFilters();
    });
  });
  [confSelect, catSelect].forEach(function (el) { if (el) { el.addEventListener("change", applyFilters); } });
  if (search) {
    search.addEventListener("input", applyFilters);
    search.addEventListener("keydown", function (ev) {
      if (ev.key === "Escape") { search.value = ""; applyFilters(); }
    });
  }
  document.addEventListener("keydown", function (ev) {
    var tag = (ev.target && ev.target.tagName) || "";
    if (ev.key === "/" && search && !/^(INPUT|SELECT|TEXTAREA)$/.test(tag) && !ev.ctrlKey && !ev.metaKey) {
      ev.preventDefault();
      search.focus();
    }
  });

  Array.prototype.slice.call(document.querySelectorAll("[data-expand]")).forEach(function (btn) {
    btn.addEventListener("click", function () {
      var open = btn.getAttribute("data-expand") === "all";
      findings.forEach(function (d) { if (!d.hidden) { d.open = open; } });
    });
  });

  // Deep links (#finding-3) open the finding.
  function openFromHash() {
    var id = window.location.hash.slice(1);
    if (!/^finding-\d+$/.test(id)) { return; }
    var el = document.getElementById(id);
    if (el && el.tagName === "DETAILS") { el.open = true; }
  }
  window.addEventListener("hashchange", openFromHash);
  openFromHash();

  // ---------------------------------------------------------------- copy
  function flash(btn, ok) {
    var label = btn.querySelector("span");
    if (!label) { return; }
    var original = btn.getAttribute("data-label") || label.textContent;
    btn.setAttribute("data-label", original);
    label.textContent = ok ? "Copied!" : "Press Ctrl+C";
    btn.classList.toggle("copied", ok);
    window.setTimeout(function () {
      label.textContent = original;
      btn.classList.remove("copied");
    }, 1600);
  }
  function fallbackCopy(text, btn, target) {
    var ok = false;
    var ta = document.createElement("textarea");
    ta.value = text;
    ta.setAttribute("readonly", "");
    ta.style.position = "fixed";
    ta.style.top = "-1000px";
    document.body.appendChild(ta);
    ta.select();
    try { ok = document.execCommand("copy"); } catch (e) { ok = false; }
    document.body.removeChild(ta);
    if (!ok && window.getSelection) {
      var range = document.createRange();
      range.selectNodeContents(target);
      var sel = window.getSelection();
      sel.removeAllRanges();
      sel.addRange(range);
    }
    flash(btn, ok);
  }
  document.addEventListener("click", function (ev) {
    var btn = ev.target && ev.target.closest ? ev.target.closest("[data-copy]") : null;
    if (!btn) { return; }
    var target = document.getElementById(btn.getAttribute("data-copy"));
    if (!target) { return; }
    var text = target.textContent || "";
    if (navigator.clipboard && window.isSecureContext) {
      navigator.clipboard.writeText(text).then(
        function () { flash(btn, true); },
        function () { fallbackCopy(text, btn, target); }
      );
    } else {
      fallbackCopy(text, btn, target);
    }
  });

  // ------------------------------------------------------ coverage sorting
  Array.prototype.slice.call(document.querySelectorAll("table.coverage .sort")).forEach(function (btn) {
    btn.addEventListener("click", function () {
      var table = btn.closest("table");
      var tbody = table.tBodies[0];
      var col = parseInt(btn.getAttribute("data-sort"), 10);
      var numeric = btn.hasAttribute("data-numeric");
      var dir = btn.getAttribute("data-dir") === "asc" ? "desc" : "asc";
      Array.prototype.slice.call(table.querySelectorAll(".sort")).forEach(function (b) { b.removeAttribute("data-dir"); });
      btn.setAttribute("data-dir", dir);
      var th = btn.closest("th");
      Array.prototype.slice.call(table.querySelectorAll("th")).forEach(function (h) { h.removeAttribute("aria-sort"); });
      th.setAttribute("aria-sort", dir === "asc" ? "ascending" : "descending");
      var rows = Array.prototype.slice.call(tbody.rows);
      rows.sort(function (a, b) {
        var x = a.cells[col].getAttribute("data-v") || "";
        var y = b.cells[col].getAttribute("data-v") || "";
        var cmp = numeric ? (parseFloat(x) || 0) - (parseFloat(y) || 0) : x.localeCompare(y);
        return dir === "asc" ? cmp : -cmp;
      });
      rows.forEach(function (r) { tbody.appendChild(r); });
    });
  });

  // ---------------------------------------------------------------- print
  var reopened = [];
  window.addEventListener("beforeprint", function () {
    reopened = findings.filter(function (d) { return !d.open; });
    reopened.forEach(function (d) { d.open = true; });
  });
  window.addEventListener("afterprint", function () {
    reopened.forEach(function (d) { d.open = false; });
    reopened = [];
  });

  applyFilters();
})();
