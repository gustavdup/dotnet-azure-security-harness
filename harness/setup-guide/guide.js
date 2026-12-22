/* Logic of the local setup guide. build.py inlines this file into index.html.
   No network: the page never sends or requests anything over the network. The only file it
   loads is setup-progress.js next to index.html, written by the harness-setup skill
   (progress.py), through a script tag. The pure functions at the top are exported for the unit
   tests (node), the rest runs in the browser. */
(function () {
  "use strict";

  var STORE = "harness-setup-guide-v1";
  var PROGRESS_FILE = "setup-progress.js";
  var POLL_MS = 2500;
  /* After this many misses in a row (no setup-progress.js: Claude is not running), poll only every
     SLOW_POLL_MS, and at once when the window gets focus again. */
  var MISSES_BEFORE_SLOW = 3;
  var SLOW_POLL_MS = 30000;
  /* After this many misses (about 10 minutes) the page stops polling until the window gets focus. */
  var MISSES_BEFORE_STOP = 23;
  var STATES = ["pending", "explaining", "waiting-for-yes", "running", "done", "failed", "skipped"];
  var STATE_TEXT = {
    "pending": "not started",
    "explaining": "Claude is explaining",
    "waiting-for-yes": "waiting for your yes",
    "running": "running",
    "done": "done",
    "failed": "failed",
    "skipped": "skipped"
  };
  /* Dashboard suffixes and titles: harness/azure/lib/names.sh dashboard_names (naming 3.4.0). */
  var DASHBOARDS = [
    { suffix: "action-needed", title: "Action needed" },
    { suffix: "health", title: "Harness health" },
    { suffix: "prs-actions", title: "Pull requests and Actions" },
    { suffix: "azure-entra", title: "Azure and Entra" }
  ];
  var LINK_PREFIXES = ["https://portal.azure.com/", "https://github.com/"];

  function esc(s) {
    return String(s === undefined || s === null ? "" : s)
      .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;").replace(/'/g, "&#39;");
  }

  function askable(key) {
    return (key.ask === "always" || key.ask === "advanced") && key.sensitive !== "secret" && key.saved !== false;
  }

  /* Install steps only: commands such as status or teardown are listed in the JSON too. */
  function installSteps(data) {
    return (data.steps || []).filter(function (s) { return (s.kind || "step") === "step"; });
  }

  function keyById(data) {
    var m = {};
    (data.keys || []).forEach(function (k) { m[k.id] = k; });
    return m;
  }

  /* One value against its key: the same pattern setup.sh uses, whole value. */
  function validate(key, value) {
    if (value === "") {
      return "";
    }
    if (/['\n\r]/.test(value)) {
      return "A single quote or a line break cannot be saved in setup.env. Remove it.";
    }
    if (key.pattern) {
      var re;
      try { re = new RegExp("^(?:" + key.pattern + ")$"); } catch (e) { return ""; }
      if (!re.test(value)) {
        return "This does not look right." + (key.example ? " Example: " + key.example : "");
      }
    }
    return "";
  }

  /* values: {KEY: string}. Returns {text, errors}. Keys never asked, recorded or secret are left
     out: setup.sh derives or records them. */
  function buildEnv(data, values, version) {
    var lines = [
      "# harness/azure/setup.env, written by the local setup guide.",
      "# Keep it out of git (it is ignored) and readable only by you: chmod 600 harness/azure/setup.env",
      "# Never put a secret here. TEAMS_WEBHOOK_URL is set in your own shell only."
    ];
    var errors = [];
    var step = null;
    (data.keys || []).forEach(function (k) {
      if (!askable(k)) { return; }
      var v = Object.prototype.hasOwnProperty.call(values, k.id) ? values[k.id] : "";
      if (v === "" && k.default !== undefined && k.default !== null) { v = String(k.default); }
      if (v.charAt(0) === "=") {
        /* "=OTHER_KEY": the same as that key, as setup.sh does */
        var ref = v.slice(1);
        v = values[ref] || "";
      }
      var err = validate(k, v);
      if (err) { errors.push(k.id + ": " + err); return; }
      if (v === "" && k.ask === "always" && k.required !== false &&
          !(k.pattern && new RegExp("^(?:" + k.pattern + ")$").test(""))) {
        errors.push(k.id + ": not filled in yet (" + (k.question || k.id) + ").");
      }
      if (k.step !== step) { step = k.step; lines.push("# " + step); }
      lines.push(k.id + "='" + v + "'");
    });
    return { text: lines.join("\n") + "\n", errors: errors };
  }

  function scopeOf(scope, values) {
    var sub = values.SUBSCRIPTION_ID || "<subscription id>";
    var rg = values.RESOURCE_GROUP || "<resource group>";
    if (scope === "subscription") { return "/subscriptions/" + sub; }
    if (scope === "group" || scope === "resource group") { return "/subscriptions/" + sub + "/resourceGroups/" + rg; }
    return scope || "";
  }

  /* "KEY=value": the condition under which a key is asked. */
  function whenMet(when, values) {
    if (!when) { return true; }
    var i = when.indexOf("=");
    return (values[when.slice(0, i)] || "") === when.slice(i + 1);
  }

  function yamlStr(v) {
    return '"' + String(v).replace(/\\/g, "\\\\").replace(/"/g, '\\"') + '"';
  }

  /* Snippets for the answers whose targets are files other than setup.env (stack manifest,
     estate.yml), grouped per file and section. */
  function targetSnippets(data, values) {
    var files = data.targets || {};
    var groups = {};
    var order = [];
    (data.keys || []).forEach(function (k) {
      if (!whenMet(k.when, values)) { return; }
      (k.targets || []).forEach(function (t) {
        if (t.target === "setup.env") { return; }
        var gid = t.target + "|" + (t.component || t.section || "");
        if (!groups[gid]) {
          groups[gid] = { target: t.target, component: t.component, section: t.section, fields: [] };
          order.push(gid);
        }
        var v = values[k.id] !== undefined ? values[k.id] : (k.default || "");
        var raw = false;
        if (t.value_when_set !== undefined || t.value_when_empty !== undefined) {
          v = v !== "" ? t.value_when_set : t.value_when_empty;
          raw = true;
        }
        groups[gid].fields.push({ field: t.field, value: v, key: k.id, raw: raw });
      });
    });
    return order.map(function (gid) {
      var g = groups[gid];
      var f = files[g.target] || {};
      var lines = [];
      if (g.component) {
        lines.push("# " + (f.file || g.target) + ": the component with id " + g.component +
          " (copy the whole block from harness/templates/settings/stack-manifest.yml if it is not there), then set:");
        lines.push("  - id: " + g.component);
        g.fields.forEach(function (x) {
          if (x.field === "version" && x.value === "") {
            lines.push("    version: unknown        # not known yet: every FortiOS advisory is matched");
          } else {
            lines.push("    " + x.field + ": " + yamlStr(x.value));
          }
        });
      } else {
        lines.push("# " + (f.file || g.target) + ", section " + g.section + ":");
        lines.push(g.section + ":");
        g.fields.forEach(function (x) {
          lines.push("  " + x.field + ": " + (x.raw ? String(x.value) : yamlStr(x.value)));
        });
      }
      return { target: g.target, file: f.file || g.target, what: f.what || "", text: lines.join("\n") };
    });
  }

  /* by_hand commands: <KEY> placeholders become the answer when there is one. */
  function fillPlaceholders(text, values) {
    return String(text).replace(/<([A-Z][A-Z0-9_]*)>/g, function (m, key) {
      return values[key] ? values[key] : m;
    });
  }

  function removeCommand(role, values) {
    var s = scopeOf(role.scope, values);
    if (s.charAt(0) !== "/") {
      return "# " + role.role + " (" + (role.scope || "") + "): remove it where it was granted.";
    }
    return "az role assignment delete --assignee <object id of the person> --role \"" + role.role +
      "\" --scope \"" + s + "\"";
  }

  function dashboardLinks(values, data) {
    if (!values.SUBSCRIPTION_ID || !values.RESOURCE_GROUP) { return []; }
    var base = values.DASHBOARD_NAME || "security-harness";
    var list = data && data.dashboards && data.dashboards.length ? data.dashboards : DASHBOARDS;
    return list.map(function (d) {
      return {
        label: d.title,
        url: "https://portal.azure.com/#resource/subscriptions/" + values.SUBSCRIPTION_ID +
          "/resourceGroups/" + values.RESOURCE_GROUP + "/providers/Microsoft.Dashboard/dashboards/" +
          base + "-" + d.suffix
      };
    });
  }

  function safeLink(url) {
    url = String(url || "");
    return LINK_PREFIXES.some(function (p) { return url.indexOf(p) === 0; }) ? url : "";
  }

  /* Progress written by the skill (progress.py) into a view model the page draws. */
  function progressView(progress, data) {
    var view = { connected: false, states: {}, banner: null, log: [], links: [], access: [] };
    installSteps(data).forEach(function (s) { view.states[s.id] = "pending"; });
    if (!progress || typeof progress !== "object") { return view; }
    view.connected = true;
    var steps = progress.steps || {};
    Object.keys(steps).forEach(function (id) {
      var st = steps[id] && steps[id].state;
      if (STATES.indexOf(st) >= 0 && Object.prototype.hasOwnProperty.call(view.states, id)) {
        view.states[id] = st;
      }
    });
    var cur = progress.current || "";
    var curState = cur && view.states[cur] ? view.states[cur] : "";
    var title = cur;
    installSteps(data).forEach(function (s) { if (s.id === cur) { title = s.title || s.id; } });
    var msg = progress.message || "";
    var cls = "";
    var head = "Claude";
    if (progress.waiting_for_yes || curState === "waiting-for-yes") {
      cls = "waiting";
      head = "Claude is waiting for your yes in the chat";
    } else if (curState === "failed") {
      cls = "failed";
      head = "Step stopped";
    } else if (curState === "running") {
      head = "Claude is running";
    } else if (curState === "explaining") {
      head = "Claude is explaining";
    } else if (curState === "done") {
      head = "Done";
    }
    view.banner = { cls: cls, head: head, step: title, message: msg, updated: progress.updated || "" };
    view.log = (progress.log || []).slice(-50).map(function (e) {
      return (e.time || "") + "  " + (e.step || "") + "  " + (e.message || "");
    });
    view.links = (progress.links || []).map(function (l) {
      return { label: l.label || "", url: safeLink(l.url) };
    }).filter(function (l) { return l.url; });
    view.access = (progress.access_to_remove || []).map(function (a) {
      return { role: a.role || "", scope: a.scope || "", command: a.command || "" };
    });
    return view;
  }

  var Guide = {
    validate: validate, fillPlaceholders: fillPlaceholders, installSteps: installSteps, whenMet: whenMet, targetSnippets: targetSnippets, buildEnv: buildEnv, progressView: progressView, removeCommand: removeCommand,
    dashboardLinks: dashboardLinks, safeLink: safeLink, esc: esc, STATES: STATES, DASHBOARDS: DASHBOARDS
  };

  /* ---------------- browser only below ---------------- */

  function load() {
    try { return JSON.parse(window.localStorage.getItem(STORE) || "{}"); } catch (e) { return {}; }
  }
  function save(st) {
    try { window.localStorage.setItem(STORE, JSON.stringify(st)); } catch (e) { /* private mode */ }
  }

  function copyText(text, btn) {
    function ok() {
      btn.textContent = "Copied";
      btn.classList.add("ok");
      setTimeout(function () { btn.textContent = "Copy"; btn.classList.remove("ok"); }, 1500);
    }
    function fallback() {
      var ta = document.createElement("textarea");
      ta.value = text;
      ta.setAttribute("readonly", "");
      ta.style.position = "fixed";
      ta.style.opacity = "0";
      document.body.appendChild(ta);
      ta.select();
      try { document.execCommand("copy"); ok(); } catch (e) { btn.textContent = "Select and copy"; }
      document.body.removeChild(ta);
    }
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(ok, fallback);
    } else {
      fallback();
    }
  }

  function addCopyButtons(root) {
    Array.prototype.forEach.call(root.querySelectorAll(".cmdbox"), function (box) {
      if (box.querySelector("button.copy")) { return; }
      var b = document.createElement("button");
      b.type = "button";
      b.className = "copy";
      b.textContent = "Copy";
      b.addEventListener("click", function () {
        var clone = box.cloneNode(true);
        Array.prototype.forEach.call(clone.querySelectorAll(".label, button"), function (n) { n.remove(); });
        copyText(clone.textContent.replace(/^\s+|\s+$/g, ""), b);
      });
      box.appendChild(b);
    });
  }

  Guide.init = function () {
    var data = JSON.parse(document.getElementById("setup-data").textContent);
    var keys = keyById(data);
    var st = load();
    st.values = st.values || {};
    st.contacts = st.contacts || {};
    st.done = st.done || {};
    st.path = st.path || {};
    var remember = document.getElementById("remember-contacts");
    remember.checked = !!st.rememberContacts;
    var claudeStates = {};
    var claudeJourney = {};
    var journey = { order: [] };
    try { journey = JSON.parse(document.getElementById("journey-data").textContent); } catch (e) { /* no journey */ }

    function fields() { return document.querySelectorAll("[data-key]"); }

    function values() {
      var v = {};
      Array.prototype.forEach.call(fields(), function (f) { v[f.getAttribute("data-key")] = f.value.trim(); });
      return v;
    }

    function persist() {
      var v = values();
      st.values = {};
      st.contacts = {};
      Object.keys(v).forEach(function (id) {
        var k = keys[id];
        if (!k || v[id] === "") { return; }
        if (k.sensitive === "contact") {
          if (remember.checked) { st.contacts[id] = v[id]; }
        } else {
          st.values[id] = v[id];
        }
      });
      st.rememberContacts = remember.checked;
      save(st);
    }

    function check(f) {
      var k = keys[f.getAttribute("data-key")];
      var err = k ? validate(k, f.value.trim()) : "";
      var out = document.getElementById("err-" + f.getAttribute("data-key"));
      f.classList.toggle("invalid", !!err);
      if (out) { out.textContent = err; }
    }

    function refreshOutputs() {
      var v = values();
      var env = buildEnv(data, v, "");
      document.getElementById("env-preview").textContent = env.text;
      /* round 2 N11: a page needs an SMS number; the notify alerts need EMAILS or Teams */
      var warn = [];
      if (!v.PAGE_SMS) { warn.push("Warning: PAGE_SMS is empty, so no page reaches a phone. Fill in the on-call number."); }
      if (!v.EMAILS && v.USE_TEAMS !== "yes") {
        warn.push("Warning: EMAILS is empty and Teams is off, so the notify alerts reach nobody. Fill in EMAILS or turn on Teams.");
      }
      document.getElementById("env-errors").innerHTML = (env.errors.length
        ? "Still to fix before setup can run without questions:<br>" + env.errors.map(esc).join("<br>") : "") +
        (warn.length ? (env.errors.length ? "<br>" : "") + warn.join("<br>") : "");
      Array.prototype.forEach.call(document.querySelectorAll("[data-when]"), function (el) {
        el.hidden = !whenMet(el.getAttribute("data-when"), v);
      });
      var snippets = targetSnippets(data, v);
      document.getElementById("targets-block").hidden = !snippets.length;
      document.getElementById("targets").innerHTML = snippets.map(function (t) {
        return '<p class="note">' + esc(t.file) + (t.what ? ": " + esc(t.what) : "") + "</p>" +
          '<div class="cmdbox"><span class="label">Paste into ' + esc(t.file) + "</span>" + esc(t.text) + "</div>";
      }).join("");
      Array.prototype.forEach.call(document.querySelectorAll("[data-fill]"), function (el) {
        var btn = el.querySelector("button.copy");
        el.textContent = fillPlaceholders(el.getAttribute("data-fill"), v);
        if (btn) { el.appendChild(btn); }
      });
      var dl = document.getElementById("dashboard-links");
      var links = dashboardLinks(v, data);
      dl.innerHTML = links.length
        ? links.map(function (l) { return '<li><a href="' + esc(l.url) + '" target="_blank" rel="noopener noreferrer">' + esc(l.label) + "</a></li>"; }).join("")
        : "<li>Fill in the subscription id and the resource group to see the links.</li>";
      var acc = [];
      Array.prototype.forEach.call(document.querySelectorAll("[data-roles]"), function (el) {
        JSON.parse(el.getAttribute("data-roles")).forEach(function (r) {
          var cmd = removeCommand(r, v);
          if (acc.indexOf(cmd) < 0) { acc.push(cmd); }
        });
      });
      var box = document.getElementById("access-remove");
      box.innerHTML = '<p class="note">Only for roles that were granted just for the setup and that <code>access check</code> lists as new:</p>' +
        '<div class="cmdbox"><span class="label">Run by the admin who granted the role</span>' + acc.map(esc).join("\n") + "</div>";
      Array.prototype.forEach.call(document.querySelectorAll("[data-roles]"), function (el) {
        el.textContent = JSON.parse(el.getAttribute("data-roles")).map(function (r) { return removeCommand(r, v); }).join("\n");
      });
      addCopyButtons(document);
    }

    function refreshProgress() {
      var total = installSteps(data).filter(function (s) { return !s.optional; }).length;
      var done = 0;
      installSteps(data).forEach(function (s) {
        var state = claudeStates[s.id] && claudeStates[s.id] !== "pending" ? claudeStates[s.id] : (st.done[s.id] ? "done" : "pending");
        if (state === "done" && !s.optional) { done += 1; }
        var nav = document.querySelector('[data-nav="' + s.id + '"]');
        if (nav) { nav.parentNode.className = "st-" + state; }
        var badge = document.getElementById("state-" + s.id);
        if (badge) { badge.className = "badge state st-" + state; badge.textContent = STATE_TEXT[state] || state; }
        var cb = document.querySelector('[data-done="' + s.id + '"]');
        if (cb) { cb.checked = state === "done"; }
      });
      document.getElementById("progress-fill").style.width = (total ? Math.round(100 * done / total) : 0) + "%";
      document.getElementById("progress-text").textContent = done + " of " + total + " steps done";
      refreshJourney();
    }

    /* The whole setup journey (stages 0 to 3): progress, "you are here" and "what's next". */
    function applies(item, kind) {
      if (kind === "github" && (item.stage === "2" || item.azure)) { return false; }
      if (kind === "azure" && item.estate) { return false; }
      return true;
    }
    function journeyState(item) {
      var c = claudeStates[item.id] || claudeJourney[item.id];
      if (c && c !== "pending") { return c; }
      return st.done[item.id] ? "done" : "pending";
    }
    function link(item) {
      return '<a href="' + "#" + esc(item.anchor) + '">' + esc(item.number + " " + item.title) + "</a>";
    }
    function refreshJourney() {
      var kind = st.setup || "azure";
      var items = (journey.order || []).filter(function (i) { return applies(i, kind); });
      var todo = [];
      var done = 0;
      var total = 0;
      var byStage = {};
      items.forEach(function (i) {
        var state = journeyState(i);
        var finished = state === "done" || state === "skipped";
        var nav = document.querySelector('[data-nav="' + i.id + '"]');
        if (nav) { nav.parentNode.className = "st-" + state; }
        var badge = document.getElementById("state-" + i.id);
        if (badge) { badge.className = "badge state st-" + state; badge.textContent = STATE_TEXT[state] || state; }
        var cb = document.querySelector('[data-done="' + i.id + '"]');
        if (cb) { cb.checked = state === "done"; }
        var b = byStage[i.stage] = byStage[i.stage] || { done: 0, total: 0, next: null };
        if (i.optional) { return; }
        total += 1;
        b.total += 1;
        if (finished) { done += 1; b.done += 1; } else { todo.push(i); if (!b.next) { b.next = i; } }
      });
      var here = todo[0];
      var next = todo[1];
      document.getElementById("journey-fill").style.width = (total ? Math.round(100 * done / total) : 0) + "%";
      document.getElementById("journey-text").textContent = "Set up, step by step: " + done + " of " + total + " done";
      var hereText = here
        ? "<strong>You are here:</strong> " + link(here) + (next ? "<br><strong>Next:</strong> " + link(next) : "")
        : '<strong>Setup done.</strong> Next: <a href="#daytoday">day to day</a>.';
      document.getElementById("journey-here").innerHTML = hereText;
      var wn = document.getElementById("welcome-next");
      if (wn) {
        wn.innerHTML = done === 0 ? "" : "Setup: " + done + " of " + total + " steps done. " +
          (here ? "<strong>Next:</strong> " + link(here) : 'All done: <a href="#daytoday">day to day</a>.');
      }
      Array.prototype.forEach.call(document.querySelectorAll("[data-whatsnext]"), function (p) {
        var n = p.getAttribute("data-whatsnext");
        var b = byStage[n];
        if (!b) {
          p.innerHTML = n === "2" ? "Your setup is GitHub only: skip this stage, or change the choice in 0.1." : "";
          return;
        }
        p.innerHTML = b.next
          ? "In this stage: " + b.done + " of " + b.total + " done. <strong>Start with:</strong> " + link(b.next)
          : "This stage is done." + (here ? " <strong>What's next:</strong> " + link(here) : "");
      });
      Array.prototype.forEach.call(document.querySelectorAll("nav.steps li.here"), function (li) { li.classList.remove("here"); });
      if (here) {
        var a = document.querySelector('nav.steps [data-nav="' + here.id + '"]');
        if (a) { a.parentNode.classList.add("here"); }
      }
    }

    /* restore */
    Array.prototype.forEach.call(fields(), function (f) {
      var id = f.getAttribute("data-key");
      var saved = st.values[id] !== undefined ? st.values[id] : st.contacts[id];
      if (saved !== undefined) { f.value = saved; }
      f.addEventListener("input", function () { check(f); persist(); refreshOutputs(); });
      f.addEventListener("change", function () { check(f); persist(); refreshOutputs(); });
      check(f);
    });
    remember.addEventListener("change", function () { persist(); });

    /* guide-only questions set several keys at once */
    Array.prototype.forEach.call(document.querySelectorAll("[data-question]"), function (r) {
      if (st.answers && st.answers[r.name] !== undefined) {
        r.checked = st.answers[r.name] === r.value;
      } else if (r.getAttribute("data-default") === "yes") {
        r.checked = true;
      }
      r.addEventListener("change", function () {
        var q = null;
        (data.questions || []).forEach(function (x) { if ("q-" + x.id === r.name) { q = x; } });
        st.answers = st.answers || {};
        st.answers[r.name] = r.value;
        var sets = {};
        (q && q.answers || []).forEach(function (a) {
          if (a && typeof a === "object" && String(a.value) === r.value) { sets = a.sets || {}; }
        });
        if (q && q.sets && q.sets[r.value]) { sets = q.sets[r.value]; }
        Object.keys(sets).forEach(function (id) {
          var f = document.querySelector('[data-key="' + id + '"]');
          if (!f) { return; }
          if (sets[id] === "(ask)") {
            var d = f.closest("details");
            if (d) { d.open = true; }
            return;
          }
          f.value = sets[id];
          check(f);
        });
        persist();
        refreshOutputs();
      });
    });

    /* path tabs per step */
    Array.prototype.forEach.call(document.querySelectorAll(".tabs"), function (tabs) {
      var step = tabs.getAttribute("data-step");
      var buttons = tabs.querySelectorAll("button");
      function show(which) {
        Array.prototype.forEach.call(buttons, function (b) {
          var on = b.getAttribute("data-path") === which;
          b.setAttribute("aria-selected", on ? "true" : "false");
          document.getElementById(b.getAttribute("aria-controls")).hidden = !on;
        });
      }
      Array.prototype.forEach.call(buttons, function (b) {
        b.addEventListener("click", function () {
          st.path[step] = b.getAttribute("data-path");
          save(st);
          show(st.path[step]);
        });
      });
      show(st.path[step] || "self");
    });

    Array.prototype.forEach.call(document.querySelectorAll("[data-done]"), function (cb) {
      cb.addEventListener("change", function () {
        st.done[cb.getAttribute("data-done")] = cb.checked;
        save(st);
        refreshProgress();
      });
    });

    Array.prototype.forEach.call(document.querySelectorAll('input[name="setup-kind"]'), function (r) {
      r.checked = r.value === (st.setup || "azure");
      r.addEventListener("change", function () { if (r.checked) { st.setup = r.value; save(st); refreshProgress(); } });
    });

    st.extra = st.extra || {};
    Array.prototype.forEach.call(document.querySelectorAll("[data-done-extra]"), function (cb) {
      var id = cb.getAttribute("data-done-extra");
      cb.checked = !!st.extra[id];
      cb.addEventListener("change", function () { st.extra[id] = cb.checked; save(st); });
    });

    document.getElementById("env-copy").addEventListener("click", function (e) {
      copyText(buildEnv(data, values(), "").text, e.target);
    });
    document.getElementById("env-download").addEventListener("click", function () {
      var blob = new Blob([buildEnv(data, values(), "").text], { type: "text/plain" });
      var a = document.createElement("a");
      a.href = URL.createObjectURL(blob);
      a.download = "setup.env";
      document.body.appendChild(a);
      a.click();
      setTimeout(function () { URL.revokeObjectURL(a.href); a.remove(); }, 1000);
    });

    /* live progress from the skill: re-inject the script tag; works on file:// where fetch does not */
    var live = document.getElementById("live");
    function drawProgress() {
      var view = progressView(window.HARNESS_PROGRESS, data);
      claudeStates = view.connected ? view.states : {};
      claudeJourney = {};
      var ps = view.connected && window.HARNESS_PROGRESS && window.HARNESS_PROGRESS.steps || {};
      Object.keys(ps).forEach(function (id) {
        var s2 = ps[id] && ps[id].state;
        if (STATES.indexOf(s2) >= 0) { claudeJourney[id] = s2; }
      });
      if (view.connected && view.banner) {
        live.className = "live on " + view.banner.cls;
        live.innerHTML = "<strong>" + esc(view.banner.head) + ".</strong> " +
          (view.banner.step ? "Step: " + esc(view.banner.step) + ". " : "") + esc(view.banner.message) +
          '<span class="when">' + esc(view.banner.updated) + "</span>";
        document.getElementById("live-log").textContent = view.log.join("\n") || "No actions yet.";
        if (view.links.length) {
          document.getElementById("dashboard-links").innerHTML = view.links.map(function (l) {
            return '<li><a href="' + esc(l.url) + '" target="_blank" rel="noopener noreferrer">' + esc(l.label) + "</a></li>";
          }).join("");
        }
        if (view.access.length) {
          document.getElementById("access-remove").innerHTML = '<p class="note">Claude found these temporary roles:</p>' +
            '<div class="cmdbox"><span class="label">Run by the admin who granted the role</span>' +
            view.access.map(function (a) { return esc(a.command || (a.role + " on " + a.scope)); }).join("\n") + "</div>";
          addCopyButtons(document);
        }
      } else {
        live.className = "live";
      }
      refreshProgress();
    }
    var tag = null;
    var misses = 0;
    var lastPoll = 0;
    function poll() {
      if (tag) { tag.remove(); }
      lastPoll = Date.now();
      window.HARNESS_PROGRESS = undefined;
      tag = document.createElement("script");
      tag.src = PROGRESS_FILE + "?t=" + lastPoll;
      tag.onload = function () { misses = 0; drawProgress(); };
      tag.onerror = function () { misses += 1; drawProgress(); };
      document.body.appendChild(tag);
    }
    if (location.protocol === "file:" || location.protocol === "http:" || location.protocol === "https:") {
      poll();
      setInterval(function () {
        if (document.hidden) { return; }
        if (misses >= MISSES_BEFORE_STOP) { return; }   /* round 2 N12: Claude is not running; focus polls again */
        if (misses >= MISSES_BEFORE_SLOW && Date.now() - lastPoll < SLOW_POLL_MS) { return; }
        poll();
      }, POLL_MS);
      window.addEventListener("focus", function () {
        if (misses >= MISSES_BEFORE_STOP) { misses = MISSES_BEFORE_SLOW; }
        if (misses >= MISSES_BEFORE_SLOW) { poll(); }
      });
    }

    /* print: every <details> open, so nothing is left out on paper */
    window.addEventListener("beforeprint", function () {
      Array.prototype.forEach.call(document.querySelectorAll("details"), function (d) { d.open = true; });
    });

    /* contents filter: every word typed must be in the entry's text */
    var nav = document.querySelector("nav.steps");
    var filter = document.getElementById("nav-filter");
    if (filter && nav) {
      filter.addEventListener("input", function () {
        var words = filter.value.toLowerCase().split(/\s+/).filter(function (w) { return w; });
        nav.classList.toggle("filtering", words.length > 0);
        Array.prototype.forEach.call(nav.querySelectorAll("li"), function (li) {
          var text = li.textContent.toLowerCase();
          li.classList.toggle("nomatch", words.length > 0 && !words.every(function (w) { return text.indexOf(w) >= 0; }));
        });
        Array.prototype.forEach.call(nav.querySelectorAll("h2.navgroup"), function (h) {
          var list = h.nextElementSibling;
          while (list && list.tagName !== "OL") { list = list.nextElementSibling; }
          h.classList.toggle("nomatch", words.length > 0 && !!list && !list.querySelector("li:not(.nomatch)"));
        });
      });
    }

    /* current step in the nav */
    var cards = document.querySelectorAll("section.card");
    function markCurrent() {
      /* round 2 G4: at the top of the page the current entry is the welcome card, and the contents
         do not move (on a phone they sit above the page and would open scrolled to the middle) */
      var id = "welcome";
      Array.prototype.forEach.call(cards, function (c) { if (c.getBoundingClientRect().top < 140) { id = c.id; } });
      var shown = null;
      Array.prototype.forEach.call(document.querySelectorAll("[data-nav]"), function (a) {
        var on = a.getAttribute("data-nav") === id || "step-" + a.getAttribute("data-nav") === id;
        a.classList.toggle("current", on);
        if (on && !shown) { shown = a; }
      });
      /* keep the current entry visible in the contents, which scrolls on its own */
      if (shown && nav && window.scrollY > 0 && nav.scrollHeight > nav.clientHeight) {
        var top = shown.getBoundingClientRect().top - nav.getBoundingClientRect().top + nav.scrollTop;
        if (top < nav.scrollTop + 120 || top > nav.scrollTop + nav.clientHeight - 60) {
          nav.scrollTop = Math.max(0, top - nav.clientHeight / 3);
        }
      }
    }
    window.addEventListener("scroll", markCurrent, { passive: true });

    addCopyButtons(document);
    refreshOutputs();
    refreshProgress();
    markCurrent();
  };

  if (typeof module === "object" && module.exports) {
    module.exports = Guide;
  } else {
    Guide.init();
  }
}());
