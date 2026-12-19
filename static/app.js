(function () {
  "use strict";

  const $ = id => document.getElementById(id);
  const RISKS = ["critical", "high", "medium", "low"];
  const RISK_LABEL = { critical: "Critical", high: "High", medium: "Medium", low: "Low" };
  const CHECK_LABEL = {
    passed: "Passed",
    issues: "Issues found",
    inconclusive: "Could not finish",
    skipped: "Skipped"
  };
  const smooth = window.matchMedia &&
    window.matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth";

  let currentHost = "";
  let timer = null;

  /* ---------- small helpers ---------- */

  function el(tag, cls, text) {
    const node = document.createElement(tag);
    if (cls) node.className = cls;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function show(id, on) { $(id).hidden = !on; }

  function setStatus(message, isError) {
    const node = $("status");
    node.textContent = message || "";
    node.className = isError ? "status error" : "status";
  }

  function cleanHost(value) {
    return value.trim().replace(/^https?:\/\//i, "").replace(/[\/?#].*$/, "").toLowerCase();
  }

  async function api(path) {
    const response = await fetch(path);
    let data = {};
    try { data = await response.json(); } catch (e) { data = {}; }
    return { ok: response.ok, status: response.status, data: data };
  }

  /* ---------- loading ---------- */

  function beginLoading() {
    $("loadHost").textContent = currentHost;
    show("loading", true);
    $("scanBtn").disabled = true;
    let seconds = 0;
    $("elapsed").textContent = "0";
    clearInterval(timer);
    timer = setInterval(function () {
      seconds += 1;
      $("elapsed").textContent = String(seconds);
    }, 1000);
  }

  function endLoading() {
    clearInterval(timer);
    show("loading", false);
    $("scanBtn").disabled = false;
  }

  /* ---------- scan and verification flow ---------- */

  async function startScan() {
    currentHost = cleanHost($("url").value);
    if (!currentHost) {
      setStatus("Enter your site address first, for example yoursite.com.", true);
      return;
    }
    $("url").value = currentHost;
    setStatus("");
    show("verify", false);
    show("report", false);
    beginLoading();

    const query = encodeURIComponent(currentHost);
    let result;
    try {
      result = await api("/scan?url=" + query);
    } catch (e) {
      endLoading();
      setStatus("Could not reach the scanner. Check your connection and try again.", true);
      return;
    }
    endLoading();

    if (result.ok) { showReport(result.data); return; }
    if (result.status === 403) { await askVerification(query); return; }
    if (result.status === 429) {
      setStatus(result.data.error || "You have reached the scan limit. Try again later.", true);
      return;
    }
    if (result.status === 503) {
      setStatus(result.data.error || "The scanner is busy. Try again in a minute.", true);
      return;
    }
    setStatus(result.data.error || "The scan failed. Check the address and try again.", true);
  }

  async function askVerification(query) {
    let started;
    try {
      started = await api("/verify/start?url=" + query);
    } catch (e) {
      setStatus("Could not reach the scanner. Check your connection and try again.", true);
      return;
    }
    if (!started.ok) {
      setStatus(started.data.error || "Could not start verification.", true);
      return;
    }
    const link = "https://" + currentHost + "/vulnscan-verify.txt";
    $("token").textContent = started.data.token;
    $("fileLink").href = link;
    $("fileLink").textContent = link;
    show("verify", true);
    setStatus("This site is not verified yet. Follow the steps below.");
    $("verify").scrollIntoView({ behavior: smooth, block: "start" });
  }

  async function verifyNow() {
    $("verifyBtn").disabled = true;
    setStatus("Checking your file...");
    let checked;
    try {
      checked = await api("/verify/check?url=" + encodeURIComponent(currentHost));
    } catch (e) {
      $("verifyBtn").disabled = false;
      setStatus("Could not reach the scanner. Check your connection and try again.", true);
      return;
    }
    $("verifyBtn").disabled = false;
    if (!checked.data.verified) {
      setStatus(checked.data.hint || checked.data.error ||
        "Verification failed. Check the file and try again.", true);
      return;
    }
    show("verify", false);
    setStatus("");
    startScan();
  }

  /* ---------- report ---------- */

  function countRisks(findings) {
    const counts = { critical: 0, high: 0, medium: 0, low: 0 };
    findings.forEach(function (f) { if (counts[f.risk] !== undefined) counts[f.risk] += 1; });
    return counts;
  }

  function renderSummary(data, counts) {
    const findings = data.findings || [];
    const checks = data.checks || [];
    const serious = counts.critical + counts.high;
    const minor = counts.medium + counts.low;
    const complete = !data.status || data.status === "completed";

    let headline;
    if (serious > 0) {
      headline = "Fix " + serious + " serious " + (serious === 1 ? "problem" : "problems") + " first.";
    } else if (minor > 0) {
      headline = "No serious problems. " + minor + (minor === 1 ? " thing" : " things") + " to tidy up.";
    } else if (!complete) {
      headline = "The scan could not finish all checks.";
    } else {
      headline = "No issues found by these checks.";
    }

    const score = Number(data.score) || 0;
    const band = score >= 90 ? "strong" : score >= 70 ? "fair" : score >= 50 ? "weak" : "poor";
    let scoreText = "Score " + score + " out of 100, rated " + band + ".";
    if (!complete && data.total_checks) {
      scoreText += " Only " + data.completed_checks + " of " + data.total_checks +
        " checks finished, so treat this score as incomplete.";
    }

    const when = data.scanned_at ? new Date(data.scanned_at) : new Date();
    const whenText = isNaN(when.getTime()) ? new Date().toLocaleString() : when.toLocaleString();
    let meta = data.target + (data.ip ? " (" + data.ip + ")" : "") + ", scanned " + whenText;
    if (data.duration_seconds) meta += ", took " + data.duration_seconds + " seconds";

    $("repMeta").textContent = meta;
    $("repHeadline").textContent = headline;
    $("repScoreLine").textContent = scoreText;

    const bar = $("sevbar");
    const legend = $("legend");
    bar.innerHTML = "";
    legend.innerHTML = "";
    const parts = [];
    RISKS.forEach(function (risk) {
      if (!counts[risk]) return;
      const seg = el("span", "seg sev-" + risk);
      seg.style.flexGrow = String(counts[risk]);
      bar.appendChild(seg);
      const item = el("li", "sev-" + risk);
      item.appendChild(el("span", "dot"));
      item.appendChild(document.createTextNode(RISK_LABEL[risk] + " " + counts[risk]));
      legend.appendChild(item);
      parts.push(counts[risk] + " " + risk);
    });
    if (!parts.length && complete) {
      const seg = el("span", "seg sev-low");
      seg.style.flexGrow = "1";
      bar.appendChild(seg);
      parts.push("no issues");
    }
    bar.setAttribute("aria-label", "Findings by severity: " + (parts.join(", ") || "none"));

    const unfinished = checks.filter(function (c) { return c.status === "inconclusive"; });
    const notice = $("partial");
    if (unfinished.length) {
      notice.textContent = "These checks could not finish: " +
        unfinished.map(function (c) { return c.name; }).join(", ") +
        ". The site may have been slow or unreachable. Scan again to retry them.";
      notice.hidden = false;
    } else {
      notice.textContent = "";
      notice.hidden = true;
    }
    return findings;
  }

  function renderChecks(checks) {
    const box = $("checks");
    box.innerHTML = "";
    const ran = checks.filter(function (c) { return c.status !== "skipped"; }).length;
    const skipped = checks.length - ran;
    $("checksIntro").textContent = ran + " checks ran" +
      (skipped ? " and " + skipped + " was skipped" : "") +
      ". Open any check to see exactly what was tested.";

    checks.forEach(function (check) {
      const status = CHECK_LABEL[check.status] ? check.status : "inconclusive";
      const row = el("details", "check st-" + status);
      const summary = el("summary");
      summary.appendChild(el("span", "cst", CHECK_LABEL[status]));
      const main = el("span", "cmain");
      main.appendChild(el("span", "cname", check.name));
      main.appendChild(el("span", "csum", check.summary));
      summary.appendChild(main);
      row.appendChild(summary);

      const body = el("div", "cbody");
      if (check.what) body.appendChild(el("p", "", "What it tested: " + check.what));
      if (check.items && check.items.length) {
        const list = el("ul", "items");
        check.items.forEach(function (entry) {
          const state = entry.ok === true ? "ok-true" : entry.ok === false ? "ok-false" : "ok-null";
          const li = el("li", state);
          li.appendChild(el("span", "iname", entry.name));
          li.appendChild(el("span", "istate", entry.state));
          list.appendChild(li);
        });
        body.appendChild(list);
      }
      row.appendChild(body);
      box.appendChild(row);
    });
  }

  function renderFindings(findings, checks, complete) {
    const checkName = {};
    checks.forEach(function (c) { checkName[c.id] = c.name; });

    $("findTitle").textContent = "Findings (" + findings.length + ")";
    const box = $("findings");
    box.innerHTML = "";

    if (!findings.length) {
      box.appendChild(el("p", "empty", complete
        ? "Your site passed every check VulnScan ran. That does not make it unhackable, so keep your software updated and scan again after big changes."
        : "No problems were found in the checks that finished, but some checks could not run, so this is not a clean result."));
    }

    findings.forEach(function (f, index) {
      const risk = RISKS.indexOf(f.risk) >= 0 ? f.risk : "low";
      const row = el("details", "finding sev-" + risk);
      row.dataset.risk = risk;
      if (risk === "critical" || risk === "high") row.open = true;

      const summary = el("summary");
      summary.appendChild(el("span", "num", String(index + 1)));
      summary.appendChild(el("span", "sev", RISK_LABEL[risk]));
      summary.appendChild(el("span", "ftitle", f.title));
      row.appendChild(summary);

      const body = el("div", "fbody");
      let source = "";
      if (f.check && checkName[f.check]) source = "Found by the " + checkName[f.check] + " check. ";
      if (f.owasp) source += "OWASP category: " + f.owasp + ".";
      if (source) body.appendChild(el("p", "meta2", source));
      if (f.evidence) {
        body.appendChild(el("h4", "lbl", "What the scanner saw"));
        body.appendChild(el("p", "", f.evidence + (f.confidence ? " (confidence: " + f.confidence + ")" : "")));
      }
      body.appendChild(el("h4", "lbl", "How attackers can abuse it"));
      body.appendChild(el("p", "", f.attack));
      body.appendChild(el("h4", "lbl", "How to fix it"));
      body.appendChild(el("p", "", f.fix));
      row.appendChild(body);
      box.appendChild(row);
    });
  }

  function buildFilters(counts, total) {
    const wrap = $("filters");
    wrap.innerHTML = "";
    if (total < 2) return;
    function make(key, text) {
      const button = el("button", "chip", text);
      button.type = "button";
      button.dataset.key = key;
      button.setAttribute("aria-pressed", key === "all" ? "true" : "false");
      button.addEventListener("click", function () { applyFilter(key); });
      wrap.appendChild(button);
    }
    make("all", "All " + total);
    RISKS.forEach(function (risk) {
      if (counts[risk]) make(risk, RISK_LABEL[risk] + " " + counts[risk]);
    });
  }

  function applyFilter(key) {
    document.querySelectorAll("#filters .chip").forEach(function (button) {
      button.setAttribute("aria-pressed", button.dataset.key === key ? "true" : "false");
    });
    document.querySelectorAll(".finding").forEach(function (row) {
      row.hidden = !(key === "all" || row.dataset.risk === key);
    });
  }

  function showReport(data) {
    const findings = data.findings || [];
    const checks = data.checks || [];
    const counts = data.counts || countRisks(findings);
    const complete = !data.status || data.status === "completed";

    renderSummary(data, counts);
    renderChecks(checks);
    renderFindings(findings, checks, complete);
    buildFilters(counts, findings.length);

    setStatus("");
    show("report", true);
    $("repHeadline").focus({ preventScroll: true });
    $("report").scrollIntoView({ behavior: smooth, block: "start" });
  }

  /* ---------- copy buttons and events ---------- */

  async function copyText(button, text) {
    const original = button.textContent;
    try {
      await navigator.clipboard.writeText(text);
      button.textContent = "Copied";
    } catch (e) {
      button.textContent = "Press and hold to copy";
    }
    setTimeout(function () { button.textContent = original; }, 1800);
  }

  document.addEventListener("click", function (event) {
    const button = event.target.closest("[data-copy],[data-copy-from]");
    if (!button) return;
    const text = button.dataset.copy || $(button.dataset.copyFrom).textContent;
    copyText(button, text);
  });

  $("scanForm").addEventListener("submit", function (event) {
    event.preventDefault();
    startScan();
  });
  $("verifyBtn").addEventListener("click", verifyNow);
  $("pdfBtn").addEventListener("click", function () { window.print(); });
  $("againBtn").addEventListener("click", function () {
    show("report", false);
    $("url").value = "";
    setStatus("");
    window.scrollTo(0, 0);
    $("url").focus();
  });

  if ("serviceWorker" in navigator) {
    window.addEventListener("load", function () {
      navigator.serviceWorker.register("/sw.js").catch(function () {});
    });
  }

  window.addEventListener("beforeprint", function () {
    applyFilter("all");
    document.querySelectorAll(".finding, .check").forEach(function (row) { row.open = true; });
  });
})();
