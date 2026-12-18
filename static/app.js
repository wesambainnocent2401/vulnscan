
const $ = id => document.getElementById(id);

const ORDER = ["critical", "high", "medium", "low"];

const LABEL = {
  critical: "Critical",
  high: "High",
  medium: "Medium",
  low: "Low"
};

let currentHost = "";
let timer = null;

const smooth = window.matchMedia("(prefers-reduced-motion: reduce)").matches
  ? "auto"
  : "smooth";


/* Basic page helpers */

function el(tag, cls, text) {
  const e = document.createElement(tag);

  if (cls) e.className = cls;
  if (text !== undefined) e.textContent = text;

  return e;
}

function show(id, on) {
  $(id).hidden = !on;
}

function setStatus(msg, isError) {
  const s = $("status");

  s.textContent = msg || "";
  s.className = isError ? "status error" : "status";
}

function cleanHost(u) {
  return u.trim()
    .replace(/^https?:\/\//i, "")
    .replace(/[\/?#].*$/, "")
    .toLowerCase();
}

async function api(path) {
  const r = await fetch(path);

  let data = {};

  try {
    data = await r.json();
  } catch (e) {
    data = {};
  }

  return {
    ok: r.ok,
    status: r.status,
    data: data
  };
}


/* Dashboard statistics */

function updateDashboardStats(data) {
  const cards = document.querySelectorAll(".stat-card");

  if (cards.length < 4) return;

  const findings = Array.isArray(data.findings)
    ? data.findings
    : [];

  const counts = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0
  };

  findings.forEach(f => {
    if (counts[f.risk] !== undefined) {
      counts[f.risk]++;
    }
  });

  const score = Number(data.score);

  const scoreValue = Number.isFinite(score)
    ? score + "/100"
    : "N/A";

  cards[0].querySelector(".stat-value").textContent = scoreValue;
  cards[0].querySelector("p").textContent = "Latest security score";

  cards[1].querySelector(".stat-value").textContent = String(findings.length);
  cards[1].querySelector("p").textContent = "Total security findings";

  cards[2].querySelector(".stat-value").textContent = String(counts.critical);
  cards[2].querySelector("p").textContent = "Critical findings detected";

  cards[3].querySelector(".stat-value").textContent = "Complete";
  cards[3].querySelector("p").textContent = "Latest scan completed";
}

function updateScanStatus(status, description) {
  const cards = document.querySelectorAll(".stat-card");

  if (cards.length < 4) return;

  cards[3].querySelector(".stat-value").textContent = status;
  cards[3].querySelector("p").textContent = description;
}


/* Loading indicator */

function beginLoading() {
  $("loadHost").textContent = currentHost;

  show("loading", true);

  $("scanBtn").disabled = true;

  updateScanStatus("Scanning", "Analysis in progress");

  let t = 0;

  $("elapsed").textContent = "0";

  clearInterval(timer);

  timer = setInterval(() => {
    t++;
    $("elapsed").textContent = String(t);
  }, 1000);
}

function endLoading() {
  clearInterval(timer);

  show("loading", false);

  $("scanBtn").disabled = false;
}


/* Start website scan */

async function startScan() {
  currentHost = cleanHost($("url").value);

  if (!currentHost) {
    setStatus(
      "Enter your website address first, for example yoursite.vercel.app.",
      true
    );

    return;
  }

  $("url").value = currentHost;

  setStatus("");

  show("verify", false);
  show("report", false);

  beginLoading();

  const q = encodeURIComponent(currentHost);

  let res;

  try {
    res = await api("/scan?url=" + q);
  } catch (e) {
    endLoading();

    updateScanStatus("Offline", "Could not reach the scanner");

    setStatus(
      "Could not reach the scanner. Check your connection and try again.",
      true
    );

    return;
  }

  endLoading();

  if (res.ok) {
    showReport(res.data);
    return;
  }

  if (res.status === 403) {
    try {
      await askVerification(q);
    } catch (e) {
      updateScanStatus("Error", "Verification unavailable");

      setStatus(
        "Could not contact the verification service. Try again.",
        true
      );
    }

    return;
  }

  if (res.status === 429) {
    updateScanStatus("Limited", "Hourly scan limit reached");

    setStatus(
      "You have reached the scan limit for this hour. Try again later.",
      true
    );

    return;
  }

  updateScanStatus("Failed", "Scan was not completed");

  setStatus(
    res.data.error || "The scan failed. Check the address and try again.",
    true
  );
}


/* Website ownership verification */

async function askVerification(q) {
  const s = await api("/verify/start?url=" + q);

  if (!s.ok) {
    setStatus(
      s.data.error || "Could not start verification.",
      true
    );

    return;
  }

  const link = "https://" + currentHost + "/vulnscan-verify.txt";

  $("token").textContent = s.data.token;

  $("fileLink").href = link;
  $("fileLink").textContent = link;

  show("verify", true);

  setStatus(
    "This site is not verified yet. Follow the steps below."
  );

  $("verify").scrollIntoView({
    behavior: smooth,
    block: "start"
  });
}

async function verifyNow() {
  $("verifyBtn").disabled = true;

  setStatus("Checking your file...");

  try {
    const v = await api(
      "/verify/check?url=" + encodeURIComponent(currentHost)
    );

    if (!v.data.verified) {
      setStatus(
        v.data.hint ||
        v.data.error ||
        "Verification failed. Check the file and try again.",
        true
      );

      return;
    }

    show("verify", false);

    setStatus("");

    $("verifyBtn").disabled = false;

    startScan();

  } catch (e) {
    setStatus(
      "Could not contact the verification service. Try again.",
      true
    );
  } finally {
    $("verifyBtn").disabled = false;
  }
}


/* Build the security report */

function showReport(d) {
  const findings = Array.isArray(d.findings)
    ? d.findings
    : [];

  const counts = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0
  };

  findings.forEach(f => {
    if (counts[f.risk] !== undefined) {
      counts[f.risk]++;
    }
  });

  const serious = counts.critical + counts.high;
  const minor = counts.medium + counts.low;

  let headline;

  if (serious > 0) {
    headline =
      "Fix " + serious + " serious " +
      (serious === 1 ? "problem" : "problems") +
      " first.";

  } else if (minor > 0) {
    headline =
      "No serious problems. " + minor +
      (minor === 1 ? " thing" : " things") +
      " to tidy up.";

  } else {
    headline = "No issues found by these checks.";
  }

  const band = d.score >= 90
    ? "strong"
    : d.score >= 70
      ? "fair"
      : d.score >= 50
        ? "weak"
        : "poor";

  $("repMeta").textContent =
    d.target + ", scanned " + new Date().toLocaleString();

  $("repHeadline").textContent = headline;

  $("repScoreLine").textContent =
    "Score " + d.score + " out of 100, rated " + band + ".";

  updateDashboardStats({
    score: d.score,
    findings: findings
  });

  /* Severity bar */

  const bar = $("sevbar");
  const legend = $("legend");

  bar.innerHTML = "";
  legend.innerHTML = "";

  const summary = [];

  ORDER.forEach(k => {
    if (!counts[k]) return;

    const seg = el("span", "seg sev-" + k);

    seg.style.flexGrow = String(counts[k]);

    bar.appendChild(seg);

    const li = el("li", "sev-" + k);

    li.appendChild(el("span", "dot"));

    li.appendChild(
      document.createTextNode(
        LABEL[k] + " " + counts[k]
      )
    );

    legend.appendChild(li);

    summary.push(counts[k] + " " + k);
  });

  if (!summary.length) {
    const seg = el("span", "seg sev-low");

    seg.style.flexGrow = "1";

    bar.appendChild(seg);

    summary.push("no issues");
  }

  bar.setAttribute(
    "aria-label",
    "Findings by severity: " + summary.join(", ")
  );

  /* Finding filters */

  buildFilters(counts, findings.length);

  /* Findings list */

  const box = $("findings");

  box.innerHTML = "";

  if (!findings.length) {
    box.appendChild(
      el(
        "p",
        "empty",
        "Your site passed every check VulnScan runs. " +
        "That does not make it unhackable, so keep your " +
        "software updated and scan again after big changes."
      )
    );
  }

  findings.forEach(f => {
    const risk = ORDER.includes(f.risk)
      ? f.risk
      : "low";

    const det = el("details", "finding sev-" + risk);

    det.dataset.risk = risk;

    if (risk === "critical" || risk === "high") {
      det.open = true;
    }

    const sum = el("summary");

    sum.appendChild(
      el("span", "sev", LABEL[risk])
    );

    sum.appendChild(
      el("span", "ftitle", f.title || "Security finding")
    );

    det.appendChild(sum);

    const body = el("div", "fbody");

    if (f.owasp) {
      body.appendChild(
        el("p", "owasp", "OWASP category: " + f.owasp)
      );
    }

    body.appendChild(
      el("h4", "lbl", "How attackers can abuse it")
    );

    body.appendChild(
      el("p", "", f.attack || "No additional explanation available.")
    );

    body.appendChild(
      el("h4", "lbl", "How to fix it")
    );

    body.appendChild(
      el("p", "", f.fix || "Review this finding and consult your website documentation.")
    );

    det.appendChild(body);

    box.appendChild(det);
  });

  setStatus("");

  show("report", true);

  $("repHeadline").focus({
    preventScroll: true
  });

  $("report").scrollIntoView({
    behavior: smooth,
    block: "start"
  });
}


/* Severity filters */

function buildFilters(counts, total) {
  const wrap = $("filters");

  wrap.innerHTML = "";

  if (total < 2) return;

  const make = (key, text) => {
    const b = el("button", "chip", text);

    b.type = "button";

    b.dataset.key = key;

    b.setAttribute(
      "aria-pressed",
      key === "all" ? "true" : "false"
    );

    b.addEventListener("click", () => {
      applyFilter(key);
    });

    wrap.appendChild(b);
  };

  make("all", "All " + total);

  ORDER.forEach(k => {
    if (counts[k]) {
      make(k, LABEL[k] + " " + counts[k]);
    }
  });
}

function applyFilter(key) {
  document.querySelectorAll("#filters .chip").forEach(b => {
    b.setAttribute(
      "aria-pressed",
      b.dataset.key === key ? "true" : "false"
    );
  });

  document.querySelectorAll(".finding").forEach(f => {
    f.hidden = !(
      key === "all" || f.dataset.risk === key
    );
  });
}


/* Copy verification information */

async function copyText(btn, text) {
  const old = btn.textContent;

  try {
    await navigator.clipboard.writeText(text);

    btn.textContent = "Copied";

  } catch (e) {
    btn.textContent = "Press and hold to copy";
  }

  setTimeout(() => {
    btn.textContent = old;
  }, 1800);
}

document.addEventListener("click", e => {
  const b = e.target.closest("[data-copy],[data-copy-from]");

  if (!b) return;

  const text = b.dataset.copy ||
    $(b.dataset.copyFrom).textContent;

  copyText(b, text);
});


/* Navigation */

document.querySelectorAll(".nav-link").forEach(link => {
  link.addEventListener("click", () => {
    document.querySelectorAll(".nav-link").forEach(item => {
      item.classList.remove("active");
    });

    link.classList.add("active");
  });
});


/* Form events */

$("scanForm").addEventListener("submit", e => {
  e.preventDefault();

  startScan();
});

$("verifyBtn").addEventListener("click", verifyNow);

$("pdfBtn").addEventListener("click", () => {
  window.print();
});

$("againBtn").addEventListener("click", () => {
  show("report", false);

  $("url").value = "";

  setStatus("");

  updateScanStatus("Ready", "Waiting for a website");

  window.scrollTo(0, 0);

  $("url").focus();
});


/* Prepare report for printing */

window.addEventListener("beforeprint", () => {
  applyFilter("all");

  document.querySelectorAll(".finding").forEach(f => {
    f.open = true;
  });
});
