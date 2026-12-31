(() => {
  "use strict";

  // In-memory state only (zero browser storage, zero cookies)
  let rawFiles = []; // [{ content, name }]; the name is shown on screen only and never sent
  let lastSanitize = null;
  // Viewer rows: [{ file, num, text }]; num is the line number in the ORIGINAL file
  let originalRows = [];
  let sanitizedRows = [];
  let shownRows = []; // what the viewer lists now: [{ san, orig }], one entry per row on screen
  let matchRows = []; // indexes into shownRows
  let currentMatch = -1; // index into matchRows
  let lastSanitizedText = "";
  let lastRestoredValues = [];
  let hasActiveSession = false;
  let hasRestored = false;
  let hideOriginals = false;
  let inputRevision = 0; // goes up whenever the input or its options change
  let sanitizedRevision = 0; // the revision the current result was made from
  let wipeCount = 0; // answers that arrive after a wipe are thrown away
  let viewMode = "sanitized"; // "sanitized" | "side" | "changes"
  let overriddenLines = new Set(); // "file_1:42"
  let targetLine = ""; // line opened with "Show line"
  let reviewStatusCells = new Map(); // line key -> table cell

  const el = (id) => document.getElementById(id);

  // The app's window prints a link with a new key at each start. The part after "#" never leaves the browser
  // by itself; the key is sent only in this header, and only to the app.
  const accessKey = new URLSearchParams(window.location.hash.slice(1)).get("key") || "";
  async function callApp(path, options = {}) {
    const resp = await fetch(path, { ...options, headers: { ...(options.headers || {}), "X-Access-Key": accessKey } });
    if (resp.status === 403) el("key-note").classList.remove("hidden");
    return resp;
  }
  // A new link opened in the same tab changes only the part after "#", which does not reload the page
  window.addEventListener("hashchange", () => window.location.reload());

  const dropZone = el("drop-zone");
  const fileInput = el("file-input");
  const filePills = el("file-pills");
  const rawTextarea = el("raw-input");
  const sensitiveWordsInput = el("sensitive-words");
  const maskDescToggle = el("mask-descriptions");
  const keepPrivateToggle = el("keep-private-ips");
  const privateNote = el("private-note");
  const modeSelect = el("mode-select");
  const tacNote = el("tac-note");
  const vendorBadge = el("vendor-badge");
  const statusMsg = el("status-msg");
  const stripLeakStatus = el("strip-leak-status");
  const sanitizeBtn = el("sanitize-btn");
  const wipeBtn = el("wipe-btn");
  const themeBtn = el("theme-btn");
  const aboutBtn = el("about-btn");
  const aboutCloseBtn = el("about-close-btn");
  const aboutPanel = el("about-panel");
  const versionBadge = el("version-badge");
  const aboutVersion = el("about-version");
  const footerVersion = el("footer-version");

  const navStep1 = el("nav-step-1");
  const navStep2 = el("nav-step-2");
  const navStep3 = el("nav-step-3");

  const hideOriginalsBtn = el("hide-originals-btn");
  const copyBundleBtn = el("copy-bundle-btn");
  const downloadAuditBtn = el("download-audit-btn");
  const leakBanner = el("leak-banner");
  const findingsBox = el("findings-box");
  const warningsBox = el("warnings-box");

  const viewSanitizedBtn = el("view-sanitized-btn");
  const viewSideBtn = el("view-side-btn");
  const viewChangesBtn = el("view-changes-btn");
  const viewerSearchInput = el("viewer-search");
  const viewerMatchCount = el("viewer-match-count");
  const viewerPrevBtn = el("viewer-prev-btn");
  const viewerNextBtn = el("viewer-next-btn");
  const viewerContent = el("viewer-content");
  const viewerOrigPane = el("viewer-orig-pane");
  const viewerOrigLines = el("viewer-orig-lines");
  const viewerSanLines = el("viewer-san-lines");

  const resultSummary = el("result-summary");

  const changeSummarySection = el("change-summary-section");
  const summaryFilterInput = el("summary-filter");
  const restorableOnlyToggle = el("restorable-only-toggle");
  const changeCategories = el("change-categories");
  const unchangedPanel = el("unchanged-panel");
  const unchangedCount = el("unchanged-count");
  const unchangedBody = el("unchanged-body");

  const aiInput = el("ai-input");
  const rehydrateBtn = el("rehydrate-btn");
  const copyRehydratedBtn = el("copy-rehydrated-btn");
  const restoredCountBadge = el("restored-count-badge");
  const rehydrateDisclaimer = el("rehydrate-disclaimer");
  const suggestionsBox = el("suggestions-box");
  const rehydrateWarnings = el("rehydrate-warnings");
  const rehydratedOutput = el("rehydrated-output");
  const restoredHiddenNote = el("restored-hidden-note");

  // Highlighting pattern for masked identifiers, secrets, and descriptions
  const HIGHLIGHT_RE =
    /(<(?:SECRET_REMOVED_\d+|SECRET_UNCOMPARABLE_\d+|DEFAULT_COMMUNITY_REMOVED|PRIVATE_KEY_REMOVED|CERTIFICATE_REMOVED|SENSITIVE_WORD_REMOVED)>|<DESC_\d+>|\b(?:NODE|VRF|VLAN|DOMAIN|USER|EMAIL|SERIAL|OBJ|POLICY|ACL|RMAP)_\d{3,}\b)/g;

  const CATEGORY_DEFS = [
    { key: "secrets", title: "Secrets & Credentials" },
    { key: "ips", title: "IP Addresses" },
    { key: "hostnames", title: "Hostnames" },
    { key: "vlans", title: "VLANs" },
    { key: "descriptions", title: "Descriptions" },
    { key: "domains", title: "Domains" },
    { key: "other", title: "Other Identifiers (VRFs, ASNs, MACs, Objects, Policies)" },
  ];

  // Plain names, for the screen only. The receipt and the copied bundle keep the internal ones.
  const VENDOR_NAMES = {
    cisco_ios: "Cisco IOS",
    fortigate: "FortiGate",
    exos: "Extreme EXOS",
    cisco_nxos: "Cisco NX-OS",
    cisco_asa: "Cisco ASA",
    cisco_ftd: "Cisco FTD",
    cisco_iosxr: "Cisco IOS XR (not supported)",
    junos: "Juniper Junos (not supported)",
    arista_eos: "Arista EOS (not supported)",
    unknown: "Not recognized",
  };
  const SUPPORTED_VENDORS = ["cisco_ios", "fortigate", "exos", "cisco_nxos", "cisco_asa", "cisco_ftd"];

  const TYPE_NAMES = {
    // Secrets
    secret_account_password: "Account password",
    secret_api_token: "API key or token",
    secret_bgp_md5: "BGP password",
    secret_certificate: "Certificate",
    secret_default_community: "Default SNMP community",
    secret_enable: "Enable password",
    secret_fhrp_auth: "HSRP/VRRP/GLBP password",
    secret_fortigate: "FortiGate password or key",
    secret_isis_password: "IS-IS password",
    secret_key: "Key",
    secret_key_value: "Password or key in text",
    secret_nhrp_auth: "NHRP password",
    secret_ntp_key: "NTP key",
    secret_ospf_auth: "OSPF password",
    secret_ospf_md5: "OSPF MD5 key",
    secret_password: "Password",
    secret_ppp_password: "PPP password",
    secret_private_key: "Private key",
    secret_propagated: "Repeat of a removed secret",
    secret_psk: "Pre-shared key",
    secret_routing_auth: "Routing protocol password",
    secret_sensitive_word: "Your sensitive word",
    secret_shared_secret: "RADIUS/TACACS shared secret",
    secret_snmp_community: "SNMP community",
    secret_snmpv3_auth: "SNMPv3 authentication password",
    secret_snmpv3_priv: "SNMPv3 privacy password",
    secret_url_password: "Password in a URL",
    secret_vtp_password: "VTP password",
    // Identifiers
    acl: "ACL name",
    asn: "AS number",
    description: "Description",
    domain: "Domain",
    email: "Email address",
    hostname: "Hostname",
    ipv4: "IPv4 address",
    ipv6: "IPv6 address",
    mac: "MAC address",
    object: "Object name",
    policy: "Policy name",
    route_map: "Route-map name",
    serial: "Serial number",
    username: "Username",
    vlan_name: "VLAN name",
    vrf: "VRF name",
    // Left unchanged
    broadcast_or_mask: "Broadcast address or mask",
    ipv6_reserved: "Reserved IPv6 address",
    link_local: "Link-local address",
    loopback: "Loopback address",
    mac_multicast: "Multicast or broadcast MAC",
    multicast: "Multicast address",
    netmask: "Subnet mask",
    private_block: "Whole private range",
    private_ipv4: "Private IPv4 address (kept)",
    software_version: "Software version",
    tunnel_key: "Tunnel key number",
    unspecified: "Unspecified address (0.0.0.0)",
    vlan_id: "VLAN ID",
    wildcard: "Wildcard mask",
    // Leak check reasons
    api_token_keyword: "Possible API key or token",
    community_keyword: "Possible SNMP community",
    fortigate_enc: "Possible FortiGate encrypted value",
    key_keyword: "Possible key",
    password_hash: "Possible password hash",
    password_keyword: "Possible password",
    possible_name_remaining: "Possible original name still there",
    private_key_header: "Possible private key",
    random_value: "Long random-looking value",
    secret_keyword: "Possible secret",
    secret_leak: "Removed secret still there",
    unclosed_banner: "Banner has no end",
    unsupported_vendor: "Vendor not supported, secrets may remain",
  };

  function typeName(type) {
    const t = String(type || "");
    if (Object.hasOwn(TYPE_NAMES, t)) return TYPE_NAMES[t];
    if (t.endsWith("_line")) return `${typeName(t.slice(0, -5))} (continued)`;
    const left = /^original_(.+)_remaining$/.exec(t);
    if (left) return `Original value still there: ${typeName(left[1])}`;
    const words = t.replace(/_/g, " ");
    return words.charAt(0).toUpperCase() + words.slice(1);
  }

  function vendorName(vendor) {
    return Object.hasOwn(VENDOR_NAMES, vendor) ? VENDOR_NAMES[vendor] : vendor;
  }

  function classifyCategory(changeType) {
    const t = String(changeType || "").toLowerCase();
    if (t.startsWith("secret")) return "secrets";
    if (t === "ipv4" || t === "ipv6") return "ips";
    if (t === "hostname") return "hostnames";
    if (t === "vlan_name" || t.includes("vlan")) return "vlans";
    if (t.startsWith("description")) return "descriptions";
    if (t === "domain" || t === "vtp_domain") return "domains";
    return "other";
  }

  function updateStepNav() {
    [navStep1, navStep2, navStep3].forEach((n) => {
      n.classList.remove("active", "completed");
    });
    if (!hasActiveSession) {
      navStep1.classList.add("active");
    } else if (!hasRestored) {
      navStep1.classList.add("completed");
      navStep2.classList.add("active");
    } else {
      navStep1.classList.add("completed");
      navStep2.classList.add("completed");
      navStep3.classList.add("active");
    }
  }

  function setStripLeak(state, label) {
    stripLeakStatus.textContent = "";
    stripLeakStatus.className = "strip-pill";
    const dot = document.createElement("span");
    dot.className = "dot";
    if (state === "ok") {
      dot.classList.add("dot-ok");
      stripLeakStatus.classList.add("mode-pill");
    } else if (state === "danger") {
      dot.classList.add("dot-danger");
      stripLeakStatus.classList.add("danger-pill");
    } else {
      dot.classList.add("dot-idle");
    }
    stripLeakStatus.appendChild(dot);
    stripLeakStatus.appendChild(document.createTextNode(" " + label));
  }

  // Warn before exit if a session map is active in memory
  window.addEventListener("beforeunload", (event) => {
    if (hasActiveSession) {
      event.preventDefault();
      event.returnValue = "";
    }
  });

  // Theme toggle (in-memory only)
  themeBtn.addEventListener("click", () => {
    const isLight = document.documentElement.getAttribute("data-theme") === "light";
    if (isLight) {
      document.documentElement.removeAttribute("data-theme");
      themeBtn.textContent = "Light Mode";
    } else {
      document.documentElement.setAttribute("data-theme", "light");
      themeBtn.textContent = "Dark Mode";
    }
  });

  // About drawer
  aboutBtn.addEventListener("click", () => aboutPanel.classList.toggle("hidden"));
  aboutCloseBtn.addEventListener("click", () => aboutPanel.classList.add("hidden"));

  // Inline help (?) toggles
  document.querySelectorAll(".help-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      const targetId = btn.getAttribute("data-help-target");
      const box = targetId ? el(targetId) : null;
      if (!box) return;
      const isHidden = box.classList.toggle("hidden");
      btn.setAttribute("aria-expanded", String(!isHidden));
    });
  });

  // Sync version from /info
  callApp("/info")
    .then((r) => (r.ok ? r.json() : null))
    .then((info) => {
      if (info && info.tool_version) {
        const ver = `v${info.tool_version}`;
        versionBadge.textContent = ver;
        aboutVersion.textContent = ver;
        footerVersion.textContent = ver;
      }
    })
    .catch(() => {});

  function setStatus(msg, kind = "") {
    statusMsg.textContent = msg;
    statusMsg.className = "badge" + (kind ? ` ${kind}` : "");
  }

  function isStale() {
    return Boolean(lastSanitize) && inputRevision !== sanitizedRevision;
  }

  function inputChanged() {
    inputRevision += 1;
    if (!lastSanitize) return;
    updateLeakStatus();
    setStatus("Input changed, sanitize again", "warn");
  }

  function debounce(fn, ms) {
    let timer = 0;
    return () => {
      clearTimeout(timer);
      timer = setTimeout(fn, ms);
    };
  }

  function renderFilePills() {
    filePills.textContent = "";
    rawFiles.forEach((f, idx) => {
      const pill = document.createElement("span");
      pill.className = "badge file-pill";
      const label = document.createElement("span");
      label.textContent = `file_${idx + 1}`;
      pill.appendChild(label);
      if (!hideOriginals) {
        const name = document.createElement("span");
        name.className = "file-name";
        name.textContent = f.name;
        pill.appendChild(name);
      }
      const remove = document.createElement("button");
      remove.type = "button";
      remove.className = "file-remove";
      remove.textContent = "×";
      remove.title = `Remove file_${idx + 1}`;
      remove.setAttribute("aria-label", `Remove file_${idx + 1}`);
      remove.addEventListener("click", () => {
        rawFiles.splice(idx, 1);
        showInput();
        inputChanged();
        if (!lastSanitize) setStatus(rawFiles.length ? `Loaded ${rawFiles.length} file(s)` : "Ready", rawFiles.length ? "ok" : "");
      });
      pill.appendChild(remove);
      filePills.appendChild(pill);
    });
  }

  // A text box holding many megabytes makes the whole page slow, so big input is previewed
  const EDITABLE_CHARS = 1000000;
  const PREVIEW_CHARS = 50000;

  function showInput() {
    const text = rawFiles
      .map((f, i) => (rawFiles.length > 1 ? `=== file_${i + 1} ===\n${f.content}` : f.content))
      .join("\n\n");
    const big = text.length > EDITABLE_CHARS;
    rawTextarea.readOnly = big;
    rawTextarea.value = big
      ? `[Preview only: the first part of ${(text.length / 1e6).toFixed(1)} MB. Everything is sanitized. To change it, edit the file and add it again.]\n\n` +
        text.slice(0, PREVIEW_CHARS)
      : text;
    renderFilePills();
  }

  // Put an edit of the text box back into the files it shows
  function readEditedInput() {
    const value = rawTextarea.value;
    if (rawFiles.length === 0) return; // plain pasted text
    if (!value.trim()) {
      rawFiles = [];
    } else if (rawFiles.length === 1) {
      rawFiles[0].content = value;
      return;
    } else {
      const heads = value.match(/^=== file_\d+ ===$/gm) || [];
      const parts = value.split(/^=== file_\d+ ===\n/m);
      const intact =
        heads.length === rawFiles.length &&
        parts.length === heads.length + 1 &&
        parts[0] === "" &&
        heads.every((h, i) => h === `=== file_${i + 1} ===`);
      if (intact) {
        rawFiles.forEach((f, i) => {
          const part = i < rawFiles.length - 1 ? parts[i + 1].replace(/\n\n$/, "") : parts[i + 1];
          // The text box changes line endings; keep the file as it was unless it was edited
          if (part !== f.content.replace(/\r\n?/g, "\n")) f.content = part;
        });
        return;
      }
      rawFiles = []; // a file header was changed: treat the box as one pasted text
    }
    renderFilePills();
  }

  function loadDroppedFiles(fileList) {
    const wipes = wipeCount;
    const readers = Array.from(fileList).map(
      (file) =>
        new Promise((resolve) => {
          const reader = new FileReader();
          reader.onload = () => resolve({ name: file.name, content: String(reader.result || "") });
          reader.onerror = () => resolve({ name: file.name, content: "" });
          reader.readAsText(file);
        })
    );
    Promise.all(readers).then((loaded) => {
      if (wipes !== wipeCount) return;
      const next = rawFiles.slice();
      // Text that was pasted before the first file stays, as a file of its own
      if (next.length === 0 && rawTextarea.value.trim()) next.push({ name: "pasted text", content: rawTextarea.value });
      let added = 0;
      let repeated = 0;
      let empty = 0;
      loaded.forEach((f) => {
        if (!f.content) empty += 1;
        else if (next.some((x) => x.name === f.name && x.content === f.content)) repeated += 1;
        else {
          next.push(f);
          added += 1;
        }
      });
      const notes = [];
      if (repeated) notes.push(`${repeated} already added`);
      if (empty) notes.push(`${empty} empty or unreadable`);
      if (added) {
        rawFiles = next;
        showInput();
        inputChanged();
      }
      if (notes.length) setStatus(`Added ${added} file(s), ${notes.join(", ")}`, "warn");
      else if (!lastSanitize) setStatus(`Loaded ${rawFiles.length} file(s)`, "ok");
    });
  }

  dropZone.addEventListener("dragover", (e) => {
    e.preventDefault();
    dropZone.classList.add("dragover");
  });
  dropZone.addEventListener("dragleave", () => dropZone.classList.remove("dragover"));
  dropZone.addEventListener("drop", (e) => {
    e.preventDefault();
    dropZone.classList.remove("dragover");
    if (e.dataTransfer && e.dataTransfer.files) loadDroppedFiles(e.dataTransfer.files);
  });
  fileInput.addEventListener("change", () => {
    if (fileInput.files && fileInput.files.length > 0) loadDroppedFiles(fileInput.files);
    fileInput.value = ""; // lets the same file be chosen again after it was removed
  });
  rawTextarea.addEventListener("input", () => {
    readEditedInput();
    inputChanged();
  });
  sensitiveWordsInput.addEventListener("input", inputChanged);
  maskDescToggle.addEventListener("change", inputChanged);

  function showMode() {
    const tac = modeSelect.value === "tac";
    tacNote.classList.toggle("hidden", !tac);
    maskDescToggle.disabled = tac; // TAC mode keeps descriptions
    keepPrivateToggle.disabled = tac; // and every address
    privateNote.classList.toggle("hidden", tac || !keepPrivateToggle.checked);
  }
  keepPrivateToggle.addEventListener("change", () => {
    showMode();
    inputChanged();
  });
  modeSelect.addEventListener("change", () => {
    showMode();
    inputChanged();
  });

  // The mode the result on screen was made with, whatever the selector says now
  function isTacResult() {
    return Boolean(lastSanitize) && lastSanitize.mode === "tac";
  }
  function keptPrivate(data) {
    return data.mode !== "tac" && data.private_ipv4_kept === true;
  }
  rawTextarea.addEventListener("keydown", (event) => {
    if ((event.ctrlKey || event.metaKey) && event.key === "Enter") {
      event.preventDefault();
      if (!sanitizeBtn.disabled) sanitizeBtn.click();
    }
  });

  // Safe DOM highlighting using textContent nodes only
  function appendHighlightedLine(container, lineText) {
    let lastIndex = 0;
    HIGHLIGHT_RE.lastIndex = 0;
    let m;
    while ((m = HIGHLIGHT_RE.exec(lineText)) !== null) {
      if (m.index > lastIndex) {
        container.appendChild(document.createTextNode(lineText.slice(lastIndex, m.index)));
      }
      const token = m[0];
      const span = document.createElement("span");
      span.textContent = token;
      if (token.startsWith("<SECRET") || token.startsWith("<DEFAULT_") || token.startsWith("<PRIVATE_") || token.startsWith("<CERTIFICATE_") || token.startsWith("<SENSITIVE_")) {
        span.className = "hl-secret";
      } else if (token.startsWith("<DESC_")) {
        span.className = "hl-desc";
      } else {
        span.className = "hl-token";
      }
      container.appendChild(span);
      lastIndex = m.index + token.length;
    }
    if (lastIndex < lineText.length) {
      container.appendChild(document.createTextNode(lineText.slice(lastIndex)));
    }
  }

  function lineKey(x) {
    return `${x.file_label}:${x.line_number}`;
  }

  function flaggedLines() {
    return lastSanitize ? lastSanitize.leak_check.flagged_lines || [] : [];
  }

  function buildRows(files, multi, numbersOf, headOf, changedSet, flaggedSet) {
    const rows = [];
    files.forEach((f, i) => {
      const file = `file_${i + 1}`;
      if (multi) rows.push({ file, num: null, text: headOf(f, i), changed: false, flagged: false });
      const numbers = numbersOf(f);
      f.content.split(/\r\n|\r|\n/).forEach((text, idx) => {
        const num = numbers ? numbers[idx] : idx + 1;
        const key = `${file}:${num}`;
        rows.push({ file, num, text, changed: changedSet.has(key), flagged: flaggedSet.has(key) });
      });
    });
    return rows;
  }

  // Pair each original line with its sanitized line. Removed blocks leave gaps on the right.
  function pairRows() {
    const out = [];
    let s = 0;
    originalRows.forEach((orig) => {
      const san = sanitizedRows[s];
      const same = san && san.file === orig.file && san.num === orig.num;
      out.push({ orig, san: same ? san : null });
      if (same) s += 1;
    });
    for (; s < sanitizedRows.length; s += 1) out.push({ orig: null, san: sanitizedRows[s] });
    return out;
  }

  const ROW_HEIGHT = 22; // must match .code-line in styles.css
  const EXTRA_ROWS = 15; // drawn above and below the visible part

  function makePane(box, side, highlight) {
    const spacer = document.createElement("div");
    spacer.className = "code-spacer";
    const view = document.createElement("div");
    view.className = "code-window";
    spacer.appendChild(view);
    box.appendChild(spacer);
    return { box, spacer, view, side, highlight, from: -1, to: -1, echo: null };
  }

  const origPane = makePane(viewerOrigLines, "orig", false);
  const sanPane = makePane(viewerSanLines, "san", true);

  function sideShown() {
    return viewMode === "side" && !hideOriginals;
  }

  function buildRowElement(r, highlight, isMatch, isCurrent) {
    const row = document.createElement("div");
    row.className = "code-line";
    if (!r) {
      row.classList.add("is-gap");
      row.title = "Part of a removed or masked block";
      return row;
    }
    const isHead = r.num === null;
    if (isHead) row.classList.add("is-file-head");
    if (r.changed) row.classList.add("is-changed");
    if (r.flagged) row.classList.add("is-flagged");
    if (isMatch) row.classList.add("is-match");
    if (isCurrent) row.classList.add("is-current");
    if (!isHead && `${r.file}:${r.num}` === targetLine) row.classList.add("is-target");

    const num = document.createElement("span");
    num.className = "line-num";
    num.textContent = isHead ? "" : String(r.num);
    const content = document.createElement("span");
    content.className = "line-text";
    if (highlight) appendHighlightedLine(content, r.text);
    else content.textContent = r.text;
    row.appendChild(num);
    row.appendChild(content);
    return row;
  }

  function paintPane(pane, force) {
    const first = Math.floor(pane.box.scrollTop / ROW_HEIGHT);
    const visible = Math.ceil((pane.box.clientHeight || 410) / ROW_HEIGHT);
    const from = Math.max(0, first - EXTRA_ROWS);
    const to = Math.min(shownRows.length, first + visible + EXTRA_ROWS);
    if (!force && from === pane.from && to === pane.to) return;
    pane.from = from;
    pane.to = to;
    const current = currentMatch >= 0 ? matchRows[currentMatch] : -1;
    const matches = new Set(matchRows.length ? matchRows.filter((i) => i >= from && i < to) : []);
    const frag = document.createDocumentFragment();
    for (let i = from; i < to; i += 1) {
      frag.appendChild(buildRowElement(shownRows[i][pane.side], pane.highlight, matches.has(i), i === current));
    }
    pane.view.textContent = "";
    pane.view.appendChild(frag);
    pane.view.style.transform = `translateY(${from * ROW_HEIGHT}px)`;
  }

  function paintViewer() {
    paintPane(sanPane, true);
    if (sideShown()) paintPane(origPane, true);
    else origPane.view.textContent = "";
  }

  // Scroll from code. The pane remembers it, so the scroll event that follows is not
  // mistaken for the user and cannot pull the other pane back.
  function movePane(pane, top, left) {
    const box = pane.box;
    if (box.scrollTop === top && box.scrollLeft === left) return;
    box.scrollTop = top;
    box.scrollLeft = left;
    pane.echo = { top: box.scrollTop, left: box.scrollLeft };
  }

  // Both panes list the same rows at the same size, so one position fits both
  function followScroll(from, to) {
    from.box.addEventListener("scroll", () => {
      paintPane(from, false);
      const echo = from.echo;
      from.echo = null;
      if (!sideShown()) return;
      if (echo && echo.top === from.box.scrollTop && echo.left === from.box.scrollLeft) return;
      movePane(to, from.box.scrollTop, from.box.scrollLeft);
      paintPane(to, false);
    });
  }
  followScroll(sanPane, origPane);
  followScroll(origPane, sanPane);

  function movePanes(top) {
    movePane(sanPane, top, sanPane.box.scrollLeft);
    if (sideShown()) movePane(origPane, sanPane.box.scrollTop, sanPane.box.scrollLeft);
  }

  function scrollToRow(index) {
    movePanes(Math.max(0, index * ROW_HEIGHT - (sanPane.box.clientHeight - ROW_HEIGHT) / 2));
  }

  function isRowVisible(index) {
    const top = index * ROW_HEIGHT;
    return top >= sanPane.box.scrollTop && top + ROW_HEIGHT <= sanPane.box.scrollTop + sanPane.box.clientHeight;
  }

  function showMatchCount() {
    const n = matchRows.length;
    viewerMatchCount.textContent = n > 0 ? `${currentMatch + 1} of ${n}` : "0 matches";
    viewerPrevBtn.disabled = n === 0;
    viewerNextBtn.disabled = n === 0;
  }

  function findMatches() {
    const query = (viewerSearchInput.value || "").trim().toLowerCase();
    const side = sideShown();
    const hit = (r) => Boolean(r) && r.text.toLowerCase().includes(query);
    matchRows = [];
    if (query) {
      shownRows.forEach((r, i) => {
        if (hit(r.san) || (side && hit(r.orig))) matchRows.push(i);
      });
    }
    currentMatch = -1;
  }

  function goToMatch(position) {
    const n = matchRows.length;
    currentMatch = n ? (position + n) % n : -1;
    if (n && !isRowVisible(matchRows[currentMatch])) scrollToRow(matchRows[currentMatch]);
    showMatchCount();
    paintViewer();
  }

  function searchViewer() {
    const top = Math.floor(sanPane.box.scrollTop / ROW_HEIGHT);
    findMatches();
    goToMatch(Math.max(0, matchRows.findIndex((i) => i >= top)));
  }

  function widestRow() {
    let widest = 0;
    shownRows.forEach((r) => {
      [r.san, sideShown() ? r.orig : null].forEach((x) => {
        if (!x || x.text.length * 8 <= widest) return;
        const tabs = x.text.split("\t").length - 1;
        const wide = x.text.length - x.text.replace(/[^\x00-\xff]/g, "").length;
        widest = Math.max(widest, x.text.length + tabs * 7 + wide);
      });
    });
    return widest;
  }

  function renderViewer() {
    // Stay on the same line when the view changes
    const topRow = shownRows[Math.round(sanPane.box.scrollTop / ROW_HEIGHT)];
    const topLine = topRow ? topRow.san || topRow.orig : null;
    const side = sideShown();

    [
      [viewSanitizedBtn, "sanitized"],
      [viewSideBtn, "side"],
      [viewChangesBtn, "changes"],
    ].forEach(([btn, mode]) => {
      btn.classList.toggle("active", viewMode === mode);
      btn.setAttribute("aria-selected", String(viewMode === mode));
    });
    viewerContent.classList.toggle("side-by-side", side);
    viewerOrigPane.classList.toggle("hidden", !side);

    if (side) {
      shownRows = pairRows();
    } else {
      const rows = viewMode === "changes" ? sanitizedRows.filter((r) => r.num === null || r.changed || r.flagged) : sanitizedRows;
      shownRows = rows.map((san) => ({ san, orig: null }));
    }

    const width = `calc(${widestRow()}ch + 140px)`;
    [origPane, sanPane].forEach((p) => {
      p.spacer.style.height = `${shownRows.length * ROW_HEIGHT}px`;
      p.spacer.style.width = width;
    });

    if (topLine && topLine.num !== null) {
      const at = shownRows.findIndex((r) => {
        const x = r.san || r.orig;
        return x.file === topLine.file && x.num !== null && x.num >= topLine.num;
      });
      movePanes(Math.max(0, at) * ROW_HEIGHT);
    }
    findMatches();
    if (matchRows.length) currentMatch = 0;
    showMatchCount();
    paintViewer();
  }

  [
    [viewSanitizedBtn, "sanitized"],
    [viewSideBtn, "side"],
    [viewChangesBtn, "changes"],
  ].forEach(([btn, mode]) => {
    btn.addEventListener("click", () => {
      viewMode = mode;
      renderViewer();
    });
  });
  viewerSearchInput.addEventListener("input", debounce(searchViewer, 120));
  viewerSearchInput.addEventListener("keydown", (event) => {
    if (event.key !== "Enter") return;
    event.preventDefault();
    goToMatch(currentMatch + (event.shiftKey ? -1 : 1));
  });
  viewerPrevBtn.addEventListener("click", () => goToMatch(currentMatch - 1));
  viewerNextBtn.addEventListener("click", () => goToMatch(currentMatch + 1));

  function pendingCount() {
    return flaggedLines().filter((f) => !overriddenLines.has(lineKey(f))).length;
  }

  // Single source of truth for the banner, status strip and export buttons
  function updateLeakStatus() {
    const ready = Boolean(lastSanitize);
    const total = flaggedLines().length;
    const pending = pendingCount();
    const unlocked = ready && !isStale() && (lastSanitize.leak_check.passed || (total > 0 && pending === 0));
    copyBundleBtn.disabled = !unlocked;
    downloadAuditBtn.disabled = !unlocked;
    if (!ready) return;

    if (isStale()) {
      leakBanner.textContent =
        "Input changed: the result below is out of date. Sanitize again to unlock copy and export.";
      leakBanner.className = "banner warn";
      setStripLeak("idle", "Leak Check: Out of date");
    } else if (lastSanitize.leak_check.passed) {
      leakBanner.textContent = isTacResult()
        ? "Secret check PASSED (0 findings). Real IP addresses and names are still in this output: for vendor TAC only. Human verification is still required."
        : keptPrivate(lastSanitize)
          ? "Leak check PASSED (0 findings). Real private IPv4 addresses were kept, as you chose. Human verification is still required."
          : "Leak check PASSED (0 findings). Human verification is still required.";
      const places = reviewWarnings().length;
      if (places > 0) {
        leakBanner.textContent += ` Before you copy, check the output that the tool does not recognise: see "Needs review" below.`;
      }
      leakBanner.className = "banner ok";
      setStripLeak("ok", "Leak Check: Passed (0)");
    } else if (pending > 0) {
      leakBanner.textContent =
        `Leak check BLOCKED: ${pending} of ${total} flagged item(s) still need review. Copy and export stay locked until each one is overridden or fixed.`;
      leakBanner.className = "banner danger";
      setStripLeak("danger", `Leak Check: Blocked (${pending} of ${total})`);
    } else {
      leakBanner.textContent =
        `Export unlocked by override: you accepted all ${total} flagged item(s). They are exported as shown in the viewer, and listed in the receipt when you download it.`;
      leakBanner.className = "banner warn";
      setStripLeak("idle", `Leak Check: Overridden (${total})`);
    }
    reviewStatusCells.forEach((cell, key) => {
      cell.textContent = overriddenLines.has(key) ? "Overridden" : "Needs review";
    });
  }

  function showLine(key) {
    targetLine = key;
    if (viewMode === "side" && hideOriginals) viewMode = "sanitized";
    renderViewer();
    const at = shownRows.findIndex((r) => r.san && lineKey({ file_label: r.san.file, line_number: r.san.num }) === key);
    if (at >= 0) scrollToRow(at);
    paintViewer();
    viewerContent.scrollIntoView({ block: "center" });
  }

  function reasonText(f) {
    return f.finding_types.map(typeName).join(", ");
  }

  function renderFindings() {
    findingsBox.textContent = "";
    flaggedLines().forEach((f) => {
      const key = lineKey(f);
      const row = document.createElement("div");
      row.className = "finding-row";

      const txt = document.createElement("span");
      txt.className = "finding-text";
      const wholeFile = f.line_number === 0; // the finding is about the file, not about one line
      const place = wholeFile ? `${f.file_label} (whole file)` : `${f.file_label} line ${f.line_number}`;
      txt.textContent = `${place}: ${reasonText(f)}`;
      txt.title = f.details.join(" ");

      const showBtn = document.createElement("button");
      showBtn.type = "button";
      showBtn.className = "small";
      showBtn.textContent = "Show line";
      showBtn.setAttribute("aria-label", `Show ${place} in the viewer`);
      showBtn.addEventListener("click", () => showLine(key));

      const label = document.createElement("label");
      label.className = "inline";
      const cb = document.createElement("input");
      cb.type = "checkbox";
      cb.checked = overriddenLines.has(key);
      cb.setAttribute("aria-label", `Override ${place}`);
      cb.addEventListener("change", () => {
        if (cb.checked) overriddenLines.add(key);
        else overriddenLines.delete(key);
        row.classList.toggle("is-overridden", cb.checked);
        updateLeakStatus();
      });
      label.appendChild(cb);
      label.appendChild(document.createTextNode(wholeFile ? " I read it and accept the risk" : " Override"));

      row.appendChild(txt);
      if (!wholeFile) row.appendChild(showBtn);
      row.appendChild(label);
      findingsBox.appendChild(row);
    });
    updateLeakStatus();
  }

  function reviewWarnings() {
    return ((lastSanitize && lastSanitize.warnings) || []).filter((w) => String(w).includes("Needs review:"));
  }

  function renderWarnings(warnings) {
    warningsBox.textContent = "";
    (warnings || []).forEach((w) => {
      const li = document.createElement("li");
      li.textContent = w;
      warningsBox.appendChild(li);
    });
  }

  function countOf(n, word) {
    return `${n} ${word}${n === 1 ? "" : "s"}`;
  }

  function renderResultSummary(data) {
    // Follow-up lines of a removed block are listed as changes but are not extra items
    const changes = (data.change_summary || []).filter((c) => !String(c.change_type).endsWith("_line"));
    const secretCount = changes.filter((c) => String(c.change_type || "").startsWith("secret")).length;
    resultSummary.textContent = [
      data.mode === "tac" ? "TAC mode: real IPs and names kept" : `${countOf(changes.length - secretCount, "identifier")} masked`,
      `${countOf(secretCount, "secret")} removed`,
      countOf((data.files || []).length, "file"),
      ...(keptPrivate(data) ? ["private IPs kept"] : []),
    ].join(" · ");
    resultSummary.classList.remove("hidden");
  }

  // Lines that may still hold a secret. Their text is never repeated here.
  function renderReviewCategory(changes, query) {
    reviewStatusCells = new Map();
    const rows = flaggedLines().map((f) => ({
      key: lineKey(f),
      cols: [f.file_label, f.line_number === 0 ? "Whole file" : String(f.line_number), reasonText(f), "Flagged by the leak check, not fully masked"],
    }));
    (changes || [])
      .filter((ch) => ch.needs_review)
      .forEach((ch) => {
        rows.push({
          key: null,
          cols: [ch.file_label, String(ch.line_number), typeName(ch.change_type), "Removed, but the value could not be decoded"],
        });
      });
    const shown = rows.filter((r) => !query || `needs review ${r.cols.join(" ")}`.toLowerCase().includes(query));
    if (shown.length === 0) return;

    const details = document.createElement("details");
    details.className = "cat-panel review-panel";
    details.open = true;
    const summary = document.createElement("summary");
    summary.className = "cat-summary";
    const title = document.createElement("span");
    title.textContent = "Needs Review";
    const count = document.createElement("span");
    count.className = "badge warn";
    count.textContent = String(shown.length);
    summary.appendChild(title);
    summary.appendChild(count);
    details.appendChild(summary);

    const wrap = document.createElement("div");
    wrap.className = "table-wrap";
    wrap.style.borderTop = "1px solid var(--border)";
    const table = document.createElement("table");
    const thead = document.createElement("thead");
    const hrow = document.createElement("tr");
    ["File", "Line", "Reason", "Result", "Status"].forEach((h) => {
      const th = document.createElement("th");
      th.textContent = h;
      hrow.appendChild(th);
    });
    thead.appendChild(hrow);
    table.appendChild(thead);
    const tbody = document.createElement("tbody");
    shown.forEach((r) => {
      const tr = document.createElement("tr");
      r.cols.forEach((val) => {
        const td = document.createElement("td");
        td.textContent = val;
        tr.appendChild(td);
      });
      const status = document.createElement("td");
      status.textContent = "Needs review (not blocking)";
      if (r.key) {
        status.textContent = overriddenLines.has(r.key) ? "Overridden" : "Needs review";
        reviewStatusCells.set(r.key, status);
      }
      tr.appendChild(status);
      tbody.appendChild(tr);
    });
    table.appendChild(tbody);
    wrap.appendChild(table);
    details.appendChild(wrap);
    changeCategories.appendChild(details);
  }

  const TABLE_PAGE = 200;

  // Draw the first rows of a table, with a button for more
  function fillTable(tbody, wrap, items, toCells, monoFrom) {
    const old = wrap.querySelector(".more-btn");
    if (old) old.remove();
    tbody.textContent = "";
    let shown = 0;
    const more = document.createElement("button");
    more.type = "button";
    more.className = "small more-btn";
    const addPage = (size) => {
      const frag = document.createDocumentFragment();
      items.slice(shown, shown + size).forEach((item) => {
        const tr = document.createElement("tr");
        toCells(item).forEach((val, idx) => {
          const td = document.createElement("td");
          td.textContent = val;
          if (monoFrom.includes(idx)) td.className = "mono";
          tr.appendChild(td);
        });
        frag.appendChild(tr);
      });
      tbody.appendChild(frag);
      shown = Math.min(items.length, shown + size);
      const left = items.length - shown;
      if (left === 0) more.remove();
      else more.textContent = `Show ${Math.min(left, TABLE_PAGE * 5)} more (${left} not shown)`;
    };
    if (items.length > TABLE_PAGE) wrap.appendChild(more);
    more.addEventListener("click", () => addPage(TABLE_PAGE * 5));
    addPage(TABLE_PAGE);
  }

  function changeCells(ch) {
    return [
      ch.file_label,
      String(ch.line_number),
      typeName(ch.change_type) + (ch.needs_review ? " (Needs review)" : ""),
      ch.original === null || ch.original === undefined ? "[SECRET REDACTED]" : ch.original,
      ch.replacement,
      ch.restorable ? "Yes" : "No",
    ];
  }

  function unchangedCells(u) {
    return [u.file_label, String(u.line_number), typeName(u.value_type), u.value];
  }

  function renderChangeSummary(changes, unchanged) {
    const query = (summaryFilterInput.value || "").trim().toLowerCase();
    const restorableOnly = restorableOnlyToggle.checked;

    const grouped = {};
    CATEGORY_DEFS.forEach((d) => {
      grouped[d.key] = [];
    });

    (changes || []).forEach((ch) => {
      if (restorableOnly && !ch.restorable) return;
      if (query && !changeCells(ch).some((c) => c.toLowerCase().includes(query))) return;
      grouped[classifyCategory(ch.change_type)].push(ch);
    });

    changeCategories.textContent = "";
    renderReviewCategory(changes, query);
    CATEGORY_DEFS.forEach((def) => {
      const rows = grouped[def.key];
      if (rows.length === 0) return;

      const details = document.createElement("details");
      details.className = "cat-panel";
      if (query || def.key === "secrets") {
        details.open = true;
      }

      const summary = document.createElement("summary");
      summary.className = "cat-summary";
      const titleSpan = document.createElement("span");
      titleSpan.textContent = def.title;
      const countSpan = document.createElement("span");
      countSpan.className = "badge version";
      countSpan.textContent = String(rows.length);
      summary.appendChild(titleSpan);
      summary.appendChild(countSpan);
      details.appendChild(summary);

      const wrap = document.createElement("div");
      wrap.className = "table-wrap";
      wrap.style.borderTop = "1px solid var(--border)";

      const table = document.createElement("table");
      const thead = document.createElement("thead");
      const hrow = document.createElement("tr");
      ["File", "Line", "Type", "Original (secrets never shown)", "New Value", "Restorable"].forEach((h) => {
        const th = document.createElement("th");
        th.textContent = h;
        hrow.appendChild(th);
      });
      thead.appendChild(hrow);
      table.appendChild(thead);

      const tbody = document.createElement("tbody");
      table.appendChild(tbody);
      wrap.appendChild(table);
      fillTable(tbody, wrap, rows, changeCells, [3, 4]);

      details.appendChild(wrap);
      changeCategories.appendChild(details);
    });

    if (!changeCategories.firstChild) {
      const empty = document.createElement("p");
      empty.className = "muted";
      empty.textContent = (changes || []).length > 0 ? "No changes match this filter." : "Nothing was changed.";
      changeCategories.appendChild(empty);
    }

    const uList = unchanged || [];
    unchangedPanel.classList.toggle("hidden", uList.length === 0);
    unchangedCount.textContent = String(uList.length);
    fillTable(unchangedBody, unchangedBody.closest(".table-wrap"), uList, unchangedCells, [3]);
  }

  summaryFilterInput.addEventListener("input", debounce(() => {
    if (lastSanitize) renderChangeSummary(lastSanitize.change_summary, lastSanitize.unchanged);
  }, 150));
  restorableOnlyToggle.addEventListener("change", () => {
    if (lastSanitize) renderChangeSummary(lastSanitize.change_summary, lastSanitize.unchanged);
  });

  function applyHideOriginals() {
    if (hideOriginals) {
      changeSummarySection.classList.add("hidden");
      rawTextarea.classList.add("hidden");
      sensitiveWordsInput.classList.add("hidden");
      hideOriginalsBtn.textContent = "Show Originals";
    } else {
      changeSummarySection.classList.remove("hidden");
      rawTextarea.classList.remove("hidden");
      sensitiveWordsInput.classList.remove("hidden");
      hideOriginalsBtn.textContent = "Hide Originals";
    }
    // The restored response and the address suggestions hold real values too
    rehydratedOutput.classList.toggle("hidden", hideOriginals);
    suggestionsBox.classList.toggle("hidden", hideOriginals);
    restoredHiddenNote.classList.toggle("hidden", !hideOriginals);
    renderFilePills(); // real file names count as originals
    renderViewer();
  }

  hideOriginalsBtn.addEventListener("click", () => {
    hideOriginals = !hideOriginals;
    applyHideOriginals();
  });

  sanitizeBtn.addEventListener("click", async () => {
    const filesPayload =
      rawFiles.length > 0
        ? rawFiles.map((f) => ({ content: f.content })) // never the real file name
        : rawTextarea.value.trim()
        ? [{ content: rawTextarea.value }]
        : [];

    if (filesPayload.length === 0) {
      setStatus("Paste or drop a file first", "warn");
      return;
    }

    const sensitiveWords = sensitiveWordsInput.value
      .split(",")
      .map((s) => s.trim())
      .filter((s) => s.length > 0);

    const revision = inputRevision;
    const wipes = wipeCount;
    sanitizeBtn.disabled = true;
    setStatus("Sanitizing...", "");
    try {
      const resp = await callApp("/sanitize", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          files: filesPayload,
          mode: modeSelect.value,
          mask_descriptions: maskDescToggle.checked,
          keep_private_ips: keepPrivateToggle.checked,
          sensitive_words: sensitiveWords,
        }),
      });
      const data = await resp.json();
      if (wipes !== wipeCount) {
        await wipeServer(); // the server may have stored this result after the wipe
        return;
      }
      if (!resp.ok) {
        setStatus(data.detail || "Sanitize failed", "danger");
        return;
      }

      const wasTac = isTacResult();
      lastSanitize = data;
      sanitizedRevision = revision;
      hasActiveSession = true;
      hasRestored = false;
      overriddenLines = new Set();
      targetLine = "";

      const multi = data.files.length > 1;
      const changedSet = new Set((data.change_summary || []).map(lineKey));
      const flaggedSet = new Set(flaggedLines().map(lineKey));
      originalRows = buildRows(filesPayload, multi, () => null, (_f, i) => `=== file_${i + 1} ===`, changedSet, flaggedSet);
      sanitizedRows = buildRows(data.files, multi, (x) => x.line_numbers, (x) => `=== ${x.file_label} (${vendorName(x.vendor)}) ===`, changedSet, flaggedSet);
      shownRows = [];
      sanPane.box.scrollTop = 0;
      origPane.box.scrollTop = 0;
      lastSanitizedText = data.files
        .map((f) => (data.files.length > 1 ? `=== ${f.file_label} (${f.vendor}) ===\n${f.content}` : f.content))
        .join("\n\n");

      const vendors = Array.from(new Set(data.files.map((f) => f.vendor)));
      vendorBadge.textContent = `Vendor: ${vendors.map(vendorName).join(", ")}`;
      vendorBadge.className = vendors.every((v) => SUPPORTED_VENDORS.includes(v)) ? "badge ok" : "badge warn";

      renderFindings();
      renderWarnings(data.warnings);
      renderResultSummary(data);
      renderViewer();
      renderChangeSummary(data.change_summary, data.unchanged);
      rehydrateBtn.disabled = isTacResult();
      if (wasTac || isTacResult()) clearRestored();
      if (isTacResult()) {
        rehydrateDisclaimer.textContent = "Not needed in TAC mode: the output already has your real names and addresses.";
        rehydrateDisclaimer.classList.remove("hidden");
      }
      updateStepNav();
      if (isStale()) setStatus("Input changed, sanitize again", "warn");
      else {
        setStatus("Sanitized in memory", data.leak_check.passed ? "ok" : "warn");
        el("step-2").scrollIntoView({ block: "start" });
      }
    } catch (_err) {
      setStatus("Local server error", "danger");
    } finally {
      sanitizeBtn.disabled = false;
    }
  });

  async function copyCleanBundle() {
    if (!lastSanitize || isStale()) return;
    const bundleText = lastSanitize.ai_note + "\n\n" + lastSanitizedText;
    try {
      await navigator.clipboard.writeText(bundleText);
      setStatus("Clean bundle copied", "ok");
    } catch (_err) {
      setStatus("Clipboard copy blocked by browser", "warn");
    }
  }

  copyBundleBtn.addEventListener("click", copyCleanBundle);

  downloadAuditBtn.addEventListener("click", async () => {
    if (!lastSanitize || isStale()) return;
    const overrides = (lastSanitize.leak_check.findings || [])
      .filter((f) => overriddenLines.has(lineKey(f)))
      .map((f) => ({
        file_label: f.file_label,
        line_number: f.line_number,
        finding_type: f.finding_type,
      }));
    try {
      const resp = await callApp("/audit", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ overrides }),
      });
      const receipt = await resp.json();
      if (!resp.ok) {
        setStatus(receipt.detail || "Audit download failed", "danger");
        return;
      }
      const blob = new Blob([JSON.stringify(receipt, null, 2)], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = "audit_receipt.json";
      a.click();
      URL.revokeObjectURL(url);
      setStatus("Audit receipt downloaded", "ok");
    } catch (_err) {
      setStatus("Failed to build audit receipt", "danger");
    }
  });

  function renderRestoredHighlighted(text, values) {
    rehydratedOutput.textContent = "";
    if (!text) return;
    const uniqueVals = Array.from(new Set(values || []))
      .filter((v) => v && v.length > 0)
      .sort((a, b) => b.length - a.length);

    if (uniqueVals.length === 0) {
      rehydratedOutput.textContent = text;
      return;
    }

    const escaped = uniqueVals.map((v) => v.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"));
    const pat = new RegExp(`(${escaped.join("|")})`, "g");
    let lastIndex = 0;
    let m;
    while ((m = pat.exec(text)) !== null) {
      if (m.index > lastIndex) {
        rehydratedOutput.appendChild(document.createTextNode(text.slice(lastIndex, m.index)));
      }
      const span = document.createElement("span");
      span.className = "hl-restored";
      span.textContent = m[0];
      rehydratedOutput.appendChild(span);
      lastIndex = m.index + m[0].length;
    }
    if (lastIndex < text.length) {
      rehydratedOutput.appendChild(document.createTextNode(text.slice(lastIndex)));
    }
  }

  function renderSuggestions(suggestions, currentTextRef) {
    suggestionsBox.textContent = "";
    (suggestions || []).forEach((s) => {
      const row = document.createElement("div");
      row.className = "suggestion-row";

      const label = document.createElement("span");
      label.textContent = `Prefix match: replace '${s.unknown}' with '${s.candidate}'?`;

      const applyBtn = document.createElement("button");
      applyBtn.type = "button";
      applyBtn.className = "small primary";
      applyBtn.textContent = `Apply ${s.candidate}`;
      applyBtn.addEventListener("click", () => {
        currentTextRef.text = currentTextRef.text.split(s.unknown).join(s.candidate);
        lastRestoredValues.push(s.candidate);
        renderRestoredHighlighted(currentTextRef.text, lastRestoredValues);
        applyBtn.disabled = true;
        applyBtn.textContent = `Applied ${s.candidate}`;
        setStatus("Applied the suggested address", "ok");
      });

      row.appendChild(label);
      row.appendChild(applyBtn);
      suggestionsBox.appendChild(row);
    });
  }

  // A restored answer belongs to one run only
  function clearRestored() {
    lastRestoredValues = [];
    rehydratedOutput.textContent = "";
    rehydrateWarnings.textContent = "";
    suggestionsBox.textContent = "";
    restoredCountBadge.textContent = "Restored Identifiers: 0";
    rehydrateDisclaimer.textContent = "";
    rehydrateDisclaimer.classList.add("hidden");
    copyRehydratedBtn.disabled = true;
  }

  rehydrateBtn.addEventListener("click", async () => {
    if (!hasActiveSession) return;
    const wipes = wipeCount;
    rehydrateWarnings.textContent = "";
    suggestionsBox.textContent = "";
    try {
      const resp = await callApp("/rehydrate", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          text: aiInput.value,
          include_disclaimer: true,
        }),
      });
      const data = await resp.json();
      if (wipes !== wipeCount) return;
      if (!resp.ok) {
        setStatus(data.detail || "Restore failed", "danger");
        return;
      }
      hasRestored = true;
      lastRestoredValues = (data.restored_values || []).slice();
      const textRef = { text: data.text };

      rehydrateDisclaimer.textContent = data.disclaimer;
      rehydrateDisclaimer.classList.remove("hidden");
      renderRestoredHighlighted(textRef.text, lastRestoredValues);
      restoredCountBadge.textContent = `Restored Identifiers: ${data.restored_count}`;
      copyRehydratedBtn.disabled = !data.text;
      renderSuggestions(data.suggestions || [], textRef);

      (data.warnings || []).forEach((w) => {
        const li = document.createElement("li");
        li.textContent = w;
        rehydrateWarnings.appendChild(li);
      });
      updateStepNav();
      setStatus(`Restored (${data.restored_count} identifiers)`, "ok");
    } catch (_err) {
      setStatus("Restore error", "danger");
    }
  });

  copyRehydratedBtn.addEventListener("click", async () => {
    const text = rehydratedOutput.textContent;
    if (!text) return;
    try {
      await navigator.clipboard.writeText(text);
      setStatus("Restored response copied", "ok");
    } catch (_err) {
      setStatus("Clipboard copy blocked by browser", "warn");
    }
  });

  async function wipeServer() {
    try {
      return (await callApp("/wipe", { method: "POST" })).ok;
    } catch (_err) {
      return false;
    }
  }

  wipeBtn.addEventListener("click", async () => {
    // Clear the page first, so nothing stays visible while the server answers
    const serverWipe = wipeServer();
    wipeCount += 1;
    inputRevision += 1;
    rawFiles = [];
    lastSanitize = null;
    originalRows = [];
    sanitizedRows = [];
    lastSanitizedText = "";
    lastRestoredValues = [];
    hasActiveSession = false;
    hasRestored = false;
    overriddenLines = new Set();
    targetLine = "";
    reviewStatusCells = new Map();

    rawTextarea.value = "";
    sensitiveWordsInput.value = "";
    aiInput.value = "";
    viewerSearchInput.value = "";
    summaryFilterInput.value = "";
    restorableOnlyToggle.checked = false;
    modeSelect.value = "standard";
    keepPrivateToggle.checked = false;
    showMode();
    rawTextarea.readOnly = false;
    shownRows = [];
    renderViewer();
    rehydratedOutput.textContent = "";
    findingsBox.textContent = "";
    warningsBox.textContent = "";
    rehydrateWarnings.textContent = "";
    suggestionsBox.textContent = "";
    changeCategories.textContent = "";
    unchangedCount.textContent = "0";
    fillTable(unchangedBody, unchangedBody.closest(".table-wrap"), [], unchangedCells, [3]);
    filePills.textContent = "";
    fileInput.value = "";

    resultSummary.textContent = "";
    resultSummary.classList.add("hidden");
    unchangedPanel.classList.add("hidden");
    restoredCountBadge.textContent = "Restored Identifiers: 0";

    vendorBadge.textContent = "Vendor: —";
    vendorBadge.className = "badge";
    leakBanner.textContent = "No sanitization run yet. Complete Step 1 above to inspect output.";
    leakBanner.className = "banner";
    setStripLeak("idle", "Leak Check: Pending");
    rehydrateDisclaimer.classList.add("hidden");
    rehydrateDisclaimer.textContent = "";
    rehydrateBtn.disabled = true;
    copyRehydratedBtn.disabled = true;
    updateLeakStatus();
    updateStepNav();
    if (await serverWipe) setStatus("Session wiped from memory", "ok");
    else setStatus("Page cleared, but the server did not confirm. Close the app.", "danger");
  });

  // Initial state
  showMode(); // the browser may bring back an earlier choice after a reload
  applyHideOriginals();
  updateLeakStatus();
  updateStepNav();
  setStripLeak("idle", "Leak Check: Pending");
})();
