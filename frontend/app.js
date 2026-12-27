"use strict";
const $ = (s) => document.querySelector(s);
const view = $("#view"), drawer = $("#drawer");
const LEVELS = ["critical", "high", "medium", "low", "info"];
let key = sessionStorage.getItem("key");

// Builds DOM nodes. Text is never parsed as HTML, so scan data cannot inject script.
function h(tag, props = {}, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (k.startsWith("on")) el[k] = v;
    else if (v !== null && v !== undefined) el.setAttribute(k, v);
  }
  el.append(...kids.flat().filter((c) => c !== null && c !== undefined));
  return el;
}
function toast(message) {
  $("#toast").textContent = message;
  clearTimeout(toast.timer);
  toast.timer = setTimeout(() => ($("#toast").textContent = ""), 5000);
}
async function api(path, method = "GET", body) {
  const res = await fetch("/api/v1/" + path, {
    method, body: body && JSON.stringify(body),
    headers: { "X-API-Key": key || "", "Content-Type": "application/json" },
  });
  const data = res.status === 204 ? null : await res.json().catch(() => ({}));
  if (res.status === 401) { signOut(); throw new Error("That key was not accepted."); }
  if (!res.ok) throw new Error(Array.isArray(data.detail) ? data.detail.map((d) => d.msg).join(". ") : data.detail || "Request failed.");
  return data;
}
function button(label, action, cls) {
  return h("button", { class: cls, type: "button", onclick: async (e) => {
    const b = e.currentTarget;
    b.disabled = true;
    b.setAttribute("aria-busy", "true");
    try { await action(); } catch (err) { toast(err.message); }
    b.disabled = false;
    b.removeAttribute("aria-busy");
  } }, label);
}
const sev = (s) => h("span", { class: "sev", "data-s": s }, s);
const select = (label, values) => h("select", { "aria-label": label }, h("option", { value: "" }, label), values.map((v) => h("option", { value: v }, v.replaceAll("_", " "))));
const table = (heads, rows, empty) => rows.length
  ? h("div", { class: "scroll" }, h("table", {}, h("thead", {}, h("tr", {}, heads.map((t) => h("th", {}, t)))), h("tbody", {}, rows.map((r) => h("tr", {}, r.map((c, i) => h("td", { "data-label": heads[i] }, c)))))))
  : h("p", { class: "muted" }, empty);
const answer = (r) => h("div", { class: "answer" }, prose(r.text), h("p", { class: "muted" }, r.source === "ai" ? `Written by ${r.model}. ${r.notice}` : `Template answer. ${r.notice || ""}`));

// Turns the AI's light Markdown into DOM nodes, never into raw HTML
const inline = (text) => text.split(/(\*\*[^*]+\*\*|`[^`]+`|\*[^*]+\*)/).map((part) =>
  part.startsWith("**") && part.endsWith("**") ? h("strong", {}, part.slice(2, -2))
  : part.startsWith("`") && part.endsWith("`") ? h("code", {}, part.slice(1, -1))
  : part.length > 2 && part.startsWith("*") && part.endsWith("*") ? h("em", {}, part.slice(1, -1))
  : part.replaceAll("**", ""));
function prose(text) {
  const box = h("div", { class: "prose" });
  let list = null;
  for (const raw of text.split("\n")) {
    const line = raw.trim();
    const item = line.match(/^([-*•]|\d+[.)])\s+(.*)/);
    if (item) {
      const tag = /\d/.test(item[1]) ? "ol" : "ul";
      if (!list || list.tagName.toLowerCase() !== tag) box.append((list = h(tag)));
      list.append(h("li", {}, inline(item[2])));
      continue;
    }
    list = null;
    if (!line || /^[|\s:-]+$/.test(line)) continue;
    const head = line.match(/^#+\s+(.*)/);
    if (head) box.append(h("h3", {}, inline(head[1])));
    else if (line.startsWith(">")) box.append(h("blockquote", {}, inline(line.slice(1).trim())));
    else box.append(h("p", {}, inline(line.replace(/^\||\|$/g, "").replaceAll("|", ", "))));
  }
  return box;
}
function urgency(p) {
  const [word, level] = p.verification === "potential" ? ["Verify first", "low"]
    : p.priority_score >= 70 ? ["Fix now", "critical"]
    : p.priority_score >= 45 ? ["Fix soon", "high"] : ["Plan a fix", "medium"];
  return h("span", { class: "pill", "data-s": level, title: `Score ${p.priority_score}` }, word);
}

function s(tag, attrs = {}, ...kids) {
  const el = document.createElementNS("http://www.w3.org/2000/svg", tag);
  for (const [k, v] of Object.entries(attrs)) el.setAttribute(k, v);
  el.append(...kids);
  return el;
}
// Ring chart: parts is a list of [value, colour level]
function ring(parts, total, label, size = 160) {
  let used = 0;
  const arcs = parts.filter(([v]) => v).map(([v, level]) => {
    const pct = (v / (total || 1)) * 100;
    const arc = s("circle", { cx: 21, cy: 21, r: 15.915, "data-s": level, "stroke-dasharray": `${pct} ${100 - pct}`, "stroke-dashoffset": 25 - used });
    used += pct;
    return arc;
  });
  const text = s("text", { x: 21, y: 24.5 });
  text.textContent = label;
  return s("svg", { viewBox: "0 0 42 42", width: size, height: size, class: "ring", role: "img", "aria-label": String(label) },
    s("circle", { cx: 21, cy: 21, r: 15.915 }), ...arcs, text);
}
const panel = (title, ...kids) => h("section", { class: "panel" }, h("h2", {}, title), ...kids);
const tally = (rows) => LEVELS.map((l) => [rows.filter((f) => f.severity === l).length, l]);

const pages = {
  async overview() {
    const [assets, found, top] = await Promise.all([api("assets?limit=100"), api("findings?status=open&limit=100"), api("insights/priorities")]);
    const counts = tally(found);
    const stat = (n, label, level) => h("div", { class: "stat", "data-s": level }, h("b", {}, String(n)), h("span", {}, label));
    const buckets = Array.from({ length: 10 }, (_, i) => found.filter((f) => f.cvss_score !== null && Math.min(9, Math.floor(f.cvss_score)) === i).length);
    const peak = Math.max(1, ...buckets);
    const net = assets[0]?.ip_address.replace(/\.\d+$/, "");
    const cells = Array.from({ length: 256 }, (_, i) => {
      const asset = assets.find((x) => x.ip_address === `${net}.${i}`);
      const worst = asset && LEVELS.find((l) => found.some((f) => f.asset_id === asset.id && f.severity === l));
      return h("i", { "data-s": asset ? worst || "none" : null, title: asset ? asset.ip_address : `.${i}` });
    });
    const highest = top[0]?.priority_score || 0;
    return [
      h("h1", {}, found.length ? "Your network needs a look" : "No open findings"),
      h("div", { class: "stats" }, stat(assets.length, "Assets", "none"), stat(found.length, "Open findings", "low"),
        stat(counts[0][0], "Critical", "critical"), stat(found.filter((f) => f.verification === "confirmed").length, "Confirmed", "high")),
      h("div", { class: "grid" },
        panel("Severity", ring(counts, found.length, found.length),
          h("div", { class: "bar legend" }, counts.filter(([v]) => v).map(([v, l]) => h("span", { class: "sev", "data-s": l }, `${v} ${l}`)))),
        panel("Top priority score", ring([[highest, highest >= 70 ? "critical" : highest >= 45 ? "high" : "low"]], 100, highest),
          h("p", { class: "muted" }, "Out of 100. Unverified matches count for less.")),
        panel("CVSS spread", h("div", { class: "hist" }, buckets.map((n, i) => h("div", { title: `${n} findings from ${i} to ${i + 1}` },
          h("i", { style: `height:${(n / peak) * 100}%`, "data-s": i >= 9 ? "critical" : i >= 7 ? "high" : i >= 4 ? "medium" : "low" }), h("span", {}, String(i)))))),
        panel(net ? `Map of ${net}.0/24` : "Network map", h("div", { class: "map" }, cells))),
      panel("Check these first", top.length ? h("div", { class: "rows" }, top.slice(0, 6).map((p) => h("button", { class: "row", type: "button", onclick: () => openFinding(p.finding_id).catch((e) => toast(e.message)) },
        h("strong", {}, p.cve_id || p.title), h("span", { class: "meter", "data-s": p.severity }, h("i", { style: `width:${p.priority_score}%` })), urgency(p))))
        : h("p", { class: "muted" }, "Run a scan, then look up CVEs.")),
    ];
  },

  async assets() {
    const [assets, found] = await Promise.all([api("assets?limit=100"), api("findings?status=open&limit=100")]);
    const ip = h("input", { placeholder: "192.168.56.10", "aria-label": "IP address" });
    const weight = select("Importance", ["low", "medium", "high", "critical"]);
    const cidr = h("input", { placeholder: "192.168.56.0/24", "aria-label": "Network to discover" });
    const scan = async (asset, type) => {
      const created = await api("scans", "POST", { asset_id: asset.id, scan_type: type });
      await api(`scans/${created.id}/run?background=true`, "POST");
      toast("Scan started");
      location.hash = "scans";
    };
    return [
      h("h1", {}, "Assets"),
      h("div", { class: "bar" }, ip, weight, button("Add asset", async () => {
        await api("assets", "POST", { ip_address: ip.value, criticality: weight.value || "medium" });
        await render();
      }, "main")),
      h("div", { class: "bar" }, cidr, button("Discover hosts", async () => {
        const r = await api("scans/discover", "POST", { cidr: cidr.value });
        toast(`${r.added.length} hosts added`);
        await render();
      }), h("span", { class: "muted" }, "Only scan networks you have permission to test.")),
      h("div", { class: "grid" }, assets.map((asset) => {
        const mine = found.filter((f) => f.asset_id === asset.id);
        return panel(asset.hostname || asset.ip_address, ring(tally(mine), mine.length, mine.length, 112),
          h("p", { class: "muted" }, `${asset.ip_address}, ${asset.criticality} importance, ${asset.status}`),
          h("div", { class: "bar" }, button("Scan ports", () => scan(asset, "port_scan")), button("Detect services", () => scan(asset, "service_detection"))));
      })),
    ];
  },

  async scans() {
    const [scans, assets] = await Promise.all([api("scans?limit=50"), api("assets?limit=100")]);
    const address = (id) => assets.find((a) => a.id === id)?.ip_address || `Asset ${id}`;
    const busy = scans.some((x) => x.status === "running");
    document.body.classList.toggle("polling", busy);
    clearTimeout(window.scanTimer);
    if (busy) window.scanTimer = setTimeout(() => {
      if (location.hash === "#scans") render();
    }, 2000);
    const out = h("p", { class: "text" });
    return [
      h("h1", {}, "Scan history"), out,
      table(["Scan", "Asset", "Status", "Open ports", "Actions"], scans.map((s) => {
        const ports = s.results?.open_ports || [];
        const previous = scans.find((o) => o.id < s.id && o.asset_id === s.asset_id && o.status === "completed");
        return [s.id, address(s.asset_id), s.status === "running" ? h("span", { class: "running" }, "running") : s.status, ports.map((p) => p.port).join(", ") || "None",
          h("span", {},
            s.status === "completed" && ports.length ? button("Look up CVEs", async () => {
              const r = await api(`scans/${s.id}/analyze`, "POST");
              toast(`${r.findings_added} potential findings added${r.errors.length ? ", some lookups failed" : ""}`);
            }) : null, " ",
            s.status === "completed" && previous ? button("Compare", async () => {
              const c = await api(`insights/compare?old=${previous.id}&new=${s.id}`);
              out.textContent = `Scan ${previous.id} to ${s.id} on ${address(s.asset_id)}: ${c.ports_compared} ports compared.\nNewly open: ${c.newly_open.join(", ") || "none"}\nNo longer open: ${c.no_longer_open.join(", ") || "none"}\nService changed: ${c.service_changed.join(", ") || "none"}`;
            }) : null)];
      }), "No scans yet. Start one from Assets."),
    ];
  },

  async findings() {
    const q = h("input", { placeholder: "Search title or CVE", "aria-label": "Search" });
    const level = select("Any severity", LEVELS), status = select("Any status", ["open", "accepted", "false_positive", "resolved"]);
    const list = h("div", { class: "rows" });
    async function load() {
      const query = new URLSearchParams({ limit: 100, sort: "severity" });
      for (const [k, el] of [["q", q], ["severity", level], ["status", status]]) if (el.value) query.set(k, el.value);
      const rows = await api("findings?" + query);
      list.replaceChildren(...rows.map((f) => h("button", { class: "row", type: "button", onclick: () => openFinding(f.id).catch((e) => toast(e.message)) },
        h("strong", {}, f.cve_id || f.title),
        h("span", { class: "meter", "data-s": f.severity, title: `CVSS ${f.cvss_score ?? "none"}` }, h("i", { style: `width:${(f.cvss_score || 0) * 10}%` })),
        h("b", {}, String(f.cvss_score ?? "n/a")), sev(f.severity))));
      if (!rows.length) list.append(h("p", { class: "muted" }, "No findings match."));
    }
    q.onchange = level.onchange = status.onchange = () => load().catch((e) => toast(e.message));
    await load();
    return [h("h1", {}, "Findings"), h("div", { class: "bar" }, q, level, status), list];
  },

  async reports() {
    const ai = h("input", { type: "checkbox", id: "ai" });
    return [h("h1", {}, "Reports"),
      panel("Security assessment report",
        h("p", { class: "muted" }, "Summary, risk chart, assets, findings, remediation, scan history and changes, in one PDF."),
        h("div", { class: "bar" }, ai, h("label", { for: "ai" }, "Write the summary with AI")),
        button("Download PDF", async () => {
          const res = await fetch("/api/v1/reports/pdf?ai=" + ai.checked, { headers: { "X-API-Key": key } });
          if (!res.ok) throw new Error("Could not create the report.");
          const url = URL.createObjectURL(await res.blob());
          h("a", { href: url, download: "netsentry-report.pdf" }).click();
          setTimeout(() => URL.revokeObjectURL(url), 10000);
          toast("Report downloaded");
        }, "main"))];
  },

  async assistant() {
    const q = h("textarea", { rows: 3, style: "width:100%", placeholder: "What should I fix first, and why?", "aria-label": "Question" });
    const out = h("div");
    return [h("h1", {}, "Ask about your network"), q,
      h("div", { class: "bar" },
        button("Ask", async () => out.replaceChildren(answer(await api("insights/ask", "POST", { question: q.value }))), "main"),
        button("Summarise posture", async () => out.replaceChildren(answer(await api("insights/summary", "POST"))))), out];
  },
};

async function openFinding(id) {
  const f = await api("findings/" + id);
  const note = h("input", { placeholder: "How did you verify it?", "aria-label": "Verification note", style: "width:100%" });
  const out = h("div");
  const update = async (body) => {
    await api("findings/" + id, "PATCH", body);
    toast("Finding updated");
    drawer.close();
    await render();
  };
  drawer.replaceChildren(
    button("Close", async () => drawer.close(), "quiet"),
    h("h2", {}, f.title), h("p", {}, sev(f.severity), `, CVSS ${f.cvss_score ?? "not published"}, ${f.verification}`),
    h("p", { class: "text" }, f.description), f.evidence ? h("p", { class: "text muted" }, f.evidence) : "",
    h("ul", {}, (f.reference_urls || []).filter((u) => /^https?:\/\//.test(u)).map((u) => h("li", {}, h("a", { href: u, target: "_blank", rel: "noreferrer" }, new URL(u).hostname)))),
    h("div", { class: "bar" }, button("Explain this", async () => out.replaceChildren(answer(await api(`insights/findings/${id}/explain`, "POST"))), "main"),
      button("Mark resolved", () => update({ status: "resolved" })), button("False positive", () => update({ status: "false_positive" }))),
    out, note, h("p", {}, button("Confirm finding", () => update({ verification: "confirmed", verification_note: note.value }))));
  if (!drawer.open) drawer.showModal();
}

function signOut() {
  sessionStorage.removeItem("key");
  key = null;
  drawer.close();
  document.body.classList.add("locked");
  const field = h("input", { type: "password", id: "apikey", placeholder: "Paste your API key", required: "", autocomplete: "off" });
  const eye = h("button", { type: "button", class: "eye", onclick: () => {
    const hidden = field.type === "password";
    field.type = hidden ? "text" : "password";
    eye.textContent = hidden ? "Hide" : "Show";
  } }, "Show");
  const form = h("form", { onsubmit: (e) => {
    e.preventDefault();
    key = field.value.trim();
    sessionStorage.setItem("key", key);
    render();
  } },
    h("label", { for: "apikey" }, "API key"),
    h("div", { class: "keybox" }, field, eye),
    h("button", { class: "main go" }, "Enter dashboard"));
  view.replaceChildren(h("div", { class: "login" },
    h("div", { class: "scope" }, h("div", { class: "radar" }, h("i"), h("i"), h("i"))),
    h("div", { class: "side" },
      h("h1", {}, "NetSentry"),
      h("p", { class: "muted" }, "See what is exposed on your network."),
      form,
      h("p", { class: "muted" }, "Your key is in the .env file and stays in this tab."))));
  field.focus();
}
async function render() {
  if (!key) return signOut();
  document.body.classList.remove("locked");
  const name = pages[location.hash.slice(1)] ? location.hash.slice(1) : "overview";
  document.querySelectorAll("nav a").forEach((a) => a.toggleAttribute("aria-current", a.hash === "#" + name));
  try {
    const nodes = await pages[name]();
    const swap = () => view.replaceChildren(...nodes);
    if (key) swap();
  } catch (err) { toast(err.message); }
}
$("#signout").onclick = signOut;
window.onhashchange = render;
render();
