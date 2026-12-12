(() => {
  "use strict";

  const MODULE_ICONS = {
    "IP Analyzer": "⌕",
    "Ping Test": "⌁",
    Traceroute: "⇢",
    "DNS Lookup": "◎",
    "Subnet Calculator": "▦",
    "TCP Test": "↔",
  };
  const CHART_COLORS = ["#5b8dff", "#a278ff", "#39d6a0", "#ffbf69", "#fc77b6", "#54d7e8"];

  function element(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function showToast(message, isError = false) {
    const region = document.getElementById("toastRegion");
    if (!region) return;
    const toast = element("div", `toast${isError ? " error-toast" : ""}`, message);
    region.appendChild(toast);
    window.setTimeout(() => toast.remove(), 4200);
  }

  function metricGrid(parent, values) {
    const grid = element("div", "result-card-grid");
    values.forEach(([label, value]) => {
      const card = element("div", "result-card");
      card.append(element("span", "", label), element("strong", "", value));
      grid.appendChild(card);
    });
    parent.appendChild(grid);
  }

  function resultTable(parent, headers, rows) {
    const wrap = element("div", "result-table-wrap");
    const table = element("table", "result-table");
    const thead = document.createElement("thead");
    const headRow = document.createElement("tr");
    headers.forEach((header) => headRow.appendChild(element("th", "", header)));
    thead.appendChild(headRow);
    table.appendChild(thead);
    const tbody = document.createElement("tbody");
    rows.forEach((row) => {
      const tr = document.createElement("tr");
      row.forEach((value) => tr.appendChild(element("td", "", value)));
      tbody.appendChild(tr);
    });
    table.appendChild(tbody);
    wrap.appendChild(table);
    parent.appendChild(wrap);
  }

  function codeOutput(parent, text, label = "Command output") {
    parent.appendChild(element("h3", "result-subheading", label));
    parent.appendChild(element("pre", "code-output", text || "No output was returned."));
  }

  function renderDetails(kind, data, parent) {
    if (kind === "ip") {
      metricGrid(parent, [["Input type", data.kind], ["Canonical name", data.canonical_name]]);
      resultTable(
        parent,
        ["Address", "Version", "Classification", "Network"],
        data.addresses.map((item) => [item.address, item.version, item.classification, item.network]),
      );
      return;
    }
    if (kind === "dns") {
      metricGrid(parent, [
        ["Canonical hostname", data.canonical_name || "Not provided"],
        ["IPv4 records", data.ipv4.length],
        ["IPv6 records", data.ipv6.length],
      ]);
      const rows = [
        ...data.ipv4.map((address) => ["A · IPv4", address]),
        ...data.ipv6.map((address) => ["AAAA · IPv6", address]),
      ];
      resultTable(parent, ["Record type", "Resolved address"], rows);
      return;
    }
    if (kind === "ping") {
      metricGrid(parent, [
        ["Packets transmitted", data.transmitted],
        ["Packets received", data.received === null ? "Not reported" : data.received],
        ["Packet loss", data.packet_loss_percent === null ? "Not reported" : `${data.packet_loss_percent}%`],
        ["Average response", data.average_response_ms === null ? "Not reported" : `${data.average_response_ms} ms`],
        ["Execution time", `${data.elapsed_ms} ms`],
      ]);
      codeOutput(parent, `${data.command.join(" ")}\n\n${data.output}`);
      return;
    }
    if (kind === "traceroute") {
      metricGrid(parent, [
        ["Destination", data.host],
        ["Hops reported", data.hop_count],
        ["Execution time", `${data.elapsed_ms} ms`],
      ]);
      if (data.hops.length) {
        resultTable(
          parent,
          ["Hop", "Response", "Times (ms)", "Details"],
          data.hops.map((hop) => [
            hop.hop,
            hop.status,
            hop.response_times_ms.length ? hop.response_times_ms.join(", ") : "—",
            hop.details,
          ]),
        );
      }
      codeOutput(parent, `${data.command.join(" ")}\n\n${data.output}`);
      return;
    }
    if (kind === "subnet") {
      metricGrid(parent, [
        ["Network address", data.network_address],
        ["Broadcast address", data.broadcast_address],
        ["Subnet mask", data.subnet_mask],
        ["Wildcard mask", data.wildcard_mask],
        ["First usable host", data.first_usable_host],
        ["Last usable host", data.last_usable_host],
        ["Total addresses", Number(data.total_addresses).toLocaleString()],
        ["Usable host count", Number(data.usable_host_count).toLocaleString()],
        ["Network prefix", data.prefix],
      ]);
      return;
    }
    if (kind === "tcp") {
      metricGrid(parent, [
        ["Destination", `${data.host}:${data.port}`],
        ["Response time", `${data.response_time_ms} ms`],
        ["Peer address", data.peer_address || "No connection"],
      ]);
    }
  }

  function renderResult(kind, response) {
    const section = document.getElementById("resultSection");
    const content = document.getElementById("resultContent");
    const resultTime = document.getElementById("resultTime");
    if (!section || !content) return;
    content.replaceChildren();
    section.hidden = false;
    if (resultTime) resultTime.textContent = `COMPLETED ${new Date().toLocaleTimeString()}`;

    if (!response.ok) {
      const banner = element("div", "result-banner error");
      banner.append(
        element("span", "result-symbol", "!"),
        element("div", "", null),
      );
      banner.lastChild.append(
        element("strong", "", "Request could not be completed"),
        element("p", "", response.error || "An unexpected error occurred."),
      );
      content.appendChild(banner);
      return;
    }

    const data = response.data;
    const statusText = data.status || response.activity.message;
    const success = response.activity.ok;
    const banner = element("div", `result-banner${success ? "" : " failed"}`);
    const message = data.message || response.activity.message;
    banner.append(element("span", "result-symbol", success ? "✓" : "!"));
    const copy = element("div", "");
    copy.append(element("strong", "", statusText), element("p", "", message));
    banner.appendChild(copy);
    content.appendChild(banner);
    renderDetails(kind, data, content);
  }

  async function submitDiagnostic(form) {
    const button = form.querySelector(".submit-button");
    const label = form.querySelector(".button-label");
    const originalLabel = label ? label.textContent : "Run diagnostic";
    const payload = {};
    new FormData(form).forEach((value, key) => {
      payload[key] = typeof value === "string" ? value.trim() : value;
    });
    if (payload.mask === "") delete payload.mask;
    if (button) {
      button.disabled = true;
      if (label) label.textContent = "Running diagnostic…";
      const arrow = button.querySelector(".button-arrow");
      if (arrow) {
        arrow.textContent = "";
        arrow.className = "spinner";
      }
    }
    try {
      const response = await fetch(form.dataset.endpoint, {
        method: "POST",
        headers: { "Content-Type": "application/json", Accept: "application/json" },
        body: JSON.stringify(payload),
      });
      const result = await response.json();
      renderResult(form.dataset.kind, result);
      if (!response.ok || !result.ok) {
        showToast(result.error || result.data?.status || "The diagnostic did not succeed.", true);
      } else {
        showToast("Diagnostic completed. Results are ready.");
      }
      await loadOverview();
    } catch (error) {
      renderResult(form.dataset.kind, { ok: false, error: error.message || "Unable to contact the local server." });
      showToast("Could not reach the local NetAssist server.", true);
    } finally {
      if (button) {
        button.disabled = false;
        if (label) label.textContent = originalLabel;
        const spinner = button.querySelector(".spinner");
        if (spinner) {
          spinner.className = "button-arrow";
          spinner.textContent = "→";
        }
      }
    }
  }

  function renderActivity(entries) {
    const list = document.getElementById("activityList");
    const count = document.getElementById("activityCount");
    if (!list) return;
    if (count) count.textContent = `${entries.length} EVENT${entries.length === 1 ? "" : "S"}`;
    if (!entries.length) {
      list.replaceChildren();
      const empty = element("div", "empty-state");
      empty.append(
        element("span", "", "⌁"),
        element("strong", "", "No diagnostics yet"),
        element("p", "", "Run any network tool to see its real results here."),
      );
      list.appendChild(empty);
      return;
    }
    list.replaceChildren();
    entries.slice(0, 5).forEach((entry) => {
      const row = element("div", "activity-row");
      row.appendChild(element("span", "activity-module-icon", MODULE_ICONS[entry.module] || "⌁"));
      const main = element("div", "activity-main");
      main.append(
        element("strong", "", entry.module),
        element("small", "", `${entry.target} · ${entry.message}`),
      );
      const meta = element("div", "activity-meta");
      meta.append(
        element("span", `activity-status${entry.ok ? "" : " failed"}`, entry.status.toUpperCase()),
        document.createElement("br"),
        element("span", "", entry.timestamp),
      );
      row.append(main, meta);
      list.appendChild(row);
    });
  }

  function drawUsageChart(moduleCounts, total) {
    const canvas = document.getElementById("usageChart");
    if (!canvas) return;
    const rect = canvas.getBoundingClientRect();
    const dpr = window.devicePixelRatio || 1;
    const size = Math.max(130, Math.round(Math.min(rect.width || 175, rect.height || 155)));
    canvas.width = size * dpr;
    canvas.height = size * dpr;
    const ctx = canvas.getContext("2d");
    ctx.scale(dpr, dpr);
    const center = size / 2;
    const radius = size * 0.39;
    const thickness = size * 0.14;
    ctx.lineWidth = thickness;
    if (!total) {
      ctx.strokeStyle = "#26344b";
      ctx.beginPath();
      ctx.arc(center, center, radius, 0, Math.PI * 2);
      ctx.stroke();
      return;
    }
    const entries = Object.entries(moduleCounts);
    let angle = -Math.PI / 2;
    entries.forEach(([, count], index) => {
      const segment = Math.PI * 2 * (count / total);
      ctx.strokeStyle = CHART_COLORS[index % CHART_COLORS.length];
      ctx.beginPath();
      ctx.arc(center, center, radius, angle + 0.025, angle + segment - 0.025);
      ctx.stroke();
      angle += segment;
    });
  }

  async function loadOverview() {
    try {
      const response = await fetch("/api/overview", { headers: { Accept: "application/json" } });
      if (!response.ok) return;
      const result = await response.json();
      const network = result.network || {};
      const stats = result.stats || {};
      const host = document.getElementById("hostName");
      const address = document.getElementById("localAddress");
      const checks = document.getElementById("totalChecks");
      const modules = document.getElementById("toolsUsed");
      if (host) host.textContent = network.hostname || "Unavailable";
      if (address) address.textContent = (network.ipv4 || [])[0] || (network.ipv6 || [])[0] || "Not resolved";
      if (checks) checks.textContent = Number(stats.total_checks || 0).toLocaleString();
      if (modules) {
        modules.replaceChildren(
          document.createTextNode(String(stats.modules_used || 0)),
          element("small", "", "/ 6"),
        );
      }
      const date = document.getElementById("currentDate");
      if (date) {
        date.textContent = new Date().toLocaleDateString(undefined, {
          weekday: "short", month: "short", day: "numeric",
        }).toUpperCase();
      }
      const total = stats.total_checks || 0;
      const chartTotal = document.getElementById("chartTotal");
      if (chartTotal) chartTotal.textContent = total;
      const caption = document.getElementById("chartCaption");
      if (caption) {
        caption.textContent = total
          ? `${stats.successful_checks || 0} successful of ${total} completed checks`
          : "Run a diagnostic to build your session chart.";
      }
      drawUsageChart(stats.module_counts || {}, total);
      renderActivity(result.activity || []);
    } catch (_error) {
      const host = document.getElementById("hostName");
      if (host) host.textContent = "Server unavailable";
    }
  }

  function setup() {
    document.querySelectorAll(".diagnostic-form").forEach((form) => {
      form.addEventListener("submit", (event) => {
        event.preventDefault();
        if (!form.reportValidity()) return;
        submitDiagnostic(form);
      });
    });
    const menuToggle = document.getElementById("menuToggle");
    const sidebar = document.getElementById("sidebar");
    if (menuToggle && sidebar) {
      menuToggle.addEventListener("click", () => sidebar.classList.toggle("mobile-open"));
    }
    loadOverview();
    window.addEventListener("resize", () => {
      const chart = document.getElementById("usageChart");
      if (chart) loadOverview();
    });
    window.setInterval(loadOverview, 12_000);
  }

  document.addEventListener("DOMContentLoaded", setup);
})();
