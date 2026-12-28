import {
    DEFAULT_TREND_DAYS,
    clampTrendDays,
    fileLineDelta,
    filterRunsByDays,
    normalizeCoverageRuns,
    overallDelta,
    seriesForSelection,
    sortFileRows,
} from "./coverage-data.mjs";

const DATA_URL = "coverage-data.json";
const HTML_REPORT_BASE = "../fuzz-coverage/";

const els = {
    targetCount: document.querySelector("#target-count"),
    linePercent: document.querySelector("#line-percent"),
    lineSub: document.querySelector("#line-sub"),
    regionPercent: document.querySelector("#region-percent"),
    regionSub: document.querySelector("#region-sub"),
    latestDate: document.querySelector("#latest-date"),
    empty: document.querySelector("#empty-state"),
    dashboard: document.querySelector("#dashboard"),
    latestPanel: document.querySelector("#latest-panel"),
    select: document.querySelector("#series-select"),
    rangeButtons: [...document.querySelectorAll("[data-range-days]")],
    rangeInput: document.querySelector("#range-days"),
    chart: document.querySelector("#trend-chart"),
    selectedMeta: document.querySelector("#selected-meta"),
    latestCommit: document.querySelector("#latest-commit"),
    table: document.querySelector("#latest-table"),
    filter: document.querySelector("#filter"),
    sort: document.querySelector("#sort"),
};

let runs = [];
let latestRows = [];
let selectedRangeDays = DEFAULT_TREND_DAYS;

fetch(DATA_URL, { cache: "no-store" })
    .then((response) => {
        if (!response.ok) {
            throw new Error(`Failed to load ${DATA_URL}: ${response.status}`);
        }
        return response.json();
    })
    .then((data) => {
        runs = normalizeCoverageRuns(data);
        render();
    })
    .catch((error) => {
        console.error(error);
        runs = [];
        render();
    });

function render() {
    if (runs.length === 0) {
        els.empty.hidden = false;
        els.dashboard.hidden = true;
        els.latestPanel.hidden = true;
        els.targetCount.textContent = "0";
        els.linePercent.textContent = "-";
        els.lineSub.textContent = "No runs cached";
        els.regionPercent.textContent = "-";
        els.regionSub.textContent = "No runs cached";
        els.latestDate.textContent = "-";
        return;
    }

    els.empty.hidden = true;
    els.dashboard.hidden = false;
    els.latestPanel.hidden = false;

    const latest = runs.at(-1);
    const lineDelta = overallDelta(runs, "totalLines");
    const regionDelta = overallDelta(runs, "totalRegions");

    els.targetCount.textContent = latest.targetCount.toString();
    els.linePercent.textContent = `${latest.totalLines.percent.toFixed(1)}%`;
    els.lineSub.textContent = formatCountAndDelta(latest.totalLines, lineDelta);
    els.regionPercent.textContent = `${latest.totalRegions.percent.toFixed(1)}%`;
    els.regionSub.textContent = formatCountAndDelta(latest.totalRegions, regionDelta);
    els.latestDate.innerHTML = formatMetricDate(latest.date);

    renderLatestCommit(latest);

    const filePaths = [...new Set(runs.flatMap((run) => run.files.map((file) => file.path)))].sort();
    const overallOptions = [
        { value: "overall:lines", label: "Overall — Line coverage (%)" },
        { value: "overall:regions", label: "Overall — Region coverage (%)" },
        { value: "overall:functions", label: "Overall — Function coverage (%)" },
    ];
    els.select.innerHTML = `
        <optgroup label="Totals">
            ${overallOptions.map((opt) => `<option value="${opt.value}">${escapeHtml(opt.label)}</option>`).join("")}
        </optgroup>
        ${filePaths.length > 0 ? `
            <optgroup label="Source files (line %)">
                ${filePaths.map((path) => `<option value="file:${escapeHtml(path)}">${escapeHtml(path)}</option>`).join("")}
            </optgroup>
        ` : ""}
    `;

    latestRows = latest.files.map((file) => ({
        ...file,
        delta: fileLineDelta(runs, file.path),
    }));

    els.select.onchange = () => renderChart(els.select.value);
    for (const button of els.rangeButtons) {
        button.onclick = () => {
            setRangeDays(button.dataset.rangeDays);
        };
    }
    if (els.rangeInput) {
        els.rangeInput.onchange = () => {
            setRangeDays(els.rangeInput.value);
        };
    }
    els.filter.oninput = renderLatestTable;
    els.sort.onchange = renderLatestTable;

    syncRangeControls();
    renderChart("overall:lines");
    renderLatestTable();
}

function setRangeDays(rawValue) {
    selectedRangeDays = clampTrendDays(rawValue);
    syncRangeControls();
    renderChart(els.select.value);
}

function syncRangeControls() {
    if (els.rangeInput) {
        els.rangeInput.value = String(selectedRangeDays);
    }
    for (const button of els.rangeButtons) {
        const active = Number(button.dataset.rangeDays) === selectedRangeDays;
        button.classList.toggle("is-active", active);
        button.setAttribute("aria-pressed", active ? "true" : "false");
    }
}

function renderLatestCommit(latest) {
    const parts = [];
    if (latest.commit?.id) {
        const msg = firstLine(latest.commit.message || "");
        parts.push(`${shortSha(latest.commit.id)}${msg ? ` — ${msg}` : ""}`);
    } else {
        parts.push(`${latest.files.length} covered workspace files`);
    }
    const summaryText = `${parts.join(" ")} · Functions ${latest.totalFunctions.percent.toFixed(1)}% (${formatInt(latest.totalFunctions.covered)}/${formatInt(latest.totalFunctions.count)})`;
    if (latest.runUrl) {
        els.latestCommit.innerHTML = `${escapeHtml(summaryText)} · <a class="inline-link" href="${escapeHtml(latest.runUrl)}">Actions run ↗</a>`;
    } else {
        els.latestCommit.textContent = summaryText;
    }
}

function renderLatestTable() {
    const query = els.filter.value.trim().toLowerCase();
    const filtered = latestRows.filter((row) => row.path.toLowerCase().includes(query));
    const sorted = sortFileRows(filtered, els.sort.value);

    if (sorted.length === 0) {
        els.table.innerHTML = `
            <tr>
                <td colspan="5" class="empty-row">No matching covered files.</td>
            </tr>
        `;
        return;
    }

    els.table.innerHTML = sorted
        .map((row) => {
            const fileCell = row.htmlPath
                ? `<a class="file-link" href="${HTML_REPORT_BASE}${encodePath(row.htmlPath)}">${escapeHtml(row.path)}</a>`
                : escapeHtml(row.path);
            return `
                <tr>
                    <td>${fileCell}</td>
                    <td>
                        <div class="bar-cell">
                            <span class="pct">${row.lines.percent.toFixed(1)}%</span>
                            <span class="counts">${formatInt(row.lines.covered)}/${formatInt(row.lines.count)}</span>
                            <div class="cov-bar" aria-hidden="true"><span style="width:${row.lines.percent.toFixed(1)}%"></span></div>
                        </div>
                    </td>
                    <td>${formatMetricCell(row.regions)}</td>
                    <td>${formatMetricCell(row.functions)}</td>
                    <td class="${deltaClass(row.delta)}">${formatDelta(row.delta)}</td>
                </tr>
            `;
        })
        .join("");
}

function renderChart(selection) {
    const windowRuns = filterRunsByDays(runs, selectedRangeDays);
    const { label, points } = seriesForSelection(windowRuns, selection);

    const rangeLabel = `last ${selectedRangeDays} day${selectedRangeDays === 1 ? "" : "s"}`;
    els.selectedMeta.textContent = points.length > 0
        ? `${points.length} run${points.length === 1 ? "" : "s"} for ${label} · ${rangeLabel}`
        : `No data points for ${label} · ${rangeLabel}.`;

    const width = 960;
    const height = 360;
    const margin = { top: 20, right: 28, bottom: 46, left: 68 };
    const innerWidth = width - margin.left - margin.right;
    const innerHeight = height - margin.top - margin.bottom;
    els.chart.setAttribute("viewBox", `0 0 ${width} ${height}`);

    if (points.length === 0) {
        els.chart.innerHTML = `<text x="40" y="60" class="chart-label">No data.</text>`;
        return;
    }

    const values = points.map((point) => point.percent);
    const min = Math.min(...values);
    const max = Math.max(...values);
    const span = Math.max(max - min, 10);
    const yMin = Math.max(0, Math.floor((min - span * 0.15) / 5) * 5);
    const yMax = Math.min(100, Math.ceil((max + span * 0.15) / 5) * 5);
    const effectiveMax = yMax <= yMin ? Math.min(100, yMin + 10) : yMax;

    const firstDate = points[0].date;
    const lastDate = points.at(-1).date;
    const dateSpan = lastDate - firstDate;
    const xFor = (index) => {
        if (points.length === 1) {
            return margin.left + innerWidth / 2;
        }
        if (dateSpan > 0) {
            return margin.left + ((points[index].date - firstDate) / dateSpan) * innerWidth;
        }
        return margin.left + (index / (points.length - 1)) * innerWidth;
    };
    const yFor = (value) => margin.top + innerHeight - ((value - yMin) / (effectiveMax - yMin)) * innerHeight;

    const path = points
        .map((point, index) => `${index === 0 ? "M" : "L"} ${xFor(index).toFixed(2)} ${yFor(point.percent).toFixed(2)}`)
        .join(" ");

    const areaPath = points.length > 1
        ? `${path} L ${xFor(points.length - 1).toFixed(2)} ${(margin.top + innerHeight).toFixed(2)} L ${xFor(0).toFixed(2)} ${(margin.top + innerHeight).toFixed(2)} Z`
        : "";

    const yTicks = [0, 0.25, 0.5, 0.75, 1].map((ratio) => yMin + (effectiveMax - yMin) * ratio);
    const latest = points.at(-1);

    els.chart.innerHTML = `
        ${yTicks.map((tick) => {
            const y = yFor(tick);
            return `
                <line class="grid-line" x1="${margin.left}" y1="${y}" x2="${width - margin.right}" y2="${y}"></line>
                <text class="chart-label" x="14" y="${y + 4}">${tick.toFixed(0)}%</text>
            `;
        }).join("")}
        <line class="axis" x1="${margin.left}" y1="${height - margin.bottom}" x2="${width - margin.right}" y2="${height - margin.bottom}"></line>
        <line class="axis" x1="${margin.left}" y1="${margin.top}" x2="${margin.left}" y2="${height - margin.bottom}"></line>
        ${areaPath ? `<path class="area" d="${areaPath}"></path>` : ""}
        <path class="line" d="${path}"></path>
        ${points.map((point, index) => `
            <circle class="dot" cx="${xFor(index)}" cy="${yFor(point.percent)}" r="4">
                <title>${escapeHtml(formatPointTooltip(point))}</title>
            </circle>
        `).join("")}
        <text class="chart-label" x="${margin.left}" y="${height - 14}">${formatDate(points[0].date)}</text>
        <text class="chart-label" text-anchor="end" x="${width - margin.right}" y="${height - 14}">${formatDate(latest.date)}</text>
        <text class="chart-label" text-anchor="end" x="${width - margin.right}" y="${margin.top + 14}">latest ${latest.percent.toFixed(1)}% (${formatInt(latest.covered)}/${formatInt(latest.count)})</text>
    `;
}

function formatPointTooltip(point) {
    const sha = point.commitId ? ` (${shortSha(point.commitId)})` : "";
    return `${formatDate(point.date)}${sha}: ${point.percent.toFixed(2)}% (${formatInt(point.covered)}/${formatInt(point.count)})`;
}

function formatCountAndDelta(metric, delta) {
    const base = `${formatInt(metric.covered)} / ${formatInt(metric.count)}`;
    if (delta === null || !Number.isFinite(delta)) {
        return base;
    }
    const sign = delta > 0 ? "+" : "";
    return `${base} (${sign}${delta.toFixed(1)} pp)`;
}

function formatMetricCell(metric) {
    return `${metric.percent.toFixed(1)}% <span class="counts">${formatInt(metric.covered)}/${formatInt(metric.count)}</span>`;
}

function formatDate(value) {
    if (!value) {
        return "-";
    }
    return new Intl.DateTimeFormat(undefined, {
        month: "short",
        day: "numeric",
        hour: "2-digit",
        minute: "2-digit",
    }).format(new Date(value));
}

function formatMetricDate(value) {
    if (!value) {
        return "-";
    }
    const date = new Date(value);
    const day = new Intl.DateTimeFormat(undefined, {
        month: "short",
        day: "numeric",
    }).format(date);
    const time = new Intl.DateTimeFormat(undefined, {
        hour: "2-digit",
        minute: "2-digit",
        hour12: false,
    }).format(date);
    return `<time datetime="${date.toISOString()}"><span class="date-day">${day}</span><span class="date-time">${time}</span></time>`;
}

function formatInt(value) {
    return new Intl.NumberFormat(undefined, { maximumFractionDigits: 0 }).format(value);
}

function formatDelta(delta) {
    if (delta === null || !Number.isFinite(delta)) {
        return "baseline";
    }
    const sign = delta > 0 ? "+" : "";
    return `${sign}${delta.toFixed(1)} pp`;
}

function deltaClass(delta) {
    if (delta === null || !Number.isFinite(delta) || Math.abs(delta) < 0.05) {
        return "delta-flat";
    }
    return delta > 0 ? "delta-good" : "delta-bad";
}

function firstLine(value) {
    return value.split("\n")[0].trim();
}

function shortSha(value) {
    return value.slice(0, 7);
}

function encodePath(path) {
    return path.split("/").map(encodeURIComponent).join("/");
}

function escapeHtml(value) {
    return String(value)
        .replaceAll("&", "&amp;")
        .replaceAll("<", "&lt;")
        .replaceAll(">", "&gt;")
        .replaceAll('"', "&quot;");
}
