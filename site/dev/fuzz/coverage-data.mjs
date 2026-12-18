function extractRuns(data) {
    if (Array.isArray(data)) {
        return data;
    }
    if (Array.isArray(data?.runs)) {
        return data.runs;
    }
    if (data && typeof data === "object" && (data.total_lines || data.totalLines)) {
        return [data];
    }
    return [];
}

function normalizeMetric(raw) {
    if (!raw || typeof raw !== "object") {
        return null;
    }
    const count = Number(raw.count ?? 0);
    const covered = Number(raw.covered ?? 0);
    const rawPercent = raw.percent !== undefined
        ? Number(raw.percent)
        : (count > 0 ? (covered / count) * 100 : 0);
    if (!Number.isFinite(count) || !Number.isFinite(covered) || !Number.isFinite(rawPercent)) {
        return null;
    }
    return {
        count: Math.max(0, Math.round(count)),
        covered: Math.max(0, Math.round(covered)),
        percent: Math.min(100, Math.max(0, rawPercent)),
    };
}

export function sanitizeHtmlReportPath(value) {
    if (typeof value !== "string") {
        return null;
    }
    const trimmed = value.trim();
    if (
        !trimmed
        || trimmed.startsWith("/")
        || trimmed.includes("://")
        || trimmed.includes("\\")
        || trimmed.split("/").some((segment) => segment === "..")
        || !trimmed.endsWith(".html")
    ) {
        return null;
    }
    return trimmed;
}

export function sanitizeRunUrl(value) {
    if (typeof value !== "string") {
        return null;
    }
    const trimmed = value.trim();
    if (!trimmed.startsWith("https://")) {
        return null;
    }
    return trimmed;
}

export function normalizeCoverageRuns(data) {
    return extractRuns(data)
        .filter((run) => run && typeof run === "object")
        .map((run) => {
            const totalLines = normalizeMetric(run.total_lines ?? run.totalLines);
            const totalRegions = normalizeMetric(run.total_regions ?? run.totalRegions)
                ?? { count: 0, covered: 0, percent: 0 };
            const totalFunctions = normalizeMetric(run.total_functions ?? run.totalFunctions)
                ?? { count: 0, covered: 0, percent: 0 };
            if (!totalLines) {
                return null;
            }
            const files = Array.isArray(run.files)
                ? run.files
                    .filter((file) => file && typeof file.path === "string" && file.path.trim().length > 0)
                    .map((file) => {
                        const lines = normalizeMetric(file.lines);
                        if (!lines) {
                            return null;
                        }
                        const regions = normalizeMetric(file.regions) ?? { count: 0, covered: 0, percent: 0 };
                        const functions = normalizeMetric(file.functions) ?? { count: 0, covered: 0, percent: 0 };
                        return {
                            path: file.path.trim(),
                            htmlPath: sanitizeHtmlReportPath(file.html_path ?? file.htmlPath),
                            lines,
                            regions,
                            functions,
                        };
                    })
                    .filter(Boolean)
                    .sort((a, b) => a.path.localeCompare(b.path))
                : [];
            const targetCount = Number(run.target_count ?? run.targetCount ?? 0);
            return {
                date: Number(run.date || Date.parse(run.commit?.timestamp) || 0),
                commit: run.commit && typeof run.commit === "object" ? run.commit : {},
                runUrl: sanitizeRunUrl(run.run_url ?? run.runUrl),
                targetCount: Number.isFinite(targetCount) ? Math.max(0, Math.round(targetCount)) : 0,
                totalLines,
                totalRegions,
                totalFunctions,
                files,
            };
        })
        .filter(Boolean)
        .sort((a, b) => a.date - b.date);
}

export function seriesForSelection(runs, selection) {
    if (selection === "overall:regions") {
        return {
            label: "Overall region coverage",
            points: runs.map((run) => ({
                date: run.date,
                commitId: run.commit?.id || "",
                ...run.totalRegions,
            })),
        };
    }
    if (selection === "overall:functions") {
        return {
            label: "Overall function coverage",
            points: runs.map((run) => ({
                date: run.date,
                commitId: run.commit?.id || "",
                ...run.totalFunctions,
            })),
        };
    }
    if (selection && selection.startsWith("file:")) {
        const path = selection.slice("file:".length);
        return {
            label: `${path} (line coverage)`,
            points: runs
                .map((run) => {
                    const match = run.files.find((file) => file.path === path);
                    return match
                        ? { date: run.date, commitId: run.commit?.id || "", ...match.lines }
                        : null;
                })
                .filter(Boolean),
        };
    }
    return {
        label: "Overall line coverage",
        points: runs.map((run) => ({
            date: run.date,
            commitId: run.commit?.id || "",
            ...run.totalLines,
        })),
    };
}

export function fileLineDelta(runs, path) {
    if (runs.length < 2) {
        return null;
    }
    const latest = runs.at(-1).files.find((file) => file.path === path);
    const previousRun = [...runs]
        .slice(0, -1)
        .reverse()
        .find((run) => run.files.some((file) => file.path === path));
    const previous = previousRun?.files.find((file) => file.path === path);
    if (!latest || !previous) {
        return null;
    }
    return latest.lines.percent - previous.lines.percent;
}

export function overallDelta(runs, metricKey) {
    if (runs.length < 2) {
        return null;
    }
    const latest = runs.at(-1)[metricKey];
    const previous = runs.at(-2)[metricKey];
    if (!latest || !previous) {
        return null;
    }
    return latest.percent - previous.percent;
}

export function sortFileRows(rows, mode) {
    const copy = [...rows];
    switch (mode) {
        case "lines-asc":
            return copy.sort((a, b) => a.lines.percent - b.lines.percent || a.path.localeCompare(b.path));
        case "lines-desc":
            return copy.sort((a, b) => b.lines.percent - a.lines.percent || a.path.localeCompare(b.path));
        case "uncovered-desc":
            return copy.sort((a, b) => {
                const aUncovered = Math.max(0, a.lines.count - a.lines.covered);
                const bUncovered = Math.max(0, b.lines.count - b.lines.covered);
                return bUncovered - aUncovered || a.path.localeCompare(b.path);
            });
        default:
            return copy.sort((a, b) => a.path.localeCompare(b.path));
    }
}
