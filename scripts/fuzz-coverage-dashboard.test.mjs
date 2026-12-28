import assert from "node:assert/strict";
import test from "node:test";

import {
    DEFAULT_TREND_DAYS,
    MAX_TREND_DAYS,
    MIN_TREND_DAYS,
    MS_PER_DAY,
    clampTrendDays,
    fileLineDelta,
    filterRunsByDays,
    normalizeCoverageRuns,
    overallDelta,
    sanitizeHtmlReportPath,
    sanitizeRunUrl,
    seriesForSelection,
    sortFileRows,
} from "../site/dev/fuzz/coverage-data.mjs";

test("normalizes coverage history, sorts by date, and sanitizes links", () => {
    const raw = [
        {
            date: 2000,
            commit: { id: "e207fb75d", message: "new run" },
            run_url: "https://github.com/adamcavendish/aioduct/actions/runs/50299230641",
            target_count: 51,
            total_lines: { count: 65250, covered: 30251, percent: 46.36 },
            total_regions: { count: 66197, covered: 30290, percent: 45.76 },
            total_functions: { count: 6777, covered: 2870, percent: 42.35 },
            files: [
                {
                    path: "crates/aioduct/src/sse/mod.rs",
                    html_path: "coverage/home/runner/work/aioduct/aioduct/crates/aioduct/src/sse/mod.rs.html",
                    lines: { count: 100, covered: 88, percent: 88.0 },
                    regions: { count: 150, covered: 120, percent: 80.0 },
                    functions: { count: 10, covered: 9, percent: 90.0 },
                },
                {
                    path: "crates/aioduct/src/bad.rs",
                    html_path: "../escape.html",
                    lines: { count: 20, covered: 10, percent: 50.0 },
                },
            ],
        },
        {
            date: 1000,
            commit: { id: "aaece7df3" },
            run_url: "javascript:alert(1)",
            target_count: 43,
            total_lines: { count: 60000, covered: 24468, percent: 40.78 },
            total_regions: { count: 61000, covered: 24400, percent: 40.0 },
            total_functions: { count: 6000, covered: 2300, percent: 38.33 },
            files: [
                {
                    path: "crates/aioduct/src/sse/mod.rs",
                    lines: { count: 100, covered: 80, percent: 80.0 },
                    regions: { count: 150, covered: 110, percent: 73.3 },
                    functions: { count: 10, covered: 8, percent: 80.0 },
                },
            ],
        },
    ];

    const runs = normalizeCoverageRuns(raw);
    assert.equal(runs.length, 2);
    assert.equal(runs[0].date, 1000);
    assert.equal(runs[0].runUrl, null);
    assert.equal(runs[1].date, 2000);
    assert.equal(runs[1].targetCount, 51);
    assert.equal(
        runs[1].runUrl,
        "https://github.com/adamcavendish/aioduct/actions/runs/50299230641",
    );
    assert.equal(runs[1].files[0].path, "crates/aioduct/src/bad.rs");
    assert.equal(runs[1].files[0].htmlPath, null);
    assert.equal(
        runs[1].files[1].htmlPath,
        "coverage/home/runner/work/aioduct/aioduct/crates/aioduct/src/sse/mod.rs.html",
    );

    assert.equal(Number(overallDelta(runs, "totalLines").toFixed(2)), 5.58);
    assert.equal(Number(fileLineDelta(runs, "crates/aioduct/src/sse/mod.rs").toFixed(1)), 8.0);
    assert.equal(fileLineDelta(runs, "crates/aioduct/src/bad.rs"), null);

    const overall = seriesForSelection(runs, "overall:lines");
    assert.deepEqual(overall.points.map((p) => p.percent), [40.78, 46.36]);
    const fileSeries = seriesForSelection(runs, "file:crates/aioduct/src/sse/mod.rs");
    assert.deepEqual(fileSeries.points.map((p) => p.percent), [80.0, 88.0]);
});

test("sorts rows by path, line percentage, and uncovered line count", () => {
    const rows = [
        { path: "b.rs", lines: { count: 100, covered: 20, percent: 20.0 } },
        { path: "a.rs", lines: { count: 1000, covered: 500, percent: 50.0 } },
        { path: "c.rs", lines: { count: 10, covered: 10, percent: 100.0 } },
    ];

    assert.deepEqual(sortFileRows(rows, "path").map((r) => r.path), ["a.rs", "b.rs", "c.rs"]);
    assert.deepEqual(sortFileRows(rows, "lines-asc").map((r) => r.path), ["b.rs", "a.rs", "c.rs"]);
    assert.deepEqual(sortFileRows(rows, "lines-desc").map((r) => r.path), ["c.rs", "a.rs", "b.rs"]);
    assert.deepEqual(sortFileRows(rows, "uncovered-desc").map((r) => r.path), ["a.rs", "b.rs", "c.rs"]);
});

test("sanitizes unsafe html paths and URLs and handles empty envelopes", () => {
    assert.equal(sanitizeHtmlReportPath("coverage/a/b.rs.html"), "coverage/a/b.rs.html");
    assert.equal(sanitizeHtmlReportPath("/etc/passwd.html"), null);
    assert.equal(sanitizeHtmlReportPath("coverage/../../evil.html"), null);
    assert.equal(sanitizeHtmlReportPath("https://evil.test/x.html"), null);
    assert.equal(sanitizeHtmlReportPath("coverage/a.txt"), null);
    assert.equal(sanitizeRunUrl("http://insecure.example"), null);
    assert.equal(normalizeCoverageRuns(null).length, 0);
    assert.equal(normalizeCoverageRuns([]).length, 0);
});

test("clamps trend days between 1 and 60 with 14-day default and filters runs", () => {
    assert.equal(DEFAULT_TREND_DAYS, 14);
    assert.equal(MIN_TREND_DAYS, 1);
    assert.equal(MAX_TREND_DAYS, 60);

    assert.equal(clampTrendDays(undefined), 14);
    assert.equal(clampTrendDays(""), 14);
    assert.equal(clampTrendDays(Number.NaN), 14);
    assert.equal(clampTrendDays(0), 1);
    assert.equal(clampTrendDays(-5), 1);
    assert.equal(clampTrendDays(1), 1);
    assert.equal(clampTrendDays(14), 14);
    assert.equal(clampTrendDays("30"), 30);
    assert.equal(clampTrendDays(60), 60);
    assert.equal(clampTrendDays(120), 60);

    const end = 1_800_000_000_000;
    const sample = [
        { date: end - 61 * MS_PER_DAY },
        { date: end - 60 * MS_PER_DAY },
        { date: end - 15 * MS_PER_DAY },
        { date: end - 14 * MS_PER_DAY },
        { date: end - 1 * MS_PER_DAY },
        { date: end },
    ];

    assert.equal(filterRunsByDays([], 14).length, 0);
    assert.equal(filterRunsByDays([{ date: end }], 1).length, 1);
    assert.deepEqual(
        filterRunsByDays(sample, 1).map((r) => (end - r.date) / MS_PER_DAY),
        [1, 0],
    );
    assert.deepEqual(
        filterRunsByDays(sample).map((r) => (end - r.date) / MS_PER_DAY),
        [14, 1, 0],
    );
    assert.deepEqual(
        filterRunsByDays(sample, 60).map((r) => (end - r.date) / MS_PER_DAY),
        [60, 15, 14, 1, 0],
    );
    assert.deepEqual(
        filterRunsByDays(sample, 999).map((r) => (end - r.date) / MS_PER_DAY),
        [60, 15, 14, 1, 0],
    );
});
