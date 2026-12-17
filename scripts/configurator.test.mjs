import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

import {
    cargoToml, configWarning, exampleRuntime, resolveFeatures, selectRuntime, setFeature,
} from "../site/configurator.mjs";

test("the static Cargo snippet matches the checked controls and includes ring", () => {
    const html = readFileSync(new URL("../site/index.html", import.meta.url), "utf8");
    const defaults = [...html.matchAll(/<input\b[^>]*\bchecked\b[^>]*>/g)]
        .map(([input]) => input.match(/value="([^"]+)"/)[1]);
    assert.deepEqual(defaults, ["tokio", "rustls", "rustls-ring", "json"]);
    const { features } = resolveFeatures(defaults);
    assert.equal(cargoToml([...features]), html.match(/<code id="cargo-output">([^<]+)<\/code>/)[1]);
});

test("rustls uses one provider and remembers the choice across TLS toggles", () => {
    const selected = new Set(["smol", "rustls"]);
    assert.deepEqual(resolveFeatures(selected).features, new Set(["smol", "rustls", "rustls-ring"]));
    setFeature(selected, "rustls-aws-lc-rs", true);
    assert.deepEqual(resolveFeatures(selected).features, new Set(["smol", "rustls", "rustls-aws-lc-rs"]));
    setFeature(selected, "rustls", false);
    assert.deepEqual(resolveFeatures(selected).features, new Set(["smol"]));
    setFeature(selected, "rustls", true);
    assert.ok(resolveFeatures(selected).features.has("rustls-aws-lc-rs"));
    setFeature(selected, "rustls-ring", true);
    assert.deepEqual(resolveFeatures(selected).features, new Set(["smol", "rustls", "rustls-ring"]));
});

test("HTTP/3 enables TLS with a provider and turns off with TLS", () => {
    const selected = new Set(["tokio", "http3"]);
    assert.deepEqual(resolveFeatures(selected).features, new Set(["tokio", "http3", "rustls", "rustls-ring"]));
    setFeature(selected, "rustls", false);
    assert.deepEqual(resolveFeatures(selected).features, new Set(["tokio"]));
});

test("a homepage runtime replaces manual runtime selections and preserves other features", () => {
    const selected = new Set(["tokio", "smol", "json", "blocking", "wasmtime"]);
    assert.deepEqual(resolveFeatures(selected).features, selected);
    selectRuntime(selected, "compio");
    assert.deepEqual(resolveFeatures(selected).features, new Set(["compio", "json", "blocking", "wasmtime"]));
    setFeature(selected, "wasi-p2", true);
    assert.deepEqual(resolveFeatures(selected).features, new Set(["wasi-p2", "json"]));
    selectRuntime(selected, "smol");
    assert.deepEqual(resolveFeatures(selected).features, new Set(["smol", "json", "blocking", "wasmtime"]));
});

test("DoT and DoH imply native dns and rustls without requiring Tokio", () => {
    const selected = new Set(["compio", "dot"]);
    assert.deepEqual(
        resolveFeatures(selected).features,
        new Set(["compio", "dot", "dns", "rustls", "rustls-ring"]),
    );
    setFeature(selected, "dot", false);
    assert.deepEqual(resolveFeatures(selected).features, new Set(["compio"]));

    const dohSelected = new Set(["smol", "doh"]);
    assert.deepEqual(
        resolveFeatures(dohSelected).features,
        new Set(["smol", "doh", "dns", "rustls", "rustls-ring"]),
    );
    setFeature(dohSelected, "rustls", false);
    assert.deepEqual(resolveFeatures(dohSelected).features, new Set(["smol"]));

    const bothSelected = new Set(["tokio", "dot", "doh"]);
    assert.deepEqual(
        resolveFeatures(bothSelected).features,
        new Set(["tokio", "dot", "doh", "dns", "rustls", "rustls-ring"]),
    );
    setFeature(bothSelected, "dns", false);
    assert.deepEqual(resolveFeatures(bothSelected).features, new Set(["tokio"]));

    const nativeDns = new Set(["compio", "dns", "dot", "doh", "json"]);
    setFeature(nativeDns, "wasi-p2", true);
    const wasiState = resolveFeatures(nativeDns);
    assert.deepEqual(wasiState.features, new Set(["wasi-p2", "json"]));
    assert.ok(wasiState.disabled.has("dns"));
    assert.ok(wasiState.disabled.has("dot"));
    assert.ok(wasiState.disabled.has("doh"));
    selectRuntime(nativeDns, "smol");
    assert.deepEqual(
        resolveFeatures(nativeDns).features,
        new Set(["smol", "dns", "dot", "doh", "json", "rustls", "rustls-ring"]),
    );
});

test("the example follows runtime edits and ignores unrelated changes", () => {
    const features = new Set(["tokio", "compio", "json"]);
    assert.equal(exampleRuntime(features, "tokio", "compio"), "compio");
    assert.equal(exampleRuntime(features, "compio", "json"), "compio");
    features.delete("compio");
    assert.equal(exampleRuntime(features, "compio", "compio"), "tokio");
    assert.equal(exampleRuntime(new Set(["wasi-p2"]), "compio"), undefined);
});

test("HTTP/3 warning accepts Tokio or smol and warns for unsupported runtimes", () => {
    assert.equal(configWarning(["tokio", "http3", "rustls", "rustls-ring"]), "");
    assert.equal(configWarning(["smol", "http3", "rustls", "rustls-ring"]), "");
    assert.equal(
        configWarning(["compio", "http3", "rustls", "rustls-ring"]),
        "The built-in HTTP/3 transport requires Tokio or smol.",
    );
    assert.equal(
        configWarning(["http3", "rustls", "rustls-ring"]),
        "Select a runtime to generate your Cargo.toml.",
    );
    assert.equal(
        configWarning(["wasmtime"]),
        "Select Tokio, smol, or compio for the Wasmtime host.",
    );
});
