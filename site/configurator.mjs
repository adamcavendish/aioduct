const nativeRuntimes = ['tokio', 'smol', 'compio'];
const providers = ['rustls-ring', 'rustls-aws-lc-rs'];

const nativeOnly = [
    ...nativeRuntimes, 'wasmtime', 'blocking', 'dns', 'doh', 'dot',
    'http3', 'rustls', ...providers,
];

// A homepage example selects one runtime. The configurator also allows
// combinations of native runtimes and an independent Wasmtime host.
export function selectRuntime(selected, runtime) {
    for (const name of nativeRuntimes) selected.delete(name);
    selected.delete('wasi-p2');
    selected.add(runtime);
}

// A multi-runtime manifest can show one example at a time. Prefer the
// runtime the reader just picked, then keep the current example if possible.
export function exampleRuntime(features, current, preferred) {
    const active = nativeRuntimes.filter(name => features.has(name));
    return [preferred, current].find(name => active.includes(name)) ?? active[0];
}

export function setFeature(selected, name, checked) {
    if (checked) {
        if (providers.includes(name)) {
            for (const provider of providers) selected.delete(provider);
        }
        selected.add(name);
    } else {
        selected.delete(name);
        if (name === 'rustls') {
            selected.delete('http3');
            selected.delete('doh');
            selected.delete('dot');
        }
        if (name === 'dns') {
            selected.delete('doh');
            selected.delete('dot');
        }
    }
}

// Keep explicit choices separate from implied features. A guest build can
// temporarily hide native settings without losing the user's TLS provider.
export function resolveFeatures(selected) {
    const features = new Set(selected);
    const disabled = new Set();

    if (features.has('wasi-p2')) {
        for (const name of nativeOnly) disabled.add(name);
    } else {
        if (features.has('doh') || features.has('dot')) {
            features.add('dns');
            features.add('rustls');
        }
        if (features.has('http3')) features.add('rustls');

        if (!features.has('rustls')) {
            for (const name of providers) disabled.add(name);
        } else if (!features.has('rustls-aws-lc-rs')) {
            features.add('rustls-ring');
        } else {
            features.delete('rustls-ring');
        }
    }

    for (const name of disabled) features.delete(name);
    return { features, disabled };
}

export function configWarning(features) {
    const selected = new Set(features);
    const hasNative = nativeRuntimes.some(name => selected.has(name));
    if (!hasNative && !selected.has('wasi-p2')) {
        return selected.has('wasmtime')
            ? 'Select Tokio, smol, or compio for the Wasmtime host.'
            : 'Select a runtime to generate your Cargo.toml.';
    }
    if (selected.has('http3') && !selected.has('tokio') && !selected.has('smol')) {
        return 'The built-in HTTP/3 transport requires Tokio or smol.';
    }
    return '';
}

export function cargoToml(features) {
    const flags = features.map(name => `"${name}"`).join(', ');
    return `[dependencies]\naioduct = { version = "0.2.6", features = [${flags}] }`;
}
