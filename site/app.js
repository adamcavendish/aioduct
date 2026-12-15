import {
    cargoToml, exampleRuntime, resolveFeatures, selectRuntime, setFeature,
} from './configurator.mjs';

function updateCargoOutput(features, runtime) {
    const output = document.getElementById('cargo-output');
    const warnings = document.getElementById('config-warnings');
    const copy = document.getElementById('copy-btn');

    copy.textContent = 'Copy';
    copy.disabled = !runtime && !features.includes('wasi-p2');
    if (copy.disabled) {
        output.textContent = '';
        warnings.textContent = features.includes('wasmtime')
            ? 'Select Tokio, smol, or compio for the Wasmtime host.'
            : 'Select a runtime to generate your Cargo.toml.';
        return;
    }

    output.textContent = cargoToml(features);
    warnings.textContent = features.includes('http3') && !features.includes('tokio')
        ? 'The built-in HTTP/3 transport requires Tokio.'
        : '';
}

function updateExample(runtime) {
    for (const button of document.querySelectorAll('.runtime-picker button')) {
        button.setAttribute('aria-pressed', String(button.value === runtime));
    }
    for (const name of document.querySelectorAll('[data-client]')) {
        name.textContent = runtime[0].toUpperCase() + runtime.slice(1) + 'Client';
    }
    document.getElementById('build-method').textContent = runtime === 'compio' ? 'build_local' : 'build';
    document.getElementById('get-method').textContent = runtime === 'compio' ? 'get_local' : 'get';
    document.getElementById('runtime-name').textContent = runtime;
    document.querySelector('.install button').textContent = 'Copy';
}

function initConfigurator() {
    const inputs = [...document.querySelectorAll('.config-features input')];
    const checkedFeatures = () => inputs.filter(input => input.checked).map(input => input.value);
    const selected = new Set(checkedFeatures());

    function render(preferred) {
        const { features, disabled } = resolveFeatures(selected);
        for (const input of inputs) {
            input.checked = features.has(input.value);
            input.disabled = disabled.has(input.value);
            input.closest('label').classList.toggle('disabled', input.disabled);
        }

        const current = document.getElementById('runtime-name').textContent;
        const runtime = exampleRuntime(features, current, preferred);
        if (runtime && runtime !== current) updateExample(runtime);

        // Use the same order as the visible controls, regardless of click order.
        updateCargoOutput(checkedFeatures(), runtime);
    }

    for (const input of inputs) {
        input.addEventListener('change', () => {
            setFeature(selected, input.value, input.checked);
            render(input.value);
        });
    }
    for (const button of document.querySelectorAll('.runtime-picker button')) {
        button.addEventListener('click', () => {
            selectRuntime(selected, button.value);
            render(button.value);
        });
    }
    render();
}

function initCopy(button, source) {
    button.addEventListener('click', async () => {
        try {
            await navigator.clipboard.writeText(source.textContent);
            button.textContent = 'Copied!';
        } catch {
            window.getSelection().selectAllChildren(source);
            button.textContent = 'Selected';
        }
        setTimeout(() => { button.textContent = 'Copy'; }, 1500);
    });
}

// --- Init ---

document.addEventListener('DOMContentLoaded', () => {
    initCopy(document.querySelector('.install button'), document.querySelector('.install code'));
    initCopy(document.getElementById('copy-btn'), document.getElementById('cargo-output'));
    initConfigurator();
});
