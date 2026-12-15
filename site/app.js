// Feature-flag constraint model
const CONSTRAINTS = {
    // feature → features it requires (auto-enabled)
    dependencies: {
        'http3': ['rustls'],
        'doh': ['hickory-dns'],
        'dot': ['hickory-dns'],
        'hickory-dns': ['tokio'],
        'blocking': ['tokio'],
        'rustls-ring': ['rustls'],
        'rustls-aws-lc-rs': ['rustls'],
    },
    // The guest targets wasm32-wasip2. The host is a separate native build.
    nativeOnly: [
        'tokio', 'smol', 'compio', 'wasmtime', 'http3', 'blocking', 'hickory-dns',
        'doh', 'dot', 'rustls', 'rustls-ring', 'rustls-aws-lc-rs',
    ],
};

const VERSION = '0.2.6';

// --- Feature Configurator ---

function getCheckedFeatures() {
    const checkboxes = document.querySelectorAll('input[name="feature"]:checked');
    return Array.from(checkboxes).map(cb => cb.value);
}

function setFeatureChecked(name, checked) {
    const cb = document.querySelector(`input[name="feature"][value="${name}"]`);
    if (cb && !cb.disabled) {
        cb.checked = checked;
    }
}

function setFeatureDisabled(name, disabled, reason) {
    const cb = document.querySelector(`input[name="feature"][value="${name}"]`);
    if (!cb) return;
    const label = cb.closest('.feature-checkbox');
    cb.disabled = disabled;
    if (disabled) {
        cb.checked = false;
        label.classList.add('disabled');
        label.title = reason || '';
    } else {
        label.classList.remove('disabled');
        label.title = '';
    }
}

function applyConstraints() {
    // Apply dependencies: if feature X is checked, also check its deps
    const checked = getCheckedFeatures();
    for (const feature of checked) {
        const deps = CONSTRAINTS.dependencies[feature];
        if (deps) {
            for (const dep of deps) {
                setFeatureChecked(dep, true);
            }
        }
    }

    const guest = checked.includes('wasi-p2');
    for (const feature of CONSTRAINTS.nativeOnly) {
        setFeatureDisabled(feature, guest, 'Choose a native runtime to configure the host');
    }

    updateCargoOutput();
}

function updateCargoOutput() {
    const features = getCheckedFeatures();
    const output = document.getElementById('cargo-output');
    const warnings = document.getElementById('config-warnings');

    let toml;
    if (features.length === 0) {
        toml = `[dependencies]\naioduct = "${VERSION}"`;
    } else {
        const featureStr = features.map(f => `"${f}"`).join(', ');
        toml = `[dependencies]\naioduct = { version = "${VERSION}", features = [${featureStr}] }`;
    }
    output.textContent = toml;

    // Warnings
    let warningHtml = '';
    if (features.includes('http3') && !features.includes('rustls-ring') && !features.includes('rustls-aws-lc-rs')) {
        warningHtml += '<div class="warning">http3 requires a crypto backend: add rustls-ring or rustls-aws-lc-rs</div>';
    }
    if (!features.some(f => ['tokio', 'smol', 'compio', 'wasi-p2'].includes(f))) {
        warningHtml += '<div class="warning">No runtime selected — aioduct requires at least one runtime feature</div>';
    }
    if (features.includes('wasmtime') && !features.some(f => ['tokio', 'smol', 'compio'].includes(f))) {
        warningHtml += '<div class="warning">wasmtime requires a native host runtime: add tokio, smol, or compio</div>';
    }
    if (features.includes('rustls-ring') && features.includes('rustls-aws-lc-rs')) {
        warningHtml += '<div class="info">Both crypto backends selected — only one is needed (ring is simpler to compile)</div>';
    }
    warnings.innerHTML = warningHtml;
}

function initConfigurator() {
    document.querySelectorAll('input[name="feature"]').forEach(cb => {
        cb.addEventListener('change', applyConstraints);
    });
    // Initial state
    applyConstraints();
}

// Keep the request and the install command on the same runtime.
function initExample() {
    const buttons = document.querySelectorAll('.runtime-picker button');
    for (const button of buttons) {
        button.addEventListener('click', () => {
            const local = button.value === 'compio';
            for (const option of buttons) {
                option.setAttribute('aria-pressed', String(option === button));
            }
            document.querySelectorAll('[data-client]').forEach(name => {
                name.textContent = button.value[0].toUpperCase() + button.value.slice(1) + 'Client';
            });
            document.getElementById('build-method').textContent = local ? 'build_local' : 'build';
            document.getElementById('get-method').textContent = local ? 'get_local' : 'get';
            document.getElementById('runtime-name').textContent = button.value;
        });
    }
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
    initExample();
    initCopy(document.querySelector('.install button'), document.querySelector('.install code'));
    initCopy(document.getElementById('copy-btn'), document.getElementById('cargo-output'));
    initConfigurator();
});
