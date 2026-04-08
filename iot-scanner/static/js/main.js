let pollInterval = null;

function startScan() {
    const networkRange = document.getElementById('networkRange').value.trim();
    const scanPorts = document.getElementById('scanPorts').checked;

    document.getElementById('startScanBtn').disabled = true;
    document.getElementById('startScanBtn').innerHTML = '<span class="spinner-border spinner-border-sm me-1"></span> Scanning...';
    document.getElementById('downloadBtn').disabled = true;
    document.getElementById('progressSection').classList.remove('d-none');
    document.getElementById('summarySection').classList.add('d-none');
    document.getElementById('devicesSection').classList.add('d-none');
    document.getElementById('emptyState').classList.add('d-none');
    document.getElementById('alertSection').innerHTML = '';
    setProgress(0, 'Starting scan...');

    fetch('/scan', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ network_range: networkRange || null, scan_ports: scanPorts })
    })
    .then(r => r.json())
    .then(data => {
        if (data.error) {
            showAlert('danger', data.error);
            resetScanBtn();
            return;
        }
        pollInterval = setInterval(pollStatus, 1500);
    })
    .catch(err => {
        showAlert('danger', 'Failed to start scan: ' + err.message);
        resetScanBtn();
    });
}

function pollStatus() {
    fetch('/status')
    .then(r => r.json())
    .then(data => {
        setProgress(data.progress, data.message);

        if (data.error) {
            clearInterval(pollInterval);
            showAlert('danger', 'Scan error: ' + data.error);
            resetScanBtn();
            return;
        }

        if (!data.running && data.has_result) {
            clearInterval(pollInterval);
            setProgress(100, 'Scan complete!');
            fetchResults();
        } else if (!data.running && !data.has_result && !data.error) {
            clearInterval(pollInterval);
            resetScanBtn();
        }
    })
    .catch(() => {});
}

function fetchResults() {
    fetch('/results')
    .then(r => r.json())
    .then(data => {
        renderResults(data);
        resetScanBtn();
        document.getElementById('downloadBtn').disabled = false;
    })
    .catch(err => {
        showAlert('danger', 'Failed to load results.');
        resetScanBtn();
    });
}

function renderResults(data) {
    const summary = data.summary || {};
    document.getElementById('sumTotal').textContent = summary.total_devices || 0;
    document.getElementById('sumClean').textContent = summary.clean_devices || 0;
    document.getElementById('sumVuln').textContent = summary.vulnerable_devices || 0;
    document.getElementById('sumHigh').textContent = summary.high_risk_cves || 0;
    document.getElementById('summarySection').classList.remove('d-none');

    const devices = data.devices || [];
    if (devices.length === 0) {
        document.getElementById('emptyState').classList.remove('d-none');
        return;
    }

    const list = document.getElementById('devicesList');
    list.innerHTML = '';
    devices.forEach(device => {
        list.appendChild(buildDeviceCard(device));
    });
    document.getElementById('devicesSection').classList.remove('d-none');
}

function buildDeviceCard(device) {
    const hasVulns = device.vulnerabilities && device.vulnerabilities.length > 0;
    const hasHigh = device.vulnerabilities && device.vulnerabilities.some(v => ['HIGH','CRITICAL'].includes(v.severity));
    const riskClass = hasHigh ? 'risk-high' : (hasVulns ? 'risk-medium' : 'risk-clean');
    const id = 'dev_' + device.ip.replace(/\./g, '_');

    const div = document.createElement('div');
    div.className = `card bg-black border-secondary mb-3 device-card ${riskClass}`;
    div.innerHTML = `
        <div class="card-body">
            <div class="d-flex justify-content-between align-items-start flex-wrap gap-2">
                <div>
                    <span class="fw-bold text-info font-monospace">${escHtml(device.ip)}</span>
                    ${device.hostname ? `<span class="text-secondary ms-2 small">${escHtml(device.hostname)}</span>` : ''}
                    <div class="small text-secondary mt-1">
                        <i class="bi bi-cpu me-1"></i>${escHtml(device.vendor || 'Unknown Vendor')}
                        ${device.mac ? `<span class="ms-3"><i class="bi bi-ethernet me-1"></i>${escHtml(device.mac)}</span>` : ''}
                    </div>
                </div>
                <div class="d-flex gap-2 align-items-center">
                    ${hasHigh
                        ? '<span class="badge bg-danger-subtle text-danger border border-danger-subtle"><i class="bi bi-exclamation-triangle-fill me-1"></i>High Risk</span>'
                        : hasVulns
                        ? '<span class="badge bg-warning-subtle text-warning border border-warning-subtle"><i class="bi bi-exclamation-circle-fill me-1"></i>Vulnerable</span>'
                        : '<span class="badge bg-success-subtle text-success border border-success-subtle"><i class="bi bi-shield-check me-1"></i>Clean</span>'
                    }
                    <button class="btn btn-sm btn-outline-secondary" type="button"
                        data-bs-toggle="collapse" data-bs-target="#${id}" aria-expanded="false">
                        <i class="bi bi-chevron-down"></i>
                    </button>
                </div>
            </div>

            <div class="mt-2">
                ${buildPortsBadges(device.open_ports)}
            </div>

            <div class="collapse mt-3" id="${id}">
                ${buildVulnsSection(device.vulnerabilities)}
                ${buildRecsSection(device.recommendations)}
            </div>
        </div>
    `;
    return div;
}

function buildPortsBadges(ports) {
    if (!ports || ports.length === 0) return '<span class="text-secondary small">No open ports detected</span>';
    return ports.map(p =>
        `<span class="port-badge">${p.port}/${p.protocol} <span class="text-secondary">${escHtml(p.service)}</span></span>`
    ).join('');
}

function buildVulnsSection(vulns) {
    if (!vulns || vulns.length === 0) {
        return `<div class="text-success small mb-2"><i class="bi bi-shield-check me-1"></i>No CVEs found for this vendor</div>`;
    }
    const items = vulns.map(v => {
        const sev = v.severity || 'UNKNOWN';
        const score = v.score ? `<span class="score-pill score-${sev.toLowerCase()}">${v.score}</span>` : '';
        return `<div class="cve-item">
            <div class="d-flex justify-content-between align-items-start">
                <span class="fw-bold text-light font-monospace small">${escHtml(v.id)}</span>
                <span>
                    <span class="severity-badge-${sev} px-2 py-0 rounded-pill small fw-bold">${sev}</span>
                    ${score}
                </span>
            </div>
            <div class="text-secondary mt-1" style="line-height:1.4">${escHtml(v.description)}</div>
            ${v.published ? `<div class="text-secondary mt-1" style="font-size:0.75rem"><i class="bi bi-calendar3 me-1"></i>${escHtml(v.published)}</div>` : ''}
        </div>`;
    }).join('');
    return `<div class="mb-3">
        <div class="small text-danger fw-bold mb-2"><i class="bi bi-bug me-1"></i>CVEs Found (${vulns.length})</div>
        ${items}
    </div>`;
}

function buildRecsSection(recs) {
    if (!recs || recs.length === 0) return '';
    const items = recs.map(r =>
        `<div class="rec-item"><i class="bi bi-arrow-right-circle text-warning me-2"></i>${escHtml(r)}</div>`
    ).join('');
    return `<div>
        <div class="small text-warning fw-bold mb-2"><i class="bi bi-lightbulb me-1"></i>Recommendations</div>
        ${items}
    </div>`;
}

function setProgress(pct, msg) {
    document.getElementById('progressBar').style.width = pct + '%';
    document.getElementById('progressPct').textContent = pct + '%';
    document.getElementById('progressMessage').textContent = msg || '';
}

function resetScanBtn() {
    const btn = document.getElementById('startScanBtn');
    btn.disabled = false;
    btn.innerHTML = '<i class="bi bi-play-fill me-1"></i> Start Scan';
}

function downloadReport() {
    window.location.href = '/report';
}

function showAlert(type, msg) {
    document.getElementById('alertSection').innerHTML =
        `<div class="alert alert-${type} alert-dismissible fade show" role="alert">
            <i class="bi bi-exclamation-circle me-2"></i>${escHtml(msg)}
            <button type="button" class="btn-close" data-bs-dismiss="alert"></button>
        </div>`;
}

function escHtml(str) {
    if (!str) return '';
    return String(str)
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;');
}
