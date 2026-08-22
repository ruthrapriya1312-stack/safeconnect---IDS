// No auto-refresh - manual only
let scanInProgress = false;
let networks = [];

async function startScan() {
    console.log(`[${new Date().toLocaleTimeString()}] Scan button clicked - starting fresh scan`);
    if (scanInProgress) {
        console.log('Scan already in progress, ignoring');
        return;
    }
    scanInProgress = true;
    
    const btn = document.getElementById('scanBtn');
    const statusDiv = document.getElementById('scanStatus');
    
    // Reset UI immediately to 0/clear
    resetDashboardUI();
    statusDiv.innerHTML = '<div class="alert alert-info">Scanning nearby WiFi networks... (fresh scan)</div>';
    btn.textContent = '⏳ Scanning...';
    btn.disabled = true;
    
    try {
        const response = await fetch('/api/scan', {
            method: 'POST',
            headers: {'Content-Type': 'application/json'},
        });
        const data = await response.json();
        
        if (data.success) {
            console.log(`[${new Date().toLocaleTimeString()}] Scan complete - found ${data.count} networks:`, data.summary);
            statusDiv.innerHTML = `<div class="alert alert-success">Fresh scan complete! Found ${data.count} networks.</div>`;
            updateDashboard(data);
        } else {
            console.log(`[${new Date().toLocaleTimeString()}] Scan failed:`, data.error);
            statusDiv.innerHTML = `<div class="alert alert-danger">Scan failed: ${data.error}</div>`;
        }
    } catch (error) {
        console.error(`[${new Date().toLocaleTimeString()}] Scan network error:`, error);
        statusDiv.innerHTML = `<div class="alert alert-danger">Network error: ${error.message}</div>`;
    } finally {
        btn.textContent = '🔄 Start Scanning';
        btn.disabled = false;
        scanInProgress = false;
    }
}

function resetDashboardUI() {
    console.log('Resetting dashboard UI to zero state');
    networks = [];
    computeAndUpdateSummary();
    
    // Clear table (for consistency)
    const tbody = document.querySelector('table tbody');
    if (tbody) tbody.innerHTML = '';
}

function getSecurityType(security) {
    if (!security || security.trim() === "") return "Open";

    const sec = security.toUpperCase();

    if (sec.includes("WEP")) return "WEP";
    if (sec.includes("WPA3")) return "WPA3";
    if (sec.includes("WPA2") || sec.includes("CCMP")) return "WPA2";
    if (sec.includes("WPA")) return "WPA1";

    return "Open";
}

function computeAndUpdateSummary() {
    console.log('Computing summary from networks, length:', networks.length);
    console.log('Sample networks:', networks.slice(0, 2)); // log first 2
    
    const total = networks.length;
    const safeCount = networks.filter(n => n.status === 'SAFE').length;
    const suspiciousCount = networks.filter(n => n.status === 'SUSPICIOUS').length;
    const vulnerableCount = networks.filter(n => n.status === 'VULNERABLE').length;
    const evilTwinCount = networks.filter(n => n.reason && n.reason.includes('Evil Twin')).length;
    
    console.log('Summary:', {total, safeCount, suspiciousCount, vulnerableCount, evilTwinCount});
    
    // Update summary cards
    const cards = {
        total: document.querySelector('.summary-card:nth-child(1) h3'),
        safe: document.querySelector('.summary-card:nth-child(2) h3'),
        suspicious: document.querySelector('.summary-card:nth-child(3) h3'),
        vulnerable: document.querySelector('.summary-card:nth-child(4) h3'),
        evil: document.querySelector('.summary-card:nth-child(5) h3')
    };
    if (cards.total) cards.total.textContent = total;
    if (cards.safe) cards.safe.textContent = safeCount;
    if (cards.suspicious) cards.suspicious.textContent = suspiciousCount;
    if (cards.vulnerable) cards.vulnerable.textContent = vulnerableCount;
    if (cards.evil) cards.evil.textContent = evilTwinCount;
    
    // Update header
    const header = document.querySelector('.card h3:last-child') || document.querySelector('div.card h3');
    if (header) header.textContent = `📋 Network Analysis (${total} networks)`;
}

function updateDashboard(data) {
    networks = data.scans || [];
    computeAndUpdateSummary();
    
    // Update table
    const tbody = document.querySelector('table tbody');
    if (tbody) {
        tbody.innerHTML = networks.map(scan => `
            <tr>
                <td>${scan.id || '-'}</td>
                <td>${escapeHtml(scan.ssid)}</td>
                <td>${escapeHtml(scan.bssid)}</td>
                <td>${scan.signal}%</td>
                <td>${getSecurityType(scan.security)}</td>
                <td class="status-${scan.status.toLowerCase()}">${scan.status}</td>
                <td>${escapeHtml(scan.reason || '-')}</td>
                <td>${new Date(scan.timestamp).toLocaleTimeString()}</td>
            </tr>
        `).join('');
    }
}

function escapeHtml(text) {
    const div = document.createElement('div');
    div.textContent = text;
    return div.innerHTML;
}

// Removed duplicate showAlert function
