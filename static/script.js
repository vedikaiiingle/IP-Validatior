document.addEventListener('DOMContentLoaded', () => {
    // --- Elements ---
    const analyzeBtn = document.getElementById('btn-analyze');
    const themeBtn = document.getElementById('theme-btn');
    const ipInput = document.getElementById('ip-input');
    const cidrInput = document.getElementById('cidr-input');
    const statusDisplay = document.getElementById('status-display');
    const appContainer = document.querySelector('.app-container');

    // Display Elements
    const octet1Map = document.querySelector('.matrix-grid .octet-block:nth-child(1) .binary-val');
    const octet2Map = document.querySelector('.matrix-grid .octet-block:nth-child(2) .binary-val');
    const octet3Map = document.querySelector('.matrix-grid .octet-block:nth-child(3) .binary-val');
    const octet4Map = document.querySelector('.matrix-grid .octet-block:nth-child(4) .binary-val');

    // State
    let isAnalyzing = false;
    let animationInterval = null;

    // --- Helpers ---
    function isValidIP(ip) {
        if (!ip) return false;
        const parts = ip.split('.');
        if (parts.length !== 4) return false;
        return parts.every(part => {
            const num = parseInt(part, 10);
            return !isNaN(num) && num >= 0 && num <= 255 && part === num.toString();
        });
    }

    function handleError(msg) {
        clearInterval(animationInterval);
        isAnalyzing = false;
        appContainer.classList.remove('analyzing');
        if (statusDisplay) {
            statusDisplay.innerText = "ERROR: " + msg.toUpperCase();
            statusDisplay.style.color = "#ff5f56";
            setTimeout(() => { statusDisplay.style.color = ""; }, 5000);
        }
        if (analyzeBtn) analyzeBtn.innerHTML = "RETRY";
    }

    function finalizeAnalysis(data) {
        if (!data) return;
        clearInterval(animationInterval);
        isAnalyzing = false;
        appContainer.classList.remove('analyzing');

        if (statusDisplay) statusDisplay.innerText = "ANALYSIS COMPLETE";
        if (analyzeBtn) analyzeBtn.innerHTML = "SUCCESS";

        // Update Matrix
        if (data.ipBinParts) {
            if (octet1Map) octet1Map.innerText = data.ipBinParts[0];
            if (octet2Map) octet2Map.innerText = data.ipBinParts[1];
            if (octet3Map) octet3Map.innerText = data.ipBinParts[2];
            if (octet4Map) octet4Map.innerText = data.ipBinParts[3];

            [octet1Map, octet2Map, octet3Map, octet4Map].forEach(el => {
                if (el) {
                    el.style.opacity = "1";
                    el.style.color = "var(--accent-secondary)";
                    el.style.textShadow = "0 0 5px var(--accent-secondary)";
                }
            });
        }

        // Update Allocation
        const allocationCard = document.querySelector('#card-allocation .card-value-large .placeholder-text');
        if (allocationCard) allocationCard.innerText = data.totalHosts.toLocaleString();

        // Update Scope
        const scopeCard = document.querySelector('#card-scope .card-value-large .placeholder-text');
        if (scopeCard) scopeCard.innerText = data.scope;
        const scopeSub = document.querySelector('#card-scope .value-sub');
        if (scopeSub) scopeSub.innerText = data.rfc;
        const scopeDetails = document.querySelector('.scope-details');
        if (scopeDetails) scopeDetails.innerText = `SCOPE: ${data.scope} (${data.rfc})`;

        // Update Prefix
        const cidrBadge = document.querySelector('.cidr-badge');
        if (cidrBadge) cidrBadge.innerText = `CIDR: /${cidrInput.value}`;
        const subnetValue = document.querySelector('.prefix-item:nth-child(1) .p-value');
        if (subnetValue) subnetValue.innerText = data.maskStr;
        const wildcardValue = document.querySelector('.prefix-item:nth-child(2) .p-value');
        if (wildcardValue) wildcardValue.innerText = data.wildStr;
        const hexValue = document.querySelector('.prefix-item:nth-child(3) .p-value');
        if (hexValue) hexValue.innerText = "0x" + data.hexStr;

        // Update ID Cards
        const netIdCard = document.querySelector('#card-netid .id-value');
        if (netIdCard) netIdCard.innerText = data.netID;
        const brdIdCard = document.querySelector('#card-brdid .id-value');
        if (brdIdCard) brdIdCard.innerText = data.brdID;

        // Gauge
        const gaugeProg = document.querySelector('.gauge-progress');
        if (gaugeProg) {
            gaugeProg.style.borderTopColor = "var(--accent-secondary)";
            gaugeProg.style.transform = "rotate(0deg)";
        }
    }

    async function startAnalysis() {
        if (isAnalyzing) return;
        const ip = ipInput.value.trim();
        const cidr = cidrInput.value.trim();

        if (!isValidIP(ip)) {
            alert("Please enter a valid IP address.");
            return;
        }

        isAnalyzing = true;
        appContainer.classList.add('analyzing');
        if (statusDisplay) statusDisplay.innerText = "CONNECTING TO BACKEND...";
        if (analyzeBtn) analyzeBtn.innerHTML = `PROCESSING...`;

        try {
            // Loading Animation
            animationInterval = setInterval(() => {
                [octet1Map, octet2Map, octet3Map, octet4Map].forEach(el => {
                    if (el) {
                        let binary = '';
                        for (let i = 0; i < 8; i++) binary += Math.random() > 0.5 ? '1' : '0';
                        el.innerText = binary;
                        el.style.opacity = "0.7";
                    }
                });
            }, 80);

            const res = await fetch('/analyze', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ ip, cidr })
            });
            const data = await res.json();

            if (data.success) {
                finalizeAnalysis(data);
            } else {
                handleError(data.error);
            }
        } catch (e) {
            handleError("Connection Failed");
            console.error(e);
        }
    }

    // --- Main Listeners ---
    if (analyzeBtn) {
        analyzeBtn.addEventListener('click', () => {
            if (analyzeBtn.innerText.includes("SUCCESS")) {
                analyzeBtn.innerText = "INITIALIZE GAUGE";
            }
            startAnalysis();
        });
    }

    if (themeBtn) {
        themeBtn.addEventListener('click', () => {
            const currentTheme = document.documentElement.getAttribute('data-theme');
            const newTheme = currentTheme === 'light' ? 'dark' : 'light';
            document.documentElement.setAttribute('data-theme', newTheme);
            themeBtn.innerHTML = newTheme === 'light'
                ? `<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"></path></svg>`
                : `<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="5"></circle><line x1="12" y1="1" x2="12" y2="3"></line><line x1="12" y1="21" x2="12" y2="23"></line><line x1="4.22" y1="4.22" x2="5.64" y2="5.64"></line><line x1="18.36" y1="18.36" x2="19.78" y2="19.78"></line><line x1="1" y1="12" x2="3" y2="12"></line><line x1="21" y1="12" x2="23" y2="12"></line><line x1="4.22" y1="19.78" x2="5.64" y2="18.36"></line><line x1="18.36" y1="5.64" x2="19.78" y2="4.22"></line></svg>`;
        });
    }

    // --- Advanced Tools ---
    // Tab Switching
    const navBtns = document.querySelectorAll('.nav-btn');
    const dashboardView = document.querySelector('.dashboard-grid');
    const advancedView = document.getElementById('advanced-view');

    navBtns.forEach(btn => {
        btn.addEventListener('click', () => {
            navBtns.forEach(b => b.classList.remove('active'));
            btn.classList.add('active');

            const target = btn.dataset.target;
            if (target === 'dashboard') {
                if (dashboardView) dashboardView.classList.remove('hidden');
                if (advancedView) advancedView.classList.add('hidden');
            } else {
                if (dashboardView) dashboardView.classList.add('hidden');
                if (advancedView) advancedView.classList.remove('hidden');
            }
        });
    });

    // 1. Subnet Calculator
    const btnSubnet = document.getElementById('btn-subnet');
    if (btnSubnet) {
        btnSubnet.addEventListener('click', async () => {
            const ipEl = document.getElementById('subnet-ip');
            const cidrEl = document.getElementById('subnet-cidr');
            const resultArea = document.getElementById('subnet-results');

            const ip = ipEl ? ipEl.value.trim() : '';
            const cidr = cidrEl ? cidrEl.value : '';

            if (!isValidIP(ip)) {
                alert("Invalid IP Address");
                return;
            }

            resultArea.innerHTML = '<div class="loading">Calculating...</div>';
            resultArea.classList.remove('hidden');

            try {
                const res = await fetch('/subnet', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ ip, cidr })
                });
                const data = await res.json();

                if (data.success) {
                    let tableHtml = `
                        <div class="kv-grid">
                            <div><span>Mask:</span> ${data.details.subnet_mask}</div>
                            <div><span>Hosts:</span> ${data.details.hosts_per_subnet}</div>
                            <div><span>Network:</span> ${data.details.network_id}</div>
                            <div><span>Broadcast:</span> ${data.details.broadcast_address}</div>
                        </div>
                        <div class="table-scroll">
                            <table class="result-table">
                                <thead>
                                    <tr>
                                        <th>#</th>
                                        <th>Network</th>
                                        <th>Start</th>
                                        <th>End</th>
                                        <th>Broadcast</th>
                                    </tr>
                                </thead>
                                <tbody>
                                    ${data.subnets.map(s => `
                                        <tr>
                                            <td>${s.subnet_num}</td>
                                            <td>${s.network}</td>
                                            <td>${s.first_host}</td>
                                            <td>${s.last_host}</td>
                                            <td>${s.broadcast}</td>
                                        </tr>
                                    `).join('')}
                                </tbody>
                            </table>
                        </div>
                    `;
                    resultArea.innerHTML = tableHtml;
                } else {
                    resultArea.innerHTML = `<div class="error">Error: ${data.error}</div>`;
                }
            } catch (e) {
                resultArea.innerHTML = `<div class="error">Request Failed</div>`;
            }
        });
    }

    // 2. Port Scanner
    const btnPort = document.getElementById('btn-port');
    if (btnPort) {
        btnPort.addEventListener('click', async () => {
            const ipEl = document.getElementById('port-ip');
            const resultArea = document.getElementById('port-results');
            const ip = ipEl ? ipEl.value.trim() : '';

            if (!isValidIP(ip)) {
                alert("Invalid IP Address");
                return;
            }

            resultArea.innerHTML = '<div class="loading">Scanning ports...</div>';
            resultArea.classList.remove('hidden');

            try {
                const res = await fetch('/port-scan', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ ip })
                });
                const data = await res.json();

                if (data.success) {
                    let html = `
                        <table class="result-table">
                            <thead>
                                <tr>
                                    <th>Port</th>
                                    <th>Service</th>
                                    <th>Status</th>
                                    <th>Latency</th>
                                </tr>
                            </thead>
                            <tbody>
                                ${data.results.map(r => `
                                    <tr class="${r.status === 'OPEN' ? 'row-open' : 'row-closed'}">
                                        <td>${r.port}</td>
                                        <td>${r.service}</td>
                                        <td><span class="status-badge ${r.status}">${r.status}</span></td>
                                        <td>${r.latency}</td>
                                    </tr>
                                `).join('')}
                            </tbody>
                        </table>
                    `;
                    resultArea.innerHTML = html;
                } else {
                    resultArea.innerHTML = `<div class="error">Error: ${data.error}</div>`;
                }
            } catch (e) {
                resultArea.innerHTML = `<div class="error">Scan Failed</div>`;
            }
        });
    }

    // 3. IPv6 Analyzer
    const btnIpv6 = document.getElementById('btn-ipv6');
    if (btnIpv6) {
        btnIpv6.addEventListener('click', async () => {
            const ipEl = document.getElementById('ipv6-ip');
            const resultArea = document.getElementById('ipv6-results');
            const ip = ipEl ? ipEl.value.trim() : '';

            resultArea.innerHTML = '<div class="loading">Analyzing IPv6...</div>';
            resultArea.classList.remove('hidden');

            try {
                const res = await fetch('/ipv6', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ ip })
                });
                const data = await res.json();

                if (data.success) {
                    resultArea.innerHTML = `
                        <div class="kv-list">
                            <div class="kv-item"><strong>Type:</strong> ${data.type}</div>
                            <div class="kv-item"><strong>Compressed:</strong> ${data.compressed}</div>
                            <div class="kv-item"><strong>Exploded:</strong> <span class="mono-small">${data.expanded}</span></div>
                            <div class="kv-item"><strong>Binary:</strong> <div class="binary-box">${data.binary}</div></div>
                        </div>
                    `;
                } else {
                    resultArea.innerHTML = `<div class="error">Error: ${data.error}</div>`;
                }
            } catch (e) {
                resultArea.innerHTML = `<div class="error">Analysis Failed</div>`;
            }
        });
    }

    // 4. MTU Test
    const btnMtu = document.getElementById('btn-mtu');
    if (btnMtu) {
        btnMtu.addEventListener('click', async () => {
            const ipEl = document.getElementById('mtu-ip');
            const resultArea = document.getElementById('mtu-results');
            const ip = ipEl ? ipEl.value.trim() : '';

            if (!isValidIP(ip)) {
                alert("Invalid IP Address");
                return;
            }

            resultArea.innerHTML = '<div class="loading">Testing Packet Sizes (This takes time)...</div>';
            resultArea.classList.remove('hidden');

            try {
                const res = await fetch('/mtu-test', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ ip })
                });
                const data = await res.json();

                if (data.success) {
                    let bars = data.points.map(p => `
                        <div class="mtu-bar-row">
                            <span class="lbl">${p.size}B</span>
                            <div class="bar-track">
                                 <div class="bar-fill ${p.status === 'OK' ? 'ok' : 'fail'}" style="width: ${p.status === 'OK' ? '100%' : '20%'}"></div>
                            </div>
                            <span class="stat">${p.status}</span>
                        </div>
                    `).join('');

                    resultArea.innerHTML = `
                        <div class="mtu-header">Detected MTU: <strong>${data.mtu} bytes</strong></div>
                        <div class="mtu-chart">${bars}</div>
                    `;
                } else {
                    resultArea.innerHTML = `<div class="error">Error: ${data.error}</div>`;
                }
            } catch (e) {
                resultArea.innerHTML = `<div class="error">Test Failed</div>`;
            }
        });
    }

    // 5. Speed Test
    const btnSpeed = document.getElementById('btn-speed');
    if (btnSpeed) {
        btnSpeed.addEventListener('click', async () => {
            const ipEl = document.getElementById('speed-ip');
            const resultArea = document.getElementById('speed-results');
            const ip = ipEl ? ipEl.value.trim() : '';

            if (!isValidIP(ip)) {
                alert("Invalid IP Address");
                return;
            }

            resultArea.innerHTML = '<div class="loading">Pinging target 10 times...</div>';
            resultArea.classList.remove('hidden');

            try {
                const res = await fetch('/speed-test', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ ip })
                });
                const data = await res.json();

                if (data.success) {
                    let color = data.speed === 'Fast' ? '#00ff9d' : (data.speed === 'Medium' ? '#ffbd2e' : '#ff5f56');
                    resultArea.innerHTML = `
                        <div class="speed-gauge" style="border-color: ${color}">
                            <div class="speed-val" style="color: ${color}">${data.speed}</div>
                            <div class="speed-sub">${data.avg_latency}ms avg</div>
                        </div>
                        <div class="speed-meta">Packet Loss: ${data.packet_loss}%</div>
                    `;
                } else {
                    resultArea.innerHTML = `<div class="error">Error: ${data.error}</div>`;
                }
            } catch (e) {
                resultArea.innerHTML = `<div class="error">Test Failed</div>`;
            }
        });
    }
});
