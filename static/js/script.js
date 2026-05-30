document.addEventListener('DOMContentLoaded', () => {
    // Initialize Lucide Icons
    lucide.createIcons();

    // Elements
    const tabs = document.querySelectorAll('.nav-tab');
    const tabContents = document.querySelectorAll('.tab-content');
    const scanForm = document.getElementById('scan-form');
    const urlInput = document.getElementById('url-input');
    const scanBtn = document.getElementById('scan-btn');
    const scanBtnText = scanBtn.querySelector('.btn-text');
    const presetButtons = document.querySelectorAll('.preset-buttons button');
    
    // Result elements
    const resultPanel = document.getElementById('result-panel');
    const badgeVerdict = document.getElementById('badge-verdict');
    const valModelUsed = document.getElementById('val-model-used');
    const valConfidence = document.getElementById('val-confidence');
    const gaugeFillArc = document.getElementById('gauge-fill-arc');
    const verdictHeading = document.getElementById('verdict-heading');
    const verdictDesc = document.getElementById('verdict-desc');
    const valScannedUrl = document.getElementById('val-scanned-url');

    // Tab Navigation Logic
    tabs.forEach(tab => {
        tab.addEventListener('click', () => {
            const targetTab = tab.getAttribute('data-tab');
            
            // Toggle tabs active class
            tabs.forEach(t => t.classList.remove('active'));
            tab.classList.add('active');
            
            // Toggle tab content visibility
            tabContents.forEach(content => {
                if (content.id === `tab-content-${targetTab}`) {
                    content.classList.add('active');
                } else {
                    content.classList.remove('active');
                }
            });

            // Trigger specific API calls depending on tab selection
            if (targetTab === 'diagnostics') {
                fetchModelMetrics();
            } else if (targetTab === 'history') {
                fetchScanHistory();
            }
        });
    });

    // Preset Scan Buttons Click Listener
    presetButtons.forEach(btn => {
        btn.addEventListener('click', () => {
            const url = btn.getAttribute('data-url');
            urlInput.value = url;
            // Scroll to form input
            urlInput.focus();
            // Automatically submit form
            submitScan(url);
        });
    });

    // Form Submission
    scanForm.addEventListener('submit', (e) => {
        e.preventDefault();
        const url = urlInput.value.trim();
        submitScan(url);
    });

    // Submit Scan function
    function submitScan(url) {
        if (!url) {
            showToast('Please enter a URL to scan.', 'error');
            return;
        }

        // Set Loading State
        setScanButtonLoading(true);
        resultPanel.classList.add('hidden'); // Hide previous results while scanning

        fetch('/api/predict', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json'
            },
            body: JSON.stringify({ url: url })
        })
        .then(response => {
            if (!response.ok) {
                return response.json().then(errData => {
                    throw new Error(errData.error || 'Server error during scan.');
                });
            }
            return response.json();
        })
        .then(res => {
            if (res.success) {
                displayScanResults(res.data);
                showToast('URL Analysis Complete.', 'success');
            } else {
                throw new Error(res.error || 'Prediction failed.');
            }
        })
        .catch(err => {
            console.error('Scan Error:', err);
            showToast(err.message, 'error');
        })
        .finally(() => {
            setScanButtonLoading(false);
        });
    }

    // Set Button Loading UI State
    function setScanButtonLoading(isLoading) {
        if (isLoading) {
            scanBtn.disabled = true;
            scanBtnText.textContent = 'Extracting Features & Scanning...';
            scanBtn.querySelector('.btn-icon').setAttribute('data-lucide', 'loader-2');
            scanBtn.querySelector('.btn-icon').classList.add('animate-spin');
            lucide.createIcons(); // Refresh icons to show loader-2 spinning
        } else {
            scanBtn.disabled = false;
            scanBtnText.textContent = 'Analyze URL';
            const icon = scanBtn.querySelector('.btn-icon');
            icon.setAttribute('data-lucide', 'shield-check');
            icon.classList.remove('animate-spin');
            lucide.createIcons();
        }
    }

    // Gauge Circle Math
    // Radius = 40, Circumference = 2 * PI * r = 251.2
    function setGaugePercent(percent) {
        const circumference = 251.2;
        const offset = circumference - (percent / 100) * circumference;
        gaugeFillArc.style.strokeDashoffset = offset;
        valConfidence.textContent = `${percent}%`;
    }

    // Display Results in Panel
    function displayScanResults(data) {
        // 1. Reveal results panel & scroll
        resultPanel.classList.remove('hidden');
        resultPanel.scrollIntoView({ behavior: 'smooth', block: 'nearest' });

        // 2. Set threat class & badge text
        const isPhishing = data.prediction === 'Phishing';
        resultPanel.classList.remove('safe-verdict', 'phishing-verdict');
        
        if (isPhishing) {
            resultPanel.classList.add('phishing-verdict');
            badgeVerdict.textContent = 'MALICIOUS';
            verdictHeading.textContent = 'Threat Evaluation: Phishing URL Detected';
            verdictDesc.textContent = 'WARNING: This URL exhibits severe indicators of phishing, including typosquatting, brand impersonation terms, or suspicious character structures. Avoid visiting this URL.';
        } else {
            resultPanel.classList.add('safe-verdict');
            badgeVerdict.textContent = 'SAFE';
            verdictHeading.textContent = 'Threat Evaluation: Clean / Safe URL';
            verdictDesc.textContent = 'This URL behaves like a typical legitimate domain name. Feature checks show no active signs of brand spoofing or structural trickery.';
        }

        // 3. Set text values
        valModelUsed.textContent = data.model_name;
        valScannedUrl.textContent = data.url;
        setGaugePercent(data.confidence);

        // 4. Update features layout
        const f = data.features;

        // Length: scale out of max 120 characters
        updateFeatureBar('url_length', f.url_length, 120);
        // Dots: scale out of max 8
        updateFeatureBar('num_dots', f.num_dots, 8);
        // Hyphens: scale out of max 8
        updateFeatureBar('num_hyphens', f.num_hyphens, 8);
        // Special chars: scale out of max 10
        updateFeatureBar('num_special_chars', f.num_special_chars, 10);
        // Subdomains: scale out of max 5
        updateFeatureBar('num_subdomains', f.num_subdomains, 5);

        // HTTPS status
        updateBooleanFeature('has_https', f.has_https, true); // True is safe, false is warning
        // IP status
        updateBooleanFeature('has_ip', f.has_ip, false); // False is safe, true is warning
        // Suspicious keywords
        updateBooleanFeature('suspicious_words', f.suspicious_words, false); // False is safe, true is warning
    }

    function updateFeatureBar(name, value, maxVal) {
        const valElem = document.getElementById(`val-feat-${name}`);
        const fillElem = document.getElementById(`fill-feat-${name}`);
        
        if (valElem && fillElem) {
            valElem.textContent = value;
            const percent = Math.min(100, Math.round((value / maxVal) * 100));
            fillElem.style.width = `${percent}%`;
            
            // Set coloring depending on levels
            if (percent > 65) {
                fillElem.style.backgroundColor = 'var(--color-rose)';
            } else if (percent > 35) {
                fillElem.style.backgroundColor = 'var(--color-amber)';
            } else {
                fillElem.style.backgroundColor = 'var(--color-cyan)';
            }
        }
    }

    function updateBooleanFeature(name, value, expectedSafeValue) {
        const iconElem = document.getElementById(`icon-feat-${name}`);
        const container = document.getElementById(`feat-${name}`);
        
        if (iconElem && container) {
            // Is it safe or warning?
            const isSafe = (value === (expectedSafeValue ? 1 : 0));
            
            if (isSafe) {
                iconElem.setAttribute('data-lucide', 'check');
                iconElem.className = 'feat-icon text-emerald';
                container.style.opacity = '1.0';
            } else {
                iconElem.setAttribute('data-lucide', 'alert-triangle');
                iconElem.className = 'feat-icon text-rose';
                container.style.opacity = '1.0';
            }
            lucide.createIcons();
        }
    }

    // Fetch and Render Model Diagnostics Tab Data
    function fetchModelMetrics() {
        const tableBody = document.getElementById('metrics-table-body');
        const bestModelNameText = document.getElementById('best-model-name-text');
        const chartImg = document.getElementById('metrics-chart-img');

        fetch('/api/metrics')
        .then(response => {
            if (!response.ok) {
                throw new Error('Metrics not available yet.');
            }
            return response.json();
        })
        .then(res => {
            if (res.success && res.data) {
                const metrics = res.data;
                
                // Set best model text
                bestModelNameText.textContent = `${metrics.best_model} Classifier`;
                
                // Clear table
                tableBody.innerHTML = '';
                
                // Loop through models
                Object.entries(metrics.all_models).forEach(([name, met]) => {
                    const row = document.createElement('tr');
                    
                    // Highlight the best model row
                    if (name === metrics.best_model) {
                        row.style.backgroundColor = 'rgba(6, 182, 212, 0.05)';
                    }
                    
                    row.innerHTML = `
                        <td class="font-bold">${name} ${name === metrics.best_model ? '<span class="text-cyan font-mono text-xs">(Active)</span>' : ''}</td>
                        <td>${(met.accuracy * 100).toFixed(2)}%</td>
                        <td>${(met.precision * 100).toFixed(2)}%</td>
                        <td>${(met.recall * 100).toFixed(2)}%</td>
                        <td>${(met.f1_score * 100).toFixed(2)}%</td>
                    `;
                    tableBody.appendChild(row);
                });

                // Update chart image path with timestamp to clear browser cache
                chartImg.src = `/static/assets/model_comparison.png?t=${new Date().getTime()}`;
            }
        })
        .catch(err => {
            console.error('Error fetching metrics:', err);
            tableBody.innerHTML = `
                <tr>
                    <td colspan="5" class="text-center text-rose py-4">
                        <i data-lucide="alert-circle" class="icon-inline"></i>
                        No trained model found. You must run <code>python train_model.py</code> in VS Code terminal.
                    </td>
                </tr>
            `;
            lucide.createIcons();
        });
    }

    // Fetch Scan History List
    const refreshHistoryBtn = document.getElementById('btn-refresh-history');
    if (refreshHistoryBtn) {
        refreshHistoryBtn.addEventListener('click', fetchScanHistory);
    }

    function fetchScanHistory() {
        const historyBody = document.getElementById('history-table-body');
        
        fetch('/api/history')
        .then(response => response.json())
        .then(res => {
            if (res.success && res.data) {
                const history = res.data;
                
                if (history.length === 0) {
                    historyBody.innerHTML = `
                        <tr>
                            <td colspan="4" class="text-center py-4 text-secondary">
                                No predictions logged yet. Run a URL scan!
                            </td>
                        </tr>
                    `;
                    return;
                }

                historyBody.innerHTML = '';
                history.forEach(row => {
                    const tr = document.createElement('tr');
                    const isPhishing = row.prediction.toLowerCase() === 'phishing';
                    
                    tr.innerHTML = `
                        <td>${row.timestamp}</td>
                        <td title="${row.url}">${escapeHtml(row.url)}</td>
                        <td>
                            <span class="indicator-dot-${isPhishing ? 'phish' : 'safe'}"></span>
                            <span class="${isPhishing ? 'text-rose' : 'text-emerald'} font-bold">${row.prediction}</span>
                        </td>
                        <td>${row.confidence}</td>
                    `;
                    historyBody.appendChild(tr);
                });
            }
        })
        .catch(err => {
            console.error('Error loading history:', err);
            historyBody.innerHTML = `
                <tr>
                    <td colspan="4" class="text-center text-rose py-4">Error loading history from database file.</td>
                </tr>
            `;
        });
    }

    // Helper: HTML Escaping to prevent XSS in URL listing
    function escapeHtml(text) {
        const map = {
            '&': '&amp;',
            '<': '&lt;',
            '>': '&gt;',
            '"': '&quot;',
            "'": '&#039;'
        };
        return text.replace(/[&<>"']/g, function(m) { return map[m]; });
    }

    // Toast Notification System
    function showToast(message, type = 'info') {
        const container = document.getElementById('toast-container');
        if (!container) return;

        const toast = document.createElement('div');
        toast.className = `toast toast-${type}`;
        
        let iconName = 'info';
        if (type === 'error') iconName = 'alert-octagon';
        if (type === 'success') iconName = 'shield-check';

        toast.innerHTML = `
            <i data-lucide="${iconName}"></i>
            <span>${message}</span>
        `;
        
        container.appendChild(toast);
        lucide.createIcons(); // render the toast icon

        // Fade out & delete toast after 4.5 seconds
        setTimeout(() => {
            toast.style.opacity = '0';
            toast.style.transform = 'translateY(10px)';
            toast.style.transition = 'opacity 0.4s ease, transform 0.4s ease';
            setTimeout(() => {
                toast.remove();
            }, 400);
        }, 4500);
    }
});
