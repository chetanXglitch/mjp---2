/**
 * Real-Time CVSS Scoring Module (ShadowPulse / Rex Security)
 *
 * Handles:
 * - Instant client-side CVSS v3.1 calculation matching FIRST.org specification
 * - Live CVE/OSV lookups via /scanner/cvss/live-lookup/
 * - Per-vulnerability and batch real-time refreshes via /scanner/cvss/refresh/
 * - Interactive CVSS v3.1 Calculator modal with DB persistence (/scanner/cvss/calculate/)
 * - Non-blocking background refresh for unscored/stale findings on page load
 * - Toggleable live summary polling (/scanner/cvss/summary/)
 */
(function () {
    'use strict';

    const V3_AV = { N: 0.85, A: 0.62, L: 0.55, P: 0.20 };
    const V3_AC = { L: 0.77, H: 0.44 };
    const V3_PR_U = { N: 0.85, L: 0.62, H: 0.27 };
    const V3_PR_C = { N: 0.85, L: 0.68, H: 0.50 };
    const V3_UI = { N: 0.85, R: 0.62 };
    const V3_CIA = { H: 0.56, L: 0.22, N: 0.00 };

    const DEFAULT_METRICS = {
        AV: 'N', AC: 'L', PR: 'N', UI: 'N', S: 'U', C: 'H', I: 'H', A: 'H'
    };

    const ENDPOINTS = {
        refresh: '/scanner/cvss/refresh/',
        lookup: '/scanner/cvss/live-lookup/',
        calculate: '/scanner/cvss/calculate/',
        summary: '/scanner/cvss/summary/'
    };

    let activeCalcTarget = null;
    let currentMetrics = { ...DEFAULT_METRICS };
    let pollTimer = null;
    let pollEnabled = true;

    function getCookie(name) {
        if (!document.cookie) return '';
        const parts = document.cookie.split(';');
        for (let i = 0; i < parts.length; i++) {
            const c = parts[i].trim();
            if (c.startsWith(name + '=')) {
                return decodeURIComponent(c.substring(name.length + 1));
            }
        }
        return '';
    }

    function getCsrfToken() {
        const input = document.querySelector('input[name="csrfmiddlewaretoken"]');
        return getCookie('csrftoken') || (input ? input.value : '');
    }

    function roundupV31(value) {
        const intInput = Math.round(value * 100000);
        if (intInput % 10000 === 0) {
            return intInput / 100000;
        }
        return (Math.floor(intInput / 10000) + 1) / 10;
    }

    function scoreToSeverity(score) {
        if (score === null || score === undefined || isNaN(score) || score <= 0) return 'unknown';
        if (score >= 9.0) return 'critical';
        if (score >= 7.0) return 'high';
        if (score >= 4.0) return 'medium';
        return 'low';
    }

    function badgeClassForScore(score) {
        if (score === null || score === undefined || isNaN(score) || score <= 0) return 'bg-secondary text-white';
        if (score >= 9.0) return 'bg-danger text-white';
        if (score >= 7.0) return 'bg-warning text-dark';
        if (score >= 4.0) return 'bg-info text-dark';
        return 'bg-success text-white';
    }

    function severityBadgeClass(severity) {
        switch ((severity || '').toLowerCase()) {
            case 'critical': return 'bg-danger text-white';
            case 'high': return 'bg-warning text-dark';
            case 'medium': return 'bg-info text-dark';
            case 'low': return 'bg-success text-white';
            default: return 'bg-secondary text-white';
        }
    }

    function buildVector(metrics) {
        return `CVSS:3.1/AV:${metrics.AV}/AC:${metrics.AC}/PR:${metrics.PR}/UI:${metrics.UI}/S:${metrics.S}/C:${metrics.C}/I:${metrics.I}/A:${metrics.A}`;
    }

    function parseVector(vector) {
        if (!vector || typeof vector !== 'string') return null;
        const cleaned = vector.trim().replace(/^\(|\)$/g, '');
        const parts = cleaned.split('/').filter(Boolean);
        if (parts.length < 8) return null;
        let start = 0;
        let version = '2.0';
        if (parts[0].toUpperCase().startsWith('CVSS:')) {
            version = parts[0].split(':')[1];
            start = 1;
        }
        const metrics = {};
        for (let i = start; i < parts.length; i++) {
            const pair = parts[i].split(':');
            if (pair.length === 2) {
                metrics[pair[0].toUpperCase()] = pair[1].toUpperCase();
            }
        }
        if (version !== '3.1' && version !== '3.0') return null;
        const required = ['AV', 'AC', 'PR', 'UI', 'S', 'C', 'I', 'A'];
        if (!required.every(k => Object.prototype.hasOwnProperty.call(metrics, k))) return null;
        return metrics;
    }

    function calculateV31(metrics) {
        const av = V3_AV[metrics.AV];
        const ac = V3_AC[metrics.AC];
        const pr = (metrics.S === 'C' ? V3_PR_C : V3_PR_U)[metrics.PR];
        const ui = V3_UI[metrics.UI];
        const c = V3_CIA[metrics.C];
        const i = V3_CIA[metrics.I];
        const a = V3_CIA[metrics.A];

        const iss = 1 - ((1 - c) * (1 - i) * (1 - a));
        const impact = metrics.S === 'U'
            ? 6.42 * iss
            : 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15);
        const exploitability = 8.22 * av * ac * pr * ui;

        let score = 0.0;
        if (impact > 0) {
            score = metrics.S === 'U'
                ? roundupV31(Math.min(impact + exploitability, 10))
                : roundupV31(Math.min(1.08 * (impact + exploitability), 10));
        }
        score = Math.round(score * 10) / 10;

        return {
            score,
            severity: scoreToSeverity(score),
            vector: buildVector(metrics),
            impact: Math.round(Math.max(0, impact) * 10) / 10,
            exploitability: Math.round(exploitability * 10) / 10
        };
    }

    function showStatus(msg, level) {
        const boxes = document.querySelectorAll('[data-cvss-status-banner]');
        boxes.forEach(box => {
            box.textContent = msg;
            box.className = `small cvss-status-text text-${level || 'info'}`;
            box.classList.remove('d-none');
        });
    }

    function updateSummaryKpis(summary) {
        if (!summary) return;
        const map = {
            average_cvss: summary.average_cvss_display || '—',
            max_cvss: summary.max_cvss_display || '—',
            scored: String(summary.scored ?? 0),
            total: String(summary.total ?? 0),
            unscored: String(summary.unscored ?? 0),
            live_count: String(summary.live_count ?? 0),
            estimated_count: String(summary.estimated_count ?? 0),
            risk_label: summary.risk_label || 'None',
            critical: String(summary.critical ?? 0),
            high: String(summary.high ?? 0),
            high_risk: String((summary.critical ?? 0) + (summary.high ?? 0)),
            medium: String(summary.medium ?? 0),
            low: String(summary.low ?? 0),
            last_updated: summary.last_updated_display || 'Just now'
        };

        Object.keys(map).forEach(key => {
            document.querySelectorAll(`[data-cvss-kpi="${key}"]`).forEach(el => {
                el.textContent = map[key];
                if (key === 'risk_label' && summary.risk_badge_class) {
                    el.className = `badge ${summary.risk_badge_class}`;
                }
                if (key === 'average_cvss' && el.dataset.cvssColorize === 'true') {
                    el.className = `badge ${summary.avg_badge_class || 'bg-secondary'} fs-6`;
                }
                if (key === 'max_cvss' && el.dataset.cvssColorize === 'true') {
                    el.className = `badge ${summary.risk_badge_class || 'bg-secondary'} fs-6`;
                }
            });
        });

        const syncedEl = document.querySelectorAll('[data-cvss-synced-at]');
        const stamp = new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
        syncedEl.forEach(el => {
            el.textContent = `Synced ${stamp}`;
        });
    }

    function updateItemDom(item) {
        if (!item) return;
        const key = `${item.model_type}-${item.id}`;
        document.querySelectorAll(`[data-cvss-item="${key}"]`).forEach(container => {
            container.querySelectorAll('[data-cvss-score]').forEach(el => {
                el.textContent = item.cvss_display || '—';
                el.className = `badge ${item.cvss_badge_class || 'bg-secondary text-white'} cvss-score-badge`;
                if (item.cvss_vector) {
                    el.setAttribute('title', `${item.cvss_vector} (${item.cvss_source_label || 'CVSS'})`);
                }
            });
            container.querySelectorAll('[data-cvss-version]').forEach(el => {
                el.textContent = item.cvss_version ? `v${item.cvss_version}` : '';
                el.classList.toggle('d-none', !item.cvss_version);
            });
            container.querySelectorAll('[data-cvss-source]').forEach(el => {
                el.textContent = item.cvss_source_label || '';
                el.classList.toggle('d-none', !item.cvss_source_label);
            });
            container.querySelectorAll('[data-cvss-vector]').forEach(el => {
                el.textContent = item.cvss_vector || '—';
                el.classList.toggle('d-none', !item.cvss_vector);
            });
            container.querySelectorAll('[data-cvss-updated]').forEach(el => {
                el.textContent = item.cvss_updated_display || 'Just now';
            });
            container.querySelectorAll('[data-cvss-severity]').forEach(el => {
                el.textContent = item.severity_label || item.severity;
                el.className = el.className.replace(/\bbg-(danger|warning|info|success|secondary)\b/g, '').replace(/\btext-(dark|white)\b/g, '').trim();
                el.className += ` ${severityBadgeClass(item.severity)}`;
            });
            // Keep calculator trigger attributes up-to-date
            container.querySelectorAll('.cvss-calc-btn').forEach(btn => {
                btn.dataset.vector = item.cvss_vector || '';
                btn.dataset.cveId = item.cve_id || '';
                btn.dataset.title = item.title || '';
            });
            // Subtle highlight animation
            container.classList.remove('cvss-flash');
            void container.offsetWidth;
            container.classList.add('cvss-flash');
        });
    }

    async function refreshSingle(btn) {
        const modelType = btn.dataset.modelType || 'vulnerability';
        const vulnId = btn.dataset.vulnId;
        if (!vulnId) return;

        const icon = btn.querySelector('i');
        btn.disabled = true;
        if (icon) icon.classList.add('fa-spin');

        try {
            const resp = await fetch(ENDPOINTS.refresh, {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                    'X-CSRFToken': getCsrfToken()
                },
                body: JSON.stringify({
                    model_type: modelType,
                    vuln_id: vulnId,
                    force: true
                })
            });
            const data = await resp.json();
            if (!resp.ok || data.status !== 'success') {
                throw new Error(data.message || 'Refresh failed');
            }
            if (data.item) updateItemDom(data.item);
            if (data.summary) updateSummaryKpis(data.summary);
            showStatus(
                `Updated ${data.item.cve_id || 'finding'} → ${data.item.cvss_display} (${data.item.cvss_source_label})`,
                'success'
            );
        } catch (err) {
            showStatus(`CVSS refresh error: ${err.message}`, 'danger');
        } finally {
            btn.disabled = false;
            if (icon) icon.classList.remove('fa-spin');
        }
    }

    async function refreshBatch(options) {
        const { scope, scopeId, force, onlyStale, button } = options;
        let icon = null;
        if (button) {
            button.disabled = true;
            icon = button.querySelector('i');
            if (icon) icon.classList.add('fa-spin');
        }

        showStatus(onlyStale ? 'Syncing unscored CVSS entries...' : 'Fetching real-time CVSS scores...', 'info');
        try {
            const resp = await fetch(ENDPOINTS.refresh, {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                    'X-CSRFToken': getCsrfToken()
                },
                body: JSON.stringify({
                    scope: scope || 'vulnerability',
                    scope_id: scopeId || null,
                    force: !!force,
                    only_stale: !!onlyStale,
                    max_items: 100
                })
            });
            const data = await resp.json();
            if (!resp.ok || data.status !== 'success') {
                throw new Error(data.message || 'Batch refresh failed');
            }
            (data.items || []).forEach(updateItemDom);
            if (data.summary) updateSummaryKpis(data.summary);
            const msg = data.updated_count > 0
                ? `Updated ${data.updated_count} CVSS score${data.updated_count === 1 ? '' : 's'} (${data.live_count || 0} live, ${data.estimated_count || 0} baseline)`
                : 'All CVSS scores are up to date';
            showStatus(msg, 'success');
        } catch (err) {
            showStatus(`CVSS sync error: ${err.message}`, 'danger');
        } finally {
            if (button) {
                button.disabled = false;
                if (icon) icon.classList.remove('fa-spin');
            }
        }
    }

    function renderCalculator() {
        const res = calculateV31(currentMetrics);
        const scoreEl = document.getElementById('cvssCalcScore');
        const sevEl = document.getElementById('cvssCalcSeverity');
        const vecEl = document.getElementById('cvssCalcVector');
        const impEl = document.getElementById('cvssCalcImpact');
        const expEl = document.getElementById('cvssCalcExploitability');

        if (scoreEl) {
            scoreEl.textContent = res.score.toFixed(1);
            scoreEl.className = `badge fs-4 ${badgeClassForScore(res.score)}`;
        }
        if (sevEl) {
            sevEl.textContent = res.severity === 'unknown' ? 'None' : res.severity.toUpperCase();
            sevEl.className = `badge ${badgeClassForScore(res.score)}`;
        }
        if (vecEl) vecEl.value = res.vector;
        if (impEl) impEl.textContent = res.impact.toFixed(1);
        if (expEl) expEl.textContent = res.exploitability.toFixed(1);

        document.querySelectorAll('#cvssCalcModal [data-metric]').forEach(btn => {
            const metric = btn.dataset.metric;
            const val = btn.dataset.value;
            const isSelected = currentMetrics[metric] === val;
            btn.classList.toggle('btn-primary', isSelected);
            btn.classList.toggle('btn-outline-secondary', !isSelected);
        });
    }

    function openCalculator(triggerBtn) {
        const modalEl = document.getElementById('cvssCalcModal');
        if (!modalEl || !window.bootstrap) return;

        const cveId = triggerBtn ? (triggerBtn.dataset.cveId || '') : '';
        const vector = triggerBtn ? (triggerBtn.dataset.vector || '') : '';
        const title = triggerBtn ? (triggerBtn.dataset.title || '') : '';
        const vulnId = triggerBtn ? (triggerBtn.dataset.vulnId || '') : '';
        const modelType = triggerBtn ? (triggerBtn.dataset.modelType || 'vulnerability') : 'vulnerability';

        activeCalcTarget = vulnId ? { vulnId, modelType } : null;

        const titleEl = document.getElementById('cvssCalcTargetTitle');
        const cveInput = document.getElementById('cvssCalcCveInput');
        const saveBtn = document.getElementById('cvssCalcSaveBtn');
        const feedback = document.getElementById('cvssCalcFeedback');

        if (titleEl) {
            titleEl.textContent = title || (vulnId ? `Vulnerability #${vulnId}` : 'Interactive CVSS v3.1 Calculator');
        }
        if (cveInput) cveInput.value = cveId;
        if (saveBtn) saveBtn.classList.toggle('d-none', !activeCalcTarget);
        if (feedback) {
            feedback.textContent = '';
            feedback.classList.add('d-none');
        }

        const parsed = parseVector(vector);
        currentMetrics = parsed ? { ...parsed } : { ...DEFAULT_METRICS };
        renderCalculator();

        const modal = bootstrap.Modal.getOrCreateInstance(modalEl);
        modal.show();
    }

    async function lookupInCalculator() {
        const cveInput = document.getElementById('cvssCalcCveInput');
        const feedback = document.getElementById('cvssCalcFeedback');
        const btn = document.getElementById('cvssCalcLookupBtn');
        if (!cveInput || !cveInput.value.trim()) return;

        btn.disabled = true;
        feedback.textContent = 'Querying live advisory APIs...';
        feedback.className = 'small mt-2 text-info';
        feedback.classList.remove('d-none');

        try {
            const url = `${ENDPOINTS.lookup}?cve_id=${encodeURIComponent(cveInput.value.trim())}&force=true`;
            const resp = await fetch(url);
            const data = await resp.json();
            if (!resp.ok || data.status !== 'success') {
                throw new Error(data.message || 'Lookup failed');
            }
            const res = data.result;
            const parsed = parseVector(res.vector);
            if (parsed) {
                currentMetrics = { ...parsed };
                renderCalculator();
            } else {
                const vecEl = document.getElementById('cvssCalcVector');
                const scoreEl = document.getElementById('cvssCalcScore');
                const sevEl = document.getElementById('cvssCalcSeverity');
                if (vecEl && res.vector) vecEl.value = res.vector;
                if (scoreEl) {
                    scoreEl.textContent = Number(res.score).toFixed(1);
                    scoreEl.className = `badge fs-4 ${res.badge_class || badgeClassForScore(res.score)}`;
                }
                if (sevEl) {
                    sevEl.textContent = (res.severity || 'unknown').toUpperCase();
                    sevEl.className = `badge ${res.badge_class || badgeClassForScore(res.score)}`;
                }
            }
            feedback.textContent = `${data.live ? 'Live' : 'Baseline'} score: ${Number(res.score).toFixed(1)} (${res.source_label || res.source})${res.version ? ' • CVSS v' + res.version : ''}`;
            feedback.className = `small mt-2 ${data.live ? 'text-success' : 'text-warning'}`;
        } catch (err) {
            feedback.textContent = err.message;
            feedback.className = 'small mt-2 text-danger';
        } finally {
            btn.disabled = false;
        }
    }

    async function saveFromCalculator() {
        if (!activeCalcTarget) return;
        const vecEl = document.getElementById('cvssCalcVector');
        const feedback = document.getElementById('cvssCalcFeedback');
        const saveBtn = document.getElementById('cvssCalcSaveBtn');
        const vector = vecEl ? vecEl.value.trim() : '';
        if (!vector) return;

        saveBtn.disabled = true;
        try {
            const resp = await fetch(ENDPOINTS.calculate, {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                    'X-CSRFToken': getCsrfToken()
                },
                body: JSON.stringify({
                    vector,
                    vuln_id: activeCalcTarget.vulnId,
                    model_type: activeCalcTarget.modelType,
                    save: true
                })
            });
            const data = await resp.json();
            if (!resp.ok || data.status !== 'success') {
                throw new Error(data.message || 'Failed to save CVSS score');
            }
            if (data.item) updateItemDom(data.item);
            if (data.summary) updateSummaryKpis(data.summary);
            const modalEl = document.getElementById('cvssCalcModal');
            if (modalEl && window.bootstrap) {
                bootstrap.Modal.getOrCreateInstance(modalEl).hide();
            }
            showStatus(`Saved manual CVSS ${data.item.cvss_display} (${data.item.cvss_vector})`, 'success');
        } catch (err) {
            if (feedback) {
                feedback.textContent = err.message;
                feedback.className = 'small mt-2 text-danger';
                feedback.classList.remove('d-none');
            }
        } finally {
            saveBtn.disabled = false;
        }
    }

    async function pollSummary(root) {
        if (!pollEnabled || document.hidden) return;
        const scope = root.dataset.cvssScope || 'vulnerability';
        const scopeId = root.dataset.cvssScopeId || '';
        const params = new URLSearchParams({ scope });
        if (scopeId) params.set('scope_id', scopeId);
        try {
            const resp = await fetch(`${ENDPOINTS.summary}?${params.toString()}`);
            if (!resp.ok) return;
            const data = await resp.json();
            if (data.status === 'success' && data.summary) {
                updateSummaryKpis(data.summary);
            }
        } catch (_) {
            // Silent retry on next poll interval
        }
    }

    function bindEvents() {
        document.addEventListener('click', function (e) {
            const refreshBtn = e.target.closest('.cvss-refresh-btn');
            if (refreshBtn) {
                e.preventDefault();
                refreshSingle(refreshBtn);
                return;
            }

            const refreshAllBtn = e.target.closest('.cvss-refresh-all-btn');
            if (refreshAllBtn) {
                e.preventDefault();
                refreshBatch({
                    scope: refreshAllBtn.dataset.cvssScope || 'vulnerability',
                    scopeId: refreshAllBtn.dataset.cvssScopeId || null,
                    force: true,
                    onlyStale: false,
                    button: refreshAllBtn
                });
                return;
            }

            const calcBtn = e.target.closest('.cvss-calc-btn');
            if (calcBtn) {
                e.preventDefault();
                openCalculator(calcBtn);
                return;
            }

            const metricBtn = e.target.closest('#cvssCalcModal [data-metric]');
            if (metricBtn) {
                e.preventDefault();
                currentMetrics[metricBtn.dataset.metric] = metricBtn.dataset.value;
                renderCalculator();
                return;
            }

            const liveToggle = e.target.closest('[data-cvss-live-toggle]');
            if (liveToggle) {
                e.preventDefault();
                pollEnabled = !pollEnabled;
                liveToggle.classList.toggle('is-paused', !pollEnabled);
                const label = liveToggle.querySelector('.cvss-live-label');
                if (label) label.textContent = pollEnabled ? 'LIVE' : 'PAUSED';
            }
        });

        const lookupBtn = document.getElementById('cvssCalcLookupBtn');
        if (lookupBtn) lookupBtn.addEventListener('click', lookupInCalculator);

        const saveBtn = document.getElementById('cvssCalcSaveBtn');
        if (saveBtn) saveBtn.addEventListener('click', saveFromCalculator);

        const vecInput = document.getElementById('cvssCalcVector');
        if (vecInput) {
            vecInput.addEventListener('change', function () {
                const parsed = parseVector(vecInput.value);
                if (parsed) {
                    currentMetrics = { ...parsed };
                    renderCalculator();
                }
            });
        }

        // Auto-refresh unscored/stale entries once on load when configured
        const root = document.querySelector('[data-cvss-root="true"]');
        if (root) {
            const scope = root.dataset.cvssScope || 'vulnerability';
            const scopeId = root.dataset.cvssScopeId || null;

            if (root.dataset.cvssAutoRefresh === 'true' && root.dataset.cvssHasStale === 'true') {
                setTimeout(() => {
                    refreshBatch({ scope, scopeId, force: false, onlyStale: true });
                }, 400);
            }

            // Live summary polling every 30s
            if (root.dataset.cvssLivePoll === 'true') {
                pollTimer = setInterval(() => pollSummary(root), 30000);
            }
        }
    }

    document.addEventListener('DOMContentLoaded', bindEvents);

    window.CvssRealtime = {
        calculateV31,
        openCalculator,
        refreshBatch,
        refreshSingle,
        stopPolling: () => { if (pollTimer) clearInterval(pollTimer); }
    };
})();
