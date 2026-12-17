(() => {
    "use strict";

    const state = {
        status: null,
        report: null,
        runId: null,
        activeTab: "overview",
        theme: "dark",
        lastFixOutput: "",
        pendingConfirm: null,
        progressTimer: null,
        progressStartedAt: 0
    };

    const pendingRequests = new Map();
    let reqCounter = 0;

    function sendBridge(command, payload = {}) {
        const id = "req_" + (++reqCounter);
        return new Promise((resolve, reject) => {
            pendingRequests.set(id, { resolve, reject });
            window.chrome.webview.postMessage({ id, command, payload });
        });
    }

    window.chrome.webview.addEventListener("message", (event) => {
        const msg = event.data;
        if (!msg) return;

        if (msg.type === "progress" && msg.data) {
            updateProgressUi(msg.data);
            return;
        }

        if (msg.id && pendingRequests.has(msg.id)) {
            const { resolve } = pendingRequests.get(msg.id);
            pendingRequests.delete(msg.id);
            resolve(msg);
        }
    });

    function escapeHtml(value) {
        if (value === null || value === undefined) return "";
        return String(value)
            .replace(/&/g, "&amp;")
            .replace(/</g, "&lt;")
            .replace(/>/g, "&gt;")
            .replace(/"/g, "&quot;")
            .replace(/'/g, "&#39;");
    }

    function parsePsDate(val) {
        if (!val) return null;
        if (val instanceof Date) return isNaN(val.getTime()) ? null : val;
        if (typeof val === "string") {
            const msMatch = val.match(/\/Date\((-?\d+)(?:[+-]\d+)?\)\//);
            if (msMatch) {
                const d = new Date(Number(msMatch[1]));
                return isNaN(d.getTime()) ? null : d;
            }
            const d = new Date(val);
            return isNaN(d.getTime()) ? null : d;
        }
        return null;
    }

    function formatDate(val) {
        const d = parsePsDate(val);
        if (!d) return "n/a";
        const pad = (n) => String(n).padStart(2, "0");
        return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
    }

    function showToast(msg, duration = 2600) {
        const el = document.getElementById("toast");
        el.textContent = msg;
        el.classList.add("show");
        clearTimeout(el._timer);
        el._timer = setTimeout(() => el.classList.remove("show"), duration);
    }

    function setTab(tab) {
        state.activeTab = tab;
        document.querySelectorAll(".nav-btn").forEach((btn) => {
            btn.classList.toggle("active", btn.dataset.tab === tab);
        });

        const landing = document.getElementById("landingView");
        const panels = document.querySelectorAll(".tab-panel");

        const alwaysAccessible = tab === "fixes" || tab === "history";
        if (!state.report && !alwaysAccessible) {
            landing.classList.remove("hidden");
            panels.forEach((p) => p.classList.add("hidden"));
            return;
        }

        landing.classList.add("hidden");
        panels.forEach((p) => {
            p.classList.toggle("hidden", p.id !== `tab-${tab}`);
        });
    }

    function openProgressOverlay(title) {
        document.getElementById("progressTitle").textContent = title;
        document.getElementById("progressLabel").textContent = "Starting...";
        document.getElementById("progressDetail").textContent = "";
        document.getElementById("progressBarFill").style.width = "8%";
        document.querySelectorAll("#progressStepper .step-item").forEach((el) => {
            el.classList.remove("active", "done");
        });

        state.progressStartedAt = Date.now();
        document.getElementById("progressElapsed").textContent = "0s";
        clearInterval(state.progressTimer);
        state.progressTimer = setInterval(() => {
            const secs = Math.floor((Date.now() - state.progressStartedAt) / 1000);
            document.getElementById("progressElapsed").textContent = `${secs}s`;
        }, 500);

        document.getElementById("scanOverlay").classList.remove("hidden");
    }

    function closeProgressOverlay() {
        clearInterval(state.progressTimer);
        document.getElementById("scanOverlay").classList.add("hidden");
    }

    function updateProgressUi(ev) {
        if (ev.label) {
            document.getElementById("progressLabel").textContent = ev.label;
        }
        if (ev.detail) {
            document.getElementById("progressDetail").textContent = ev.detail;
        }
        if (ev.stage > 0) {
            const total = ev.total || 5;
            const pct = Math.min(98, Math.max(10, Math.round((ev.stage / total) * 100)));
            document.getElementById("progressBarFill").style.width = `${pct}%`;
            document.querySelectorAll("#progressStepper .step-item").forEach((el) => {
                const st = Number(el.dataset.stage);
                el.classList.toggle("done", st < ev.stage);
                el.classList.toggle("active", st === ev.stage);
            });
        }
    }

    function updateHeaderStatus() {
        const st = state.status;
        if (!st) return;

        const privEl = document.getElementById("privBadge");
        if (st.isElevated) {
            privEl.textContent = "Administrator";
            privEl.className = "pill pill-green";
        } else {
            privEl.textContent = "Standard User";
            privEl.className = "pill pill-cyan";
        }

        const wdEl = document.getElementById("windbgBadge");
        const wdBtn = document.getElementById("installWindbgTopBtn");
        if (st.winDbgAvailable) {
            wdEl.textContent = "WinDbg: Ready";
            wdEl.className = "pill pill-green";
            wdBtn.classList.add("hidden");
        } else {
            wdEl.textContent = "WinDbg: Not Installed";
            wdEl.className = "pill pill-amber";
            wdBtn.classList.toggle("hidden", !st.wingetAvailable);
        }

        const notice = document.getElementById("landingNotice");
        if (st.unreadableDumpLocations && st.unreadableDumpLocations.length > 0 && !st.isElevated) {
            notice.innerHTML = `<span class="pill pill-amber">Protected crash dumps detected</span> ${escapeHtml(st.unreadableDumpLocations.join(", "))} require Full Scan (Admin) to read.`;
        } else if (!st.engineAvailable) {
            notice.innerHTML = `<span class="pill pill-red">Engine Not Found</span> Could not locate <code>Analyze-LatestCrash.ps1</code>.`;
        } else {
            notice.textContent = "Ready to inspect this PC.";
        }

        document.getElementById("countBackups").textContent = (st.backups || []).length;
        document.getElementById("countHistory").textContent = (st.history || []).length;

        renderLandingHistory();
        renderFixesTab();
        renderHistoryTab();
    }

    function renderLandingHistory() {
        const host = document.getElementById("landingRecentHistory");
        const hist = (state.status && state.status.history) || [];
        if (hist.length === 0) {
            host.classList.add("hidden");
            return;
        }
        host.classList.remove("hidden");
        const rows = hist.slice(0, 4).map((h) => {
            const sevCls = h.severity === "Critical" ? "pill-red" : h.severity === "Warning" ? "pill-amber" : "pill-green";
            return `<tr>
                <td class="mono-muted">${escapeHtml(formatDate(h.generatedAt))}</td>
                <td><span class="pill ${sevCls}">${escapeHtml(h.severity)}</span></td>
                <td>${escapeHtml(h.headline || h.scanMode)}</td>
                <td><button type="button" class="btn btn-xs" data-load-run="${escapeHtml(h.runId)}">Open</button></td>
            </tr>`;
        }).join("");
        host.innerHTML = `
            <div class="section-head">
                <h2>Recent Saved Scans</h2>
                <span class="section-sub">Stored locally in %LOCALAPPDATA%\\DriverCheck\\Reports</span>
            </div>
            <table><thead><tr><th>Time</th><th>Status</th><th>Summary</th><th></th></tr></thead><tbody>${rows}</tbody></table>
        `;
    }

    async function runScan(elevate) {
        const mode = document.getElementById("scanModeSelect").value || "latest";
        openProgressOverlay(elevate ? "Running Full Scan (Administrator)..." : "Running Quick Scan...");
        try {
            const resp = await sendBridge("run_scan", { mode, elevate, exportZip: false });
            closeProgressOverlay();

            if (!resp.ok) {
                showToast(resp.cancelled ? "Scan cancelled." : (resp.error || "Scan failed."), 4000);
                return;
            }

            state.runId = resp.data.runId;
            state.report = resp.data.report;
            if (resp.data.status) {
                state.status = resp.data.status;
                updateHeaderStatus();
            }
            onReportLoaded();
        } catch (err) {
            closeProgressOverlay();
            showToast("Scan error: " + err.message, 4000);
        }
    }

    async function loadSavedReport(runId) {
        const resp = await sendBridge("load_report", { runId });
        if (!resp.ok) {
            showToast(resp.error || "Failed to load report.", 3500);
            return;
        }
        state.runId = resp.data.runId;
        state.report = resp.data.report;
        onReportLoaded();
        setTab("overview");
    }

    function onReportLoaded() {
        document.getElementById("copySummaryBtn").disabled = false;
        document.getElementById("exportZipBtn").disabled = false;
        document.getElementById("openHtmlBtn").disabled = !state.runId;

        const r = state.report;
        const cf = r.CrashForensics || {};
        document.getElementById("countForensics").textContent = (cf.Crashes || []).length;
        document.getElementById("countDumps").textContent = (r.Dumps || []).length;

        const scopeLbl = r.IsElevated ? "Admin Scan" : "Standard User Scan";
        document.getElementById("subtitleText").textContent = `${formatDate(r.GeneratedAt)} · ${r.ScanMode || "Scan"} · ${scopeLbl}`;

        renderOverviewTab();
        renderForensicsTab();
        renderHardwareTab();
        renderFixesTab();
        renderLogsTab();
        setTab("overview");
    }

    function suggestFixButtons(text) {
        const t = (text || "").toLowerCase();
        const btns = [];
        const addFix = (id, label) => {
            if (!btns.some((b) => b.type === "fix" && b.id === id)) btns.push({ type: "fix", id, label });
        };
        const addTool = (id, label) => {
            if (!btns.some((b) => b.type === "tool" && b.id === id)) btns.push({ type: "tool", id, label });
        };

        if (t.includes("shader cache")) addFix("clean_shader_cache", "Clear Shader Cache");
        if (t.includes("aspm") || t.includes("link state power")) addFix("repair_pcie_aspm", "Disable PCIe ASPM");
        if (t.includes("tdrdelay") || t.includes("wake")) addFix("repair_gpu_sleep", "Extend TdrDelay (8s)");
        if (t.includes("windows update") && t.includes("driver")) addFix("lock_wu_gpu_drivers", "Lock WU GPU Drivers");
        if (t.includes("inpoutx64") || t.includes("winring0") || t.includes("legacy port-i/o")) addFix("disable_rogue_drivers", "Disable Rogue Drivers");
        if (t.includes("udp") && t.includes("port")) addFix("expand_udp_ports", "Expand UDP Ports");
        if (t.includes("mdsched") || t.includes("memory diagnostic")) addTool("open_mdsched", "Open Memory Diagnostic");
        if (t.includes("device manager")) addTool("open_devmgmt", "Open Device Manager");
        return btns;
    }

    function renderOverviewTab() {
        const host = document.getElementById("tab-overview");
        const r = state.report;
        if (!r) { host.innerHTML = ""; return; }

        const cf = r.CrashForensics || {};
        const ps = cf.PlainSummary || {};
        const counts = ps.Counts || {};
        const sev = r.RootCauseSeverity || "Healthy";
        const sevCls = sev === "Critical" ? "sev-crit" : sev === "Warning" ? "sev-warn" : "sev-ok";
        const badgeCls = sev === "Critical" ? "pill-red" : sev === "Warning" ? "pill-amber" : "pill-green";

        let upgradeBannerHtml = "";
        const blocked = r.BlockedDumpFolders || [];
        if (!r.IsElevated && blocked.length > 0) {
            upgradeBannerHtml = `
                <div class="upgrade-banner">
                    <div>
                        <strong>Protected Windows dump folders were skipped in Standard User mode:</strong>
                        <span class="mono-muted">${escapeHtml(blocked.join(", "))}</span>
                    </div>
                    <button type="button" class="btn btn-amber" id="upgradeFullScanBtn">Re-scan with Admin</button>
                </div>`;
        } else if (!r.WinDbgAvailable && (counts.Bsods > 0) && state.status && state.status.wingetAvailable) {
            upgradeBannerHtml = `
                <div class="upgrade-banner">
                    <div>
                        <strong>BSOD stop codes were decoded offline.</strong> Install Microsoft WinDbg for full kernel driver call stacks.
                    </div>
                    <button type="button" class="btn btn-amber" id="bannerInstallWindbgBtn">1-Click Install WinDbg</button>
                </div>`;
        }

        const bsodCnt = counts.Bsods || 0;
        const restartCnt = counts.SuddenRestarts || 0;
        const tdrCnt = counts.GpuTimeouts || 0;
        const appDispCnt = (counts.DisplayDrops || 0) + (counts.AppGpuCrashes || 0);

        const kpiHtml = `
            <div class="kpi-grid">
                <div class="kpi-card clickable ${bsodCnt > 0 ? "kpi-red" : "kpi-green"}" data-goto-tab="forensics" title="View Crash Forensics">
                    <div class="kpi-label">Windows Crashes (BSOD)</div>
                    <div class="kpi-num">${bsodCnt}</div>
                    <div class="kpi-sub">${bsodCnt > 0 ? "OS BugCheck stops recorded" : "No BugChecks in window"}</div>
                </div>
                <div class="kpi-card clickable ${restartCnt > 0 ? "kpi-red" : "kpi-green"}" data-goto-tab="forensics" title="View Crash Forensics">
                    <div class="kpi-label">Sudden Restarts</div>
                    <div class="kpi-num">${restartCnt}</div>
                    <div class="kpi-sub">${restartCnt > 0 ? "Power cut or hard freeze" : "No unclean power resets"}</div>
                </div>
                <div class="kpi-card clickable ${tdrCnt > 0 ? "kpi-amber" : "kpi-green"}" data-goto-tab="forensics" title="View GPU Timeout Events">
                    <div class="kpi-label">GPU Driver Timeouts</div>
                    <div class="kpi-num">${tdrCnt}</div>
                    <div class="kpi-sub">14-day history: ${counts.GpuHistory14d || 0}</div>
                </div>
                <div class="kpi-card clickable ${appDispCnt > 0 ? "kpi-amber" : "kpi-green"}" data-goto-tab="logs" title="View Dumps &amp; Logs">
                    <div class="kpi-label">Display Drops &amp; App Crashes</div>
                    <div class="kpi-num">${appDispCnt}</div>
                    <div class="kpi-sub">Monitors: ${counts.DisplayDrops || 0} · Apps: ${counts.AppGpuCrashes || 0}</div>
                </div>
            </div>`;

        const attrs = cf.IncidentAttributions || ps.Attributions || [];
        let attrHtml = "";
        if (attrs.length > 0) {
            const rows = attrs.map((a) => {
                const layerPill = a.Classification === "GPU_DRIVER" ? "pill-red"
                    : a.Classification === "APP_OR_OVERLAY" ? "pill-cyan"
                    : a.Classification === "SHADER_OR_WORKLOAD" ? "pill-magenta"
                    : a.Classification === "DEVICE_OR_HARDWARE" ? "pill-amber"
                    : "pill-neutral";
                const ev = (a.Evidence || []).map((e) => escapeHtml(e)).join(" · ");
                return `
                    <div class="sub-card">
                        <div class="sub-card-top">
                            <div>
                                <span class="pill ${layerPill}">${escapeHtml(a.LayerBadge)}</span>
                                <span class="pill pill-neutral">${escapeHtml(a.Confidence)}</span>
                                <strong>${escapeHtml(a.SurfaceSymptom)}</strong>
                            </div>
                            <span class="mono-muted">${escapeHtml(formatDate(a.Timestamp))}</span>
                        </div>
                        <div style="font-size:0.85rem; margin-bottom:4px;">Blamed: <code>${escapeHtml(a.BlamedComponent)}</code></div>
                        <div style="font-size:0.9rem;">${escapeHtml(a.PlainVerdict)}</div>
                        ${ev ? `<div class="code-block" style="margin-top:6px;">${ev}</div>` : ""}
                    </div>`;
            }).join("");
            attrHtml = `
                <div class="card-block">
                    <div class="section-head">
                        <h2>Cause Separation</h2>
                        <span class="section-sub">Separating GPU driver bugs from overlays, shader workloads, Windows, and hardware</span>
                    </div>
                    <div class="list-stack">${rows}</div>
                </div>`;
        }

        const nextChecks = ps.SensibleNextChecks || [];
        const nextChecksHtml = nextChecks.length > 0
            ? `<div class="list-stack">${nextChecks.map((txt, idx) => {
                const btns = suggestFixButtons(txt).map((b) =>
                    b.type === "fix"
                        ? `<button type="button" class="btn btn-xs btn-primary" data-action-id="${escapeHtml(b.id)}">${escapeHtml(b.label)}</button>`
                        : `<button type="button" class="btn btn-xs" data-tool-id="${escapeHtml(b.id)}">${escapeHtml(b.label)}</button>`
                ).join("");
                return `<div class="sub-card step-card">
                    <div class="step-header"><span class="step-num">${idx + 1}</span><span>${escapeHtml(txt)}</span></div>
                    ${btns ? `<div class="step-actions">${btns}</div>` : ""}
                </div>`;
            }).join("")}</div>`
            : `<div class="callout-ok-inline">No corrective actions needed based on inspected evidence.</div>`;

        const rulesOut = ps.WhatThisRulesOut || [];
        const rulesOutHtml = rulesOut.length > 0
            ? `<div class="list-stack">${rulesOut.map((ro) => `<div class="callout-ok-inline">${escapeHtml(ro)}</div>`).join("")}</div>`
            : `<div class="section-sub">No additional exclusions recorded.</div>`;

        const translated = ps.TranslatedIncidents || [];
        const translatedHtml = translated.length > 0
            ? `<div class="list-stack">${translated.map((ti) => `
                <div class="sub-card">
                    <div class="sub-card-top">
                        <span class="pill pill-magenta">${escapeHtml(ti.Code)}</span>
                        <span class="mono-muted">${escapeHtml(ti.When)}</span>
                    </div>
                    <div>${escapeHtml(ti.PlainText)}</div>
                </div>`).join("")}</div>`
            : "";

        const hw = r.HardwareHealth || {};
        const mb = hw.Motherboard || {};
        const gpus = hw.Gpus || [];
        const gpuLabel = gpus.length > 0 ? `${gpus[0].Name || "GPU"} (${gpus[0].DisplayVersion || gpus[0].DriverVersion || ""})` : "Unknown";

        host.innerHTML = `
            ${upgradeBannerHtml}
            <div class="card-block verdict-hero ${sevCls}">
                <div class="sub-card-top">
                    <span class="pill ${badgeCls}">${escapeHtml(sev.toUpperCase())}</span>
                    <span class="mono-muted">${escapeHtml(r.RootCauseTitle || "")}</span>
                </div>
                <div class="verdict-title">${escapeHtml(ps.Headline || r.RootCauseTitle || "Scan Complete")}</div>
                ${ps.IdleNoWarningNote ? `<div class="callout-warn-inline" style="margin-top:12px;"><strong>Why no warnings beforehand?</strong> ${escapeHtml(ps.IdleNoWarningNote)}</div>` : ""}
            </div>
            ${kpiHtml}
            ${attrHtml}
            <div class="two-col">
                <div class="card-block">
                    <div class="section-head"><h2>Recommended Next Checks</h2></div>
                    ${nextChecksHtml}
                </div>
                <div class="card-block">
                    <div class="section-head"><h2>What This Rules Out</h2></div>
                    ${rulesOutHtml}
                </div>
            </div>
            ${translatedHtml ? `<div class="card-block"><div class="section-head"><h2>Crash Codes Explained</h2></div>${translatedHtml}</div>` : ""}
            <div class="card-block">
                <div class="section-head"><h2>System Snapshot</h2></div>
                <div class="spec-grid">
                    <div class="spec-item"><div class="spec-lbl">Processor</div><div class="spec-val">${escapeHtml(mb.CpuName || "Unknown")}</div></div>
                    <div class="spec-item"><div class="spec-lbl">Memory</div><div class="spec-val">${escapeHtml((hw.Memory && hw.Memory.Summary) || "Unknown")}</div></div>
                    <div class="spec-item"><div class="spec-lbl">Graphics</div><div class="spec-val">${escapeHtml(gpuLabel)}</div></div>
                    <div class="spec-item"><div class="spec-lbl">Motherboard &amp; BIOS</div><div class="spec-val">${escapeHtml((mb.MotherboardManufacturer || "") + " " + (mb.MotherboardProduct || "") + (mb.BiosVersion ? " · BIOS " + mb.BiosVersion : ""))}</div></div>
                    <div class="spec-item"><div class="spec-lbl">Resizable BAR</div><div class="spec-val">${escapeHtml((hw.RebarStatus && hw.RebarStatus.Details) || "N/A")}</div></div>
                </div>
            </div>
        `;
    }

    function renderForensicsTab() {
        const host = document.getElementById("tab-forensics");
        const r = state.report;
        if (!r) { host.innerHTML = ""; return; }

        const cf = r.CrashForensics || {};
        const crashes = cf.Crashes || [];
        const gpuEvents = cf.GpuDisplayEvents || [];

        const formatOffset = (secDiff) => {
            const sign = secDiff < 0 ? "-" : "+";
            const absS = Math.abs(Math.trunc(secDiff));
            if (absS >= 3600) {
                const h = Math.floor(absS / 3600);
                const m = String(Math.floor((absS % 3600) / 60)).padStart(2, "0");
                return `T${sign}${h}h${m}m`;
            }
            if (absS >= 60) {
                const m = Math.floor(absS / 60);
                const s = String(absS % 60).padStart(2, "0");
                return `T${sign}${m}m${s}s`;
            }
            return `T${sign}${absS}s`;
        };

        const crashCards = crashes.length > 0 ? crashes.map((cr) => {
            const tl = cr.Timeline || [];
            const tlId = `tl_${cr.Index}`;
            const anchorDt = parsePsDate(cr.AnchorTime || cr.CrashTime || cr.LogTime);
            const bootDt = parsePsDate(cr.CrashedBootStart);
            let crossed = false;
            const rowParts = [];

            for (const t of tl) {
                const tDt = parsePsDate(t.Time);
                const secDiff = (anchorDt && tDt) ? (tDt.getTime() - anchorDt.getTime()) / 1000 : 0;
                if (anchorDt && tDt && !crossed && secDiff > 2) {
                    rowParts.push(`<tr class="crash-row"><td colspan="6">CRASH / HANG POINT (Windows cannot write logs while down)</td></tr>`);
                    crossed = true;
                }
                const isPost = Boolean(anchorDt && tDt && secDiff > 2);
                const isBoot = Boolean(bootDt && tDt && (tDt.getTime() - bootDt.getTime()) <= 150000);
                const isPre = Boolean(anchorDt && tDt && secDiff >= -1200 && !isPost);
                const phLbl = isPost ? "POST" : isBoot ? "BOOT" : isPre ? "PRE" : "RUN";
                const phCls = isPost ? "ph-post" : isBoot ? "ph-boot" : isPre ? "ph-pre" : "ph-run";
                const rowCls = (isBoot || isPost) ? ` class="is-noise"` : "";
                const offStr = (anchorDt && tDt) ? formatOffset(secDiff) : "";
                const lvlCls = t.Level <= 2 ? "pill-red" : t.Level === 3 ? "pill-amber" : "pill-neutral";
                const lvlTxt = t.Level === 1 ? "CRIT" : t.Level === 2 ? "ERR" : t.Level === 3 ? "WARN" : "info";
                rowParts.push(`<tr${rowCls}>
                    <td class="mono-muted">${escapeHtml(formatDate(t.Time))}</td>
                    <td class="mono-muted">${escapeHtml(offStr)}</td>
                    <td><span class="phase-pill ${phCls}">${phLbl}</span></td>
                    <td><span class="pill ${lvlCls}">${lvlTxt}</span></td>
                    <td><strong>${escapeHtml(t.Source)}</strong> ${escapeHtml(t.Id)}</td>
                    <td>${escapeHtml(t.Message)}${t.Count > 1 ? ` <span class="pill pill-neutral">x${t.Count}</span>` : ""}</td>
                </tr>`);
            }
            if (tl.length > 0 && !crossed) {
                rowParts.push(`<tr class="crash-row"><td colspan="6">CRASH / HANG POINT (Windows cannot write logs while down)</td></tr>`);
            }
            const rows = rowParts.join("");

            const dumpMeta = cr.Dump && cr.Dump.FailureBucket
                ? `<div style="margin-bottom:8px;">Bucket: <code>${escapeHtml(cr.Dump.FailureBucket)}</code> ${cr.Dump.DebuggerSymbolName ? `· Fault: <code>${escapeHtml(cr.Dump.DebuggerSymbolName)}</code>` : ""}</div>`
                : "";

            return `<div class="card-block">
                <div class="sub-card-top">
                    <div><strong>Crash #${cr.Index}: ${escapeHtml(cr.Kind)}</strong> <span class="pill pill-magenta">${escapeHtml(cr.BugcheckCode || "No bugcheck")}</span></div>
                    <span class="mono-muted">${escapeHtml(formatDate(cr.CrashTime || cr.LogTime))}</span>
                </div>
                ${dumpMeta}
                ${rows ? `
                    <div class="section-head" style="margin:6px 0 4px 0;">
                        <span class="section-sub">Event Timeline (${tl.length} grouped entries)</span>
                        <button type="button" class="btn btn-xs" data-toggle-noise="${tlId}">Hide boot &amp; post-reboot noise</button>
                    </div>
                    <table id="${tlId}"><thead><tr><th>Time</th><th>Offset</th><th>Phase</th><th>Level</th><th>Source / ID</th><th>Message</th></tr></thead><tbody>${rows}</tbody></table>
                ` : `<div class="section-sub">Summary only (no per-event timeline collected for older crash).</div>`}
            </div>`;
        }).join("") : `<div class="card-block"><div class="callout-ok-inline">No OS BugChecks or Kernel-Power 41 restarts recorded in the forensics lookback window.</div></div>`;

        const gpuRows = gpuEvents.length > 0 ? `<table>
            <thead><tr><th>Time</th><th>Category</th><th>Code</th><th>Summary</th></tr></thead>
            <tbody>${gpuEvents.map((g) => `<tr>
                <td class="mono-muted">${escapeHtml(formatDate(g.Time))}</td>
                <td><span class="pill pill-amber">${escapeHtml(g.Category)}</span></td>
                <td><code>${escapeHtml(g.Code)}</code></td>
                <td><div>${escapeHtml(g.Summary)}</div><div class="section-sub">${escapeHtml(g.Explanation)}</div></td>
            </tr>`).join("")}</tbody>
        </table>` : `<div class="callout-ok-inline">No non-fatal GPU timeouts or display drops recorded.</div>`;

        host.innerHTML = `
            ${crashCards}
            <div class="card-block">
                <div class="section-head"><h2>Non-Fatal GPU Timeouts, Display Drops &amp; App Crashes</h2></div>
                ${gpuRows}
            </div>
        `;
    }

    function renderHardwareTab() {
        const host = document.getElementById("tab-hardware");
        const r = state.report;
        if (!r) { host.innerHTML = ""; return; }
        const hw = r.HardwareHealth || {};

        const gpuRows = (hw.Gpus || []).map((g) => `<tr>
            <td><strong>${escapeHtml(g.Name)}</strong><div class="section-sub">${escapeHtml(g.PcieLinkSummary || "")} ${g.VbiosVersion ? "· VBIOS " + escapeHtml(g.VbiosVersion) : ""}</div></td>
            <td>${escapeHtml(g.Vendor)}</td>
            <td><code>${escapeHtml(g.DisplayVersion || g.DriverVersion)}</code></td>
            <td><span class="pill ${g.IsGeneric ? "pill-red" : "pill-green"}">${escapeHtml(g.Status)}</span></td>
        </tr>`).join("");

        const disks = (hw.PhysicalDisks && hw.PhysicalDisks.Disks) || [];
        const diskRows = disks.map((d) => `<tr>
            <td>${escapeHtml(d.FriendlyName)}</td>
            <td>${escapeHtml(d.SizeGb)} GB (${escapeHtml(d.BusType)})</td>
            <td><span class="pill ${d.HealthStatus === "Healthy" ? "pill-green" : "pill-red"}">${escapeHtml(d.HealthStatus)}</span></td>
            <td>${d.Wear !== null && d.Wear !== undefined ? escapeHtml(d.Wear) + "%" : "n/a"} / ${d.TemperatureC !== null && d.TemperatureC !== undefined ? escapeHtml(d.TemperatureC) + " °C" : "n/a"}</td>
            <td>${d.ReliabilityAvailable ? `${d.ReadErrorsUncorrected ?? "n/a"} / ${d.WriteErrorsUncorrected ?? "n/a"}` : "Admin needed"}</td>
        </tr>`).join("");

        const whea = hw.WheaEvents || [];
        const wheaHtml = whea.length > 0
            ? whea.slice(0, 15).map((w) => `<div class="callout-crit-inline" style="margin-bottom:6px;">[${escapeHtml(formatDate(w.TimeCreated))}] Event ${escapeHtml(w.Id)} ${w.ResolvedDevice ? `(${escapeHtml(w.ResolvedDevice)})` : ""}: ${escapeHtml(w.Message)}</div>`).join("")
            : `<div class="callout-ok-inline">0 WHEA hardware error events in the last 30 days.</div>`;

        const displays = hw.Displays || [];
        const dispSum = hw.DisplaySummary || {};
        const dispCards = displays.map((d) => `<div class="sub-card">
            <div class="sub-card-top"><strong>${escapeHtml(d.Name)}</strong><span class="pill ${d.HasTimingRisk ? "pill-red" : "pill-green"}">${d.HasTimingRisk ? "TIMING RISK" : "OK"}</span></div>
            <div class="section-sub">${escapeHtml(d.Connection)} · ${escapeHtml(d.ActiveResolution)} @ ${escapeHtml(d.ActiveRefreshRate)} Hz${d.AdapterName ? ` · GPU: ${escapeHtml(d.AdapterName)}${d.AdapterIsIntegrated ? " (iGPU)" : ""}` : ""}</div>
        </div>`).join("");
        const dispAlerts = [
            dispSum.HasMixedGpuDisplayRouting && dispSum.MixedGpuRoutingDetails ? `<div class="callout-warn-inline">${escapeHtml(dispSum.MixedGpuRoutingDetails)}</div>` : "",
            dispSum.HasRefreshRateMismatch && dispSum.RefreshRateMismatchDetails ? `<div class="callout-warn-inline">${escapeHtml(dispSum.RefreshRateMismatchDetails)}</div>` : ""
        ].filter(Boolean).join("");
        const dispHtml = dispCards + dispAlerts;

        const mem = hw.Memory || {};
        const memMods = mem.Modules || [];
        const memTable = memMods.length > 0
            ? `<table><thead><tr><th>Slot</th><th>Size</th><th>Speed (Cfg/Max)</th><th>Part Number</th></tr></thead><tbody>${memMods.map((m) => `<tr>
                <td>${escapeHtml(m.DeviceLocator || m.BankLabel || "?")}</td>
                <td>${escapeHtml(m.CapacityGb)} GB</td>
                <td>${escapeHtml(m.ConfiguredSpeed)} / ${escapeHtml(m.Speed)} MT/s</td>
                <td><code>${escapeHtml(m.PartNumber || "Unknown")}</code></td>
            </tr>`).join("")}</tbody></table>`
            : "";
        const memNotes = (mem.StabilityNotes || []).map((n) => `<div class="callout-warn-inline" style="margin-top:6px;">${escapeHtml(n)}</div>`).join("");

        const ac = hw.AntiCheat || null;
        const ciBlocks = ((r.SystemTelemetry && r.SystemTelemetry.CodeIntegrityBlocks) || []);
        const acHtml = ac
            ? `<div class="sub-card">
                <div class="sub-card-top"><strong>Anti-Cheat &amp; Security Posture</strong><span class="pill ${ac.HasAntiCheatConflictRisk || ciBlocks.length > 0 ? "pill-amber" : "pill-green"}">${ac.HasAntiCheatConflictRisk || ciBlocks.length > 0 ? "REVIEW" : "CLEAN"}</span></div>
                <div class="section-sub">${escapeHtml(ac.Summary || "")}</div>
                ${(ac.Issues || []).map((i) => `<div class="callout-warn-inline" style="margin-top:6px;">${escapeHtml(i)}</div>`).join("")}
                ${ciBlocks.slice(0, 4).map((c) => `<div class="callout-warn-inline" style="margin-top:6px;">Code Integrity Block (${escapeHtml(c.Id)}): ${escapeHtml(c.BlockedFile)}</div>`).join("")}
            </div>`
            : "";

        const amds = hw.AmdSoftware || null;
        const amdHtml = (amds && (amds.HasIssues || (amds.ActiveAdrenalinFeatures || []).length > 0))
            ? `<div class="card-block">
                <div class="section-head"><h2>AMD Software &amp; Ryzen Master Services</h2><span class="pill ${amds.HasIssues ? "pill-amber" : "pill-neutral"}">${amds.HasIssues ? "ISSUES NOTED" : "OBSERVED"}</span></div>
                <div class="section-sub">${escapeHtml(amds.Summary || "")}</div>
                ${(amds.Issues || []).map((i) => `<div class="callout-warn-inline" style="margin-top:6px;">${escapeHtml(i)}</div>`).join("")}
            </div>`
            : "";

        const nets = hw.NetworkAdapters || [];
        const netHtml = nets.map((n) => `<div class="sub-card">
            <div class="sub-card-top"><strong>${escapeHtml(n.Name)}</strong><span class="pill ${n.Status === "Up" ? "pill-green" : "pill-neutral"}">${escapeHtml(n.Status)}</span></div>
            <div class="section-sub">${escapeHtml(n.InterfaceDescription)} · ${escapeHtml(n.SpeedDuplex || "")} ${n.UdpPortRange ? "· UDP " + escapeHtml(n.UdpPortRange) : ""}</div>
        </div>`).join("");

        const kds = hw.KernelDrivers || [];
        const kdHtml = kds.length > 0
            ? kds.map((k) => `<div class="sub-card"><div class="sub-card-top"><code>${escapeHtml(k.FileName)}</code><span class="pill ${k.IsDisabled ? "pill-green" : "pill-amber"}">${k.IsDisabled ? "DISABLED" : escapeHtml(k.StartType)}</span></div><div class="section-sub">${escapeHtml(k.Software)} · ${escapeHtml(k.RiskReason)}</div></div>`).join("")
            : `<div class="callout-ok-inline">No legacy port-I/O kernel drivers (inpoutx64 / WinRing0 / ENE) detected.</div>`;

        host.innerHTML = `
            <div class="card-block">
                <div class="section-head"><h2>Graphics Adapters</h2></div>
                <table><thead><tr><th>Adapter &amp; PCIe Link</th><th>Vendor</th><th>Driver</th><th>Status</th></tr></thead><tbody>${gpuRows}</tbody></table>
            </div>
            <div class="card-block">
                <div class="section-head"><h2>Memory &amp; DIMM Slots</h2><span class="pill ${mem.HasSuboptimalSlotPopulation || mem.HasMismatchedModules ? "pill-amber" : "pill-green"}">${escapeHtml(mem.MemoryType || "RAM")}</span></div>
                <div class="section-sub" style="margin-bottom:6px;">${escapeHtml(mem.Summary || "Unknown")}</div>
                ${memTable}
                ${memNotes}
            </div>
            <div class="card-block">
                <div class="section-head"><h2>Storage &amp; NVMe SMART Health</h2></div>
                ${diskRows ? `<table><thead><tr><th>Drive</th><th>Size</th><th>Health</th><th>Wear / Temp</th><th>Uncorrected R/W</th></tr></thead><tbody>${diskRows}</tbody></table>` : `<div class="section-sub">No physical disk telemetry available.</div>`}
            </div>
            <div class="card-block">
                <div class="section-head"><h2>WHEA Hardware Error Log (30 Days)</h2></div>
                ${wheaHtml}
            </div>
            <div class="two-col">
                <div class="card-block"><div class="section-head"><h2>Displays</h2></div><div class="list-stack">${dispHtml || "None"}</div></div>
                <div class="card-block"><div class="section-head"><h2>Network Adapters</h2></div><div class="list-stack">${netHtml || "None"}</div></div>
            </div>
            <div class="card-block">
                <div class="section-head"><h2>Legacy Kernel I/O Drivers &amp; Anti-Cheat Security</h2></div>
                <div class="list-stack">${kdHtml}${acHtml}</div>
            </div>
            ${amdHtml}
        `;
    }

    function evaluateActionStatus(actionId, r) {
        if (!r) return null;
        const tel = r.SystemTelemetry || {};
        const hw = r.HardwareHealth || {};
        const cf = r.CrashForensics || {};
        const attrs = cf.IncidentAttributions || [];
        const nets = hw.NetworkAdapters || [];
        const dumps = r.Dumps || [];

        switch (actionId) {
            case "repair_pcie_aspm": {
                const aspm = tel.PciePowerManagement || {};
                if (aspm.IsEnabled) {
                    return { rank: 0, badge: "Recommended", cls: "pill-amber", reason: `Currently enabled (${aspm.ACSettingName || "Active"}) in your power plan.` };
                }
                return { rank: 2, badge: "Already Clean", cls: "pill-green", reason: "PCIe Link State Power Management is already Off." };
            }
            case "lock_wu_gpu_drivers": {
                if (hw.SearchOrderConfig === 0 && hw.ExcludeWUDrivers === 1) {
                    return { rank: 2, badge: "Already Clean", cls: "pill-green", reason: "Windows Update driver overwrite protection is active." };
                }
                if (hw.DualGpuConflict || hw.SearchOrderConfig === 1 || hw.ExcludeWUDrivers !== 1) {
                    return { rank: 0, badge: "Recommended", cls: "pill-amber", reason: "Windows Update driver search or quality-update driver installs are not locked." };
                }
                return { rank: 1, badge: "Optional", cls: "pill-neutral", reason: "Prevents Windows Update from replacing GPU drivers." };
            }
            case "repair_gpu_sleep": {
                const gfx = tel.GraphicsDriverSettings || {};
                if (gfx.TdrDelay && gfx.TdrDelay >= 8) {
                    return { rank: 2, badge: "Already Applied", cls: "pill-green", reason: `TdrDelay is already set to ${gfx.TdrDelay}s.` };
                }
                const hasTdr = (tel.TdrEvents || []).length > 0 || (tel.DisplayHotplugEvents || []).length > 0;
                if (hasTdr) {
                    return { rank: 0, badge: "Recommended", cls: "pill-amber", reason: "GPU timeout or display hotplug events occurred at default 2s TdrDelay." };
                }
                return { rank: 1, badge: "Optional", cls: "pill-neutral", reason: `Currently using ${gfx.TdrDelay ? gfx.TdrDelay + "s" : "default 2s"} TdrDelay.` };
            }
            case "disable_rogue_drivers": {
                if (hw.RogueKernelDriversDetected) {
                    return { rank: 0, badge: "Recommended", cls: "pill-red", reason: "Active legacy port-I/O kernel driver(s) detected on boot." };
                }
                return { rank: 2, badge: "Already Clean", cls: "pill-green", reason: "No active legacy port-I/O drivers detected." };
            }
            case "expand_udp_ports": {
                const constrained = nets.some((n) => n.IsUdpConstrained) || (tel.UdpPortExhaustions || []).length > 0;
                if (constrained) {
                    return { rank: 0, badge: "Recommended", cls: "pill-amber", reason: "UDP dynamic port range is constrained or Event 4266 exhaustion occurred." };
                }
                return { rank: 2, badge: "Already Clean", cls: "pill-green", reason: "UDP ephemeral port space is expanded / healthy." };
            }
            case "repair_ethernet": {
                const netRisk = nets.some((n) => n.HasPowerSavingRisk) || (tel.NetworkDrops || []).length > 0 || (tel.PciDeviceResets || []).length > 0;
                if (netRisk) {
                    return { rank: 0, badge: "Recommended", cls: "pill-amber", reason: "Ethernet idle power-down risk, link drops, or PCI resets detected." };
                }
                return { rank: 2, badge: "Already Clean", cls: "pill-green", reason: "No Ethernet adapter stability issues detected." };
            }
            case "kill_hung_steam": {
                if ((r.ZombieProcesses || []).length > 0) {
                    return { rank: 0, badge: "Recommended", cls: "pill-amber", reason: `${r.ZombieProcesses.length} hung or headless Steam process(es) detected.` };
                }
                return { rank: 2, badge: "Already Clean", cls: "pill-green", reason: "No hung Steam processes detected." };
            }
            case "clean_shader_cache": {
                const shaderIssue = attrs.some((a) => a.Classification === "SHADER_OR_WORKLOAD") || dumps.some((d) => d.IsShaderCompiler);
                if (shaderIssue) {
                    return { rank: 0, badge: "Recommended", cls: "pill-amber", reason: "Shader compilation or DRED GPU workload fault detected." };
                }
                return { rank: 1, badge: "Optional", cls: "pill-neutral", reason: "Safe cache purge if experiencing stuttering or shader crashes." };
            }
            default:
                return { rank: 1, badge: "Optional", cls: "pill-neutral", reason: "" };
        }
    }

    function renderFixesTab() {
        const host = document.getElementById("tab-fixes");
        const actions = ((state.status && state.status.actions) || []).slice();
        const backups = (state.status && state.status.backups) || [];

        const decorated = actions.map((a) => ({ action: a, evalInfo: evaluateActionStatus(a.id, state.report) }));
        if (state.report) {
            decorated.sort((x, y) => ((x.evalInfo ? x.evalInfo.rank : 1) - (y.evalInfo ? y.evalInfo.rank : 1)));
        }

        const actionCards = decorated.map(({ action: a, evalInfo }) => `
            <div class="card-block fix-card">
                <div>
                    <div class="sub-card-top">
                        <div style="display:flex; gap:5px; flex-wrap:wrap;">
                            <span class="pill ${a.requiresAdmin ? "pill-amber" : "pill-green"}">${a.requiresAdmin ? "Admin" : "Standard User"}</span>
                            ${a.createsBackup ? `<span class="pill pill-cyan">Auto-Backup</span>` : ""}
                        </div>
                        ${evalInfo ? `<span class="pill ${evalInfo.cls}">${escapeHtml(evalInfo.badge)}</span>` : ""}
                    </div>
                    <h3 style="font-size:0.96rem; margin-bottom:6px;">${escapeHtml(a.title)}</h3>
                    <p style="font-size:0.84rem; color:var(--text-muted);">${escapeHtml(a.summary)}</p>
                    ${evalInfo && evalInfo.reason ? `<div class="fix-reason">${escapeHtml(evalInfo.reason)}</div>` : ""}
                </div>
                <button type="button" class="btn btn-primary" data-action-id="${escapeHtml(a.id)}">Run Fix</button>
            </div>`).join("");

        const backupRows = backups.length > 0
            ? `<table><thead><tr><th>Created</th><th>Action</th><th>Snapshot File</th><th></th></tr></thead><tbody>${
                backups.map((b) => `<tr>
                    <td class="mono-muted">${escapeHtml(formatDate(b.timestamp))}</td>
                    <td><strong>${escapeHtml(b.actionName)}</strong></td>
                    <td class="mono-muted">${escapeHtml(b.fileName)}</td>
                    <td><button type="button" class="btn btn-xs btn-amber" data-restore-file="${escapeHtml(b.fileName)}">Restore</button></td>
                </tr>`).join("")
            }</tbody></table>`
            : `<div class="section-sub">No backups saved yet. System registry/network fixes automatically save a snapshot here before modifying anything.</div>`;

        host.innerHTML = `
            <div class="card-block">
                <div class="section-head">
                    <h2>Safe Diagnostic Fixes &amp; Cleanup</h2>
                    <span class="section-sub">Each fix previews exact changes before running</span>
                </div>
                <div class="fixes-grid">${actionCards}</div>
            </div>
            <div class="card-block">
                <div class="section-head">
                    <h2>Fix Backups &amp; Rollback</h2>
                    <button type="button" class="btn btn-xs" id="openBackupsFolderBtn">Open Backups Folder</button>
                </div>
                ${backupRows}
            </div>
            <div class="card-block">
                <div class="section-head">
                    <h2>Windows Built-In Diagnostic Tools</h2>
                </div>
                <div class="landing-cta-row" style="margin:0;">
                    <button type="button" class="btn" data-tool-id="open_mdsched">Windows Memory Diagnostic (RAM)</button>
                    <button type="button" class="btn" data-tool-id="open_devmgmt">Device Manager</button>
                    <button type="button" class="btn" data-tool-id="open_eventvwr">Event Viewer</button>
                </div>
            </div>
            ${state.lastFixOutput ? `<div class="card-block"><div class="section-head"><h2>Last Action Output</h2></div><div class="code-block">${escapeHtml(state.lastFixOutput)}</div></div>` : ""}
        `;
    }

    function renderLogsTab() {
        const host = document.getElementById("tab-logs");
        const r = state.report;
        if (!r) { host.innerHTML = ""; return; }

        const dumps = r.Dumps || [];
        const dumpHtml = dumps.length > 0 ? dumps.map((d) => {
            const stack = (d.CallStack || []).slice(0, 15).map((f) => escapeHtml(f)).join("\n");
            return `<div class="sub-card searchable-item">
                <div class="sub-card-top">
                    <strong>${escapeHtml(d.FileName)}</strong>
                    <span class="mono-muted">${escapeHtml(formatDate(d.Timestamp))} · ${escapeHtml(d.SizeMb)} MB · ${escapeHtml(d.Architecture)}</span>
                </div>
                <div>Exception: <code>${escapeHtml(d.ExceptionCode || "N/A")}</code> ${escapeHtml(d.ExceptionMeaning || "")}</div>
                <div>Faulting Module: <code>${escapeHtml(d.FaultingIP || d.FaultingModule || "Unknown")}</code></div>
                ${d.FailureBucket ? `<div>Bucket: <code>${escapeHtml(d.FailureBucket)}</code></div>` : ""}
                ${stack ? `<details style="margin-top:6px;"><summary style="cursor:pointer; color:var(--cyan);">Call Stack (${(d.CallStack || []).length} frames)</summary><div class="code-block">${stack}</div></details>` : ""}
            </div>`;
        }).join("") : `<div class="callout-ok-inline">No crash dump files found in monitored directories.</div>`;

        const eng = r.EngineLogs || [];
        const stm = r.SteamLogs || [];
        const appLogsHtml = (eng.length + stm.length) > 0
            ? eng.map((e) => `<div class="sub-card searchable-item"><div class="sub-card-top"><strong>[${escapeHtml(e.Engine)}] ${escapeHtml(e.LogName)}</strong><span class="mono-muted">${escapeHtml(formatDate(e.Timestamp))}</span></div><div class="code-block">${(e.ErrorLines || []).slice(0, 6).map(escapeHtml).join("\n")}</div></div>`).join("")
              + stm.map((s) => `<div class="sub-card searchable-item"><div class="sub-card-top"><strong>[Steam] ${escapeHtml(s.LogName)}</strong><span class="mono-muted">${escapeHtml(formatDate(s.Timestamp))}</span></div><div class="code-block">${(s.ErrorLines || []).slice(0, 6).map(escapeHtml).join("\n")}</div></div>`).join("")
            : `<div class="callout-ok-inline">No game engine or Steam log errors in this timeframe.</div>`;

        host.innerHTML = `
            <div class="card-block">
                <div class="section-head">
                    <h2>Search Dumps &amp; Logs</h2>
                    <input type="text" id="logsSearchInput" class="search-input" placeholder="Filter by module, exception, or game..." style="min-width:260px;" />
                </div>
                <div class="list-stack" id="logsListWrap">
                    <h3 style="font-size:0.9rem; color:var(--cyan);">Crash Dumps (${dumps.length})</h3>
                    ${dumpHtml}
                    <h3 style="font-size:0.9rem; color:var(--cyan); margin-top:8px;">Game &amp; Steam Logs (${eng.length + stm.length})</h3>
                    ${appLogsHtml}
                </div>
            </div>
        `;
    }

    function renderHistoryTab() {
        const host = document.getElementById("tab-history");
        const hist = (state.status && state.status.history) || [];
        const rows = hist.map((h) => {
            const sevCls = h.severity === "Critical" ? "pill-red" : h.severity === "Warning" ? "pill-amber" : "pill-green";
            return `<tr>
                <td class="mono-muted">${escapeHtml(formatDate(h.generatedAt))}</td>
                <td><span class="pill ${sevCls}">${escapeHtml(h.severity)}</span></td>
                <td><span class="pill ${h.isElevated ? "pill-green" : "pill-neutral"}">${h.isElevated ? "Admin" : "Standard"}</span></td>
                <td>${escapeHtml(h.headline || h.scanMode)}</td>
                <td><button type="button" class="btn btn-xs btn-primary" data-load-run="${escapeHtml(h.runId)}">Load</button></td>
            </tr>`;
        }).join("");

        host.innerHTML = `
            <div class="card-block">
                <div class="section-head">
                    <h2>Saved Diagnostic Reports</h2>
                    <button type="button" class="btn btn-xs" id="historyOpenFolderBtn">Open Reports Folder</button>
                </div>
                ${rows ? `<table><thead><tr><th>Time</th><th>Status</th><th>Mode</th><th>Verdict</th><th></th></tr></thead><tbody>${rows}</tbody></table>` : `<div class="section-sub">No saved scans yet.</div>`}
            </div>
        `;
    }

    function openActionConfirm(actionId) {
        const actions = (state.status && state.status.actions) || [];
        const act = actions.find((a) => a.id === actionId);
        if (!act) return;

        state.pendingConfirm = { kind: "fix", actionId };
        document.getElementById("confirmTitle").textContent = act.title;
        document.getElementById("confirmSummary").textContent = act.summary;
        document.getElementById("confirmChanges").textContent = act.exactChanges;
        document.getElementById("confirmAdminBadge").classList.toggle("hidden", !act.requiresAdmin);
        document.getElementById("confirmBackupNote").classList.toggle("hidden", !act.createsBackup);
        document.getElementById("confirmUlpsRow").classList.toggle("hidden", act.id !== "repair_gpu_sleep");
        document.getElementById("confirmUlpsCheckbox").checked = false;
        document.getElementById("confirmProceedBtn").textContent = act.requiresAdmin ? "Apply (Admin)" : "Apply Fix";
        document.getElementById("confirmModal").classList.remove("hidden");
    }

    function openRestoreConfirm(fileName) {
        state.pendingConfirm = { kind: "restore", fileName };
        document.getElementById("confirmTitle").textContent = "Restore System Snapshot";
        document.getElementById("confirmSummary").textContent = `Restore settings saved in ${fileName}?`;
        document.getElementById("confirmChanges").textContent = "Reverts registry and network adapter properties captured in this backup snapshot.";
        document.getElementById("confirmAdminBadge").classList.remove("hidden");
        document.getElementById("confirmBackupNote").classList.add("hidden");
        document.getElementById("confirmUlpsRow").classList.add("hidden");
        document.getElementById("confirmProceedBtn").textContent = "Restore (Admin)";
        document.getElementById("confirmModal").classList.remove("hidden");
    }

    async function executeConfirmedAction() {
        const p = state.pendingConfirm;
        document.getElementById("confirmModal").classList.add("hidden");
        state.pendingConfirm = null;
        if (!p) return;

        if (p.kind === "fix") {
            const disableUlps = document.getElementById("confirmUlpsCheckbox").checked;
            openProgressOverlay("Applying Fix...");
            const resp = await sendBridge("run_fix", { actionId: p.actionId, disableUlps });
            closeProgressOverlay();
            if (resp.data && resp.data.output) state.lastFixOutput = resp.data.output;
            if (resp.data && resp.data.status) {
                state.status = resp.data.status;
                updateHeaderStatus();
            } else {
                renderFixesTab();
            }
            showToast(resp.ok ? "Fix applied successfully." : (resp.cancelled ? "Cancelled." : (resp.error || "Action failed.")), 3500);
        } else if (p.kind === "restore") {
            openProgressOverlay("Restoring Backup...");
            const resp = await sendBridge("restore_backup", { fileName: p.fileName });
            closeProgressOverlay();
            if (resp.data && resp.data.output) state.lastFixOutput = resp.data.output;
            if (resp.data && resp.data.status) {
                state.status = resp.data.status;
                updateHeaderStatus();
            } else {
                renderFixesTab();
            }
            showToast(resp.ok ? "Snapshot restored." : (resp.cancelled ? "Cancelled." : (resp.error || "Restore failed.")), 3500);
        }
    }

    async function installWinDbg() {
        openProgressOverlay("Installing Microsoft WinDbg...");
        const resp = await sendBridge("install_windbg");
        closeProgressOverlay();
        if (resp.data && resp.data.status) {
            state.status = resp.data.status;
            updateHeaderStatus();
            if (state.report) renderOverviewTab();
        }
        showToast(resp.ok ? "WinDbg installed!" : (resp.error || "WinDbg install failed."), 4000);
    }

    function wireEvents() {
        document.querySelectorAll(".nav-btn").forEach((btn) => {
            btn.addEventListener("click", () => setTab(btn.dataset.tab));
        });

        document.getElementById("fullScanBtn").addEventListener("click", () => runScan(true));
        document.getElementById("quickScanBtn").addEventListener("click", () => runScan(false));
        document.getElementById("landingFullScanBtn").addEventListener("click", () => runScan(true));
        document.getElementById("landingQuickScanBtn").addEventListener("click", () => runScan(false));
        document.getElementById("cancelScanBtn").addEventListener("click", () => sendBridge("cancel_scan"));
        document.getElementById("installWindbgTopBtn").addEventListener("click", installWinDbg);

        document.getElementById("themeBtn").addEventListener("click", () => {
            state.theme = state.theme === "dark" ? "light" : "dark";
            if (state.theme === "light") document.documentElement.setAttribute("data-theme", "light");
            else document.documentElement.removeAttribute("data-theme");
        });

        document.getElementById("copySummaryBtn").addEventListener("click", async () => {
            if (!state.report) return;
            const summary = state.report.DiscordSummary || state.report.RootCauseTitle || "";
            await sendBridge("copy_text", { text: summary });
            showToast("Redacted summary copied to clipboard!");
        });

        document.getElementById("exportZipBtn").addEventListener("click", async () => {
            if (!state.runId) return;
            openProgressOverlay("Building Support ZIP...");
            const resp = await sendBridge("export_zip", { runId: state.runId });
            closeProgressOverlay();
            showToast(resp.ok ? "Support ZIP created and revealed in Explorer." : (resp.error || "ZIP export failed."), 3500);
        });

        document.getElementById("openHtmlBtn").addEventListener("click", () => {
            if (state.runId) sendBridge("open_html_report", { runId: state.runId });
        });

        document.getElementById("openReportsFolderBtn").addEventListener("click", () => {
            sendBridge("open_folder", { kind: "reports" });
        });

        document.getElementById("confirmCancelBtn").addEventListener("click", () => {
            document.getElementById("confirmModal").classList.add("hidden");
            state.pendingConfirm = null;
        });
        document.getElementById("confirmProceedBtn").addEventListener("click", executeConfirmedAction);

        document.getElementById("mainContent").addEventListener("click", (e) => {
            const kpi = e.target.closest("[data-goto-tab]");
            if (kpi && kpi.dataset.gotoTab) {
                setTab(kpi.dataset.gotoTab);
                return;
            }

            const target = e.target.closest("button");
            if (!target) return;

            if (target.dataset.toggleNoise) {
                const tbl = document.getElementById(target.dataset.toggleNoise);
                if (tbl) {
                    const hiding = tbl.classList.toggle("hide-noise");
                    target.textContent = hiding ? "Show boot & post-reboot noise" : "Hide boot & post-reboot noise";
                }
                return;
            }
            if (target.id === "upgradeFullScanBtn") { runScan(true); return; }
            if (target.id === "bannerInstallWindbgBtn") { installWinDbg(); return; }
            if (target.id === "openBackupsFolderBtn") { sendBridge("open_folder", { kind: "backups" }); return; }
            if (target.id === "historyOpenFolderBtn") { sendBridge("open_folder", { kind: "reports" }); return; }

            if (target.dataset.actionId) {
                openActionConfirm(target.dataset.actionId);
                return;
            }
            if (target.dataset.restoreFile) {
                openRestoreConfirm(target.dataset.restoreFile);
                return;
            }
            if (target.dataset.loadRun) {
                loadSavedReport(target.dataset.loadRun);
                return;
            }
            if (target.dataset.toolId) {
                sendBridge("launch_system_tool", { toolId: target.dataset.toolId });
            }
        });

        document.getElementById("mainContent").addEventListener("input", (e) => {
            if (e.target && e.target.id === "logsSearchInput") {
                const q = (e.target.value || "").trim().toLowerCase();
                document.querySelectorAll("#logsListWrap .searchable-item").forEach((el) => {
                    el.classList.toggle("hidden", q && !el.textContent.toLowerCase().includes(q));
                });
            }
        });
    }

    async function init() {
        wireEvents();
        const resp = await sendBridge("get_status");
        if (resp.ok && resp.data) {
            state.status = resp.data;
            updateHeaderStatus();
        }
        setTab("overview");
    }

    init();
})();
