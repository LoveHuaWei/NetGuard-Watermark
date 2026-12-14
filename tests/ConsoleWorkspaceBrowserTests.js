"use strict";

const assert = require("assert");
const fs = require("fs");
const http = require("http");
const os = require("os");
const path = require("path");
const { spawn } = require("child_process");

const ROOT = path.resolve(__dirname, "..");
const HTML = fs.readFileSync(path.join(ROOT, "console", "index.html"), "utf8");
const BIND_IP = "172.16.91.29";
const TOKEN = "isolated-task9-token-7f3c9a";
const FIXTURE_DEVICE = "isolated-device-01";
const TESTS = [];

function test(name, run) {
    TESTS.push({ name, run });
}

function delay(ms) {
    return new Promise((resolve) => setTimeout(resolve, ms));
}

function flatFixture() {
    return {
        dept: "Isolated QA",
        template: "{username} | {empId}",
        timeFormat: "yyyy-MM-dd HH:mm",
        lineSpacing: 1.45,
        opacity: 96,
        fontSize: 23,
        fontFamily: "Microsoft YaHei",
        isBold: false,
        wmOutline: true,
        watermarkRefreshMs: 1000,
        wmOutlineWidth: 1,
        wmOutlineColorRgb: "20,40,80",
        wmOutlineAlpha: 140,
        colorRgb: "120,130,145",
        angle: -22,
        spacingX: 380,
        spacingY: 240,
        tileOffsetX: -100,
        tileOffsetY: 40,
        adaptiveStrength: 80,
        adaptiveColor: true,
        adaptiveScope: "local",
        adaptivePerf: "smart",
        watermarkEnabled: true,
        badgeEnabled: true,
        badgeHoverAction: "hide",
        badgePerMonitor: true,
        badgeText: "isolated badge",
        badgeFontSize: 19,
        badgeColorRgb: "178,34,34",
        badgeTextAlpha: 200,
        badgeBgColorRgb: "22,32,42",
        badgeBgAlpha: 70,
        badgePosX: 900,
        badgePosY: 20,
        screenshotPolicy: "audit",
        shot_vault: "on",
        shot_vault_max_mb: 512,
        shot_vault_days: 90,
        forensic_fetch: "on",
        shot_auto_sync: "off"
    };
}

function savedPolicyFixture() {
    return {
        id: "pol-isolated-fixture",
        name: "Isolated fixture policy",
        dept: "Isolated QA",
        enabled: true,
        visibleWatermark: {
            enabled: true,
            contentPattern: "{username} | {empId}",
            timeFormat: "yyyy-MM-dd HH:mm",
            lineSpacing: 1.45,
            opacity: 0.5,
            fontSize: 23,
            fontFamily: "Microsoft YaHei",
            fontWeight: "normal",
            rotation: -22,
            colorRgb: "120,130,145",
            spacingX: 380,
            spacingY: 240,
            tileOffsetX: -100,
            tileOffsetY: 40,
            adaptiveStrength: 80,
            watermarkRefreshMs: 1000,
            wmOutline: true,
            wmOutlineWidth: 1,
            wmOutlineColorRgb: "20,40,80",
            wmOutlineAlpha: 140
        },
        watermarkEnabled: true,
        adaptiveColor: true,
        adaptiveScope: "local",
        adaptivePerf: "smart",
        screenshotPolicy: "audit",
        badgeEnabled: true,
        badgeHoverAction: "hide",
        badgePerMonitor: true,
        badgeText: "isolated badge",
        badgeFontSize: 19,
        badgeColorRgb: "178,34,34",
        badgeTextAlpha: 200,
        badgeBgColorRgb: "22,32,42",
        badgeBgAlpha: 70,
        badgePosX: 900,
        badgePosY: 20,
        shot_vault: "on",
        shot_vault_max_mb: 512,
        shot_vault_days: 90,
        forensic_fetch: "on",
        shot_auto_sync: "off",
        updatedAt: "2026-11-18 01:02:03"
    };
}

function clientFixture() {
    return {
        deviceId: FIXTURE_DEVICE,
        hostname: "ISO-FIXTURE-01",
        username: "fixture-user",
        empId: "ISO-001",
        ip: "192.0.2.10",
        os: "Windows",
        osVersion: "11 isolated",
        status: "online",
        department: "Isolated QA",
        group: "Isolated",
        screenshotPolicy: "audit",
        appliedRev: 7,
        expectedRev: 7,
        policySynced: true,
        policyId: "pol-isolated-fixture",
        lastHeartbeatTimestamp: Date.now(),
        tamperCount: 0,
        agentVersion: "isolated-fixture",
        clientVersion: "isolated-fixture",
        health: { guardRunning: true, overlayRunning: true },
        errorCount24h: 0
    };
}

function watchFixture() {
    return {
        success: true,
        effective: { policyId: "pol-isolated-fixture", effectiveRev: 7, effectiveHash: "sha256:isolated" },
        watch: {
            v1Open: true,
            heartbeatV1Enabled: true,
            heartbeatV1IntervalMs: 60000,
            heartbeatV1DeviceCount: 1,
            pendingDevices: 0,
            inFlightWrites: 0,
            schedulerLagLastMs: 1,
            schedulerLagMaxMs: 2
        },
        publish: { generation: 7, observerFaults: 0 },
        replay: { admissionUsable: true },
        heartbeat: { reportsAccepted: 1, appliedUpdates: 1, reportsFenced: 0, intervalCorrections: 0 },
        fleet: { identityPendingDevices: 0, notConvergedDevices: 0, v1ReportedDevices: 1, watchBundles: 1 },
        approvals: { usable: true, activeCount: 0, consumed: 0, refusals: 0, capRejections: 0, mutationReleases: 0 },
        resources: { threads: 1, threadPoolAvailable: 1, workingSetBytes: 1024, gcCollections: 0 }
    };
}

function jsonResponse(res, status, value) {
    if (res.destroyed || res.writableEnded) return;
    const body = JSON.stringify(value);
    res.writeHead(status, {
        "Content-Type": "application/json; charset=utf-8",
        "Content-Length": Buffer.byteLength(body),
        "Cache-Control": "no-store",
        "X-Content-Type-Options": "nosniff"
    });
    res.end(body);
}

async function startFixtureServer() {
    const state = {
        scenario: "normal",
        holdSummary: false,
        heldSummary: [],
        requests: [],
        posts: [],
        unknown: [],
        unauthorized: [],
        groupsRaw: "Isolated|host|ISO-|#2456e6|fixture",
        sockets: new Set()
    };

    function summaryPayload() {
        return {
            policyRev: 7,
            policyHash: "isolated-policy-hash",
            policyUpdatedAt: "2026-11-18 01:02:03",
            screenshotPolicy: "audit"
        };
    }

    function responseFor(method, pathname) {
        const empty = state.scenario === "empty";
        if (method === "GET" && pathname === "/api/summary") return summaryPayload();
        if (method === "GET" && pathname === "/api/version") return { build: "isolated-browser-fixture" };
        if (method === "GET" && pathname === "/api/policy/get") return flatFixture();
        if (method === "GET" && pathname === "/api/policies") return { data: empty ? [] : [savedPolicyFixture()] };
        if (method === "POST" && pathname === "/api/policies") return { success: true };
        if (method === "POST" && pathname === "/api/targeted/dispatch") {
            return { success: true, policyId: "pol-isolated-fixture", count: 1, scopeCount: 1, rev: 8, stolen: [] };
        }
        if (method === "GET" && pathname === "/api/clients") {
            return {
                data: empty ? [] : [clientFixture()],
                metrics: empty
                    ? { totalManaged: 0, onlineGuarded: 0, alerts: 0, policyCompliant: 0 }
                    : { totalManaged: 1, onlineGuarded: 1, alerts: 0, policyCompliant: 1 }
            };
        }
        if (method === "POST" && /^\/api\/clients\/[^/]+\/dept$/.test(pathname)) return { success: true };
        if (method === "GET" && pathname === "/api/targeted") return { data: [] };
        if (method === "GET" && pathname === "/api/groups") {
            return {
                data: empty ? [] : [{ name: "Isolated", type: "host", pattern: "ISO-", color: "#2456e6", note: "fixture", total: 1, online: 1, lag: 0 }],
                raw: empty ? "" : state.groupsRaw,
                ungrouped: { total: 0, online: 0, lag: 0 }
            };
        }
        if (method === "POST" && pathname === "/api/groups") {
            return { success: true };
        }
        if (method === "GET" && pathname === "/api/admin/list") return { users: ["fixture-admin"] };
        if (method === "GET" && pathname === "/api/policy/history") return { data: [] };
        if (method === "GET" && pathname === "/api/effective") {
            return Object.assign(flatFixture(), { policyId: "pol-isolated-fixture", policyRev: 7, matched: "default" });
        }
        if (method === "GET" && pathname === "/api/watch/status") return watchFixture();
        if (method === "GET" && pathname === "/api/audit/events") {
            return {
                success: true,
                data: empty ? [] : [{
                    time: "2026-11-18 01:02:03",
                    ts: 1794982923000,
                    deviceId: FIXTURE_DEVICE,
                    hostname: "ISO-FIXTURE-01",
                    username: "fixture-user",
                    ip: "192.0.2.10",
                    type: "screenshot_attempt",
                    detail: "isolated audit fixture",
                    screenshotPolicy: "audit",
                    policy: "audit"
                }],
                stats: { total: empty ? 0 : 1 }
            };
        }
        if (method === "GET" && pathname === "/api/shots/evidence") return { success: true, data: [], stats: { count: 0 } };
        if (method === "GET" && pathname === "/api/shots") return { success: true, data: [], stats: { count: 0, totalBytes: 0 } };
        if (method === "GET" && pathname === "/api/client/errors") {
            return { success: true, data: [], stats: { today: 0, total: 0, devices: 0, lastTime: null } };
        }
        if (method === "GET" && pathname === "/api/logs") {
            return { success: true, data: [], stats: { lines: 0, filtered: 0 }, lastLines: 0 };
        }
        return null;
    }

    const server = http.createServer((req, res) => {
        const chunks = [];
        req.on("data", (chunk) => chunks.push(chunk));
        req.on("end", () => {
            const url = new URL(req.url, "http://isolated.invalid");
            const pathname = url.pathname;
            if (req.method === "GET" && pathname === "/__fixture_seed__") {
                res.writeHead(200, { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" });
                res.end("<!doctype html><title>isolated seed</title><p>token seed only</p>");
                return;
            }
            if (req.method === "GET" && (pathname === "/" || pathname === "/index.html")) {
                res.writeHead(200, { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" });
                res.end(HTML);
                return;
            }
            if (req.method === "GET" && pathname === "/favicon.ico") {
                res.writeHead(204, { "Cache-Control": "no-store" });
                res.end();
                return;
            }
            if (req.method === "GET" && pathname === "/login.html") {
                res.writeHead(200, { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" });
                res.end("<!doctype html><title>unexpected login</title>");
                return;
            }
            if (pathname.indexOf("/api/") !== 0) {
                state.unknown.push({ method: req.method, path: req.url });
                jsonResponse(res, 404, { success: false, error: "unknown isolated route" });
                return;
            }
            let body = null;
            const raw = Buffer.concat(chunks).toString("utf8");
            if (raw) {
                try { body = JSON.parse(raw); } catch (error) { body = { malformed: raw }; }
            }
            const record = { method: req.method, path: pathname + url.search, body };
            state.requests.push(record);
            if (req.method !== "GET") state.posts.push(record);
            if (req.method === "POST" && pathname === "/api/groups" && body && typeof body.groups === "string") {
                state.groupsRaw = body.groups;
            }
            if (req.headers["x-admin-token"] !== TOKEN) {
                state.unauthorized.push(record);
                jsonResponse(res, 401, { success: false, error: "isolated token required" });
                return;
            }
            if (state.scenario === "offline") {
                req.socket.destroy();
                return;
            }
            if (state.holdSummary && pathname === "/api/summary") {
                state.holdSummary = false;
                state.heldSummary.push({ req, res });
                return;
            }
            if ((state.scenario === "partial" && pathname === "/api/summary") || state.scenario === "error") {
                jsonResponse(res, 503, { success: false, error: "isolated injected failure" });
                return;
            }
            const payload = responseFor(req.method, pathname);
            if (payload === null) {
                state.unknown.push(record);
                jsonResponse(res, 404, { success: false, error: "unknown isolated API" });
                return;
            }
            jsonResponse(res, 200, payload);
        });
    });
    server.on("connection", (socket) => {
        state.sockets.add(socket);
        socket.on("close", () => state.sockets.delete(socket));
    });
    await new Promise((resolve, reject) => {
        server.once("error", reject);
        server.listen(0, BIND_IP, resolve);
    });
    const address = server.address();
    return {
        state,
        origin: `http://${BIND_IP}:${address.port}`,
        releaseSummary() {
            const held = state.heldSummary.splice(0);
            for (const item of held) jsonResponse(item.res, 200, summaryPayload());
        },
        async close() {
            for (const item of state.heldSummary.splice(0)) item.res.destroy();
            for (const socket of state.sockets) socket.destroy();
            await new Promise((resolve) => server.close(resolve));
        }
    };
}

class CDP {
    constructor(processHandle) {
        this.process = processHandle;
        this.nextId = 1;
        this.pending = new Map();
        this.handlers = new Map();
        this.buffer = "";
        processHandle.stdio[4].on("data", (chunk) => this.onData(chunk));
        processHandle.stdio[3].on("error", (error) => this.rejectAll(error));
        processHandle.stdio[4].on("error", (error) => this.rejectAll(error));
    }

    onData(chunk) {
        this.buffer += chunk.toString("utf8");
        let boundary = this.buffer.indexOf("\0");
        while (boundary >= 0) {
            const message = this.buffer.slice(0, boundary);
            this.buffer = this.buffer.slice(boundary + 1);
            boundary = this.buffer.indexOf("\0");
            if (!message) continue;
            let data;
            try { data = JSON.parse(message); } catch (error) { this.rejectAll(error); continue; }
            if (data.id && this.pending.has(data.id)) {
                const pending = this.pending.get(data.id);
                this.pending.delete(data.id);
                clearTimeout(pending.timer);
                if (data.error) pending.reject(new Error(`${pending.method}: ${data.error.message}`));
                else pending.resolve(data.result || {});
            } else if (data.method) {
                const callbacks = this.handlers.get(data.method) || [];
                for (const callback of callbacks) callback(data.params || {}, data.sessionId || "");
            }
        }
    }

    rejectAll(error) {
        for (const pending of this.pending.values()) {
            clearTimeout(pending.timer);
            pending.reject(error);
        }
        this.pending.clear();
    }

    on(method, callback) {
        if (!this.handlers.has(method)) this.handlers.set(method, []);
        this.handlers.get(method).push(callback);
    }

    send(method, params = {}, sessionId = "") {
        const id = this.nextId++;
        const message = { id, method, params };
        if (sessionId) message.sessionId = sessionId;
        return new Promise((resolve, reject) => {
            const timer = setTimeout(() => {
                this.pending.delete(id);
                reject(new Error(`CDP timeout: ${method}`));
            }, 15000);
            this.pending.set(id, { resolve, reject, timer, method });
            this.process.stdio[3].write(JSON.stringify(message) + "\0");
        });
    }
}

function chromeExecutable() {
    const candidates = [
        process.env.CHROME_PATH,
        "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
        "C:\\Program Files (x86)\\Google\\Chrome\\Application\\chrome.exe",
        process.env.LOCALAPPDATA ? path.join(process.env.LOCALAPPDATA, "Google", "Chrome", "Application", "chrome.exe") : "",
        "/usr/bin/google-chrome",
        "/usr/bin/chromium",
        "/usr/bin/chromium-browser"
    ].filter(Boolean);
    for (const candidate of candidates) if (fs.existsSync(candidate)) return candidate;
    throw new Error("Real Chrome was not found; set CHROME_PATH to a Chrome executable");
}

async function launchChrome() {
    const profile = fs.mkdtempSync(path.join(os.tmpdir(), "netguard-task9-chrome-"));
    const args = [
        "--headless=new",
        "--remote-debugging-pipe",
        `--user-data-dir=${profile}`,
        "--no-first-run",
        "--no-default-browser-check",
        "--disable-background-networking",
        "--disable-backgrounding-occluded-windows",
        "--disable-client-side-phishing-detection",
        "--disable-component-update",
        "--disable-default-apps",
        "--disable-extensions",
        "--disable-features=Translate,MediaRouter,OptimizationHints",
        "--disable-renderer-backgrounding",
        "--disable-sync",
        "--metrics-recording-only",
        "--mute-audio",
        "--window-size=1440,1000",
        "about:blank"
    ];
    const child = spawn(chromeExecutable(), args, {
        stdio: ["ignore", "pipe", "pipe", "pipe", "pipe"],
        windowsHide: true
    });
    let stderr = "";
    child.stderr.on("data", (chunk) => { stderr = (stderr + chunk.toString()).slice(-12000); });
    const cdp = new CDP(child);
    const created = await cdp.send("Target.createTarget", { url: "about:blank" });
    const attached = await cdp.send("Target.attachToTarget", { targetId: created.targetId, flatten: true });
    const sessionId = attached.sessionId;
    const evidence = { exceptions: [], requests: [], navigations: [] };
    cdp.on("Runtime.exceptionThrown", (params) => evidence.exceptions.push(params.exceptionDetails));
    cdp.on("Network.requestWillBeSent", (params) => evidence.requests.push(params.request.url));
    cdp.on("Page.frameNavigated", (params) => {
        if (!params.frame.parentId) evidence.navigations.push(params.frame.url);
    });
    await cdp.send("Page.enable", {}, sessionId);
    await cdp.send("Runtime.enable", {}, sessionId);
    await cdp.send("Network.enable", {}, sessionId);

    async function evaluate(expression) {
        const response = await cdp.send("Runtime.evaluate", {
            expression,
            awaitPromise: true,
            returnByValue: true,
            userGesture: true
        }, sessionId);
        if (response.exceptionDetails) {
            const detail = response.exceptionDetails;
            throw new Error(`Browser evaluation failed: ${detail.text || "exception"} ${JSON.stringify(detail.exception || {})}`);
        }
        return response.result ? response.result.value : undefined;
    }

    async function waitFor(expression, label, timeoutMs = 8000) {
        const started = Date.now();
        let last;
        while (Date.now() - started < timeoutMs) {
            last = await evaluate(`(function(){try{return !!(${expression});}catch(e){return false;}})()`);
            if (last) return;
            await delay(40);
        }
        const pageStatus = await evaluate("document.getElementById('workspaceStatusText') ? document.getElementById('workspaceStatusText').textContent : '(missing status)'");
        throw new Error(`Timed out waiting for ${label}: ${expression}; actual workspace status=${JSON.stringify(pageStatus)}`);
    }

    async function navigate(url) {
        await cdp.send("Page.navigate", { url }, sessionId);
        await waitFor("document.readyState === 'complete'", `navigation to ${url}`);
    }

    async function click(selector) {
        const found = await evaluate(`(function(){var e=document.querySelector(${JSON.stringify(selector)});if(!e)return false;e.click();return true;})()`);
        assert.strictEqual(found, true, `click target is missing: ${selector}`);
    }

    async function focus(selector) {
        const found = await evaluate(`(function(){var e=document.querySelector(${JSON.stringify(selector)});if(!e)return false;e.focus();return document.activeElement===e;})()`);
        assert.strictEqual(found, true, `focus target is missing or not focusable: ${selector}`);
    }

    async function key(key, code, virtualKey, modifiers = 0) {
        const down = { type: "keyDown", key, code, windowsVirtualKeyCode: virtualKey, nativeVirtualKeyCode: virtualKey, modifiers };
        if (key === " ") down.text = " ";
        await cdp.send("Input.dispatchKeyEvent", down, sessionId);
        await cdp.send("Input.dispatchKeyEvent", {
            type: "keyUp", key, code, windowsVirtualKeyCode: virtualKey, nativeVirtualKeyCode: virtualKey, modifiers
        }, sessionId);
    }

    return {
        child,
        cdp,
        sessionId,
        evidence,
        evaluate,
        waitFor,
        navigate,
        click,
        focus,
        key,
        async close() {
            try { await cdp.send("Browser.close"); } catch (error) { child.kill(); }
            await Promise.race([
                new Promise((resolve) => child.once("exit", resolve)),
                delay(3000).then(() => { if (!child.killed) child.kill(); })
            ]);
            fs.rmSync(profile, { recursive: true, force: true });
        },
        diagnostics() { return stderr; }
    };
}

function statusExpression(fragment) {
    const el = "document.getElementById('workspaceStatusText')";
    return `${el} && ${el}.textContent.indexOf(${JSON.stringify(fragment)}) >= 0`;
}

async function openWorkspace(browser, name) {
    await browser.click(`#workspaceNav [data-tab="${name}"]`);
    const pane = name === "logs" ? "logs" : name;
    await browser.waitFor(`document.getElementById('tab-${pane}').classList.contains('active')`, `${name} workspace activation`);
}

async function retryWorkspace(browser, fragment) {
    await browser.click("#workspaceStatusRetry");
    if (fragment) await browser.waitFor(statusExpression(fragment), `workspace status ${fragment}`);
}

function countRequests(records, prefix) {
    return records.filter((entry) => entry.method === "GET" && entry.path.indexOf(prefix) === 0).length;
}

function canvasSignatureExpression(id) {
    return `(function(){var c=document.getElementById(${JSON.stringify(id)});var d=c.getContext('2d').getImageData(0,0,c.width,c.height).data;var h=2166136261;for(var i=0;i<d.length;i+=17){h^=d[i];h=Math.imul(h,16777619);}return h>>>0;})()`;
}

test("SevenWorkspacesExposeRealTabsAndSingletonStatus", async ({ browser }) => {
    const expected = [
        ["overview", "安全概览"], ["policy", "策略管理"], ["fleet", "终端与分组"],
        ["audit", "审计与日志"], ["capture", "截图与存证"], ["deploy", "部署与 Watch"], ["settings", "管理员设置"]
    ];
    const labels = await browser.evaluate("Array.prototype.map.call(document.querySelectorAll('#workspaceNav .tab-btn'),function(e){return e.textContent.replace(/^\\s+|\\s+$/g,'');})");
    assert.deepStrictEqual(labels, expected.map((entry) => entry[1]));
    assert.strictEqual(await browser.evaluate("document.querySelectorAll('.workspace-status[role=status][aria-live=polite]').length"), 1);
    for (const [name] of expected) {
        await openWorkspace(browser, name);
        const state = await browser.evaluate(`(function(){var b=document.querySelector('#workspaceNav [data-tab="${name}"]');var p=document.getElementById('tab-${name}');return {role:b.getAttribute('role'),selected:b.getAttribute('aria-selected'),controls:b.getAttribute('aria-controls'),tabindex:b.getAttribute('tabindex'),hidden:p.hidden,ariaHidden:p.getAttribute('aria-hidden'),labelledby:p.getAttribute('aria-labelledby'),active:document.querySelectorAll('#workspaceNav .tab-btn.active').length};})()`);
        assert.deepStrictEqual(state, {
            role: "tab", selected: "true", controls: `tab-${name}`, tabindex: "0",
            hidden: false, ariaHidden: "false", labelledby: `${name}-tab`, active: 1
        });
    }
});

test("PolicyAndAuditInternalTabsSupportSelectionAndArrowKeys", async ({ browser }) => {
    const decorativeLabels = await browser.evaluate("Array.prototype.map.call(document.querySelectorAll('#policyViewNav > .pn-label, .audit-view-nav > .pn-label'),function(e){return e.getAttribute('role');})");
    assert.deepStrictEqual(decorativeLabels, ["presentation", "presentation", "presentation"], "tablist walker must see tabs only");
    await openWorkspace(browser, "policy");
    for (const view of ["style", "badge", "saved", "history"]) {
        await browser.click(`#policy-${view}-tab`);
        const state = await browser.evaluate(`(function(){var b=document.getElementById('policy-${view}-tab');var p=document.getElementById('policy-${view}');return {selected:b.getAttribute('aria-selected'),tabindex:b.getAttribute('tabindex'),hidden:p.hidden,ariaHidden:p.getAttribute('aria-hidden'),selectedCount:document.querySelectorAll('#policyViewNav [aria-selected="true"]').length};})()`);
        assert.deepStrictEqual(state, { selected: "true", tabindex: "0", hidden: false, ariaHidden: "false", selectedCount: 1 });
    }
    await browser.click("#policy-style-tab");
    await browser.focus("#policy-style-tab");
    await browser.key("ArrowRight", "ArrowRight", 39);
    await browser.waitFor("document.getElementById('policy-badge-tab').getAttribute('aria-selected') === 'true'", "policy ArrowRight");
    assert.strictEqual(await browser.evaluate("document.activeElement.id"), "policy-badge-tab");

    await openWorkspace(browser, "audit");
    for (const view of ["events", "client"]) {
        await browser.click(`#tab-audit [data-audit-view="${view}"]`);
        assert.strictEqual(await browser.evaluate(`document.querySelector('#tab-audit [data-audit-view="${view}"]').getAttribute('aria-selected')`), "true");
        assert.strictEqual(await browser.evaluate(`document.getElementById('audit-${view}').hidden`), false);
    }
    await browser.click("#tab-audit [data-audit-view=\"events\"]");
    await browser.focus("#tab-audit [data-audit-view=\"events\"]");
    await browser.key("ArrowRight", "ArrowRight", 39);
    await browser.waitFor("document.querySelector('#tab-audit [data-audit-view=client]').getAttribute('aria-selected') === 'true'", "audit ArrowRight");
    await browser.click("#tab-audit [data-audit-view=\"logs\"]");
    await browser.waitFor("document.getElementById('tab-logs').classList.contains('active')", "logs subview");
    assert.strictEqual(await browser.evaluate("document.getElementById('tab-logs').hidden"), false);
    await browser.click("#tab-logs [data-audit-view=\"events\"]");
    await browser.waitFor("document.getElementById('tab-audit').classList.contains('active')", "return to audit events");
});

test("LabelsLiveRegionsCardsAndCollapsibleTitlesAreKeyboardAccessible", async ({ browser }) => {
    const unlabeled = await browser.evaluate(`(function(){var out=[];var controls=document.querySelectorAll('input,select,textarea');for(var i=0;i<controls.length;i++){var e=controls[i];if(e.type==='hidden')continue;if(!e.labels||!e.labels.length){if(!e.getAttribute('aria-label'))out.push(e.id||e.outerHTML.slice(0,80));}}return out;})()`);
    assert.deepStrictEqual(unlabeled, [], "form controls must have explicit labels or aria-labels");
    const live = await browser.evaluate(`(function(){var bad=[];var msgs=document.querySelectorAll('.save-msg');for(var i=0;i<msgs.length;i++){if(msgs[i].getAttribute('aria-live')!=='polite')bad.push(msgs[i].id);}return {bad:bad,banner:document.getElementById('banner').getAttribute('role')};})()`);
    assert.deepStrictEqual(live.bad, []);
    assert.strictEqual(live.banner, "alert");

    await openWorkspace(browser, "capture");
    const semantics = await browser.evaluate(`(function(){var e=document.getElementById('cap-block');return {role:e.getAttribute('role'),tabindex:e.getAttribute('tabindex'),pressed:e.getAttribute('aria-pressed')};})()`);
    assert.strictEqual(semantics.role, "button");
    assert.strictEqual(semantics.tabindex, "0");
    await browser.focus("#cap-block");
    await browser.key(" ", "Space", 32);
    await browser.waitFor("document.getElementById('cap-block').getAttribute('aria-pressed') === 'true'", "Space selects capture card");
    await browser.focus("#cap-audit");
    await browser.key("Enter", "Enter", 13);
    await browser.waitFor("document.getElementById('cap-audit').getAttribute('aria-pressed') === 'true'", "Enter selects capture card");

    await browser.focus("#card-shotctrl > .card-title");
    await browser.key("Enter", "Enter", 13);
    await browser.waitFor("document.getElementById('card-shotctrl').classList.contains('collapsed')", "Enter collapses card");
    assert.strictEqual(await browser.evaluate("document.querySelector('#card-shotctrl > .card-title').getAttribute('aria-expanded')"), "false");
    await browser.key(" ", "Space", 32);
    await browser.waitFor("!document.getElementById('card-shotctrl').classList.contains('collapsed')", "Space expands card");
});

test("FleetDetailUsesIsolatedDataAndDepartmentPostStaysDecoupled", async ({ browser, fixture }) => {
    await openWorkspace(browser, "fleet");
    await browser.waitFor("document.getElementById('fleetTableBody').textContent.indexOf('isolated-device-01') >= 0", "isolated fleet row");
    await browser.click("#fleetTableBody button");
    await browser.waitFor("document.getElementById('fleetDetail').style.display !== 'none'", "fleet detail opens");
    assert.ok((await browser.evaluate("document.getElementById('fleetDetailIdentity').textContent")).includes("192.0.2.10"));
    await browser.evaluate(`(function(){var e=document.getElementById('fleetDetailDept');e.value='Fixture Dept';e.dispatchEvent(new Event('input',{bubbles:true}));})()`);
    const before = fixture.state.posts.length;
    await browser.click("#fleetDetail .btn-primary");
    await browser.waitFor(`document.getElementById('fleetDetailMsg').textContent.indexOf('已') >= 0`, "department save result");
    const post = fixture.state.posts.slice(before).find((entry) => /\/dept$/.test(entry.path));
    assert.ok(post, "department save did not use the existing dept endpoint");
    assert.strictEqual(post.path, `/api/clients/${FIXTURE_DEVICE}/dept`);
    assert.deepStrictEqual(post.body, { dept: "Fixture Dept" });
    assert.strictEqual(Object.prototype.hasOwnProperty.call(post.body, "visibleWatermark"), false);
    assert.strictEqual(Object.prototype.hasOwnProperty.call(post.body, "screenshotPolicy"), false);
});

test("FleetCheckboxSelectionDispatchesExactDeviceId", async ({ browser, fixture }) => {
    await openWorkspace(browser, "fleet");
    await browser.waitFor("document.querySelector('#fleetTableBody input[type=checkbox]') !== null", "fleet selection checkbox");
    await browser.click("#fleetTableBody input[type=checkbox]");
    await browser.waitFor("document.getElementById('selCount').textContent.indexOf('1') >= 0", "selection count");
    await browser.evaluate("window.confirm=function(){return true;};document.getElementById('selPolicy').value='pol-isolated-fixture';true");
    const before = fixture.state.posts.length;
    await browser.click("#selAssign");
    await browser.waitFor("document.getElementById('selMsg').textContent.indexOf('已') >= 0", "selection dispatch result");
    const post = fixture.state.posts.slice(before).find((entry) => entry.path === "/api/targeted/dispatch");
    assert.ok(post, "selection apply did not POST the dispatch route");
    assert.deepStrictEqual(post.body, {
        policyId: "pol-isolated-fixture",
        deviceIds: [FIXTURE_DEVICE],
        mode: "assign",
        steal: true
    });
});

test("DualAndBlackWhiteBluePreviewsRenderAndDialogConstrainsAndRestoresFocus", async ({ browser }) => {
    await openWorkspace(browser, "policy");
    await browser.click("#policy-style-tab");
    await browser.waitFor("document.getElementById('previewNote').textContent.length > 0", "dual preview render");
    const ids = ["previewCanvas1", "previewCanvas2", "readabilityBlackCanvas", "readabilityWhiteCanvas", "readabilityBlueCanvas"];
    const signatures = [];
    for (const id of ids) {
        const signature = await browser.evaluate(canvasSignatureExpression(id));
        assert.ok(signature > 0, `${id} did not render pixels`);
        signatures.push(signature);
    }
    assert.strictEqual(new Set(signatures.slice(2)).size, 3, "black/white/blue scenes are not distinct");
    assert.notStrictEqual(signatures[0], signatures[1], "dual monitor backgrounds are not distinct");
    await browser.evaluate(`(function(){var e=document.getElementById('f_opacity');e.value='40';e.dispatchEvent(new Event('input',{bubbles:true}));})()`);
    await browser.waitFor(`(${canvasSignatureExpression("readabilityBlackCanvas")}) !== ${signatures[2]}`, "opacity updates readability preview");
    const beforeLabels = await browser.evaluate("[document.getElementById('previewDeviceLabel1').textContent,document.getElementById('previewDeviceLabel2').textContent]");
    await browser.click("#previewReorder");
    const afterLabels = await browser.evaluate("[document.getElementById('previewDeviceLabel1').textContent,document.getElementById('previewDeviceLabel2').textContent]");
    assert.deepStrictEqual(afterLabels, beforeLabels, "reordering changed device identity");

    await browser.click("#previewZoomOpen");
    await browser.waitFor("document.getElementById('previewZoomMask').style.display !== 'none'", "zoom dialog opens");
    const dialog = await browser.evaluate(`(function(){var m=document.getElementById('previewZoomMask');return {role:m.getAttribute('role'),modal:m.getAttribute('aria-modal'),labelledby:m.getAttribute('aria-labelledby'),focus:document.activeElement.id};})()`);
    assert.deepStrictEqual(dialog, { role: "dialog", modal: "true", labelledby: "previewZoomTitle", focus: "previewZoomClose" });
    await browser.focus("#previewZoomCanvas");
    await browser.key("Tab", "Tab", 9);
    assert.strictEqual(await browser.evaluate("document.activeElement.id"), "previewZoomClose", "Tab escaped the dialog");
    await browser.key("Tab", "Tab", 9, 8);
    assert.strictEqual(await browser.evaluate("document.activeElement.id"), "previewZoomCanvas", "Shift+Tab escaped the dialog");
    await browser.key("Escape", "Escape", 27);
    await browser.waitFor("document.getElementById('previewZoomMask').style.display === 'none'", "ESC closes zoom dialog");
    assert.strictEqual(await browser.evaluate("document.activeElement.id"), "previewZoomOpen", "ESC did not restore opener focus");
    await browser.click("#previewZoomOpen");
    await browser.click("#previewZoomClose");
    assert.strictEqual(await browser.evaluate("document.activeElement.id"), "previewZoomOpen", "close button did not restore opener focus");
});

test("GroupEditorInvalidInputRestoresVisibleValueAndSaveMatches", async ({ browser, fixture }) => {
    await openWorkspace(browser, "fleet");
    const selector = "#groupEditorBody input[data-group-field=\"note\"]";
    await browser.waitFor(`document.querySelector(${JSON.stringify(selector)}) !== null`, "group editor input");
    await browser.focus(selector);
    await browser.evaluate(`(function(){var e=document.querySelector(${JSON.stringify(selector)});e.value='bad|note';e.dispatchEvent(new Event('input',{bubbles:true}));})()`);
    assert.strictEqual(await browser.evaluate(`document.querySelector(${JSON.stringify(selector)}).value`), "fixture", "invalid pipe remained in the visible input");
    assert.ok((await browser.evaluate("document.getElementById('grpMsg').textContent")).includes("不能包含"));

    await browser.evaluate(`(function(){var e=document.querySelector(${JSON.stringify(selector)});e.value='good note';e.dispatchEvent(new Event('input',{bubbles:true}));})()`);
    assert.strictEqual(await browser.evaluate("document.getElementById('grpMsg').textContent"), "");
    const before = fixture.state.posts.length;
    await browser.click("#card-groups .btn-primary");
    await browser.waitFor("document.getElementById('grpMsg').textContent.indexOf('已保存') >= 0", "valid group save");
    const post = fixture.state.posts.slice(before).find((entry) => entry.path === "/api/groups");
    const expected = "Isolated|host|ISO-|#2456e6|good note";
    assert.ok(post, "valid group edit did not POST");
    assert.deepStrictEqual(post.body, { groups: expected });
    assert.strictEqual(await browser.evaluate("document.getElementById('grpText').value"), post.body.groups);
    assert.strictEqual(await browser.evaluate(`document.querySelector(${JSON.stringify(selector)}).value`), "good note");
});

test("ScreenshotDispatchPostDoesNotLeakUnrelatedPolicyEditors", async ({ browser, fixture }) => {
    await openWorkspace(browser, "capture");
    await browser.click("#cap-watermark");
    if (await browser.evaluate("document.getElementById('shotApplyTargeted').checked")) await browser.click("#shotApplyTargeted");
    const before = fixture.state.posts.length;
    await browser.click("#card-shotctrl .action-bar .btn-primary");
    await browser.waitFor("document.getElementById('shotMsg').textContent.indexOf('已全网下发') >= 0", "screenshot dispatch result");
    const post = fixture.state.posts.slice(before).find((entry) => entry.path === "/api/policies");
    assert.ok(post, "screenshot dispatch POST was not recorded");
    assert.deepStrictEqual(post.body, { screenshotPolicy: "watermark", applyScreenshotToTargeted: false });
    for (const key of ["visibleWatermark", "badgeText", "shot_vault", "template", "dept"]) {
        assert.strictEqual(Object.prototype.hasOwnProperty.call(post.body, key), false, `${key} leaked into screenshot POST`);
    }
});

test("NarrowViewportHasNoDocumentHorizontalOverflowOrStickyDependency", async ({ browser }) => {
    await openWorkspace(browser, "overview");
    await browser.cdp.send("Emulation.setDeviceMetricsOverride", { width: 390, height: 844, deviceScaleFactor: 1, mobile: false }, browser.sessionId);
    await delay(100);
    const dimensions = await browser.evaluate(`(function(){var nav=document.getElementById('workspaceNav');var main=document.querySelector('.workspace-main');return {innerWidth:window.innerWidth,scrollWidth:document.documentElement.scrollWidth,bodyWidth:document.body.scrollWidth,navPosition:getComputedStyle(nav).position,mainMargin:parseFloat(getComputedStyle(main).marginLeft),navWidth:nav.getBoundingClientRect().width};})()`);
    assert.strictEqual(dimensions.innerWidth, 390);
    assert.ok(dimensions.scrollWidth <= 390 && dimensions.bodyWidth <= 390, `horizontal overflow: ${JSON.stringify(dimensions)}`);
    assert.notStrictEqual(dimensions.navPosition, "sticky");
    assert.ok(dimensions.mainMargin <= 12, `desktop main margin remains: ${dimensions.mainMargin}`);
    assert.ok(dimensions.navWidth <= 390, `sidebar remains fixed-width: ${dimensions.navWidth}`);
    await browser.cdp.send("Emulation.clearDeviceMetricsOverride", {}, browser.sessionId);
});

test("LoadingEmptyOfflinePartialFailureStatesAreTruthfulAndRetryable", async ({ browser, fixture }) => {
    fixture.state.scenario = "normal";
    await openWorkspace(browser, "overview");
    await retryWorkspace(browser, "数据已更新");

    fixture.state.scenario = "empty";
    await retryWorkspace(browser, "暂无数据");
    assert.strictEqual(await browser.evaluate("document.getElementById('mTotal').textContent"), "0");

    fixture.state.scenario = "partial";
    await retryWorkspace(browser, "部分接口失败");
    assert.strictEqual(await browser.evaluate("document.getElementById('mTotal').textContent"), "1");
    assert.strictEqual(await browser.evaluate("document.getElementById('currentShotChip').textContent"), "—");
    assert.ok(!(await browser.evaluate("document.getElementById('srvText').textContent")).includes("正常"));

    fixture.state.scenario = "offline";
    await retryWorkspace(browser, "离线");
    for (const id of ["mTotal", "mOnline", "mAlert", "mCompliant"]) {
        assert.strictEqual(await browser.evaluate(`document.getElementById('${id}').textContent`), "—", `${id} invented data offline`);
    }
    assert.strictEqual(await browser.evaluate("document.getElementById('currentShotChip').textContent"), "—");
    fixture.state.scenario = "normal";
    await retryWorkspace(browser, "数据已更新");
    assert.strictEqual(await browser.evaluate("document.getElementById('mTotal').textContent"), "1");

    fixture.state.holdSummary = true;
    await retryWorkspace(browser, "正在加载");
    const holdStarted = Date.now();
    while (!fixture.state.heldSummary.length && Date.now() - holdStarted < 8000) await delay(40);
    assert.strictEqual(fixture.state.heldSummary.length, 1, "fixture did not hold the summary request");
    fixture.releaseSummary();
    await browser.waitFor(statusExpression("数据已更新"), "held summary release");
});

test("ManualInvalidHashReplaceStatePreservesLegalBackForward", async ({ browser, fixture }) => {
    await openWorkspace(browser, "policy");
    await browser.waitFor("document.getElementById('policyTableBody').textContent.indexOf('Isolated fixture policy') >= 0", "policy loader settled");
    const beforeInvalid = fixture.state.requests.length;
    await browser.evaluate("location.hash='fleet?deviceId=SECRET';true");
    await browser.waitFor("location.hash === '#overview' && document.getElementById('tab-overview').classList.contains('active')", "manual invalid hash recovery");
    const invalidRequests = fixture.state.requests.slice(beforeInvalid);
    assert.strictEqual(countRequests(invalidRequests, "/api/summary?"), 1, "invalid hash duplicated summary loading");
    assert.strictEqual(countRequests(invalidRequests, "/api/clients?"), 1, "invalid hash duplicated fleet loading");

    const beforeBack = fixture.state.requests.length;
    await browser.evaluate("history.back();true");
    await browser.waitFor("location.hash === '#policy' && document.getElementById('tab-policy').classList.contains('active')", "Back to legal policy entry");
    const backRequests = fixture.state.requests.slice(beforeBack);
    assert.strictEqual(countRequests(backRequests, "/api/policies?"), 1, "Back duplicated the policy loader");
    assert.strictEqual(countRequests(backRequests, "/api/summary?"), 0, "Back incorrectly returned to overview");

    const beforeForward = fixture.state.requests.length;
    await browser.evaluate("history.forward();true");
    await browser.waitFor("location.hash === '#overview' && document.getElementById('tab-overview').classList.contains('active')", "Forward to replaced overview entry");
    const forwardRequests = fixture.state.requests.slice(beforeForward);
    assert.strictEqual(countRequests(forwardRequests, "/api/summary?"), 1, "Forward duplicated summary loading");
    assert.strictEqual(countRequests(forwardRequests, "/api/clients?"), 1, "Forward duplicated fleet loading");
});

test("ZeroUnknownApisLoginRedirectsExternalResourcesAndUncaughtExceptions", async ({ browser, fixture }) => {
    assert.deepStrictEqual(fixture.state.unknown, [], "the console called an unknown isolated API");
    assert.deepStrictEqual(fixture.state.unauthorized, [], "an API request omitted the isolated token");
    assert.deepStrictEqual(browser.evidence.exceptions, [], "Chrome reported uncaught exceptions");
    assert.ok(!browser.evidence.navigations.some((url) => /\/login\.html/.test(url)), "the isolated session redirected to login");
    const external = browser.evidence.requests.filter((url) => /^https?:\/\//i.test(url) && url.indexOf(fixture.origin + "/") !== 0);
    assert.deepStrictEqual(external, [], "Chrome requested an external HTTP(S) resource");
    assert.ok(!/<(?:script|img|link|iframe|audio|video|source)\b[^>]*(?:src|href)\s*=\s*["']https?:\/\//i.test(HTML), "static HTML references an external resource");
});

async function main() {
    let fixture;
    let browser;
    const failures = [];
    let passed = 0;
    try {
        fixture = await startFixtureServer();
        browser = await launchChrome();
        await browser.navigate(fixture.origin + "/__fixture_seed__");
        await browser.evaluate(`localStorage.setItem('netguard_admin', JSON.stringify({token:${JSON.stringify(TOKEN)},user:'fixture-admin'}));true`);
        await browser.navigate(fixture.origin + "/index.html#overview");
        await browser.waitFor("document.getElementById('bootGate').style.display === 'none'", "authenticated console boot");
        await browser.waitFor("document.getElementById('mTotal').textContent === '1'", "initial isolated fleet data");
        await browser.waitFor("document.getElementById('adminList').textContent.indexOf('fixture-admin') >= 0", "deferred initial loaders");
        const context = { browser, fixture };
        for (const entry of TESTS) {
            try {
                fixture.state.scenario = "normal";
                fixture.state.holdSummary = false;
                fixture.releaseSummary();
                await entry.run(context);
                passed++;
                console.log(`PASS ${entry.name}`);
            } catch (error) {
                failures.push({ name: entry.name, error });
                console.log(`FAIL ${entry.name}: ${error.message}`);
            }
        }
    } catch (error) {
        console.error(`BROWSER_ENVIRONMENT_ERROR ${error.stack || error.message}`);
        if (browser) console.error(browser.diagnostics());
        process.exitCode = 1;
        return;
    } finally {
        if (browser) await browser.close();
        if (fixture) await fixture.close();
    }
    const externalCount = browser.evidence.requests.filter((url) => /^https?:\/\//i.test(url) && url.indexOf(fixture.origin + "/") !== 0).length;
    console.log(`BROWSER_TESTS=${passed} FAILURES=${failures.length} UNCAUGHT=${browser.evidence.exceptions.length} EXTERNAL=${externalCount} UNKNOWN_API=${fixture.state.unknown.length}`);
    console.log(`BROWSER_ORIGIN=${fixture.origin} REAL_HTML=console/index.html ISOLATED_TOKEN=true DEFAULT_CREDENTIALS=false`);
    if (failures.length) process.exitCode = 1;
}

main().catch((error) => {
    console.error(`BROWSER_ENVIRONMENT_ERROR ${error.stack || error.message}`);
    process.exitCode = 1;
});
