"use strict";

var fs = require("fs");
var path = require("path");
var vm = require("vm");
var assert = require("assert");

var ROOT = path.resolve(__dirname, "..");
var HTML = fs.readFileSync(path.join(ROOT, "console", "index.html"), "utf8");
var SCRIPT_MATCH = /<script>([\s\S]*?)<\/script>/.exec(HTML);
if (!SCRIPT_MATCH) throw new Error("console inline script was not found");
var MARKUP = HTML.replace(/<script\b[^>]*>[\s\S]*?<\/script>/gi, "");

function clone(value) {
    return JSON.parse(JSON.stringify(value));
}

function attribute(source, name) {
    var match = new RegExp("\\b" + name + "\\s*=\\s*\"([^\"]*)\"").exec(source);
    return match ? match[1] : "";
}

function canvasContext() {
    var ctx = {
        operations: [],
        measureText: function (text) { return { width: String(text).length * 8 }; },
        createLinearGradient: function () { return { addColorStop: function () {} }; }
    };
    var methods = ["save", "restore", "translate", "rotate", "beginPath", "moveTo", "lineTo",
        "quadraticCurveTo", "closePath", "fill", "stroke", "fillRect", "fillText", "strokeText",
        "rect", "clip", "clearRect"];
    for (var i = 0; i < methods.length; i++) {
        ctx[methods[i]] = (function (name) {
            return function () {
                this.operations.push({ op: name, args: Array.prototype.slice.call(arguments) });
            };
        })(methods[i]);
    }
    var properties = ["fillStyle", "strokeStyle", "font", "globalAlpha", "lineWidth", "textAlign", "textBaseline"];
    for (var j = 0; j < properties.length; j++) {
        (function (name) {
            var value;
            Object.defineProperty(ctx, name, {
                configurable: true,
                enumerable: true,
                get: function () { return value; },
                set: function (next) {
                    value = next;
                    this.operations.push({ op: "set", property: name, value: next });
                }
            });
        })(properties[j]);
    }
    return ctx;
}

function element(tagName, source) {
    var el = {
        tagName: String(tagName || "div").toUpperCase(),
        nodeType: 1,
        id: attribute(source || "", "id"),
        value: attribute(source || "", "value"),
        className: attribute(source || "", "class"),
        innerHTML: "",
        disabled: /\sdisabled(?:\s|>|\/)/.test(source || ""),
        checked: /\schecked(?:\s|>|\/)/.test(source || ""),
        hidden: /\shidden(?:\s|>|\/)/.test(source || ""),
        style: {},
        _listeners: {},
        options: [],
        children: [],
        childNodes: [],
        attributes: {},
        offsetWidth: 100,
        offsetHeight: 20,
        clientWidth: parseInt(attribute(source || "", "width"), 10) || 0,
        clientHeight: parseInt(attribute(source || "", "height"), 10) || 0,
        width: parseInt(attribute(source || "", "width"), 10) || 0,
        height: parseInt(attribute(source || "", "height"), 10) || 0
    };
    var attrPattern = /([A-Za-z_:][-A-Za-z0-9_:.]*)\s*=\s*"([^"]*)"/g;
    var attr;
    while ((attr = attrPattern.exec(source || ""))) el.attributes[attr[1]] = attr[2];
    var inlineStyles = String(el.attributes.style || "").split(";");
    for (var styleIndex = 0; styleIndex < inlineStyles.length; styleIndex++) {
        var declaration = inlineStyles[styleIndex].split(":");
        if (declaration.length >= 2) {
            var property = declaration.shift().replace(/^\s+|\s+$/g, "");
            el.style[property] = declaration.join(":").replace(/^\s+|\s+$/g, "");
        }
    }
    el.getAttribute = function (name) {
        return Object.prototype.hasOwnProperty.call(this.attributes, name) ? this.attributes[name] : null;
    };
    el.setAttribute = function (name, value) { this.attributes[name] = String(value); };
    el.removeAttribute = function (name) { delete this.attributes[name]; };
    el.appendChild = function (child) {
        var previous = this.childNodes.length ? this.childNodes[this.childNodes.length - 1] : null;
        if (previous) previous.nextSibling = child;
        child.previousSibling = previous;
        child.nextSibling = null;
        this.children.push(child);
        this.childNodes.push(child);
        child.parentNode = this;
        return child;
    };
    el.removeChild = function (child) {
        for (var i = this.childNodes.length - 1; i >= 0; i--) {
            if (this.childNodes[i] === child) this.childNodes.splice(i, 1);
        }
        for (var j = this.children.length - 1; j >= 0; j--) {
            if (this.children[j] === child) this.children.splice(j, 1);
        }
        child.parentNode = null;
    };
    el.focusCalls = [];
    el.focus = function () {
        this.focusCalls.push(Array.prototype.slice.call(arguments));
        if (this.ownerDocument) this.ownerDocument.activeElement = this;
    };
    el.addEventListener = function (name, callback) {
        if (!this._listeners[name]) this._listeners[name] = [];
        this._listeners[name].push(callback);
    };
    el.removeEventListener = function (name, callback) {
        var callbacks = this._listeners[name] || [];
        for (var i = callbacks.length - 1; i >= 0; i--) if (callbacks[i] === callback) callbacks.splice(i, 1);
    };
    el.dispatchEvent = function (event) {
        event = event || {};
        event.target = event.target || this;
        event.currentTarget = this;
        event.defaultPrevented = false;
        if (!event.preventDefault) event.preventDefault = function () { this.defaultPrevented = true; };
        if (!event.stopPropagation) event.stopPropagation = function () {};
        var callback = this["on" + event.type];
        if (typeof callback === "function") callback.call(this, event);
        var callbacks = (this._listeners[event.type] || []).slice();
        for (var i = 0; i < callbacks.length; i++) callbacks[i].call(this, event);
        return !event.defaultPrevented;
    };
    el.getElementsByTagName = function (tagName) {
        var wanted = String(tagName).toLowerCase();
        var found = [];
        function visit(node) {
            for (var i = 0; i < node.children.length; i++) {
                var child = node.children[i];
                if (wanted === "*" || child.tagName.toLowerCase() === wanted) found.push(child);
                visit(child);
            }
        }
        visit(this);
        return found;
    };
    el.select = function () {};
    el.scrollIntoViewCalls = [];
    el.scrollIntoView = function () {
        this.scrollIntoViewCalls.push(Array.prototype.slice.call(arguments));
    };
    if (el.tagName === "CANVAS") {
        var sharedContext = canvasContext();
        el.getContext = function () { return sharedContext; };
    }
    return el;
}

function parseElements() {
    var elements = {};
    var tags = {};
    var pattern = /<([A-Za-z][A-Za-z0-9]*)\b[^>]*>/g;
    var match;
    while ((match = pattern.exec(MARKUP))) {
        var tag = match[1];
        var source = match[0];
        var el = element(tag, source);
        var tagName = tag.toLowerCase();
        if (!tags[tagName]) tags[tagName] = [];
        tags[tagName].push(el);
        if (tagName === "button" && (" " + el.className + " ").indexOf(" tab-btn ") >= 0) {
            var buttonClose = MARKUP.toLowerCase().indexOf("</button>", pattern.lastIndex);
            var buttonBody = buttonClose >= 0 ? MARKUP.substring(pattern.lastIndex, buttonClose) : "";
            el.innerHTML = buttonBody.replace(/<[^>]*>/g, "").replace(/^\s+|\s+$/g, "");
        }
        if (tagName === "select" || tagName === "datalist") {
            var close = MARKUP.toLowerCase().indexOf("</" + tagName + ">", pattern.lastIndex);
            var body = close >= 0 ? MARKUP.substring(pattern.lastIndex, close) : "";
            var optionPattern = /<option\b([^>]*)>([\s\S]*?)<\/option>/gi;
            var optionMatch;
            var selected = null;
            while ((optionMatch = optionPattern.exec(body))) {
                var optionSource = optionMatch[1];
                var option = {
                    value: attribute(optionSource, "value") || optionMatch[2].replace(/<[^>]*>/g, ""),
                    text: optionMatch[2].replace(/<[^>]*>/g, "")
                };
                el.options.push(option);
                if (/\bselected\b/.test(optionSource) && selected === null) selected = option.value;
            }
            if (tagName === "select" && el.options.length) {
                el.value = selected !== null ? selected : el.options[0].value;
            }
        }
        if (el.id) elements[el.id] = el;
    }
    if (elements.f_template) elements.f_template.value = "{username} | {empId} | {dept} | {ip} | {time}";
    return { elements: elements, tags: tags };
}

function groupFixture(raw) {
    var groups = [];
    var lines = String(raw || "").replace(/\r\n/g, "\n").split("\n");
    for (var i = 0; i < lines.length; i++) {
        var line = lines[i].replace(/^\s+|\s+$/g, "");
        if (!line || line.charAt(0) === "#") continue;
        var parts = line.split("|");
        if (parts.length < 3) continue;
        var name = parts[0].replace(/^\s+|\s+$/g, "");
        var type = parts[1].replace(/^\s+|\s+$/g, "").toLowerCase();
        var pattern = parts[2].replace(/^\s+|\s+$/g, "");
        if (!name || !pattern) continue;
        if (type !== "ip" && type !== "host") type = "ip";
        groups.push({
            name: name,
            type: type,
            pattern: pattern,
            color: parts.length > 3 ? parts[3].replace(/^\s+|\s+$/g, "") : "",
            note: parts.length > 4 ? parts[4].replace(/^\s+|\s+$/g, "") : "",
            total: 0,
            online: 0,
            lag: 0
        });
    }
    return groups;
}

function fakeServer() {
    return {
        savedPolicies: [],
        targeted: [],
        history: [],
        auditEvents: [],
        auditStats: {},
        shotItems: [],
        shotStats: { count: 0, totalBytes: 0 },
        evidence: [],
        shotFetchAccepted: true,
        dispatchResponse: null,
        flat: flatFixture(),
        effective: null,
        clients: [],
        groupsRaw: "",
        stats: { totalManaged: 7, onlineGuarded: 5, alerts: 2, policyCompliant: 4 },
        ungrouped: { total: 0, online: 0, lag: 0 },
        offline: false,
        failPaths: {},
        requests: [],
        upsert: function (policy) {
            var stored = clone(policy);
            for (var i = 0; i < this.savedPolicies.length; i++) {
                if (this.savedPolicies[i].id === stored.id) {
                    this.savedPolicies[i] = stored;
                    return;
                }
            }
            this.savedPolicies.push(stored);
        },
        respond: function (method, requestPath, body) {
            var parsedBody = body ? JSON.parse(body) : null;
            this.requests.push({ method: method, path: requestPath, body: parsedBody });
            if (method === "GET" && requestPath.indexOf("/api/audit/events?") === 0) {
                return { success: true, data: clone(this.auditEvents), stats: clone(this.auditStats) };
            }
            if (method === "GET" && requestPath.indexOf("/api/shots/evidence?") === 0) {
                return { success: true, data: clone(this.evidence), stats: { count: this.evidence.length } };
            }
            if (method === "GET" && requestPath.indexOf("/api/shots/fetch?") === 0) {
                return { success: this.shotFetchAccepted === true };
            }
            if (method === "GET" && requestPath.indexOf("/api/shots?") === 0) {
                return { success: true, data: clone(this.shotItems), stats: clone(this.shotStats) };
            }
            if (method === "POST" && requestPath.indexOf("/api/policies") === 0) {
                if (parsedBody && !parsedBody.targetScope) this.upsert(parsedBody);
                return { success: true };
            }
            if (method === "GET" && requestPath.indexOf("/api/policies?") === 0) {
                return { data: clone(this.savedPolicies) };
            }
            if (method === "GET" && requestPath.indexOf("/api/policy/get?") === 0) return clone(this.flat);
            if (method === "GET" && requestPath.indexOf("/api/effective?") === 0) return clone(this.effective);
            if (method === "GET" && requestPath.indexOf("/api/summary?") === 0) {
                return { policyRev: 1, policyHash: "hash", policyUpdatedAt: "now", screenshotPolicy: "watermark" };
            }
            if (method === "GET" && requestPath.indexOf("/api/version?") === 0) return { build: "test" };
            if (method === "GET" && requestPath.indexOf("/api/targeted") === 0) return { data: clone(this.targeted) };
            if (method === "POST" && requestPath === "/api/targeted/dispatch") {
                return this.dispatchResponse ? clone(this.dispatchResponse) : {
                    success: true,
                    policyId: parsedBody && parsedBody.policyId || "",
                    count: parsedBody && parsedBody.deviceIds ? parsedBody.deviceIds.length : 0,
                    scopeCount: parsedBody && parsedBody.deviceIds ? parsedBody.deviceIds.length : 0,
                    rev: 2,
                    stolen: []
                };
            }
            if (method === "GET" && requestPath.indexOf("/api/fleet") === 0) return { data: [], stats: {} };
            if (method === "GET" && requestPath.indexOf("/api/clients?") === 0) {
                return { data: clone(this.clients), metrics: clone(this.stats) };
            }
            if (method === "POST" && requestPath.indexOf("/api/clients/") === 0 && /\/dept$/.test(requestPath)) {
                var encodedId = requestPath.substring("/api/clients/".length, requestPath.length - "/dept".length);
                var deviceId = decodeURIComponent(encodedId);
                var found = false;
                for (var clientIndex = 0; clientIndex < this.clients.length; clientIndex++) {
                    if (this.clients[clientIndex].deviceId === deviceId) {
                        this.clients[clientIndex].department = parsedBody.dept;
                        found = true;
                        break;
                    }
                }
                return { success: found };
            }
            if (method === "GET" && requestPath.indexOf("/api/groups?") === 0) {
                return { data: groupFixture(this.groupsRaw), raw: this.groupsRaw, ungrouped: clone(this.ungrouped) };
            }
            if (method === "POST" && requestPath === "/api/groups") {
                this.groupsRaw = parsedBody.groups;
                return { success: true };
            }
            if (method === "GET" && requestPath.indexOf("/api/admin/list") === 0) return { users: ["admin"] };
            if (method === "GET" && requestPath.indexOf("/api/policy/history?") === 0) return { data: clone(this.history) };
            if (method === "GET" && requestPath.indexOf("/api/watch/status") === 0) {
                return {
                    success: true,
                    effective: { policyId: "pol-default-01", effectiveRev: 41, effectiveHash: "sha256:4f1d" },
                    watch: { v1Open: true, heartbeatV1Enabled: true, heartbeatV1IntervalMs: 60000, heartbeatV1DeviceCount: 3, pendingDevices: 2, pendingOldestAgeMs: 900, schedulerLagLastMs: 12, schedulerLagMaxMs: 80 },
                    publish: { generation: 41, observerFaults: 0 },
                    replay: { admissionUsable: true },
                    heartbeat: { reportsAccepted: 900, appliedUpdates: 500, reportsFenced: 30 },
                    fleet: { v1ReportedDevices: 12, watchBundles: 11, identityPendingDevices: 1, notConvergedDevices: 4 },
                    approvals: { issued: 6, consumed: 5, activeCount: 1, refusals: 2, capRejections: 0, mutationReleases: 0 },
                    resources: { threads: 33 }
                };
            }
            return { success: true, data: [], stats: {} };
        },
        lastPolicyPost: function () {
            for (var i = this.requests.length - 1; i >= 0; i--) {
                if (this.requests[i].method === "POST" && this.requests[i].path.indexOf("/api/policies") === 0) {
                    return this.requests[i].body;
                }
            }
            return null;
        },
        lastDispatchPost: function () {
            for (var i = this.requests.length - 1; i >= 0; i--) {
                if (this.requests[i].method === "POST" && this.requests[i].path === "/api/targeted/dispatch") {
                    return this.requests[i].body;
                }
            }
            return null;
        }
    };
}

function createConsole(options) {
    options = options || {};
    var parsed = parseElements();
    var elements = parsed.elements;
    if (options.bootGateStyleFailure && elements.bootGate) {
        Object.defineProperty(elements.bootGate.style, "display", {
            configurable: true,
            get: function () { return "table"; },
            set: function () { throw new Error("injected bootGate style failure " + options.bootGateStyleFailure); }
        });
    }
    var server = fakeServer();
    var documentListeners = {};
    function addDocumentListener(name, callback) {
        if (!documentListeners[name]) documentListeners[name] = [];
        documentListeners[name].push(callback);
    }
    function removeDocumentListener(name, callback) {
        var callbacks = documentListeners[name] || [];
        for (var i = callbacks.length - 1; i >= 0; i--) if (callbacks[i] === callback) callbacks.splice(i, 1);
    }
    function emitDocument(name, event) {
        var callbacks = (documentListeners[name] || []).slice();
        event = event || { type: name };
        event.type = name;
        event.defaultPrevented = false;
        if (!event.preventDefault) event.preventDefault = function () { this.defaultPrevented = true; };
        for (var i = 0; i < callbacks.length; i++) callbacks[i](event);
        return event;
    }
    var document = {
        hidden: false,
        activeElement: null,
        documentElement: options.modernEditor ? { contentEditable: "" } : {},
        body: element("body", ""),
        getElementById: function (id) {
            if (options.bootGateLookupFailure && id === "bootGate") {
                throw new Error("injected bootGate lookup failure " + options.bootGateLookupFailure);
            }
            return elements[id] || null;
        },
        getElementsByTagName: function (tagName) {
            if (options.initFailure && String(tagName).toLowerCase() === "label") {
                throw new Error("injected initialization failure " + options.initFailure);
            }
            return parsed.tags[String(tagName).toLowerCase()] || [];
        },
        createElement: function (tag) { var created = element(tag, ""); created.ownerDocument = document; return created; },
        createTextNode: function (text) {
            return { nodeType: 3, nodeValue: String(text), parentNode: null, previousSibling: null, nextSibling: null };
        },
        addEventListener: addDocumentListener,
        removeEventListener: removeDocumentListener,
        attachEvent: function (name, callback) { addDocumentListener(name.replace(/^on/, ""), callback); },
        detachEvent: function (name, callback) { removeDocumentListener(name.replace(/^on/, ""), callback); },
        execCommand: function () { return false; }
    };
    document.body.ownerDocument = document;
    for (var elementId in elements) {
        if (Object.prototype.hasOwnProperty.call(elements, elementId)) elements[elementId].ownerDocument = document;
    }
    var storage = {};
    if (options.authenticated) {
        storage.netguard_admin = JSON.stringify({ token: "workspace-test-token", user: "admin" });
    }
    var localStorage = {
        getItem: function (key) { return Object.prototype.hasOwnProperty.call(storage, key) ? storage[key] : null; },
        setItem: function (key, value) { storage[key] = String(value); },
        removeItem: function (key) { delete storage[key]; }
    };
    var timerId = 0;
    var timeouts = [];
    var intervals = [];
    var listeners = {};
    function addListener(name, callback) {
        if (!listeners[name]) listeners[name] = [];
        listeners[name].push(callback);
    }
    function emit(name) {
        var callbacks = listeners[name] || [];
        for (var i = 0; i < callbacks.length; i++) callbacks[i]({ type: name });
    }
    function flushTimeouts() {
        var pending = timeouts.slice();
        timeouts.length = 0;
        for (var i = 0; i < pending.length; i++) pending[i].callback();
        return pending;
    }
    var deferredRequests = [];
    function deliverRequest(xhr, body, status) {
        var response = server.respond(xhr.method, xhr.requestPath, body);
        xhr.status = status === undefined ? 200 : status;
        if (status === undefined && server.offline) xhr.status = 0;
        if (status === undefined) {
            for (var failedPath in server.failPaths) {
                if (Object.prototype.hasOwnProperty.call(server.failPaths, failedPath) &&
                    server.failPaths[failedPath] && xhr.requestPath.indexOf(failedPath) === 0) {
                    xhr.status = server.failPaths[failedPath] === true ? 503 : server.failPaths[failedPath];
                }
            }
        }
        xhr.responseText = JSON.stringify(response);
        xhr.readyState = 4;
        if (xhr.onreadystatechange) xhr.onreadystatechange();
    }
    function flushNextXHR() {
        if (!deferredRequests.length) return false;
        var pending = deferredRequests.shift();
        deliverRequest(pending.xhr, pending.body);
        return true;
    }
    function flushXHRAt(index, status) {
        if (index < 0 || index >= deferredRequests.length) return false;
        var pending = deferredRequests.splice(index, 1)[0];
        deliverRequest(pending.xhr, pending.body, status);
        return true;
    }
    function pendingXHRCount() { return deferredRequests.length; }
    function pendingXHRPaths() {
        var paths = [];
        for (var i = 0; i < deferredRequests.length; i++) paths.push(deferredRequests[i].xhr.requestPath);
        return paths;
    }
    var redirects = [];
    var consoleMessages = [];
    function recordConsole(level, args) {
        consoleMessages.push({ level: level, message: Array.prototype.slice.call(args).join(" ") });
    }
    var context = {
        document: document,
        navigator: {},
        location: {
            replace: function (url) {
                redirects.push(String(url));
                if (options.redirectFailure) throw new Error("injected login redirect failure " + options.redirectFailure);
            },
            hash: ""
        },
        localStorage: localStorage,
        console: {
            log: function () { recordConsole("log", arguments); },
            error: function () { recordConsole("error", arguments); },
            warn: function () { recordConsole("warn", arguments); }
        },
        setTimeout: function (callback, delay) {
            if (options.setTimeoutFailure && timerId > 0) {
                throw new Error("injected fallback timer creation failure " + options.setTimeoutFailure);
            }
            timerId++;
            timeouts.push({ id: timerId, callback: callback, delay: delay });
            return timerId;
        },
        clearTimeout: function (id) {
            for (var i = timeouts.length - 1; i >= 0; i--) if (timeouts[i].id === id) timeouts.splice(i, 1);
        },
        setInterval: function (callback, delay) {
            timerId++;
            intervals.push({ id: timerId, callback: callback, delay: delay });
            return timerId;
        },
        clearInterval: function (id) {
            for (var i = intervals.length - 1; i >= 0; i--) if (intervals[i].id === id) intervals.splice(i, 1);
        },
        addEventListener: function (name, callback) { addListener(name, callback); },
        attachEvent: function (name, callback) { addListener(name, callback); },
        confirm: function () { return true; },
        alert: function () {},
        prompt: function () { return ""; },
        open: function () {}
    };
    if (options.legacyEvents) context.addEventListener = null;
    context.window = context;
    context.window.localStorage = localStorage;
    context.XMLHttpRequest = function () {
        this.open = function (method, requestPath) {
            this.method = method;
            this.requestPath = requestPath;
            this.readyState = 1;
        };
        this.setRequestHeader = function () {};
        this.send = function (body) {
            if (options.deferredXHR) {
                deferredRequests.push({ xhr: this, body: body });
                return;
            }
            deliverRequest(this, body);
        };
    };
    vm.createContext(context);
    var exportSource = "\nwindow.__consoleTest = {" +
        "buildPolicyObject: typeof buildPolicyObject === 'function' ? buildPolicyObject : null," +
        "buildSmartWatermarkFields: typeof buildSmartWatermarkFields === 'function' ? buildSmartWatermarkFields : null," +
        "buildBadgeFields: typeof buildBadgeFields === 'function' ? buildBadgeFields : null," +
        "loadPolicies: typeof loadPolicies === 'function' ? loadPolicies : null," +
        "loadTargeted: typeof loadTargeted === 'function' ? loadTargeted : null," +
        "fillFormFromFlat: typeof fillFormFromFlat === 'function' ? fillFormFromFlat : null," +
        "applySmartWatermarkFlat: typeof applySmartWatermarkFlat === 'function' ? applySmartWatermarkFlat : null," +
        "normalizeOutlineColorInput: typeof normalizeOutlineColorInput === 'function' ? normalizeOutlineColorInput : null," +
        "normalizeSmartWatermarkControls: typeof normalizeSmartWatermarkControls === 'function' ? normalizeSmartWatermarkControls : null," +
        "setOutlineControlsEnabled: typeof setOutlineControlsEnabled === 'function' ? setOutlineControlsEnabled : null," +
        "buildDualMonitorPreviewModel: typeof buildDualMonitorPreviewModel === 'function' ? buildDualMonitorPreviewModel : null," +
        "buildDualPreviewEffectiveFlat: typeof buildDualPreviewEffectiveFlat === 'function' ? buildDualPreviewEffectiveFlat : null," +
        "reorderDualMonitorPreview: typeof reorderDualMonitorPreview === 'function' ? reorderDualMonitorPreview : null," +
        "mixPreviewInk: typeof mixPreviewInk === 'function' ? mixPreviewInk : null," +
        "buildReadabilityPreviewModel: typeof buildReadabilityPreviewModel === 'function' ? buildReadabilityPreviewModel : null," +
        "renderReadabilityPreview: typeof renderReadabilityPreview === 'function' ? renderReadabilityPreview : null," +
        "instrumentReadabilityPreview: function() {" +
        " var counts={effectiveFlat:0,expand:0,layout:0,receivedFlat:null,dualFlat:null};" +
        " var originalEffective=buildDualPreviewEffectiveFlat,originalExpand=expandTemplate;" +
        " var originalLayout=buildWatermarkLayout,originalDual=renderDualMonitorPreview,originalReadability=renderReadabilityPreview;" +
        " buildDualPreviewEffectiveFlat=function(){counts.effectiveFlat++;return originalEffective.apply(null,arguments);};" +
        " expandTemplate=function(){counts.expand++;return originalExpand.apply(null,arguments);};" +
        " buildWatermarkLayout=function(){counts.layout++;return originalLayout.apply(null,arguments);};" +
        " renderDualMonitorPreview=function(model){counts.dualFlat=model&&model.effectiveFlat;return originalDual.apply(null,arguments);};" +
        " renderReadabilityPreview=function(flat){counts.receivedFlat=flat||null;return originalReadability.apply(null,arguments);};" +
        " return counts;" +
        "}," +
        "renderDualMonitorPreview: typeof renderDualMonitorPreview === 'function' ? renderDualMonitorPreview : null," +
        "refreshWatchStatus: typeof refreshWatchStatus === 'function' ? refreshWatchStatus : null," +
        "WORKSPACE_NAV: typeof WORKSPACE_NAV !== 'undefined' ? WORKSPACE_NAV : null," +
        "workspaceForTab: typeof workspaceForTab === 'function' ? workspaceForTab : null," +
        "restoreTabFromHash: typeof restoreTabFromHash === 'function' ? restoreTabFromHash : null," +
        "switchPolicyView: typeof switchPolicyView === 'function' ? switchPolicyView : null," +
        "openFleetDetail: typeof openFleetDetail === 'function' ? openFleetDetail : null," +
        "saveDept: typeof saveDept === 'function' ? saveDept : null," +
        "syncGroupEditorFromRaw: typeof syncGroupEditorFromRaw === 'function' ? syncGroupEditorFromRaw : null," +
        "serializeGroupEditor: typeof serializeGroupEditor === 'function' ? serializeGroupEditor : null," +
        "tick: typeof tick === 'function' ? tick : null," +
        "auditViewState: typeof auditViewState !== 'undefined' ? auditViewState : null," +
        "auditState: typeof auditState !== 'undefined' ? auditState : null," +
        "switchAuditView: typeof switchAuditView === 'function' ? switchAuditView : null," +
        "auditTick: typeof auditTick === 'function' ? auditTick : null," +
        "clientErrTick: typeof clientErrTick === 'function' ? clientErrTick : null," +
        "logTick: typeof logTick === 'function' ? logTick : null," +
        "logOnShow: typeof logOnShow === 'function' ? logOnShow : null," +
        "logsTabActive: typeof logsTabActive === 'function' ? logsTabActive : null" +
        "};\n";
    var script = SCRIPT_MATCH[1];
    var end = script.lastIndexOf("})();");
    if (end < 0) throw new Error("console IIFE terminator was not found");
    script = script.substring(0, end) + exportSource + script.substring(end);
    vm.runInContext(script, context, { filename: "console/index.html" });
    for (var handlerId in elements) {
        if (!Object.prototype.hasOwnProperty.call(elements, handlerId)) continue;
        var handlerSource = elements[handlerId].getAttribute("onkeydown");
        if (handlerSource) {
            elements[handlerId].onkeydown = vm.runInContext("(function(event){" + handlerSource + "})", context);
        }
    }
    return {
        context: context,
        api: context.__consoleTest,
        elements: elements,
        server: server,
        listeners: listeners,
        emit: emit,
        emitDocument: emitDocument,
        intervals: intervals,
        timeouts: timeouts,
        redirects: redirects,
        consoleMessages: consoleMessages,
        flushTimeouts: flushTimeouts,
        flushNextXHR: flushNextXHR,
        flushXHRAt: flushXHRAt,
        pendingXHRCount: pendingXHRCount,
        pendingXHRPaths: pendingXHRPaths
    };
}

function flatFixture(overrides) {
    var flat = {
        dept: "QA",
        template: "{username} | {empId}",
        timeFormat: "yyyy-MM-dd HH:mm",
        lineSpacing: 1.45,
        opacity: 128,
        fontSize: 23,
        fontFamily: "Global Font",
        isBold: false,
        wmOutline: false,
        watermarkRefreshMs: 1000,
        wmOutlineWidth: 0,
        wmOutlineColorRgb: "",
        wmOutlineAlpha: 0,
        colorRgb: "120,130,145",
        angle: -22,
        spacingX: 380,
        spacingY: 240,
        tileOffsetX: -100,
        tileOffsetY: 40,
        adaptiveStrength: 80,
        adaptiveColor: true,
        watermarkEnabled: true,
        badgeEnabled: true,
        badgeHoverAction: "hide",
        badgePerMonitor: true,
        badgeText: "badge fixture",
        badgeFontSize: 19,
        badgeColorRgb: "1,2,3",
        badgeTextAlpha: 200,
        badgeBgColorRgb: "4,5,6",
        badgeBgAlpha: 70,
        badgePosX: 900,
        badgePosY: 20,
        screenshotPolicy: "watermark",
        shot_vault: "on",
        shot_vault_max_mb: 512,
        shot_vault_days: 90,
        forensic_fetch: "on",
        shot_auto_sync: "off"
    };
    if (overrides) for (var key in overrides) {
        if (Object.prototype.hasOwnProperty.call(overrides, key)) flat[key] = overrides[key];
    }
    return flat;
}

function rawPolicyFixture(overrides) {
    var visible = {
        enabled: true,
        wmOutline: true,
        watermarkRefreshMs: 60000,
        wmOutlineWidth: 8,
        wmOutlineColorRgb: "1,2,3",
        wmOutlineAlpha: 255,
        contentPattern: "{username} | {empId}",
        timeFormat: "yyyy-MM-dd HH:mm",
        lineSpacing: 1.45,
        opacity: 0.5,
        fontSize: 23,
        rotation: -22,
        colorRgb: "120,130,145",
        fontFamily: "自定义 Contoso Font",
        fontWeight: "normal",
        spacingX: 380,
        spacingY: 240,
        tileOffsetX: -100,
        tileOffsetY: 40,
        adaptiveStrength: 80
    };
    if (overrides) for (var key in overrides) {
        if (Object.prototype.hasOwnProperty.call(overrides, key)) visible[key] = overrides[key];
    }
    return {
        id: "pol-task8-fixture",
        name: "Task 8 fixture",
        dept: "QA",
        enabled: true,
        visibleWatermark: visible,
        watermarkEnabled: true,
        adaptiveColor: true,
        screenshotPolicy: "watermark",
        badgeEnabled: true,
        badgeHoverAction: "hide",
        badgePerMonitor: true,
        badgeText: "badge fixture",
        badgeFontSize: 19,
        badgeColorRgb: "1,2,3",
        badgeTextAlpha: 200,
        badgeBgColorRgb: "4,5,6",
        badgeBgAlpha: 70,
        badgePosX: 900,
        badgePosY: 20,
        shot_vault: "on",
        shot_vault_max_mb: 512,
        shot_vault_days: 90,
        forensic_fetch: "on",
        shot_auto_sync: "off"
    };
}

function requireFunction(value, name) {
    assert.strictEqual(typeof value, "function", name + " is not implemented");
}

function requireSmartControls(c) {
    var ids = ["f_fontFamily", "fontFamilySuggestions", "f_watermarkRefreshMs", "f_wmOutlineWidth",
        "f_wmOutlineColorRgb", "f_wmOutlineColorPicker", "f_wmOutlineAlpha", "f_outlineDependents"];
    for (var i = 0; i < ids.length; i++) assert.ok(c.elements[ids[i]], "missing control #" + ids[i]);
    assert.strictEqual(c.elements.f_fontFamily.tagName, "INPUT", "font family must be editable");
    assert.strictEqual(c.elements.f_fontFamily.getAttribute("list"), "fontFamilySuggestions");
    assert.strictEqual(c.elements.fontFamilySuggestions.tagName, "DATALIST");
    assert.strictEqual(c.elements.f_watermarkRefreshMs.getAttribute("min"), "1000");
    assert.strictEqual(c.elements.f_watermarkRefreshMs.getAttribute("max"), "60000");
    assert.strictEqual(c.elements.f_watermarkRefreshMs.value, "1000");
    assert.strictEqual(c.elements.f_wmOutlineWidth.getAttribute("min"), "0");
    assert.strictEqual(c.elements.f_wmOutlineWidth.getAttribute("max"), "8");
    assert.strictEqual(c.elements.f_wmOutlineWidth.value, "0");
    assert.strictEqual(c.elements.f_wmOutlineAlpha.getAttribute("min"), "0");
    assert.strictEqual(c.elements.f_wmOutlineAlpha.getAttribute("max"), "255");
    assert.strictEqual(c.elements.f_wmOutlineAlpha.value, "0");
    assert.strictEqual(c.elements.f_outline.value, "0");
    assert.strictEqual(c.elements.f_outlineDependents.getAttribute("aria-disabled"), "true", "default off state is not marked disabled");
    assert.ok(c.elements.f_outlineDependents.className.indexOf("outline-disabled") >= 0, "default off state lacks disabled class");
    var defaultDisabled = ["f_wmOutlineWidth", "f_wmOutlineColorRgb", "f_wmOutlineColorPicker", "f_wmOutlineAlpha"];
    for (var i = 0; i < defaultDisabled.length; i++) {
        assert.strictEqual(c.elements[defaultDisabled[i]].disabled, true, defaultDisabled[i] + " starts enabled while outline is off");
    }
}

function assertSmartFields(fields, refresh, outline, width, color, alpha, font) {
    assert.strictEqual(fields.watermarkRefreshMs, refresh, "watermarkRefreshMs");
    assert.strictEqual(fields.wmOutline, outline, "wmOutline");
    assert.strictEqual(fields.wmOutlineWidth, width, "wmOutlineWidth");
    assert.strictEqual(fields.wmOutlineColorRgb, color, "wmOutlineColorRgb");
    assert.strictEqual(fields.wmOutlineAlpha, alpha, "wmOutlineAlpha");
    assert.strictEqual(fields.fontFamily, font, "fontFamily");
}

function assertNoForbiddenAliases(policy) {
    assert.ok(!Object.prototype.hasOwnProperty.call(policy, "adaptivePerMonitor"), "top-level adaptivePerMonitor emitted");
    assert.ok(!Object.prototype.hasOwnProperty.call(policy, "fontColor"), "top-level fontColor emitted");
    assert.ok(!Object.prototype.hasOwnProperty.call(policy.visibleWatermark, "adaptivePerMonitor"), "nested adaptivePerMonitor emitted");
    assert.ok(!Object.prototype.hasOwnProperty.call(policy.visibleWatermark, "fontColor"), "nested fontColor emitted");
}

function Console_UnknownUnicodeFontRoundTripsWithoutSubstitution() {
    var c = createConsole();
    var font = "自定义 Contoso Font";
    c.elements.f_fontFamily.value = font;
    var built = c.api.buildPolicyObject();
    assert.strictEqual(built.visibleWatermark.fontFamily, font, "build substituted the font");
    c.context.savePolicyOnly();
    var saved = c.server.lastPolicyPost();
    assert.strictEqual(saved.visibleWatermark.fontFamily, font, "raw save substituted the font");
    c.elements.f_fontFamily.value = "Microsoft YaHei";
    c.context.applySavedPolicy(built.id, false);
    assert.strictEqual(c.elements.f_fontFamily.value, font, "saved-policy load substituted an unknown font");
    var loaded = c.api.buildPolicyObject();
    assert.strictEqual(loaded.visibleWatermark.fontFamily, font, "loaded build substituted the font");
    c.context.dispatchPolicy();
    assert.strictEqual(c.server.lastPolicyPost().visibleWatermark.fontFamily, font, "dispatch substituted the font");
    c.server.flat = flatFixture({ fontFamily: font });
    c.context.reloadFromServer();
    assert.strictEqual(c.elements.f_fontFamily.value, font, "flat reload substituted the font");
}

function Console_RefreshAndOutlineFieldsRoundTripThroughRawFlatAndSavedPolicy() {
    var c = createConsole();
    c.server.savedPolicies = [rawPolicyFixture()];
    c.context.applySavedPolicy("pol-task8-fixture", false);
    var loaded = c.api.buildPolicyObject();
    assertSmartFields(loaded.visibleWatermark, 60000, true, 8, "1,2,3", 255, "自定义 Contoso Font");
    assert.strictEqual(loaded.visibleWatermark.fontSize, 23, "legacy fontSize was migrated");
    assert.strictEqual(loaded.visibleWatermark.opacity, 0.502, "legacy opacity unit conversion changed");
    requireSmartControls(createConsole());
    requireFunction(c.api.applySmartWatermarkFlat, "applySmartWatermarkFlat");
    requireFunction(c.api.buildSmartWatermarkFields, "buildSmartWatermarkFields");
    var flat = flatFixture({
        watermarkRefreshMs: 60000,
        wmOutline: true,
        wmOutlineWidth: 8,
        wmOutlineColorRgb: "1,2,3",
        wmOutlineAlpha: 255,
        fontFamily: "自定义 Contoso Font"
    });
    c.api.fillFormFromFlat(flat);
    assert.strictEqual(c.elements.f_watermarkRefreshMs.value, "60000");
    assert.strictEqual(c.elements.f_outline.value, "1");
    assert.strictEqual(c.elements.f_wmOutlineWidth.value, "8");
    assert.strictEqual(c.elements.f_wmOutlineColorRgb.value, "1,2,3");
    assert.strictEqual(c.elements.f_wmOutlineAlpha.value, "255");
    var fromFlat = c.api.buildPolicyObject();
    assertSmartFields(fromFlat.visibleWatermark, 60000, true, 8, "1,2,3", 255, "自定义 Contoso Font");
    assert.strictEqual(fromFlat.adaptiveColor, true, "top-level adaptiveColor was moved or dropped");
    assert.ok(!Object.prototype.hasOwnProperty.call(fromFlat.visibleWatermark, "adaptiveColor"), "adaptiveColor was nested");
    c.server.effective = {
        source: "targeted",
        policyName: "Targeted raw",
        policyId: "pol-task8-fixture",
        scope: "device",
        rev: 7,
        hash: "abc",
        flat: flat
    };
    c.context.previewEffective();
    var effectiveHtml = c.elements.effResult.innerHTML;
    assert.ok(effectiveHtml.indexOf("60000") >= 0, "effective preview omitted refresh");
    assert.ok(effectiveHtml.indexOf("1,2,3") >= 0, "effective preview omitted outline RGB");
    assert.ok(effectiveHtml.indexOf("255") >= 0, "effective preview omitted outline alpha");
    assert.ok(effectiveHtml.indexOf("8") >= 0, "effective preview omitted outline width");
    assert.ok(effectiveHtml.indexOf("自定义 Contoso Font") >= 0, "effective preview substituted saved font");
    assert.ok(effectiveHtml.indexOf("定向策略") >= 0, "targeted source was not shown");
    c.server.savedPolicies = [fromFlat];
    c.context.savePolicyOnly();
    c.elements.tgtPolicy.value = fromFlat.id;
    c.elements.tgtScope.value = "PC-TASK8";
    c.elements.tgtWatermarkOverride.value = "inherit";
    c.context.dispatchTargeted();
    var targeted = c.server.lastPolicyPost();
    assert.strictEqual(targeted.targetScope, "PC-TASK8");
    assertSmartFields(targeted.visibleWatermark, 60000, true, 8, "1,2,3", 255, "自定义 Contoso Font");
}

function Console_EmptyOutlineColorAndZeroAutomaticValuesAreRealValues() {
    var c = createConsole();
    requireSmartControls(c);
    requireFunction(c.api.applySmartWatermarkFlat, "applySmartWatermarkFlat");
    requireFunction(c.api.buildSmartWatermarkFields, "buildSmartWatermarkFields");
    requireFunction(c.api.setOutlineControlsEnabled, "setOutlineControlsEnabled");
    c.api.applySmartWatermarkFlat(flatFixture({
        watermarkRefreshMs: 1000,
        wmOutline: true,
        wmOutlineWidth: 0,
        wmOutlineColorRgb: "",
        wmOutlineAlpha: 0,
        fontFamily: "Zero Font"
    }));
    var fields = c.api.buildSmartWatermarkFields();
    assertSmartFields(fields, 1000, true, 0, "", 0, "Zero Font");
    c.api.setOutlineControlsEnabled(false);
    c.elements.f_outline.value = "0";
    var dependents = ["f_wmOutlineWidth", "f_wmOutlineColorRgb", "f_wmOutlineColorPicker", "f_wmOutlineAlpha"];
    for (var i = 0; i < dependents.length; i++) assert.strictEqual(c.elements[dependents[i]].disabled, true, dependents[i] + " was not disabled");
    assert.ok(c.elements.f_outlineDependents.className.indexOf("outline-disabled") >= 0, "disabled class is missing");
    assert.strictEqual(c.elements.f_outlineDependents.getAttribute("aria-disabled"), "true");
    var disabledFields = c.api.buildSmartWatermarkFields();
    assertSmartFields(disabledFields, 1000, false, 0, "", 0, "Zero Font");
    c.api.setOutlineControlsEnabled(true);
    c.elements.f_outline.value = "1";
    for (var j = 0; j < dependents.length; j++) assert.strictEqual(c.elements[dependents[j]].disabled, false, dependents[j] + " did not re-enable");
    assert.strictEqual(c.elements.f_outlineDependents.getAttribute("aria-disabled"), "false");
    assert.strictEqual(c.elements.f_wmOutlineColorRgb.value, "", "disabling erased automatic color");
    assert.strictEqual(c.elements.f_wmOutlineWidth.value, "0", "disabling erased automatic width");
    assert.strictEqual(c.elements.f_wmOutlineAlpha.value, "0", "disabling erased automatic alpha");
    var raw = c.api.buildPolicyObject();
    c.server.savedPolicies = [raw];
    c.api.applySmartWatermarkFlat(flatFixture({ wmOutlineWidth: 8, wmOutlineColorRgb: "9,8,7", wmOutlineAlpha: 255 }));
    c.context.applySavedPolicy(raw.id, false);
    assertSmartFields(c.api.buildPolicyObject().visibleWatermark, 1000, true, 0, "", 0, "Zero Font");
    c.api.applySmartWatermarkFlat({ template: "{username}" });
    assertSmartFields(c.api.buildSmartWatermarkFields(), 1000, false, 0, "", 0, "Microsoft YaHei");
}

function Console_ControlsClampConstrainedEditsAndRejectMalformedIndependently() {
    var c = createConsole();
    requireSmartControls(c);
    requireFunction(c.api.normalizeOutlineColorInput, "normalizeOutlineColorInput");
    requireFunction(c.api.buildSmartWatermarkFields, "buildSmartWatermarkFields");
    c.api.applySmartWatermarkFlat(flatFixture({
        watermarkRefreshMs: 5000,
        wmOutline: true,
        wmOutlineWidth: 4,
        wmOutlineColorRgb: "1,2,3",
        wmOutlineAlpha: 100,
        fontFamily: "Constraint Font"
    }));
    c.elements.f_watermarkRefreshMs.value = "999";
    c.elements.f_wmOutlineWidth.value = "-1";
    c.elements.f_wmOutlineAlpha.value = "-1";
    c.elements.f_wmOutlineColorRgb.value = " 300, 2 , -1 ";
    assertSmartFields(c.api.buildSmartWatermarkFields(), 1000, true, 0, "255,2,0", 0, "Constraint Font");
    c.elements.f_watermarkRefreshMs.value = "60001";
    c.elements.f_wmOutlineWidth.value = "99";
    c.elements.f_wmOutlineAlpha.value = "999";
    assertSmartFields(c.api.buildSmartWatermarkFields(), 60000, true, 8, "255,2,0", 255, "Constraint Font");
    c.elements.f_watermarkRefreshMs.value = "1000";
    c.elements.f_wmOutlineWidth.value = "0";
    c.elements.f_wmOutlineAlpha.value = "0";
    assertSmartFields(c.api.buildSmartWatermarkFields(), 1000, true, 0, "255,2,0", 0, "Constraint Font");
    c.api.applySmartWatermarkFlat(flatFixture({
        watermarkRefreshMs: 5000,
        wmOutline: true,
        wmOutlineWidth: 4,
        wmOutlineColorRgb: "1,2,3",
        wmOutlineAlpha: 100,
        fontFamily: "Constraint Font"
    }));
    c.elements.f_wmOutlineColorRgb.value = "1.5,2,3";
    c.elements.f_watermarkRefreshMs.value = "60000";
    c.elements.f_wmOutlineWidth.value = "8";
    c.elements.f_wmOutlineAlpha.value = "255";
    assert.throws(function () { c.api.normalizeOutlineColorInput("1.5,2,3"); }, /RGB|rgb|color|整数|channel/i);
    assertSmartFields(c.api.buildSmartWatermarkFields(), 60000, true, 8, "1,2,3", 255, "Constraint Font");
    assert.strictEqual(c.elements.f_wmOutlineColorRgb.value, "1,2,3", "malformed color replaced previous valid input");
    assert.strictEqual(c.elements.f_wmOutlineColorPicker.value, "#010203", "picker no longer matches retained valid RGB");
    c.elements.f_watermarkRefreshMs.value = "bad";
    c.elements.f_wmOutlineWidth.value = "bad";
    c.elements.f_wmOutlineAlpha.value = "42";
    c.elements.f_wmOutlineColorRgb.value = " 4, 5 , 6 ";
    assertSmartFields(c.api.buildSmartWatermarkFields(), 60000, true, 8, "4,5,6", 42, "Constraint Font");
    c.api.applySmartWatermarkFlat(flatFixture({
        watermarkRefreshMs: 7000,
        wmOutline: true,
        wmOutlineWidth: 8,
        wmOutlineColorRgb: null,
        wmOutlineAlpha: 42,
        fontFamily: "Constraint Font"
    }));
    assertSmartFields(c.api.buildSmartWatermarkFields(), 7000, true, 8, "4,5,6", 42, "Constraint Font");
    assert.strictEqual(c.api.normalizeOutlineColorInput(""), "");
    assert.strictEqual(c.api.normalizeOutlineColorInput(" 1, 2 , 3 "), "1,2,3");
    var malformed = [null, "1,2", "1,2,3,4", "x,2,3", "1.5,2,3", "Infinity,2,3"];
    for (var i = 0; i < malformed.length; i++) {
        assert.throws((function (value) {
            return function () { c.api.normalizeOutlineColorInput(value); };
        })(malformed[i]), /RGB|rgb|color|整数|channel/i);
    }
}

function Console_BadgePolicyIsByteEquivalentAfterSmartStyleRoundTrip() {
    var c = createConsole();
    requireFunction(c.api.buildSmartWatermarkFields, "buildSmartWatermarkFields");
    requireFunction(c.api.applySmartWatermarkFlat, "applySmartWatermarkFlat");
    c.elements.b_on.value = "1";
    c.elements.b_hover_action.value = "move";
    c.elements.b_per_monitor.value = "0";
    c.elements.b_text.value = "unchanged badge";
    c.elements.b_size.value = "21";
    c.elements.b_color.value = "#010203";
    c.elements.b_ta.value = "201";
    c.elements.b_bg_mode.value = "custom";
    c.elements.b_bg_color.value = "#040506";
    c.elements.b_ba.value = "0";
    c.elements.b_mr.value = "0";
    c.elements.b_mt.value = "1000";
    var before = c.api.buildBadgeFields({});
    var beforeBytes = JSON.stringify(before);
    c.api.applySmartWatermarkFlat(flatFixture({
        watermarkRefreshMs: 60000,
        wmOutline: true,
        wmOutlineWidth: 8,
        wmOutlineColorRgb: "7,8,9",
        wmOutlineAlpha: 255,
        fontFamily: "自定义 Contoso Font",
        adaptivePerMonitor: false,
        fontColor: "1,2,3"
    }));
    var policy = c.api.buildPolicyObject();
    assert.deepStrictEqual(c.api.buildBadgeFields({}), before, "badge fields changed during smart style round trip");
    assert.strictEqual(JSON.stringify(c.api.buildBadgeFields({})), beforeBytes, "badge policy bytes changed");
    assertNoForbiddenAliases(policy);
    policy.adaptivePerMonitor = false;
    policy.fontColor = "1,2,3";
    policy.visibleWatermark.adaptivePerMonitor = false;
    policy.visibleWatermark.fontColor = "4,5,6";
    c.server.savedPolicies = [policy];
    c.context.applySavedPolicy(policy.id, false);
    var loaded = c.api.buildPolicyObject();
    assert.deepStrictEqual(c.api.buildBadgeFields({}), before, "badge fields changed after saved-policy load");
    assert.strictEqual(JSON.stringify(c.api.buildBadgeFields({})), beforeBytes, "saved badge bytes changed");
    assertNoForbiddenAliases(loaded);
}

function requireDualPreviewApi(c) {
    requireFunction(c.api.buildDualMonitorPreviewModel, "buildDualMonitorPreviewModel");
    requireFunction(c.api.reorderDualMonitorPreview, "reorderDualMonitorPreview");
    requireFunction(c.api.mixPreviewInk, "mixPreviewInk");
    requireFunction(c.api.renderDualMonitorPreview, "renderDualMonitorPreview");
}

function dualMonitorInputs() {
    return [
        {
            deviceName: "\\\\.\\DISPLAY1",
            canvasId: "previewCanvas1",
            bounds: { x: -1920, y: 0, width: 1920, height: 1080 },
            background: "black",
            luminance: 0,
            source: "sample"
        },
        {
            deviceName: "\\\\.\\DISPLAY2",
            canvasId: "previewCanvas2",
            bounds: { x: 0, y: 0, width: 1920, height: 1080 },
            background: "white",
            luminance: 255,
            source: "last-known-good"
        }
    ];
}

function dualPreviewFlat(overrides) {
    var base = {
        template: "DUAL",
        dept: "QA",
        opacity: 128,
        fontSize: 29,
        fontFamily: "Dual Preview Font",
        isBold: false,
        wmOutline: false,
        wmOutlineWidth: 0,
        wmOutlineColorRgb: "",
        wmOutlineAlpha: 0,
        colorRgb: "10,20,30",
        angle: 0,
        spacingX: 380,
        spacingY: 240,
        tileOffsetX: -100,
        tileOffsetY: 40,
        adaptiveStrength: 37,
        adaptiveColor: true,
        watermarkEnabled: true
    };
    if (overrides) for (var key in overrides) {
        if (Object.prototype.hasOwnProperty.call(overrides, key)) base[key] = overrides[key];
    }
    return flatFixture(base);
}

function previewOperations(c, id) {
    return c.elements[id].getContext("2d").operations;
}

function snapshotPreviewOperations(c, id) {
    return clone(previewOperations(c, id));
}

function resetDualCanvasOperations(c) {
    previewOperations(c, "previewCanvas1").length = 0;
    previewOperations(c, "previewCanvas2").length = 0;
}

function namedOperations(operations, name) {
    var out = [];
    for (var i = 0; i < operations.length; i++) if (operations[i].op === name) out.push(operations[i]);
    return out;
}

function textOperations(operations, name, text) {
    var out = [];
    for (var i = 0; i < operations.length; i++) {
        if (operations[i].op === name && operations[i].args[0] === text) out.push(operations[i]);
    }
    return out;
}

function hasSetOperation(operations, property, value) {
    for (var i = 0; i < operations.length; i++) {
        if (operations[i].op === "set" && operations[i].property === property && operations[i].value === value) return true;
    }
    return false;
}

function styleBeforeOperation(operations, index, property) {
    for (var i = index - 1; i >= 0; i--) {
        if (operations[i].op === "set" && operations[i].property === property) return operations[i].value;
        if (operations[i].op === "restore") break;
    }
    return undefined;
}

function appendRichText(document, parent, text) {
    parent.appendChild(document.createTextNode(text));
}

function appendRichElement(document, parent, tagName, text, cssText) {
    var el = document.createElement(tagName);
    if (cssText) el.style.cssText = cssText;
    if (text !== undefined && text !== null) appendRichText(document, el, text);
    parent.appendChild(el);
    return el;
}

function assertClose(actual, expected, message) {
    assert.ok(Math.abs(actual - expected) < 0.000001, (message || "numbers differ") + ": " + actual + " != " + expected);
}

function ConsoleDualPreview_BlackWhiteCustomAndNegativeOrigin() {
    var c = createConsole();
    requireDualPreviewApi(c);
    var flat = dualPreviewFlat();
    var flatBytes = JSON.stringify(flat);
    var model = c.api.buildDualMonitorPreviewModel(flat, dualMonitorInputs());
    assert.strictEqual(JSON.stringify(flat), flatBytes, "model construction mutated effective flat");
    assert.deepStrictEqual(clone(model.effectiveFlat), flat, "model did not retain the effective flat policy");
    assert.notStrictEqual(model.effectiveFlat, flat, "effective flat was not isolated from caller mutation");
    assert.strictEqual(model.monitors.length, 2);
    assert.deepStrictEqual(clone(model.virtualBounds), { x: -1920, y: 0, width: 3840, height: 1080 });
    assert.deepStrictEqual(clone(model.monitors[0].localBounds), { x: 0, y: 0, width: 1920, height: 1080 });
    assert.deepStrictEqual(clone(model.monitors[1].localBounds), { x: 1920, y: 0, width: 1920, height: 1080 });
    assert.deepStrictEqual(clone(model.monitors[0].bounds), { x: -1920, y: 0, width: 1920, height: 1080 });
    assert.strictEqual(model.monitors[0].deviceName, "\\\\.\\DISPLAY1");
    assert.strictEqual(model.monitors[0].key, model.monitors[0].deviceName.length + ":" + model.monitors[0].deviceName + "|-1920,0,1920,1080");
    assert.strictEqual(model.monitors[0].background, "black");
    assert.strictEqual(model.monitors[0].luminance, 0);
    assert.strictEqual(model.monitors[0].bucket, 0);
    assert.strictEqual(model.monitors[0].source, "sample");
    assert.strictEqual(model.monitors[1].background, "white");
    assert.strictEqual(model.monitors[1].luminance, 255);
    assert.strictEqual(model.monitors[1].bucket, 2);
    assert.strictEqual(model.monitors[1].source, "last-known-good");

    var customInputs = dualMonitorInputs();
    customInputs[0].background = "custom";
    customInputs[0].luminance = 96;
    var custom = c.api.buildDualMonitorPreviewModel(flat, customInputs);
    assert.strictEqual(custom.monitors[0].background, "custom");
    assert.strictEqual(custom.monitors[0].luminance, 96);
    assert.strictEqual(custom.monitors[0].bucket, 1);
    assert.strictEqual(custom.monitors[0].source, "sample");

    var fallbackInputs = dualMonitorInputs();
    fallbackInputs[0].background = "custom";
    fallbackInputs[0].luminance = 0;
    fallbackInputs[0].source = "fallback";
    var fallback = c.api.buildDualMonitorPreviewModel(flat, fallbackInputs);
    assert.strictEqual(fallback.monitors[0].luminance, 150, "no-history fallback did not use unknown luminance 150");
    assert.strictEqual(fallback.monitors[0].bucket, 2, "no-history fallback did not use light bucket 2");
    assert.strictEqual(fallback.monitors[0].source, "fallback");
}

function ConsoleDualPreview_ReorderKeepsDeviceStateAndSignature() {
    var c = createConsole();
    requireDualPreviewApi(c);
    var flat = dualPreviewFlat();
    var inputs = dualMonitorInputs();
    var model = c.api.buildDualMonitorPreviewModel(flat, inputs);
    var reordered = c.api.reorderDualMonitorPreview(model);
    assert.strictEqual(reordered.monitorInputs[0].deviceName, "\\\\.\\DISPLAY2", "reorder did not reverse input enumeration");
    assert.strictEqual(reordered.monitorInputs[1].deviceName, "\\\\.\\DISPLAY1");
    assert.strictEqual(model.monitorInputs[0].deviceName, "\\\\.\\DISPLAY1", "reorder mutated the original model");
    assert.strictEqual(JSON.stringify(reordered.monitors), JSON.stringify(model.monitors), "canonical device state changed after reorder");
    assert.strictEqual(reordered.signature, model.signature, "render signature changed after reorder");
    assert.deepStrictEqual(clone(reordered.virtualBounds), clone(model.virtualBounds));
    assert.strictEqual(reordered.monitors[0].bounds.x, -1920, "negative absolute origin changed after reorder");
    assert.strictEqual(reordered.monitors[0].localBounds.x, 0);
    assert.strictEqual(reordered.monitors[1].localBounds.x, 1920);
    assert.strictEqual(reordered.monitors[0].source, "sample");
    assert.strictEqual(reordered.monitors[1].source, "last-known-good");
    assert.strictEqual(reordered.monitors[0].bucket, 0);
    assert.strictEqual(reordered.monitors[1].bucket, 2);

    var reversedRebuild = c.api.buildDualMonitorPreviewModel(flat, [inputs[1], inputs[0]]);
    assert.strictEqual(reversedRebuild.signature, model.signature, "reversed raw input changed the signature");
    assert.strictEqual(JSON.stringify(reversedRebuild.monitors), JSON.stringify(model.monitors));

    var sourceOnly = dualMonitorInputs();
    sourceOnly[1].source = "sample";
    sourceOnly[1].luminance = 200;
    var sampled = c.api.buildDualMonitorPreviewModel(flat, sourceOnly);
    assert.strictEqual(sampled.monitors[1].bucket, 2);
    assert.strictEqual(sampled.signature, model.signature, "diagnostic source/luminance changed a same-bucket signature");
    sourceOnly[1].source = "fallback";
    sourceOnly[1].luminance = 0;
    var fallback = c.api.buildDualMonitorPreviewModel(flat, sourceOnly);
    assert.strictEqual(fallback.monitors[1].bucket, 2);
    assert.strictEqual(fallback.monitors[1].luminance, 150);
    assert.strictEqual(fallback.monitors[1].source, "fallback");
    assert.strictEqual(fallback.signature, model.signature, "fallback-to-trusted bucket 2 changed the signature");
}

function ConsoleDualPreview_OutlineFontColorStrengthUseSameEffectiveFlat() {
    var c = createConsole();
    requireDualPreviewApi(c);
    var automaticFlat = dualPreviewFlat({
        template: "OUTLINE",
        wmOutline: true,
        wmOutlineWidth: 0,
        wmOutlineColorRgb: "",
        wmOutlineAlpha: 0
    });
    var automatic = c.api.buildDualMonitorPreviewModel(automaticFlat, dualMonitorInputs());
    resetDualCanvasOperations(c);
    c.api.renderDualMonitorPreview(automatic);
    var automatic1 = snapshotPreviewOperations(c, "previewCanvas1");
    var automatic2 = snapshotPreviewOperations(c, "previewCanvas2");
    var automaticFills = textOperations(automatic2, "fillText", "OUTLINE");
    var automaticStrokes = textOperations(automatic2, "strokeText", "OUTLINE");
    assert.ok(automaticFills.length > 0, "automatic outline rendered no watermark text");
    assert.strictEqual(automaticStrokes.length, automaticFills.length * 2, "automatic empty color did not draw two strokes");
    assert.ok(hasSetOperation(automatic2, "font", '29px "Dual Preview Font"'), "effective font family/size was not consumed");
    assert.ok(hasSetOperation(automatic1, "fillStyle", "rgb(228,232,237)"), "black monitor did not use strength-adjusted effective fill");
    assert.ok(hasSetOperation(automatic2, "fillStyle", "rgb(25,35,49)"), "white monitor did not use colorRgb/adaptiveStrength from effective flat");
    assert.ok(hasSetOperation(automatic2, "globalAlpha", 76 / 255), "automatic outline alpha did not use the legacy formula");
    assert.deepStrictEqual(clone(c.api.mixPreviewInk(automaticFlat, 255)), { r: 25, g: 35, b: 49 });
    assert.deepStrictEqual(clone(c.api.mixPreviewInk(automaticFlat, 0)), { r: 228, g: 232, b: 237 });

    var customFlat = dualPreviewFlat({
        template: "OUTLINE",
        wmOutline: true,
        wmOutlineWidth: 8,
        wmOutlineColorRgb: "1,2,3",
        wmOutlineAlpha: 255
    });
    var custom = c.api.buildDualMonitorPreviewModel(customFlat, dualMonitorInputs());
    assert.strictEqual(custom.effectiveFlat.fontFamily, "Dual Preview Font");
    assert.strictEqual(custom.effectiveFlat.colorRgb, "10,20,30");
    assert.strictEqual(custom.effectiveFlat.adaptiveStrength, 37);
    resetDualCanvasOperations(c);
    c.api.renderDualMonitorPreview(custom);
    var customOps = snapshotPreviewOperations(c, "previewCanvas2");
    var customFills = textOperations(customOps, "fillText", "OUTLINE");
    var customStrokes = textOperations(customOps, "strokeText", "OUTLINE");
    assert.strictEqual(customStrokes.length, customFills.length, "custom color did not draw exactly one stroke");
    assert.ok(customStrokes.length > 0);
    for (var i = 0; i < customStrokes.length; i++) {
        assert.deepStrictEqual(customStrokes[i].args, customFills[i].args, "custom stroke was not centered on its fill");
    }
    assert.ok(hasSetOperation(customOps, "lineWidth", 8), "custom outline width was ignored");
    var customStrokeColor = false;
    var customStrokeAlpha = false;
    for (var j = 0; j < customOps.length; j++) {
        if (customOps[j].op === "set" && customOps[j].property === "strokeStyle" &&
            String(customOps[j].value).indexOf("rgba(1,2,3,") === 0) {
            customStrokeColor = true;
            if (j >= 2 && customOps[j - 2].op === "set" && customOps[j - 2].property === "globalAlpha" &&
                customOps[j - 2].value === 1) customStrokeAlpha = true;
        }
    }
    assert.ok(customStrokeColor, "custom outline RGB was not used");
    assert.ok(customStrokeAlpha, "custom outline alpha was not applied to the stroke");

    var off = c.api.buildDualMonitorPreviewModel(dualPreviewFlat({ template: "OUTLINE", wmOutline: false }), dualMonitorInputs());
    resetDualCanvasOperations(c);
    c.api.renderDualMonitorPreview(off);
    assert.strictEqual(textOperations(snapshotPreviewOperations(c, "previewCanvas1"), "strokeText", "OUTLINE").length, 0, "outline off drew strokes");
    assert.strictEqual(textOperations(snapshotPreviewOperations(c, "previewCanvas2"), "strokeText", "OUTLINE").length, 0, "outline off drew strokes");
}

function ConsoleDualPreview_AdaptiveFalseDoesNotRebucketOrAlterBadge() {
    var c = createConsole();
    requireDualPreviewApi(c);
    var flat = dualPreviewFlat({ template: "FIXED", adaptiveColor: false, adaptiveStrength: 100, colorRgb: "9,20,31" });
    c.context.updateBadgePreview();
    var badgeBefore = {
        policy: JSON.stringify(c.api.buildBadgeFields({})),
        html: c.elements.badgePreviewBadge.innerHTML,
        className: c.elements.badgePreviewBadge.className,
        hint: c.elements.b_bg_color_hint.innerHTML,
        disabled: c.elements.b_bg_color.disabled
    };
    var model = c.api.buildDualMonitorPreviewModel(flat, dualMonitorInputs());
    assert.strictEqual(model.monitors[0].bucket, 0, "adaptive=false synthesized a black-monitor bucket change");
    assert.strictEqual(model.monitors[1].bucket, 2, "adaptive=false synthesized a white-monitor bucket change");
    assert.deepStrictEqual(clone(c.api.mixPreviewInk(flat, 0)), { r: 9, g: 20, b: 31 });
    assert.deepStrictEqual(clone(c.api.mixPreviewInk(flat, 255)), { r: 9, g: 20, b: 31 });
    var customInputs = dualMonitorInputs();
    customInputs[0].background = "custom";
    customInputs[0].luminance = 96;
    var custom = c.api.buildDualMonitorPreviewModel(flat, customInputs);
    assert.strictEqual(custom.monitors[0].bucket, 1, "adaptive=false forced a different bucket");
    assert.deepStrictEqual(clone(c.api.mixPreviewInk(flat, 96)), { r: 9, g: 20, b: 31 });

    resetDualCanvasOperations(c);
    c.api.renderDualMonitorPreview(model);
    assert.ok(hasSetOperation(snapshotPreviewOperations(c, "previewCanvas1"), "fillStyle", "rgb(9,20,31)"), "black monitor did not retain fixed fill");
    assert.ok(hasSetOperation(snapshotPreviewOperations(c, "previewCanvas2"), "fillStyle", "rgb(9,20,31)"), "white monitor did not retain fixed fill");
    c.api.renderDualMonitorPreview(c.api.reorderDualMonitorPreview(model));
    var badgeAfter = {
        policy: JSON.stringify(c.api.buildBadgeFields({})),
        html: c.elements.badgePreviewBadge.innerHTML,
        className: c.elements.badgePreviewBadge.className,
        hint: c.elements.b_bg_color_hint.innerHTML,
        disabled: c.elements.b_bg_color.disabled
    };
    assert.deepStrictEqual(badgeAfter, badgeBefore, "dual-preview sampling/rendering touched badge model or controls");
}

function ConsoleDualPreview_IsDeterministicAndDisclaimsGdiEquality() {
    var c = createConsole();
    requireDualPreviewApi(c);
    var required = ["previewCanvas1", "previewCanvas2", "previewBackground1", "previewBackground2",
        "previewCustomLuminance1", "previewCustomLuminance2", "previewSource1", "previewSource2",
        "previewDeviceLabel1", "previewDeviceLabel2", "previewBoundsLabel1", "previewBoundsLabel2",
        "previewBucketLabel1", "previewBucketLabel2", "previewSourceLabel1", "previewSourceLabel2",
        "previewReorder", "previewDeterministicNote"];
    for (var i = 0; i < required.length; i++) assert.ok(c.elements[required[i]], "missing dual-preview control #" + required[i]);
    c.context.renderPreview();
    assert.strictEqual(c.elements.previewDeviceLabel1.innerHTML, "\\\\.\\DISPLAY1");
    assert.strictEqual(c.elements.previewDeviceLabel2.innerHTML, "\\\\.\\DISPLAY2");
    assert.ok(c.elements.previewBoundsLabel1.innerHTML.indexOf("(-1920,0,1920,1080)") >= 0, "negative absolute bounds are not visible");
    assert.ok(c.elements.previewBoundsLabel1.innerHTML.indexOf("(0,0,1920,1080)") >= 0, "local bounds are not visible");
    assert.ok(c.elements.previewBoundsLabel2.innerHTML.indexOf("(1920,0,1920,1080)") >= 0, "second local origin is wrong");
    assert.strictEqual(c.elements.previewBucketLabel1.innerHTML, "bucket 0");
    assert.strictEqual(c.elements.previewBucketLabel2.innerHTML, "bucket 2");
    assert.strictEqual(c.elements.previewSourceLabel1.innerHTML, "sample");
    assert.strictEqual(c.elements.previewSourceLabel2.innerHTML, "last-known-good");

    var flat = dualPreviewFlat({ template: "PHASE", wmOutline: false });
    var model1 = c.api.buildDualMonitorPreviewModel(flat, dualMonitorInputs());
    var model2 = c.api.buildDualMonitorPreviewModel(flat, dualMonitorInputs());
    assert.strictEqual(model1.signature, model2.signature);
    resetDualCanvasOperations(c);
    c.api.renderDualMonitorPreview(model1);
    var first1 = snapshotPreviewOperations(c, "previewCanvas1");
    var first2 = snapshotPreviewOperations(c, "previewCanvas2");
    resetDualCanvasOperations(c);
    c.api.renderDualMonitorPreview(model2);
    assert.strictEqual(JSON.stringify(snapshotPreviewOperations(c, "previewCanvas1")), JSON.stringify(first1), "DISPLAY1 operation list is nondeterministic");
    assert.strictEqual(JSON.stringify(snapshotPreviewOperations(c, "previewCanvas2")), JSON.stringify(first2), "DISPLAY2 operation list is nondeterministic");
    resetDualCanvasOperations(c);
    c.api.renderDualMonitorPreview(c.api.reorderDualMonitorPreview(model1));
    assert.strictEqual(JSON.stringify(snapshotPreviewOperations(c, "previewCanvas1")), JSON.stringify(first1), "reorder changed DISPLAY1 operations");
    assert.strictEqual(JSON.stringify(snapshotPreviewOperations(c, "previewCanvas2")), JSON.stringify(first2), "reorder changed DISPLAY2 operations");
    assert.ok(namedOperations(first1, "clip").length > 0 && namedOperations(first2, "clip").length > 0, "monitor canvases were not clipped");
    var translate1 = namedOperations(first1, "translate")[0];
    var translate2 = namedOperations(first2, "translate")[0];
    assert.ok(translate1 && translate2, "virtual-grid tile transforms were not recorded");
    var scale = c.elements.previewCanvas1.width / model1.monitors[0].bounds.width;
    assertClose(translate2.args[0] - translate1.args[0], -1920 * scale, "virtual-grid phase restarted at the monitor seam");
    assertClose(translate2.args[1], translate1.args[1], "virtual-grid row phase differs across monitors");
    assert.ok(HTML.indexOf("确定性策略可视化") >= 0 && HTML.indexOf("GDI+") >= 0 && HTML.indexOf("像素") >= 0,
        "visible deterministic-policy/GDI+ pixel-equality disclaimer is missing");
    assert.ok(HTML.indexOf("getImageData") < 0, "preview attempts to read browser pixels");
}

function ReadabilityPreview_UsesCandidateStyleWithoutMutation() {
    var c = createConsole();
    requireDualPreviewApi(c);
    requireFunction(c.api.buildReadabilityPreviewModel, "buildReadabilityPreviewModel");
    requireFunction(c.api.renderReadabilityPreview, "renderReadabilityPreview");

    var flat = dualPreviewFlat({
        template: "READABILITY",
        opacity: 173,
        colorRgb: "10,20,30",
        adaptiveStrength: 37,
        adaptiveColor: true,
        wmOutline: true,
        wmOutlineWidth: 0,
        wmOutlineColorRgb: "",
        wmOutlineAlpha: 0
    });
    var flatBytes = JSON.stringify(flat);
    var model = c.api.buildReadabilityPreviewModel(flat);
    assert.strictEqual(JSON.stringify(flat), flatBytes, "readability model mutated the candidate flat");
    assert.strictEqual(model.scenes.length, 3, "readability model must contain exactly three scenes");
    var expected = [
        { canvas: "readabilityBlackCanvas", background: "black", luminance: 20 },
        { canvas: "readabilityWhiteCanvas", background: "white", luminance: 220 },
        { canvas: "readabilityBlueCanvas", background: "blue", luminance: 96 }
    ];
    for (var i = 0; i < expected.length; i++) {
        assert.strictEqual(model.scenes[i].canvas, expected[i].canvas, "scene canvas/order changed at " + i);
        assert.strictEqual(model.scenes[i].background, expected[i].background, "scene background changed at " + i);
        assert.strictEqual(model.scenes[i].luminance, expected[i].luminance, "fixed luminance was normalized at " + i);
        assert.deepStrictEqual(clone(model.scenes[i].ink), clone(c.api.mixPreviewInk(flat, expected[i].luminance)),
            "scene ink did not use mixPreviewInk at " + i);
        assert.notStrictEqual(model.scenes[i].flat, flat, "scene flat was not isolated at " + i);
        assert.deepStrictEqual(clone(model.scenes[i].flat), flat, "scene lost candidate style at " + i);
        assert.ok(!Object.prototype.hasOwnProperty.call(model.scenes[i], "bucket"), "readability scene gained dual-screen bucket semantics");
    }
    flat.colorRgb = "200,201,202";
    assert.strictEqual(model.scenes[0].flat.colorRgb, "10,20,30", "readability model retained caller flat by reference");
    flat.colorRgb = "10,20,30";

    var changed = c.api.buildReadabilityPreviewModel(dualPreviewFlat({
        template: "READABILITY",
        opacity: 71,
        colorRgb: "90,100,110",
        adaptiveColor: false,
        wmOutline: true,
        wmOutlineWidth: 5,
        wmOutlineColorRgb: "1,2,3",
        wmOutlineAlpha: 144
    }));
    assert.notStrictEqual(JSON.stringify(changed), JSON.stringify(model), "candidate style did not change readability model output");

    c.api.applySmartWatermarkFlat(flat);
    c.elements.f_template.value = "READABILITY";
    c.elements.f_opacity.value = "173";
    c.elements.f_colorRgb.value = "10,20,30";
    c.elements.f_adaptStrength.value = "37";
    c.elements.f_adaptive.value = "1";
    c.elements.f_fontSize.value = "29";
    c.elements.f_fontFamily.value = "Dual Preview Font";
    c.elements.f_angle.value = "0";
    var requestsBefore = c.server.requests.length;
    c.api.renderReadabilityPreview();
    assert.strictEqual(c.server.requests.length, requestsBefore, "readability rendering issued a request");
    var automaticScenes = [];
    for (var j = 0; j < expected.length; j++) {
        var canvasId = expected[j].canvas;
        assert.ok(c.elements[canvasId], "missing readability canvas #" + canvasId);
        var operations = snapshotPreviewOperations(c, canvasId);
        automaticScenes.push(operations);
        var fills = textOperations(operations, "fillText", "READABILITY");
        var strokes = textOperations(operations, "strokeText", "READABILITY");
        assert.ok(fills.length > 0, canvasId + " rendered no candidate text");
        assert.strictEqual(strokes.length, fills.length * 2, canvasId + " did not use automatic two-color outline");
        var ink = c.api.mixPreviewInk(c.api.buildDualPreviewEffectiveFlat(), expected[j].luminance);
        assert.ok(hasSetOperation(operations, "fillStyle", "rgb(" + ink.r + "," + ink.g + "," + ink.b + ")"),
            canvasId + " ignored candidate color/adaptive mixing");
        assert.ok(hasSetOperation(operations, "globalAlpha", 173 / 255), canvasId + " ignored candidate opacity");
        assert.ok(hasSetOperation(operations, "globalAlpha", 103 / 255), canvasId + " ignored automatic outline alpha");
    }
    assert.notStrictEqual(JSON.stringify(automaticScenes[0]), JSON.stringify(automaticScenes[1]),
        "black and white candidate rendering was identical");

    c.elements.f_opacity.value = "71";
    c.elements.f_colorRgb.value = "90,100,110";
    c.elements.f_adaptive.value = "0";
    c.elements.f_wmOutlineWidth.value = "5";
    c.elements.f_wmOutlineColorRgb.value = "1,2,3";
    c.elements.f_wmOutlineAlpha.value = "144";
    c.api.renderReadabilityPreview();
    assert.strictEqual(c.server.requests.length, requestsBefore, "candidate readability rerender issued a request");
    for (var k = 0; k < expected.length; k++) {
        var customOps = snapshotPreviewOperations(c, expected[k].canvas).slice(automaticScenes[k].length);
        var customFills = textOperations(customOps, "fillText", "READABILITY");
        var customStrokes = textOperations(customOps, "strokeText", "READABILITY");
        assert.ok(customFills.length > 0, expected[k].canvas + " rendered no changed candidate text");
        assert.strictEqual(customStrokes.length, customFills.length, "custom outline did not draw exactly one stroke per fill");
        assert.ok(hasSetOperation(customOps, "fillStyle", "rgb(90,100,110)"), "changed fixed color was not rendered");
        assert.ok(hasSetOperation(customOps, "globalAlpha", 71 / 255), "changed opacity was not rendered");
        assert.ok(hasSetOperation(customOps, "globalAlpha", 144 / 255), "custom outline alpha was not rendered");
        assert.ok(hasSetOperation(customOps, "lineWidth", 5), "custom outline width was not rendered");
        assert.ok(hasSetOperation(customOps, "strokeStyle", "rgba(1,2,3,1)"), "custom outline color was not rendered");
    }
    assert.strictEqual(JSON.stringify(flat), flatBytes, "readability rendering mutated the model input fixture");
    assert.ok(HTML.indexOf("固定亮度模拟") >= 0 && HTML.indexOf("不读取真实屏幕") >= 0 && HTML.indexOf("不保证手机实拍") >= 0,
        "visible fixed-luminance/no-screen-read/no-phone-capture-guarantee disclaimer is missing");
    assert.ok(HTML.indexOf("GDI+") >= 0 && HTML.indexOf("像素") >= 0, "GDI+ non-pixel-equivalence disclaimer was lost");
    assert.ok(HTML.indexOf("getImageData") < 0 && HTML.indexOf("getDisplayMedia") < 0,
        "readability preview introduced a screen/pixel read API");
}

function setReadabilityCandidate(c, flat) {
    c.api.applySmartWatermarkFlat(flat);
    c.elements.f_dept.value = flat.dept;
    c.elements.f_template.value = flat.template;
    c.elements.f_time_format.value = flat.timeFormat;
    c.elements.f_lineSpacing.value = String(flat.lineSpacing);
    c.elements.f_opacity.value = String(flat.opacity);
    c.elements.f_fontSize.value = String(flat.fontSize);
    c.elements.f_fontFamily.value = flat.fontFamily;
    c.elements.f_isBold.value = flat.isBold ? "1" : "0";
    c.elements.f_colorRgb.value = flat.colorRgb;
    c.elements.f_angle.value = String(flat.angle);
    c.elements.f_spacingX.value = String(flat.spacingX);
    c.elements.f_spacingY.value = String(flat.spacingY);
    c.elements.f_tileX.value = String(flat.tileOffsetX);
    c.elements.f_tileY.value = String(flat.tileOffsetY);
    c.elements.f_adaptStrength.value = String(flat.adaptiveStrength);
    c.elements.f_adaptive.value = flat.adaptiveColor === false ? "0" : "1";
    c.elements.f_watermark_enabled.value = flat.watermarkEnabled === false ? "0" : "1";
}

function resetReadabilityCanvasOperations(c) {
    var ids = ["readabilityBlackCanvas", "readabilityWhiteCanvas", "readabilityBlueCanvas"];
    for (var i = 0; i < ids.length; i++) previewOperations(c, ids[i]).length = 0;
}

function assertReadabilityOffsetsUseDualVirtualPhase(name, flat) {
    var c = createConsole();
    setReadabilityCandidate(c, flat);
    var dualModel = c.api.buildDualMonitorPreviewModel(flat, dualMonitorInputs());
    resetDualCanvasOperations(c);
    c.api.renderDualMonitorPreview(dualModel);
    var dualScale = c.elements.previewCanvas1.width / dualModel.monitors[0].bounds.width;
    var dual1 = namedOperations(snapshotPreviewOperations(c, "previewCanvas1"), "translate");
    var dual2 = namedOperations(snapshotPreviewOperations(c, "previewCanvas2"), "translate");
    assert.ok(dual1.length > 0, name + ": dual reference rendered no tiles");
    assert.strictEqual(dual2.length, dual1.length, name + ": dual reference tile counts differ");

    c.api.renderReadabilityPreview(flat);
    var ids = ["readabilityBlackCanvas", "readabilityWhiteCanvas", "readabilityBlueCanvas"];
    for (var j = 0; j < ids.length; j++) {
        var operations = snapshotPreviewOperations(c, ids[j]);
        assert.ok(textOperations(operations, "fillText", "OFFSET").length > 0,
            name + ": " + ids[j] + " was blank for a legal candidate offset");
        var actual = namedOperations(operations, "translate");
        assert.strictEqual(actual.length, dual1.length,
            name + ": " + ids[j] + " density differs from the dual virtual grid");
        var scale = c.elements[ids[j]].width / 3840;
        for (var k = 0; k < actual.length; k++) {
            var actualX = actual[k].args[0] / scale;
            var actualY = actual[k].args[1] / scale;
            assertClose(actualX, dual1[k].args[0] / dualScale,
                name + ": " + ids[j] + " X phase differs from DISPLAY1 at tile " + k);
            assertClose(actualY, dual1[k].args[1] / dualScale,
                name + ": " + ids[j] + " Y phase differs from DISPLAY1 at tile " + k);
            assertClose(actualX, dual2[k].args[0] / dualScale + 1920,
                name + ": " + ids[j] + " X phase differs from DISPLAY2 at tile " + k);
            assertClose(actualY, dual2[k].args[1] / dualScale,
                name + ": " + ids[j] + " Y phase differs from DISPLAY2 at tile " + k);
        }
    }
}

function ReadabilityPreview_LargeXOffsetUsesDualVirtualPhase() {
    assertReadabilityOffsetsUseDualVirtualPhase("large-x", dualPreviewFlat({
        template: "OFFSET", opacity: 90, angle: 0, wmOutline: false,
        spacingX: 120, spacingY: 240, tileOffsetX: 1000, tileOffsetY: 40
    }));
}

function ReadabilityPreview_LargeYOffsetUsesDualVirtualPhase() {
    assertReadabilityOffsetsUseDualVirtualPhase("large-y", dualPreviewFlat({
        template: "OFFSET", opacity: 90, angle: 0, wmOutline: false,
        spacingX: 380, spacingY: 240, tileOffsetX: -100, tileOffsetY: 400
    }));
}

function ReadabilityPreview_ReusesEffectiveFlatAndSharedLayout() {
    var c = createConsole();
    requireFunction(c.api.instrumentReadabilityPreview, "instrumentReadabilityPreview");
    var flat = dualPreviewFlat({ template: "REUSE", opacity: 90, angle: 0, wmOutline: false,
        spacingX: 380, spacingY: 240, tileOffsetX: -100, tileOffsetY: 40 });
    setReadabilityCandidate(c, flat);
    var ids = ["readabilityBlackCanvas", "readabilityWhiteCanvas", "readabilityBlueCanvas"];
    var explicitFlat = [];
    var fallbackFlat = [];
    var previewFlat = [];

    c.api.renderReadabilityPreview(flat);
    for (var i = 0; i < ids.length; i++) explicitFlat.push(snapshotPreviewOperations(c, ids[i]));
    resetReadabilityCanvasOperations(c);
    c.api.renderReadabilityPreview();
    for (var j = 0; j < ids.length; j++) fallbackFlat.push(snapshotPreviewOperations(c, ids[j]));
    resetReadabilityCanvasOperations(c);
    c.context.renderPreview();
    for (var k = 0; k < ids.length; k++) previewFlat.push(snapshotPreviewOperations(c, ids[k]));
    for (var s = 0; s < ids.length; s++) {
        assert.strictEqual(JSON.stringify(fallbackFlat[s]), JSON.stringify(explicitFlat[s]),
            ids[s] + ": no-argument fallback changed explicit-flat output");
        assert.strictEqual(JSON.stringify(previewFlat[s]), JSON.stringify(explicitFlat[s]),
            ids[s] + ": renderPreview reuse changed output");
    }

    var counts = c.api.instrumentReadabilityPreview();
    c.context.renderPreview();
    var renderSummary = {
        effectiveFlat: counts.effectiveFlat,
        expand: counts.expand,
        layout: counts.layout,
        sameFlat: counts.receivedFlat === counts.dualFlat
    };
    assert.ok(counts.effectiveFlat === 1 && counts.expand === 3 && counts.layout === 3 &&
        counts.receivedFlat === counts.dualFlat,
        "renderPreview must build one candidate flat, pass model.effectiveFlat, and add only one expand/layout " +
        "beyond the two dual monitors: " + JSON.stringify(renderSummary));

    counts.effectiveFlat = 0;
    counts.expand = 0;
    counts.layout = 0;
    c.api.renderReadabilityPreview();
    var fallbackSummary = { effectiveFlat: counts.effectiveFlat, expand: counts.expand, layout: counts.layout };
    assert.ok(counts.effectiveFlat === 1 && counts.expand === 1 && counts.layout === 1,
        "no-argument rendering must fall back to one candidate build and share one expand/layout: " +
        JSON.stringify(fallbackSummary));
}

function ZoomPreview_ReRendersWhileOpacityChanges() {
    var c = createConsole();
    var mask = c.elements.previewZoomMask;
    assert.ok(mask, "missing zoom mask");
    assert.strictEqual(mask.style.display, "none", "VM fixture did not parse the real initially hidden dialog style");
    var zoomCalls = 0;
    var originalZoom = c.context.renderZoomPreview;
    c.context.renderZoomPreview = function () {
        zoomCalls++;
        originalZoom();
    };

    c.api.applySmartWatermarkFlat(dualPreviewFlat({ template: "ZOOM", opacity: 90 }));
    c.elements.f_template.value = "ZOOM";
    c.elements.f_opacity.value = "90";
    var flat = c.api.buildDualPreviewEffectiveFlat();
    var signatureBefore = c.api.buildDualMonitorPreviewModel(flat, dualMonitorInputs()).signature;
    resetDualCanvasOperations(c);
    c.context.onStyleChange();
    var dualBefore = [
        snapshotPreviewOperations(c, "previewCanvas1"),
        snapshotPreviewOperations(c, "previewCanvas2")
    ];
    assert.strictEqual(zoomCalls, 0, "initial non-block mask caused a zoom redraw");
    resetDualCanvasOperations(c);
    c.context.onStyleChange();
    assert.strictEqual(zoomCalls, 0, "empty/non-block mask was treated as open");
    assert.strictEqual(c.api.buildDualMonitorPreviewModel(flat, dualMonitorInputs()).signature, signatureBefore,
        "same-flat dual signature changed during style rendering");
    assert.deepStrictEqual(snapshotPreviewOperations(c, "previewCanvas1"), dualBefore[0],
        "same-flat DISPLAY1 golden operations changed");
    assert.deepStrictEqual(snapshotPreviewOperations(c, "previewCanvas2"), dualBefore[1],
        "same-flat DISPLAY2 golden operations changed");

    mask.style.display = "none";
    c.elements.f_opacity.value = "91";
    c.context.onStyleChange();
    assert.strictEqual(zoomCalls, 0, "explicitly closed zoom mask caused a redraw");
    c.elements.f_opacity.value = "90";
    c.context.openZoomPreview();
    assert.strictEqual(zoomCalls, 1, "opening zoom did not draw exactly once");
    c.elements.f_opacity.value = "92";
    c.context.onStyleChange();
    assert.strictEqual(zoomCalls, 2, "opacity change did not redraw the open zoom layer");
    c.context.closeZoomPreview();
    assert.strictEqual(zoomCalls, 2, "closing zoom caused an extra redraw");
    c.elements.f_opacity.value = "93";
    c.context.onStyleChange();
    assert.strictEqual(zoomCalls, 2, "closed zoom layer redrew after an opacity change");
    c.elements.f_opacity.value = "90";
    resetDualCanvasOperations(c);
    c.context.onStyleChange();
    assert.strictEqual(zoomCalls, 2, "same-flat closed zoom verification caused a redraw");
    assert.strictEqual(c.api.buildDualMonitorPreviewModel(flat, dualMonitorInputs()).signature, signatureBefore,
        "same-flat dual signature changed after zoom lifecycle");
    assert.deepStrictEqual(snapshotPreviewOperations(c, "previewCanvas1"), dualBefore[0],
        "DISPLAY1 operations changed under the same flat across zoom lifecycle");
    assert.deepStrictEqual(snapshotPreviewOperations(c, "previewCanvas2"), dualBefore[1],
        "DISPLAY2 operations changed under the same flat across zoom lifecycle");
}

function ConsoleDualPreview_PreviewKeepsPartialRgbEditing() {
    var c = createConsole();
    c.api.applySmartWatermarkFlat(flatFixture({
        wmOutline: true,
        watermarkRefreshMs: 5000,
        wmOutlineWidth: 4,
        wmOutlineColorRgb: "9,8,7",
        wmOutlineAlpha: 100
    }));
    var pickerBefore = c.elements.f_wmOutlineColorPicker.value;
    assert.strictEqual(pickerBefore, "#090807");
    assert.ok(c.elements.f_wmOutlineColorRgb.getAttribute("oninput").indexOf("onStyleChange") >= 0);
    var entered = ["1", "1,", "1,2", "1,2,", "1,2,3"];
    for (var i = 0; i < entered.length; i++) {
        c.elements.f_wmOutlineColorRgb.value = entered[i];
        c.context.onStyleChange();
        assert.strictEqual(c.elements.f_wmOutlineColorRgb.value, entered[i], "preview normalized RGB while typing " + entered[i]);
        assert.strictEqual(c.elements.f_wmOutlineColorPicker.value, pickerBefore, "preview changed the RGB picker during partial input");
    }
    var saved = c.api.buildSmartWatermarkFields();
    assert.strictEqual(saved.wmOutlineColorRgb, "1,2,3", "explicit save did not retain completed RGB");
    assert.strictEqual(saved.wmOutlineWidth, 4);
    assert.strictEqual(saved.wmOutlineAlpha, 100);
    c.elements.f_wmOutlineColorRgb.value = "7";
    c.context.normalizeSmartWatermarkControls();
    assert.strictEqual(c.elements.f_wmOutlineColorRgb.value, "1,2,3", "explicit normalization did not restore the last valid RGB");
}

function ConsoleDualPreview_PreviewKeepsMultiDigitNumericEditing() {
    var c = createConsole();
    c.api.applySmartWatermarkFlat(flatFixture({
        wmOutline: true,
        watermarkRefreshMs: 5000,
        wmOutlineWidth: 4,
        wmOutlineColorRgb: "9,8,7",
        wmOutlineAlpha: 100
    }));
    var refreshEntered = ["6", "60", "600", "6000", "60000"];
    for (var i = 0; i < refreshEntered.length; i++) {
        c.elements.f_watermarkRefreshMs.value = refreshEntered[i];
        c.context.onStyleChange();
        assert.strictEqual(c.elements.f_watermarkRefreshMs.value, refreshEntered[i], "preview clamped refresh interval while typing");
        assert.strictEqual(c.elements.f_watermarkRefreshMs.getAttribute("data-last-valid"), "5000", "preview changed refresh last-valid state");
    }
    var alphaEntered = ["2", "25", "255"];
    for (var j = 0; j < alphaEntered.length; j++) {
        c.elements.f_wmOutlineAlpha.value = alphaEntered[j];
        c.context.onStyleChange();
        assert.strictEqual(c.elements.f_wmOutlineAlpha.value, alphaEntered[j], "preview clamped outline alpha while typing");
        assert.strictEqual(c.elements.f_wmOutlineAlpha.getAttribute("data-last-valid"), "100", "preview changed alpha last-valid state");
    }
    c.elements.f_wmOutlineWidth.value = "8";
    c.context.onStyleChange();
    assert.strictEqual(c.elements.f_wmOutlineWidth.value, "8");
    assert.strictEqual(c.elements.f_wmOutlineWidth.getAttribute("data-last-valid"), "4", "preview changed width last-valid state");
    var saved = c.api.buildSmartWatermarkFields();
    assert.strictEqual(saved.watermarkRefreshMs, 60000);
    assert.strictEqual(saved.wmOutlineWidth, 8);
    assert.strictEqual(saved.wmOutlineAlpha, 255);
    c.elements.f_watermarkRefreshMs.value = "999";
    c.elements.f_wmOutlineAlpha.value = "999";
    c.context.normalizeSmartWatermarkControls();
    assert.strictEqual(c.elements.f_watermarkRefreshMs.value, "1000", "explicit normalization stopped clamping refresh");
    assert.strictEqual(c.elements.f_wmOutlineAlpha.value, "255", "explicit normalization stopped clamping alpha");
}

function ConsoleDualPreview_ModernEditorRichMultilineUsesCanvasRuns() {
    var c = createConsole({ modernEditor: true });
    var document = c.context.document;
    var editor = c.elements.templateEditor;
    c.elements.f_fontFamily.value = "Rich Font";
    c.elements.f_fontSize.value = "23";
    c.elements.f_colorRgb.value = "9,20,31";
    c.elements.f_adaptive.value = "0";
    var first = appendRichElement(document, editor, "div", null, "text-align:center");
    appendRichText(document, first, "Plain ");
    appendRichElement(document, first, "b", "Bold");
    appendRichElement(document, first, "span", "Color", "font-size:31px;color:#010203");
    appendRichElement(document, first, "br");
    appendRichText(document, first, "Second");
    appendRichElement(document, editor, "div", "Third");
    resetDualCanvasOperations(c);
    c.context.renderPreview();
    var serialized = c.api.buildSmartWatermarkFields().contentPattern;
    assert.ok(serialized.indexOf("<div") >= 0 && serialized.indexOf("<b>Bold</b>") >= 0 && serialized.indexOf("<span") >= 0,
        "modern editor fixture did not serialize rich HTML");
    var operations = snapshotPreviewOperations(c, "previewCanvas1");
    var expected = ["Plain ", "Bold", "Color", "Second", "Third"];
    for (var i = 0; i < expected.length; i++) {
        assert.ok(textOperations(operations, "fillText", expected[i]).length > 0, "rich text run was not drawn: " + expected[i]);
    }
    var fills = namedOperations(operations, "fillText");
    for (var j = 0; j < fills.length; j++) {
        assert.ok(!/<\/?(?:div|span|b|br)\b/i.test(String(fills[j].args[0])), "literal rich HTML tag was drawn: " + fills[j].args[0]);
    }
    var boldIndex = -1, colorIndex = -1;
    for (var k = 0; k < operations.length; k++) {
        if (operations[k].op === "fillText" && operations[k].args[0] === "Bold" && boldIndex < 0) boldIndex = k;
        if (operations[k].op === "fillText" && operations[k].args[0] === "Color" && colorIndex < 0) colorIndex = k;
    }
    assert.strictEqual(styleBeforeOperation(operations, boldIndex, "font"), 'bold 23px "Rich Font"', "bold run style was lost");
    assert.strictEqual(styleBeforeOperation(operations, colorIndex, "font"), '31px "Rich Font"', "span font size was lost");
    assert.strictEqual(styleBeforeOperation(operations, colorIndex, "fillStyle"), "rgb(1,2,3)", "span color was lost");
    var second = textOperations(operations, "fillText", "Second")[0];
    var third = textOperations(operations, "fillText", "Third")[0];
    assert.ok(second.args[2] < third.args[2], "modern block/BR content did not produce separate canvas lines");
}

function ConsoleDualPreview_ModernEntityOnlyTextDecodesExactlyOnce() {
    function renderModernText(text) {
        var c = createConsole({ modernEditor: true });
        appendRichText(c.context.document, c.elements.templateEditor, text);
        resetDualCanvasOperations(c);
        c.context.renderPreview();
        return {
            serialized: c.api.buildSmartWatermarkFields().contentPattern,
            operations: snapshotPreviewOperations(c, "previewCanvas1")
        };
    }
    var ordinary = renderModernText("R&D");
    assert.strictEqual(ordinary.serialized, "R&amp;D");
    assert.ok(textOperations(ordinary.operations, "fillText", "R&D").length > 0, "entity-only modern text was not decoded");
    assert.strictEqual(textOperations(ordinary.operations, "fillText", "R&amp;D").length, 0, "serialized entity was drawn literally");
    var literalEntity = renderModernText("R&amp;D");
    assert.strictEqual(literalEntity.serialized, "R&amp;amp;D");
    assert.ok(textOperations(literalEntity.operations, "fillText", "R&amp;D").length > 0, "double-escaped modern text was not decoded exactly once");
    assert.strictEqual(textOperations(literalEntity.operations, "fillText", "R&amp;amp;D").length, 0, "serialized double escape was drawn literally");
    assert.strictEqual(textOperations(literalEntity.operations, "fillText", "R&D").length, 0, "modern text was decoded more than once");
}

function ConsoleDualPreview_LegacyRawTagsAndEntitiesStayLiteral() {
    var c = createConsole();
    var raw = "<b>text</b> & R&amp;D";
    c.elements.f_template.value = raw;
    resetDualCanvasOperations(c);
    c.context.renderPreview();
    assert.strictEqual(c.api.buildSmartWatermarkFields().contentPattern, raw, "legacy serializer changed raw text");
    var operations = snapshotPreviewOperations(c, "previewCanvas1");
    assert.ok(textOperations(operations, "fillText", raw).length > 0, "legacy raw tags/entities were not drawn literally");
    assert.strictEqual(textOperations(operations, "fillText", "text").length, 0, "legacy literal <b> was consumed as formatting");
    assert.strictEqual(textOperations(operations, "fillText", "R&D").length, 0, "legacy entity was decoded");
}

function ConsoleDualPreview_LegacyPlaceholderDoesNotEscapeRawDepartment() {
    var c = createConsole();
    c.elements.f_template.value = "<b>text</b> {dept}";
    c.elements.f_dept.value = "R&D";
    resetDualCanvasOperations(c);
    c.context.renderPreview();
    var operations = snapshotPreviewOperations(c, "previewCanvas1");
    assert.ok(textOperations(operations, "fillText", "<b>text</b> R&D").length > 0,
        "legacy placeholder department was HTML-escaped before raw rendering");
    assert.strictEqual(textOperations(operations, "fillText", "<b>text</b> R&amp;D").length, 0,
        "legacy raw department gained an entity");
}

function ConsoleDualPreview_ModernPlaceholderEscapesDepartmentBeforeEntityDecode() {
    function renderDepartment(department) {
        var c = createConsole({ modernEditor: true });
        appendRichText(c.context.document, c.elements.templateEditor, "{dept}");
        c.elements.f_dept.value = department;
        resetDualCanvasOperations(c);
        c.context.renderPreview();
        return snapshotPreviewOperations(c, "previewCanvas1");
    }
    var literalEntity = renderDepartment("R&amp;D");
    assert.ok(textOperations(literalEntity, "fillText", "R&amp;D").length > 0,
        "modern literal department entity was decoded instead of preserved");
    assert.strictEqual(textOperations(literalEntity, "fillText", "R&D").length, 0,
        "modern literal department was decoded more than its serialized form allows");
    var ordinary = renderDepartment("R&D");
    assert.ok(textOperations(ordinary, "fillText", "R&D").length > 0,
        "ordinary modern department was not rendered");
}

function optionValues(select) {
    var values = [];
    for (var i = 0; i < select.options.length; i++) values.push(select.options[i].value);
    return values;
}

function countPosts(server) {
    var posts = 0;
    for (var i = 0; i < server.requests.length; i++)
        if (server.requests[i].method === "POST") posts++;
    return posts;
}

// Task 4: #f_adaptiveScope/#f_adaptivePerf select local|global and fast|smart|eco as
// TOP-LEVEL policy fields (never visibleWatermark, never dual-preview style keys).
// Hydration whitelists fall back to local/smart; badge/screenshot/vault dispatches and
// the effective preview stay decoupled from dirty editor adaptive values; targeted
// dispatch uses the SAVED policy values; save-only keeps its saveOnly=1 route.
// Office-first watermark Task 1 adds #f_adaptiveIntervalMs (2000-60000, step 1000,
// default 6000): smart values round-trip through fill/build/save/dispatch/targeted/summary,
// fast/eco disable the input but retain the last smart value, and the effective summary
// shows the ACTUAL smart interval.
function Console_AdaptiveScopePerfControlsRoundTripAndStayDecoupled() {
    var c = createConsole();

    // (a) both selects exist with the exact option sets and local/smart defaults.
    var scope = c.elements.f_adaptiveScope;
    var perf = c.elements.f_adaptivePerf;
    assert.ok(scope && scope.tagName === "SELECT", "the console has no #f_adaptiveScope select");
    assert.ok(perf && perf.tagName === "SELECT", "the console has no #f_adaptivePerf select");
    assert.deepStrictEqual(optionValues(scope), ["local", "global"],
        "the adaptive scope option set is not local|global");
    assert.deepStrictEqual(optionValues(perf), ["fast", "smart", "eco"],
        "the adaptive perf option set is not fast|smart|eco");
    assert.strictEqual(scope.value, "local", "the adaptive scope default is not local");
    assert.strictEqual(perf.value, "smart", "the adaptive perf default is not smart");
    // Task 1: the smart interval number input exists with the exact bounds and default,
    // enabled while the perf select is smart.
    var interval = c.elements.f_adaptiveIntervalMs;
    assert.ok(interval && interval.tagName === "INPUT", "the console has no #f_adaptiveIntervalMs number input");
    assert.strictEqual(interval.getAttribute("type"), "number", "the smart interval input is not type=number");
    assert.strictEqual(interval.getAttribute("min"), "2000", "the smart interval min is not 2000");
    assert.strictEqual(interval.getAttribute("max"), "60000", "the smart interval max is not 60000");
    assert.strictEqual(interval.getAttribute("step"), "1000", "the smart interval step is not 1000");
    assert.strictEqual(interval.value, "6000", "the smart interval default is not 6000");
    assert.strictEqual(interval.disabled, false, "the smart interval starts disabled while perf is smart");

    // (b) hydration whitelist: valid server flat values map in, invalid or absent fall back.
    c.api.fillFormFromFlat(flatFixture({ adaptiveScope: "global", adaptivePerf: "eco" }));
    assert.strictEqual(c.elements.f_adaptiveScope.value, "global", "a valid flat adaptiveScope did not hydrate");
    assert.strictEqual(c.elements.f_adaptivePerf.value, "eco", "a valid flat adaptivePerf did not hydrate");
    c.api.fillFormFromFlat(flatFixture({ adaptiveScope: "near", adaptivePerf: "rapid" }));
    assert.strictEqual(c.elements.f_adaptiveScope.value, "local", "an invalid flat adaptiveScope did not fall back to local");
    assert.strictEqual(c.elements.f_adaptivePerf.value, "smart", "an invalid flat adaptivePerf did not fall back to smart");
    c.api.fillFormFromFlat(flatFixture({}));
    assert.strictEqual(c.elements.f_adaptiveScope.value, "local", "an absent flat adaptiveScope did not default to local");
    assert.strictEqual(c.elements.f_adaptivePerf.value, "smart", "an absent flat adaptivePerf did not default to smart");
    // Task 1: the interval hydration whitelist behaves the same way, and fast/eco
    // hydration disables the input while keeping the smart value.
    c.api.fillFormFromFlat(flatFixture({ adaptiveIntervalMs: 5000 }));
    assert.strictEqual(c.elements.f_adaptiveIntervalMs.value, "5000", "a valid flat adaptiveIntervalMs did not hydrate");
    assert.strictEqual(c.elements.f_adaptiveIntervalMs.disabled, false, "the smart interval stayed disabled after smart hydration");
    c.api.fillFormFromFlat(flatFixture({ adaptiveIntervalMs: 1999 }));
    assert.strictEqual(c.elements.f_adaptiveIntervalMs.value, "6000", "an out-of-range flat adaptiveIntervalMs did not fall back to 6000");
    c.api.fillFormFromFlat(flatFixture({ adaptiveIntervalMs: "bad" }));
    assert.strictEqual(c.elements.f_adaptiveIntervalMs.value, "6000", "a non-numeric flat adaptiveIntervalMs did not fall back to 6000");
    c.api.fillFormFromFlat(flatFixture({}));
    assert.strictEqual(c.elements.f_adaptiveIntervalMs.value, "6000", "an absent flat adaptiveIntervalMs did not default to 6000");
    c.api.fillFormFromFlat(flatFixture({ adaptivePerf: "fast", adaptiveIntervalMs: 5000 }));
    assert.strictEqual(c.elements.f_adaptivePerf.value, "fast", "a fast flat adaptivePerf did not hydrate");
    assert.strictEqual(c.elements.f_adaptiveIntervalMs.disabled, true, "the smart interval stayed enabled while perf is fast");
    assert.strictEqual(c.elements.f_adaptiveIntervalMs.value, "5000", "fast hydration lost the smart interval value");
    c.api.fillFormFromFlat(flatFixture({ adaptivePerf: "eco", adaptiveIntervalMs: 5000 }));
    assert.strictEqual(c.elements.f_adaptiveIntervalMs.disabled, true, "the smart interval stayed enabled while perf is eco");
    assert.strictEqual(c.elements.f_adaptiveIntervalMs.value, "5000", "eco hydration lost the smart interval value");
    c.api.fillFormFromFlat(flatFixture({ adaptivePerf: "smart", adaptiveIntervalMs: 5000 }));
    assert.strictEqual(c.elements.f_adaptivePerf.value, "smart", "a smart flat adaptivePerf did not hydrate");
    assert.strictEqual(c.elements.f_adaptiveIntervalMs.disabled, false, "the smart interval stayed disabled after smart hydration returned");
    assert.strictEqual(c.elements.f_adaptiveIntervalMs.value, "5000", "the return to smart lost the smart interval value");

    // (c) buildPolicyObject carries them TOP-LEVEL; visibleWatermark never sees them.
    c.elements.f_adaptiveScope.value = "global";
    var built = c.api.buildPolicyObject();
    assert.strictEqual(built.adaptiveScope, "global", "buildPolicyObject lost the top-level adaptiveScope");
    assert.strictEqual(built.adaptivePerf, "smart", "buildPolicyObject lost the top-level adaptivePerf");
    assert.strictEqual(built.adaptiveIntervalMs, 5000, "buildPolicyObject lost the top-level adaptiveIntervalMs");
    assert.ok(!Object.prototype.hasOwnProperty.call(built.visibleWatermark, "adaptiveScope"),
        "adaptiveScope was nested into visibleWatermark");
    assert.ok(!Object.prototype.hasOwnProperty.call(built.visibleWatermark, "adaptivePerf"),
        "adaptivePerf was nested into visibleWatermark");
    assert.ok(!Object.prototype.hasOwnProperty.call(built.visibleWatermark, "adaptiveIntervalMs"),
        "adaptiveIntervalMs was nested into visibleWatermark");
    assertNoForbiddenAliases(built);

    // Task 1: fast/eco disable the interval input but retain the last smart value; a
    // return to smart re-enables it with the value intact.
    c.elements.f_adaptivePerf.value = "fast";
    c.context.onStyleChange();
    assert.strictEqual(c.elements.f_adaptiveIntervalMs.disabled, true, "fast perf did not disable the smart interval input");
    assert.strictEqual(c.elements.f_adaptiveIntervalMs.value, "5000", "fast perf lost the smart interval value");
    c.elements.f_adaptivePerf.value = "eco";
    c.context.onStyleChange();
    assert.strictEqual(c.elements.f_adaptiveIntervalMs.disabled, true, "eco perf did not disable the smart interval input");
    assert.strictEqual(c.elements.f_adaptiveIntervalMs.value, "5000", "eco perf lost the smart interval value");
    c.elements.f_adaptivePerf.value = "smart";
    c.context.onStyleChange();
    assert.strictEqual(c.elements.f_adaptiveIntervalMs.disabled, false, "returning to smart did not re-enable the interval input");
    assert.strictEqual(c.elements.f_adaptiveIntervalMs.value, "5000", "returning to smart lost the smart interval value");

    // (d) save-only keeps its saveOnly=1 route and carries the adaptive values.
    c.context.savePolicyOnly();
    var savePost = c.server.lastPolicyPost();
    assert.ok(savePost, "the save-only route did not POST");
    assert.strictEqual(savePost.adaptiveScope, "global", "the save-only body lost adaptiveScope");
    assert.strictEqual(savePost.adaptivePerf, "smart", "the save-only body lost adaptivePerf");
    assert.strictEqual(savePost.adaptiveIntervalMs, 5000, "the save-only body lost adaptiveIntervalMs");
    var savePostPath = null;
    for (var d = c.server.requests.length - 1; d >= 0; d--)
        if (c.server.requests[d].method === "POST") { savePostPath = c.server.requests[d].path; break; }
    assert.ok(savePostPath && savePostPath.indexOf("/api/policies?saveOnly=1") === 0,
        "the save-only route lost its saveOnly=1 query: " + savePostPath);

    // (e) the ordinary dispatch uses the normal route (no saveOnly query).
    c.context.dispatchPolicy();
    var dispatchPost = c.server.lastPolicyPost();
    assert.ok(dispatchPost, "the dispatch route did not POST");
    assert.strictEqual(dispatchPost.adaptiveScope, "global", "the dispatch body lost adaptiveScope");
    assert.strictEqual(dispatchPost.adaptivePerf, "smart", "the dispatch body lost adaptivePerf");
    assert.strictEqual(dispatchPost.adaptiveIntervalMs, 5000, "the dispatch body lost adaptiveIntervalMs");
    var dispatchPostPath = null;
    for (var e = c.server.requests.length - 1; e >= 0; e--)
        if (c.server.requests[e].method === "POST") { dispatchPostPath = c.server.requests[e].path; break; }
    assert.strictEqual(dispatchPostPath, "/api/policies",
        "the ordinary dispatch did not use the normal route: " + dispatchPostPath);

    // (f) badge / screenshot / vault dispatches never carry the dirty editor adaptive values.
    c.elements.f_adaptiveScope.value = "local";
    c.elements.f_adaptivePerf.value = "eco";
    var postsBeforeDecoupled = countPosts(c.server);
    c.context.dispatchBadgePolicy();
    c.context.dispatchScreenshotPolicy();
    c.context.dispatchVaultPolicy();
    var allPosts = [];
    for (var i = 0; i < c.server.requests.length; i++)
        if (c.server.requests[i].method === "POST") allPosts.push(c.server.requests[i]);
    assert.strictEqual(allPosts.length, postsBeforeDecoupled + 3,
        "the three decoupled dispatches did not POST exactly three policies");
    for (var j = allPosts.length - 3; j < allPosts.length; j++) {
        assert.ok(!allPosts[j].body || !Object.prototype.hasOwnProperty.call(allPosts[j].body, "adaptiveScope"),
            "a badge/screenshot/vault dispatch carried adaptiveScope");
        assert.ok(!allPosts[j].body || !Object.prototype.hasOwnProperty.call(allPosts[j].body, "adaptivePerf"),
            "a badge/screenshot/vault dispatch carried adaptivePerf");
        assert.ok(!allPosts[j].body || !Object.prototype.hasOwnProperty.call(allPosts[j].body, "adaptiveIntervalMs"),
            "a badge/screenshot/vault dispatch carried adaptiveIntervalMs");
    }

    // (g) targeted dispatch uses the SAVED policy adaptive values, not the dirty editor.
    c.elements.tgtPolicy.value = built.id;
    c.elements.tgtScope.value = "PC-ADAPTIVE";
    c.elements.tgtWatermarkOverride.value = "inherit";
    c.context.dispatchTargeted();
    var targeted = c.server.lastPolicyPost();
    assert.strictEqual(targeted.targetScope, "PC-ADAPTIVE", "the targeted dispatch lost its scope");
    assert.strictEqual(targeted.adaptiveScope, "global",
        "the targeted dispatch used the dirty editor adaptiveScope instead of the saved policy");
    assert.strictEqual(targeted.adaptivePerf, "smart",
        "the targeted dispatch used the dirty editor adaptivePerf instead of the saved policy");
    assert.strictEqual(targeted.adaptiveIntervalMs, 5000,
        "the targeted dispatch used the dirty editor adaptiveIntervalMs instead of the saved policy");

    // (h) loading the saved policy round-trips the adaptive values back into the selects.
    c.context.applySavedPolicy(built.id, false);
    assert.strictEqual(c.elements.f_adaptiveScope.value, "global", "the saved adaptiveScope did not round-trip");
    assert.strictEqual(c.elements.f_adaptivePerf.value, "smart", "the saved adaptivePerf did not round-trip");
    assert.strictEqual(c.elements.f_adaptiveIntervalMs.value, "5000", "the saved adaptiveIntervalMs did not round-trip");
    assert.strictEqual(c.elements.f_adaptiveIntervalMs.disabled, false,
        "the saved smart perf did not re-enable the interval input");

    // (i) the effective preview displays the SERVER flat values and issues no mutation;
    // dirty editor adaptive values must not leak into the read-only preview.
    c.server.effective = {
        source: "targeted",
        policyName: "Targeted adaptive",
        policyId: built.id,
        scope: "device",
        rev: 7,
        hash: "abc",
        flat: flatFixture({ adaptiveScope: "global", adaptivePerf: "eco" })
    };
    c.elements.f_adaptiveScope.value = "local";
    c.elements.f_adaptivePerf.value = "fast";
    var postsBefore = countPosts(c.server);
    c.context.previewEffective();
    var effectiveHtml = c.elements.effResult.innerHTML;
    assert.ok(effectiveHtml.indexOf("全局") >= 0, "the effective preview omitted the server adaptive scope");
    assert.ok(effectiveHtml.indexOf("节能") >= 0, "the effective preview omitted the server adaptive perf");
    assert.ok(effectiveHtml.indexOf("局部") < 0,
        "the effective preview leaked the dirty editor adaptive scope");
    assert.ok(effectiveHtml.indexOf("快速") < 0,
        "the effective preview leaked the dirty editor adaptive perf");
    assert.strictEqual(countPosts(c.server), postsBefore, "the effective preview dispatched a mutation");

    // Task 1: the summary shows the ACTUAL smart interval (never the stale fixed 4000ms),
    // and the fixed fast/eco intervals stay labeled with their own values.
    c.server.effective = {
        source: "targeted",
        policyName: "Targeted adaptive",
        policyId: built.id,
        scope: "device",
        rev: 7,
        hash: "abc",
        flat: flatFixture({ adaptiveScope: "local", adaptivePerf: "smart", adaptiveIntervalMs: 5000 })
    };
    c.context.previewEffective();
    var smartHtml = c.elements.effResult.innerHTML;
    assert.ok(smartHtml.indexOf("智能 (5000ms)") >= 0, "the effective summary did not show the actual smart interval");
    assert.ok(smartHtml.indexOf("4000ms") < 0, "the effective summary showed the stale fixed 4000ms smart interval");
    c.server.effective = {
        source: "targeted",
        policyName: "Targeted adaptive",
        policyId: built.id,
        scope: "device",
        rev: 7,
        hash: "abc",
        flat: flatFixture({ adaptivePerf: "fast", adaptiveIntervalMs: 5000 })
    };
    c.context.previewEffective();
    var fastHtml = c.elements.effResult.innerHTML;
    assert.ok(fastHtml.indexOf("快速 (2000ms)") >= 0, "the effective summary did not show the fixed fast interval");
    assert.ok(fastHtml.indexOf("5000ms") < 0, "the effective summary showed the smart interval while perf is fast");

    // (j) the dual preview effective flat carries them, but they are NOT dual-preview style
    // keys: flipping the selects never changes the deterministic preview signature.
    var flatBefore = c.api.buildDualPreviewEffectiveFlat();
    assert.strictEqual(flatBefore.adaptiveScope, "local", "the dual preview flat lost adaptiveScope");
    assert.strictEqual(flatBefore.adaptivePerf, "fast", "the dual preview flat lost adaptivePerf");
    assert.strictEqual(flatBefore.adaptiveIntervalMs, 5000, "the dual preview flat lost adaptiveIntervalMs");
    var modelBefore = c.api.buildDualMonitorPreviewModel(flatBefore, null);
    c.elements.f_adaptiveScope.value = "global";
    c.elements.f_adaptivePerf.value = "eco";
    var modelAfter = c.api.buildDualMonitorPreviewModel(c.api.buildDualPreviewEffectiveFlat(), null);
    assert.strictEqual(modelAfter.signature, modelBefore.signature,
        "the adaptive selects changed the dual preview signature");
    assert.notStrictEqual(modelAfter.effectiveFlat.adaptiveScope, modelBefore.effectiveFlat.adaptiveScope,
        "flipping the select did not change the preview effective flat");
}

function Console_ServerEndpointRoundTripsAndNormalizes() {
    var c = createConsole();
    var input = c.elements.f_serverEndpoint;
    assert.ok(input && input.tagName === "INPUT", "the console has no #f_serverEndpoint input");
    assert.strictEqual(input.value, "", "the server endpoint default is not the empty no-change value");

    c.api.fillFormFromFlat(flatFixture({ serverEndpoint: "172.16.91.33:8888" }));
    assert.strictEqual(input.value, "172.16.91.33:8888", "a valid flat serverEndpoint did not hydrate");
    var built = c.api.buildPolicyObject();
    assert.strictEqual(built.serverEndpoint, "172.16.91.33:8888", "buildPolicyObject lost serverEndpoint");
    assert.ok(!Object.prototype.hasOwnProperty.call(built.visibleWatermark, "serverEndpoint"),
        "serverEndpoint was nested into visibleWatermark");
    var previewFlat = c.api.buildDualPreviewEffectiveFlat();
    assert.strictEqual(previewFlat.serverEndpoint, "172.16.91.33:8888",
        "the dual preview flat lost serverEndpoint");

    c.context.savePolicyOnly();
    var savePost = c.server.lastPolicyPost();
    assert.ok(savePost, "the server endpoint save did not POST");
    assert.strictEqual(savePost.serverEndpoint, "172.16.91.33:8888", "the save body lost serverEndpoint");

    c.server.effective = {
        source: "targeted", policyName: "Migration", policyId: built.id, scope: "device", rev: 8, hash: "abc",
        flat: flatFixture({ serverEndpoint: "172.16.91.33:8888" })
    };
    c.context.previewEffective();
    var effectiveHtml = c.elements.effResult.innerHTML;
    assert.ok(effectiveHtml.indexOf("服务器地址") >= 0, "the effective preview omitted the server endpoint row");
    assert.ok(effectiveHtml.indexOf("172.16.91.33:8888") >= 0, "the effective preview omitted the raw server endpoint");

    c.server.effective.flat = flatFixture({ serverEndpoint: "172.16.91.34" });
    c.context.previewEffective();
    var bareEffectiveHtml = c.elements.effResult.innerHTML;
    assert.ok(bareEffectiveHtml.indexOf("172.16.91.34") >= 0,
        "the effective preview omitted the bare host");
    assert.ok(bareEffectiveHtml.indexOf("172.16.91.34:8888") < 0,
        "the effective preview appended a port to the bare host");
    c.api.fillFormFromFlat(flatFixture({ serverEndpoint: "172.16.91.34" }));
    assert.strictEqual(input.value, "172.16.91.34", "a bare host did not hydrate verbatim");
    assert.strictEqual(c.api.buildPolicyObject().serverEndpoint, "172.16.91.34",
        "buildPolicyObject rewrote the bare host");
    assert.strictEqual(c.api.buildDualPreviewEffectiveFlat().serverEndpoint, "172.16.91.34",
        "the dual preview appended a port to the bare host");
    c.context.savePolicyOnly();
    assert.strictEqual(c.server.lastPolicyPost().serverEndpoint, "172.16.91.34",
        "the save body appended a port to the bare host");

    c.server.effective.flat = flatFixture({ serverEndpoint: "" });
    c.context.previewEffective();
    assert.ok(c.elements.effResult.innerHTML.indexOf("未迁移/默认") >= 0,
        "an empty effective server endpoint did not display the no-migration default");

    c.api.fillFormFromFlat(flatFixture({ serverEndpoint: "server.example.com:1" }));
    assert.strictEqual(c.api.buildPolicyObject().serverEndpoint, "server.example.com:1",
        "a hostname and the minimum port did not round-trip");
    c.elements.f_serverEndpoint.value = "server.example.com:65535";
    assert.strictEqual(c.api.buildPolicyObject().serverEndpoint, "server.example.com:65535",
        "the maximum port did not round-trip");
    c.elements.f_serverEndpoint.value = "";
    assert.strictEqual(c.api.buildPolicyObject().serverEndpoint, "", "an empty endpoint did not stay empty");

    var invalid = ["http://172.16.91.33:8888", "172.16.91.33:8888/path", " 172.16.91.33:8888",
        "172.16.91.33:8888 ", "172.16.91.33:0", "172.16.91.33:65536",
        "172.16.91.33:-1", "172.16.91.33:+8", "[::1]:8888", "host_name:8888", "host:port", ":8888"];
    for (var i = 0; i < invalid.length; i++) {
        c.elements.f_serverEndpoint.value = invalid[i];
        assert.strictEqual(c.api.buildPolicyObject().serverEndpoint, "",
            "an invalid server endpoint was not normalized to empty: " + invalid[i]);
        assert.strictEqual(c.elements.f_serverEndpoint.value, "",
            "save-time normalization did not write back the empty value: " + invalid[i]);
    }
    c.api.fillFormFromFlat(flatFixture({ serverEndpoint: "https://bad:8888" }));
    assert.strictEqual(c.elements.f_serverEndpoint.value, "", "an invalid flat endpoint hydrated into the editor");
}

function Console_DisplaysEffectiveTupleWithoutDispatchingPolicyChanges() {
    var c = createConsole();
    assert.ok(typeof c.api.refreshWatchStatus === "function",
        "the console did not expose a Watch status refresh entry (refreshWatchStatus)");
    var postsBefore = 0;
    for (var i = 0; i < c.server.requests.length; i++)
        if (c.server.requests[i].method === "POST") postsBefore++;

    c.api.refreshWatchStatus();

    var body = c.context.document.getElementById("watchOpsBody");
    assert.ok(body, "the console has no Watch ops render target (#watchOpsBody)");
    var html = String(body.innerHTML);
    // The read-only view renders the effective tuple and the Watch/fallback/identity-pending/replay states.
    assert.ok(html.indexOf("pol-default-01") >= 0, "the effective tuple policy id was not displayed");
    assert.ok(html.indexOf("sha256:4f1d") >= 0, "the effective tuple hash was not displayed");
    assert.ok(html.indexOf(">41<") >= 0 || html.indexOf("rev 41") >= 0 || html.indexOf("41") >= 0,
        "the effective rev was not displayed");
    assert.ok(html.indexOf("pendingDevices") >= 0 || (html.indexOf("2") >= 0 && html.indexOf("900") >= 0),
        "the pending Watch metrics were not displayed");
    assert.ok(html.indexOf("schedulerLag") >= 0 || html.indexOf("12") >= 0,
        "the scheduler lag metric was not displayed");
    assert.ok(html.indexOf("identity-pending") >= 0 || html.indexOf("identityPending") >= 0 || html.indexOf("1") >= 0,
        "the identity-pending state was not displayed");
    assert.ok(html.indexOf("replay") >= 0, "the replay state was not displayed");
    assert.ok(html.indexOf("120000") < 0 && html.indexOf("999999999") < 0,
        "the Watch status view invented a metric value absent from the fixture");

    // ZERO policy mutations dispatched: every request the view issued was a read-only GET,
    // and the only route it touched is /api/watch/status.
    var posts = 0;
    var watchStatusGets = 0;
    for (var j = 0; j < c.server.requests.length; j++) {
        if (c.server.requests[j].method === "POST") {
            posts++;
        } else {
            assert.strictEqual(c.server.requests[j].method, "GET",
                "the Watch status view issued a non-GET request: " + c.server.requests[j].path);
            if (c.server.requests[j].path.indexOf("/api/watch/status") === 0) watchStatusGets++;
        }
    }
    assert.strictEqual(posts, postsBefore,
        "the Watch status view dispatched a policy mutation (" + posts + " POSTs)");
    assert.ok(watchStatusGets >= 1, "the Watch status view did not fetch /api/watch/status");
    // The lastPolicyPost helper agrees: no unsaved policy was pushed anywhere.
    assert.strictEqual(c.server.lastPolicyPost(), null,
        "the Watch status view dispatched an unsaved policy save");
}

function workspaceSection(name) {
    var match = new RegExp('<section\\b[^>]*\\bid="tab-' + name + '"[^>]*>[\\s\\S]*?</section>', "i").exec(MARKUP);
    return match ? match[0] : "";
}

function workspaceRequestCount(c, prefix) {
    var count = 0;
    for (var i = 0; i < c.server.requests.length; i++) {
        if (c.server.requests[i].path.indexOf(prefix) === 0) count++;
    }
    return count;
}

function workspaceTotalRequestCount(c, prefix) {
    var count = workspaceRequestCount(c, prefix);
    var pending = c.pendingXHRPaths();
    for (var i = 0; i < pending.length; i++) if (pending[i].indexOf(prefix) === 0) count++;
    return count;
}

function workspaceActiveNav(c) {
    var buttons = c.context.document.getElementsByTagName("button");
    var active = [];
    for (var i = 0; i < buttons.length; i++) {
        if (buttons[i].className.indexOf("tab-btn") >= 0 && buttons[i].className.indexOf("active") >= 0) {
            active.push(buttons[i].getAttribute("data-tab"));
        }
    }
    return active;
}

function Workspace_InventoryHasUniqueCardsAndSingletons() {
    var allIds = {};
    var idPattern = /<([A-Za-z][A-Za-z0-9]*)\b[^>]*\bid="([^"]+)"[^>]*>/g;
    var match;
    var businessCards = [];
    while ((match = idPattern.exec(MARKUP))) {
        var id = match[2];
        allIds[id] = (allIds[id] || 0) + 1;
        var classes = " " + attribute(match[0], "class") + " ";
        if (classes.indexOf(" card ") >= 0) businessCards.push(id);
    }
    for (var uniqueId in allIds) {
        if (Object.prototype.hasOwnProperty.call(allIds, uniqueId)) {
            assert.strictEqual(allIds[uniqueId], 1, "DOM id is not unique: " + uniqueId);
        }
    }

    var expectations = [
        ["overview", ["card-shotcur"]],
        ["policy", ["card-basic", "card-tile", "badgeCard", "card-preview", "card-saved", "card-targeted", "card-effprev", "card-history"]],
        ["capture", ["card-shotctrl", "card-vault"]],
        ["fleet", ["card-fleet", "card-groups"]],
        ["audit", ["card-audit", "clientErrCard"]],
        ["logs", ["card-logs"]],
        ["deploy", ["card-deploy", "card-watchops", "card-protect"]],
        ["settings", ["card-admins", "card-faq"]]
    ];
    var expectedCards = [];
    for (var i = 0; i < expectations.length; i++) {
        var pane = expectations[i][0];
        var source = workspaceSection(pane);
        assert.ok(source, "missing pane #tab-" + pane);
        for (var j = 0; j < expectations[i][1].length; j++) {
            var cardId = expectations[i][1][j];
            expectedCards.push(cardId);
            assert.ok(source.indexOf('id="' + cardId + '"') >= 0,
                cardId + " is not owned by #tab-" + pane);
            assert.strictEqual(allIds[cardId], 1, cardId + " was cloned or removed");
        }
    }
    expectedCards.sort();
    businessCards.sort();
    assert.strictEqual(businessCards.length, 21, "the console must contain exactly 21 business cards");
    assert.deepStrictEqual(businessCards, expectedCards, "a business card has no unique workspace owner");

    var singletons = ["bootGate", "banner", "previewZoomMask", "loginMask"];
    var sections = ["overview", "policy", "capture", "fleet", "audit", "logs", "deploy", "settings"];
    for (var k = 0; k < singletons.length; k++) {
        assert.strictEqual(allIds[singletons[k]], 1, singletons[k] + " must be a global singleton");
        for (var s = 0; s < sections.length; s++) {
            assert.ok(workspaceSection(sections[s]).indexOf('id="' + singletons[k] + '"') < 0,
                singletons[k] + " was moved inside #tab-" + sections[s]);
        }
    }
    var overview = workspaceSection("overview");
    var fleet = workspaceSection("fleet");
    var metrics = ["mTotal", "mOnline", "mAlert", "mCompliant"];
    for (var m = 0; m < metrics.length; m++) {
        assert.ok(overview.indexOf('id="' + metrics[m] + '"') >= 0, metrics[m] + " is not in overview");
        assert.ok(fleet.indexOf('id="' + metrics[m] + '"') < 0, metrics[m] + " remains duplicated in fleet");
    }
}

function Workspace_ShellRoutesOverviewAndSettings() {
    var c = createConsole();
    requireFunction(c.api.workspaceForTab, "workspaceForTab");
    requireFunction(c.api.restoreTabFromHash, "restoreTabFromHash");
    requireFunction(c.api.tick, "tick");
    assert.ok(c.api.WORKSPACE_NAV && c.api.WORKSPACE_NAV.length === 8,
        "WORKSPACE_NAV must describe exactly eight primary workspaces");
    var expectedNav = [
        ["overview", "安全概览"],
        ["policy", "策略管理"],
        ["fleet", "终端与分组"],
        ["org", "组织架构"],
        ["audit", "审计与日志"],
        ["capture", "截图与存证"],
        ["deploy", "部署与 Watch"],
        ["settings", "管理员设置"]
    ];
    var navIds = [];
    var navLabels = [];
    for (var i = 0; i < c.api.WORKSPACE_NAV.length; i++) {
        navIds.push(c.api.WORKSPACE_NAV[i].id);
        navLabels.push(c.api.WORKSPACE_NAV[i].label);
    }
    assert.deepStrictEqual(navIds, expectedNav.map(function (entry) { return entry[0]; }));
    assert.deepStrictEqual(navLabels, expectedNav.map(function (entry) { return entry[1]; }));
    var visibleIds = [];
    var visibleLabels = [];
    var navButtons = c.context.document.getElementsByTagName("button");
    for (var b = 0; b < navButtons.length; b++) {
        if ((" " + navButtons[b].className + " ").indexOf(" tab-btn ") >= 0) {
            visibleIds.push(navButtons[b].getAttribute("data-tab"));
            visibleLabels.push(navButtons[b].innerHTML);
        }
    }
    assert.deepStrictEqual(visibleIds, navIds, "visible workspace buttons do not match WORKSPACE_NAV order");
    assert.deepStrictEqual(visibleLabels, navLabels, "visible workspace labels do not match the approved names");
    assert.strictEqual(c.api.workspaceForTab("logs"), "audit", "logs must share the audit workspace");
    assert.strictEqual(c.api.workspaceForTab("audit"), "audit");
    assert.strictEqual(c.api.workspaceForTab("settings"), "settings");

    assert.ok(workspaceSection("overview").indexOf("<button") < 0, "overview contains a business action button");
    assert.ok(workspaceSection("overview").indexOf("<input") < 0, "overview contains a business input");
    assert.ok(workspaceSection("overview").indexOf("<select") < 0, "overview contains a business selector");
    c.context.switchTab("overview");
    assert.ok(c.elements["tab-overview"].className.indexOf("active") >= 0, "overview pane did not activate");
    assert.deepStrictEqual(workspaceActiveNav(c), ["overview"], "overview nav did not activate uniquely");
    assert.strictEqual(workspaceRequestCount(c, "/api/summary?"), 1, "overview did not call the existing summary source");
    assert.strictEqual(workspaceRequestCount(c, "/api/clients?"), 1, "overview did not call the existing fleet source");
    assert.strictEqual(String(c.elements.mTotal.innerHTML), "7", "overview did not render loaded managed count");
    assert.strictEqual(String(c.elements.mOnline.innerHTML), "5", "overview did not render loaded online count");
    assert.strictEqual(String(c.elements.mAlert.innerHTML), "2", "overview did not render loaded alert count");
    assert.strictEqual(String(c.elements.mCompliant.innerHTML), "4", "overview did not render loaded compliant count");
    assert.strictEqual(c.elements.currentShotChip.innerHTML, "截图强制水印", "overview did not render the loaded screenshot policy");
    for (var p = 0; p < c.server.requests.length; p++) {
        assert.notStrictEqual(c.server.requests[p].method, "POST", "overview dispatched a business mutation");
    }

    c.context.switchTab("settings");
    assert.ok(c.elements["tab-settings"].className.indexOf("active") >= 0, "settings pane did not activate");
    assert.deepStrictEqual(workspaceActiveNav(c), ["settings"], "settings nav did not activate uniquely");
    assert.strictEqual(workspaceRequestCount(c, "/api/admin/list"), 1, "settings did not call refreshAdmins");
    assert.ok(c.elements.adminList.innerHTML.indexOf("admin") >= 0, "settings did not render the loaded admin account");
    assert.ok(workspaceSection("settings").indexOf('id="card-faq"') >= 0, "settings lost the FAQ");
    assert.ok(workspaceSection("settings").indexOf("终端与分组") >= 0, "FAQ still lacks the approved fleet workspace name");
    assert.ok(workspaceSection("settings").indexOf("截图与存证") >= 0, "FAQ still lacks the approved capture workspace name");
    assert.ok(workspaceSection("settings").indexOf("终端管理") < 0, "FAQ retains the old 终端管理 link name");
    assert.ok(workspaceSection("settings").indexOf("截图管控") < 0, "FAQ retains the old 截图管控 link name");

    var auditSection = workspaceSection("audit");
    var logsSection = workspaceSection("logs");
    assert.ok(auditSection.indexOf("switchAuditView('events')") >= 0 && auditSection.indexOf("switchAuditView('client')") >= 0 && auditSection.indexOf("switchAuditView('logs')") >= 0,
        "audit pane lacks navigation to events, client errors, and logs");
    assert.ok(logsSection.indexOf("switchAuditView('events')") >= 0 && logsSection.indexOf("switchAuditView('client')") >= 0 && logsSection.indexOf("switchAuditView('logs')") >= 0,
        "logs pane lacks navigation back to events and client errors");
    c.context.switchTab("logs");
    assert.ok(c.elements["tab-logs"].className.indexOf("active") >= 0, "logs sub-route did not activate its pane");
    assert.deepStrictEqual(workspaceActiveNav(c), ["audit"], "logs did not highlight 审计与日志");
    c.context.switchTab("audit");
    assert.deepStrictEqual(workspaceActiveNav(c), ["audit"], "audit did not highlight 审计与日志");

    c.context.switchTab("overview");
    c.server.requests.length = 0;
    c.api.tick();
    assert.strictEqual(workspaceRequestCount(c, "/api/summary?"), 1, "overview tick did not refresh summary");
    assert.strictEqual(workspaceRequestCount(c, "/api/clients?"), 1, "overview tick did not refresh fleet");
    c.server.requests.length = 0;
    c.context.document.hidden = true;
    c.api.tick();
    assert.strictEqual(c.server.requests.length, 0, "hidden overview continued polling");
}

function Workspace_HashRestoreNeverIncludesSensitiveFilters() {
    var c = createConsole();
    requireFunction(c.api.restoreTabFromHash, "restoreTabFromHash");
    var valid = ["overview", "policy", "fleet", "audit", "logs", "capture", "deploy", "settings"];
    for (var i = 0; i < valid.length; i++) {
        c.context.location.hash = "#" + valid[i];
        assert.strictEqual(c.api.restoreTabFromHash(), valid[i], "valid route was rejected: " + valid[i]);
        assert.strictEqual(c.context.location.hash, "#" + valid[i], "valid route hash was changed");
        assert.ok(c.elements["tab-" + valid[i]].className.indexOf("active") >= 0,
            "valid route did not activate #tab-" + valid[i]);
        assert.deepStrictEqual(workspaceActiveNav(c), [c.api.workspaceForTab(valid[i])],
            "valid route activated the wrong primary workspace: " + valid[i]);
    }

    c.elements.fleetQ.value = "device-query-secret";
    c.elements.auditQ.value = "evidence-query-secret";
    c.elements.logQ.value = "log-query-secret";
    c.context.switchTab("fleet");
    assert.strictEqual(c.context.location.hash, "#fleet", "switchTab serialized a fleet filter into the hash");

    var rejected = [
        "fleet?deviceId=PC-SECRET-01",
        "audit?user=alice@example.com",
        "fleet?ip=172.16.91.29",
        "logs?q=password-reset",
        "audit?evidenceId=NG_SECRET_EVIDENCE",
        "overview?query=confidential",
        "settings?admin=root",
        "policy/fleet"
    ];
    for (var j = 0; j < rejected.length; j++) {
        c.context.location.hash = "#" + rejected[j];
        assert.strictEqual(c.api.restoreTabFromHash(), "overview", "sensitive/invalid hash was accepted: " + rejected[j]);
        assert.strictEqual(c.context.location.hash, "#overview", "sensitive hash was not replaced: " + rejected[j]);
        assert.ok(c.elements["tab-overview"].className.indexOf("active") >= 0, "invalid hash did not fall back to overview");
        assert.strictEqual(c.elements.fleetQ.value, "device-query-secret", "hash restore changed the fleet filter");
        assert.strictEqual(c.elements.auditQ.value, "evidence-query-secret", "hash restore changed the audit filter");
        assert.strictEqual(c.elements.logQ.value, "log-query-secret", "hash restore changed the log filter");
    }
    c.context.location.hash = "";
    assert.strictEqual(c.api.restoreTabFromHash(), "overview", "empty hash did not select overview");
    assert.strictEqual(c.context.location.hash, "#overview");
}

function Workspace_HashChangeRestoresBackForwardWithoutDuplicateRefresh() {
    var c = createConsole();
    requireFunction(c.listeners.hashchange && c.listeners.hashchange[0], "window hashchange listener");

    c.context.switchTab("logs");
    assert.strictEqual(workspaceRequestCount(c, "/api/logs?"), 1, "direct logs navigation did not load once");
    c.emit("hashchange");
    assert.strictEqual(workspaceRequestCount(c, "/api/logs?"), 1,
        "switchTab hash write caused a duplicate logs refresh");

    c.context.location.hash = "#audit";
    c.emit("hashchange");
    assert.ok(c.elements["tab-audit"].className.indexOf("active") >= 0, "Back-style event did not restore audit pane");
    assert.ok(c.elements["tab-logs"].className.indexOf("active") < 0, "Back-style event left logs pane active");
    assert.deepStrictEqual(workspaceActiveNav(c), ["audit"], "Back-style audit restored the wrong parent nav");

    c.context.location.hash = "#logs";
    c.emit("hashchange");
    assert.ok(c.elements["tab-logs"].className.indexOf("active") >= 0, "Forward-style event did not restore logs pane");
    assert.ok(c.elements["tab-audit"].className.indexOf("active") < 0, "Forward-style event left audit pane active");
    assert.deepStrictEqual(workspaceActiveNav(c), ["audit"], "Forward-style logs did not highlight the audit parent");

    c.context.location.hash = "#fleet";
    c.emit("hashchange");
    assert.ok(c.elements["tab-fleet"].className.indexOf("active") >= 0, "hashchange did not restore fleet pane");
    assert.deepStrictEqual(workspaceActiveNav(c), ["fleet"], "hashchange restored the wrong fleet parent nav");

    var legacy = createConsole({ legacyEvents: true });
    requireFunction(legacy.listeners.onhashchange && legacy.listeners.onhashchange[0], "attachEvent onhashchange listener");
    legacy.context.location.hash = "#logs";
    legacy.emit("onhashchange");
    assert.ok(legacy.elements["tab-logs"].className.indexOf("active") >= 0,
        "attachEvent fallback did not restore logs pane");
    assert.deepStrictEqual(workspaceActiveNav(legacy), ["audit"],
        "attachEvent fallback did not highlight the audit parent");
}

function assertInitialWorkspaceRequests(c) {
    var seen = {};
    for (var i = 0; i < c.server.requests.length; i++) {
        var request = c.server.requests[i];
        assert.strictEqual(request.method, "GET", "initial deep link issued a mutation: " + request.path);
        var key = request.path.replace(/[?&]t=[0-9]+/g, "");
        assert.ok(!seen[key], "initial deep link duplicated GET " + key);
        seen[key] = true;
    }
}

function loadInitialWorkspace(route, deferredXHR) {
    var c = createConsole({ authenticated: true, deferredXHR: deferredXHR === true });
    c.context.location.hash = "#" + route;
    requireFunction(c.listeners.load && c.listeners.load[0], "window load listener");
    c.emit("load");
    return c;
}

function Workspace_InitialDeepLinksLoadExactlyOnce() {
    var logs = loadInitialWorkspace("logs");
    assert.strictEqual(workspaceRequestCount(logs, "/api/logs?"), 1,
        "initial #logs did not immediately refresh logs exactly once");
    assert.deepStrictEqual(workspaceActiveNav(logs), ["audit"], "initial #logs did not highlight its parent");
    logs.flushTimeouts();
    assert.strictEqual(workspaceRequestCount(logs, "/api/logs?"), 1, "initial #logs repeated the logs request");
    assertInitialWorkspaceRequests(logs);

    var deploy = loadInitialWorkspace("deploy");
    assert.strictEqual(workspaceRequestCount(deploy, "/api/watch/status"), 1,
        "initial #deploy did not immediately refresh Watch exactly once");
    assert.deepStrictEqual(workspaceActiveNav(deploy), ["deploy"], "initial #deploy did not highlight its parent");
    deploy.flushTimeouts();
    assert.strictEqual(workspaceRequestCount(deploy, "/api/watch/status"), 1,
        "initial #deploy repeated the Watch request");
    assertInitialWorkspaceRequests(deploy);

    var fleet = loadInitialWorkspace("fleet");
    assert.strictEqual(workspaceRequestCount(fleet, "/api/groups?"), 1,
        "initial #fleet did not immediately refresh groups exactly once");
    assert.deepStrictEqual(workspaceActiveNav(fleet), ["fleet"], "initial #fleet did not highlight its parent");
    fleet.flushTimeouts();
    assert.strictEqual(workspaceRequestCount(fleet, "/api/clients?"), 1,
        "initial #fleet did not retain the single baseline fleet load");
    assert.strictEqual(workspaceRequestCount(fleet, "/api/groups?"), 1,
        "initial #fleet repeated the groups request");
    assertInitialWorkspaceRequests(fleet);

    var settings = loadInitialWorkspace("settings", true);
    assert.strictEqual(workspaceTotalRequestCount(settings, "/api/admin/list"), 1,
        "initial #settings did not immediately load administrators: " + JSON.stringify({
            hash: settings.context.location.hash,
            status: settings.elements.workspaceStatusText.innerHTML,
            requests: settings.server.requests,
            pending: settings.pendingXHRPaths()
        }));
    assert.ok(String(settings.elements.workspaceStatusText.innerHTML).indexOf("正在加载") >= 0,
        "initial #settings displayed ready before the admin response");
    assert.ok(flushWorkspaceXHRPath(settings, "/api/admin/list"), "immediate admin response was not delivered");
    assert.strictEqual(workspaceTotalRequestCount(settings, "/api/admin/list"), 1);
    assert.ok(String(settings.elements.workspaceStatusText.innerHTML).indexOf("数据已更新") >= 0,
        "initial #settings did not become ready after the immediate admin response");
    settings.flushTimeouts();
    assert.strictEqual(workspaceTotalRequestCount(settings, "/api/admin/list"), 1,
        "initial #settings duplicated the delayed admin load after the immediate response");
    flushAllWorkspaceXHR(settings);
    assert.ok(String(settings.elements.workspaceStatusText.innerHTML).indexOf("数据已更新") >= 0,
        "initial #settings did not become ready after the real admin response");
    assertInitialWorkspaceRequests(settings);
}

function workspaceCard(pane, cardId) {
    var section = workspaceSection(pane);
    var needle = '<div class="card" id="' + cardId + '">';
    var start = section.indexOf(needle);
    if (start < 0) return "";
    var next = section.indexOf('<div class="card" id="', start + needle.length);
    var end = section.indexOf("</section>", start + needle.length);
    if (next >= 0 && next < end) end = next;
    return section.substring(start, end);
}

function assertWatchOnlyRequests(c, expected, label) {
    assert.strictEqual(c.server.requests.length, expected,
        label + " issued an unexpected request count: " + JSON.stringify(c.server.requests));
    for (var i = 0; i < c.server.requests.length; i++) {
        assert.strictEqual(c.server.requests[i].method, "GET", label + " issued a mutation");
        assert.strictEqual(c.server.requests[i].path, "/api/watch/status",
            label + " read a route other than /api/watch/status");
    }
}

function assertWatchStatusRendered(c, label) {
    var html = String(c.elements.watchOpsBody.innerHTML || "");
    assert.ok(html.indexOf("pol-default-01") >= 0, label + " did not render the effective policy id");
    assert.ok(html.indexOf("sha256:4f1d") >= 0, label + " did not render the effective hash");
    assert.ok(html.indexOf("pendingDevices") >= 0, label + " did not render Watch pending metrics");
    assert.ok(html.indexOf("identity-pending") >= 0, label + " did not render identity-pending state");
    assert.ok(html.indexOf("replay") >= 0, label + " did not render replay state");
}

function fireThirtySecondIntervals(c) {
    var timers = c.intervals.slice();
    var fired = 0;
    for (var i = 0; i < timers.length; i++) {
        if (timers[i].delay === 30000) {
            assert.ok(typeof timers[i].callback === "function", "a 30-second interval did not retain its callback");
            fired++;
            timers[i].callback();
        }
    }
    assert.ok(fired > 0, "no executable 30-second interval was registered");
}

function Deploy_WatchReadonlyAndAdminActionsRemainSeparated() {
    var deploy = workspaceSection("deploy");
    var settings = workspaceSection("settings");
    assert.ok(deploy, "deploy workspace is missing");
    assert.ok(settings, "settings workspace is missing");

    var deployCards = ["card-deploy", "card-watchops", "card-protect"];
    var previous = -1;
    for (var i = 0; i < deployCards.length; i++) {
        var id = deployCards[i];
        var position = deploy.indexOf('id="' + id + '"');
        assert.ok(position > previous, "deploy cards are missing or out of order at " + id);
        previous = position;
        assert.strictEqual((MARKUP.match(new RegExp('id="' + id + '"', "g")) || []).length, 1,
            id + " was cloned or removed");
    }
    assert.strictEqual((deploy.match(/<div class="card" id="/g) || []).length, 3,
        "deploy owns cards beyond deployment, Watch, and protection");
    assert.strictEqual((settings.match(/<div class="card" id="/g) || []).length, 2,
        "settings must own only administrator and FAQ cards");
    assert.ok(settings.indexOf('id="card-admins"') >= 0 && settings.indexOf('id="card-faq"') >= 0,
        "settings lost administrator or FAQ ownership");
    assert.strictEqual((MARKUP.match(/id="card-admins"/g) || []).length, 1,
        "administrator card was cloned");
    assert.strictEqual((MARKUP.match(/id="card-faq"/g) || []).length, 1,
        "FAQ card was cloned");
    var adminControls = ["adminAdd(", "adminChangePw(", "refreshAdmins(", "adminNewUser", "adminNewPass", "pwOld", "pwNew"];
    for (var a = 0; a < adminControls.length; a++) {
        assert.ok(deploy.indexOf(adminControls[a]) < 0,
            "deploy exposes administrator action or identity control " + adminControls[a]);
    }

    var deploymentCard = workspaceCard("deploy", "card-deploy");
    var steps = /<ol class="steps">([\s\S]*?)<\/ol>/.exec(deploymentCard);
    assert.ok(steps, "deployment instructions are not a semantic numbered timeline");
    assert.strictEqual((steps[1].match(/<li>/g) || []).length, 4,
        "deployment timeline must contain compile, start, install, and verify steps");
    var deploymentText = ["编译服务端与客户端", "启动服务端", "终端安装", "验证",
        "build_all.bat", "start_server.cmd", "install.cmd", "WatermarkServer.exe",
        "WatermarkClient.exe", "服务监督会话进程"];
    for (var d = 0; d < deploymentText.length; d++) {
        assert.ok(deploymentCard.indexOf(deploymentText[d]) >= 0,
            "deployment timeline lost " + deploymentText[d]);
    }
    var retiredClientNames = ["WatermarkOverlay.exe", "WatermarkGuard.exe", "WatermarkService.exe"];
    for (var retired = 0; retired < retiredClientNames.length; retired++) {
        assert.ok(HTML.indexOf(retiredClientNames[retired]) < 0,
            "console retains retired client executable " + retiredClientNames[retired]);
    }
    assert.ok(deploymentCard.indexOf('<a href="#fleet">终端与分组</a>') >= 0,
        "deployment verification does not link to the fleet workspace");
    assert.ok(deploy.indexOf("终端管理") < 0, "deploy retains the old 终端管理 workspace name");
    assert.ok(deploy.indexOf("截图管控") < 0, "deploy retains the old 截图管控 workspace name");

    var watchCard = workspaceCard("deploy", "card-watchops");
    assert.ok(watchCard.indexOf("只读") >= 0, "Watch is not identified as a read-only status block");
    assert.ok(watchCard.indexOf('<tbody id="watchOpsBody">') >= 0, "Watch lost its real render target");
    assert.strictEqual((watchCard.match(/<button\b/g) || []).length, 1,
        "Watch must expose only the immediate refresh button");
    assert.ok(/<button\b[^>]*id="watchOpsRefreshBtn"[^>]*onclick="refreshWatchStatus\(\)"[^>]*>立即刷新<\/button>/.test(watchCard),
        "Watch immediate refresh button does not invoke the existing read-only loader");
    assert.ok(!/<(?:input|select|textarea|form|a)\b/i.test(watchCard),
        "Watch contains an edit, dispatch, or identity control");
    assert.ok(watchCard.toLowerCase().indexOf("contenteditable") < 0,
        "Watch contains an editable status region");

    var protectCard = workspaceCard("deploy", "card-protect");
    var protectionText = ["WatermarkClient.exe", "--service", "--session", "单 exe 双模式", "服务监督",
        "卸载保护", "uninstall.cmd", "合规提示", "法务"];
    for (var p = 0; p < protectionText.length; p++) {
        assert.ok(protectCard.indexOf(protectionText[p]) >= 0,
            "bottom protection card lost " + protectionText[p]);
    }
    var retiredTopologyText = ["三方互保", "三角互护", "双重复活"];
    for (var topology = 0; topology < retiredTopologyText.length; topology++) {
        assert.ok(deploy.indexOf(retiredTopologyText[topology]) < 0,
            "deploy retains retired three-process topology text " + retiredTopologyText[topology]);
    }
    assert.ok(settings.indexOf('<a href="#fleet">终端与分组</a>') >= 0,
        "FAQ does not link to #fleet with the new workspace name");
    assert.ok(settings.indexOf('<a href="#capture">截图与存证</a>') >= 0,
        "FAQ does not link to #capture with the new workspace name");
    assert.ok(settings.indexOf("终端管理") < 0, "settings retains the old 终端管理 workspace name");
    assert.ok(settings.indexOf("截图管控") < 0, "settings retains the old 截图管控 workspace name");

    var c = loadInitialWorkspace("deploy");
    assert.strictEqual(workspaceRequestCount(c, "/api/watch/status"), 1,
        "initial deploy route did not refresh Watch exactly once");
    for (var initial = 0; initial < c.server.requests.length; initial++) {
        assert.strictEqual(c.server.requests[initial].method, "GET", "initial deploy route dispatched a mutation");
    }
    assertWatchStatusRendered(c, "initial deploy refresh");

    c.context.switchTab("overview");
    c.server.requests.length = 0;
    c.context.switchTab("deploy");
    assertWatchOnlyRequests(c, 1, "opening deploy");
    assertWatchStatusRendered(c, "opening deploy");

    c.server.requests.length = 0;
    var refreshHandler = c.elements.watchOpsRefreshBtn.getAttribute("onclick");
    assert.ok(refreshHandler, "Watch immediate refresh has no executable onclick handler");
    vm.runInContext(refreshHandler, c.context);
    assertWatchOnlyRequests(c, 1, "immediate Watch refresh");
    assertWatchStatusRendered(c, "immediate Watch refresh");

    c.server.requests.length = 0;
    fireThirtySecondIntervals(c);
    assertWatchOnlyRequests(c, 1, "visible deploy 30-second polling");
    assertWatchStatusRendered(c, "visible deploy 30-second polling");

    c.context.document.hidden = true;
    c.server.requests.length = 0;
    fireThirtySecondIntervals(c);
    assertWatchOnlyRequests(c, 0, "hidden deploy 30-second polling");

    c.context.document.hidden = false;
    c.context.switchTab("overview");
    c.server.requests.length = 0;
    fireThirtySecondIntervals(c);
    assertWatchOnlyRequests(c, 0, "inactive deploy 30-second polling");
}

function auditHasActiveClass(el) {
    return !!(el && (" " + String(el.className || "") + " ").indexOf(" active ") >= 0);
}

function auditViewButtons(c, view) {
    var matches = [];
    var buttons = c.context.document.getElementsByTagName("button");
    for (var i = 0; i < buttons.length; i++) {
        if (buttons[i].getAttribute("data-audit-view") === view) matches.push(buttons[i]);
    }
    return matches;
}

function assertAuditViewState(c, activeView) {
    assert.strictEqual(c.api.auditViewState.current, activeView, "wrong current audit subview");
    var views = ["events", "client", "logs"];
    for (var i = 0; i < views.length; i++) {
        var view = views[i];
        var selected = view === activeView;
        var buttons = auditViewButtons(c, view);
        assert.strictEqual(buttons.length, 2, "expected the two existing audit panes to share synchronized " + view + " navigation");
        for (var b = 0; b < buttons.length; b++) {
            assert.strictEqual(buttons[b].getAttribute("role"), "tab", "audit subview button lost its tab role");
            assert.strictEqual(buttons[b].getAttribute("aria-controls"), view === "logs" ? "tab-logs" : "audit-" + view,
                "wrong aria-controls for audit subview " + view);
            assert.strictEqual(buttons[b].getAttribute("aria-selected"), selected ? "true" : "false",
                "wrong aria-selected for audit subview " + view);
            assert.strictEqual(auditHasActiveClass(buttons[b]), selected, "wrong active class for audit subview " + view);
        }
        if (view !== "logs") {
            var panel = c.elements["audit-" + view];
            assert.ok(panel, "missing audit subview #audit-" + view);
            assert.strictEqual(panel.tagName, "DIV", "audit subviews must be DIV wrappers, not duplicate SECTION panes");
            assert.strictEqual(panel.getAttribute("role"), "tabpanel");
            assert.strictEqual(auditHasActiveClass(panel), selected, "wrong panel active class for " + view);
            assert.strictEqual(panel.getAttribute("aria-hidden"), selected ? "false" : "true", "wrong aria-hidden for " + view);
        }
    }
    assert.strictEqual(auditHasActiveClass(c.elements["tab-audit"]), activeView !== "logs", "events/client must own #tab-audit");
    assert.strictEqual(auditHasActiveClass(c.elements["tab-logs"]), activeView === "logs", "logs must own #tab-logs");
    assert.deepStrictEqual(workspaceActiveNav(c), ["audit"], "audit subview did not uniquely highlight its parent");
    assert.strictEqual(c.api.logsTabActive(), activeView === "logs", "logsTabActive ignored subview state or its actual pane");
}

function Audit_ParentAndSubviewsShareOneNavigationEntry() {
    var c = createConsole();
    requireFunction(c.api.switchAuditView, "switchAuditView");
    requireFunction(c.api.logsTabActive, "logsTabActive");
    assert.ok(c.api.auditViewState, "auditViewState was not exported");
    assert.strictEqual(c.api.auditViewState.current, "events", "audit must default to events");

    var auditSection = workspaceSection("audit");
    var logsSection = workspaceSection("logs");
    var eventsOpen = auditSection.indexOf('<div id="audit-events"');
    var clientOpen = auditSection.indexOf('<div id="audit-client"');
    var auditCard = auditSection.indexOf('id="card-audit"');
    var clientCard = auditSection.indexOf('id="clientErrCard"');
    assert.ok(eventsOpen >= 0 && clientOpen > eventsOpen, "audit-events/audit-client wrappers are missing or reversed");
    assert.ok(auditCard > eventsOpen && auditCard < clientOpen, "card-audit is not owned by audit-events");
    assert.ok(clientCard > clientOpen, "clientErrCard is not owned by audit-client");
    assert.ok(logsSection.indexOf('id="card-logs"') >= 0, "card-logs left #tab-logs");
    assert.ok(logsSection.indexOf('id="card-audit"') < 0 && logsSection.indexOf('id="clientErrCard"') < 0,
        "logs duplicated an audit card");
    assert.strictEqual(textOccurrences(MARKUP, 'id="card-audit"'), 1, "card-audit was duplicated");
    assert.strictEqual(textOccurrences(MARKUP, 'id="clientErrCard"'), 1, "clientErrCard was duplicated");
    assert.strictEqual(textOccurrences(MARKUP, 'id="card-logs"'), 1, "card-logs was duplicated");

    c.context.switchTab("audit", true);
    c.elements.auditQ.value = "retain-audit-filter";
    c.elements.logQ.value = "retain-log-filter";
    c.elements.auditPageSize.value = "200";
    c.elements.logPageSize.value = "50";
    c.server.requests.length = 0;
    c.api.switchAuditView("events");
    assertAuditViewState(c, "events");
    assert.strictEqual(c.context.location.hash, "#audit");
    assert.strictEqual(workspaceRequestCount(c, "/api/audit/events?"), 1, "events did not load exactly once");
    assert.strictEqual(workspaceRequestCount(c, "/api/shots?"), 0, "events refreshed capture-owned screenshot stats");
    assert.strictEqual(workspaceRequestCount(c, "/api/shots/evidence?"), 1, "events did not retain its evidence index");
    assert.strictEqual(workspaceRequestCount(c, "/api/client/errors?"), 0, "events prefetched hidden client errors");
    assert.strictEqual(workspaceRequestCount(c, "/api/logs?"), 0, "events prefetched hidden logs");

    c.server.requests.length = 0;
    c.api.switchAuditView("client");
    assertAuditViewState(c, "client");
    assert.strictEqual(c.context.location.hash, "#audit", "client must share the #audit route");
    assert.strictEqual(workspaceRequestCount(c, "/api/client/errors?"), 1, "client subview did not load exactly once");
    assert.strictEqual(workspaceRequestCount(c, "/api/audit/events?"), 0, "client refreshed hidden audit events");
    assert.strictEqual(workspaceRequestCount(c, "/api/logs?"), 0, "client prefetched hidden logs");

    c.server.requests.length = 0;
    c.api.switchAuditView("logs");
    assertAuditViewState(c, "logs");
    assert.strictEqual(c.context.location.hash, "#logs");
    assert.strictEqual(workspaceRequestCount(c, "/api/logs?"), 1, "logs did not load exactly once");
    assert.strictEqual(workspaceRequestCount(c, "/api/audit/events?"), 0, "logs refreshed hidden audit events");
    assert.strictEqual(workspaceRequestCount(c, "/api/client/errors?"), 0, "logs refreshed hidden client errors");
    c.emit("hashchange");
    assert.strictEqual(workspaceRequestCount(c, "/api/logs?"), 1, "logs hash synchronization caused a duplicate request");

    c.api.switchAuditView("events");
    assertAuditViewState(c, "events");
    assert.strictEqual(c.context.location.hash, "#audit");
    assert.strictEqual(c.elements.auditQ.value, "retain-audit-filter", "subview switching cleared the audit filter");
    assert.strictEqual(c.elements.logQ.value, "retain-log-filter", "subview switching cleared the log filter");
    assert.strictEqual(c.elements.auditPageSize.value, "200", "subview switching reset audit page size");
    assert.strictEqual(c.elements.logPageSize.value, "50", "subview switching reset log page size");

    var beforeInvalid = c.server.requests.length;
    var invalid = ["", "client-errors", "Audit", null, undefined, "__proto__"];
    for (var i = 0; i < invalid.length; i++) {
        c.api.switchAuditView(invalid[i]);
        assert.strictEqual(c.api.auditViewState.current, "events", "invalid audit view changed state: " + invalid[i]);
        assert.strictEqual(c.context.location.hash, "#audit", "invalid audit view changed the route");
        assert.strictEqual(c.server.requests.length, beforeInvalid, "invalid audit view triggered a refresh");
    }

    c.api.switchAuditView("client");
    c.server.requests.length = 0;
    c.context.switchTab("logs", true);
    assertAuditViewState(c, "logs");
    assert.strictEqual(c.server.requests.length, 0, "skipRefresh did not suppress the logs loader");
    c.context.switchTab("audit", true);
    assertAuditViewState(c, "events");
    assert.strictEqual(c.server.requests.length, 0, "switchTab did not synchronize subview state before skipRefresh");
}

function activateAuditViewWithoutRefresh(c, view) {
    c.api.auditViewState.current = view;
    c.context.switchTab(view === "logs" ? "logs" : "audit", true);
    c.server.requests.length = 0;
}

function runAuditRecoverySequence(view, deferred) {
    var c = createConsole(deferred ? { deferredXHR: true } : {});
    activateAuditViewWithoutRefresh(c, view);
    c.context.document.hidden = true;
    c.api.tick();
    c.server.requests.length = 0;
    c.context.document.hidden = false;
    c.api.logOnShow();
    c.api.tick();
    var rounds = 0;
    while (c.pendingXHRCount() > 0 && rounds < 20) {
        assert.strictEqual(c.flushNextXHR(), true, "deferred recovery response was not delivered");
        rounds++;
    }
    assert.strictEqual(c.pendingXHRCount(), 0, "recovery left unexpected deferred requests");
    return c;
}

function Audit_PollingRunsOnlyForVisibleSubview() {
    var c = createConsole();
    requireFunction(c.api.auditTick, "auditTick");
    requireFunction(c.api.clientErrTick, "clientErrTick");
    requireFunction(c.api.logTick, "logTick");
    requireFunction(c.api.logOnShow, "logOnShow");
    requireFunction(c.api.tick, "tick");

    activateAuditViewWithoutRefresh(c, "events");
    c.api.auditTick();
    c.api.clientErrTick();
    c.api.logTick();
    assert.strictEqual(workspaceRequestCount(c, "/api/audit/events?"), 1, "events tick did not refresh audit events");
    assert.strictEqual(workspaceRequestCount(c, "/api/shots?"), 0, "events tick refreshed capture-owned screenshot stats");
    assert.strictEqual(workspaceRequestCount(c, "/api/shots/evidence?"), 1, "events tick did not refresh the evidence index");
    assert.strictEqual(workspaceRequestCount(c, "/api/client/errors?"), 0, "events tick polled hidden client errors");
    assert.strictEqual(workspaceRequestCount(c, "/api/logs?"), 0, "events tick polled hidden logs");

    activateAuditViewWithoutRefresh(c, "client");
    c.api.auditTick();
    c.api.clientErrTick();
    c.api.logTick();
    assert.strictEqual(workspaceRequestCount(c, "/api/client/errors?"), 1, "client tick did not refresh client errors");
    assert.strictEqual(workspaceRequestCount(c, "/api/audit/events?"), 0, "client tick polled hidden audit events");
    assert.strictEqual(workspaceRequestCount(c, "/api/logs?"), 0, "client tick polled hidden logs");

    activateAuditViewWithoutRefresh(c, "logs");
    c.api.auditTick();
    c.api.clientErrTick();
    c.api.logTick();
    assert.strictEqual(workspaceRequestCount(c, "/api/logs?"), 1, "logs tick did not refresh visible logs");
    assert.strictEqual(workspaceRequestCount(c, "/api/audit/events?"), 0, "logs tick polled hidden audit events");
    assert.strictEqual(workspaceRequestCount(c, "/api/client/errors?"), 0, "logs tick polled hidden client errors");

    var views = ["events", "client", "logs"];
    for (var i = 0; i < views.length; i++) {
        activateAuditViewWithoutRefresh(c, views[i]);
        c.context.document.hidden = true;
        c.api.auditTick();
        c.api.clientErrTick();
        c.api.logTick();
        c.api.logOnShow();
        assert.strictEqual(c.server.requests.length, 0, "document.hidden did not pause every audit poll for " + views[i]);
        c.context.document.hidden = false;
    }

    activateAuditViewWithoutRefresh(c, "logs");
    c.elements["tab-logs"].className = "tab-pane";
    assert.strictEqual(c.api.logsTabActive(), false, "logsTabActive ignored the inactive actual pane");
    c.api.logTick();
    assert.strictEqual(c.server.requests.length, 0, "logs tick ignored its inactive actual pane");
    c.context.switchTab("logs", true);
    assert.strictEqual(c.api.logsTabActive(), true, "logsTabActive ignored the active logs subview");

    c.elements.logAuto.checked = false;
    c.api.switchAuditView("logs");
    assert.strictEqual(workspaceRequestCount(c, "/api/logs?"), 1, "manual logs navigation incorrectly respected logAuto=false");
    c.server.requests.length = 0;
    c.api.logTick();
    c.api.logOnShow();
    assert.strictEqual(c.server.requests.length, 0, "automatic logs refresh ignored logAuto=false");
    c.context.document.hidden = true;
    c.api.switchAuditView("logs");
    assert.strictEqual(c.server.requests.length, 0, "manual navigation prefetched logs while document.hidden");
    c.context.document.hidden = false;
    c.elements.logAuto.checked = true;
    c.api.logOnShow();
    assert.strictEqual(workspaceRequestCount(c, "/api/logs?"), 1, "visible logOnShow did not refresh logs");

    for (var r = 0; r < views.length; r++) {
        var resumed = createConsole();
        activateAuditViewWithoutRefresh(resumed, views[r]);
        resumed.context.document.hidden = true;
        resumed.api.tick();
        resumed.server.requests.length = 0;
        resumed.context.document.hidden = false;
        resumed.api.tick();
        assert.strictEqual(workspaceRequestCount(resumed, "/api/summary?"), 1, "tick recovery lost its summary refresh");
        assert.strictEqual(workspaceRequestCount(resumed, "/api/audit/events?"), views[r] === "events" ? 1 : 0,
            "tick recovery refreshed the wrong audit subview");
        assert.strictEqual(workspaceRequestCount(resumed, "/api/client/errors?"), views[r] === "client" ? 1 : 0,
            "tick recovery refreshed the wrong client subview");
        assert.strictEqual(workspaceRequestCount(resumed, "/api/logs?"), 0,
            "tick recovery must leave logs restoration to logOnShow");
    }

    var syncLogsRecovery = runAuditRecoverySequence("logs", false);
    var deferredLogsRecovery = runAuditRecoverySequence("logs", true);
    var syncEventsRecovery = runAuditRecoverySequence("events", false);
    var deferredEventsRecovery = runAuditRecoverySequence("events", true);
    var syncClientRecovery = runAuditRecoverySequence("client", false);
    var deferredClientRecovery = runAuditRecoverySequence("client", true);
    assert.deepStrictEqual([
        workspaceRequestCount(syncLogsRecovery, "/api/logs?"),
        workspaceRequestCount(deferredLogsRecovery, "/api/logs?")
    ], [1, 1], "hidden tick -> visible logOnShow -> tick duplicated synchronous or in-flight logs recovery");
    var recoveryConsoles = [syncLogsRecovery, deferredLogsRecovery, syncEventsRecovery, deferredEventsRecovery, syncClientRecovery, deferredClientRecovery];
    for (var recoveryIndex = 0; recoveryIndex < recoveryConsoles.length; recoveryIndex++) {
        assert.strictEqual(workspaceRequestCount(recoveryConsoles[recoveryIndex], "/api/summary?"), 1,
            "combined visibility recovery did not run tick exactly once");
    }
    var eventsRecoveries = [syncEventsRecovery, deferredEventsRecovery];
    for (var eventRecoveryIndex = 0; eventRecoveryIndex < eventsRecoveries.length; eventRecoveryIndex++) {
        assert.strictEqual(workspaceRequestCount(eventsRecoveries[eventRecoveryIndex], "/api/audit/events?"), 1,
            "events recovery did not load exactly once");
        assert.strictEqual(workspaceRequestCount(eventsRecoveries[eventRecoveryIndex], "/api/shots?"), 0,
            "events recovery refreshed capture-owned screenshot stats");
        assert.strictEqual(workspaceRequestCount(eventsRecoveries[eventRecoveryIndex], "/api/shots/evidence?"), 1,
            "events recovery did not load the evidence index exactly once");
        assert.strictEqual(workspaceRequestCount(eventsRecoveries[eventRecoveryIndex], "/api/client/errors?"), 0,
            "events recovery loaded client errors");
        assert.strictEqual(workspaceRequestCount(eventsRecoveries[eventRecoveryIndex], "/api/logs?"), 0,
            "events recovery loaded logs");
    }
    var clientRecoveries = [syncClientRecovery, deferredClientRecovery];
    for (var clientRecoveryIndex = 0; clientRecoveryIndex < clientRecoveries.length; clientRecoveryIndex++) {
        assert.strictEqual(workspaceRequestCount(clientRecoveries[clientRecoveryIndex], "/api/client/errors?"), 1,
            "client recovery did not load exactly once");
        assert.strictEqual(workspaceRequestCount(clientRecoveries[clientRecoveryIndex], "/api/audit/events?"), 0,
            "client recovery loaded audit events");
        assert.strictEqual(workspaceRequestCount(clientRecoveries[clientRecoveryIndex], "/api/logs?"), 0,
            "client recovery loaded logs");
    }

    var initialLogs = loadInitialWorkspace("logs");
    assert.strictEqual(workspaceRequestCount(initialLogs, "/api/logs?"), 1, "initial #logs did not load logs once");
    assert.strictEqual(workspaceRequestCount(initialLogs, "/api/audit/events?"), 0, "initial #logs prefetched audit events");
    assert.strictEqual(workspaceRequestCount(initialLogs, "/api/client/errors?"), 0, "initial #logs prefetched client errors");
    initialLogs.flushTimeouts();
    assert.strictEqual(workspaceRequestCount(initialLogs, "/api/logs?"), 1, "initial #logs duplicated its deferred loader");
    assert.strictEqual(workspaceRequestCount(initialLogs, "/api/audit/events?"), 0, "deferred common loader prefetched audit events on #logs");
    assert.strictEqual(workspaceRequestCount(initialLogs, "/api/client/errors?"), 0, "deferred common loader prefetched client errors on #logs");

    var initialAudit = loadInitialWorkspace("audit");
    assert.strictEqual(workspaceRequestCount(initialAudit, "/api/audit/events?"), 1, "initial #audit did not load events once");
    assert.strictEqual(workspaceRequestCount(initialAudit, "/api/shots?"), 0, "initial #audit loaded capture-owned screenshot stats");
    assert.strictEqual(workspaceRequestCount(initialAudit, "/api/shots/evidence?"), 1, "initial #audit lost its evidence index");
    assert.strictEqual(workspaceRequestCount(initialAudit, "/api/client/errors?"), 0, "initial #audit prefetched client errors");
    assert.strictEqual(workspaceRequestCount(initialAudit, "/api/logs?"), 0, "initial #audit prefetched logs");
    initialAudit.flushTimeouts();
    assert.strictEqual(workspaceRequestCount(initialAudit, "/api/audit/events?"), 1, "initial #audit duplicated its deferred loader");
    assert.strictEqual(workspaceRequestCount(initialAudit, "/api/client/errors?"), 0, "initial #audit deferred loader prefetched client errors");
    assert.strictEqual(workspaceRequestCount(initialAudit, "/api/logs?"), 0, "initial #audit deferred loader prefetched logs");
}

function auditRaceFixture() {
    var c = createConsole({ deferredXHR: true });
    var device = "PC-HISTORY-01";
    var oldEvent = {
        recvTime: "2026-11-18 09:00:00", deviceId: device, username: "history.user",
        type: "screenshot_attempt", detail: "OLD-HISTORY-RESPONSE", policy: "audit"
    };
    var newEvent = {
        recvTime: "2026-11-18 10:00:00", deviceId: device, username: "history.user",
        type: "shot_archived", detail: "NEW-SHOT-RESPONSE", policy: "audit",
        shotId: "SHOT-NEWEST", shotPath: "Vault\\2026\\11\\18\\newest.ngs", shotBytes: 2048,
        shotSha256: "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
    };
    c.elements.auditDevice.value = device;
    c.elements.auditDate.value = "20261118";
    c.elements.auditType.value = "screenshot_attempt";
    c.context.queryAuditHistory(true);
    assert.strictEqual(c.pendingXHRCount(), 1, "history setup did not issue exactly one request");
    c.server.auditEvents = [oldEvent];
    c.server.auditStats = { total: 1, hasMore: false };
    assert.strictEqual(c.flushNextXHR(), true, "history setup response was not delivered");
    assert.strictEqual(c.api.auditState.history, true, "history fixture did not enter history mode");
    assert.strictEqual(c.api.auditState.cache.length, 1, "history fixture did not load its old event");
    assert.strictEqual(c.api.auditState.cache[0].type, "screenshot_attempt", "history fixture loaded the wrong old event");
    assert.ok(c.elements.auditTableBody.innerHTML.indexOf("OLD-HISTORY-RESPONSE") >= 0, "history fixture did not render its old event");
    activateAuditViewWithoutRefresh(c, "events");
    return { c: c, oldEvent: oldEvent, newEvent: newEvent, shotId: "SHOT-NEWEST" };
}

function pendingAuditTypeIndex(c, type) {
    var paths = c.pendingXHRPaths();
    var needle = "type=" + encodeURIComponent(type);
    for (var i = 0; i < paths.length; i++) {
        if (paths[i].indexOf("/api/audit/events?") === 0 && paths[i].indexOf(needle) >= 0) return i;
    }
    return -1;
}

function assertNewestAuditResult(c, shotId, message) {
    assert.strictEqual(c.api.auditState.cache.length, 1, message + ": cache length changed");
    assert.strictEqual(c.api.auditState.cache[0].shotId, shotId, message + ": cache was replaced by a superseded response");
    assert.strictEqual(c.api.auditState.cache[0].type, "shot_archived", message + ": cache has the wrong event type");
    var html = c.elements.auditTableBody.innerHTML;
    assert.ok(html.indexOf(shotId) >= 0, message + ": newest evidence row is not rendered");
    assert.ok(html.indexOf("暂无匹配结果") < 0, message + ": newest evidence was filtered out by stale cache");
    assert.ok(html.indexOf("读取失败") < 0, message + ": a superseded failure replaced the newest table");
}

function flushPendingEvidenceRequests(c) {
    var paths = c.pendingXHRPaths();
    for (var i = paths.length - 1; i >= 0; i--) {
        if (paths[i].indexOf("/api/shots/evidence?") === 0) assert.strictEqual(c.flushXHRAt(i), true, "evidence cleanup response was not delivered");
    }
}

function Capture_ShowShotsOnlyRejectsSupersededHistoryResponses() {
    var fixture = auditRaceFixture();
    var c = fixture.c;
    c.context.showShotsOnly();
    assert.strictEqual(c.api.auditViewState.current, "events", "showShotsOnly left the events view");
    assert.strictEqual(c.elements.auditType.value, "shot_archived", "showShotsOnly changed its required filter order");
    c.flushTimeouts();
    var oldIndex = pendingAuditTypeIndex(c, "screenshot_attempt");
    var newIndex = pendingAuditTypeIndex(c, "shot_archived");
    assert.ok(oldIndex >= 0, "showShotsOnly did not issue the old-type history request before filtering");
    assert.ok(newIndex >= 0, "showShotsOnly did not issue its debounced shot_archived history request");

    c.server.auditEvents = [fixture.newEvent];
    assert.strictEqual(c.flushXHRAt(newIndex), true, "new shot_archived response was not delivered first");
    assertNewestAuditResult(c, fixture.shotId, "before stale success");
    oldIndex = pendingAuditTypeIndex(c, "screenshot_attempt");
    c.server.auditEvents = [fixture.oldEvent];
    assert.strictEqual(c.flushXHRAt(oldIndex), true, "superseded old-type success was not delivered last");
    assertNewestAuditResult(c, fixture.shotId, "after stale success");
    flushPendingEvidenceRequests(c);
    assert.strictEqual(c.pendingXHRCount(), 0, "showShotsOnly race left unexpected requests");
}

function Audit_FilterAndTickRejectSupersededResponses() {
    var fixture = auditRaceFixture();
    var c = fixture.c;
    c.api.auditTick();
    c.elements.auditType.value = "shot_archived";
    c.context.auditFilterChanged();
    c.flushTimeouts();
    var oldIndex = pendingAuditTypeIndex(c, "screenshot_attempt");
    var newIndex = pendingAuditTypeIndex(c, "shot_archived");
    assert.ok(oldIndex >= 0, "auditTick did not issue the old-type history request");
    assert.ok(newIndex >= 0, "the history filter change did not issue its shot_archived request");

    c.server.auditEvents = [fixture.newEvent];
    assert.strictEqual(c.flushXHRAt(newIndex), true, "new filter response was not delivered first");
    assertNewestAuditResult(c, fixture.shotId, "before stale tick failure");
    oldIndex = pendingAuditTypeIndex(c, "screenshot_attempt");
    assert.strictEqual(c.flushXHRAt(oldIndex, 500), true, "superseded auditTick failure was not delivered last");
    assertNewestAuditResult(c, fixture.shotId, "after stale tick failure");
    flushPendingEvidenceRequests(c);
    assert.strictEqual(c.pendingXHRCount(), 0, "auditTick/filter race left unexpected requests");
    assert.ok(String(c.elements.workspaceStatusText.innerHTML).indexOf("数据已更新") >= 0,
        "stale audit error changed the latest nonempty workspace status");
}

function Audit_WorkspaceCollectionIgnoresSupersededEmptyAfterNewest() {
    var fixture = auditRaceFixture();
    var c = fixture.c;
    c.api.auditTick();
    c.elements.auditType.value = "shot_archived";
    c.context.auditFilterChanged();
    c.flushTimeouts();
    var oldIndex = pendingAuditTypeIndex(c, "screenshot_attempt");
    var newIndex = pendingAuditTypeIndex(c, "shot_archived");
    assert.ok(oldIndex >= 0 && newIndex >= 0, "audit collection race was not queued");

    c.server.auditEvents = [fixture.newEvent];
    assert.strictEqual(c.flushXHRAt(newIndex), true, "new nonempty response was not delivered first");
    assertNewestAuditResult(c, fixture.shotId, "before stale empty");
    oldIndex = pendingAuditTypeIndex(c, "screenshot_attempt");
    c.server.auditEvents = [];
    assert.strictEqual(c.flushXHRAt(oldIndex), true, "stale empty response was not delivered last");
    assertNewestAuditResult(c, fixture.shotId, "after stale empty");
    flushPendingEvidenceRequests(c);
    assert.strictEqual(c.pendingXHRCount(), 0);
    assert.ok(String(c.elements.workspaceStatusText.innerHTML).indexOf("数据已更新") >= 0,
        "stale empty replaced the newest nonempty workspace collection");
    assert.ok(String(c.elements.workspaceStatusText.innerHTML).indexOf("暂无数据") < 0,
        "stale empty manufactured an empty workspace");
}

function Audit_WorkspaceCollectionIgnoresSupersededNonemptyAfterNewEmpty() {
    var fixture = auditRaceFixture();
    var c = fixture.c;
    c.api.auditTick();
    c.elements.auditType.value = "shot_archived";
    c.context.auditFilterChanged();
    c.flushTimeouts();
    var oldIndex = pendingAuditTypeIndex(c, "screenshot_attempt");
    var newIndex = pendingAuditTypeIndex(c, "shot_archived");
    assert.ok(oldIndex >= 0 && newIndex >= 0, "reverse audit collection race was not queued");

    c.server.auditEvents = [];
    assert.strictEqual(c.flushXHRAt(newIndex), true, "new empty response was not delivered first");
    assert.strictEqual(c.api.auditState.cache.length, 0, "new empty result did not clear the table cache");
    oldIndex = pendingAuditTypeIndex(c, "screenshot_attempt");
    c.server.auditEvents = [fixture.newEvent];
    assert.strictEqual(c.flushXHRAt(oldIndex), true, "stale nonempty response was not delivered last");
    assert.strictEqual(c.api.auditState.cache.length, 0, "stale nonempty response replaced the newest empty table");
    assert.ok(c.elements.auditTableBody.innerHTML.indexOf("SHOT-NEWEST") < 0, "stale shot returned to the table");
    flushPendingEvidenceRequests(c);
    assert.strictEqual(c.pendingXHRCount(), 0);
    assert.ok(String(c.elements.workspaceStatusText.innerHTML).indexOf("暂无数据") >= 0,
        "stale nonempty response replaced the newest empty workspace state");
}

function Audit_ParallelCollectionKeysAggregateIndependently() {
    var c = createConsole({ deferredXHR: true });
    activateAuditViewWithoutRefresh(c, "events");
    c.server.auditEvents = [];
    c.server.evidence = [{ shotId: "SHOT-NEWEST", fileId: "evidence-new", deviceId: "PC-HISTORY-01" }];
    c.api.auditTick();
    assert.strictEqual(c.pendingXHRCount(), 2, "audit and evidence requests were not queued together");
    assert.ok(flushWorkspaceXHRPath(c, "/api/shots/evidence?"), "nonempty evidence response was not delivered");
    assert.ok(flushWorkspaceXHRPath(c, "/api/audit/events?"), "empty audit response was not delivered");
    assert.strictEqual(c.pendingXHRCount(), 0);
    assert.ok(String(c.elements.workspaceStatusText.innerHTML).indexOf("数据已更新") >= 0,
        "empty auditEvents incorrectly masked nonempty evidence");
}

function Capture_VaultPollingAndEvidenceLinksSurviveMove() {
    var captureSection = workspaceSection("capture");
    var auditSection = workspaceSection("audit");
    assert.strictEqual(textOccurrences(MARKUP, 'id="shotBanner"'), 1, "shotBanner must remain a singleton");
    assert.ok(captureSection.indexOf('id="shotBanner"') >= 0, "shotBanner was not moved into capture");
    assert.ok(auditSection.indexOf('id="shotBanner"') < 0, "audit retained the screenshot statistics banner");

    var c = createConsole();
    c.server.shotStats = { count: 12, totalBytes: 2048 };
    c.server.shotItems = [{ recvTime: "2026-11-18 10:20:30" }];
    c.context.switchTab("capture");
    assert.strictEqual(workspaceRequestCount(c, "/api/shots?"), 1, "capture did not load statistics exactly once");
    assert.strictEqual(String(c.elements.shotCount.innerHTML), "12", "capture did not render the shots count fixture");
    assert.strictEqual(String(c.elements.shotSize.innerHTML), "2.0 KB", "capture did not render the shots size fixture");
    assert.strictEqual(String(c.elements.shotLatest.innerHTML), "2026-11-18 10:20:30", "capture did not render the latest shot fixture");

    c.server.requests.length = 0;
    c.api.auditTick();
    c.api.clientErrTick();
    c.api.logTick();
    assert.strictEqual(workspaceRequestCount(c, "/api/shots?"), 0, "audit-family timers refreshed capture statistics");
    c.api.tick();
    assert.strictEqual(workspaceRequestCount(c, "/api/shots?"), 1, "an expiring visible capture tick did not refresh statistics once");
    c.server.requests.length = 0;
    for (var quietTick = 0; quietTick < 9; quietTick++) c.api.tick();
    assert.strictEqual(workspaceRequestCount(c, "/api/shots?"), 0, "capture refreshed statistics before the countdown expired");
    c.api.tick();
    assert.strictEqual(workspaceRequestCount(c, "/api/shots?"), 1, "the next capture countdown expiry did not refresh statistics");

    c.context.document.hidden = true;
    c.server.requests.length = 0;
    c.api.tick();
    c.context.switchTab("capture");
    c.api.auditTick();
    assert.strictEqual(workspaceRequestCount(c, "/api/shots?"), 0, "hidden capture refreshed statistics");
    c.context.document.hidden = false;
    c.server.requests.length = 0;
    c.api.logOnShow();
    c.api.tick();
    assert.strictEqual(workspaceRequestCount(c, "/api/shots?"), 1,
        "visibility recovery and the expiring countdown did not coalesce to one statistics request");
    c.api.tick();
    assert.strictEqual(workspaceRequestCount(c, "/api/shots?"), 1, "the tick after recovery duplicated statistics");
    c.context.switchTab("audit");
    c.server.requests.length = 0;
    c.api.auditTick();
    c.api.tick();
    assert.strictEqual(workspaceRequestCount(c, "/api/shots?"), 0, "audit polling or navigation still owns shots statistics");

    var initialCapture = loadInitialWorkspace("capture");
    assert.strictEqual(workspaceRequestCount(initialCapture, "/api/shots?"), 1,
        "initial #capture did not load statistics exactly once");
    initialCapture.flushTimeouts();
    assert.strictEqual(workspaceRequestCount(initialCapture, "/api/shots?"), 1,
        "initial #capture duplicated its deferred statistics request");
    assertInitialWorkspaceRequests(initialCapture);
    var initialAudit = loadInitialWorkspace("audit");
    assert.strictEqual(workspaceRequestCount(initialAudit, "/api/audit/events?"), 1, "initial #audit lost events");
    assert.strictEqual(workspaceRequestCount(initialAudit, "/api/shots/evidence?"), 1, "initial #audit lost its evidence index");
    assert.strictEqual(workspaceRequestCount(initialAudit, "/api/shots?"), 0, "initial #audit still loads shots statistics");
    initialAudit.flushTimeouts();
    assert.strictEqual(workspaceRequestCount(initialAudit, "/api/shots?"), 0, "deferred #audit loaders restored shots statistics");
    var hiddenCapture = createConsole({ authenticated: true });
    hiddenCapture.context.location.hash = "#capture";
    hiddenCapture.context.document.hidden = true;
    hiddenCapture.emit("load");
    assert.strictEqual(workspaceRequestCount(hiddenCapture, "/api/shots?"), 0, "hidden initial #capture prefetched statistics");

    var evidenceConsole = createConsole();
    var device = "PC-EVIDENCE-01";
    var shotId = "SHOT-EVIDENCE-001";
    var shotPath = "Vault\\2026\\11\\18\\NG Evidence.ngs";
    evidenceConsole.server.auditEvents = [
        {
            recvTime: "2026-11-18 10:21:31", deviceId: device, username: "alice", type: "shot_archived",
            detail: "archived", policy: "audit", shotId: shotId, shotPath: shotPath, shotBytes: 4096,
            shotSha256: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        },
        { recvTime: "2026-11-18 10:21:30", deviceId: device, username: "alice", type: "screenshot_attempt", detail: "OTHER-EVENT", policy: "audit" }
    ];
    evidenceConsole.api.switchAuditView("client");
    evidenceConsole.server.requests.length = 0;
    var auditBody = evidenceConsole.elements.auditTableBody;
    var renderedHtml = "";
    var renders = [];
    Object.defineProperty(auditBody, "innerHTML", {
        configurable: true,
        get: function () { return renderedHtml; },
        set: function (value) {
            renderedHtml = String(value);
            renders.push({ html: renderedHtml, view: evidenceConsole.api.auditViewState.current, type: evidenceConsole.elements.auditType.value });
        }
    });
    evidenceConsole.context.showShotsOnly();
    assertAuditViewState(evidenceConsole, "events");
    assert.strictEqual(evidenceConsole.elements.auditType.value, "shot_archived", "showShotsOnly did not select archived shots");
    assert.strictEqual(workspaceRequestCount(evidenceConsole, "/api/audit/events?"), 1, "showShotsOnly did not load the events table first");
    assert.strictEqual(workspaceRequestCount(evidenceConsole, "/api/shots/evidence?"), 1, "showShotsOnly lost the evidence index");
    assert.strictEqual(workspaceRequestCount(evidenceConsole, "/api/shots?"), 0, "showShotsOnly refreshed capture statistics");
    var showedWholeEventsTable = false;
    for (var renderIndex = 0; renderIndex < renders.length; renderIndex++) {
        if (renders[renderIndex].view === "events" && renders[renderIndex].type === "all" && renders[renderIndex].html.indexOf("OTHER-EVENT") >= 0) {
            showedWholeEventsTable = true;
        }
    }
    assert.ok(showedWholeEventsTable, "showShotsOnly filtered before displaying the events table");
    var finalRender = renders[renders.length - 1];
    assert.strictEqual(finalRender.view, "events", "the final archived-shot filter was applied outside events");
    assert.strictEqual(finalRender.type, "shot_archived", "the final render did not use the archived-shot filter");
    assert.ok(finalRender.html.indexOf(shotId) >= 0 && finalRender.html.indexOf("OTHER-EVENT") < 0,
        "the archived-shot filter did not reduce the real event rows");
    var expectedCommand = ".\\WatermarkClient.exe /exportshotv \"" + shotPath + "\" " + shotId + ".png";
    assert.strictEqual(evidenceConsole.context._shotCmds[0], expectedCommand, "the evidence row changed its copy command");
    assert.ok(auditBody.innerHTML.indexOf("copyShotCmd(0)") >= 0, "the evidence row lost copyShotCmd");

    var evidenceId = device + "__" + shotId + ".png";
    var evidenceRecord = { id: evidenceId, ip: "10.20.30.40", category: "财务" };
    evidenceConsole.server.evidence = [evidenceRecord];
    evidenceConsole.context.refreshEvidenceIndex(true);
    assert.ok(auditBody.innerHTML.indexOf('/api/shots/evidence/file?id=' + encodeURIComponent(evidenceId)) >= 0,
        "EvidenceIndex did not redraw the evidence row with its preview link");
    assert.ok(auditBody.innerHTML.indexOf("10.20.30.40") >= 0, "EvidenceIndex lost evidence metadata");
    evidenceConsole.server.evidence = [];
    evidenceConsole.context.refreshEvidenceIndex(true);
    assert.ok(auditBody.innerHTML.indexOf("shotFetch(") >= 0, "the evidence row lost one-click retrieval");

    var opened = [];
    var copied = [];
    evidenceConsole.context.open = function (url, target) { opened.push({ url: url, target: target }); };
    evidenceConsole.context.navigator.clipboard = {
        writeText: function (text) {
            copied.push(text);
            return { then: function (resolve) { resolve(); } };
        }
    };
    evidenceConsole.context.shotFetch(device, shotPath, shotId);
    var fetchRequests = requestsMatching(evidenceConsole.server, "GET", "/api/shots/fetch?");
    assert.strictEqual(fetchRequests.length, 1, "one-click retrieval did not reach its explicit fakeServer route");
    assert.ok(fetchRequests[0].path.indexOf("/api/shots/fetch?device=" + encodeURIComponent(device) + "&path=" + encodeURIComponent(shotPath) + "&t=") === 0,
        "one-click retrieval did not preserve the original shotPath");
    evidenceConsole.server.evidence = [evidenceRecord];
    evidenceConsole.flushTimeouts();
    assert.strictEqual(requestsMatching(evidenceConsole.server, "GET", "/api/shots/evidence?device=" + encodeURIComponent(device)).length, 1,
        "evidence polling did not query the retrieving device");
    assert.strictEqual(evidenceConsole.context._evidenceReady[shotId], evidenceId, "evidence polling did not map the ready file");
    var previewUrl = "/api/shots/evidence/file?id=" + encodeURIComponent(evidenceId);
    assert.ok(auditBody.innerHTML.indexOf('href="' + previewUrl + '"') >= 0, "the polled evidence row lacks its preview URL");
    assert.deepStrictEqual(opened, [{ url: previewUrl, target: "_blank" }], "evidence polling did not open the decrypted preview");
    evidenceConsole.context.copyShotCmd(0);
    assert.deepStrictEqual(copied, [expectedCommand], "copyShotCmd changed the original export command");
    assert.ok(HTML.indexOf("WatermarkClient.exe /exportshots") >= 0,
        "the FAQ batch-export command does not use WatermarkClient.exe");
}

function Capture_IndependentDispatchDoesNotIncludeWatermarkEdits() {
    var captureSection = workspaceSection("capture");
    var modes = ["block", "audit", "watermark", "allow"];
    var c = createConsole();
    for (var modeIndex = 0; modeIndex < modes.length; modeIndex++) {
        var mode = modes[modeIndex];
        assert.strictEqual(textOccurrences(captureSection, 'id="cap-' + mode + '"'), 1, "capture lost mode " + mode);
        assert.ok(captureSection.indexOf('onclick="selectShot(\'' + mode + '\')"') >= 0, "mode lost its selector: " + mode);
        c.context.selectShot(mode);
        for (var selectedIndex = 0; selectedIndex < modes.length; selectedIndex++) {
            var selected = modes[selectedIndex] === mode;
            assert.strictEqual((" " + c.elements["cap-" + modes[selectedIndex]].className + " ").indexOf(" selected ") >= 0, selected,
                "four-mode selection is inconsistent for " + mode);
        }
    }
    assert.ok(c.elements.shotApplyTargeted && c.elements.shotApplyTargeted.tagName === "INPUT" && c.elements.shotApplyTargeted.getAttribute("type") === "checkbox",
        "capture lost the targeted override checkbox");
    assert.ok(captureSection.indexOf("同时覆盖所有定向策略的截图模式") >= 0, "the targeted override label changed");
    var vaultControls = ["v_vault", "v_max", "v_days", "v_fetch", "v_sync"];
    for (var controlIndex = 0; controlIndex < vaultControls.length; controlIndex++) {
        assert.ok(c.elements[vaultControls[controlIndex]], "capture lost vault control " + vaultControls[controlIndex]);
    }
    assert.ok(captureSection.indexOf("shot_vault") >= 0, "capture lost the shot_vault parameter label");

    dirtyTileFields(c, "CAPTURE_SCREENSHOT");
    c.elements.b_on.value = "0";
    c.elements.b_hover_action.value = "move";
    c.elements.b_per_monitor.value = "0";
    c.elements.b_text.value = "DIRTY_BADGE_SCREENSHOT";
    c.elements.b_size.value = "37";
    c.elements.b_color.value = "#010203";
    c.elements.b_ta.value = "201";
    c.elements.b_bg_mode.value = "custom";
    c.elements.b_bg_color.value = "#040506";
    c.elements.b_ba.value = "77";
    c.elements.b_mr.value = "901";
    c.elements.b_mt.value = "33";
    c.elements.v_vault.value = "off";
    c.elements.v_max.value = "9999";
    c.elements.v_days.value = "456";
    c.elements.v_fetch.value = "off";
    c.elements.v_sync.value = "on";
    c.context.selectShot("block");
    c.elements.shotApplyTargeted.checked = false;
    c.context.dispatchScreenshotPolicy();
    assert.strictEqual(countPosts(c.server), 1, "screenshot dispatch did not issue its independent POST");
    var screenshotRequest = lastPolicyPostRequest(c.server);
    assert.strictEqual(screenshotRequest.path, "/api/policies", "screenshot dispatch changed its route");
    assert.deepStrictEqual(screenshotRequest.body, {
        screenshotPolicy: "block",
        applyScreenshotToTargeted: false
    }, "screenshot dispatch leaked dirty tile, badge, vault, or metadata fields");

    dirtyTileFields(c, "CAPTURE_VAULT");
    c.elements.b_text.value = "DIRTY_BADGE_VAULT";
    c.context.selectShot("allow");
    c.elements.v_vault.value = "on";
    c.elements.v_max.value = "768";
    c.elements.v_days.value = "0";
    c.elements.v_fetch.value = "on";
    c.elements.v_sync.value = "off";
    c.context.dispatchVaultPolicy();
    assert.strictEqual(countPosts(c.server), 2, "screenshot and vault no longer issue two independent POSTs");
    var policyPosts = requestsMatching(c.server, "POST", "/api/policies");
    assert.strictEqual(policyPosts.length, 2, "the two policy POSTs were merged or duplicated");
    assert.deepStrictEqual(policyPosts[0].body, {
        screenshotPolicy: "block",
        applyScreenshotToTargeted: false
    }, "the vault dispatch mutated the earlier screenshot request");
    assert.strictEqual(policyPosts[1].path, "/api/policies", "vault dispatch changed its route");
    assert.deepStrictEqual(policyPosts[1].body, {
        shot_vault: "on",
        shot_vault_max_mb: 768,
        shot_vault_days: 0,
        forensic_fetch: "on",
        shot_auto_sync: "off"
    }, "vault dispatch leaked dirty tile, badge, screenshot, or metadata fields");
}

function policyMarkupBetween(startId, endId) {
    var startIdIndex = MARKUP.indexOf('id="' + startId + '"');
    var endIdIndex = MARKUP.indexOf('id="' + endId + '"');
    assert.ok(startIdIndex >= 0, "missing markup anchor #" + startId);
    assert.ok(endIdIndex > startIdIndex, "markup anchor #" + endId + " does not follow #" + startId);
    return MARKUP.substring(MARKUP.lastIndexOf("<", startIdIndex), MARKUP.lastIndexOf("<", endIdIndex));
}

function policyViewButton(c, view) {
    var buttons = c.context.document.getElementsByTagName("button");
    var matches = [];
    for (var i = 0; i < buttons.length; i++) {
        if (buttons[i].getAttribute("data-policy-view") === view) matches.push(buttons[i]);
    }
    assert.strictEqual(matches.length, 1, "expected one internal policy navigation button for " + view);
    return matches[0];
}

function assertPolicyViewState(c, activeView) {
    var views = ["style", "badge", "saved", "history"];
    for (var i = 0; i < views.length; i++) {
        var view = views[i];
        var selected = view === activeView;
        var container = c.elements["policy-" + view];
        assert.ok(container, "missing internal policy view #policy-" + view);
        assert.strictEqual(container.tagName, "DIV", "policy internal views must not be SECTION elements");
        assert.strictEqual((" " + container.className + " ").indexOf(" active ") >= 0, selected,
            "wrong active class on #policy-" + view);
        assert.strictEqual(container.getAttribute("aria-hidden"), selected ? "false" : "true",
            "wrong aria-hidden on #policy-" + view);
        var button = policyViewButton(c, view);
        assert.strictEqual(button.getAttribute("role"), "tab");
        assert.strictEqual(button.getAttribute("aria-controls"), "policy-" + view);
        assert.strictEqual(button.getAttribute("aria-selected"), selected ? "true" : "false",
            "wrong aria-selected for " + view);
        assert.strictEqual((" " + button.className + " ").indexOf(" active ") >= 0, selected,
            "wrong active class on internal navigation for " + view);
    }
}

function lastPolicyPostRequest(server) {
    for (var i = server.requests.length - 1; i >= 0; i--) {
        if (server.requests[i].method === "POST" && server.requests[i].path.indexOf("/api/policies") === 0) {
            return server.requests[i];
        }
    }
    return null;
}

function requestsMatching(server, method, pathPrefix) {
    var matches = [];
    for (var i = 0; i < server.requests.length; i++) {
        if (server.requests[i].method === method && server.requests[i].path.indexOf(pathPrefix) === 0) {
            matches.push(server.requests[i]);
        }
    }
    return matches;
}

function textOccurrences(source, needle) {
    return String(source).split(needle).length - 1;
}

function assertExactKeys(value, expectedKeys, message) {
    var actualKeys = [];
    for (var key in value) if (Object.prototype.hasOwnProperty.call(value, key)) actualKeys.push(key);
    actualKeys.sort();
    var sortedExpected = expectedKeys.slice().sort();
    assert.deepStrictEqual(actualKeys, sortedExpected, message);
}

function dirtyTileFields(c, marker) {
    c.elements.f_name.value = marker + " dirty name";
    c.elements.f_dept.value = marker + " dirty dept";
    c.elements.f_template.value = marker + " dirty tile";
    c.elements.f_fontFamily.value = marker + " Dirty Font";
    c.elements.f_adaptiveScope.value = "global";
    c.elements.f_adaptivePerf.value = "eco";
    c.elements.f_adaptiveIntervalMs.value = "3000";
    c.elements.f_watermark_enabled.value = "0";
}

function assertPolicyAnchor(c, cardId, expectedView) {
    var el = c.elements[cardId];
    assert.ok(el, "missing policy anchor #" + cardId);
    var callsBefore = el.scrollIntoViewCalls.length;
    c.context.pnGo(cardId, "policy");
    assertPolicyViewState(c, expectedView);
    assert.strictEqual(el.scrollIntoViewCalls.length, callsBefore + 1, "pnGo did not scroll to #" + cardId);
    assert.deepStrictEqual(el.scrollIntoViewCalls[el.scrollIntoViewCalls.length - 1], [false],
        "pnGo changed scrollIntoView(false) for #" + cardId);
    assert.ok((" " + el.className + " ").indexOf(" card-target-flash ") >= 0,
        "pnGo did not highlight #" + cardId);
    c.flushTimeouts();
    assert.ok((" " + el.className + " ").indexOf(" card-target-flash ") < 0,
        "pnGo did not clear the highlight on #" + cardId);
}

function Policy_EditorAndBadgeViewsKeepIndependentDispatch() {
    var c = createConsole();
    requireFunction(c.api.switchPolicyView, "switchPolicyView");
    assertPolicyViewState(c, "style");

    var styleMarkup = policyMarkupBetween("policy-style", "policy-badge");
    var badgeMarkup = policyMarkupBetween("policy-badge", "policy-saved");
    var policyMarkup = workspaceSection("policy");
    var styleCards = ["card-basic", "card-tile", "card-preview"];
    for (var i = 0; i < styleCards.length; i++) {
        assert.ok(styleMarkup.indexOf('id="' + styleCards[i] + '"') >= 0,
            styleCards[i] + " is not owned by #policy-style");
        assert.ok(badgeMarkup.indexOf('id="' + styleCards[i] + '"') < 0,
            styleCards[i] + " leaked into #policy-badge");
    }
    assert.ok(styleMarkup.indexOf('id="badgeCard"') < 0, "badgeCard remains inside #policy-style");
    assert.ok(badgeMarkup.indexOf('id="badgeCard"') >= 0, "badgeCard is not wholly owned by #policy-badge");
    var externalCards = ["card-saved", "card-targeted", "card-effprev", "card-history"];
    for (var j = 0; j < externalCards.length; j++) {
        assert.ok(styleMarkup.indexOf('id="' + externalCards[j] + '"') < 0,
            externalCards[j] + " was hidden inside #policy-style");
        assert.ok(badgeMarkup.indexOf('id="' + externalCards[j] + '"') < 0,
            externalCards[j] + " was hidden inside #policy-badge");
        assert.ok(policyMarkup.indexOf('id="' + externalCards[j] + '"') >= 0,
            externalCards[j] + " is no longer accessible in the policy workspace");
    }
    assert.ok(MARKUP.indexOf('id="policyNav"') < MARKUP.indexOf('data-policy-view="style"'),
        "internal policy navigation was not placed after #policyNav");
    assert.ok(styleMarkup.indexOf('id="previewZoomMask"') < 0 && badgeMarkup.indexOf('id="previewZoomMask"') < 0,
        "previewZoomMask must remain a global singleton");

    c.context.switchTab("policy");
    var originalRenderPreview = c.context.renderPreview;
    var renderCalls = 0;
    c.context.renderPreview = function () {
        renderCalls++;
        return originalRenderPreview();
    };
    c.server.requests.length = 0;
    renderCalls = 0;
    var hash = c.context.location.hash;
    c.api.switchPolicyView("badge");
    assertPolicyViewState(c, "badge");
    assert.strictEqual(c.context.location.hash, hash, "internal policy navigation changed the primary hash");
    assert.strictEqual(countPosts(c.server), 0, "internal policy navigation dispatched a POST");
    assert.strictEqual(renderCalls, 0, "internal policy navigation called renderPreview");

    var rejectedViews = ["preview", "", null, "style/extra"];
    for (var k = 0; k < rejectedViews.length; k++) {
        c.api.switchPolicyView(rejectedViews[k]);
        assertPolicyViewState(c, "badge");
        assert.strictEqual(c.context.location.hash, hash, "an invalid internal view changed the primary hash");
    }
    assert.strictEqual(countPosts(c.server), 0, "an invalid internal view dispatched a POST");
    assert.strictEqual(renderCalls, 0, "an invalid internal view called renderPreview");
    c.api.switchPolicyView("style");
    assertPolicyViewState(c, "style");
    assert.strictEqual(renderCalls, 0, "returning to the style view called renderPreview");

    var retainedIds = ["card-basic", "card-tile", "card-preview", "badgeCard", "f_template", "f_adaptive",
        "b_on", "b_text", "badgeToggleBtn", "previewCanvas1", "previewCanvas2", "previewZoomMask"];
    for (var r = 0; r < retainedIds.length; r++) assert.ok(c.elements[retainedIds[r]], "view switching lost #" + retainedIds[r]);

    c.context.switchTab("overview");
    c.server.requests.length = 0;
    renderCalls = 0;
    assertPolicyAnchor(c, "badgeCard", "badge");
    assert.strictEqual(c.context.location.hash, "#policy", "cross-workspace pnGo did not retain the policy route");
    assert.strictEqual(renderCalls, 1, "cross-workspace pnGo did not retain switchTab's single preview refresh");
    assert.strictEqual(countPosts(c.server), 0, "cross-workspace pnGo dispatched a POST");

    renderCalls = 0;
    var externalViews = ["saved", "saved", "saved", "history"];
    for (var e = 0; e < externalCards.length; e++) {
        assertPolicyAnchor(c, externalCards[e], externalViews[e]);
        assert.strictEqual(c.context.location.hash, "#policy", "external policy anchor changed the primary hash");
    }
    for (var s = 0; s < styleCards.length; s++) {
        c.api.switchPolicyView("badge");
        assertPolicyAnchor(c, styleCards[s], "style");
    }
    assert.strictEqual(renderCalls, 0, "same-workspace pnGo triggered an extra preview render");
    assert.strictEqual(countPosts(c.server), 0, "same-workspace pnGo dispatched a POST");

    c.elements.f_name.value = "Dirty tile policy";
    c.elements.f_dept.value = "DIRTY_DEPT";
    c.elements.f_template.value = "DIRTY_TILE_ONLY";
    c.elements.f_opacity.value = "201";
    c.elements.f_fontSize.value = "31";
    c.elements.f_fontFamily.value = "Dirty Tile Font";
    c.elements.f_isBold.value = "1";
    c.elements.f_colorRgb.value = "11,22,33";
    c.elements.f_angle.value = "17";
    c.elements.f_spacingX.value = "450";
    c.elements.f_spacingY.value = "260";
    c.elements.f_tileX.value = "-320";
    c.elements.f_tileY.value = "70";
    c.elements.f_adaptStrength.value = "55";
    c.elements.f_adaptive.value = "0";
    c.elements.f_adaptiveScope.value = "global";
    c.elements.f_adaptivePerf.value = "eco";
    c.elements.f_watermark_enabled.value = "0";
    c.elements.v_vault.value = "off";
    c.elements.v_max.value = "777";
    c.elements.v_days.value = "45";
    c.elements.v_fetch.value = "off";
    c.elements.v_sync.value = "on";

    c.elements.b_on.value = "1";
    c.elements.b_hover_action.value = "move";
    c.elements.b_per_monitor.value = "0";
    c.elements.b_text.value = "独立标语 Task 2";
    c.elements.b_size.value = "29";
    c.elements.b_color.value = "#0a141e";
    c.elements.b_ta.value = "201";
    c.elements.b_bg_mode.value = "custom";
    c.elements.b_bg_color.value = "#28323c";
    c.elements.b_ba.value = "77";
    c.elements.b_mr.value = "901";
    c.elements.b_mt.value = "33";
    var expectedBadge = {
        badgeEnabled: true,
        badgeHoverAction: "move",
        badgePerMonitor: false,
        badgeText: "独立标语 Task 2",
        badgeFontSize: 29,
        badgeColorRgb: "10,20,30",
        badgeTextAlpha: 201,
        badgeBgColorRgb: "40,50,60",
        badgeBgAlpha: 77,
        badgePosX: 901,
        badgePosY: 33
    };

    c.server.requests.length = 0;
    c.api.switchPolicyView("badge");
    c.context.dispatchBadgePolicy();
    var badgeRequest = lastPolicyPostRequest(c.server);
    assert.ok(badgeRequest, "independent badge dispatch did not POST");
    assert.strictEqual(badgeRequest.path, "/api/policies");
    assert.deepStrictEqual(badgeRequest.body, expectedBadge,
        "badge dispatch leaked dirty tile, adaptive, screenshot, vault, or metadata fields");

    var postsBeforeToggle = countPosts(c.server);
    c.context.toggleBadge();
    assert.strictEqual(countPosts(c.server), postsBeforeToggle + 1, "toggleBadge did not immediately dispatch once");
    var expectedToggledBadge = clone(expectedBadge);
    expectedToggledBadge.badgeEnabled = false;
    assert.deepStrictEqual(lastPolicyPostRequest(c.server).body, expectedToggledBadge,
        "toggleBadge stopped using the independent badge-only payload");

    c.elements.b_on.value = "1";
    c.context.dispatchPolicy();
    var fullRequest = lastPolicyPostRequest(c.server);
    assert.ok(fullRequest, "full policy dispatch did not POST");
    assert.strictEqual(fullRequest.path, "/api/policies");
    var full = fullRequest.body;
    assert.strictEqual(full.name, "Dirty tile policy");
    assert.strictEqual(full.dept, "DIRTY_DEPT");
    assert.strictEqual(full.visibleWatermark.contentPattern, "DIRTY_TILE_ONLY");
    assert.strictEqual(full.visibleWatermark.opacity, 0.788);
    assert.strictEqual(full.visibleWatermark.fontSize, 31);
    assert.strictEqual(full.visibleWatermark.fontFamily, "Dirty Tile Font");
    assert.strictEqual(full.visibleWatermark.fontWeight, "bold");
    assert.strictEqual(full.visibleWatermark.colorRgb, "11,22,33");
    assert.strictEqual(full.visibleWatermark.rotation, 17);
    assert.strictEqual(full.visibleWatermark.spacingX, 450);
    assert.strictEqual(full.visibleWatermark.spacingY, 260);
    assert.strictEqual(full.visibleWatermark.tileOffsetX, -320);
    assert.strictEqual(full.visibleWatermark.tileOffsetY, 70);
    assert.strictEqual(full.visibleWatermark.adaptiveStrength, 55);
    assert.strictEqual(full.watermarkEnabled, false);
    assert.strictEqual(full.adaptiveColor, false);
    assert.strictEqual(full.adaptiveScope, "global");
    assert.strictEqual(full.adaptivePerf, "eco");
    assert.strictEqual(full.shot_vault, "off");
    assert.strictEqual(full.shot_vault_max_mb, 777);
    assert.strictEqual(full.shot_vault_days, 45);
    assert.strictEqual(full.forensic_fetch, "off");
    assert.strictEqual(full.shot_auto_sync, "on");
    assert.ok(Object.prototype.hasOwnProperty.call(full, "screenshotPolicy"), "full policy dispatch lost screenshotPolicy");
    for (var key in expectedBadge) {
        if (Object.prototype.hasOwnProperty.call(expectedBadge, key)) {
            assert.deepStrictEqual(full[key], expectedBadge[key], "full policy dispatch lost badge field " + key);
        }
    }
}

function Policy_LibraryTargetedHistoryUseExistingRoutes() {
    var c = createConsole();
    requireFunction(c.api.switchPolicyView, "switchPolicyView");
    requireFunction(c.api.loadPolicies, "loadPolicies");
    requireFunction(c.api.loadTargeted, "loadTargeted");

    var styleMarkup = policyMarkupBetween("policy-style", "policy-badge");
    var badgeMarkup = policyMarkupBetween("policy-badge", "policy-saved");
    var savedMarkup = policyMarkupBetween("policy-saved", "policy-history");
    var historyMarkup = policyMarkupBetween("policy-history", "tab-capture");
    var savedCards = ["card-saved", "card-targeted", "card-effprev"];
    for (var i = 0; i < savedCards.length; i++) {
        assert.ok(savedMarkup.indexOf('id="' + savedCards[i] + '"') >= 0,
            savedCards[i] + " is not owned by #policy-saved");
        assert.ok(historyMarkup.indexOf('id="' + savedCards[i] + '"') < 0,
            savedCards[i] + " leaked into #policy-history");
        assert.ok(styleMarkup.indexOf('id="' + savedCards[i] + '"') < 0 &&
            badgeMarkup.indexOf('id="' + savedCards[i] + '"') < 0,
            savedCards[i] + " leaked into an editor view");
    }
    assert.ok(historyMarkup.indexOf('id="card-history"') >= 0,
        "card-history is not owned by #policy-history");
    assert.ok(savedMarkup.indexOf('id="card-history"') < 0 &&
        styleMarkup.indexOf('id="card-history"') < 0 && badgeMarkup.indexOf('id="card-history"') < 0,
        "card-history leaked outside #policy-history");
    assertPolicyViewState(c, "style");

    c.context.switchTab("policy");
    var originalRenderPreview = c.context.renderPreview;
    var renderCalls = 0;
    c.context.renderPreview = function () { renderCalls++; return originalRenderPreview(); };
    c.server.requests.length = 0;
    renderCalls = 0;
    var hash = c.context.location.hash;
    c.api.switchPolicyView("saved");
    assertPolicyViewState(c, "saved");
    c.api.switchPolicyView("history");
    assertPolicyViewState(c, "history");
    assert.strictEqual(c.context.location.hash, hash, "library/history navigation changed the primary hash");
    assert.strictEqual(countPosts(c.server), 0, "library/history navigation dispatched a POST");
    assert.strictEqual(renderCalls, 0, "library/history navigation refreshed the tile preview");
    c.api.switchPolicyView("saved/extra");
    assertPolicyViewState(c, "history");
    assert.strictEqual(countPosts(c.server), 0, "an invalid library view dispatched a POST");

    var anchors = [
        ["card-saved", "saved"],
        ["card-targeted", "saved"],
        ["card-effprev", "saved"],
        ["card-history", "history"]
    ];
    for (var a = 0; a < anchors.length; a++) assertPolicyAnchor(c, anchors[a][0], anchors[a][1]);
    assert.strictEqual(renderCalls, 0, "policy anchors triggered an extra tile preview");
    assert.strictEqual(countPosts(c.server), 0, "policy anchors dispatched a POST");
    assert.strictEqual(requestsMatching(c.server, "GET", "/api/effective?").length, 0,
        "navigating to effective preview autoqueried a terminal");

    c.context.switchTab("fleet");
    c.api.switchPolicyView("history");
    c.server.requests.length = 0;
    var targetedScrollsBeforeGroup = c.elements["card-targeted"].scrollIntoViewCalls.length;
    c.context.groupToPolicy("财务组", "host", "PC-FIN-*");
    assertPolicyViewState(c, "saved");
    assert.strictEqual(c.elements.tgtScope.value, "host:PC-FIN-*", "group cross-link did not prefill its scope");
    assert.strictEqual(c.elements["card-targeted"].scrollIntoViewCalls.length, targetedScrollsBeforeGroup + 1,
        "group cross-link did not reveal the targeted card");
    assert.strictEqual(c.elements.tgtScope.focusCalls.length, 1, "group cross-link did not focus the scope editor");
    c.flushTimeouts();
    assert.strictEqual(countPosts(c.server), 0, "group cross-link dispatched an unsaved policy");
    assert.strictEqual(requestsMatching(c.server, "GET", "/api/effective?").length, 0,
        "group cross-link autoqueried effective policy");

    var routes = createConsole();
    var saved = rawPolicyFixture();
    saved.id = "pol/A'B\\C";
    saved.name = "Route fixture";
    routes.server.savedPolicies = [saved];
    routes.server.targeted = [{
        id: "tgt/A'B\\C",
        name: "Target route fixture",
        scope: "host:PC-FIN-*",
        scopeCount: 1,
        screenshotPolicy: "watermark",
        rev: 3,
        hits: 0,
        updatedAt: "now"
    }];
    routes.server.history = [
        { idx: 7, time: "2026-11-17 10:00:00", admin: "admin", action: "targeted", name: "older", scope: "host:PC-*", rev: 8 },
        { idx: 41, time: "2026-11-18 10:00:00", admin: "admin", action: "global", name: "newest", rev: 9 }
    ];
    routes.api.loadPolicies();
    routes.api.loadTargeted();
    routes.context.loadPolicyHistory();
    assert.ok(routes.elements.policyTableBody.innerHTML.indexOf("pol/A\\'B\\\\C") >= 0,
        "saved-policy inline actions did not preserve jsArgEsc ID encoding");
    assert.ok(routes.elements.targetedTableBody.innerHTML.indexOf("tgt/A\\'B\\\\C") >= 0,
        "targeted inline actions did not preserve jsArgEsc ID encoding");
    var historyHtml = routes.elements.policyHistoryBody.innerHTML;
    assert.ok(historyHtml.indexOf("rollbackPolicy(41)") >= 0 && historyHtml.indexOf("rollbackPolicy(7)") >= 0,
        "history actions stopped using the server idx");
    assert.ok(historyHtml.indexOf("rollbackPolicy(41)") < historyHtml.indexOf("rollbackPolicy(7)"),
        "history rendering no longer follows server order");

    routes.api.switchPolicyView("saved");
    var postsBeforeLoad = countPosts(routes.server);
    routes.context.applySavedPolicy(saved.id, false);
    assertPolicyViewState(routes, "style");
    assert.strictEqual(routes.elements.f_template.value, saved.visibleWatermark.contentPattern,
        "saved policy did not load through the existing editor mapping");
    assert.strictEqual(countPosts(routes.server), postsBeforeLoad, "ordinary saved-policy load auto dispatched");
    routes.flushTimeouts();
    assert.strictEqual(countPosts(routes.server), postsBeforeLoad, "ordinary saved-policy load dispatched later");
    var policyGets = requestsMatching(routes.server, "GET", "/api/policies?t=");
    assert.ok(policyGets.length >= 2, "saved-policy load stopped using GET /api/policies");
    assert.ok(/^\/api\/policies\?t=[0-9]+$/.test(policyGets[policyGets.length - 1].path),
        "saved-policy load changed its request path");

    routes.context.applySavedPolicy(saved.id, true);
    assert.strictEqual(countPosts(routes.server), postsBeforeLoad,
        "explicit load-and-dispatch posted before its existing delay");
    var loadTimers = routes.flushTimeouts();
    var delayedDispatches = 0;
    for (var timerIndex = 0; timerIndex < loadTimers.length; timerIndex++) {
        if (loadTimers[timerIndex].delay === 80) delayedDispatches++;
    }
    assert.strictEqual(delayedDispatches, 1, "explicit load-and-dispatch did not retain exactly one 80ms timer");
    assert.strictEqual(countPosts(routes.server), postsBeforeLoad + 1,
        "explicit load-and-dispatch did not dispatch exactly once");
    assert.strictEqual(lastPolicyPostRequest(routes.server).path, "/api/policies",
        "explicit load-and-dispatch changed its POST route");

    var confirmCalls = 0;
    routes.context.confirm = function () { confirmCalls++; return false; };
    routes.context.deleteSavedPolicy(saved.id);
    routes.context.untargetPolicy(routes.server.targeted[0].id);
    assert.strictEqual(confirmCalls, 0, "delete or untarget gained a confirmation");
    var deleteRequests = requestsMatching(routes.server, "DELETE", "/api/policies/");
    assert.strictEqual(deleteRequests.length, 1, "saved-policy delete did not issue one DELETE");
    assert.strictEqual(deleteRequests[0].path, "/api/policies/pol%2FA'B%5CC",
        "saved-policy delete did not encode its ID");
    var untargetRequests = requestsMatching(routes.server, "DELETE", "/api/targeted/");
    assert.strictEqual(untargetRequests.length, 1, "untarget did not issue one DELETE");
    assert.strictEqual(untargetRequests[0].path, "/api/targeted/tgt%2FA'B%5CC",
        "untarget did not encode its ID");

    routes.context.rollbackPolicy(41);
    assert.strictEqual(confirmCalls, 1, "rollback no longer asks for confirmation");
    assert.strictEqual(requestsMatching(routes.server, "POST", "/api/policy/rollback").length, 0,
        "cancelled rollback still posted");
    routes.context.confirm = function () { confirmCalls++; return true; };
    routes.context.rollbackPolicy(41);
    var rollbackRequests = requestsMatching(routes.server, "POST", "/api/policy/rollback");
    assert.strictEqual(rollbackRequests.length, 1, "confirmed rollback did not post once");
    assert.strictEqual(rollbackRequests[0].path, "/api/policy/rollback", "rollback route changed");
    assert.deepStrictEqual(rollbackRequests[0].body, { idx: 41 }, "rollback body no longer contains only server idx");

    var rich = createConsole();
    var richSaved = rawPolicyFixture({ contentPattern: "<b>Rich route</b>" });
    rich.server.savedPolicies = [richSaved];
    rich.api.loadPolicies();
    var richConfirms = 0;
    rich.context.confirm = function () { richConfirms++; return false; };
    rich.context.applySavedPolicy(richSaved.id, true);
    rich.flushTimeouts();
    assert.strictEqual(richConfirms, 1, "rich saved-policy dispatch lost its confirmation");
    assert.strictEqual(countPosts(rich.server), 0, "cancelled rich saved-policy dispatch still posted");
    rich.elements.tgtPolicy.value = richSaved.id;
    rich.elements.tgtScope.value = "PC-RICH";
    rich.elements.tgtWatermarkOverride.value = "inherit";
    rich.context.dispatchTargeted();
    assert.strictEqual(richConfirms, 2, "rich targeted dispatch lost its confirmation");
    assert.strictEqual(countPosts(rich.server), 0, "cancelled rich targeted dispatch still posted");

    var effective = createConsole();
    effective.server.effective = {
        source: "global",
        policyName: "Effective route",
        policyId: "pol-effective",
        rev: 2,
        hash: "abc",
        flat: flatFixture()
    };
    effective.elements.effDevice.value = "PC / 01";
    effective.elements.effUser.value = "alice@example.com";
    effective.elements.effIp.value = "172.16.91.29";
    effective.context.previewEffective();
    var effectiveRequests = requestsMatching(effective.server, "GET", "/api/effective?");
    assert.strictEqual(effectiveRequests.length, 1, "effective preview did not issue one GET");
    assert.strictEqual(effectiveRequests[0].path,
        "/api/effective?deviceId=PC%20%2F%2001&username=alice%40example.com&ip=172.16.91.29",
        "effective preview changed its route or query encoding");
    assert.ok(effective.elements.effResult.innerHTML.indexOf("Effective route") >= 0,
        "effective preview did not render the server result");
    assert.strictEqual(countPosts(effective.server), 0, "effective preview dispatched a mutation");
}

function Policy_UnifiedActionsDoNotLeakDirtyFields() {
    var c = createConsole();
    var headerMarkup = policyMarkupBetween("policyNav", "policyViewNav");
    var policyMarkup = workspaceSection("policy");
    assert.ok(c.elements.policyActions, "missing unified page-level #policyActions");
    assert.ok(headerMarkup.indexOf('id="policyActions"') >= 0,
        "unified policy actions were not raised into the page header");
    var directActions = [
        'onclick="dispatchPolicy()"',
        'onclick="savePolicyOnly()"',
        'onclick="reloadFromServer()"'
    ];
    for (var i = 0; i < directActions.length; i++) {
        assert.strictEqual(textOccurrences(headerMarkup, directActions[i]), 1,
            "unified header does not directly retain " + directActions[i]);
        assert.strictEqual(textOccurrences(policyMarkup, directActions[i]), 1,
            "policy workspace duplicated or wrapped " + directActions[i]);
    }
    assert.strictEqual(textOccurrences(policyMarkup, 'id="policyMsg"'), 1, "policyMsg is not a singleton");
    assert.ok(headerMarkup.indexOf('id="policyMsg"') >= 0, "policyMsg was not raised with the unified actions");
    var savedCardMarkup = policyMarkupBetween("card-saved", "card-targeted");
    assert.ok(savedCardMarkup.indexOf('id="policyActions"') < 0 && savedCardMarkup.indexOf('id="policyMsg"') < 0,
        "saved-policy card retained a duplicate unified action group");

    dirtyTileFields(c, "UNIFIED");
    var fullPolicyKeys = [
        "id", "name", "dept", "enabled", "visibleWatermark", "watermarkEnabled", "screenshotPolicy",
        "adaptiveColor", "adaptiveScope", "adaptivePerf", "adaptiveIntervalMs", "serverEndpoint", "source", "updatedAt", "shot_vault",
        "shot_vault_max_mb", "shot_vault_days", "forensic_fetch", "shot_auto_sync", "badgeEnabled",
        "badgeHoverAction", "badgePerMonitor", "badgeText", "badgeFontSize", "badgeColorRgb",
        "badgeTextAlpha", "badgeBgColorRgb", "badgeBgAlpha", "badgePosX", "badgePosY"
    ];
    c.context.dispatchPolicy();
    var dispatchRequest = lastPolicyPostRequest(c.server);
    assert.ok(dispatchRequest, "unified dispatch did not POST");
    assert.strictEqual(dispatchRequest.path, "/api/policies", "unified dispatch changed its route");
    assertExactKeys(dispatchRequest.body, fullPolicyKeys, "unified dispatch changed the full-policy field set");
    assert.strictEqual(dispatchRequest.body.name, "UNIFIED dirty name", "unified dispatch ignored the editor");
    assert.strictEqual(dispatchRequest.body.visibleWatermark.contentPattern, "UNIFIED dirty tile",
        "unified dispatch ignored the dirty tile template");
    assert.strictEqual(dispatchRequest.body.adaptiveScope, "global", "unified dispatch lost adaptiveScope");
    assert.strictEqual(dispatchRequest.body.adaptivePerf, "eco", "unified dispatch lost adaptivePerf");
    assert.strictEqual(dispatchRequest.body.adaptiveIntervalMs, 3000, "unified dispatch lost adaptiveIntervalMs");

    c.context.savePolicyOnly();
    var saveRequest = lastPolicyPostRequest(c.server);
    assert.strictEqual(saveRequest.path, "/api/policies?saveOnly=1", "save-only lost saveOnly=1");
    assertExactKeys(saveRequest.body, fullPolicyKeys, "save-only changed the full-policy field set");
    assert.strictEqual(saveRequest.body.visibleWatermark.contentPattern, "UNIFIED dirty tile",
        "save-only ignored the dirty tile template");

    c.server.flat = flatFixture({ dept: "SERVER_DEPT", template: "SERVER_TEMPLATE", fontFamily: "Server Font" });
    var postsBeforeReload = countPosts(c.server);
    c.context.reloadFromServer();
    assert.strictEqual(countPosts(c.server), postsBeforeReload, "reload-from-server posted a policy");
    var reloadRequests = requestsMatching(c.server, "GET", "/api/policy/get?t=");
    assert.strictEqual(reloadRequests.length, 1, "reload-from-server stopped using GET /api/policy/get");
    assert.ok(/^\/api\/policy\/get\?t=[0-9]+$/.test(reloadRequests[0].path), "reload-from-server changed its route");
    assert.strictEqual(c.elements.f_dept.value, "SERVER_DEPT", "reload-from-server did not restore department");
    assert.strictEqual(c.elements.f_template.value, "SERVER_TEMPLATE", "reload-from-server did not restore template");
    assert.strictEqual(c.elements.f_fontFamily.value, "Server Font", "reload-from-server did not restore font");

    dirtyTileFields(c, "DECOUPLED");
    c.elements.b_on.value = "1";
    c.elements.b_hover_action.value = "move";
    c.elements.b_per_monitor.value = "0";
    c.elements.b_text.value = "BADGE_ONLY";
    c.elements.b_size.value = "29";
    c.elements.b_color.value = "#0a141e";
    c.elements.b_ta.value = "201";
    c.elements.b_bg_mode.value = "custom";
    c.elements.b_bg_color.value = "#28323c";
    c.elements.b_ba.value = "77";
    c.elements.b_mr.value = "901";
    c.elements.b_mt.value = "33";
    var expectedBadge = {
        badgeEnabled: true,
        badgeHoverAction: "move",
        badgePerMonitor: false,
        badgeText: "BADGE_ONLY",
        badgeFontSize: 29,
        badgeColorRgb: "10,20,30",
        badgeTextAlpha: 201,
        badgeBgColorRgb: "40,50,60",
        badgeBgAlpha: 77,
        badgePosX: 901,
        badgePosY: 33
    };
    c.context.dispatchBadgePolicy();
    assert.deepStrictEqual(lastPolicyPostRequest(c.server).body, expectedBadge,
        "badge dispatch leaked dirty tile or vault fields");
    c.context.toggleBadge();
    var expectedToggledBadge = clone(expectedBadge);
    expectedToggledBadge.badgeEnabled = false;
    assert.deepStrictEqual(lastPolicyPostRequest(c.server).body, expectedToggledBadge,
        "toggleBadge stopped using its independent badge-only POST");

    dirtyTileFields(c, "SCREENSHOT");
    c.context.selectShot("block");
    c.elements.shotApplyTargeted.checked = false;
    c.context.dispatchScreenshotPolicy();
    assert.deepStrictEqual(lastPolicyPostRequest(c.server).body, {
        screenshotPolicy: "block",
        applyScreenshotToTargeted: false
    }, "screenshot dispatch leaked dirty tile, badge, vault, or metadata fields");

    dirtyTileFields(c, "VAULT");
    c.elements.v_vault.value = "off";
    c.elements.v_max.value = "777";
    c.elements.v_days.value = "45";
    c.elements.v_fetch.value = "off";
    c.elements.v_sync.value = "on";
    c.context.dispatchVaultPolicy();
    assert.deepStrictEqual(lastPolicyPostRequest(c.server).body, {
        shot_vault: "off",
        shot_vault_max_mb: 777,
        shot_vault_days: 45,
        forensic_fetch: "off",
        shot_auto_sync: "on"
    }, "vault dispatch leaked dirty tile, badge, screenshot, or metadata fields");

    var targetedConsole = createConsole();
    var saved = rawPolicyFixture();
    saved.id = "pol-target-source";
    saved.name = "Saved targeted source";
    saved.adaptiveScope = "global";
    saved.adaptivePerf = "fast";
    saved.source = "saved-source";
    saved.updatedAt = "saved-time";
    targetedConsole.server.savedPolicies = [saved];
    targetedConsole.api.loadPolicies();
    dirtyTileFields(targetedConsole, "TARGETED");
    targetedConsole.elements.b_text.value = "DIRTY_BADGE";
    targetedConsole.elements.v_max.value = "9999";
    targetedConsole.elements.tgtPolicy.value = saved.id;
    targetedConsole.elements.tgtScope.value = "host:PC-FIN-*";
    targetedConsole.elements.tgtWatermarkOverride.value = "off";
    targetedConsole.context.dispatchTargeted();
    var expectedTargeted = clone(saved);
    expectedTargeted.targetScope = "host:PC-FIN-*";
    expectedTargeted.watermarkEnabled = false;
    expectedTargeted.visibleWatermark.enabled = false;
    assert.deepStrictEqual(lastPolicyPostRequest(targetedConsole.server).body, expectedTargeted,
        "targeted dispatch did not clone the saved policy plus only scope/watermark overrides");

    targetedConsole.elements.tgtPolicy.value = saved.id;
    targetedConsole.elements.tgtScope.value = "PC-INHERIT";
    targetedConsole.elements.tgtWatermarkOverride.value = "inherit";
    targetedConsole.context.dispatchTargeted();
    var expectedInherited = clone(saved);
    expectedInherited.targetScope = "PC-INHERIT";
    assert.deepStrictEqual(lastPolicyPostRequest(targetedConsole.server).body, expectedInherited,
        "targeted watermark override mutated the saved policy used by a later dispatch");
}

function Policy_DualMonitorPreviewRemainsAvailable() {
    var c = createConsole();
    requireFunction(c.api.switchPolicyView, "switchPolicyView");
    requireFunction(c.context.openZoomPreview, "openZoomPreview");
    requireFunction(c.context.closeZoomPreview, "closeZoomPreview");
    c.context.switchTab("policy");
    var originalRenderPreview = c.context.renderPreview;
    var renderCalls = 0;
    c.context.renderPreview = function () {
        renderCalls++;
        return originalRenderPreview();
    };
    var postsBefore = countPosts(c.server);
    renderCalls = 0;

    c.api.switchPolicyView("badge");
    assert.strictEqual(renderCalls, 0, "leaving the style view called renderPreview");
    resetDualCanvasOperations(c);
    c.context.renderPreview();
    var baseline1 = snapshotPreviewOperations(c, "previewCanvas1");
    var baseline2 = snapshotPreviewOperations(c, "previewCanvas2");
    assert.ok(baseline1.length > 0 && baseline2.length > 0,
        "renderPreview skipped hidden-view canvases instead of preserving both monitor renders");
    assert.strictEqual(c.elements.previewDeviceLabel1.innerHTML, "\\\\.\\DISPLAY1");
    assert.strictEqual(c.elements.previewDeviceLabel2.innerHTML, "\\\\.\\DISPLAY2");
    assert.ok(c.elements.previewBoundsLabel1.innerHTML.indexOf("(-1920,0,1920,1080)") >= 0,
        "DISPLAY1 negative absolute origin is unavailable");
    assert.ok(c.elements.previewBoundsLabel1.innerHTML.indexOf("(0,0,1920,1080)") >= 0,
        "DISPLAY1 local origin is unavailable");
    assert.strictEqual(c.elements.previewSourceLabel1.innerHTML, "sample");
    assert.strictEqual(c.elements.previewSourceLabel2.innerHTML, "last-known-good");
    assert.strictEqual(c.elements.previewBucketLabel1.innerHTML, "bucket 0");
    assert.strictEqual(c.elements.previewBucketLabel2.innerHTML, "bucket 2");

    c.api.switchPolicyView("style");
    assert.strictEqual(renderCalls, 1, "returning to the style view called renderPreview");
    resetDualCanvasOperations(c);
    c.context.renderPreview();
    assert.strictEqual(JSON.stringify(snapshotPreviewOperations(c, "previewCanvas1")), JSON.stringify(baseline1),
        "DISPLAY1 operations changed after the badge/style view round trip");
    assert.strictEqual(JSON.stringify(snapshotPreviewOperations(c, "previewCanvas2")), JSON.stringify(baseline2),
        "DISPLAY2 operations changed after the badge/style view round trip");

    resetDualCanvasOperations(c);
    c.context.reorderDualMonitorPreviewControls();
    assert.strictEqual(JSON.stringify(snapshotPreviewOperations(c, "previewCanvas1")), JSON.stringify(baseline1),
        "enumeration swap changed DISPLAY1 operations");
    assert.strictEqual(JSON.stringify(snapshotPreviewOperations(c, "previewCanvas2")), JSON.stringify(baseline2),
        "enumeration swap changed DISPLAY2 operations");
    assert.strictEqual(c.elements.previewDeviceLabel1.innerHTML, "\\\\.\\DISPLAY1");
    assert.strictEqual(c.elements.previewDeviceLabel2.innerHTML, "\\\\.\\DISPLAY2");
    var model = c.api.buildDualMonitorPreviewModel(dualPreviewFlat({ template: "POLICY_VIEW" }), dualMonitorInputs());
    var reordered = c.api.reorderDualMonitorPreview(model);
    assert.strictEqual(reordered.signature, model.signature, "enumeration swap changed the preview signature");
    assert.strictEqual(JSON.stringify(reordered.monitors), JSON.stringify(model.monitors),
        "enumeration swap changed canonical monitor state");

    previewOperations(c, "previewZoomCanvas").length = 0;
    c.context.openZoomPreview();
    assert.strictEqual(c.elements.previewZoomMask.style.display, "block", "zoom preview did not open");
    assert.ok(previewOperations(c, "previewZoomCanvas").length > 0, "zoom preview did not render its canvas");
    c.context.closeZoomPreview();
    assert.strictEqual(c.elements.previewZoomMask.style.display, "none", "zoom preview did not close");

    var fallbackInputs = dualMonitorInputs();
    fallbackInputs[0].background = "custom";
    fallbackInputs[0].luminance = 0;
    fallbackInputs[0].source = "fallback";
    var fallbackModel = c.api.buildDualMonitorPreviewModel(dualPreviewFlat(), fallbackInputs);
    assert.strictEqual(fallbackModel.monitors[0].luminance, 150, "fallback preview no longer uses luminance 150");
    assert.strictEqual(fallbackModel.monitors[0].bucket, 2, "fallback preview no longer uses bucket 2");
    c.elements.previewBackground1.value = "custom";
    c.elements.previewCustomLuminance1.value = "0";
    c.elements.previewSource1.value = "fallback";
    resetDualCanvasOperations(c);
    c.context.renderPreview();
    assert.strictEqual(c.elements.previewSourceLabel1.innerHTML, "fallback");
    assert.strictEqual(c.elements.previewBucketLabel1.innerHTML, "bucket 2");
    assert.ok(previewOperations(c, "previewCanvas1").length > 0 && previewOperations(c, "previewCanvas2").length > 0,
        "fallback preview skipped one of the dual canvases");
    assert.strictEqual(countPosts(c.server), postsBefore, "preview, reorder, view switching, or zoom dispatched a POST");
}

function fleetClientFixture(deviceId) {
    return {
        deviceId: deviceId,
        hostname: "HOST-ORIGINAL",
        username: "zhang.san",
        empId: "E-001",
        ip: "10.20.31.50",
        department: "Old Dept",
        group: "IP 优先",
        os: "Windows",
        osVersion: "11",
        agentVersion: "2.25.0",
        policyId: "pol-default-01",
        appliedRev: 3,
        expectedRev: 4,
        policySynced: false,
        screenshotPolicy: "watermark",
        lastHeartbeat: "2026-11-18 10:00:00",
        lastHeartbeatTimestamp: 0,
        status: "offline",
        tamperCount: 0
    };
}

function mutationCount(server) {
    var count = 0;
    for (var i = 0; i < server.requests.length; i++) {
        if (server.requests[i].method !== "GET") count++;
    }
    return count;
}

function selectionPolicy(id, name) {
    var policy = rawPolicyFixture();
    policy.id = id;
    policy.name = name;
    return policy;
}

function selectionClient(index) {
    var id = "PC-" + ("00" + index).slice(-3);
    var client = fleetClientFixture(id);
    client.hostname = "HOST-" + id;
    client.department = index % 2 === 0 ? "Finance" : "HR";
    client.group = index % 2 === 0 ? "G-Finance" : "G-HR";
    client.policyId = index % 3 === 0 ? "pol-a" : "pol-default-01";
    client.lastHeartbeatTimestamp = index % 4 === 0 ? Date.now() : 0;
    client.status = index % 4 === 0 ? "online" : "offline";
    client.policySynced = true;
    return client;
}

// "checked" is tautological: every row contains this.checked in its inline onclick.
// Pin the exact rendered attribute on the expected row instead, and count the
// discriminating " checked>" marker so an always-checked row cannot pass either.
function fleetRowCheckboxMarker(deviceId, checked) {
    return "fleetDeviceChecked('" + deviceId + "',this.checked)\"" + (checked ? " checked" : "") + "></td>";
}

function fleetCheckedRowCount(innerHTML) {
    return String(innerHTML).split(" checked>").length - 1;
}

function selectionConsole(clientCount) {
    var c = createConsole();
    c.server.savedPolicies = [selectionPolicy("pol-a", "Alpha"), selectionPolicy("pol-b", "Beta")];
    c.server.targeted = [
        { id: "pol-a", name: "Alpha", scope: "dept:finance", scopeCount: 1 },
        { id: "pol-b", name: "Beta", scope: "pc-100\nhost:lab-", scopeCount: 2 }
    ];
    c.server.clients = [];
    for (var i = 0; i < clientCount; i++) c.server.clients.push(selectionClient(i));
    c.context.switchTab("fleet");
    c.api.loadPolicies();
    c.api.loadTargeted();
    return c;
}

function Fleet_CheckboxDispatchCrossDeptPersistsAcrossRefreshAndPaging() {
    var c = selectionConsole(101);
    assert.ok(c.elements.selDispatch && c.elements.selPolicy && c.elements.selSteal && c.elements.selMsg,
        "selection dispatch panel controls are missing");
    assert.ok((" " + c.elements.selDispatch.className + " ").indexOf(" card ") < 0,
        "selection panel must not become a 22nd business card");
    assert.ok(c.elements.fleetDept && c.elements.fleetSelectAll, "department filter or select-all checkbox is missing");
    requireFunction(c.context.fleetDeviceChecked, "fleetDeviceChecked");
    requireFunction(c.context.fleetSelectAll, "fleetSelectAll");
    requireFunction(c.context.selectionAssign, "selectionAssign");

    c.context.fleetDeviceChecked("PC-000", true);
    c.context.fleetPage(1);
    assert.ok(String(c.elements.fleetTableBody.innerHTML).indexOf("PC-100") >= 0, "second fleet page did not render");
    c.context.fleetDeviceChecked("PC-100", true);
    c.server.clients[0].hostname = "HOST-REFRESHED";
    c.context.switchTab("fleet");
    assert.ok(String(c.elements.selCount.innerHTML).indexOf("2") >= 0, "refresh dropped cross-page checked state");
    var refreshedRows = String(c.elements.fleetTableBody.innerHTML);
    assert.ok(refreshedRows.indexOf(fleetRowCheckboxMarker("PC-100", true)) >= 0,
        "refreshed checked row did not render its exact checked attribute");
    assert.strictEqual(fleetCheckedRowCount(refreshedRows), 1, "refreshed page rendered an unexpected number of checked rows");

    c.elements.selPolicy.value = "pol-a";
    c.elements.selSteal.checked = true;
    var confirmation = "";
    c.context.confirm = function (message) { confirmation = String(message); return true; };
    c.context.selectionAssign();
    var post = c.server.lastDispatchPost();
    assert.ok(post, "selection assign did not use POST /api/targeted/dispatch");
    assert.deepStrictEqual(post.deviceIds.slice().sort(), ["PC-000", "PC-100"], "dispatch did not send the exact checked deviceId set");
    assert.strictEqual(post.policyId, "pol-a");
    assert.strictEqual(post.mode, "assign");
    assert.strictEqual(post.steal, true);
    assert.ok(confirmation.indexOf("Alpha") >= 0 && confirmation.indexOf("2") >= 0 && confirmation.indexOf("1") >= 0,
        "confirmation omitted selected count, policy name, or predicted conflict count: " + confirmation);
    assert.ok(String(c.elements.selMsg.innerHTML).indexOf("✔") >= 0, "successful dispatch did not report success");
    assert.strictEqual(c.elements.selDispatch.style.display, "block", "success message was hidden with the cleared selection");
    assert.ok(String(c.elements.selCount.innerHTML).indexOf("0") >= 0, "successful dispatch did not clear the session selection");
}

function Fleet_DepartmentFilterCombinesAndSelectAllUsesFullFilteredSet() {
    var c = selectionConsole(8);
    // PC-000 is the single device that satisfies all four combined filters (Finance / G-Finance / online / pol-a);
    // each other device is excluded by exactly one of department, group, status or policy.
    var statuses = ["online", "online", "online", "online", "online", "online", "online", "online"];
    var departments = ["Finance", "HR", "HR", "Finance", "Finance", "Finance", "Finance", "Finance"];
    var groups = ["G-Finance", "G-Finance", "G-Finance", "G-Other", "G-Finance", "G-Finance", "G-Finance", "G-Finance"];
    var policies = ["pol-a", "pol-a", "pol-a", "pol-a", "pol-b", "pol-a", "pol-a", "pol-a"];
    for (var i = 0; i < c.server.clients.length; i++) {
        c.server.clients[i].status = statuses[i];
        c.server.clients[i].lastHeartbeatTimestamp = statuses[i] === "online" ? Date.now() : 0;
        c.server.clients[i].department = departments[i];
        c.server.clients[i].group = groups[i];
        c.server.clients[i].policyId = policies[i];
    }
    c.server.clients[5].status = "tampered";
    c.server.clients[6].department = "Finance";
    c.server.clients[6].policyId = "pol-default-01";
    c.server.clients[7].department = "HR";
    c.server.clients[7].group = "G-HR";
    c.context.switchTab("fleet");
    assert.ok(String(c.elements.fleetDept.innerHTML).indexOf("Finance") >= 0 &&
        String(c.elements.fleetDept.innerHTML).indexOf("HR") >= 0, "distinct department options were not rendered");

    c.elements.fleetDept.value = "Finance";
    c.context.fleetFilterChanged();
    c.elements.fleetGroup.value = "G-Finance";
    c.context.fleetGroupChanged();
    c.elements.fleetStatus.value = "online";
    c.elements.fleetPol.value = "pol-a";
    c.context.fleetFilterChanged();
    var rows = String(c.elements.fleetTableBody.innerHTML);
    assert.ok(String(c.elements.fleetInfo.innerHTML).indexOf("筛出 <b>1</b> 台") >= 0,
        "combined filters did not narrow the full fleet cache to exactly one device");
    assert.ok(rows.indexOf("PC-000") >= 0, "combined filters excluded the matching device");
    for (var i = 1; i < 8; i++) {
        var id = "PC-" + ("00" + i).slice(-3);
        assert.ok(rows.indexOf(id) < 0, "combined filters leaked " + id + " into the result");
    }
    c.context.fleetSelectAll(true);
    c.elements.selPolicy.value = "pol-a";
    c.context.selectionAssign();
    assert.deepStrictEqual(c.server.lastDispatchPost().deviceIds, ["PC-000"],
        "select-all did not operate on the complete combined filtered result");
}

function Fleet_SelectAllFilteredSpansEveryPage() {
    var c = selectionConsole(101);
    c.context.fleetSelectAll(true);
    c.elements.selPolicy.value = "pol-a";
    c.context.selectionAssign();
    var post = c.server.lastDispatchPost();
    assert.strictEqual(post.deviceIds.length, 101, "select-all stopped at the 100-row page boundary");
    assert.strictEqual(post.deviceIds[100], "PC-100", "select-all omitted the second page deviceId");
}

function Fleet_DispatchConflictKeepsSelectionAndUnassignUsesExactIds() {
    var c = selectionConsole(1);
    c.server.targeted[1].scope = "pc-000";
    c.api.loadTargeted();
    c.context.fleetDeviceChecked("PC-000", true);
    c.elements.selPolicy.value = "pol-a";
    c.elements.selSteal.checked = false;
    c.server.dispatchResponse = {
        success: false,
        error: "conflict",
        conflicts: [{ deviceId: "pc-000", ruleId: "pol-b" }]
    };
    c.server.failPaths["/api/targeted/dispatch"] = 409;
    c.context.selectionAssign();
    assert.ok(String(c.elements.selMsg.innerHTML).indexOf("pc-000") >= 0 &&
        String(c.elements.selMsg.innerHTML).indexOf("pol-b") >= 0, "409 response did not expose conflict details");
    assert.ok(String(c.elements.selCount.innerHTML).indexOf("1") >= 0, "409 cleared the checked selection");
    var conflictRows = String(c.elements.fleetTableBody.innerHTML);
    assert.ok(conflictRows.indexOf(fleetRowCheckboxMarker("PC-000", true)) >= 0,
        "409 unchecked the rendered row (exact checked attribute is missing)");
    assert.strictEqual(fleetCheckedRowCount(conflictRows), 1, "409 rendered an unexpected number of checked rows");

    delete c.server.failPaths["/api/targeted/dispatch"];
    c.server.dispatchResponse = null;
    c.context.selectionUnassign();
    var post = c.server.lastDispatchPost();
    assert.deepStrictEqual(post.deviceIds, ["PC-000"], "unassign changed the exact checked deviceId set");
    assert.strictEqual(post.mode, "unassign");
    assert.strictEqual(post.policyId, "");
    assert.strictEqual(post.steal, false);
}

function Fleet_DetailInlineDeptUsesExistingEndpoint() {
    var c = createConsole();
    requireFunction(c.api.openFleetDetail, "openFleetDetail");
    requireFunction(c.api.saveDept, "saveDept");
    var deviceId = "dev /?#%\\'中";
    c.server.clients = [fleetClientFixture(deviceId), fleetClientFixture("dev")];
    c.context.switchTab("fleet");

    assert.strictEqual(c.api.openFleetDetail("missing-device"), false, "unknown device unexpectedly opened a detail");
    assert.strictEqual(workspaceRequestCount(c, "/api/clients?"), 1, "opening an unknown device issued a fleet request");
    assert.strictEqual(c.api.openFleetDetail(deviceId), true, "exact cached device did not open");
    assert.strictEqual(c.elements.fleetDetail.style.display, "block", "detail panel did not become visible");
    assert.ok(String(c.elements.fleetDetailIdentity.innerHTML).indexOf("HOST-ORIGINAL") >= 0,
        "detail identity did not come from fleetState.cache");
    assert.strictEqual(c.elements.fleetDetailDept.value, "Old Dept", "detail department was not prefilled");
    assert.ok(String(c.elements.fleetDetailVersion.innerHTML).indexOf("2.25.0") >= 0,
        "detail omitted the client version");
    assert.ok(String(c.elements.fleetDetailHeartbeat.innerHTML).indexOf("2026-11-18 10:00:00") >= 0,
        "detail omitted the cached heartbeat");

    var promptCalls = 0;
    c.context.prompt = function () { promptCalls++; return "PROMPT MUST NOT BE USED"; };
    var expectedDept = "ABCDEFGHIJKLMNOPQRSTUVWXYZ123456";
    c.elements.fleetDetailDept.value = "  ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890  ";
    c.context.saveFleetDept();
    var expectedPath = "/api/clients/" + encodeURIComponent(deviceId) + "/dept";
    var deptPosts = [];
    for (var i = 0; i < c.server.requests.length; i++) {
        var request = c.server.requests[i];
        if (request.method === "POST" && request.path === expectedPath) deptPosts.push(request);
    }
    assert.strictEqual(deptPosts.length, 1, "inline department save did not use the existing encoded endpoint");
    assert.deepStrictEqual(deptPosts[0].body, { dept: expectedDept }, "department was not trimmed/truncated to 32 chars");
    assert.strictEqual(promptCalls, 0, "inline department save fell back to window.prompt");
    assert.strictEqual(c.server.clients[0].department, expectedDept, "fake server did not persist the department");
    assert.strictEqual(c.elements.fleetDetailDept.value, expectedDept, "successful save did not refresh the detail");

    c.server.clients[0].hostname = "HOST-REFRESHED";
    c.server.clients[0].agentVersion = "2.26.0";
    c.server.clients[0].appliedRev = 9;
    c.server.clients[0].lastHeartbeat = "2026-11-18 10:05:00";
    c.context.switchTab("fleet");
    assert.ok(String(c.elements.fleetDetailIdentity.innerHTML).indexOf("HOST-REFRESHED") >= 0,
        "selected detail was not refilled after refreshFleet");
    assert.ok(String(c.elements.fleetDetailVersion.innerHTML).indexOf("2.26.0") >= 0,
        "selected detail retained a stale version after refreshFleet");
    assert.ok(String(c.elements.fleetDetailHeartbeat.innerHTML).indexOf("2026-11-18 10:05:00") >= 0,
        "selected detail retained a stale heartbeat after refreshFleet");

    c.context.document.activeElement = c.elements.fleetDetailDept;
    c.elements.fleetDetailDept.value = "Focused Dept";
    c.server.clients[0].department = "Server Dept";
    c.context.switchTab("fleet");
    assert.strictEqual(c.elements.fleetDetailDept.value, "Focused Dept", "polling overwrote the focused department input");
    c.context.document.activeElement = null;
    c.elements.fleetDetailDept.value = "Dirty Dept";
    c.context.fleetDeptChanged();
    c.context.switchTab("fleet");
    assert.strictEqual(c.elements.fleetDetailDept.value, "Dirty Dept", "polling overwrote a dirty department input");
}

function Fleet_GroupEditorRoundTripPreservesOrderAndScope() {
    var c = createConsole();
    requireFunction(c.api.syncGroupEditorFromRaw, "syncGroupEditorFromRaw");
    requireFunction(c.api.serializeGroupEditor, "serializeGroupEditor");
    requireFunction(c.context.saveGroups, "saveGroups");
    var raw = "Host 重叠|host|10.0.|#a1b2c3|host note\n" +
        "IP 优先|ip|10.0.|#010203|ip note\n" +
        "Host 同类首中|host|PC-|#a0b0c0|first host\n" +
        "Host 同类后中|host|PC-|#d0e0f0|second host";
    c.api.syncGroupEditorFromRaw(raw);
    assert.strictEqual(c.elements.grpText.value, raw, "raw text was not synchronized with the group editor");
    assert.strictEqual(c.api.serializeGroupEditor(), raw,
        "round trip reordered IP/host or same-type first-match rows, colors, or notes");
    var editorHtml = String(c.elements.groupEditorBody.innerHTML);
    assert.ok(editorHtml.indexOf("Host 重叠") >= 0 && editorHtml.indexOf("Host 重叠") < editorHtml.indexOf("IP 优先"),
        "visual editor sorted host rows ahead of the original IP row semantics");
    assert.ok(editorHtml.indexOf("Host 同类首中") < editorHtml.indexOf("Host 同类后中"),
        "visual editor changed same-type first-match priority");
    assert.ok(editorHtml.indexOf("#a1b2c3") >= 0 && editorHtml.indexOf("host note") >= 0,
        "visual editor dropped color or note fields");

    c.context.groupEditorField(1, "note", "ip note changed");
    var editedRaw = raw.replace("ip note", "ip note changed");
    assert.strictEqual(c.api.serializeGroupEditor(), editedRaw, "table edit did not serialize in row order");
    assert.strictEqual(c.elements.grpText.value, editedRaw, "table edit did not update raw text");
    c.server.groupsRaw = "Polling 覆盖|ip|192.168.|#000000|must not win";
    c.context.refreshGroups();
    assert.strictEqual(c.elements.grpText.value, editedRaw, "polling overwrote a dirty group editor");

    c.context.saveGroups();
    var groupPost = null;
    for (var i = c.server.requests.length - 1; i >= 0; i--) {
        if (c.server.requests[i].method === "POST" && c.server.requests[i].path === "/api/groups") {
            groupPost = c.server.requests[i];
            break;
        }
    }
    assert.ok(groupPost, "saveGroups did not POST /api/groups");
    assert.deepStrictEqual(groupPost.body, { groups: editedRaw }, "saveGroups changed the existing request body shape");

    c.api.syncGroupEditorFromRaw(raw);
    c.elements.grpText.value = "Focused raw|host|PC-|#111111|keep";
    c.context.document.activeElement = c.elements.grpText;
    c.server.groupsRaw = "Server raw|ip|172.16.|#222222|server";
    c.context.refreshGroups();
    assert.strictEqual(c.elements.grpText.value, "Focused raw|host|PC-|#111111|keep",
        "polling overwrote the focused raw editor");
    c.context.document.activeElement = null;
    c.context.refreshGroups();
    assert.strictEqual(c.elements.grpText.value, c.server.groupsRaw, "clean editor did not accept the next polling snapshot");

    var normalizedRaw = "# comment\nshort\n|ip|10.|#000000|missing name\n" +
        "Missing Pattern|host||#000000|missing pattern\n" +
        "  Fallback  | weird | 172.16. | #abcdef |  note  \n" +
        "Valid Host|HOST|PC-|#123456|";
    c.api.syncGroupEditorFromRaw(normalizedRaw);
    assert.strictEqual(c.api.serializeGroupEditor(),
        "Fallback|ip|172.16.|#abcdef|note\nValid Host|host|PC-|#123456|",
        "raw parsing did not ignore invalid lines, trim fields, or default an invalid type to ip");

    c.api.syncGroupEditorFromRaw(raw);
    assert.throws(function () { c.context.groupEditorField(0, "note", "bad|note"); }, /\|/,
        "unescaped pipe in a group field was not validated");
    c.api.syncGroupEditorFromRaw(raw);
    assert.throws(function () { c.context.groupEditorField(0, "note", "bad\nnote"); }, / newline|换行/,
        "unescaped newline in a group field was not validated");
}

function Fleet_CrossLinksDoNotDispatchUnsavedPolicy() {
    var c = createConsole();
    var deviceId = "dev /?#%\\'中";
    c.server.clients = [fleetClientFixture(deviceId)];
    c.context.switchTab("fleet");
    requireFunction(c.context.openFleetEffective, "openFleetEffective");
    requireFunction(c.context.openFleetAudit, "openFleetAudit");
    requireFunction(c.context.openFleetCapture, "openFleetCapture");
    requireFunction(c.context.groupToPolicy, "groupToPolicy");
    c.api.openFleetDetail(deviceId);
    c.server.requests.length = 0;

    var previewCalls = 0;
    var dispatchCalls = 0;
    var applySavedCalls = 0;
    c.context.previewEffective = function () { previewCalls++; };
    c.context.dispatchTargeted = function () { dispatchCalls++; };
    c.context.groupDispatchGo = function () { dispatchCalls++; };
    c.context.dispatchPolicy = function () { dispatchCalls++; };
    c.context.applySavedPolicy = function () { applySavedCalls++; };

    assert.strictEqual(c.context.openFleetEffective(deviceId), true, "effective-policy cross link rejected a cached device");
    assert.strictEqual(c.elements.effDevice.value, deviceId, "effective-policy device was not prefilled");
    assert.strictEqual(c.elements.effUser.value, "zhang.san", "effective-policy user was not prefilled");
    assert.strictEqual(c.elements.effIp.value, "10.20.31.50", "effective-policy IP was not prefilled");
    assert.ok(c.elements["tab-policy"].className.indexOf("active") >= 0, "effective-policy link did not navigate");
    assert.ok(c.elements["policy-saved"].className.indexOf("active") >= 0, "effective-policy link missed the saved view");
    assert.strictEqual(workspaceRequestCount(c, "/api/effective?"), 0, "cross link automatically previewed effective policy");

    assert.strictEqual(c.context.openFleetAudit(deviceId), true, "audit cross link rejected its device");
    assert.strictEqual(c.elements.auditDevice.value, deviceId, "audit device was not prefilled before navigation");
    assert.ok(c.elements["tab-audit"].className.indexOf("active") >= 0, "audit link did not navigate");
    assert.strictEqual(c.context.openFleetCapture(), true, "screenshot cross link did not navigate");
    assert.ok(c.elements["tab-capture"].className.indexOf("active") >= 0, "capture pane did not activate");
    assert.strictEqual(workspaceRequestCount(c, "/api/shots?"), 1, "capture cross link did not load real shot stats");
    assert.strictEqual(String(c.elements.shotCount.innerHTML), "0", "capture cross link displayed an unloaded shot count");

    c.context.groupToPolicy("IP 优先", "ip", "10.0.*");
    assert.strictEqual(c.elements.tgtScope.value, "ip:10.0.*", "group cross link did not prefill the target scope");
    assert.ok(c.elements["tab-policy"].className.indexOf("active") >= 0, "group cross link did not navigate");
    assert.ok(c.elements["policy-saved"].className.indexOf("active") >= 0, "group cross link missed the saved view");
    assert.strictEqual(previewCalls, 0, "a cross link called previewEffective");
    assert.strictEqual(dispatchCalls, 0, "a cross link dispatched policy");
    assert.strictEqual(applySavedCalls, 0, "a cross link applied a saved policy");
    assert.strictEqual(mutationCount(c.server), 0, "navigation/prefill produced a mutation request");
}

function deferredFleetConsole(clients, groupsRaw) {
    var c = createConsole({ deferredXHR: true });
    c.server.clients = clients || [];
    c.server.groupsRaw = groupsRaw || "";
    c.context.switchTab("fleet");
    assert.strictEqual(c.pendingXHRCount(), 2, "deferred fleet setup did not queue clients and groups");
    assert.strictEqual(c.flushNextXHR(), true, "deferred clients response was not delivered");
    assert.strictEqual(c.flushNextXHR(), true, "deferred groups response was not delivered");
    assert.strictEqual(c.pendingXHRCount(), 0, "deferred fleet setup left unexpected requests");
    return c;
}

function Fleet_DeferredDeptSavePreservesLaterEdits() {
    var deviceId = "deferred-device";
    var c = deferredFleetConsole([fleetClientFixture(deviceId)], "");
    c.api.openFleetDetail(deviceId);
    var input = c.elements.fleetDetailDept;
    input.value = "first-saved";
    c.context.saveFleetDept();
    assert.strictEqual(c.pendingXHRCount(), 1, "department POST was not deferred");

    c.context.document.activeElement = input;
    input.value = "second-unsaved";
    c.context.fleetDeptChanged();
    c.context.document.activeElement = null;
    assert.strictEqual(c.flushNextXHR(), true, "department POST response was not delivered");
    assert.strictEqual(c.server.clients[0].department, "first-saved", "deferred POST did not save the first value");
    assert.strictEqual(c.pendingXHRCount(), 1, "department success did not queue refreshFleet");
    assert.strictEqual(c.flushNextXHR(), true, "deferred fleet refresh was not delivered");
    assert.strictEqual(c.pendingXHRCount(), 0, "department refresh left unexpected requests");
    assert.strictEqual(input.value, "second-unsaved",
        "POST/GET completion overwrote a later edited and blurred department");
}

function assertDeferredGroupEditPreserves(mode) {
    var raw = "Alpha|ip|10.0.|#010203|first\nBeta|host|PC-|#a0b0c0|second host";
    var c = deferredFleetConsole([], raw);
    c.context.groupEditorField(0, "note", "first-saved");
    var submitted = c.elements.grpText.value;
    c.context.saveGroups();
    assert.strictEqual(c.pendingXHRCount(), 1, mode + ": groups POST was not deferred");

    var expected;
    if (mode === "raw") {
        c.context.document.activeElement = c.elements.grpText;
        c.elements.grpText.value = submitted.replace("second host", "second-unsaved");
        c.context.groupRawChanged();
        expected = c.elements.grpText.value;
    } else {
        c.context.document.activeElement = c.elements.groupEditorTable;
        c.context.groupEditorField(1, "note", "second-unsaved");
        expected = c.elements.grpText.value;
    }
    c.context.document.activeElement = null;
    assert.strictEqual(c.flushNextXHR(), true, mode + ": groups POST response was not delivered");
    assert.strictEqual(c.server.groupsRaw, submitted, mode + ": deferred POST did not save the first snapshot");
    assert.strictEqual(c.pendingXHRCount(), 1, mode + ": groups success did not queue refreshGroups");
    assert.strictEqual(c.flushNextXHR(), true, mode + ": deferred groups refresh was not delivered");
    assert.strictEqual(c.pendingXHRCount(), 0, mode + ": groups refresh left unexpected requests");
    assert.strictEqual(c.elements.grpText.value, expected,
        mode + ": POST/GET completion overwrote a later edited and blurred group editor");
}

function Fleet_DeferredGroupSavePreservesLaterEdits() {
    assertDeferredGroupEditPreserves("raw");
    assertDeferredGroupEditPreserves("table");
}

function lastGroupSaveRequest(server) {
    for (var i = server.requests.length - 1; i >= 0; i--) {
        if (server.requests[i].method === "POST" && server.requests[i].path === "/api/groups") return server.requests[i];
    }
    return null;
}

function Fleet_GroupRawSavePreservesOriginalText() {
    var raw = "# keep comment\n\n Alpha | ip | 10.0. | #abc | note | extra | tail\nshort\nBeta|host|PC-|#def|";
    var clean = createConsole();
    clean.server.groupsRaw = raw;
    clean.context.refreshGroups();
    clean.context.saveGroups();
    assert.deepStrictEqual(lastGroupSaveRequest(clean.server).body, { groups: raw },
        "clean load to save dropped comments, blank/short lines, or extra pipe segments");

    var active = createConsole();
    active.server.groupsRaw = raw;
    active.context.refreshGroups();
    var rawEdited = raw.replace("| note |", "| raw edited |") + "\n# trailing comment";
    active.elements.grpText.value = rawEdited;
    active.context.groupRawChanged();
    active.context.saveGroups();
    assert.deepStrictEqual(lastGroupSaveRequest(active.server).body, { groups: rawEdited },
        "raw-active save did not preserve the textarea text exactly");

    var table = createConsole();
    table.server.groupsRaw = raw;
    table.context.refreshGroups();
    table.context.groupEditorField(0, "note", "table edited");
    var tableExpected = "# keep comment\n\nAlpha|ip|10.0.|#abc|table edited|extra|tail\nshort\nBeta|host|PC-|#def|";
    assert.strictEqual(table.elements.grpText.value, tableExpected,
        "table serialization silently dropped original non-group text or extra pipe segments");
    table.context.saveGroups();
    assert.deepStrictEqual(lastGroupSaveRequest(table.server).body, { groups: tableExpected },
        "table save did not retain preserved raw scaffolding");
}

function Workspace_LegacyFallbackAndAccessibility() {
    var withoutComments = HTML.replace(/<!--[\s\S]*?-->/g, "").replace(/\/\*[\s\S]*?\*\//g, "");
    var forbidden = [
        [/var\s*\(\s*--/, "CSS variable"],
        [/display\s*:\s*(?:inline-)?grid|grid-template/, "CSS grid layout"],
        [/\bgap\s*:/, "flex/grid gap"],
        [/display\s*:\s*(?:inline-)?flex/, "flex-dependent layout"],
        [/oklch\s*\(/i, "oklch color"],
        [/(?:^|[;{])\s*(?:-webkit-)?mask\s*:/i, "CSS mask"],
        [/backdrop-filter\s*:/i, "backdrop-filter"],
        [/position\s*:\s*sticky/i, "sticky-dependent layout"]
    ];
    for (var i = 0; i < forbidden.length; i++) {
        assert.ok(!forbidden[i][0].test(withoutComments), "forbidden " + forbidden[i][1] + " remains in console/index.html");
    }
    var scriptWithoutComments = SCRIPT_MATCH[1].replace(/\/\*[\s\S]*?\*\//g, "").replace(/^\s*\/\/.*$/gm, "");
    assert.ok(!/=>|`|\b(?:const|let)\s+[A-Za-z_$]|\bclass\s+[A-Za-z_$]|\bPromise\s*\(|\bfetch\s*\(/.test(scriptWithoutComments),
        "the production script contains an ES6+ dependency");
    assert.ok(!/<(?:script|img|link|iframe|audio|video|source)\b[^>]*(?:src|href)\s*=\s*["']https?:\/\//i.test(HTML),
        "an external resource dependency remains");

    var boot = /<div\b[^>]*id="bootGate"[^>]*>/i.exec(MARKUP);
    assert.ok(boot, "bootGate is missing");
    assert.ok(/background\s*:\s*#0b1220\s*;/i.test(boot[0]), "bootGate lacks a solid-color fallback");
    assert.ok(/display\s*:\s*table\s*;/i.test(boot[0]), "bootGate centering does not use the legacy table fallback");
    assert.ok(/@media\s*\([^)]*max-width\s*:/.test(withoutComments), "a narrow-screen media fallback is missing");

    var requiredLabels = ["f_name", "f_dept", "fleetQ", "loginUser"];
    for (var l = 0; l < requiredLabels.length; l++) {
        assert.ok(new RegExp('<label\\b[^>]*\\bfor="' + requiredLabels[l] + '"', "i").test(MARKUP),
            "missing explicit label-for for " + requiredLabels[l]);
    }
    assert.ok(/id="workspaceNav"[^>]*role="tablist"/.test(MARKUP), "primary workspace navigation lacks tablist semantics");
    assert.ok(/id="workspaceStatus"[^>]*role="status"[^>]*aria-live="polite"/.test(MARKUP),
        "the singleton workspace live status is missing");
    assert.ok(/id="banner"[^>]*role="alert"/.test(MARKUP), "the error banner is not an alert");
    assert.ok(/id="policyMsg"[^>]*aria-live="polite"/.test(MARKUP), "save feedback is not announced");
    assert.ok(/id="previewZoomMask"[^>]*role="dialog"[^>]*aria-modal="true"[^>]*aria-labelledby="previewZoomTitle"/.test(MARKUP),
        "zoom preview lacks dialog semantics");
    assert.ok(/<span class="pn-label" role="presentation">策略视图<\/span>/.test(MARKUP),
        "policy tablist exposes a decorative label as a tab candidate");
    var auditLabels = MARKUP.match(/<span class="pn-label" role="presentation">审计与日志<\/span>/g) || [];
    assert.strictEqual(auditLabels.length, 2, "audit tablists must hide both decorative labels from tab walkers");
}

function workspaceKeyboardEvent(key, keyCode) {
    return {
        type: "keydown",
        key: key,
        keyCode: keyCode,
        which: keyCode,
        defaultPrevented: false,
        preventDefault: function () { this.defaultPrevented = true; },
        stopPropagation: function () {}
    };
}

function workspaceNavButton(c, name) {
    var buttons = c.context.document.getElementsByTagName("button");
    for (var i = 0; i < buttons.length; i++) {
        if (buttons[i].getAttribute("data-tab") === name) return buttons[i];
    }
    return null;
}

function Workspace_ViewportAndKeyboardInteractions() {
    assert.ok(/<meta\s+name="viewport"\s+content="width=device-width, initial-scale=1"\s*\/?>/i.test(HTML),
        "viewport must be exactly width=device-width, initial-scale=1");
    assert.ok(!/position\s*:\s*sticky/i.test(HTML), "narrow-screen behavior depends on sticky positioning");

    var c = createConsole();
    var overviewButton = workspaceNavButton(c, "overview");
    assert.ok(overviewButton && typeof overviewButton.onkeydown === "function", "workspace tabs have no keyboard handler");
    c.context.switchTab("overview");
    var arrow = workspaceKeyboardEvent("ArrowRight", 39);
    overviewButton.dispatchEvent(arrow);
    assert.ok(arrow.defaultPrevented, "workspace ArrowRight did not consume the key");
    assert.ok(c.elements["tab-policy"].className.indexOf("active") >= 0, "ArrowRight did not activate the next workspace");
    assert.strictEqual(c.elements["tab-policy"].hidden, false, "active workspace panel remains hidden");
    assert.strictEqual(c.elements["tab-overview"].hidden, true, "inactive workspace panel is not hidden");
    assert.strictEqual(workspaceNavButton(c, "policy").getAttribute("aria-selected"), "true");
    assert.strictEqual(workspaceNavButton(c, "overview").getAttribute("tabindex"), "-1");

    c.context.switchTab("capture");
    var cap = c.elements["cap-block"];
    assert.strictEqual(cap.getAttribute("role"), "button", "capture card is not exposed as a button");
    assert.strictEqual(cap.getAttribute("tabindex"), "0", "capture card is not tab-focusable");
    var enter = workspaceKeyboardEvent("Enter", 13);
    cap.dispatchEvent(enter);
    assert.ok(enter.defaultPrevented, "capture card Enter did not consume the key");
    assert.strictEqual(cap.getAttribute("aria-pressed"), "true", "capture card Enter did not select the mode");
    var space = workspaceKeyboardEvent(" ", 32);
    c.elements["cap-audit"].dispatchEvent(space);
    assert.ok(space.defaultPrevented, "capture card Space did not consume the key");
    assert.strictEqual(c.elements["cap-audit"].getAttribute("aria-pressed"), "true", "capture card Space did not select the mode");

    assert.ok(c.elements.previewZoomOpen, "zoom opener is missing");
    c.elements.previewZoomOpen.focus();
    c.context.openZoomPreview();
    assert.strictEqual(c.context.document.activeElement, c.elements.previewZoomClose, "dialog did not move focus to its close control");
    var last = c.elements.previewZoomCanvas;
    last.focus();
    var tab = workspaceKeyboardEvent("Tab", 9);
    c.emitDocument("keydown", tab);
    assert.strictEqual(c.context.document.activeElement, c.elements.previewZoomClose, "dialog Tab was not constrained");
    assert.ok(tab.defaultPrevented, "dialog Tab trap did not consume the key");
    var escape = workspaceKeyboardEvent("Escape", 27);
    c.emitDocument("keydown", escape);
    assert.strictEqual(c.elements.previewZoomMask.style.display, "none", "ESC did not close the dialog");
    assert.strictEqual(c.context.document.activeElement, c.elements.previewZoomOpen, "ESC did not restore opener focus");
    assert.ok(escape.defaultPrevented, "dialog ESC did not consume the key");
}

function Workspace_LoadingEmptyAndErrorStatesNeverInventData() {
    var loading = createConsole({ deferredXHR: true });
    loading.context.switchTab("overview");
    assert.ok(loading.elements.workspaceStatusText, "workspace status text is missing");
    assert.ok(String(loading.elements.workspaceStatusText.innerHTML).indexOf("正在加载") >= 0,
        "loading is not exposed through the live status");
    assert.strictEqual(String(loading.elements.mTotal.innerHTML), "—", "loading invented a managed-device count");

    var empty = createConsole();
    empty.server.clients = [];
    empty.server.stats = { totalManaged: 0, onlineGuarded: 0, alerts: 0, policyCompliant: 0 };
    empty.context.switchTab("overview");
    assert.ok(String(empty.elements.workspaceStatusText.innerHTML).indexOf("暂无数据") >= 0,
        "a successful empty fleet was not identified as empty");
    assert.strictEqual(String(empty.elements.mTotal.innerHTML), "0", "a real empty metric was replaced by a placeholder");

    var partial = createConsole();
    partial.server.clients = [{ deviceId: "partial-device", hostname: "PARTIAL-01", status: "online", policySynced: true }];
    partial.server.stats = { totalManaged: 1, onlineGuarded: 1, alerts: 0, policyCompliant: 1 };
    partial.server.failPaths["/api/summary"] = 503;
    partial.context.switchTab("overview");
    assert.ok(String(partial.elements.workspaceStatusText.innerHTML).indexOf("部分接口失败") >= 0,
        "a partial response was not identified");
    assert.strictEqual(String(partial.elements.mTotal.innerHTML), "1", "the successful partial metric was discarded");
    assert.strictEqual(String(partial.elements.currentShotChip.innerHTML), "—", "failed summary displayed a healthy policy");
    assert.ok(String(partial.elements.srvText.innerHTML).indexOf("正常") < 0, "failed summary displayed a healthy server");

    partial.server.failPaths = {};
    partial.context.retryWorkspace();
    assert.ok(String(partial.elements.workspaceStatusText.innerHTML).indexOf("数据已更新") >= 0,
        "retry did not return to a truthful loaded state: " + partial.elements.workspaceStatusText.innerHTML);
    assert.strictEqual(String(partial.elements.currentShotChip.innerHTML), "截图强制水印", "retry did not restore real summary data");

    var offline = createConsole();
    offline.server.offline = true;
    offline.context.switchTab("overview");
    assert.ok(String(offline.elements.workspaceStatusText.innerHTML).indexOf("离线") >= 0,
        "network failure was not identified as offline");
    var metrics = ["mTotal", "mOnline", "mAlert", "mCompliant"];
    for (var i = 0; i < metrics.length; i++) {
        assert.strictEqual(String(offline.elements[metrics[i]].innerHTML), "—", metrics[i] + " invented data while offline");
    }
    assert.strictEqual(String(offline.elements.currentShotChip.innerHTML), "—", "offline displayed a healthy policy");

    var polled = createConsole();
    polled.server.clients = [{ deviceId: "poll-device", hostname: "POLL-01", status: "online", policySynced: true }];
    polled.server.stats = { totalManaged: 1, onlineGuarded: 1, alerts: 0, policyCompliant: 1 };
    polled.server.failPaths["/api/summary"] = 503;
    polled.context.switchTab("overview");
    assert.ok(String(polled.elements.workspaceStatusText.innerHTML).indexOf("部分接口失败") >= 0);
    polled.server.failPaths = {};
    polled.api.tick();
    assert.ok(String(polled.elements.workspaceStatusText.innerHTML).indexOf("数据已更新") >= 0,
        "automatic polling retained a stale partial failure: " + polled.elements.workspaceStatusText.innerHTML);

    var watch = createConsole();
    watch.server.failPaths["/api/watch/status"] = 503;
    watch.context.retryWorkspace("deploy");
    watch.server.failPaths = {};
    watch.context.refreshWatchStatus();
    assert.ok(String(watch.elements.workspaceStatusText.innerHTML).indexOf("数据已更新") >= 0,
        "manual Watch refresh retained a stale failure");

    var watchRetry = createConsole({ deferredXHR: true });
    watchRetry.context.retryWorkspace("deploy");
    watchRetry.context.retryWorkspace("deploy");
    assert.strictEqual(watchRetry.pendingXHRCount(), 1, "Watch retry duplicated the in-flight GET");
    assert.ok(String(watchRetry.elements.workspaceStatusText.innerHTML).indexOf("正在加载") >= 0,
        "Watch retry displayed ready before the merged response arrived");
    watchRetry.flushNextXHR();
    assert.ok(String(watchRetry.elements.workspaceStatusText.innerHTML).indexOf("数据已更新") >= 0,
        "Watch retry lost the merged GET waiter and stayed loading");

    var settings = createConsole();
    settings.server.failPaths["/api/admin/list"] = 503;
    settings.context.retryWorkspace("settings");
    settings.server.failPaths = {};
    settings.context.refreshAdmins();
    assert.ok(String(settings.elements.workspaceStatusText.innerHTML).indexOf("数据已更新") >= 0,
        "manual admin refresh retained a stale failure");

    var logs = createConsole();
    logs.server.failPaths["/api/logs"] = 503;
    logs.context.switchTab("logs");
    logs.server.failPaths = {};
    logs.context.refreshLogs();
    assert.ok(String(logs.elements.workspaceStatusText.innerHTML).indexOf("暂无数据") >= 0,
        "manual logs refresh retained a stale failure");

    var routes = [
        ["policy", "/api/policies"],
        ["fleet", "/api/clients"],
        ["audit", "/api/audit/events"],
        ["capture", "/api/shots?"],
        ["deploy", "/api/watch/status"],
        ["settings", "/api/admin/list"]
    ];
    for (var r = 0; r < routes.length; r++) {
        var failed = createConsole();
        failed.server.failPaths[routes[r][1]] = 503;
        failed.context.retryWorkspace(routes[r][0]);
        var status = String(failed.elements.workspaceStatusText.innerHTML);
        assert.ok(/失败|离线/.test(status), routes[r][0] + " did not expose its failed state: " + status);
        assert.ok(status.indexOf("数据已更新") < 0, routes[r][0] + " displayed success after failure");
    }
    var capture = createConsole();
    capture.server.failPaths["/api/shots?"] = 503;
    capture.context.retryWorkspace("capture");
    assert.strictEqual(String(capture.elements.shotCount.innerHTML), "—", "failed capture stats displayed a simulated count");
    assert.strictEqual(String(capture.elements.shotSize.innerHTML), "—", "failed capture stats displayed a simulated byte count");
}

function flushWorkspaceXHRPath(c, requestPath) {
    var pending = c.pendingXHRPaths();
    var index = pending.indexOf(requestPath);
    if (index < 0) {
        for (var i = 0; i < pending.length; i++) {
            if (pending[i].indexOf(requestPath) === 0) { index = i; break; }
        }
    }
    assert.ok(index >= 0, "pending request was not found: " + requestPath + " in " + JSON.stringify(pending));
    return c.flushXHRAt(index);
}

function flushAllWorkspaceXHR(c) {
    var guard = 0;
    while (c.pendingXHRCount() > 0) {
        assert.ok(c.flushNextXHR(), "a deferred request could not be delivered");
        guard++;
        assert.ok(guard < 30, "deferred request graph did not settle");
    }
}

function pollWorkspaceNow(c) {
    for (var i = 0; i < 10; i++) c.api.tick();
}

function Workspace_HealthyPollingKeepsLastKnownValuesAndFailureRecovers() {
    var overview = createConsole({ deferredXHR: true });
    overview.server.clients = [{ deviceId: "healthy-device", hostname: "HEALTHY-01", status: "online", policySynced: true }];
    overview.server.stats = { totalManaged: 1, onlineGuarded: 1, alerts: 0, policyCompliant: 1 };
    overview.context.switchTab("overview");
    flushAllWorkspaceXHR(overview);
    assert.strictEqual(String(overview.elements.mTotal.innerHTML), "1");
    assert.ok(String(overview.elements.workspaceStatusText.innerHTML).indexOf("数据已更新") >= 0);
    pollWorkspaceNow(overview);
    assert.strictEqual(String(overview.elements.mTotal.innerHTML), "1", "healthy delayed polling blanked the last-known KPI");
    assert.ok(String(overview.elements.workspaceStatusText.innerHTML).indexOf("数据已更新") >= 0,
        "healthy delayed polling changed ready to loading");
    flushAllWorkspaceXHR(overview);

    overview.server.failPaths["/api/summary"] = 503;
    pollWorkspaceNow(overview);
    flushAllWorkspaceXHR(overview);
    assert.ok(String(overview.elements.workspaceStatusText.innerHTML).indexOf("部分接口失败") >= 0,
        "injected summary failure did not surface: " + overview.elements.workspaceStatusText.innerHTML);
    overview.server.failPaths = {};
    pollWorkspaceNow(overview);
    assert.ok(String(overview.elements.workspaceStatusText.innerHTML).indexOf("正在加载") >= 0,
        "the cycle after a failure did not enter loading");
    flushAllWorkspaceXHR(overview);
    assert.ok(String(overview.elements.workspaceStatusText.innerHTML).indexOf("数据已更新") >= 0,
        "the cycle after a failure did not recover");

    var capture = createConsole({ deferredXHR: true });
    capture.context.retryWorkspace("capture");
    flushAllWorkspaceXHR(capture);
    assert.strictEqual(String(capture.elements.shotCount.innerHTML), "0");
    assert.ok(String(capture.elements.workspaceStatusText.innerHTML).indexOf("暂无数据") >= 0);
    pollWorkspaceNow(capture);
    assert.strictEqual(String(capture.elements.shotCount.innerHTML), "0", "healthy capture polling blanked shot stats");
    assert.ok(String(capture.elements.workspaceStatusText.innerHTML).indexOf("暂无数据") >= 0,
        "healthy capture polling changed empty to loading");
    flushAllWorkspaceXHR(capture);

    var policy = createConsole({ deferredXHR: true });
    policy.context.switchTab("policy");
    flushAllWorkspaceXHR(policy);
    assert.ok(String(policy.elements.workspaceStatusText.innerHTML).indexOf("暂无数据") >= 0);
    policy.server.failPaths["/api/targeted"] = 503;
    pollWorkspaceNow(policy);
    assert.ok(String(policy.elements.workspaceStatusText.innerHTML).indexOf("暂无数据") >= 0,
        "healthy policy tick changed the settled visual state before the failed response");
    flushAllWorkspaceXHR(policy);
    assert.ok(String(policy.elements.workspaceStatusText.innerHTML).indexOf("部分接口失败") >= 0);
    policy.server.failPaths = {};
    pollWorkspaceNow(policy);
    assert.ok(String(policy.elements.workspaceStatusText.innerHTML).indexOf("正在加载") >= 0,
        "policy failure recovery tick did not enter loading before its response");
    flushAllWorkspaceXHR(policy);
    assert.ok(String(policy.elements.workspaceStatusText.innerHTML).indexOf("暂无数据") >= 0,
        "policy polling did not recover a failed targeted refresh");
    pollWorkspaceNow(policy);
    assert.ok(String(policy.elements.workspaceStatusText.innerHTML).indexOf("暂无数据") >= 0,
        "healthy policy polling manufactured a new loading cycle before its response");
    flushAllWorkspaceXHR(policy);
    assert.ok(String(policy.elements.workspaceStatusText.innerHTML).indexOf("暂无数据") >= 0,
        "healthy policy polling did not settle back to empty");
}

function Workspace_HealthyPollingRecomputesEmptyAfterLatestResponses() {
    var overview = createConsole({ deferredXHR: true });
    overview.server.clients = [{ deviceId: "collection-device", hostname: "COLLECTION-01", status: "online", policySynced: true }];
    overview.server.stats = { totalManaged: 1, onlineGuarded: 1, alerts: 0, policyCompliant: 1 };
    overview.context.switchTab("overview");
    flushAllWorkspaceXHR(overview);
    assert.ok(String(overview.elements.workspaceStatusText.innerHTML).indexOf("数据已更新") >= 0);

    overview.server.clients = [];
    overview.server.stats = { totalManaged: 0, onlineGuarded: 0, alerts: 0, policyCompliant: 0 };
    pollWorkspaceNow(overview);
    assert.ok(String(overview.elements.workspaceStatusText.innerHTML).indexOf("数据已更新") >= 0,
        "ready→empty pending flickered away from ready");
    assert.strictEqual(String(overview.elements.mTotal.innerHTML), "1", "ready→empty pending blanked the last-known KPI");
    assert.ok(overview.flushNextXHR(), "summary response was not delivered");
    assert.ok(String(overview.elements.workspaceStatusText.innerHTML).indexOf("数据已更新") >= 0,
        "ready→empty displayed empty before the collection response completed");
    flushAllWorkspaceXHR(overview);
    assert.ok(String(overview.elements.workspaceStatusText.innerHTML).indexOf("暂无数据") >= 0,
        "ready→empty retained stale nonempty observations");
    assert.strictEqual(String(overview.elements.mTotal.innerHTML), "0");

    overview.server.clients = [{ deviceId: "collection-device", hostname: "COLLECTION-01", status: "online", policySynced: true }];
    overview.server.stats = { totalManaged: 1, onlineGuarded: 1, alerts: 0, policyCompliant: 1 };
    pollWorkspaceNow(overview);
    assert.ok(String(overview.elements.workspaceStatusText.innerHTML).indexOf("暂无数据") >= 0,
        "empty→ready pending flickered away from empty");
    assert.ok(overview.flushNextXHR(), "empty→ready summary response was not delivered");
    assert.ok(String(overview.elements.workspaceStatusText.innerHTML).indexOf("暂无数据") >= 0,
        "empty→ready displayed ready before the collection response completed");
    flushAllWorkspaceXHR(overview);
    assert.ok(String(overview.elements.workspaceStatusText.innerHTML).indexOf("数据已更新") >= 0,
        "empty→ready did not compute the latest nonempty collection");

    var capture = createConsole({ deferredXHR: true });
    capture.server.shotItems = [{ shotId: "shot-one", recvTime: "2026-11-18 01:02:03" }];
    capture.server.shotStats = { count: 1, totalBytes: 128 };
    capture.context.retryWorkspace("capture");
    flushAllWorkspaceXHR(capture);
    assert.ok(String(capture.elements.workspaceStatusText.innerHTML).indexOf("数据已更新") >= 0);
    capture.server.shotItems = [];
    capture.server.shotStats = { count: 0, totalBytes: 0 };
    pollWorkspaceNow(capture);
    assert.ok(String(capture.elements.workspaceStatusText.innerHTML).indexOf("数据已更新") >= 0,
        "capture ready→empty pending flickered");
    assert.strictEqual(String(capture.elements.shotCount.innerHTML), "1");
    assert.ok(capture.flushNextXHR(), "capture summary response was not delivered");
    assert.ok(String(capture.elements.workspaceStatusText.innerHTML).indexOf("数据已更新") >= 0,
        "capture displayed empty before its stats response");
    flushAllWorkspaceXHR(capture);
    assert.ok(String(capture.elements.workspaceStatusText.innerHTML).indexOf("暂无数据") >= 0,
        "capture retained stale nonempty observations");
    assert.strictEqual(String(capture.elements.shotCount.innerHTML), "0");

    capture.server.shotItems = [{ shotId: "shot-two", recvTime: "2026-11-18 02:03:04" }];
    capture.server.shotStats = { count: 1, totalBytes: 256 };
    pollWorkspaceNow(capture);
    assert.ok(String(capture.elements.workspaceStatusText.innerHTML).indexOf("暂无数据") >= 0,
        "capture empty→ready pending flickered");
    assert.ok(capture.flushNextXHR(), "capture recovery summary response was not delivered");
    assert.ok(String(capture.elements.workspaceStatusText.innerHTML).indexOf("暂无数据") >= 0,
        "capture displayed ready before its stats response");
    flushAllWorkspaceXHR(capture);
    assert.ok(String(capture.elements.workspaceStatusText.innerHTML).indexOf("数据已更新") >= 0,
        "capture empty→ready did not recover");
    assert.strictEqual(String(capture.elements.shotCount.innerHTML), "1");
}

function Workspace_CollectionResponseOrderPreservesEmpty() {
    var c = createConsole({ deferredXHR: true });
    c.server.clients = [{ deviceId: "ordered-device", hostname: "ORDERED-01", status: "online", policySynced: true }];
    c.server.stats = { totalManaged: 1, onlineGuarded: 1, alerts: 0, policyCompliant: 1 };
    c.context.switchTab("overview");
    flushAllWorkspaceXHR(c);
    assert.ok(String(c.elements.workspaceStatusText.innerHTML).indexOf("数据已更新") >= 0);
    c.server.clients = [];
    c.server.stats = { totalManaged: 0, onlineGuarded: 0, alerts: 0, policyCompliant: 0 };
    pollWorkspaceNow(c);
    assert.ok(String(c.elements.workspaceStatusText.innerHTML).indexOf("数据已更新") >= 0);
    assert.ok(flushWorkspaceXHRPath(c, "/api/clients?"), "clients-first response was not delivered");
    assert.ok(String(c.elements.workspaceStatusText.innerHTML).indexOf("数据已更新") >= 0,
        "empty was displayed while summary was still pending");
    assert.ok(flushWorkspaceXHRPath(c, "/api/summary?"), "summary response was not delivered after clients");
    assert.ok(String(c.elements.workspaceStatusText.innerHTML).indexOf("暂无数据") >= 0,
        "summary/version reset the empty clients observation");
    flushAllWorkspaceXHR(c);
    assert.ok(String(c.elements.workspaceStatusText.innerHTML).indexOf("暂无数据") >= 0,
        "clients-before-summary/version ended in stale ready");
}

function Workspace_NonCollectionResponseCannotResetEmptyPolicy() {
    var c = createConsole({ deferredXHR: true });
    c.context.retryWorkspace("policy");
    flushAllWorkspaceXHR(c);
    assert.ok(String(c.elements.workspaceStatusText.innerHTML).indexOf("暂无数据") >= 0);
    c.server.effective = flatFixture();
    c.context.previewEffective();
    assert.ok(String(c.elements.workspaceStatusText.innerHTML).indexOf("暂无数据") >= 0,
        "independent effective request changed the settled visual state before response");
    assert.ok(flushWorkspaceXHRPath(c, "/api/effective?"), "independent effective response was not delivered");
    assert.ok(String(c.elements.workspaceStatusText.innerHTML).indexOf("暂无数据") >= 0,
        "independent non-collection response reset empty policy to ready");
}

function Workspace_MultiCollectionAggregationIgnoresResponseOrder() {
    var targetedOnly = createConsole({ deferredXHR: true });
    targetedOnly.server.targeted = [{ id: "target-one", scope: "host:ISO-*", scopeCount: 1, rev: 1 }];
    targetedOnly.context.retryWorkspace("policy");
    assert.ok(flushWorkspaceXHRPath(targetedOnly, "/api/targeted"), "nonempty targeted response was not delivered first");
    assert.ok(flushWorkspaceXHRPath(targetedOnly, "/api/policies?"), "empty policies response was not delivered last");
    flushAllWorkspaceXHR(targetedOnly);
    assert.ok(String(targetedOnly.elements.workspaceStatusText.innerHTML).indexOf("数据已更新") >= 0,
        "last empty collection hid a nonempty targeted collection");

    var policiesOnly = createConsole({ deferredXHR: true });
    policiesOnly.server.savedPolicies = [rawPolicyFixture()];
    policiesOnly.context.retryWorkspace("policy");
    assert.ok(flushWorkspaceXHRPath(policiesOnly, "/api/policies?"), "nonempty policies response was not delivered first");
    assert.ok(flushWorkspaceXHRPath(policiesOnly, "/api/targeted"), "empty targeted response was not delivered last");
    flushAllWorkspaceXHR(policiesOnly);
    assert.ok(String(policiesOnly.elements.workspaceStatusText.innerHTML).indexOf("数据已更新") >= 0,
        "last empty collection hid a nonempty policy collection");

    var allEmpty = createConsole({ deferredXHR: true });
    allEmpty.context.retryWorkspace("policy");
    flushAllWorkspaceXHR(allEmpty);
    assert.ok(String(allEmpty.elements.workspaceStatusText.innerHTML).indexOf("暂无数据") >= 0,
        "all observed collections empty was not empty");
}

function Workspace_FreshRouteWithoutRequestsStaysLoading() {
    var c = createConsole();
    c.context.location.hash = "#settings";
    var transitions = [];
    transitions.push(String(c.elements.workspaceStatusText.innerHTML));
    c.api.restoreTabFromHash(true);
    transitions.push(String(c.elements.workspaceStatusText.innerHTML));
    assert.strictEqual(workspaceTotalRequestCount(c, "/api/admin/list"), 0);
    assert.ok(transitions[transitions.length - 1].indexOf("正在加载") >= 0,
        "fresh no-request cycle displayed ready: " + JSON.stringify(transitions));
    assert.ok(transitions[transitions.length - 1].indexOf("数据已更新") < 0,
        "fresh no-request cycle manufactured ready: " + JSON.stringify(transitions));
}

function Workspace_LogAutoOffDoesNotOpenEmptyCycle() {
    var c = createConsole();
    c.elements.logAuto.checked = false;
    c.server.failPaths["/api/logs"] = 503;
    c.context.switchTab("logs");
    assert.ok(String(c.elements.workspaceStatusText.innerHTML).indexOf("失败") >= 0);
    var before = workspaceRequestCount(c, "/api/logs?");
    c.server.failPaths = {};
    c.api.logTick();
    assert.strictEqual(workspaceRequestCount(c, "/api/logs?"), before, "auto-off logTick issued a request");
    assert.ok(String(c.elements.workspaceStatusText.innerHTML).indexOf("失败") >= 0,
        "auto-off logTick reset the previous error or manufactured ready");
    c.context.retryWorkspace();
    assert.strictEqual(workspaceRequestCount(c, "/api/logs?"), before + 1, "manual retry was blocked by auto-off");
    assert.ok(String(c.elements.workspaceStatusText.innerHTML).indexOf("暂无数据") >= 0,
        "manual retry did not report the real empty log response");
}

function Fleet_GroupEditorInvalidInputRestoresDomAndSaveConsistency() {
    var c = createConsole();
    var raw = "Host 重叠|host|10.0.|#a1b2c3|host note";
    c.api.syncGroupEditorFromRaw(raw);
    var input = element("input", "");
    input.value = "bad|note";
    assert.doesNotThrow(function () { c.context.groupEditorField(0, "note", input.value, input); },
        "real input path leaked an uncaught validation exception");
    assert.strictEqual(input.value, "host note", "invalid input remained visible after state rollback");
    assert.ok(String(c.elements.grpMsg.innerHTML).indexOf("不能包含") >= 0, "invalid input did not expose an error");
    assert.strictEqual(c.elements.grpText.value, raw, "invalid input changed the raw legal value");

    input.value = "good note";
    c.context.groupEditorField(0, "note", input.value, input);
    assert.strictEqual(input.value, "good note", "valid visible edit was rerendered or rolled back");
    assert.strictEqual(String(c.elements.grpMsg.innerHTML), "", "valid edit did not clear the old error");
    var expected = "Host 重叠|host|10.0.|#a1b2c3|good note";
    assert.strictEqual(c.elements.grpText.value, expected);
    c.context.saveGroups();
    var post = lastGroupSaveRequest(c.server);
    assert.ok(post, "valid table edit did not save");
    assert.deepStrictEqual(post.body, { groups: expected }, "save request diverged from the visible legal value");
    assert.strictEqual(c.elements.grpText.value, post.body.groups);

    assert.throws(function () { c.context.groupEditorField(0, "note", "bad|legacy"); }, /\|/,
        "legacy three-argument validation contract changed");
}

function Workspace_ManualInvalidHashUsesReplaceStateWithoutDuplicateLoad() {
    var c = createConsole();
    var replacements = [];
    c.context.history = {
        replaceState: function (state, title, url) {
            replacements.push(url);
            c.context.location.hash = url;
        }
    };
    c.context.switchTab("policy");
    c.context.location.hash = "#fleet?deviceId=SECRET";
    assert.strictEqual(c.api.restoreTabFromHash(), "overview");
    assert.deepStrictEqual(replacements, ["#overview"], "rejected raw fragment was not replaced in history");
    assert.strictEqual(c.context.location.hash, "#overview");
    assert.strictEqual(workspaceRequestCount(c, "/api/summary?"), 1, "invalid hash loaded summary more than once");
    assert.strictEqual(workspaceRequestCount(c, "/api/clients?"), 1, "invalid hash loaded fleet more than once");
    c.context.switchTab("policy");
    assert.deepStrictEqual(replacements, ["#overview"], "legal tab navigation used replaceState");
    assert.strictEqual(c.context.location.hash, "#policy", "legal tab navigation lost its normal hash update");
    assert.strictEqual(workspaceRequestCount(c, "/api/policies?"), 2,
        "legal policy navigation did not use exactly its normal loader calls");
}

function emitBootLoad(c) {
    var escaped = null;
    try { c.emit("load"); } catch (error) { escaped = error; }
    return escaped;
}

function bootTimeoutDelays(c) {
    var delays = [];
    for (var i = 0; i < c.timeouts.length; i++) delays.push(c.timeouts[i].delay);
    return delays;
}

function assertSafeBootError(c, secret) {
    var messages = JSON.stringify(c.consoleMessages);
    assert.ok(messages.indexOf("console initialization failed") >= 0,
        "initialization failure was not recorded");
    assert.strictEqual(messages.indexOf(secret), -1, "initialization logs exposed the exception secret");
    assert.strictEqual(messages.indexOf("workspace-test-token"), -1, "initialization logs exposed the auth token");
    assert.strictEqual(JSON.stringify(c.redirects).indexOf(secret), -1, "login redirect exposed the exception secret");
    assert.strictEqual(JSON.stringify(c.redirects).indexOf("workspace-test-token"), -1, "login redirect exposed the auth token");
}

function BootGate_UnauthenticatedInitFailureRedirectsOnceWithoutSensitiveLogs() {
    var secret = "BOOT-SECRET-DO-NOT-LOG-9f27";
    var c = createConsole({ initFailure: secret });
    var escaped = emitBootLoad(c);
    assert.deepStrictEqual(c.redirects, ["/login.html"],
        "initialization exception left the unauthenticated console on bootGate=" + c.elements.bootGate.style.display);
    assert.strictEqual(escaped, null, "initialization exception escaped the load handler");
    assertSafeBootError(c, secret);
    assert.strictEqual(c.server.requests.length, 0, "unauthenticated recovery issued business loaders");
    assert.strictEqual(c.intervals.length, 0, "unauthenticated recovery started polling");
    assert.strictEqual(c.timeouts.length, 0, "login redirect did not clear the boot fallback");
    c.flushTimeouts();
    assert.deepStrictEqual(c.redirects, ["/login.html"], "boot fallback redirected more than once");
}

function BootGate_FallbackRedirectsOnlyVisibleUnauthenticatedBoot() {
    var c = createConsole();
    assert.deepStrictEqual(bootTimeoutDelays(c), [5000], "boot fallback was not armed for five seconds");
    assert.notStrictEqual(c.elements.bootGate.style.display, "none", "fixture bootGate must begin visible");
    c.flushTimeouts();
    assert.deepStrictEqual(c.redirects, ["/login.html"], "visible unauthenticated bootGate did not reach login");
    assert.strictEqual(c.server.requests.length, 0, "boot fallback issued business loaders");
    c.flushTimeouts();
    assert.deepStrictEqual(c.redirects, ["/login.html"], "completed boot fallback redirected again");
}

function BootGate_FallbackPreservesValidTokenWithoutStartingLoaders() {
    var c = createConsole({ authenticated: true });
    assert.deepStrictEqual(bootTimeoutDelays(c), [5000], "authenticated fixture lacks the boot fallback");
    c.flushTimeouts();
    assert.deepStrictEqual(c.redirects, [], "boot fallback logged out a valid token");
    assert.strictEqual(c.server.requests.length, 0, "boot fallback duplicated startup loaders");
    assert.strictEqual(JSON.parse(c.context.localStorage.getItem("netguard_admin")).token, "workspace-test-token",
        "boot fallback removed or changed the auth token");
}

function BootGate_AuthenticatedInitFailureContinuesWithoutLogoutOrDuplicateLoad() {
    var secret = "BOOT-SECRET-DO-NOT-LOG-51c8";
    var c = createConsole({ authenticated: true, initFailure: secret });
    var escaped = emitBootLoad(c);
    assert.strictEqual(escaped, null, "authenticated initialization exception escaped the load handler");
    assert.deepStrictEqual(c.redirects, [], "authenticated initialization failure redirected to login");
    assert.strictEqual(c.elements.bootGate.style.display, "none", "authenticated recovery left bootGate visible");
    assert.strictEqual(JSON.parse(c.context.localStorage.getItem("netguard_admin")).token, "workspace-test-token",
        "authenticated recovery removed or changed the token");
    assertSafeBootError(c, secret);
    assert.strictEqual(workspaceRequestCount(c, "/api/summary?"), 1, "authenticated recovery did not continue summary loading");
    assert.strictEqual(workspaceRequestCount(c, "/api/policy/get?"), 1, "authenticated recovery did not continue policy loading");
    assert.strictEqual(bootTimeoutDelays(c).indexOf(5000), -1, "authenticated startup did not clear the fallback");
    c.flushTimeouts();
    assertInitialWorkspaceRequests(c);
    assert.deepStrictEqual(c.redirects, [], "deferred authenticated loaders redirected to login");
}

function bootRecoveryHTML(c) {
    var gateHTML = String(c.elements.bootGate.innerHTML || "");
    if (gateHTML.indexOf('href="/login.html"') >= 0) return gateHTML;
    for (var i = 0; i < c.context.document.body.children.length; i++) {
        var childHTML = String(c.context.document.body.children[i].innerHTML || "");
        if (childHTML.indexOf('href="/login.html"') >= 0) return childHTML;
    }
    return "";
}

function BootGate_AuthenticatedGateFailuresReachRecoveryWithoutDuplicateLoaders() {
    var scenarios = ["bootGateLookupFailure", "bootGateStyleFailure"];
    for (var i = 0; i < scenarios.length; i++) {
        var secret = "BOOT-SECRET-DO-NOT-LOG-gate-" + i;
        var options = { authenticated: true };
        options[scenarios[i]] = secret;
        var c = createConsole(options);
        var escaped = emitBootLoad(c);
        assert.strictEqual(escaped, null, scenarios[i] + " escaped the load handler");
        assert.deepStrictEqual(c.redirects, [], scenarios[i] + " logged out a valid token");
        assert.strictEqual(JSON.parse(c.context.localStorage.getItem("netguard_admin")).token, "workspace-test-token",
            scenarios[i] + " removed or changed the token");
        assert.ok(c.elements.bootGate.style.display === "none" || bootRecoveryHTML(c).indexOf('href="/login.html"') >= 0,
            scenarios[i] + " left neither a hidden gate nor a usable manual login link");
        assertSafeBootError(c, secret);
        assert.strictEqual(workspaceRequestCount(c, "/api/summary?"), 1, scenarios[i] + " duplicated or dropped summary loading");
        assert.strictEqual(workspaceRequestCount(c, "/api/policy/get?"), 1, scenarios[i] + " duplicated or dropped policy loading");
        c.flushTimeouts();
        assertInitialWorkspaceRequests(c);
        assert.deepStrictEqual(c.redirects, [], scenarios[i] + " redirected during deferred loaders");
    }
}

function BootGate_PersistentRedirectFailureStopsAfterOneRetryWithManualLogin() {
    var secret = "BOOT-SECRET-DO-NOT-LOG-redirect";
    var c = createConsole({ redirectFailure: secret });
    var escaped = emitBootLoad(c);
    assert.strictEqual(escaped, null, "redirect failure escaped the load handler");
    for (var generation = 0; generation < 4; generation++) c.flushTimeouts();
    assert.strictEqual(c.redirects.length, 2, "login redirect was not limited to the initial attempt plus one retry");
    assert.strictEqual(c.timeouts.length, 0, "terminal redirect failure left a pending retry timer");
    assert.ok(bootRecoveryHTML(c).indexOf('href="/login.html"') >= 0,
        "terminal redirect failure did not replace the spinner with a manual login link");
    assertSafeBootError(c, secret);
    assert.strictEqual(c.server.requests.length, 0, "terminal redirect failure issued business loaders");
    assert.strictEqual(c.intervals.length, 0, "terminal redirect failure started polling");
}

function BootGate_FallbackTimerCreationFailureTerminatesAfterInitialRedirect() {
    var secret = "BOOT-SECRET-DO-NOT-LOG-timer-create";
    var c = createConsole({ redirectFailure: secret, setTimeoutFailure: secret });
    var escaped = emitBootLoad(c);
    assert.strictEqual(escaped, null, "fallback timer creation failure escaped the load handler");
    assert.deepStrictEqual(c.redirects, ["/login.html"], "timer creation failure did not stop after the initial redirect");
    assert.strictEqual(c.timeouts.length, 0, "timer creation failure left a pending timeout");
    assert.ok(bootRecoveryHTML(c).indexOf('href="/login.html"') >= 0,
        "timer creation failure did not expose a manual login link");
    assert.ok(JSON.stringify(c.consoleMessages).indexOf("fallback-arm") >= 0,
        "the injected setTimeout failure did not exercise the fallback-arm boundary");
    assertSafeBootError(c, secret);
    assert.strictEqual(c.server.requests.length, 0, "timer creation failure issued business loaders");
    assert.strictEqual(c.intervals.length, 0, "timer creation failure started polling");
    c.flushTimeouts();
    assert.deepStrictEqual(c.redirects, ["/login.html"], "terminal timer failure retried the redirect");
    assert.strictEqual(c.timeouts.length, 0, "terminal timer failure created another timeout");
}

var TESTS = [
    { name: "Fleet_CheckboxDispatchCrossDeptPersistsAcrossRefreshAndPaging", run: Fleet_CheckboxDispatchCrossDeptPersistsAcrossRefreshAndPaging },
    { name: "Fleet_DepartmentFilterCombinesAndSelectAllUsesFullFilteredSet", run: Fleet_DepartmentFilterCombinesAndSelectAllUsesFullFilteredSet },
    { name: "Fleet_SelectAllFilteredSpansEveryPage", run: Fleet_SelectAllFilteredSpansEveryPage },
    { name: "Fleet_DispatchConflictKeepsSelectionAndUnassignUsesExactIds", run: Fleet_DispatchConflictKeepsSelectionAndUnassignUsesExactIds },
    { name: "Fleet_DeferredDeptSavePreservesLaterEdits", run: Fleet_DeferredDeptSavePreservesLaterEdits },
    { name: "Fleet_DeferredGroupSavePreservesLaterEdits", run: Fleet_DeferredGroupSavePreservesLaterEdits },
    { name: "Fleet_GroupRawSavePreservesOriginalText", run: Fleet_GroupRawSavePreservesOriginalText },
    { name: "Fleet_DetailInlineDeptUsesExistingEndpoint", run: Fleet_DetailInlineDeptUsesExistingEndpoint },
    { name: "Fleet_GroupEditorRoundTripPreservesOrderAndScope", run: Fleet_GroupEditorRoundTripPreservesOrderAndScope },
    { name: "Fleet_CrossLinksDoNotDispatchUnsavedPolicy", run: Fleet_CrossLinksDoNotDispatchUnsavedPolicy },
    { name: "Policy_LibraryTargetedHistoryUseExistingRoutes", run: Policy_LibraryTargetedHistoryUseExistingRoutes },
    { name: "Policy_UnifiedActionsDoNotLeakDirtyFields", run: Policy_UnifiedActionsDoNotLeakDirtyFields },
    { name: "Policy_EditorAndBadgeViewsKeepIndependentDispatch", run: Policy_EditorAndBadgeViewsKeepIndependentDispatch },
    { name: "Policy_DualMonitorPreviewRemainsAvailable", run: Policy_DualMonitorPreviewRemainsAvailable },
    { name: "Workspace_InventoryHasUniqueCardsAndSingletons", run: Workspace_InventoryHasUniqueCardsAndSingletons },
    { name: "BootGate_UnauthenticatedInitFailureRedirectsOnceWithoutSensitiveLogs", run: BootGate_UnauthenticatedInitFailureRedirectsOnceWithoutSensitiveLogs },
    { name: "BootGate_FallbackRedirectsOnlyVisibleUnauthenticatedBoot", run: BootGate_FallbackRedirectsOnlyVisibleUnauthenticatedBoot },
    { name: "BootGate_FallbackPreservesValidTokenWithoutStartingLoaders", run: BootGate_FallbackPreservesValidTokenWithoutStartingLoaders },
    { name: "BootGate_AuthenticatedInitFailureContinuesWithoutLogoutOrDuplicateLoad", run: BootGate_AuthenticatedInitFailureContinuesWithoutLogoutOrDuplicateLoad },
    { name: "BootGate_AuthenticatedGateFailuresReachRecoveryWithoutDuplicateLoaders", run: BootGate_AuthenticatedGateFailuresReachRecoveryWithoutDuplicateLoaders },
    { name: "BootGate_PersistentRedirectFailureStopsAfterOneRetryWithManualLogin", run: BootGate_PersistentRedirectFailureStopsAfterOneRetryWithManualLogin },
    { name: "BootGate_FallbackTimerCreationFailureTerminatesAfterInitialRedirect", run: BootGate_FallbackTimerCreationFailureTerminatesAfterInitialRedirect },
    { name: "Workspace_LegacyFallbackAndAccessibility", run: Workspace_LegacyFallbackAndAccessibility },
    { name: "Workspace_ViewportAndKeyboardInteractions", run: Workspace_ViewportAndKeyboardInteractions },
    { name: "Workspace_LoadingEmptyAndErrorStatesNeverInventData", run: Workspace_LoadingEmptyAndErrorStatesNeverInventData },
    { name: "Workspace_HealthyPollingKeepsLastKnownValuesAndFailureRecovers", run: Workspace_HealthyPollingKeepsLastKnownValuesAndFailureRecovers },
    { name: "Workspace_HealthyPollingRecomputesEmptyAfterLatestResponses", run: Workspace_HealthyPollingRecomputesEmptyAfterLatestResponses },
    { name: "Workspace_CollectionResponseOrderPreservesEmpty", run: Workspace_CollectionResponseOrderPreservesEmpty },
    { name: "Workspace_NonCollectionResponseCannotResetEmptyPolicy", run: Workspace_NonCollectionResponseCannotResetEmptyPolicy },
    { name: "Workspace_MultiCollectionAggregationIgnoresResponseOrder", run: Workspace_MultiCollectionAggregationIgnoresResponseOrder },
    { name: "Workspace_FreshRouteWithoutRequestsStaysLoading", run: Workspace_FreshRouteWithoutRequestsStaysLoading },
    { name: "Workspace_LogAutoOffDoesNotOpenEmptyCycle", run: Workspace_LogAutoOffDoesNotOpenEmptyCycle },
    { name: "Workspace_ManualInvalidHashUsesReplaceStateWithoutDuplicateLoad", run: Workspace_ManualInvalidHashUsesReplaceStateWithoutDuplicateLoad },
    { name: "Fleet_GroupEditorInvalidInputRestoresDomAndSaveConsistency", run: Fleet_GroupEditorInvalidInputRestoresDomAndSaveConsistency },
    { name: "Workspace_ShellRoutesOverviewAndSettings", run: Workspace_ShellRoutesOverviewAndSettings },
    { name: "Workspace_HashRestoreNeverIncludesSensitiveFilters", run: Workspace_HashRestoreNeverIncludesSensitiveFilters },
    { name: "Workspace_HashChangeRestoresBackForwardWithoutDuplicateRefresh", run: Workspace_HashChangeRestoresBackForwardWithoutDuplicateRefresh },
    { name: "Workspace_InitialDeepLinksLoadExactlyOnce", run: Workspace_InitialDeepLinksLoadExactlyOnce },
    { name: "Deploy_WatchReadonlyAndAdminActionsRemainSeparated", run: Deploy_WatchReadonlyAndAdminActionsRemainSeparated },
    { name: "Audit_ParentAndSubviewsShareOneNavigationEntry", run: Audit_ParentAndSubviewsShareOneNavigationEntry },
    { name: "Audit_PollingRunsOnlyForVisibleSubview", run: Audit_PollingRunsOnlyForVisibleSubview },
    { name: "Audit_FilterAndTickRejectSupersededResponses", run: Audit_FilterAndTickRejectSupersededResponses },
    { name: "Audit_WorkspaceCollectionIgnoresSupersededEmptyAfterNewest", run: Audit_WorkspaceCollectionIgnoresSupersededEmptyAfterNewest },
    { name: "Audit_WorkspaceCollectionIgnoresSupersededNonemptyAfterNewEmpty", run: Audit_WorkspaceCollectionIgnoresSupersededNonemptyAfterNewEmpty },
    { name: "Audit_ParallelCollectionKeysAggregateIndependently", run: Audit_ParallelCollectionKeysAggregateIndependently },
    { name: "Capture_ShowShotsOnlyRejectsSupersededHistoryResponses", run: Capture_ShowShotsOnlyRejectsSupersededHistoryResponses },
    { name: "Capture_VaultPollingAndEvidenceLinksSurviveMove", run: Capture_VaultPollingAndEvidenceLinksSurviveMove },
    { name: "Capture_IndependentDispatchDoesNotIncludeWatermarkEdits", run: Capture_IndependentDispatchDoesNotIncludeWatermarkEdits },
    { name: "Console_UnknownUnicodeFontRoundTripsWithoutSubstitution", run: Console_UnknownUnicodeFontRoundTripsWithoutSubstitution },
    { name: "Console_RefreshAndOutlineFieldsRoundTripThroughRawFlatAndSavedPolicy", run: Console_RefreshAndOutlineFieldsRoundTripThroughRawFlatAndSavedPolicy },
    { name: "Console_EmptyOutlineColorAndZeroAutomaticValuesAreRealValues", run: Console_EmptyOutlineColorAndZeroAutomaticValuesAreRealValues },
    { name: "Console_ControlsClampConstrainedEditsAndRejectMalformedIndependently", run: Console_ControlsClampConstrainedEditsAndRejectMalformedIndependently },
    { name: "Console_BadgePolicyIsByteEquivalentAfterSmartStyleRoundTrip", run: Console_BadgePolicyIsByteEquivalentAfterSmartStyleRoundTrip },
    { name: "ConsoleDualPreview_BlackWhiteCustomAndNegativeOrigin", run: ConsoleDualPreview_BlackWhiteCustomAndNegativeOrigin },
    { name: "ConsoleDualPreview_ReorderKeepsDeviceStateAndSignature", run: ConsoleDualPreview_ReorderKeepsDeviceStateAndSignature },
    { name: "ConsoleDualPreview_OutlineFontColorStrengthUseSameEffectiveFlat", run: ConsoleDualPreview_OutlineFontColorStrengthUseSameEffectiveFlat },
    { name: "ConsoleDualPreview_AdaptiveFalseDoesNotRebucketOrAlterBadge", run: ConsoleDualPreview_AdaptiveFalseDoesNotRebucketOrAlterBadge },
    { name: "ConsoleDualPreview_IsDeterministicAndDisclaimsGdiEquality", run: ConsoleDualPreview_IsDeterministicAndDisclaimsGdiEquality },
    { name: "ReadabilityPreview_UsesCandidateStyleWithoutMutation", run: ReadabilityPreview_UsesCandidateStyleWithoutMutation },
    { name: "ReadabilityPreview_LargeXOffsetUsesDualVirtualPhase", run: ReadabilityPreview_LargeXOffsetUsesDualVirtualPhase },
    { name: "ReadabilityPreview_LargeYOffsetUsesDualVirtualPhase", run: ReadabilityPreview_LargeYOffsetUsesDualVirtualPhase },
    { name: "ReadabilityPreview_ReusesEffectiveFlatAndSharedLayout", run: ReadabilityPreview_ReusesEffectiveFlatAndSharedLayout },
    { name: "ZoomPreview_ReRendersWhileOpacityChanges", run: ZoomPreview_ReRendersWhileOpacityChanges },
    { name: "ConsoleDualPreview_PreviewKeepsPartialRgbEditing", run: ConsoleDualPreview_PreviewKeepsPartialRgbEditing },
    { name: "ConsoleDualPreview_PreviewKeepsMultiDigitNumericEditing", run: ConsoleDualPreview_PreviewKeepsMultiDigitNumericEditing },
    { name: "ConsoleDualPreview_ModernEditorRichMultilineUsesCanvasRuns", run: ConsoleDualPreview_ModernEditorRichMultilineUsesCanvasRuns },
    { name: "ConsoleDualPreview_ModernEntityOnlyTextDecodesExactlyOnce", run: ConsoleDualPreview_ModernEntityOnlyTextDecodesExactlyOnce },
    { name: "ConsoleDualPreview_LegacyRawTagsAndEntitiesStayLiteral", run: ConsoleDualPreview_LegacyRawTagsAndEntitiesStayLiteral },
    { name: "ConsoleDualPreview_LegacyPlaceholderDoesNotEscapeRawDepartment", run: ConsoleDualPreview_LegacyPlaceholderDoesNotEscapeRawDepartment },
    { name: "ConsoleDualPreview_ModernPlaceholderEscapesDepartmentBeforeEntityDecode", run: ConsoleDualPreview_ModernPlaceholderEscapesDepartmentBeforeEntityDecode },
    { name: "Console_AdaptiveScopePerfControlsRoundTripAndStayDecoupled", run: Console_AdaptiveScopePerfControlsRoundTripAndStayDecoupled },
    { name: "Console_ServerEndpointRoundTripsAndNormalizes", run: Console_ServerEndpointRoundTripsAndNormalizes },
    { name: "Console_DisplaysEffectiveTupleWithoutDispatchingPolicyChanges", run: Console_DisplaysEffectiveTupleWithoutDispatchingPolicyChanges }
];

function main(args) {
    var filter = null;
    if (args.length === 2 && args[0] === "--filter") filter = args[1];
    else if (args.length) {
        console.error("Usage: node tests/ConsolePolicyPreviewTests.js [--filter <substring>]");
        return 2;
    }
    var passed = 0;
    var failed = 0;
    for (var i = 0; i < TESTS.length; i++) {
        if (filter !== null && TESTS[i].name.indexOf(filter) < 0) continue;
        try {
            TESTS[i].run();
            passed++;
            console.log("PASS " + TESTS[i].name);
        } catch (error) {
            failed++;
            console.log("FAIL " + TESTS[i].name + ": " + error.message);
        }
    }
    console.log("CONSOLE_TESTS=" + passed + " FAILURES=" + failed);
    return failed === 0 ? 0 : 1;
}

process.exitCode = main(process.argv.slice(2));
