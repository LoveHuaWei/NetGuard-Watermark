"use strict";

var fs = require("fs");
var path = require("path");
var vm = require("vm");
var assert = require("assert");

var ROOT = path.resolve(__dirname, "..");
var HTML = fs.readFileSync(path.join(ROOT, "console", "index.html"), "utf8");
var SCRIPT_MATCH = /<script>([\s\S]*?)<\/script>/.exec(HTML);
if (!SCRIPT_MATCH) throw new Error("console inline script was not found");

function clone(value) {
    return JSON.parse(JSON.stringify(value));
}

function attribute(source, name) {
    var match = new RegExp("\\b" + name + "\\s*=\\s*\"([^\"]*)\"").exec(source);
    return match ? match[1] : "";
}

function canvasContext() {
    var ctx = {
        measureText: function (text) { return { width: String(text).length * 8 }; },
        createLinearGradient: function () { return { addColorStop: function () {} }; }
    };
    var methods = ["save", "restore", "translate", "rotate", "beginPath", "moveTo", "lineTo",
        "quadraticCurveTo", "closePath", "fill", "stroke", "fillRect", "fillText"];
    for (var i = 0; i < methods.length; i++) ctx[methods[i]] = function () {};
    return ctx;
}

function element(tagName, source) {
    var el = {
        tagName: String(tagName || "div").toUpperCase(),
        id: attribute(source || "", "id"),
        value: attribute(source || "", "value"),
        className: attribute(source || "", "class"),
        innerHTML: "",
        disabled: /\sdisabled(?:\s|>|\/)/.test(source || ""),
        checked: /\schecked(?:\s|>|\/)/.test(source || ""),
        style: {},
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
    el.getAttribute = function (name) {
        return Object.prototype.hasOwnProperty.call(this.attributes, name) ? this.attributes[name] : null;
    };
    el.setAttribute = function (name, value) { this.attributes[name] = String(value); };
    el.removeAttribute = function (name) { delete this.attributes[name]; };
    el.appendChild = function (child) {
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
    el.focus = function () {};
    el.select = function () {};
    el.scrollIntoView = function () {};
    if (el.tagName === "CANVAS") {
        var sharedContext = canvasContext();
        el.getContext = function () { return sharedContext; };
    }
    return el;
}

function parseElements() {
    var elements = {};
    var pattern = /<([A-Za-z][A-Za-z0-9]*)\b[^>]*\bid="([^"]+)"[^>]*>/g;
    var match;
    while ((match = pattern.exec(HTML))) {
        var tag = match[1];
        var source = match[0];
        var el = element(tag, source);
        if (tag.toLowerCase() === "select" || tag.toLowerCase() === "datalist") {
            var close = HTML.toLowerCase().indexOf("</" + tag.toLowerCase() + ">", pattern.lastIndex);
            var body = close >= 0 ? HTML.substring(pattern.lastIndex, close) : "";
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
            if (tag.toLowerCase() === "select" && el.options.length) {
                el.value = selected !== null ? selected : el.options[0].value;
            }
        }
        elements[el.id] = el;
    }
    if (elements.f_template) elements.f_template.value = "{username} | {empId} | {dept} | {ip} | {time}";
    return elements;
}

function fakeServer() {
    return {
        savedPolicies: [],
        flat: flatFixture(),
        effective: null,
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
            if (method === "GET" && requestPath.indexOf("/api/targeted") === 0) return { data: [] };
            if (method === "GET" && requestPath.indexOf("/api/fleet") === 0) return { data: [], stats: {} };
            if (method === "GET" && requestPath.indexOf("/api/policy/history?") === 0) return { data: [] };
            return { success: true, data: [], stats: {} };
        },
        lastPolicyPost: function () {
            for (var i = this.requests.length - 1; i >= 0; i--) {
                if (this.requests[i].method === "POST" && this.requests[i].path.indexOf("/api/policies") === 0) {
                    return this.requests[i].body;
                }
            }
            return null;
        }
    };
}

function createConsole() {
    var elements = parseElements();
    var server = fakeServer();
    var document = {
        hidden: false,
        documentElement: {},
        body: element("body", ""),
        getElementById: function (id) { return elements[id] || null; },
        getElementsByTagName: function () { return []; },
        createElement: function (tag) { return element(tag, ""); },
        addEventListener: function () {},
        removeEventListener: function () {},
        attachEvent: function () {},
        detachEvent: function () {},
        execCommand: function () { return false; }
    };
    var storage = {};
    var localStorage = {
        getItem: function (key) { return Object.prototype.hasOwnProperty.call(storage, key) ? storage[key] : null; },
        setItem: function (key, value) { storage[key] = String(value); },
        removeItem: function (key) { delete storage[key]; }
    };
    var timerId = 0;
    var context = {
        document: document,
        navigator: {},
        location: { replace: function () {} },
        localStorage: localStorage,
        console: { log: function () {} },
        setTimeout: function () { timerId++; return timerId; },
        clearTimeout: function () {},
        setInterval: function () { timerId++; return timerId; },
        clearInterval: function () {},
        addEventListener: function () {},
        attachEvent: function () {},
        confirm: function () { return true; },
        alert: function () {},
        prompt: function () { return ""; },
        open: function () {}
    };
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
            var response = server.respond(this.method, this.requestPath, body);
            this.status = 200;
            this.responseText = JSON.stringify(response);
            this.readyState = 4;
            if (this.onreadystatechange) this.onreadystatechange();
        };
    };
    vm.createContext(context);
    var exportSource = "\nwindow.__consoleTest = {" +
        "buildPolicyObject: typeof buildPolicyObject === 'function' ? buildPolicyObject : null," +
        "buildSmartWatermarkFields: typeof buildSmartWatermarkFields === 'function' ? buildSmartWatermarkFields : null," +
        "buildBadgeFields: typeof buildBadgeFields === 'function' ? buildBadgeFields : null," +
        "fillFormFromFlat: typeof fillFormFromFlat === 'function' ? fillFormFromFlat : null," +
        "applySmartWatermarkFlat: typeof applySmartWatermarkFlat === 'function' ? applySmartWatermarkFlat : null," +
        "normalizeOutlineColorInput: typeof normalizeOutlineColorInput === 'function' ? normalizeOutlineColorInput : null," +
        "normalizeSmartWatermarkControls: typeof normalizeSmartWatermarkControls === 'function' ? normalizeSmartWatermarkControls : null," +
        "setOutlineControlsEnabled: typeof setOutlineControlsEnabled === 'function' ? setOutlineControlsEnabled : null" +
        "};\n";
    var script = SCRIPT_MATCH[1];
    var end = script.lastIndexOf("})();");
    if (end < 0) throw new Error("console IIFE terminator was not found");
    script = script.substring(0, end) + exportSource + script.substring(end);
    vm.runInContext(script, context, { filename: "console/index.html" });
    return { context: context, api: context.__consoleTest, elements: elements, server: server };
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

var TESTS = [
    { name: "Console_UnknownUnicodeFontRoundTripsWithoutSubstitution", run: Console_UnknownUnicodeFontRoundTripsWithoutSubstitution },
    { name: "Console_RefreshAndOutlineFieldsRoundTripThroughRawFlatAndSavedPolicy", run: Console_RefreshAndOutlineFieldsRoundTripThroughRawFlatAndSavedPolicy },
    { name: "Console_EmptyOutlineColorAndZeroAutomaticValuesAreRealValues", run: Console_EmptyOutlineColorAndZeroAutomaticValuesAreRealValues },
    { name: "Console_ControlsClampConstrainedEditsAndRejectMalformedIndependently", run: Console_ControlsClampConstrainedEditsAndRejectMalformedIndependently },
    { name: "Console_BadgePolicyIsByteEquivalentAfterSmartStyleRoundTrip", run: Console_BadgePolicyIsByteEquivalentAfterSmartStyleRoundTrip }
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
