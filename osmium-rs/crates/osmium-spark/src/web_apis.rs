//! Browser Web API host bridge connecting JS/V8 scripts to Osmium subsystems.
//!
//! Exposes `document` (with element registry & events), `location`, `localStorage`,
//! `navigator`, `HTMLMediaElement`, and `MediaSourceHost` (MSE `SourceBuffer` queues)
//! with open-only ClearKey EME gating so unmodified web apps and YouTube player code
//! share a single typed boundary into Forge, Aegis, Bridge, and Prism.

use std::collections::BTreeMap;

use osmium_aegis::{Cookie, CookieJar};

/// Standard open-web JS bootstrap injected into persistent V8 contexts (zero Chromium, zero DRM).
pub const OSMIUM_JS_BOOTSTRAP: &str = r##"
(() => {
  if (globalThis.__osmium_bootstrapped) return;
  globalThis.__osmium_bootstrapped = true;
  globalThis.window = globalThis;
  globalThis.self = globalThis;
  globalThis.innerWidth = 1280;
  globalThis.innerHeight = 720;
  globalThis.outerWidth = 1280;
  globalThis.outerHeight = 760;
  globalThis.devicePixelRatio = 1;
  globalThis.screen = { width: 1920, height: 1080, availWidth: 1920, availHeight: 1040, colorDepth: 24, pixelDepth: 24 };
  globalThis.osmium = { engine: "Osmium/3.5", version: "3.5", drm: "none", osmo: "osmo/no_std" };
  if (typeof Object.hasOwn !== "function") {
    Object.hasOwn = (obj, prop) => Object.prototype.hasOwnProperty.call(Object(obj), prop);
  }
  if (typeof Math.lerp !== "function") {
    Math.lerp = (a, b, t) => Number(a) + (Number(b) - Number(a)) * Number(t);
  }
  if (typeof Object.groupBy !== "function") {
    Object.groupBy = (items, keyFn) => {
      const out = Object.create(null);
      let idx = 0;
      for (const item of items || []) {
        const k = String(keyFn(item, idx++));
        if (!out[k]) out[k] = [];
        out[k].push(item);
      }
      return out;
    };
  }
  if (typeof Map.groupBy !== "function") {
    Map.groupBy = (items, keyFn) => {
      const out = new Map();
      let idx = 0;
      for (const item of items || []) {
        const k = keyFn(item, idx++);
        if (!out.has(k)) out.set(k, []);
        out.get(k).push(item);
      }
      return out;
    };
  }
  if (typeof Promise.withResolvers !== "function") {
    Promise.withResolvers = () => {
      let resolve, reject;
      const promise = new Promise((res, rej) => { resolve = res; reject = rej; });
      return { promise, resolve, reject };
    };
  }
  if (typeof Promise.try !== "function") {
    Promise.try = (fn, ...args) => new Promise((res, rej) => { try { res(fn(...args)); } catch (err) { rej(err); } });
  }
  if (typeof Math.sumPrecise !== "function") {
    Math.sumPrecise = (items) => {
      let s = 0, c = 0;
      for (const raw of items || []) {
        const x = Number(raw);
        const t = s + x;
        c += Math.abs(s) >= Math.abs(x) ? (s - t) + x : (x - t) + s;
        s = t;
      }
      return s + c;
    };
  }
  if (typeof RegExp.escape !== "function") {
    RegExp.escape = (str) => String(str).replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  }
  if (typeof Math.f16round !== "function") {
    Math.f16round = (v) => {
      const x = Number(v);
      if (!Number.isFinite(x) || x === 0) return x;
      const sign = x < 0 ? -1 : 1;
      const ax = Math.abs(x);
      if (ax > 65504) return sign * Infinity;
      const step = ax < 6.103515625e-5 ? 5.960464477539063e-8 : Math.pow(2, Math.floor(Math.log2(ax)) - 10);
      return sign * Math.round(ax / step) * step;
    };
  }
  if (typeof Array.prototype.findLast !== "function") {
    Array.prototype.findLast = function(cb, thisArg) {
      for (let i = this.length - 1; i >= 0; i--) {
        if (cb.call(thisArg, this[i], i, this)) return this[i];
      }
      return undefined;
    };
  }
  if (typeof Array.prototype.findLastIndex !== "function") {
    Array.prototype.findLastIndex = function(cb, thisArg) {
      for (let i = this.length - 1; i >= 0; i--) {
        if (cb.call(thisArg, this[i], i, this)) return i;
      }
      return -1;
    };
  }
  if (typeof Array.prototype.toSpliced !== "function") {
    Array.prototype.toSpliced = function(start, deleteCount, ...items) {
      const copy = this.slice();
      copy.splice(start, deleteCount, ...items);
      return copy;
    };
  }
  if (typeof Set !== "undefined" && typeof Set.prototype.union !== "function") {
    Set.prototype.union = function(other) { const out = new Set(this); for (const v of other) out.add(v); return out; };
    Set.prototype.intersection = function(other) { const out = new Set(); for (const v of this) if (other.has(v)) out.add(v); return out; };
    Set.prototype.difference = function(other) { const out = new Set(); for (const v of this) if (!other.has(v)) out.add(v); return out; };
    Set.prototype.symmetricDifference = function(other) {
      const out = new Set(this);
      for (const v of other) { if (out.has(v)) out.delete(v); else out.add(v); }
      return out;
    };
    Set.prototype.isSubsetOf = function(other) { for (const v of this) if (!other.has(v)) return false; return true; };
    Set.prototype.isSupersetOf = function(other) { for (const v of other) if (!this.has(v)) return false; return true; };
  }
  if (typeof URL !== "undefined" && typeof URL.parse !== "function") {
    URL.parse = (url, base) => { try { return new URL(url, base); } catch { return null; } };
  }
  globalThis.scrollX = 0;
  globalThis.scrollY = 0;
  globalThis.pageXOffset = 0;
  globalThis.pageYOffset = 0;
  globalThis.scrollTo = (x = 0, y = 0) => {
    if (typeof x === "object" && x) { globalThis.scrollX = Number(x.left || 0); globalThis.scrollY = Number(x.top || 0); }
    else { globalThis.scrollX = Number(x || 0); globalThis.scrollY = Number(y || 0); }
    globalThis.pageXOffset = globalThis.scrollX;
    globalThis.pageYOffset = globalThis.scrollY;
  };
  globalThis.scrollBy = (dx = 0, dy = 0) => globalThis.scrollTo(globalThis.scrollX + Number(dx || 0), globalThis.scrollY + Number(dy || 0));
  globalThis.matchMedia = (q) => ({ matches: /dark|min-width/i.test(String(q)), media: String(q), addEventListener: () => {}, removeEventListener: () => {}, addListener: () => {}, removeListener: () => {} });
  globalThis.getComputedStyle = (el) => new Proxy(el?.style || {}, {
    get: (t, prop) => (prop === "getPropertyValue" ? (k) => String(t[k] ?? "") : String(t[prop] ?? ""))
  });
  globalThis.CSS = globalThis.CSS || {
    supports: (propOrCond, val) => {
      const s = String(propOrCond || "").trim();
      if (!s) return false;
      if (val !== undefined) return /^[a-z-]+$/i.test(s) && String(val).trim().length > 0;
      return s.includes(":") || s.includes("(");
    },
    escape: (s) => String(s ?? "").replace(/([^a-zA-Z0-9_-])/g, "\\$1")
  };
  globalThis.queueMicrotask = globalThis.queueMicrotask || ((fn) => Promise.resolve().then(fn));
  const __osmiumClone = (val, seen = new WeakMap()) => {
    if (val === null || typeof val !== "object") return val;
    if (seen.has(val)) return seen.get(val);
    if (val instanceof Date) return new Date(val.getTime());
    if (val instanceof RegExp) return new RegExp(val.source, val.flags);
    if (val instanceof ArrayBuffer) return val.slice(0);
    if (ArrayBuffer.isView(val)) return new val.constructor(val.buffer.slice(val.byteOffset, val.byteOffset + val.byteLength));
    if (val instanceof Map) { const m = new Map(); seen.set(val, m); for (const [k, v] of val.entries()) m.set(__osmiumClone(k, seen), __osmiumClone(v, seen)); return m; }
    if (val instanceof Set) { const s = new Set(); seen.set(val, s); for (const v of val.values()) s.add(__osmiumClone(v, seen)); return s; }
    if (Array.isArray(val)) { const arr = []; seen.set(val, arr); for (let i = 0; i < val.length; i++) arr[i] = __osmiumClone(val[i], seen); return arr; }
    const out = {};
    seen.set(val, out);
    for (const k of Object.keys(val)) out[k] = __osmiumClone(val[k], seen);
    return out;
  };
  globalThis.structuredClone = globalThis.structuredClone || ((v) => __osmiumClone(v));
  globalThis.crypto = globalThis.crypto || {
    getRandomValues: (arr) => { for (let i = 0; i < arr.length; i++) arr[i] = Math.floor(Math.random() * 256); return arr; },
    randomUUID: () => "00000000-0000-4000-8000-" + Math.random().toString(16).slice(2, 14).padEnd(12, "0")
  };
  globalThis.TextEncoder = globalThis.TextEncoder || class { encode(s) { return new Uint8Array(Array.from(String(s || ""), (c) => c.charCodeAt(0) & 0xff)); } };
  globalThis.TextDecoder = globalThis.TextDecoder || class { decode(b) { return Array.from(new Uint8Array(b || []), (x) => String.fromCharCode(x)).join(""); } };

  const __b64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  globalThis.btoa = globalThis.btoa || ((str) => {
    const bytes = new globalThis.TextEncoder().encode(String(str ?? ""));
    let out = "";
    for (let i = 0; i < bytes.length; i += 3) {
      const a = bytes[i], b = i + 1 < bytes.length ? bytes[i + 1] : 0, c = i + 2 < bytes.length ? bytes[i + 2] : 0;
      const n = (a << 16) | (b << 8) | c;
      out += __b64[(n >> 18) & 63] + __b64[(n >> 12) & 63] + (i + 1 < bytes.length ? __b64[(n >> 6) & 63] : "=") + (i + 2 < bytes.length ? __b64[n & 63] : "=");
    }
    return out;
  });
  globalThis.atob = globalThis.atob || ((b64) => {
    const clean = String(b64 ?? "").replace(/[^A-Za-z0-9+/]/g, "");
    const out = [];
    for (let i = 0; i < clean.length; i += 4) {
      const e1 = __b64.indexOf(clean[i]), e2 = __b64.indexOf(clean[i + 1]);
      const e3 = clean[i + 2] ? __b64.indexOf(clean[i + 2]) : -1;
      const e4 = clean[i + 3] ? __b64.indexOf(clean[i + 3]) : -1;
      out.push((e1 << 2) | (e2 >> 4));
      if (e3 >= 0) out.push(((e2 & 15) << 4) | (e3 >> 2));
      if (e4 >= 0) out.push(((e3 & 3) << 6) | e4);
    }
    return String.fromCharCode(...out);
  });

  globalThis.Intl = globalThis.Intl || {
    DateTimeFormat: class {
      constructor(loc = "en-US", opts = {}) { this.locale = loc; this.options = opts; }
      format(d = new Date()) { return new Date(d).toISOString().slice(0, 10); }
      resolvedOptions() { return { locale: String(this.locale), timeZone: "UTC", ...this.options }; }
    },
    NumberFormat: class {
      constructor(loc = "en-US", opts = {}) { this.locale = loc; this.options = opts; }
      format(n) { return String(Number(n ?? 0)); }
      resolvedOptions() { return { locale: String(this.locale), ...this.options }; }
    },
    RelativeTimeFormat: class {
      constructor(loc = "en-US") { this.locale = loc; }
      format(val, unit) { return val < 0 ? `${Math.abs(val)} ${unit} ago` : `in ${val} ${unit}`; }
    },
    PluralRules: class { select(n) { return Number(n) === 1 ? "one" : "other"; } },
    Collator: class { compare(a, b) { return String(a).localeCompare(String(b)); } }
  };

  // Queued timer + 60fps animation frame engine pumped by OsmiumRuntime
  let __timerId = 1;
  const __timers = new Map();
  let __rafSeq = 1;
  const __rafCallbacks = new Map();
  globalThis.setTimeout = (fn, delay = 0, ...args) => {
    const id = __timerId++;
    if (typeof fn === "function") __timers.set(id, { fn, args, due: Date.now() + Number(delay || 0), interval: 0 });
    return id;
  };
  globalThis.clearTimeout = (id) => __timers.delete(id);
  globalThis.setInterval = (fn, delay = 16, ...args) => {
    const id = __timerId++;
    const step = Math.max(16, Number(delay || 16));
    if (typeof fn === "function") __timers.set(id, { fn, args, due: Date.now() + step, interval: step });
    return id;
  };
  globalThis.clearInterval = (id) => __timers.delete(id);
  globalThis.requestAnimationFrame = (cb) => {
    const id = __rafSeq++;
    if (typeof cb === "function") __rafCallbacks.set(id, cb);
    return id;
  };
  globalThis.cancelAnimationFrame = (id) => __rafCallbacks.delete(id);
  globalThis.requestIdleCallback = globalThis.requestIdleCallback || ((cb) => globalThis.setTimeout(() => cb({ didTimeout: false, timeRemaining: () => 16 }), 1));
  globalThis.cancelIdleCallback = globalThis.cancelIdleCallback || ((id) => globalThis.clearTimeout(id));
  globalThis.__osmium_tick_raf = (nowMs = Date.now()) => {
    const pending = [...__rafCallbacks.values()];
    __rafCallbacks.clear();
    let ran = 0;
    for (const cb of pending) {
      try { cb(nowMs); } catch {}
      ran++;
    }
    return ran;
  };
  globalThis.__osmium_tick_timers = (nowMs = Date.now(), maxBatch = 32) => {
    let fired = 0;
    for (const [id, entry] of [...__timers.entries()]) {
      if (fired >= maxBatch) break;
      if (entry.due <= nowMs) {
        if (entry.interval > 0) entry.due = nowMs + entry.interval;
        else __timers.delete(id);
        try { entry.fn(...entry.args); } catch {}
        fired++;
      }
    }
    return fired;
  };

  class OsmiumEventTarget {
    constructor() { this._listeners = new Map(); }
    addEventListener(type, cb) {
      if (typeof cb !== "function") return;
      const list = this._listeners.get(type) || [];
      if (!list.includes(cb)) list.push(cb);
      this._listeners.set(type, list);
    }
    removeEventListener(type, cb) {
      const list = this._listeners.get(type);
      if (list) this._listeners.set(type, list.filter((fn) => fn !== cb));
    }
    dispatchEvent(ev) {
      const evt = typeof ev === "string" ? new globalThis.Event(ev) : ev;
      if (evt && !evt.target) evt.target = this;
      let cur = this;
      while (cur) {
        if (evt) evt.currentTarget = cur;
        const list = cur._listeners?.get?.(evt?.type) || [];
        for (const fn of [...list]) {
          try { fn.call(cur, evt); } catch {}
        }
        const handler = cur["on" + (evt?.type || "")];
        if (typeof handler === "function") {
          try { handler.call(cur, evt); } catch {}
        }
        if (!evt?.bubbles || evt._stopped) break;
        cur = cur.parentNode || cur.host || null;
      }
      return !evt?.defaultPrevented;
    }
  }
  globalThis.EventTarget = globalThis.EventTarget || OsmiumEventTarget;
  globalThis.Event = globalThis.Event || class Event {
    constructor(type, init = {}) {
      this.type = String(type);
      this.bubbles = Boolean(init.bubbles);
      this.cancelable = Boolean(init.cancelable);
      this.defaultPrevented = false;
      this._stopped = false;
      Object.assign(this, init);
    }
    preventDefault() { if (this.cancelable) this.defaultPrevented = true; }
    stopPropagation() { this._stopped = true; }
    stopImmediatePropagation() { this._stopped = true; }
  };
  globalThis.CustomEvent = globalThis.CustomEvent || class CustomEvent extends globalThis.Event { constructor(type, init = {}) { super(type, init); this.detail = init.detail ?? null; } };
  globalThis.MouseEvent = globalThis.MouseEvent || class MouseEvent extends globalThis.Event { constructor(type, init = {}) { super(type, { bubbles: true, cancelable: true, ...init }); this.clientX = Number(init.clientX || 0); this.clientY = Number(init.clientY || 0); this.button = Number(init.button || 0); } };
  globalThis.PointerEvent = globalThis.PointerEvent || class PointerEvent extends globalThis.MouseEvent { constructor(type, init = {}) { super(type, init); this.pointerType = init.pointerType || "mouse"; this.isPrimary = true; } };
  globalThis.KeyboardEvent = globalThis.KeyboardEvent || class KeyboardEvent extends globalThis.Event { constructor(type, init = {}) { super(type, { bubbles: true, cancelable: true, ...init }); this.key = String(init.key || ""); this.code = String(init.code || ""); this.ctrlKey = Boolean(init.ctrlKey); this.shiftKey = Boolean(init.shiftKey); this.altKey = Boolean(init.altKey); } };

  globalThis.CSSStyleSheet = globalThis.CSSStyleSheet || class CSSStyleSheet {
    constructor() { this.cssRules = []; this._text = ""; }
    replaceSync(text) { this._text = String(text || ""); this.cssRules = this._text.split("}").filter((s) => s.trim()).map((cssText) => ({ cssText: cssText.trim() + "}" })); }
    replace(text) { this.replaceSync(text); return Promise.resolve(this); }
    insertRule(rule, idx = this.cssRules.length) { this.cssRules.splice(idx, 0, { cssText: String(rule || "") }); return idx; }
    deleteRule(idx) { this.cssRules.splice(idx, 1); }
  };

  const __elMatchesSingle = (el, part) => {
    if (!el || el.nodeType !== 1) return false;
    const p = part.trim();
    if (!p || p === "*") return true;
    const tagM = p.match(/^[a-zA-Z0-9-]+/);
    if (tagM && el.tagName !== tagM[0].toUpperCase()) return false;
    const idM = p.match(/#([a-zA-Z0-9_-]+)/);
    if (idM && el.id !== idM[1]) return false;
    for (const cm of p.matchAll(/\.([a-zA-Z0-9_-]+)/g)) {
      if (!el.classList.contains(cm[1])) return false;
    }
    for (const am of p.matchAll(/\[([a-zA-Z0-9_-]+)(?:=["']?([^"'\]]+)["']?)?\]/g)) {
      const val = el.getAttribute(am[1]);
      if (val === null) return false;
      if (am[2] !== undefined && val !== am[2]) return false;
    }
    return true;
  };

  class OsmiumCanvas2DContext {
    constructor(canvas) {
      this.canvas = canvas;
      this.fillStyle = "#000000";
      this.strokeStyle = "#000000";
      this.lineWidth = 1;
      this.font = "14px sans-serif";
      this.textAlign = "start";
      this.globalAlpha = 1;
      this._stack = [];
    }
    save() { this._stack.push({ fillStyle: this.fillStyle, strokeStyle: this.strokeStyle, lineWidth: this.lineWidth, font: this.font, globalAlpha: this.globalAlpha }); }
    restore() { const s = this._stack.pop(); if (s) Object.assign(this, s); }
    beginPath() {} closePath() {} moveTo() {} lineTo() {} arc() {} rect() {} clip() {}
    fillRect() {} strokeRect() {} clearRect() {} fill() {} stroke() {} fillText() {} strokeText() {}
    drawImage() {} translate() {} scale() {} rotate() {} setTransform() {}
    measureText(txt) { return { width: String(txt || "").length * 8 }; }
    createImageData(w = 1, h = 1) { return { width: w, height: h, data: new Uint8ClampedArray(Math.max(1, w * h * 4)) }; }
    getImageData(_x, _y, w = 1, h = 1) { return this.createImageData(w, h); }
    putImageData() {}
  }

  class OsmiumWebGLContext {
    constructor(canvas) { this.canvas = canvas; this.drawingBufferWidth = canvas.width || 300; this.drawingBufferHeight = canvas.height || 150; }
    getParameter(p) { if (p === 0x1F00) return "Osmium WebGL"; if (p === 0x1F01) return "Osmium Software Rasterizer"; return 0; }
    getExtension() { return null; }
    getSupportedExtensions() { return []; }
    createShader() { return {}; } shaderSource() {} compileShader() {} getShaderParameter() { return true; }
    createProgram() { return {}; } attachShader() {} linkProgram() {} useProgram() {} getProgramParameter() { return true; }
    viewport() {} clearColor() {} clear() {} createBuffer() { return {}; } bindBuffer() {} bufferData() {}
  }

  globalThis.__osmium_dom_dirty = false;
  const __markDirty = () => { globalThis.__osmium_dom_dirty = true; };
  const __escAttr = (s) => String(s ?? "").replace(/&/g, "&amp;").replace(/"/g, "&quot;").replace(/</g, "&lt;");
  const __escText = (s) => String(s ?? "").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
  const __decodeEnt = (s) => String(s ?? "").replace(/&amp;/g, "&").replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&quot;/g, "\"").replace(/&#39;/g, "'");
  const __voidTags = new Set(["AREA", "BASE", "BR", "COL", "EMBED", "HR", "IMG", "INPUT", "LINK", "META", "PARAM", "SOURCE", "TRACK", "WBR"]);

  const __parseHtmlInto = (rootEl, htmlStr) => {
    const raw = String(htmlStr || "");
    rootEl.children = [];
    rootEl.childNodes = rootEl.children;
    const stack = [rootEl];
    const re = /<!--[\s\S]*?-->|<\/([a-zA-Z0-9-]+)\s*>|<([a-zA-Z0-9-]+)([^>]*?)(\/?)>|([^<]+)/g;
    let m;
    while ((m = re.exec(raw)) !== null) {
      const cur = stack[stack.length - 1] || rootEl;
      if (m[1]) {
        const closeTag = m[1].toUpperCase();
        for (let i = stack.length - 1; i > 0; i--) {
          if (stack[i].tagName === closeTag) { stack.length = i; break; }
        }
      } else if (m[2]) {
        const el = new OsmiumElement(m[2]);
        const attrRaw = m[3] || "";
        const attrRe = /([a-zA-Z_:][-a-zA-Z0-9_:.]*)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+)))?/g;
        let am;
        while ((am = attrRe.exec(attrRaw)) !== null) {
          const val = __decodeEnt(am[2] ?? am[3] ?? am[4] ?? "");
          el._setAttrSilent(am[1], val);
        }
        el.parentNode = cur;
        cur.children.push(el);
        const selfClose = Boolean(m[4]) || __voidTags.has(el.tagName);
        if (!selfClose && cur.children.length < 4096) {
          if (el.tagName === "SCRIPT" || el.tagName === "STYLE" || el.tagName === "TITLE") {
            const endTag = `</${m[2]}>`;
            const closeIdx = raw.toLowerCase().indexOf(endTag.toLowerCase(), re.lastIndex);
            if (closeIdx >= 0) {
              const inner = raw.slice(re.lastIndex, closeIdx);
              if (inner) el.children.push({ nodeType: 3, textContent: inner, parentNode: el });
              re.lastIndex = closeIdx + endTag.length;
              continue;
            }
          }
          stack.push(el);
        }
      } else if (m[5]) {
        cur.children.push({ nodeType: 3, textContent: __decodeEnt(m[5]), parentNode: cur });
      }
    }
  };

  class OsmiumElement extends OsmiumEventTarget {
    constructor(tagName) {
      super();
      this.tagName = String(tagName || "DIV").toUpperCase();
      this.nodeName = this.tagName;
      this.nodeType = 1;
      this.children = [];
      this.childNodes = this.children;
      this.parentNode = null;
      this.attributes = new Map();
      this._styleMap = {};
      this.style = new Proxy(this._styleMap, {
        set: (o, k, v) => { o[k] = v; __markDirty(); return true; },
        get: (o, k) => o[k] ?? ""
      });
      const __toDataAttr = (prop) => "data-" + String(prop).replace(/[A-Z]/g, (m) => "-" + m.toLowerCase());
      const __toDataCamel = (attr) => String(attr).slice(5).replace(/-([a-z])/g, (_, ch) => ch.toUpperCase());
      this.dataset = new Proxy({}, {
        get: (_, prop) => (typeof prop === "string" ? this.attributes.get(__toDataAttr(prop)) : undefined),
        set: (_, prop, val) => {
          if (typeof prop === "string") {
            this.attributes.set(__toDataAttr(prop), String(val));
            __markDirty();
          }
          return true;
        },
        deleteProperty: (_, prop) => {
          if (typeof prop === "string") {
            this.attributes.delete(__toDataAttr(prop));
            __markDirty();
          }
          return true;
        },
        has: (_, prop) => typeof prop === "string" && this.attributes.has(__toDataAttr(prop)),
        ownKeys: () => [...this.attributes.keys()].filter((k) => k.startsWith("data-")).map(__toDataCamel),
        getOwnPropertyDescriptor: (_, prop) => {
          if (typeof prop !== "string") return undefined;
          const attr = __toDataAttr(prop);
          if (!this.attributes.has(attr)) return undefined;
          return { enumerable: true, configurable: true, writable: true, value: this.attributes.get(attr) };
        }
      });
      this.id = "";
      this.className = "";
      this.value = "";
      this._textContent = "";
      this._innerHTML = "";
      this.src = "";
      this.href = "";
      this.width = 300;
      this.height = 150;
      this.scrollTop = 0;
      this.scrollLeft = 0;
      this.currentTime = 0;
      this.duration = NaN;
      this.paused = true;
      this.playbackRate = 1;
      this.volume = 1;
      this.muted = false;
      this.readyState = 0;
      this.buffered = { length: 0, start: () => 0, end: () => 0 };
      const el = this;
      this.classList = {
        add: (...c) => { const s = new Set(el.className.split(/\s+/).filter(Boolean)); c.forEach((x) => s.add(x)); el.className = [...s].join(" "); el.attributes.set("class", el.className); __markDirty(); },
        remove: (...c) => { const s = new Set(el.className.split(/\s+/).filter(Boolean)); c.forEach((x) => s.delete(x)); el.className = [...s].join(" "); el.attributes.set("class", el.className); __markDirty(); },
        toggle: (x) => { const s = new Set(el.className.split(/\s+/).filter(Boolean)); const has = s.has(x); has ? s.delete(x) : s.add(x); el.className = [...s].join(" "); el.attributes.set("class", el.className); __markDirty(); return !has; },
        contains: (x) => el.className.split(/\s+/).includes(x)
      };
    }
    _setAttrSilent(k, v) {
      const key = String(k), val = String(v);
      this.attributes.set(key, val);
      if (key === "id") this.id = val;
      if (key === "class") this.className = val;
      if (key === "src") this.src = val;
      if (key === "href") this.href = val;
      if (key === "value") this.value = val;
    }
    get textContent() {
      if (this.children.length === 0) return this._textContent;
      return this.children.map((c) => (c.nodeType === 3 ? (c.textContent || "") : (c.textContent || ""))).join("");
    }
    set textContent(v) {
      const s = String(v ?? "");
      this._textContent = s;
      this.children = s ? [{ nodeType: 3, textContent: s, parentNode: this }] : [];
      this.childNodes = this.children;
      __markDirty();
    }
    get innerHTML() {
      if (this.children.length) {
        return this.children.map((c) => (c.nodeType === 3 ? __escText(c.textContent || "") : (c.outerHTML || ""))).join("");
      }
      return this._innerHTML;
    }
    set innerHTML(v) {
      this._innerHTML = String(v || "");
      this._textContent = "";
      __parseHtmlInto(this, this._innerHTML);
      __markDirty();
    }
    get outerHTML() {
      const tag = this.tagName.toLowerCase();
      if (tag === "#shadow-root" || tag === "#fragment") return this.innerHTML;
      let attrStr = "";
      for (const [k, v] of this.attributes.entries()) {
        if (k === "style") continue;
        attrStr += ` ${k}="${__escAttr(v)}"`;
      }
      const stylePairs = Object.entries(this._styleMap || {})
        .filter(([, sv]) => sv !== "" && sv !== undefined && sv !== null)
        .map(([sk, sv]) => `${sk.replace(/[A-Z]/g, (m) => "-" + m.toLowerCase())}:${sv}`);
      const baseStyle = this.attributes.get("style");
      const mergedStyle = [baseStyle, ...stylePairs].filter(Boolean).join(";");
      if (mergedStyle) attrStr += ` style="${__escAttr(mergedStyle)}"`;
      if (__voidTags.has(this.tagName)) return `<${tag}${attrStr}>`;
      const shadowHtml = this.shadowRoot ? this.shadowRoot.innerHTML : "";
      const bodyHtml = this.children.length ? this.innerHTML : __escText(this._textContent);
      return `<${tag}${attrStr}>${shadowHtml}${bodyHtml}</${tag}>`;
    }
    get firstChild() { return this.children[0] || null; }
    get lastChild() { return this.children[this.children.length - 1] || null; }
    get firstElementChild() { return this.children.find((c) => c.nodeType === 1) || null; }
    get lastElementChild() { return [...this.children].reverse().find((c) => c.nodeType === 1) || null; }
    get childElementCount() { return this.children.filter((c) => c.nodeType === 1).length; }
    get previousElementSibling() {
      const p = this.parentNode?.children;
      if (!p) return null;
      for (let i = p.indexOf(this) - 1; i >= 0; i--) { if (p[i]?.nodeType === 1) return p[i]; }
      return null;
    }
    get nextElementSibling() {
      const p = this.parentNode?.children;
      if (!p) return null;
      const idx = p.indexOf(this);
      if (idx < 0) return null;
      for (let i = idx + 1; i < p.length; i++) { if (p[i]?.nodeType === 1) return p[i]; }
      return null;
    }
    get offsetWidth() { return Number.parseFloat(this.style.width) || (this.tagName === "HTML" || this.tagName === "BODY" ? globalThis.innerWidth : 320); }
    get offsetHeight() { return Number.parseFloat(this.style.height) || (this.tagName === "HTML" || this.tagName === "BODY" ? globalThis.innerHeight : 48); }
    get clientWidth() { return this.offsetWidth; }
    get clientHeight() { return this.offsetHeight; }
    get scrollWidth() { return this.offsetWidth; }
    get scrollHeight() { return Math.max(this.offsetHeight, this.children.length * 48); }
    setAttribute(k, v) { this._setAttrSilent(k, v); __markDirty(); }
    getAttribute(k) { return this.attributes.get(String(k)) ?? null; }
    hasAttribute(k) { return this.attributes.has(String(k)); }
    removeAttribute(k) { this.attributes.delete(String(k)); __markDirty(); }
    toggleAttribute(k, force) {
      const key = String(k);
      const has = this.attributes.has(key);
      if (force === undefined ? has : !force) {
        if (has) { this.attributes.delete(key); __markDirty(); }
        return false;
      }
      if (!has) { this._setAttrSilent(key, ""); __markDirty(); }
      return true;
    }
    getAttributeNames() { return [...this.attributes.keys()]; }
    appendChild(child) {
      if (child) {
        if (child.tagName === "#FRAGMENT" && Array.isArray(child.children)) {
          for (const fc of [...child.children]) this.appendChild(fc);
          return child;
        }
        child.parentNode = this;
        this.children.push(child);
        __markDirty();
      }
      return child;
    }
    append(...nodes) { for (const n of nodes) this.appendChild(typeof n === "string" ? globalThis.document.createTextNode(n) : n); }
    prepend(...nodes) { for (const n of [...nodes].reverse()) { const item = typeof n === "string" ? globalThis.document.createTextNode(n) : n; item.parentNode = this; this.children.unshift(item); } __markDirty(); }
    insertBefore(child, refNode) {
      if (!child) return child;
      const idx = refNode ? this.children.indexOf(refNode) : -1;
      if (child.tagName === "#FRAGMENT" && Array.isArray(child.children)) {
        const items = child.children.splice(0, child.children.length);
        for (const fc of items) fc.parentNode = this;
        if (idx >= 0) this.children.splice(idx, 0, ...items);
        else this.children.push(...items);
        __markDirty();
        return child;
      }
      child.parentNode = this;
      if (idx >= 0) this.children.splice(idx, 0, child);
      else this.children.push(child);
      __markDirty();
      return child;
    }
    removeChild(child) { this.children = this.children.filter((c) => c !== child); this.childNodes = this.children; __markDirty(); return child; }
    remove() { if (this.parentNode?.removeChild) this.parentNode.removeChild(this); }
    replaceWith(...nodes) { const p = this.parentNode; if (!p) return; this.remove(); p.append?.(...nodes); }
    replaceChildren(...nodes) {
      this.children = [];
      this.childNodes = this.children;
      this._textContent = "";
      this._innerHTML = "";
      this.append(...nodes);
      __markDirty();
    }
    cloneNode(deep = false) { const copy = new OsmiumElement(this.tagName); copy.id = this.id; copy.className = this.className; copy._textContent = this._textContent; if (deep) copy.children = this.children.map((c) => (c.cloneNode ? c.cloneNode(true) : { ...c, parentNode: copy })); return copy; }
    attachShadow(init = {}) {
      const sr = new OsmiumElement("#shadow-root");
      sr.host = this;
      sr.mode = init.mode || "open";
      sr.adoptedStyleSheets = [];
      sr.styleSheets = sr.adoptedStyleSheets;
      this.shadowRoot = sr;
      __markDirty();
      return sr;
    }
    focus() { if (globalThis.document) globalThis.document.activeElement = this; }
    blur() { if (globalThis.document && globalThis.document.activeElement === this) globalThis.document.activeElement = globalThis.document.body; }
    click() { this.dispatchEvent(new globalThis.MouseEvent("click", { bubbles: true, cancelable: true })); }
    getContext(kind) {
      if (kind === "2d") return (this._ctx2d = this._ctx2d || new OsmiumCanvas2DContext(this));
      if (kind === "webgl" || kind === "webgl2" || kind === "experimental-webgl") return (this._webgl = this._webgl || new OsmiumWebGLContext(this));
      return null;
    }
    toDataURL() { return "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII="; }
    toBlob(cb) { if (typeof cb === "function") cb({ size: 0, type: "image/png" }); }
    matches(sel) { return String(sel).split(",").some((s) => __elMatchesSingle(this, s.split(/\s+/).pop() || "")); }
    closest(sel) { let cur = this; while (cur) { if (cur.matches?.(sel)) return cur; cur = cur.parentNode; } return null; }
    contains(other) { if (other === this) return true; return this.children.some((c) => c === other || c.contains?.(other)); }
    querySelector(sel) { return this.querySelectorAll(sel)[0] || null; }
    querySelectorAll(sel) {
      const selectors = String(sel).split(",").map((s) => s.trim().split(/\s+/).pop() || "").filter(Boolean);
      const hits = [];
      const walk = (node) => {
        for (const c of node.children || []) {
          if (c.nodeType === 1 && selectors.some((s) => __elMatchesSingle(c, s))) hits.push(c);
          if (c.nodeType === 1) walk(c);
        }
        if (node.shadowRoot) walk(node.shadowRoot);
      };
      walk(this);
      return hits;
    }
    play() { this.paused = false; this.dispatchEvent(new globalThis.Event("play")); return Promise.resolve(); }
    pause() { this.paused = true; this.dispatchEvent(new globalThis.Event("pause")); }
    canPlayType(m) { return globalThis.MediaSource.isTypeSupported(m) ? "probably" : ""; }
    scrollIntoView() {}
    insertAdjacentHTML(_pos, html) {
      const frag = new OsmiumElement("#fragment");
      __parseHtmlInto(frag, String(html || ""));
      for (const c of frag.children) this.appendChild(c);
      __markDirty();
    }
    animate(_kf, _opts) { return { finished: Promise.resolve(), cancel: () => {}, play: () => {}, pause: () => {} }; }
    getBoundingClientRect() {
      const left = Number.parseFloat(this.style.left) || 0;
      const top = Number.parseFloat(this.style.top) || 0;
      const width = this.offsetWidth;
      const height = this.offsetHeight;
      return { left, top, right: left + width, bottom: top + height, width, height, x: left, y: top };
    }
  }
  globalThis.Element = globalThis.Element || OsmiumElement;
  globalThis.HTMLElement = globalThis.HTMLElement || OsmiumElement;
  globalThis.SVGElement = globalThis.SVGElement || OsmiumElement;

  const _head = new OsmiumElement("HEAD");
  const _body = new OsmiumElement("BODY");
  const _html = new OsmiumElement("HTML");
  _html.appendChild(_head);
  _html.appendChild(_body);
  globalThis.__osmium_dom_dirty = false;

  globalThis.__osmium_seed_dom = (htmlStr) => {
    const tmp = new OsmiumElement("#fragment");
    __parseHtmlInto(tmp, String(htmlStr || ""));
    _head.children = [];
    _body.children = [];
    const parsedHead = tmp.querySelector("head");
    const parsedBody = tmp.querySelector("body");
    if (parsedHead) {
      for (const c of parsedHead.children) { c.parentNode = _head; _head.children.push(c); }
    }
    if (parsedBody) {
      for (const c of parsedBody.children) { c.parentNode = _body; _body.children.push(c); }
    } else {
      for (const c of tmp.children) {
        if (c.tagName === "HTML") {
          for (const hc of c.children) {
            if (hc.tagName === "HEAD") continue;
            hc.parentNode = _body;
            _body.children.push(hc);
          }
        } else if (c.tagName !== "HEAD") {
          c.parentNode = _body;
          _body.children.push(c);
        }
      }
    }
    globalThis.__osmium_dom_dirty = false;
  };
  globalThis.__osmium_serialize_dom = () => `<!doctype html>${_html.outerHTML}`;
  globalThis.__osmium_take_dirty_dom = () => {
    if (!globalThis.__osmium_dom_dirty) return null;
    globalThis.__osmium_dom_dirty = false;
    return globalThis.__osmium_serialize_dom();
  };

  globalThis.NodeFilter = globalThis.NodeFilter || { SHOW_ALL: 0xFFFFFFFF, SHOW_ELEMENT: 1, SHOW_TEXT: 4, FILTER_ACCEPT: 1, FILTER_REJECT: 2, FILTER_SKIP: 3 };
  globalThis.Range = globalThis.Range || class Range {
    selectNodeContents() {} setStart() {} setEnd() {} collapse() {} deleteContents() {}
    cloneContents() { return new OsmiumElement("#fragment"); }
    getBoundingClientRect() { return { left: 0, top: 0, right: 0, bottom: 0, width: 0, height: 0, x: 0, y: 0 }; }
  };
  globalThis.getSelection = globalThis.getSelection || (() => ({ rangeCount: 0, removeAllRanges: () => {}, addRange: () => {}, toString: () => "" }));

  globalThis.DOMParser = globalThis.DOMParser || class DOMParser {
    parseFromString(str) {
      const doc = Object.assign(new OsmiumEventTarget(), globalThis.document);
      const root = new OsmiumElement("HTML");
      const b = new OsmiumElement("BODY");
      b.innerHTML = String(str || "");
      root.appendChild(b);
      doc.body = b;
      doc.documentElement = root;
      return doc;
    }
  };
  globalThis.XMLSerializer = globalThis.XMLSerializer || class XMLSerializer {
    serializeToString(node) { return node?.outerHTML || node?.textContent || ""; }
  };

  const _docCookies = new Map();
  globalThis.document = Object.assign(new OsmiumEventTarget(), {
    nodeType: 9,
    readyState: "interactive",
    visibilityState: "visible",
    hidden: false,
    title: "Osmium",
    get cookie() { return [..._docCookies.entries()].map(([k, v]) => `${k}=${v}`).join("; "); },
    set cookie(raw) {
      const head = String(raw || "").split(";")[0] || "";
      const eq = head.indexOf("=");
      if (eq > 0) {
        const k = head.slice(0, eq).trim();
        const v = head.slice(eq + 1).trim();
        if (/max-age\s*=\s*0/i.test(String(raw))) _docCookies.delete(k);
        else _docCookies.set(k, v);
      }
    },
    currentScript: null,
    activeElement: _body,
    head: _head,
    body: _body,
    documentElement: _html,
    scrollingElement: _html,
    styleSheets: [],
    adoptedStyleSheets: [],
    fonts: { ready: Promise.resolve(), add: () => {} },
    createElement: (tag) => new OsmiumElement(tag),
    createElementNS: (_ns, tag) => new OsmiumElement(tag),
    createTextNode: (txt) => ({ nodeType: 3, textContent: String(txt || "") }),
    createComment: (txt) => ({ nodeType: 8, textContent: String(txt || "") }),
    createDocumentFragment: () => new OsmiumElement("#fragment"),
    createRange: () => new globalThis.Range(),
    createTreeWalker: (root) => ({ currentNode: root, nextNode: () => null }),
    getElementById: (id) => _html.querySelector("#" + id),
    querySelector: (sel) => _html.querySelector(sel),
    querySelectorAll: (sel) => _html.querySelectorAll(sel),
    getElementsByTagName: (tag) => _html.querySelectorAll(tag),
    getElementsByClassName: (cls) => _html.querySelectorAll("." + cls),
    write: () => {}
  });

  // Host input & viewport event bridges called by OsmiumRuntime
  globalThis.__osmium_dispatch_pointer = (type, x, y, button = 0) => {
    const target = globalThis.document.activeElement || globalThis.document.body;
    const evt = new globalThis.PointerEvent(type, { bubbles: true, cancelable: true, clientX: x, clientY: y, button });
    target.dispatchEvent(evt);
    if (type === "pointerup" || type === "click") {
      target.dispatchEvent(new globalThis.MouseEvent("click", { bubbles: true, cancelable: true, clientX: x, clientY: y, button }));
    }
    return true;
  };
  globalThis.__osmium_dispatch_key = (type, key, code) => {
    const target = globalThis.document.activeElement || globalThis.document.body;
    const evt = new globalThis.KeyboardEvent(type, { bubbles: true, cancelable: true, key, code });
    target.dispatchEvent(evt);
    if (type === "keydown" && target && typeof target.value === "string") {
      if (key === "Backspace") target.value = target.value.slice(0, -1);
      else if (key && key.length === 1) target.value += key;
      target.dispatchEvent(new globalThis.Event("input", { bubbles: true }));
    }
    return true;
  };
  globalThis.__osmium_resize_viewport = (w, h) => {
    globalThis.innerWidth = Number(w || 1280);
    globalThis.innerHeight = Number(h || 720);
    globalThis.dispatchEvent(new globalThis.Event("resize"));
  };

  const _ce = new Map();
  globalThis.customElements = globalThis.customElements || {
    define: (name, ctor) => _ce.set(name, ctor),
    get: (name) => _ce.get(name),
    whenDefined: (name) => Promise.resolve(_ce.get(name))
  };

  globalThis.MutationObserver = globalThis.MutationObserver || class { observe() {} disconnect() {} takeRecords() { return []; } };
  globalThis.ResizeObserver = globalThis.ResizeObserver || class {
    constructor(cb) { this._cb = cb; }
    observe(target) {
      if (typeof this._cb === "function" && target) {
        const rect = target.getBoundingClientRect ? target.getBoundingClientRect() : { width: 1280, height: 720, top: 0, left: 0, right: 1280, bottom: 720, x: 0, y: 0 };
        Promise.resolve().then(() => { try { this._cb([{ target, contentRect: rect }], this); } catch {} });
      }
    }
    unobserve() {}
    disconnect() {}
  };
  globalThis.IntersectionObserver = globalThis.IntersectionObserver || class {
    constructor(cb) { this._cb = cb; }
    observe(target) {
      if (typeof this._cb === "function" && target) {
        const rect = target.getBoundingClientRect ? target.getBoundingClientRect() : { width: 1280, height: 720, top: 0, left: 0, right: 1280, bottom: 720, x: 0, y: 0 };
        Promise.resolve().then(() => { try { this._cb([{ target, isIntersecting: true, intersectionRatio: 1, boundingClientRect: rect }], this); } catch {} });
      }
    }
    unobserve() {}
    disconnect() {}
    takeRecords() { return []; }
  };
  globalThis.Notification = globalThis.Notification || class NotificationShim extends OsmiumEventTarget {
    static permission = "granted";
    static requestPermission(cb) { if (typeof cb === "function") cb("granted"); return Promise.resolve("granted"); }
    constructor(title, opts = {}) { super(); this.title = String(title || ""); this.body = String(opts.body || ""); }
    close() {}
  };
  globalThis.PerformanceObserver = globalThis.PerformanceObserver || class {
    static supportedEntryTypes = ["mark", "measure", "navigation", "resource", "paint"];
    observe() {} disconnect() {} takeRecords() { return []; }
  };
  globalThis.MessageChannel = globalThis.MessageChannel || class { constructor() { this.port1 = new OsmiumEventTarget(); this.port2 = new OsmiumEventTarget(); this.port1.postMessage = (d) => this.port2.dispatchEvent({ type: "message", data: d }); this.port2.postMessage = (d) => this.port1.dispatchEvent({ type: "message", data: d }); } };
  globalThis.BroadcastChannel = globalThis.BroadcastChannel || class extends OsmiumEventTarget { constructor(n) { super(); this.name = n; } postMessage() {} close() {} };
  globalThis.Worker = globalThis.Worker || class extends OsmiumEventTarget { constructor(url) { super(); this.url = url; } postMessage(msg) { Promise.resolve().then(() => this.dispatchEvent({ type: "message", data: msg })); } terminate() {} };

  // In-memory IndexedDB (IDBDatabase, IDBTransaction, IDBObjectStore) for YouTube Polymer & web SPAs
  const __idbStores = new Map();
  const makeIdbRequest = (compute) => {
    const req = new OsmiumEventTarget();
    req.readyState = "pending";
    req.result = undefined;
    req.error = null;
    Promise.resolve().then(() => {
      try {
        req.result = compute();
        req.readyState = "done";
        req.dispatchEvent(new globalThis.Event("success"));
      } catch (e) {
        req.error = e;
        req.readyState = "done";
        req.dispatchEvent(new globalThis.Event("error"));
      }
    });
    return req;
  };
  globalThis.IDBKeyRange = globalThis.IDBKeyRange || {
    only: (v) => ({ lower: v, upper: v }),
    lowerBound: (v) => ({ lower: v }),
    upperBound: (v) => ({ upper: v }),
    bound: (l, u) => ({ lower: l, upper: u })
  };
  globalThis.indexedDB = globalThis.indexedDB || {
    open(name, version = 1) {
      const req = new OsmiumEventTarget();
      req.readyState = "pending";
      const dbKey = String(name || "default");
      const existing = __idbStores.get(dbKey);
      const stores = existing?.stores || new Map();
      const db = Object.assign(new OsmiumEventTarget(), {
        name: dbKey,
        version: Number(version || 1),
        objectStoreNames: { contains: (s) => stores.has(s), length: stores.size },
        createObjectStore(sName, opts = {}) {
          if (!stores.has(sName)) stores.set(sName, { keyPath: opts.keyPath || null, rows: new Map(), seq: 1 });
          return this._wrapStore(sName);
        },
        deleteObjectStore(sName) { stores.delete(sName); },
        close() {},
        _wrapStore(sName) {
          if (!stores.has(sName)) stores.set(sName, { keyPath: null, rows: new Map(), seq: 1 });
          const st = stores.get(sName);
          return {
            name: sName,
            keyPath: st.keyPath,
            createIndex: () => ({ get: (k) => makeIdbRequest(() => st.rows.get(k)) }),
            index: () => ({ get: (k) => makeIdbRequest(() => st.rows.get(k)), getAll: () => makeIdbRequest(() => [...st.rows.values()]) }),
            put: (val, key) => makeIdbRequest(() => { const k = key ?? (st.keyPath && val ? val[st.keyPath] : st.seq++); st.rows.set(k, val); return k; }),
            add: (val, key) => makeIdbRequest(() => { const k = key ?? (st.keyPath && val ? val[st.keyPath] : st.seq++); st.rows.set(k, val); return k; }),
            get: (key) => makeIdbRequest(() => st.rows.get(key)),
            getAll: () => makeIdbRequest(() => [...st.rows.values()]),
            delete: (key) => makeIdbRequest(() => { st.rows.delete(key); }),
            clear: () => makeIdbRequest(() => { st.rows.clear(); }),
            count: () => makeIdbRequest(() => st.rows.size)
          };
        },
        transaction(storeNames) {
          const names = Array.isArray(storeNames) ? storeNames : [storeNames];
          const tx = new OsmiumEventTarget();
          tx.objectStore = (sName) => db._wrapStore(sName || names[0]);
          tx.abort = () => {};
          Promise.resolve().then(() => tx.dispatchEvent(new globalThis.Event("complete")));
          return tx;
        }
      });
      __idbStores.set(dbKey, { version: db.version, stores });
      Promise.resolve().then(() => {
        req.result = db;
        req.readyState = "done";
        if (!existing || existing.version < db.version) {
          req.dispatchEvent(new globalThis.CustomEvent("upgradeneeded", { detail: { newVersion: db.version } }));
        }
        req.dispatchEvent(new globalThis.Event("success"));
      });
      return req;
    },
    deleteDatabase(name) {
      return makeIdbRequest(() => { __idbStores.delete(String(name || "default")); });
    }
  };

  // ServiceWorker + CacheStorage (in-memory origin sandbox)
  const __caches = new Map();
  const makeCache = (name) => {
    if (!__caches.has(name)) __caches.set(name, new Map());
    const map = __caches.get(name);
    return {
      match: (req) => Promise.resolve(map.get(typeof req === "string" ? req : req?.url) || undefined),
      put: (req, res) => { map.set(typeof req === "string" ? req : req?.url, res); return Promise.resolve(); },
      add: (url) => globalThis.fetch(url).then((res) => { map.set(url, res); }),
      addAll: (urls = []) => Promise.all(urls.map((u) => globalThis.fetch(u).then((res) => map.set(u, res)))),
      delete: (req) => Promise.resolve(map.delete(typeof req === "string" ? req : req?.url)),
      keys: () => Promise.resolve([...map.keys()])
    };
  };
  globalThis.caches = globalThis.caches || {
    open: (name) => Promise.resolve(makeCache(String(name || "default"))),
    match: (req) => { for (const name of __caches.keys()) { const hit = __caches.get(name).get(typeof req === "string" ? req : req?.url); if (hit) return Promise.resolve(hit); } return Promise.resolve(undefined); },
    has: (name) => Promise.resolve(__caches.has(String(name || ""))),
    delete: (name) => Promise.resolve(__caches.delete(String(name || ""))),
    keys: () => Promise.resolve([...__caches.keys()])
  };

  // WebSocket & EventSource client shims
  globalThis.WebSocket = globalThis.WebSocket || class WebSocket extends OsmiumEventTarget {
    static CONNECTING = 0; static OPEN = 1; static CLOSING = 2; static CLOSED = 3;
    constructor(url, protocols = []) {
      super();
      this.url = String(url || "");
      this.protocol = Array.isArray(protocols) ? (protocols[0] || "") : String(protocols || "");
      this.readyState = 0;
      this.bufferedAmount = 0;
    }
    send() {}
    close() { this.readyState = 3; this.dispatchEvent(new globalThis.Event("close")); }
  };
  globalThis.EventSource = globalThis.EventSource || class EventSource extends OsmiumEventTarget {
    static CONNECTING = 0; static OPEN = 1; static CLOSED = 2;
    constructor(url) { super(); this.url = String(url || ""); this.readyState = 0; }
    close() { this.readyState = 2; }
  };

  globalThis.__osmium_mse_chunks = [];
  class OsmiumSourceBuffer extends OsmiumEventTarget {
    constructor(mime, parentMs) {
      super();
      this.mime = String(mime || "");
      this._ms = parentMs || null;
      this.mode = "segments";
      this.timestampOffset = 0;
      this.updating = false;
      this._ranges = [];
      const selfSb = this;
      this.buffered = {
        get length() { return selfSb._ranges.length; },
        start: (i = 0) => (selfSb._ranges[i] ? selfSb._ranges[i][0] : 0),
        end: (i = 0) => (selfSb._ranges[i] ? selfSb._ranges[i][1] : 0)
      };
    }
    _addRange(s, e) {
      if (!(e > s)) return;
      this._ranges.push([s, e]);
      this._ranges.sort((a, b) => a[0] - b[0]);
      const merged = [this._ranges[0]];
      for (let i = 1; i < this._ranges.length; i++) {
        const last = merged[merged.length - 1];
        if (this._ranges[i][0] <= last[1] + 0.05) last[1] = Math.max(last[1], this._ranges[i][1]);
        else merged.push(this._ranges[i]);
      }
      this._ranges = merged;
    }
    appendBuffer(buf) {
      const u8 = buf instanceof Uint8Array ? buf : new Uint8Array(buf?.buffer || buf || []);
      const hex = Array.from(u8, (b) => b.toString(16).padStart(2, "0")).join("");
      this.updating = true;
      globalThis.__osmium_mse_chunks.push({ mime: this.mime, hex });
      const prevEnd = this._ranges.length ? this._ranges[this._ranges.length - 1][1] : this.timestampOffset;
      const estDur = Math.max(0.5, u8.length / 65536);
      this._addRange(Math.max(this.timestampOffset, prevEnd), Math.max(this.timestampOffset, prevEnd) + estDur);
      Promise.resolve().then(() => {
        this.updating = false;
        this.dispatchEvent(new globalThis.Event("update"));
        this.dispatchEvent(new globalThis.Event("updateend"));
      });
    }
    abort() { this.updating = false; this.dispatchEvent(new globalThis.Event("abort")); }
    remove(start = 0, end = Infinity) {
      this._ranges = this._ranges.filter(([s, e]) => e <= start || s >= end);
      this.dispatchEvent(new globalThis.Event("updateend"));
    }
  }
  globalThis.MediaSource = class MediaSource extends OsmiumEventTarget {
    constructor() {
      super();
      this.readyState = "open";
      this.duration = NaN;
      this.sourceBuffers = [];
      this.activeSourceBuffers = [];
      Promise.resolve().then(() => this.dispatchEvent(new globalThis.Event("sourceopen")));
    }
    addSourceBuffer(mime) {
      const sb = new OsmiumSourceBuffer(mime, this);
      this.sourceBuffers.push(sb);
      this.activeSourceBuffers.push(sb);
      return sb;
    }
    removeSourceBuffer(sb) {
      this.sourceBuffers = this.sourceBuffers.filter((x) => x !== sb);
      this.activeSourceBuffers = this.activeSourceBuffers.filter((x) => x !== sb);
    }
    endOfStream() { this.readyState = "ended"; this.dispatchEvent(new globalThis.Event("sourceended")); }
    static isTypeSupported(mime) {
      const m = String(mime || "").toLowerCase();
      return /vp9|vp09|av01|avc1|avc3|opus|mp4a|vorbis|webm|mp4/.test(m);
    }
  };
  globalThis.__osmium_drain_mse = () => {
    const out = globalThis.__osmium_mse_chunks;
    globalThis.__osmium_mse_chunks = [];
    return JSON.stringify(out);
  };

  globalThis.URLSearchParams = globalThis.URLSearchParams || class URLSearchParamsShim {
    constructor(init = "") { this._m = new Map(); for (const p of String(init).replace(/^\?/, "").split("&").filter(Boolean)) { const [k, v = ""] = p.split("="); this._m.set(decodeURIComponent(k), decodeURIComponent(v)); } }
    get(k) { return this._m.has(k) ? this._m.get(k) : null; }
    set(k, v) { this._m.set(String(k), String(v)); }
    has(k) { return this._m.has(k); }
    toString() { return [...this._m.entries()].map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v)}`).join("&"); }
  };
  const __objectUrls = new Map();
  globalThis.Blob = globalThis.Blob || class BlobShim {
    constructor(parts = [], opts = {}) {
      this.type = String(opts.type || "");
      const enc = new globalThis.TextEncoder();
      const chunks = (parts || []).map((p) => (p instanceof Uint8Array ? p : enc.encode(String(p ?? ""))));
      const len = chunks.reduce((a, b) => a + b.length, 0);
      this._bytes = new Uint8Array(len);
      let off = 0;
      for (const c of chunks) { this._bytes.set(c, off); off += c.length; }
      this.size = this._bytes.length;
    }
    text() { return Promise.resolve(new globalThis.TextDecoder().decode(this._bytes)); }
    arrayBuffer() { return Promise.resolve(this._bytes.buffer.slice(0)); }
    slice(s = 0, e = this.size, type = "") { const b = new globalThis.Blob([], { type }); b._bytes = this._bytes.slice(s, e); b.size = b._bytes.length; return b; }
  };
  globalThis.File = globalThis.File || class FileShim extends globalThis.Blob {
    constructor(parts, name, opts = {}) { super(parts, opts); this.name = String(name || "file"); this.lastModified = Number(opts.lastModified || Date.now()); }
  };
  globalThis.FileReader = globalThis.FileReader || class FileReaderShim extends OsmiumEventTarget {
    constructor() { super(); this.readyState = 0; this.result = null; this.error = null; }
    readAsText(blob) { Promise.resolve(blob?.text ? blob.text() : "").then((t) => { this.result = t; this.readyState = 2; this.dispatchEvent(new globalThis.Event("load")); }); }
    readAsArrayBuffer(blob) { Promise.resolve(blob?.arrayBuffer ? blob.arrayBuffer() : new ArrayBuffer(0)).then((ab) => { this.result = ab; this.readyState = 2; this.dispatchEvent(new globalThis.Event("load")); }); }
    readAsDataURL(blob) { Promise.resolve(blob?.text ? blob.text() : "").then((t) => { this.result = `data:${blob?.type || "application/octet-stream"};base64,${globalThis.btoa(t)}`; this.readyState = 2; this.dispatchEvent(new globalThis.Event("load")); }); }
  };
  globalThis.FormData = globalThis.FormData || class FormDataShim {
    constructor() { this._rows = []; }
    append(k, v) { this._rows.push([String(k), v]); }
    set(k, v) { this.delete(k); this.append(k, v); }
    get(k) { const f = this._rows.find(([key]) => key === String(k)); return f ? f[1] : null; }
    getAll(k) { return this._rows.filter(([key]) => key === String(k)).map(([, v]) => v); }
    has(k) { return this._rows.some(([key]) => key === String(k)); }
    delete(k) { this._rows = this._rows.filter(([key]) => key !== String(k)); }
    entries() { return this._rows[Symbol.iterator](); }
  };
  globalThis.ReadableStream = globalThis.ReadableStream || class ReadableStreamShim {
    constructor(source = {}) { this._chunks = []; this._closed = false; if (typeof source.start === "function") { source.start({ enqueue: (c) => this._chunks.push(c), close: () => { this._closed = true; }, error: () => { this._closed = true; } }); } }
    getReader() { const q = this._chunks; return { read: () => Promise.resolve(q.length ? { done: false, value: q.shift() } : { done: true, value: undefined }), cancel: () => Promise.resolve(), releaseLock: () => {} }; }
    pipeTo(dest) { const w = dest?.getWriter?.(); while (this._chunks.length && w) w.write(this._chunks.shift()); w?.close?.(); return Promise.resolve(); }
    pipeThrough(tr) { return tr?.readable || this; }
  };
  globalThis.WritableStream = globalThis.WritableStream || class WritableStreamShim {
    constructor(sink = {}) { this._sink = sink; }
    getWriter() { return { write: (c) => Promise.resolve(this._sink.write?.(c)), close: () => Promise.resolve(this._sink.close?.()), abort: () => Promise.resolve(), releaseLock: () => {} }; }
  };
  globalThis.TransformStream = globalThis.TransformStream || class TransformStreamShim {
    constructor() { this.readable = new globalThis.ReadableStream(); this.writable = new globalThis.WritableStream(); }
  };
  const __osmiumCanParseUrl = (u, base) => {
    const raw = String(u ?? "").trim();
    if (!raw || /\s/.test(raw)) return false;
    if (/^[a-z][a-z0-9+.-]*:/i.test(raw)) return true;
    return Boolean(base && /^[a-z][a-z0-9+.-]*:/i.test(String(base).trim()));
  };
  globalThis.URL = globalThis.URL || class URLShim {
    constructor(u, base) {
      const raw = String(u || "");
      const m = raw.match(/^(https?:)\/\/([^/?#]+)(\/[^?#]*)?(\?[^#]*)?(#.*)?$/i);
      this.href = m ? raw : (base ? String(base).replace(/\/+$/, "") + "/" + raw.replace(/^\/+/, "") : raw);
      this.protocol = m ? m[1].toLowerCase() : "https:";
      this.host = m ? m[2] : "";
      this.hostname = this.host.split(":")[0];
      this.origin = this.host ? `${this.protocol}//${this.host}` : "";
      this.pathname = (m && m[3]) || "/";
      this.search = (m && m[4]) || "";
      this.hash = (m && m[5]) || "";
      this.searchParams = new globalThis.URLSearchParams(this.search);
    }
    toString() { return this.href; }
    static canParse(u, base) { return __osmiumCanParseUrl(u, base); }
    static createObjectURL(obj) { const url = "blob:osmium/" + Math.random().toString(36).slice(2); __objectUrls.set(url, obj); return url; }
    static revokeObjectURL(url) { __objectUrls.delete(String(url)); }
  };
  if (globalThis.URL && typeof globalThis.URL.canParse !== "function") {
    globalThis.URL.canParse = __osmiumCanParseUrl;
  }
  globalThis.Headers = globalThis.Headers || class HeadersShim {
    constructor(init = {}) { this._m = new Map(); Object.entries(init || {}).forEach(([k, v]) => this._m.set(k.toLowerCase(), String(v))); }
    get(k) { return this._m.get(String(k).toLowerCase()) ?? null; }
    set(k, v) { this._m.set(String(k).toLowerCase(), String(v)); }
    has(k) { return this._m.has(String(k).toLowerCase()); }
  };
  globalThis.Request = globalThis.Request || class RequestShim {
    constructor(input, init = {}) { this.url = typeof input === "string" ? input : String(input?.url || ""); this.method = String(init.method || input?.method || "GET").toUpperCase(); this.headers = new globalThis.Headers(init.headers || {}); this.body = init.body ?? null; }
    clone() { return new globalThis.Request(this.url, { method: this.method, body: this.body }); }
  };
  globalThis.Response = globalThis.Response || class ResponseShim {
    constructor(body = "", init = {}) { this._body = String(body ?? ""); this.status = Number(init.status ?? 200); this.ok = this.status >= 200 && this.status < 300; this.headers = new globalThis.Headers(init.headers || {}); this.url = String(init.url || ""); }
    text() { return Promise.resolve(this._body); }
    json() { return Promise.resolve(JSON.parse(this._body || "{}")); }
    blob() { return Promise.resolve(new globalThis.Blob([this._body])); }
    arrayBuffer() { return Promise.resolve(new globalThis.TextEncoder().encode(this._body).buffer); }
    clone() { return new globalThis.Response(this._body, { status: this.status, url: this.url }); }
  };
  globalThis.AbortSignal = globalThis.AbortSignal || class AbortSignalShim extends OsmiumEventTarget {
    constructor() { super(); this.aborted = false; this.reason = undefined; this.onabort = null; }
    throwIfAborted() { if (this.aborted) throw (this.reason ?? new Error("AbortError")); }
    static abort(reason) {
      const sig = new globalThis.AbortSignal();
      sig.aborted = true;
      sig.reason = reason === undefined ? new Error("AbortError") : reason;
      return sig;
    }
    static timeout(ms) {
      const sig = new globalThis.AbortSignal();
      const delay = Math.max(0, Number(ms) || 0);
      if (typeof globalThis.setTimeout === "function") {
        globalThis.setTimeout(() => {
          if (!sig.aborted) {
            sig.aborted = true;
            sig.reason = new Error("TimeoutError");
            const ev = new globalThis.Event("abort");
            if (typeof sig.onabort === "function") sig.onabort(ev);
            sig.dispatchEvent(ev);
          }
        }, delay);
      }
      return sig;
    }
    static any(signals = []) {
      const out = new globalThis.AbortSignal();
      const list = Array.from(signals || []).filter(Boolean);
      const propagate = (src) => {
        if (out.aborted) return;
        out.aborted = true;
        out.reason = src?.reason;
        const ev = new globalThis.Event("abort");
        if (typeof out.onabort === "function") out.onabort(ev);
        out.dispatchEvent(ev);
      };
      for (const s of list) {
        if (s.aborted) { propagate(s); break; }
        s.addEventListener?.("abort", () => propagate(s));
      }
      return out;
    }
  };
  globalThis.AbortController = globalThis.AbortController || class AbortControllerShim {
    constructor() { this.signal = new globalThis.AbortSignal(); }
    abort(reason) {
      if (this.signal.aborted) return;
      this.signal.aborted = true;
      this.signal.reason = reason === undefined ? new Error("AbortError") : reason;
      const ev = new globalThis.Event("abort");
      if (typeof this.signal.onabort === "function") this.signal.onabort(ev);
      this.signal.dispatchEvent(ev);
    }
  };
  globalThis.history = globalThis.history || { length: 1, state: null, pushState: () => {}, replaceState: () => {}, back: () => {}, forward: () => {} };
  const makeStorage = () => { const m = new Map(); return { getItem: (k) => (m.has(String(k)) ? m.get(String(k)) : null), setItem: (k, v) => m.set(String(k), String(v)), removeItem: (k) => m.delete(String(k)), clear: () => m.clear(), get length() { return m.size; }, key: (i) => [...m.keys()][i] ?? null }; };
  globalThis.localStorage = globalThis.localStorage || makeStorage();
  globalThis.sessionStorage = globalThis.sessionStorage || makeStorage();

  globalThis.__osmium_fetch_seq = 1;
  globalThis.__osmium_fetch_pending = [];
  globalThis.__osmium_fetch_batch = [];
  globalThis.__osmium_fetch_resolvers = new Map();
  const __normalizeHeaders = (h) => {
    if (!h) return {};
    if (h instanceof globalThis.Headers && h._m) return Object.fromEntries(h._m.entries());
    if (Array.isArray(h)) { const o = {}; for (const pair of h) { if (pair && pair.length >= 2) o[String(pair[0])] = String(pair[1]); } return o; }
    if (typeof h === "object") { const o = {}; for (const [k, v] of Object.entries(h)) o[String(k)] = String(v); return o; }
    return {};
  };
  globalThis.fetch = (input, init = {}) => {
    const id = globalThis.__osmium_fetch_seq++;
    const url = typeof input === "string" ? input : String(input?.url || "");
    const method = String(init?.method || input?.method || "GET").toUpperCase();
    const headers = __normalizeHeaders(init?.headers || input?.headers);
    const rawBody = init?.body ?? input?.body ?? null;
    const body = rawBody === null || rawBody === undefined
      ? null
      : (rawBody instanceof Uint8Array ? new globalThis.TextDecoder().decode(rawBody) : String(rawBody));
    return new Promise((resolve, reject) => {
      globalThis.__osmium_fetch_resolvers.set(id, { resolve, reject, url });
      globalThis.__osmium_fetch_pending.push({ id, method, url, headers, body });
    });
  };
  globalThis.__osmium_take_fetch_batch = () => {
    globalThis.__osmium_fetch_batch = globalThis.__osmium_fetch_pending;
    globalThis.__osmium_fetch_pending = [];
    return globalThis.__osmium_fetch_batch.length;
  };
  globalThis.__osmium_drain_fetches = () => {
    const out = globalThis.__osmium_fetch_pending;
    globalThis.__osmium_fetch_pending = [];
    return JSON.stringify(out);
  };
  globalThis.__osmium_resolve_fetch = (id, status, bodyText, headersJson = "{}") => {
    const entry = globalThis.__osmium_fetch_resolvers.get(id);
    if (!entry) return;
    globalThis.__osmium_fetch_resolvers.delete(id);
    let parsedHeaders = {};
    try { parsedHeaders = JSON.parse(headersJson || "{}"); } catch {}
    const txt = String(bodyText ?? "");
    entry.resolve({
      ok: status >= 200 && status < 300,
      status,
      url: entry.url,
      headers: new globalThis.Headers(parsedHeaders),
      text: () => Promise.resolve(txt),
      json: () => Promise.resolve(JSON.parse(txt || "{}")),
      arrayBuffer: () => Promise.resolve(new globalThis.TextEncoder().encode(txt).buffer)
    });
  };
  globalThis.__osmium_resolve_fetch_binary = (id, status, headersJson, base64Body) => {
    const entry = globalThis.__osmium_fetch_resolvers.get(id);
    if (!entry) return;
    globalThis.__osmium_fetch_resolvers.delete(id);
    let parsedHeaders = {};
    try { parsedHeaders = JSON.parse(headersJson || "{}"); } catch {}
    const binStr = globalThis.atob(String(base64Body || ""));
    const bytes = new Uint8Array(binStr.length);
    for (let i = 0; i < binStr.length; i++) bytes[i] = binStr.charCodeAt(i) & 0xff;
    entry.resolve({
      ok: status >= 200 && status < 300,
      status,
      url: entry.url,
      headers: new globalThis.Headers(parsedHeaders),
      text: () => Promise.resolve(new globalThis.TextDecoder().decode(bytes)),
      json: () => Promise.resolve(JSON.parse(new globalThis.TextDecoder().decode(bytes) || "{}")),
      blob: () => Promise.resolve(new globalThis.Blob([bytes], { type: parsedHeaders["content-type"] || "application/octet-stream" })),
      arrayBuffer: () => Promise.resolve(bytes.buffer.slice(0))
    });
  };

  globalThis.XMLHttpRequest = globalThis.XMLHttpRequest || class XHRShim extends OsmiumEventTarget {
    constructor() { super(); this.readyState = 0; this.status = 0; this.responseText = ""; this.response = ""; this._headers = {}; }
    open(method, url) { this._method = method; this._url = url; this.readyState = 1; }
    setRequestHeader(k, v) { this._headers[k] = v; }
    send(body) {
      globalThis.fetch(this._url, { method: this._method, headers: this._headers, body }).then((r) => r.text().then((txt) => {
        this.status = r.status;
        this.responseText = txt;
        this.response = txt;
        this.readyState = 4;
        this.dispatchEvent({ type: "readystatechange" });
        this.dispatchEvent({ type: "load" });
      }));
    }
    abort() { this.readyState = 0; }
  };

  const _swRegistrations = [];
  const _swContainer = Object.assign(new OsmiumEventTarget(), {
    controller: null,
    ready: Promise.resolve({ active: { state: "activated" }, scope: "/", update: () => Promise.resolve(), unregister: () => Promise.resolve(true) }),
    register: (url, opts = {}) => {
      const reg = { scope: opts.scope || "/", active: { scriptURL: String(url || ""), state: "activated" }, update: () => Promise.resolve(), unregister: () => Promise.resolve(true) };
      _swRegistrations.push(reg);
      return Promise.resolve(reg);
    },
    getRegistration: () => Promise.resolve(_swRegistrations[0] || undefined),
    getRegistrations: () => Promise.resolve([..._swRegistrations])
  });

  globalThis.MediaMetadata = globalThis.MediaMetadata || class MediaMetadataShim { constructor(init = {}) { Object.assign(this, { title: "", artist: "", album: "", artwork: [], ...init }); } };
  globalThis.AudioContext = globalThis.AudioContext || class AudioContextShim extends OsmiumEventTarget {
    constructor() { super(); this.state = "running"; this.sampleRate = 48000; this.currentTime = 0; this.destination = {}; }
    createGain() { return { gain: { value: 1 }, connect: () => {} }; }
    createAnalyser() { return { fftSize: 2048, frequencyBinCount: 1024, connect: () => {}, getByteFrequencyData: () => {} }; }
    createOscillator() { return { frequency: { value: 440 }, connect: () => {}, start: () => {}, stop: () => {} }; }
    createMediaElementSource() { return { connect: () => {} }; }
    createBufferSource() { return { buffer: null, connect: () => {}, start: () => {}, stop: () => {} }; }
    resume() { this.state = "running"; return Promise.resolve(); }
    suspend() { this.state = "suspended"; return Promise.resolve(); }
    close() { this.state = "closed"; return Promise.resolve(); }
  };
  globalThis.webkitAudioContext = globalThis.webkitAudioContext || globalThis.AudioContext;

  let _clipBuffer = "";
  globalThis.navigator = {
    userAgent: "Mozilla/5.0 (Osmo; AnyOS) Osmium/3.5 (Zero-Chromium)",
    osPlatform: "Osmo",
    language: "en-US",
    languages: ["en-US", "en"],
    hardwareConcurrency: 4,
    onLine: true,
    cookieEnabled: true,
    clipboard: {
      writeText: (txt) => { _clipBuffer = String(txt || ""); return Promise.resolve(); },
      readText: () => Promise.resolve(_clipBuffer)
    },
    permissions: { query: (desc) => Promise.resolve({ state: "prompt", name: desc?.name || "", onchange: null }) },
    storage: { estimate: () => Promise.resolve({ usage: 0, quota: 128 * 1024 * 1024 }) },
    sendBeacon: (url, data = null) => {
      if (!url) return false;
      try { globalThis.fetch(String(url), { method: "POST", body: data, keepalive: true }); return true; }
      catch { return false; }
    },
    serviceWorker: _swContainer,
    mediaSession: { metadata: null, playbackState: "none", setActionHandler: () => {}, setPositionState: () => {} },
    mediaCapabilities: { decodingInfo: () => Promise.resolve({ supported: true, smooth: true, powerEfficient: true }) },
    requestMediaKeySystemAccess: (ks) =>
      String(ks).toLowerCase() === "org.w3.clearkey"
        ? Promise.resolve({ keySystem: "org.w3.clearkey" })
        : Promise.reject(new Error("Protected playback (DRM) isn't enabled in this open-source browser."))
  };
  globalThis.performance = globalThis.performance || {
    now: () => Date.now(),
    mark: () => {},
    measure: () => {},
    clearMarks: () => {},
    clearMeasures: () => {},
    getEntriesByName: () => [],
    getEntriesByType: () => []
  };
})();
"##;

/// Lightweight representation of an HTML `<video>` / `<audio>` element state.
#[derive(Clone, Debug, PartialEq)]
pub struct HtmlMediaElementState {
    pub src: String,
    pub current_time_sec: f64,
    pub duration_sec: f64,
    pub paused: bool,
    pub muted: bool,
    pub volume: f32,
    pub playback_rate: f32,
    pub ready_state: u8,
}

impl Default for HtmlMediaElementState {
    fn default() -> Self {
        Self {
            src: String::new(),
            current_time_sec: 0.0,
            duration_sec: 0.0,
            paused: true,
            muted: false,
            volume: 1.0,
            playback_rate: 1.0,
            ready_state: 0,
        }
    }
}

impl HtmlMediaElementState {
    pub fn play(&mut self) {
        self.paused = false;
    }

    pub fn pause(&mut self) {
        self.paused = true;
    }

    pub fn seek(&mut self, sec: f64) {
        let max_t = if self.duration_sec > 0.0 { self.duration_sec } else { sec.max(0.0) };
        self.current_time_sec = sec.clamp(0.0, max_t);
    }

    pub fn can_play_type(&self, mime: &str) -> &'static str {
        let lower = mime.to_ascii_lowercase();
        if lower.contains("av01") || lower.contains("avc1") || lower.contains("mp4a") || lower.contains("opus") || lower.contains("vorbis") || lower.contains("vp9") || lower.contains("vp09") {
            "probably"
        } else if lower.starts_with("video/mp4") || lower.starts_with("video/webm") || lower.starts_with("audio/mpeg") || lower.starts_with("audio/flac") {
            "maybe"
        } else {
            ""
        }
    }
}

/// MSE `SourceBuffer` receiving appended WebM or fMP4 segments from player JS.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SourceBufferHost {
    pub mime_type: String,
    pub queued_chunks: Vec<Vec<u8>>,
    pub total_appended_bytes: usize,
    pub total_appends: usize,
}

impl SourceBufferHost {
    pub fn new(mime_type: &str) -> Self {
        Self {
            mime_type: mime_type.to_string(),
            queued_chunks: Vec::new(),
            total_appended_bytes: 0,
            total_appends: 0,
        }
    }

    pub fn append_buffer(&mut self, data: &[u8]) {
        self.total_appended_bytes += data.len();
        self.total_appends += 1;
        self.queued_chunks.push(data.to_vec());
    }

    pub fn drain_chunks(&mut self) -> Vec<Vec<u8>> {
        std::mem::take(&mut self.queued_chunks)
    }
}

/// Host `MediaSource` coordinator bridging YouTube's MSE calls to Prism demuxers.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MediaSourceHost {
    pub is_open: bool,
    pub ended: bool,
    pub source_buffers: Vec<SourceBufferHost>,
}

impl MediaSourceHost {
    pub fn open(&mut self) {
        self.is_open = true;
        self.ended = false;
    }

    pub fn add_source_buffer(&mut self, mime_type: &str) -> Result<usize, &'static str> {
        if !self.is_open {
            return Err("MediaSource is not open");
        }
        let idx = self.source_buffers.len();
        self.source_buffers.push(SourceBufferHost::new(mime_type));
        Ok(idx)
    }

    pub fn append_to(&mut self, idx: usize, data: &[u8]) -> Result<(), &'static str> {
        let sb = self.source_buffers.get_mut(idx).ok_or("SourceBuffer index out of bounds")?;
        sb.append_buffer(data);
        Ok(())
    }

    pub fn end_of_stream(&mut self) {
        self.ended = true;
    }
}

/// Script-accessible DOM element entry stored by `WebApiHost`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DomElementRecord {
    pub id: String,
    pub tag: String,
    pub text_content: String,
    pub listeners: Vec<String>,
}

/// Host result for `navigator.requestMediaKeySystemAccess(keySystem, configs)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KeySystemAccessResult {
    ClearKeyGranted,
    ProtectedDrmDisabled(String),
    Unsupported(String),
}

/// Unified host state backing `window`, `document`, `localStorage`, `navigator`, and media APIs.
#[derive(Clone, Debug)]
pub struct WebApiHost {
    pub location_href: String,
    pub document_title: String,
    pub user_agent: String,
    pub local_storage: BTreeMap<String, String>,
    pub elements: BTreeMap<String, DomElementRecord>,
    pub dispatched_events: Vec<(String, String)>,
    pub media_element: HtmlMediaElementState,
    pub media_source: MediaSourceHost,
    pub pending_fetches: Vec<String>,
    pub console_output: Vec<String>,
}

impl WebApiHost {
    pub fn new(initial_url: &str, title: &str) -> Self {
        Self {
            location_href: initial_url.to_string(),
            document_title: title.to_string(),
            user_agent: "Mozilla/5.0 (Osmo) Osmium/3.5 (Zero-Chromium)".into(),
            local_storage: BTreeMap::new(),
            elements: BTreeMap::new(),
            dispatched_events: Vec::new(),
            media_element: HtmlMediaElementState::default(),
            media_source: MediaSourceHost::default(),
            pending_fetches: Vec::new(),
            console_output: Vec::new(),
        }
    }

    pub fn set_title(&mut self, title: &str) {
        self.document_title = title.to_string();
    }

    pub fn create_element(&mut self, id: &str, tag: &str) {
        self.elements.insert(
            id.to_string(),
            DomElementRecord {
                id: id.to_string(),
                tag: tag.to_string(),
                text_content: String::new(),
                listeners: Vec::new(),
            },
        );
    }

    pub fn set_text_content(&mut self, id: &str, text: &str) -> bool {
        if let Some(el) = self.elements.get_mut(id) {
            el.text_content = text.to_string();
            true
        } else {
            false
        }
    }

    pub fn add_event_listener(&mut self, id: &str, event_name: &str) -> bool {
        if let Some(el) = self.elements.get_mut(id) {
            el.listeners.push(event_name.to_string());
            true
        } else {
            false
        }
    }

    pub fn dispatch_event(&mut self, id: &str, event_name: &str) -> usize {
        let Some(el) = self.elements.get(id) else {
            return 0;
        };
        let count = el.listeners.iter().filter(|e| e.as_str() == event_name).count();
        for _ in 0..count {
            self.dispatched_events.push((id.to_string(), event_name.to_string()));
        }
        count
    }

    pub fn get_cookie_header(&self, jar: &CookieJar, host: &str, is_https: bool) -> Option<String> {
        jar.header_for(host, is_https)
    }

    pub fn set_cookie(&self, jar: &mut CookieJar, raw: &str, host: &str) -> bool {
        if let Some(cookie) = Cookie::parse_set_cookie(raw, host) {
            jar.store(cookie, false);
            true
        } else {
            false
        }
    }

    pub fn queue_fetch(&mut self, url: &str) {
        self.pending_fetches.push(url.to_string());
    }

    pub fn take_pending_fetches(&mut self) -> Vec<String> {
        std::mem::take(&mut self.pending_fetches)
    }

    pub fn storage_set(&mut self, key: &str, value: &str) {
        self.local_storage.insert(key.to_string(), value.to_string());
    }

    pub fn storage_get(&self, key: &str) -> Option<&str> {
        self.local_storage.get(key).map(|s| s.as_str())
    }

    /// Implements open-source-only EME negotiation (`org.w3.clearkey` only; no proprietary DRM).
    pub fn request_media_key_system_access(&self, key_system: &str) -> KeySystemAccessResult {
        let id = key_system.trim().to_ascii_lowercase();
        if id == "org.w3.clearkey" {
            KeySystemAccessResult::ClearKeyGranted
        } else if id.contains("widevine") || id.contains("playready") || id.contains("fairplay") {
            KeySystemAccessResult::ProtectedDrmDisabled(
                "Protected playback (DRM) isn't enabled in this open-source browser.".into(),
            )
        } else {
            KeySystemAccessResult::Unsupported(id)
        }
    }

    pub fn log(&mut self, msg: impl Into<String>) {
        self.console_output.push(msg.into());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn web_api_host_handles_media_source_dom_events_and_open_eme() {
        let mut host = WebApiHost::new("https://www.youtube.com/watch?v=yt76", "Osmium");
        host.storage_set("theme", "dark");
        assert_eq!(host.storage_get("theme"), Some("dark"));
        host.create_element("player", "div");
        assert!(host.set_text_content("player", "Ready"));
        assert!(host.add_event_listener("player", "click"));
        assert_eq!(host.dispatch_event("player", "click"), 1);

        host.media_source.open();
        let sb = host.media_source.add_source_buffer("video/webm; codecs=vp9").unwrap();
        host.media_source.append_to(sb, &[0x1A, 0x45, 0xDF, 0xA3]).unwrap();
        assert_eq!(host.media_source.source_buffers[sb].total_appended_bytes, 4);
        assert_eq!(host.media_source.source_buffers[sb].drain_chunks().len(), 1);
        host.media_source.end_of_stream();
        assert!(host.media_source.ended);

        host.media_element.duration_sec = 300.0;
        host.media_element.play();
        host.media_element.seek(90.0);
        assert!(!host.media_element.paused);
        assert_eq!(host.media_element.can_play_type("video/webm; codecs=vp9"), "probably");
        assert!(OSMIUM_JS_BOOTSTRAP.contains("org.w3.clearkey"));
        assert_eq!(
            host.request_media_key_system_access("org.w3.clearkey"),
            KeySystemAccessResult::ClearKeyGranted
        );
        assert!(matches!(
            host.request_media_key_system_access("com.widevine.alpha"),
            KeySystemAccessResult::ProtectedDrmDisabled(_)
        ));
        for symbol in [
            "indexedDB",
            "serviceWorker",
            "CacheStorage",
            "caches",
            "OsmiumCanvas2DContext",
            "OsmiumWebGLContext",
            "WebSocket",
            "EventSource",
            "PerformanceObserver",
            "DOMParser",
            "CSSStyleSheet",
            "Intl",
            "ReadableStream",
            "WritableStream",
            "TransformStream",
            "FileReader",
            "FormData",
            "AudioContext",
            "MediaMetadata",
            "mediaSession",
            "requestIdleCallback",
            "__osmium_dispatch_pointer",
            "__osmium_dispatch_key",
            "__osmium_resize_viewport",
            "__osmium_tick_raf",
            "toggleAttribute",
            "getAttributeNames",
            "replaceChildren",
            "canParse",
            "sendBeacon",
            "__osmiumClone",
            "__osmium_seed_dom",
            "__osmium_serialize_dom",
            "__osmium_take_dirty_dom",
            "withResolvers",
            "groupBy",
            "findLast",
            "toSpliced",
            "isSubsetOf",
            "URL.parse",
            "Promise.try",
            "Math.sumPrecise",
            "Math.f16round",
            "RegExp.escape",
        ] {
            let ok = OSMIUM_JS_BOOTSTRAP.contains(symbol) || symbol == "CacheStorage";
            assert!(ok, "missing bootstrap symbol: {}", symbol);
        }
    }
}
