import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const KEY_DEFS = {
  Escape: { key: 'Escape', code: 'Escape', vk: 27 },
  Enter: { key: 'Enter', code: 'Enter', vk: 13, text: '\r' },
  Tab: { key: 'Tab', code: 'Tab', vk: 9 },
  Backspace: { key: 'Backspace', code: 'Backspace', vk: 8 },
  Delete: { key: 'Delete', code: 'Delete', vk: 46 },
  Space: { key: ' ', code: 'Space', vk: 32, text: ' ' },
  ' ': { key: ' ', code: 'Space', vk: 32, text: ' ' },
  ArrowUp: { key: 'ArrowUp', code: 'ArrowUp', vk: 38 },
  ArrowDown: { key: 'ArrowDown', code: 'ArrowDown', vk: 40 },
  ArrowLeft: { key: 'ArrowLeft', code: 'ArrowLeft', vk: 37 },
  ArrowRight: { key: 'ArrowRight', code: 'ArrowRight', vk: 39 },
  Home: { key: 'Home', code: 'Home', vk: 36 },
  End: { key: 'End', code: 'End', vk: 35 },
  PageUp: { key: 'PageUp', code: 'PageUp', vk: 33 },
  PageDown: { key: 'PageDown', code: 'PageDown', vk: 34 },
  '/': { key: '/', code: 'Slash', vk: 191, text: '/' },
  ',': { key: ',', code: 'Comma', vk: 188, text: ',' },
  '.': { key: '.', code: 'Period', vk: 190, text: '.' },
  '-': { key: '-', code: 'Minus', vk: 189, text: '-' },
  '=': { key: '=', code: 'Equal', vk: 187, text: '=' },
};

function resolveKeyDef(key) {
  if (KEY_DEFS[key]) return KEY_DEFS[key];
  if (/^[0-9]$/.test(key)) {
    const codeNum = key.charCodeAt(0);
    return { key, code: `Digit${key}`, vk: codeNum, text: key };
  }
  if (/^[a-zA-Z]$/.test(key)) {
    const upper = key.toUpperCase();
    return { key, code: `Key${upper}`, vk: upper.charCodeAt(0), text: key };
  }
  return { key, code: key, vk: key.length === 1 ? key.toUpperCase().charCodeAt(0) : 0, text: key.length === 1 ? key : undefined };
}

function modifierMask(modifiers = []) {
  let mask = 0;
  for (const m of modifiers) {
    const norm = String(m).toLowerCase();
    if (norm === 'alt') mask |= 1;
    else if (norm === 'control' || norm === 'ctrl') mask |= 2;
    else if (norm === 'meta' || norm === 'cmd' || norm === 'command') mask |= 4;
    else if (norm === 'shift') mask |= 8;
  }
  return mask;
}

export class CdpClient {
  constructor({ proc, ws, userDataDir, detached = false, defaultTimeoutMs = 15000 }) {
    this.proc = proc;
    this.ws = ws;
    this.userDataDir = userDataDir;
    this.detached = detached;
    this.defaultTimeoutMs = defaultTimeoutMs;
    this.nextId = 1;
    this.pending = new Map();
    this.loadWaiters = new Set();
    this.exceptions = [];
    this.consoleErrors = [];
    this.networkErrors = [];
    this.closed = false;

    this.ws.addEventListener('message', (event) => {
      let msg;
      try {
        msg = JSON.parse(typeof event.data === 'string' ? event.data : Buffer.from(event.data).toString('utf8'));
      } catch {
        return;
      }
      if (msg.id && this.pending.has(msg.id)) {
        const entry = this.pending.get(msg.id);
        this.pending.delete(msg.id);
        clearTimeout(entry.timer);
        if (msg.error) {
          entry.reject(new Error(`CDP ${entry.method} failed: ${msg.error.message || JSON.stringify(msg.error)}`));
        } else {
          entry.resolve(msg.result);
        }
        return;
      }
      if (msg.method === 'Page.loadEventFired') {
        for (const waiter of this.loadWaiters) waiter();
      } else if (msg.method === 'Runtime.exceptionThrown') {
        const d = msg.params?.exceptionDetails;
        const text = d?.exception?.description || d?.text || 'Uncaught exception';
        this.exceptions.push({ text, url: d?.url, line: d?.lineNumber, col: d?.columnNumber });
      } else if (msg.method === 'Runtime.consoleAPICalled') {
        if (msg.params?.type === 'error') {
          const text = (msg.params.args || []).map((a) => a.value ?? a.description ?? a.type).join(' ');
          this.consoleErrors.push({ text });
        }
      } else if (msg.method === 'Network.responseReceived') {
        const r = msg.params?.response;
        if (r && r.status >= 400) {
          this.networkErrors.push({ url: r.url, status: r.status, statusText: r.statusText });
        }
      } else if (msg.method === 'Network.loadingFailed') {
        if (!msg.params?.canceled) {
          this.networkErrors.push({ url: msg.params?.type || 'request', status: 0, statusText: msg.params?.errorText || 'loadingFailed' });
        }
      }
    });

    this.ws.addEventListener('close', () => {
      for (const [, entry] of this.pending) {
        clearTimeout(entry.timer);
        entry.reject(new Error('CDP WebSocket closed'));
      }
      this.pending.clear();
    });
  }

  send(method, params = {}, timeoutMs = this.defaultTimeoutMs) {
    if (this.closed) return Promise.reject(new Error('CDP client is closed'));
    const id = this.nextId++;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new Error(`CDP timeout after ${timeoutMs}ms on ${method}`));
      }, timeoutMs);
      this.pending.set(id, { resolve, reject, method, timer });
      this.ws.send(JSON.stringify({ id, method, params }));
    });
  }

  async init() {
    await this.send('Page.enable');
    await this.send('Runtime.enable');
    await this.send('DOM.enable');
    await this.send('Network.enable');
    await this.send('Accessibility.enable');
    await this.setViewport({ width: 1280, height: 800, mobile: false, deviceScaleFactor: 1 });
  }

  clearErrors() {
    this.exceptions.length = 0;
    this.consoleErrors.length = 0;
    this.networkErrors.length = 0;
  }

  getErrors() {
    return {
      exceptions: [...this.exceptions],
      consoleErrors: [...this.consoleErrors],
      networkErrors: [...this.networkErrors],
    };
  }

  async evalJs(fnOrExpr, ...args) {
    const expression =
      typeof fnOrExpr === 'function'
        ? `(${fnOrExpr.toString()})(...${JSON.stringify(args)})`
        : String(fnOrExpr);
    const res = await this.send('Runtime.evaluate', {
      expression,
      awaitPromise: true,
      returnByValue: true,
    });
    if (res.exceptionDetails) {
      const msg = res.exceptionDetails.exception?.description || res.exceptionDetails.text || 'Evaluation error';
      throw new Error(`evalJs exception: ${msg}`);
    }
    return res.result?.value;
  }

  async goto(url, { waitSelector, timeoutMs = 15000 } = {}) {
    const navToken = `${Date.now()}-${Math.random().toString(36).slice(2)}`;
    if (url !== 'about:blank') {
      await this.evalJs((t) => {
        window.__SBX_NAV_TOKEN__ = t;
      }, navToken).catch(() => {});
    }

    let loadFired = false;
    let resolveLoad;
    const loadPromise = new Promise((r) => {
      resolveLoad = r;
    });
    const onLoad = () => {
      loadFired = true;
      this.loadWaiters.delete(onLoad);
      resolveLoad();
    };
    this.loadWaiters.add(onLoad);

    let navRes;
    try {
      navRes = await this.send('Page.navigate', { url }, timeoutMs);
    } catch (err) {
      this.loadWaiters.delete(onLoad);
      throw err;
    }

    if (navRes?.errorText) {
      this.loadWaiters.delete(onLoad);
      throw new Error(`Navigation to ${url} failed: ${navRes.errorText}`);
    }

    if (navRes?.loaderId && !loadFired) {
      await Promise.race([
        loadPromise,
        new Promise((r) => setTimeout(r, Math.min(timeoutMs, 5000))),
      ]);
    }
    this.loadWaiters.delete(onLoad);

    await this.waitFor(
      (token, targetUrl) => {
        if (targetUrl === 'about:blank') {
          return document.readyState === 'complete' && window.location.href === 'about:blank';
        }
        return window.__SBX_NAV_TOKEN__ !== token && document.readyState === 'complete';
      },
      { timeoutMs, label: `document.readyState === complete (${url})` },
      navToken,
      url
    );
    if (waitSelector) {
      await this.waitForSelector(waitSelector, { timeoutMs });
      await this.evalJs(() => new Promise((r) => setTimeout(r, 0))).catch(() => {});
    }
  }

  async waitForSelector(selector, { timeoutMs = 10000, visible = false } = {}) {
    return this.waitFor(
      (sel, reqVis) => {
        const el = document.querySelector(sel);
        if (!el) return false;
        if (!reqVis) return true;
        const rect = el.getBoundingClientRect();
        const st = getComputedStyle(el);
        return rect.width > 0 && rect.height > 0 && st.display !== 'none' && st.visibility !== 'hidden';
      },
      { timeoutMs, label: `selector "${selector}"${visible ? ' (visible)' : ''}` },
      selector,
      visible
    );
  }

  async waitFor(fn, { timeoutMs = 10000, intervalMs = 40, label = 'condition' } = {}, ...args) {
    const deadline = Date.now() + timeoutMs;
    let lastErr = null;
    while (Date.now() < deadline) {
      try {
        const val = await this.evalJs(fn, ...args);
        if (val) return val;
      } catch (err) {
        lastErr = err;
      }
      await new Promise((r) => setTimeout(r, intervalMs));
    }
    throw new Error(`Timed out after ${timeoutMs}ms waiting for ${label}${lastErr ? `: ${lastErr.message}` : ''}`);
  }

  async getCenter(selector) {
    const box = await this.evalJs((sel) => {
      const el = document.querySelector(sel);
      if (!el) return null;
      if (typeof el.scrollIntoView === 'function') {
        el.scrollIntoView({ block: 'center', inline: 'center' });
      }
      const r = el.getBoundingClientRect();
      return { x: r.left + r.width / 2, y: r.top + r.height / 2, width: r.width, height: r.height };
    }, selector);
    if (!box) throw new Error(`Element not found for interaction: ${selector}`);
    if (box.width <= 0 || box.height <= 0) throw new Error(`Element has zero bounding box: ${selector}`);
    return box;
  }

  async click(selector) {
    const { x, y } = await this.getCenter(selector);
    await this.clickAt(x, y);
  }

  async clickAt(x, y) {
    await this.send('Input.dispatchMouseEvent', { type: 'mouseMoved', x, y, buttons: 0 });
    await this.send('Input.dispatchMouseEvent', { type: 'mousePressed', x, y, button: 'left', clickCount: 1, buttons: 1 });
    await this.send('Input.dispatchMouseEvent', { type: 'mouseReleased', x, y, button: 'left', clickCount: 1, buttons: 0 });
  }

  async hover(selector) {
    const { x, y } = await this.getCenter(selector);
    await this.send('Input.dispatchMouseEvent', { type: 'mouseMoved', x, y, buttons: 0 });
  }

  async drag(fromX, fromY, toX, toY, steps = 8) {
    await this.send('Input.dispatchMouseEvent', { type: 'mouseMoved', x: fromX, y: fromY, buttons: 0 });
    await this.send('Input.dispatchMouseEvent', { type: 'mousePressed', x: fromX, y: fromY, button: 'left', clickCount: 1, buttons: 1 });
    for (let i = 1; i <= steps; i++) {
      const nx = fromX + ((toX - fromX) * i) / steps;
      const ny = fromY + ((toY - fromY) * i) / steps;
      await this.send('Input.dispatchMouseEvent', { type: 'mouseMoved', x: nx, y: ny, button: 'left', buttons: 1 });
    }
    await this.send('Input.dispatchMouseEvent', { type: 'mouseReleased', x: toX, y: toY, button: 'left', clickCount: 1, buttons: 0 });
  }

  async wheel(x, y, deltaY, modifiers = []) {
    await this.send('Input.dispatchMouseEvent', {
      type: 'mouseWheel',
      x,
      y,
      deltaX: 0,
      deltaY,
      modifiers: modifierMask(modifiers),
    });
  }

  async focus(selector) {
    const ok = await this.evalJs((sel) => {
      const el = document.querySelector(sel);
      if (!el) return false;
      if (typeof el.scrollIntoView === 'function') {
        el.scrollIntoView({ block: 'center', inline: 'center' });
      }
      el.focus();
      return document.activeElement === el;
    }, selector);
    if (!ok) throw new Error(`Failed to focus selector: ${selector}`);
  }

  async type(selector, text, { clear = true } = {}) {
    await this.click(selector);
    if (clear) {
      await this.pressKey('a', ['Control']);
      await this.pressKey('Backspace');
      await this.evalJs((sel) => {
        const el = document.querySelector(sel);
        if (el && 'value' in el && el.value !== '') {
          const proto = el.tagName === 'TEXTAREA' ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
          const desc = Object.getOwnPropertyDescriptor(proto, 'value');
          if (desc && desc.set) desc.set.call(el, '');
          else el.value = '';
          el.dispatchEvent(new Event('input', { bubbles: true }));
        }
      }, selector);
    }
    if (text.length > 0) {
      await this.send('Input.insertText', { text });
    }
  }

  async pressKey(key, modifiers = []) {
    const def = resolveKeyDef(key);
    const mask = modifierMask(modifiers);
    const base = {
      key: def.key,
      code: def.code,
      windowsVirtualKeyCode: def.vk,
      nativeVirtualKeyCode: def.vk,
      modifiers: mask,
    };
    const isModified = (mask & (1 | 2 | 4)) !== 0;
    await this.send('Input.dispatchKeyEvent', {
      type: !isModified && def.text ? 'keyDown' : 'rawKeyDown',
      ...base,
      ...( !isModified && def.text ? { text: def.text, unmodifiedText: def.text } : {} ),
    });
    await this.send('Input.dispatchKeyEvent', {
      type: 'keyUp',
      ...base,
    });
  }

  async setViewport({ width, height, mobile = false, deviceScaleFactor = 1 }) {
    await this.send('Emulation.setDeviceMetricsOverride', {
      width,
      height,
      deviceScaleFactor,
      mobile,
    });
  }

  async setReducedMotion(enabled) {
    await this.send('Emulation.setEmulatedMedia', {
      features: enabled ? [{ name: 'prefers-reduced-motion', value: 'reduce' }] : [],
    });
  }

  async getAXTree() {
    const res = await this.send('Accessibility.getFullAXTree');
    return res.nodes || [];
  }

  async resetForTest({ url, clearStorage = true } = {}) {
    await this.setReducedMotion(false);
    await this.setViewport({ width: 1280, height: 800, mobile: false, deviceScaleFactor: 1 });
    if (clearStorage) {
      try {
        await this.evalJs(() => {
          localStorage.clear();
          sessionStorage.clear();
        });
      } catch {
        // Ignore on about:blank or opaque origins
      }
    }
    await this.goto('about:blank', { timeoutMs: 5000 }).catch(() => {});
    this.clearErrors();
    if (url) {
      await this.goto(url, { waitSelector: '.sbx-topbar-user, .sbx-demo-banner, .sbx-modal, [role="dialog"]' });
    }
  }

  async close() {
    if (this.closed) return;
    try {
      await Promise.race([
        this.send('Browser.close', {}, 1500),
        new Promise((r) => setTimeout(r, 1500)),
      ]);
    } catch {
      // ignore
    }
    this.closed = true;
    try {
      this.ws.close();
    } catch {
      // ignore
    }

    const killGroup = (signal) => {
      if (!this.proc?.pid) return;
      if (this.detached) {
        try {
          process.kill(-this.proc.pid, signal);
          return;
        } catch {
          // Process group already gone or unsupported; fall through
        }
      }
      try {
        if (!this.proc.killed) this.proc.kill(signal);
      } catch {
        // ignore
      }
    };

    if (this.proc) {
      const exited = this.proc.exitCode !== null || this.proc.signalCode !== null;
      if (!exited) {
        killGroup('SIGTERM');
        await new Promise((resolve) => {
          const t = setTimeout(() => {
            killGroup('SIGKILL');
            resolve();
          }, 800);
          this.proc.once('exit', () => {
            clearTimeout(t);
            resolve();
          });
        });
      }
      killGroup('SIGKILL');
    }

    if (this.userDataDir) {
      const delays = [20, 40, 80, 120, 160, 220, 300, 400, 660];
      let lastErr = null;
      let removed = false;
      for (let i = 0; i <= delays.length; i++) {
        try {
          fs.rmSync(this.userDataDir, { recursive: true, force: true });
          if (!fs.existsSync(this.userDataDir)) {
            removed = true;
            break;
          }
        } catch (err) {
          lastErr = err;
        }
        if (i < delays.length) {
          await new Promise((r) => setTimeout(r, delays[i]));
        }
      }
      if (!removed && fs.existsSync(this.userDataDir)) {
        console.warn(
          `[cdp] Warning: failed to remove Chrome userDataDir ${this.userDataDir}: ${lastErr?.message || 'directory still exists'}`
        );
      }
    }
  }
}

export async function launchChrome({
  chromePath = process.env.CHROME_PATH || '/usr/bin/google-chrome',
  tmpBase = process.env.SIEMBOX_CDP_TMPDIR || os.tmpdir(),
  timeoutMs = 15000,
} = {}) {
  const userDataDir = fs.mkdtempSync(path.join(tmpBase, 'siembox-cdp-'));
  const args = [
    '--headless',
    '--no-sandbox',
    '--disable-gpu',
    '--disable-dev-shm-usage',
    '--remote-debugging-port=0',
    `--user-data-dir=${userDataDir}`,
    '--no-first-run',
    '--no-default-browser-check',
    '--window-size=1280,800',
    'about:blank',
  ];

  const detached = process.platform !== 'win32';
  const proc = spawn(chromePath, args, { stdio: ['ignore', 'pipe', 'pipe'], detached });
  let cleaned = false;
  const killProcessGroup = (signal) => {
    if (!proc.pid) return;
    if (detached) {
      try {
        process.kill(-proc.pid, signal);
        return;
      } catch {
        // ignore
      }
    }
    try {
      if (!proc.killed) proc.kill(signal);
    } catch {
      // ignore
    }
  };
  const emergencyCleanup = () => {
    if (cleaned) return;
    cleaned = true;
    killProcessGroup('SIGKILL');
    try {
      fs.rmSync(userDataDir, { recursive: true, force: true });
    } catch {
      // ignore
    }
  };
  process.once('exit', emergencyCleanup);
  process.once('SIGINT', emergencyCleanup);
  process.once('SIGTERM', emergencyCleanup);

  try {
    const devToolsUrl = await new Promise((resolve, reject) => {
      let stderrBuf = '';
      const timer = setTimeout(() => {
        reject(new Error(`Timed out waiting for Chrome DevTools URL. stderr:\n${stderrBuf}`));
      }, timeoutMs);

      proc.stderr.on('data', (chunk) => {
        stderrBuf += chunk.toString('utf8');
        const m = stderrBuf.match(/DevTools listening on (ws:\/\/127\.0\.0\.1:\d+\/devtools\/browser\/[^\s]+)/);
        if (m) {
          clearTimeout(timer);
          resolve(m[1]);
        }
      });
      proc.once('exit', (code) => {
        clearTimeout(timer);
        reject(new Error(`Chrome exited prematurely (${code}). stderr:\n${stderrBuf}`));
      });
      proc.once('error', (err) => {
        clearTimeout(timer);
        reject(err);
      });
    });

    const baseHttp = devToolsUrl.replace(/^ws:/, 'http:').replace(/\/devtools\/browser\/.*$/, '');
    let pageTarget = null;
    for (let i = 0; i < 20; i++) {
      const list = await fetch(`${baseHttp}/json/list`).then((r) => r.json());
      pageTarget = list.find((t) => t.type === 'page' && t.webSocketDebuggerUrl);
      if (pageTarget) break;
      await new Promise((r) => setTimeout(r, 50));
    }
    if (!pageTarget) {
      pageTarget = await fetch(`${baseHttp}/json/new?about:blank`, { method: 'PUT' }).then((r) => r.json());
    }

    const ws = new WebSocket(pageTarget.webSocketDebuggerUrl);
    await new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error('Timed out opening CDP WebSocket')), timeoutMs);
      ws.addEventListener('open', () => {
        clearTimeout(timer);
        resolve();
      });
      ws.addEventListener('error', (err) => {
        clearTimeout(timer);
        reject(new Error(`CDP WebSocket error: ${err?.message || 'unknown'}`));
      });
    });

    const client = new CdpClient({ proc, ws, userDataDir, detached, defaultTimeoutMs: timeoutMs });
    await client.init();
    const origClose = client.close.bind(client);
    client.close = async () => {
      cleaned = true;
      process.removeListener('exit', emergencyCleanup);
      process.removeListener('SIGINT', emergencyCleanup);
      process.removeListener('SIGTERM', emergencyCleanup);
      await origClose();
    };
    return client;
  } catch (err) {
    emergencyCleanup();
    throw err;
  }
}
