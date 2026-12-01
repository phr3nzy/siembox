export function assert(cond, msg) {
  if (!cond) throw new Error(msg || 'Assertion failed');
}

export async function waitForHost(fn, { timeoutMs = 8000, intervalMs = 40, label = 'host condition' } = {}) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (await fn()) return true;
    await new Promise((r) => setTimeout(r, intervalMs));
  }
  throw new Error(`Timed out after ${timeoutMs}ms waiting for ${label}`);
}

export function assertEqual(actual, expected, label = 'value') {
  if (actual !== expected) {
    throw new Error(`${label}: expected ${JSON.stringify(expected)}, got ${JSON.stringify(actual)}`);
  }
}

export function assertIncludes(haystack, needle, label = 'text') {
  if (!String(haystack ?? '').includes(needle)) {
    throw new Error(`${label}: expected ${JSON.stringify(String(haystack).slice(0, 200))} to include ${JSON.stringify(needle)}`);
  }
}

export function assertMatch(str, regex, label = 'value') {
  if (!regex.test(String(str ?? ''))) {
    throw new Error(`${label}: expected ${JSON.stringify(str)} to match ${regex}`);
  }
}

export function assertZeroRuntimeErrors(cdp, { allowStatus = [] } = {}) {
  const { exceptions, consoleErrors, networkErrors } = cdp.getErrors();
  if (exceptions.length > 0) {
    throw new Error(`Uncaught JS exceptions: ${exceptions.map((e) => e.text).join('; ')}`);
  }
  if (consoleErrors.length > 0) {
    throw new Error(`Console errors: ${consoleErrors.map((e) => e.text).join('; ')}`);
  }
  const unexpectedNet = networkErrors.filter((n) => !allowStatus.includes(n.status));
  if (unexpectedNet.length > 0) {
    throw new Error(`Unexpected HTTP/network errors: ${unexpectedNet.map((n) => `${n.status} ${n.url}`).join('; ')}`);
  }
}

export async function checkDarkDesignSystem(cdp) {
  const res = await cdp.evalJs(() => {
    const rootStyle = getComputedStyle(document.documentElement);
    const bodyStyle = getComputedStyle(document.body);
    const shell = document.querySelector('.sbx-shell');
    const content = document.querySelector('.sbx-content');
    const shellStyle = shell ? getComputedStyle(shell) : null;
    const shellRect = shell ? shell.getBoundingClientRect() : null;
    const contentStyle = content ? getComputedStyle(content) : null;
    return {
      bgCanvas: rootStyle.getPropertyValue('--bg-canvas').trim().toLowerCase(),
      bgSurface: rootStyle.getPropertyValue('--bg-surface').trim().toLowerCase(),
      bgElevated: rootStyle.getPropertyValue('--bg-elevated').trim().toLowerCase(),
      accentCyan: rootStyle.getPropertyValue('--accent-cyan').trim().toLowerCase(),
      bodyBg: bodyStyle.backgroundColor,
      shellFound: Boolean(shell),
      shellOverflow: shellStyle?.overflow,
      shellHeight: shellRect?.height ?? 0,
      innerHeight: window.innerHeight,
      contentFound: Boolean(content),
      contentOverflowY: contentStyle?.overflowY,
    };
  });
  assertEqual(res.bgCanvas, '#090a0d', '--bg-canvas');
  assertEqual(res.bgSurface, '#0e1015', '--bg-surface');
  assertEqual(res.bgElevated, '#141820', '--bg-elevated');
  assertEqual(res.accentCyan, '#38bdf8', '--accent-cyan');
  assertEqual(res.bodyBg, 'rgb(9, 10, 13)', 'body backgroundColor');
  assert(res.shellFound, '.sbx-shell must exist');
  assertEqual(res.shellOverflow, 'hidden', '.sbx-shell overflow');
  assert(Math.abs(res.shellHeight - res.innerHeight) <= 2, `.sbx-shell height ${res.shellHeight} should match innerHeight ${res.innerHeight}`);
  assert(res.contentFound, '.sbx-content must exist');
  assertEqual(res.contentOverflowY, 'auto', '.sbx-content overflowY');
  return res;
}

export async function check320pxReflow(cdp, { expectMobileNav = true, maxWidth = 320 } = {}) {
  const res = await cdp.evalJs((checkMob) => {
    const innerWidth = window.innerWidth;
    const scrollWidth = document.documentElement.scrollWidth;
    const content = document.querySelector('.sbx-content');
    const contentFound = Boolean(content);
    const contentScrollWidth = content ? content.scrollWidth : 0;
    const contentClientWidth = content ? content.clientWidth : 0;
    const rail = document.querySelector('.sbx-rail');
    const railDisplay = rail ? getComputedStyle(rail).display : null;
    const menuBtn = document.querySelector('.sbx-mobile-menu-btn');
    const menuRect = menuBtn ? menuBtn.getBoundingClientRect() : null;
    const menuVisible = Boolean(menuBtn && menuRect && menuRect.width > 0 && menuRect.height > 0 && getComputedStyle(menuBtn).display !== 'none');

    const overflows = [];
    const candidates = document.querySelectorAll(
      'button, a[href], input, select, textarea, [role="button"], [role="tab"], [role="combobox"], [role="switch"], [role="dialog"], [role="alertdialog"]'
    );
    for (const el of candidates) {
      if (el.closest('.sbx-skip-link') || el.classList.contains('sbx-skip-link')) continue;
      if (el.closest('.sbx-table-wrap, .sbx-mitre-viewport, .sbx-settings-rail, .sbx-wizard-steps, .sbx-scroll-x, .sbx-map-viewport, [data-testid="tactical-graph-viewport"], [data-testid="service-topology-svg"]')) continue;
      const scrollVp = el.closest('[data-slot="scroll-area-viewport"]');
      if (scrollVp) {
        const vpStyle = getComputedStyle(scrollVp);
        const vpRect = scrollVp.getBoundingClientRect();
        if (
          (vpStyle.overflowX === 'auto' || vpStyle.overflowX === 'scroll') &&
          scrollVp.scrollWidth > scrollVp.clientWidth &&
          vpRect.left >= -1.5 &&
          vpRect.right <= innerWidth + 1.5
        ) {
          continue;
        }
      }
      const st = getComputedStyle(el);
      if (st.display === 'none' || st.visibility === 'hidden') continue;
      const r = el.getBoundingClientRect();
      if (r.width === 0 || r.height === 0) continue;
      if (r.right > innerWidth + 1.5 || r.left < -1.5) {
        overflows.push({
          tag: el.tagName.toLowerCase(),
          text: (el.getAttribute('aria-label') || el.textContent || '').trim().slice(0, 40),
          left: Math.round(r.left),
          right: Math.round(r.right),
          innerWidth,
        });
      }
    }

    return {
      innerWidth,
      scrollWidth,
      contentFound,
      contentScrollWidth,
      contentClientWidth,
      railDisplay,
      menuVisible,
      overflows,
      checkMob,
    };
  }, expectMobileNav);

  assert(
    res.innerWidth <= maxWidth,
    `Expected viewport innerWidth <= ${maxWidth}px (check <meta name="viewport">), got ${res.innerWidth}px`
  );
  assert(res.scrollWidth <= res.innerWidth, `Horizontal overflow at ${res.innerWidth}px: scrollWidth=${res.scrollWidth} > innerWidth=${res.innerWidth}`);
  if (res.contentFound) {
    assert(
      res.contentScrollWidth <= res.contentClientWidth + 1,
      `Clipped horizontal overflow inside .sbx-content at ${res.innerWidth}px: scrollWidth=${res.contentScrollWidth} > clientWidth=${res.contentClientWidth}`
    );
  }
  if (expectMobileNav && res.innerWidth <= 768) {
    assertEqual(res.railDisplay, 'none', 'Desktop .sbx-rail must be hidden at <=768px');
    assert(res.menuVisible, 'Mobile hamburger .sbx-mobile-menu-btn must be visible at <=768px');
  }
  assert(
    res.overflows.length === 0,
    `Elements overflow viewport (${res.innerWidth}px): ${JSON.stringify(res.overflows.slice(0, 5))}`
  );
  return res;
}

export async function checkShortLandscape(cdp) {
  await cdp.setViewport({ width: 640, height: 360, mobile: true, deviceScaleFactor: 1 });
  const res = await cdp.evalJs(() => {
    const shell = document.querySelector('.sbx-shell');
    const sr = shell ? shell.getBoundingClientRect() : null;
    const modal = document.querySelector('[role="dialog"]:not(.sbx-drawer), [role="alertdialog"]');
    const mr = modal ? modal.getBoundingClientRect() : null;
    return {
      innerWidth: window.innerWidth,
      innerHeight: window.innerHeight,
      scrollWidth: document.documentElement.scrollWidth,
      shellHeight: sr?.height ?? 0,
      modalBottom: mr?.bottom ?? 0,
      modalHeight: mr?.height ?? 0,
    };
  });
  assert(res.scrollWidth <= res.innerWidth, `Short landscape overflow: ${res.scrollWidth} > ${res.innerWidth}`);
  assert(res.shellHeight <= res.innerHeight + 2, `Shell height ${res.shellHeight} exceeds ${res.innerHeight}`);
  if (res.modalHeight > 0) {
    assert(res.modalBottom <= res.innerHeight + 2, `Modal bottom ${res.modalBottom} exceeds ${res.innerHeight}`);
  }
  return res;
}

export async function checkReducedMotion(cdp, selector = '.sbx-content, .sbx-view-stage, .sbx-btn, [role="dialog"]') {
  await cdp.setReducedMotion(true);
  const res = await cdp.evalJs((sel) => {
    const els = Array.from(document.querySelectorAll(sel));
    const violations = [];
    const parseSeconds = (val) => {
      if (!val || val === 'none') return 0;
      return Math.max(
        ...val.split(',').map((part) => {
          const s = part.trim();
          if (s.endsWith('ms')) return parseFloat(s) / 1000;
          if (s.endsWith('s')) return parseFloat(s);
          return 0;
        })
      );
    };
    for (const el of els) {
      const st = getComputedStyle(el);
      const td = parseSeconds(st.transitionDuration);
      const ad = parseSeconds(st.animationDuration);
      if (td > 0.02 || (st.animationName !== 'none' && ad > 0.02)) {
        violations.push({
          cls: el.className,
          transitionDuration: st.transitionDuration,
          animationDuration: st.animationDuration,
          animationName: st.animationName,
        });
      }
    }
    return { checked: els.length, violations };
  }, selector);
  assert(res.checked > 0, `No elements matched "${selector}" for reduced-motion check`);
  assert(res.violations.length === 0, `Reduced-motion violations: ${JSON.stringify(res.violations)}`);
  return res;
}

function isNonTransparentColor(colorStr) {
  if (!colorStr) return false;
  const norm = String(colorStr).trim().toLowerCase();
  if (!norm || norm === 'transparent' || norm === 'none') return false;
  const alphaMatch = norm.match(/(?:rgba|hsla)\([^,]+,[^,]+,[^,]+,\s*([0-9.]+)\s*\)/);
  if (alphaMatch && parseFloat(alphaMatch[1]) <= 0.01) return false;
  return true;
}

function hasVisibleBoxShadow(boxShadowStr) {
  if (!boxShadowStr || boxShadowStr === 'none') return false;
  const layers = String(boxShadowStr).split(/,(?![^()]*\))/);
  for (const rawLayer of layers) {
    const layer = rawLayer.trim();
    if (!layer || layer === 'none') continue;
    const colorMatch = layer.match(/(?:rgba?|hsla?)\([^)]+\)|transparent/i);
    if (colorMatch && !isNonTransparentColor(colorMatch[0])) continue;
    const withoutColors = layer.replace(/(?:rgba?|hsla?)\([^)]+\)|transparent/gi, ' ').trim();
    const lengths = Array.from(withoutColors.matchAll(/-?[0-9.]+px/g)).map((m) => Math.abs(parseFloat(m[0])));
    if (lengths.some((px) => px >= 0.5)) return true;
  }
  return false;
}

export async function checkFocusVisible(cdp, tabCount = 3) {
  let lastInfo = null;
  let visibleMatches = 0;
  for (let i = 0; i < tabCount; i++) {
    await cdp.pressKey('Tab');
    lastInfo = await cdp.evalJs(() => {
      const el = document.activeElement;
      if (!el || el === document.body || el === document.documentElement) {
        return { focused: false };
      }
      const st = getComputedStyle(el);
      const rect = el.getBoundingClientRect();
      let matchesFocusVisible = false;
      try {
        matchesFocusVisible = el.matches(':focus-visible');
      } catch {
        matchesFocusVisible = true;
      }
      return {
        focused: true,
        tag: el.tagName.toLowerCase(),
        label: (el.getAttribute('aria-label') || el.textContent || '').trim().slice(0, 40),
        width: rect.width,
        height: rect.height,
        outlineStyle: st.outlineStyle,
        outlineWidth: parseFloat(st.outlineWidth) || 0,
        outlineColor: st.outlineColor,
        boxShadow: st.boxShadow,
        matchesFocusVisible,
      };
    });
    assert(lastInfo.focused, `Tab #${i + 1} did not focus an interactive element`);
    assert(lastInfo.width > 0 && lastInfo.height > 0, `Focused element "${lastInfo.label}" has zero bounding box`);
    if (lastInfo.matchesFocusVisible) {
      visibleMatches++;
      const hasOutline =
        lastInfo.outlineStyle !== 'none' &&
        lastInfo.outlineWidth >= 2 &&
        isNonTransparentColor(lastInfo.outlineColor);
      const hasShadow = hasVisibleBoxShadow(lastInfo.boxShadow);
      assert(
        hasOutline || hasShadow,
        `Missing >=2px non-transparent :focus-visible indicator on <${lastInfo.tag}> "${lastInfo.label}": outline=${lastInfo.outlineWidth}px ${lastInfo.outlineStyle} ${lastInfo.outlineColor}, boxShadow=${lastInfo.boxShadow}`
      );
    }
  }
  assert(visibleMatches > 0, `Expected at least one Tab stop out of ${tabCount} to match :focus-visible`);
  return lastInfo;
}

export async function checkAriaNames(cdp, rootSelector = 'body', { checkDuplicates = false } = {}) {
  const res = await cdp.evalJs((rootSel, verifyDup) => {
    const root = document.querySelector(rootSel) || document.body;
    const controls = root.querySelectorAll(
      'button, a[href], input:not([type="hidden"]), select, textarea, [role="button"], [role="tab"], [role="switch"], [role="combobox"], [role="menuitem"], [role="dialog"], [role="alertdialog"]'
    );
    const missing = [];
    const buttonNames = new Map();
    const duplicates = [];
    let checked = 0;
    for (const el of controls) {
      const st = getComputedStyle(el);
      if (st.display === 'none' || st.visibility === 'hidden') continue;
      if (el.getAttribute('aria-hidden') === 'true') continue;
      const r = el.getBoundingClientRect();
      if (r.width === 0 || r.height === 0) continue;
      checked++;
      let name = (el.getAttribute('aria-label') || '').trim();
      if (!name) {
        const lbId = el.getAttribute('aria-labelledby');
        if (lbId) {
          name = lbId
            .split(/\s+/)
            .map((id) => document.getElementById(id)?.textContent || '')
            .join(' ')
            .trim();
        }
      }
      if (!name && el.id) {
        const lbl = document.querySelector(`label[for="${CSS.escape(el.id)}"]`);
        if (lbl) name = (lbl.textContent || '').trim();
      }
      if (!name && el.closest('label')) {
        name = (el.closest('label').textContent || '').trim();
      }
      if (!name && /^(BUTTON|A)$/.test(el.tagName)) {
        name = (el.textContent || '').trim();
      }
      if (!name && el.getAttribute('role') === 'button') {
        name = (el.textContent || '').trim();
      }
      if (!name && el.getAttribute('role') === 'tab') {
        name = (el.textContent || '').trim();
      }
      if (!name) {
        name = (el.getAttribute('title') || el.getAttribute('placeholder') || '').trim();
      }
      if (!name) {
        missing.push({
          tag: el.tagName.toLowerCase(),
          role: el.getAttribute('role') || '',
          cls: String(el.className || '').slice(0, 50),
          testid: el.getAttribute('data-testid') || '',
        });
      } else if (
        verifyDup &&
        (el.tagName === 'BUTTON' || el.getAttribute('role') === 'button')
      ) {
        const normName = name.replace(/\s+/g, ' ').trim();
        const prevCount = buttonNames.get(normName) || 0;
        buttonNames.set(normName, prevCount + 1);
      }
    }
    if (verifyDup) {
      for (const [n, count] of buttonNames.entries()) {
        if (count > 1) duplicates.push({ name: n, count });
      }
    }
    return { checked, missing, duplicates };
  }, rootSelector, checkDuplicates);

  assert(res.checked > 0, `No visible interactive controls found under ${rootSelector}`);
  assert(
    res.missing.length === 0,
    `Controls missing accessible name (${res.missing.length}/${res.checked}): ${JSON.stringify(res.missing.slice(0, 6))}`
  );
  if (checkDuplicates) {
    assert(
      res.duplicates.length === 0,
      `Duplicate button accessible names under ${rootSelector}: ${JSON.stringify(res.duplicates.slice(0, 8))}`
    );
  }
  return res;
}

export async function checkLabelInName(cdp, rootSelector = 'body') {
  const res = await cdp.evalJs((rootSel) => {
    function visibleTextOf(el) {
      let out = '';
      for (const child of el.childNodes) {
        if (child.nodeType === 3) {
          out += child.nodeValue || '';
        } else if (child.nodeType === 1) {
          const ce = child;
          if (ce.getAttribute('aria-hidden') === 'true') continue;
          const st = getComputedStyle(ce);
          if (st.display === 'none' || st.visibility === 'hidden') continue;
          out += ' ' + visibleTextOf(ce) + ' ';
        }
      }
      return out.replace(/\s+/g, ' ').trim();
    }

    const root = document.querySelector(rootSel) || document.body;
    const controls = root.querySelectorAll(
      'button, a[href], [role="button"], [role="tab"], [role="combobox"], [role="switch"], [role="menuitem"], [role="checkbox"], summary'
    );
    const violations = [];
    let checked = 0;
    for (const el of controls) {
      const st = getComputedStyle(el);
      if (st.display === 'none' || st.visibility === 'hidden') continue;
      if (el.getAttribute('aria-hidden') === 'true') continue;
      const r = el.getBoundingClientRect();
      if (r.width === 0 || r.height === 0) continue;
      const explicitAria = (el.getAttribute('aria-label') || '').trim();
      if (!explicitAria) continue;
      const rawVis = visibleTextOf(el);
      const alnum = rawVis.replace(/[^a-z0-9]/gi, '');
      if (alnum.length < 2) continue;
      checked++;
      const normVis = rawVis.toLowerCase();
      const normName = explicitAria.replace(/\s+/g, ' ').trim().toLowerCase();
      if (!normName.includes(normVis)) {
        violations.push({
          tag: el.tagName.toLowerCase(),
          role: el.getAttribute('role') || '',
          visible: rawVis,
          ariaLabel: explicitAria,
        });
      }
    }
    return { checked, violations };
  }, rootSelector);

  assert(
    res.violations.length === 0,
    `WCAG 2.5.3 Label-in-Name violations (${res.violations.length}): ${JSON.stringify(res.violations.slice(0, 6))}`
  );
  return res;
}

export async function checkContrastAA(cdp, rootSelector = 'body') {
  const res = await cdp.evalJs((rootSel) => {
    function parseRgba(str) {
      const m = str && str.match(/rgba?\(([^)]+)\)/);
      if (!m) return null;
      const parts = m[1].split(',').map((s) => parseFloat(s.trim()));
      return { r: parts[0], g: parts[1], b: parts[2], a: parts.length > 3 ? parts[3] : 1 };
    }
    function blend(fg, bg) {
      const a = fg.a;
      return {
        r: fg.r * a + bg.r * (1 - a),
        g: fg.g * a + bg.g * (1 - a),
        b: fg.b * a + bg.b * (1 - a),
        a: 1,
      };
    }
    function effectiveBg(el) {
      const chain = [];
      let cur = el;
      while (cur && cur.nodeType === 1) {
        chain.push(cur);
        cur = cur.parentElement;
      }
      let acc = { r: 9, g: 10, b: 13, a: 1 };
      for (let i = chain.length - 1; i >= 0; i--) {
        const bg = parseRgba(getComputedStyle(chain[i]).backgroundColor);
        if (bg && bg.a > 0) acc = blend(bg, acc);
      }
      return acc;
    }
    function luminance(c) {
      const ch = [c.r, c.g, c.b].map((v) => {
        const s = v / 255;
        return s <= 0.03928 ? s / 12.92 : Math.pow((s + 0.055) / 1.055, 2.4);
      });
      return 0.2126 * ch[0] + 0.7152 * ch[1] + 0.0722 * ch[2];
    }
    function ratio(c1, c2) {
      const l1 = luminance(c1);
      const l2 = luminance(c2);
      const hi = Math.max(l1, l2);
      const lo = Math.min(l1, l2);
      return (hi + 0.05) / (lo + 0.05);
    }

    const root = document.querySelector(rootSel) || document.body;
    const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT);
    const failures = [];
    let checked = 0;
    const seen = new Set();
    let node;
    while ((node = walker.nextNode())) {
      if (!node.nodeValue || !node.nodeValue.trim()) continue;
      const el = node.parentElement;
      if (!el || seen.has(el)) continue;
      seen.add(el);
      if (el.closest('.sbx-skip-link') || el.closest('[aria-hidden="true"]')) continue;
      const st = getComputedStyle(el);
      if (st.display === 'none' || st.visibility === 'hidden' || parseFloat(st.opacity) === 0) continue;
      const r = el.getBoundingClientRect();
      if (r.width === 0 || r.height === 0) continue;
      const isSvgText = el instanceof SVGElement && /^(text|tspan)$/i.test(el.tagName);
      const rawFg = isSvgText && st.fill && st.fill !== 'none' ? st.fill : st.color;
      const fg = parseRgba(rawFg);
      if (!fg) continue;
      const bg = effectiveBg(el);
      const blendedFg = fg.a < 1 ? blend(fg, bg) : fg;
      const cr = ratio(blendedFg, bg);
      const fontSize = parseFloat(st.fontSize) || 14;
      const weight = parseInt(st.fontWeight, 10) || 400;
      const isLarge = fontSize >= 24 || (fontSize >= 18.66 && weight >= 700);
      const minRatio = isLarge ? 3.0 : 4.5;
      checked++;
      if (cr < minRatio) {
        failures.push({
          text: node.nodeValue.trim().slice(0, 35),
          tag: el.tagName.toLowerCase(),
          cls: String(el.className || '').slice(0, 40),
          ratio: Number(cr.toFixed(2)),
          required: minRatio,
          fg: rawFg,
          bg: `rgb(${Math.round(bg.r)}, ${Math.round(bg.g)}, ${Math.round(bg.b)})`,
        });
      }
    }
    return { checked, failures };
  }, rootSelector);

  assert(res.checked > 0, `No visible text nodes evaluated under ${rootSelector}`);
  assert(
    res.failures.length === 0,
    `WCAG 2.2 AA contrast failures (${res.failures.length}/${res.checked}): ${JSON.stringify(res.failures.slice(0, 6))}`
  );
  return res;
}

export async function assertTopLayerOpen(cdp, selector) {
  const info = await cdp.evalJs((sel) => {
    const el = document.querySelector(sel);
    if (!el) return { found: false };
    let isPopoverOpen = false;
    try {
      isPopoverOpen = el.matches(':popover-open');
    } catch {
      isPopoverOpen = false;
    }
    const r = el.getBoundingClientRect();
    return {
      found: true,
      popoverAttr: el.getAttribute('popover'),
      isPopoverOpen,
      dataSlot: el.getAttribute('data-slot'),
      dataOpen: el.hasAttribute('data-open') ? el.getAttribute('data-open') : null,
      dataSide: el.getAttribute('data-side'),
      role: el.getAttribute('role'),
      width: r.width,
      height: r.height,
    };
  }, selector);
  assert(info.found, `Expected Top-Layer element "${selector}" to exist`);
  assert(
    info.isPopoverOpen || info.popoverAttr === 'manual',
    `Expected "${selector}" to use @ui-sdk/react native Top Layer (popover="manual" / :popover-open), got popover=${info.popoverAttr}, :popover-open=${info.isPopoverOpen}`
  );
  assert(Boolean(info.dataSlot), `Expected "${selector}" to expose @ui-sdk data-slot attribute`);
  assert(info.width > 0 && info.height > 0, `Expected "${selector}" to have visible non-zero geometry`);
  return info;
}

export async function assertUiSdkSlot(cdp, selector, { role, attrs = [] } = {}) {
  const info = await cdp.evalJs((sel, reqAttrs) => {
    const el = document.querySelector(sel);
    if (!el) return { found: false };
    const attrValues = {};
    for (const k of reqAttrs) attrValues[k] = el.getAttribute(k);
    return {
      found: true,
      dataSlot: el.getAttribute('data-slot'),
      role: el.getAttribute('role'),
      attrValues,
    };
  }, selector, attrs);
  assert(info.found, `Missing element for @ui-sdk slot check: ${selector}`);
  assert(Boolean(info.dataSlot), `Expected "${selector}" to have @ui-sdk data-slot attribute`);
  if (role) assertEqual(info.role, role, `${selector} role`);
  for (const k of attrs) {
    assert(info.attrValues[k] !== null, `Expected "${selector}" to have attribute "${k}"`);
  }
  return info;
}

export async function requireAgentBridge(cdp) {
  const ok = await cdp.evalJs(() => {
    const a = window.__SIEMBOX_AGENT__;
    return Boolean(
      a &&
        typeof a.snapshot === 'function' &&
        typeof a.query === 'function' &&
        typeof a.act === 'function' &&
        typeof a.subscribe === 'function'
    );
  });
  assert(ok, 'Expected window.__SIEMBOX_AGENT__ with snapshot(), query(), act(), subscribe()');
}

export async function navigateToView(cdp, viewId) {
  const keyMap = {
    posture: '1',
    overview: '2',
    explorer: '3',
    traces: '4',
    metrics: '5',
    siem: '6',
    scans: '7',
    onboarding: '8',
  };
  const key = keyMap[viewId];
  assert(key, `Unknown viewId: ${viewId}`);
  await cdp.pressKey(key);
  await cdp.waitForSelector(`[data-testid="view-stage-${viewId}"]`, { visible: true, timeoutMs: 8000 });
}

export async function selectOption(cdp, selectAriaLabel, optionSubstring) {
  const triggerSel = `[role="combobox"][aria-label$=" — ${selectAriaLabel}"], [aria-label="${selectAriaLabel}"]`;
  await cdp.waitForSelector(triggerSel, { visible: true });
  await cdp.click(triggerSel);
  const openListboxSel = `[data-slot="select-content"]:popover-open [role="listbox"], [role="listbox"]:popover-open, [role="listbox"][aria-label="${selectAriaLabel}"]:not([aria-hidden="true"]), [role="listbox"][aria-label="${selectAriaLabel}"][data-open]:not([data-open="false"])`;
  await cdp.waitForSelector(openListboxSel, { visible: true });
  const clicked = await cdp.evalJs(
    (lbSel, sub) => {
      const lbs = Array.from(document.querySelectorAll(lbSel));
      const lb =
        lbs.find((el) => {
          const r = el.getBoundingClientRect();
          const st = getComputedStyle(el);
          return r.width > 0 && r.height > 0 && st.display !== 'none' && st.visibility !== 'hidden';
        }) || lbs[0];
      if (!lb) return false;
      const opts = Array.from(lb.querySelectorAll('[role="option"]'));
      const opt = opts.find((o) => (o.textContent || '').toLowerCase().includes(sub.toLowerCase()));
      if (!opt) return false;
      opt.click();
      return true;
    },
    openListboxSel,
    optionSubstring
  );
  assert(clicked, `Option "${optionSubstring}" not found in Select "${selectAriaLabel}"`);
}
