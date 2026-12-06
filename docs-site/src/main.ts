import './styles.css';
import { DOC_GUIDES, type DocBlock, type DocGuide } from './content';
import { escapeHtml, highlight } from './highlight';
import { buildSearchIndex, searchDocs, type SearchResult } from './search';

const LINKS = {
  SITE_URL: 'https://siembox.com',
  CONSOLE_URL: 'https://app.siembox.com',
  GITHUB_URL: 'https://github.com/phr3nzy/siembox',
};

const SEARCH_SVG = `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="11" cy="11" r="7"/><line x1="20" y1="20" x2="16.65" y2="16.65"/></svg>`;
const MENU_SVG = `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><line x1="4" y1="7" x2="20" y2="7"/><line x1="4" y1="12" x2="20" y2="12"/><line x1="4" y1="17" x2="20" y2="17"/></svg>`;
const CLOSE_SVG = `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>`;

async function copyText(text: string): Promise<boolean> {
  if (!text) return false;
  if (navigator.clipboard?.writeText) {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch {
      // Fall through to execCommand fallback in restricted/non-secure contexts.
    }
  }
  try {
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.setAttribute('readonly', '');
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    ta.style.pointerEvents = 'none';
    document.body.appendChild(ta);
    ta.select();
    const ok = document.execCommand('copy');
    ta.remove();
    return ok;
  } catch {
    return false;
  }
}

function getFocusableElements(container: HTMLElement): HTMLElement[] {
  const selector =
    'a[href], button:not(:disabled), input:not(:disabled), select:not(:disabled), textarea:not(:disabled), [tabindex]:not([tabindex="-1"])';
  return Array.from(container.querySelectorAll<HTMLElement>(selector)).filter(
    (el) => !el.hasAttribute('hidden') && el.closest('[hidden]') === null && el.offsetParent !== null
  );
}

function trapFocus(container: HTMLElement, e: KeyboardEvent): void {
  if (e.key !== 'Tab') return;
  const focusables = getFocusableElements(container);
  if (focusables.length === 0) {
    e.preventDefault();
    return;
  }
  const first = focusables[0];
  const last = focusables[focusables.length - 1];
  const active = document.activeElement;
  if (e.shiftKey) {
    if (active === first || !container.contains(active)) {
      e.preventDefault();
      last.focus();
    }
  } else if (active === last || !container.contains(active)) {
    e.preventDefault();
    first.focus();
  }
}

function renderInlineCode(raw: string): string {
  const escaped = escapeHtml(raw);
  return escaped.replace(/`([^`]+)`/g, '<code>$1</code>');
}

function renderBlock(block: DocBlock, codeStore: Map<string, string>, codeIdxRef: { n: number }): string {
  switch (block.type) {
    case 'p':
      return `<p class="doc-p">${renderInlineCode(block.text)}</p>`;
    case 'list': {
      const tag = block.ordered ? 'ol' : 'ul';
      const items = block.items.map((item) => `<li>${renderInlineCode(item)}</li>`).join('');
      return `<${tag} class="doc-list">${items}</${tag}>`;
    }
    case 'table': {
      const head = block.headers.map((h) => `<th>${renderInlineCode(h)}</th>`).join('');
      const rows = block.rows
        .map(
          (row) =>
            `<tr>${row.map((cell) => `<td>${renderInlineCode(cell)}</td>`).join('')}</tr>`
        )
        .join('');
      return `
        <div class="table-wrap">
          <table class="doc-table">
            <thead><tr>${head}</tr></thead>
            <tbody>${rows}</tbody>
          </table>
        </div>
      `;
    }
    case 'callout':
      return `
        <div class="doc-callout doc-callout-${block.tone}" role="${block.tone === 'warn' ? 'alert' : 'note'}">
          <div class="doc-callout-title">${renderInlineCode(block.title)}</div>
          <p class="doc-callout-body">${renderInlineCode(block.text)}</p>
        </div>
      `;
    case 'code': {
      const id = `code-${codeIdxRef.n++}`;
      codeStore.set(id, block.code);
      const label = block.title ? escapeHtml(block.title) : block.lang.toUpperCase();
      return `
        <div class="code-card">
          <div class="code-card-head">
            <span class="code-card-title">${label}</span>
            <div class="code-card-actions">
              <span class="code-lang">${escapeHtml(block.lang)}</span>
              <button type="button" class="btn btn-sm" data-copy-id="${id}">Copy</button>
            </div>
          </div>
          <pre class="code-pre"><code>${highlight(block.lang, block.code)}</code></pre>
        </div>
      `;
    }
  }
}

function parseRouteFromLocation(): { slug: string; sectionId: string } {
  const pathSlug = window.location.pathname.replace(/^\/+|\/+$/g, '');
  const hashRaw = window.location.hash.replace(/^#/, '');

  const validSlugs = new Set(DOC_GUIDES.map((g) => g.slug));
  if (pathSlug && validSlugs.has(pathSlug)) {
    return { slug: pathSlug, sectionId: hashRaw };
  }

  if (hashRaw) {
    const [maybeSlug, maybeSection] = hashRaw.split('/');
    if (validSlugs.has(maybeSlug)) {
      return { slug: maybeSlug, sectionId: maybeSection ?? '' };
    }
  }

  return { slug: DOC_GUIDES[0].slug, sectionId: hashRaw };
}

function renderDocsApp(): void {
  const root = document.getElementById('docs-app');
  if (!root) return;

  const searchIndex = buildSearchIndex(DOC_GUIDES);
  const codeStore = new Map<string, string>();
  const copyTimers = new Map<string, number>();

  const isMac = typeof navigator !== 'undefined' && /mac|iphone|ipad/i.test(navigator.platform);
  const shortcutLabel = isMac ? '⌘K' : 'Ctrl K';

  const initial = parseRouteFromLocation();
  let activeSlug = initial.slug;
  let activeSectionId = initial.sectionId;
  let searchOpen = false;
  let searchResults: SearchResult[] = [];
  let searchActiveIdx = 0;
  let searchPrevFocus: HTMLElement | null = null;
  let drawerPrevFocus: HTMLElement | null = null;
  let cleanupTocSync: (() => void) | null = null;

  const groups: Array<DocGuide['group']> = ['Foundation', 'Data & Security', 'Platform & Ops'];

  const renderSidebarNav = (navId: string) =>
    groups
      .map((group) => {
        const items = DOC_GUIDES.filter((g) => g.group === group);
        return `
          <div class="nav-group">
            <div class="nav-group-title">${group}</div>
            <ul class="nav-list" data-nav-group="${navId}">
              ${items
                .map(
                  (g) => `
                <li>
                  <a
                    href="/${g.slug}"
                    class="nav-item"
                    data-guide-link="${g.slug}"
                    aria-current="${g.slug === activeSlug ? 'page' : 'false'}"
                  >
                    ${escapeHtml(g.shortTitle)}
                  </a>
                  <ul class="nav-sublist" data-sublist-for="${g.slug}" hidden>
                    ${g.sections
                      .map(
                        (sec) => `
                      <li>
                        <a
                          href="/${g.slug}#${escapeHtml(sec.id)}"
                          class="nav-subitem"
                          data-toc-id="${escapeHtml(sec.id)}"
                          data-active="false"
                        >
                          ${escapeHtml(sec.heading)}
                        </a>
                      </li>
                    `
                      )
                      .join('')}
                  </ul>
                </li>
              `
                )
                .join('')}
            </ul>
          </div>
        `;
      })
      .join('');

  root.innerHTML = `
    <header class="docs-header">
      <div class="docs-header-inner">
        <div class="header-left">
          <button type="button" class="btn btn-sm mobile-nav-btn" id="mobile-nav-open" aria-label="Open documentation menu" aria-expanded="false">
            ${MENU_SVG}
          </button>
          <a href="/${DOC_GUIDES[0].slug}" class="brand" data-guide-link="${DOC_GUIDES[0].slug}">
            <img src="/siembox-logo.svg" alt="Siembox" class="brand-logo" width="24" height="24" />
            <span>Siembox</span>
            <span class="brand-scope">Docs</span>
          </a>
        </div>

        <button type="button" class="search-trigger" id="search-open-btn" aria-label="Search documentation">
          <span class="search-trigger-left">
            ${SEARCH_SVG}
            <span class="search-trigger-text">Search documentation</span>
          </span>
          <kbd class="kbd search-trigger-kbd">${shortcutLabel}</kbd>
        </button>

        <nav class="header-links" aria-label="External links">
          <a href="${LINKS.SITE_URL}" target="_blank" rel="noreferrer">siembox.com ↗</a>
          <a href="${LINKS.GITHUB_URL}" target="_blank" rel="noreferrer">GitHub ↗</a>
          <a class="btn btn-primary btn-sm" href="${LINKS.CONSOLE_URL}" target="_blank" rel="noreferrer">Live demo ↗</a>
        </nav>
      </div>
    </header>

    <div class="docs-shell">
      <aside class="docs-sidebar" aria-label="Documentation guides">
        ${renderSidebarNav('desktop')}
      </aside>

      <main class="docs-main" id="docs-main">
        <article class="docs-article" id="docs-article"></article>
      </main>

      <aside class="docs-toc" aria-label="On this page">
        <div class="toc-title">On this page</div>
        <nav class="toc-list" id="docs-toc-list"></nav>
      </aside>
    </div>

    <div class="drawer-backdrop" id="mobile-drawer-backdrop" data-open="false" aria-hidden="true">
      <div class="drawer-panel" id="mobile-drawer" role="dialog" aria-modal="true" aria-label="Documentation navigation">
        <div class="drawer-head">
          <span class="brand">
            <img src="/siembox-logo.svg" alt="Siembox" class="brand-logo" width="22" height="22" />
            <span>Siembox Docs</span>
          </span>
          <button type="button" class="btn btn-sm" id="mobile-nav-close" aria-label="Close navigation menu">
            ${CLOSE_SVG}
          </button>
        </div>
        <div class="drawer-scroll">
          ${renderSidebarNav('mobile')}
        </div>
        <div class="drawer-foot">
          <a class="btn btn-primary" href="${LINKS.CONSOLE_URL}" target="_blank" rel="noreferrer">Live demo ↗</a>
          <a class="btn" href="${LINKS.SITE_URL}" target="_blank" rel="noreferrer">siembox.com ↗</a>
          <a class="btn" href="${LINKS.GITHUB_URL}" target="_blank" rel="noreferrer">GitHub ↗</a>
        </div>
      </div>
    </div>

    <div class="search-backdrop" id="search-backdrop" data-open="false" aria-hidden="true">
      <div class="search-modal" id="search-modal" role="dialog" aria-modal="true" aria-label="Search documentation">
        <div class="search-input-row">
          <span class="search-input-icon">${SEARCH_SVG}</span>
          <label for="docs-search-input" class="sr-only">Search guides, flags, SiQL, and MCP tools</label>
          <input
            id="docs-search-input"
            class="search-input"
            type="search"
            role="combobox"
            aria-expanded="false"
            aria-autocomplete="list"
            aria-controls="search-results"
            autocomplete="off"
            spellcheck="false"
            placeholder="Search guides, flags, SiQL, MCP tools, env vars..."
          />
          <button type="button" class="btn btn-sm" id="search-close-btn" aria-label="Close search">Esc</button>
        </div>
        <div class="search-results" id="search-results" role="listbox" aria-label="Search results"></div>
        <div class="search-foot">
          <span><kbd class="kbd">↑</kbd> <kbd class="kbd">↓</kbd> navigate</span>
          <span><kbd class="kbd">Enter</kbd> open</span>
          <span><kbd class="kbd">Esc</kbd> close</span>
        </div>
      </div>
    </div>
  `;

  const articleEl = root.querySelector<HTMLElement>('#docs-article')!;
  const tocListEl = root.querySelector<HTMLElement>('#docs-toc-list')!;
  const searchModalEl = root.querySelector<HTMLElement>('#search-modal')!;
  const searchOpenBtn = root.querySelector<HTMLButtonElement>('#search-open-btn')!;
  const searchBackdrop = root.querySelector<HTMLElement>('#search-backdrop')!;
  const searchInput = root.querySelector<HTMLInputElement>('#docs-search-input')!;
  const searchCloseBtn = root.querySelector<HTMLButtonElement>('#search-close-btn')!;
  const searchResultsEl = root.querySelector<HTMLElement>('#search-results')!;

  const drawerBackdrop = root.querySelector<HTMLElement>('#mobile-drawer-backdrop')!;
  const drawerPanelEl = root.querySelector<HTMLElement>('#mobile-drawer')!;
  const drawerOpenBtn = root.querySelector<HTMLButtonElement>('#mobile-nav-open')!;
  const drawerCloseBtn = root.querySelector<HTMLButtonElement>('#mobile-nav-close')!;

  const setDrawerOpen = (open: boolean, restoreFocus = true) => {
    const wasOpen = drawerBackdrop.dataset.open === 'true';
    if (open && !wasOpen) {
      drawerPrevFocus = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    }
    drawerBackdrop.dataset.open = String(open);
    drawerBackdrop.setAttribute('aria-hidden', String(!open));
    drawerOpenBtn.setAttribute('aria-expanded', String(open));
    if (open) {
      // Flush visibility change so focus succeeds synchronously on first frame.
      void drawerBackdrop.offsetWidth;
      drawerCloseBtn.focus();
    } else if (wasOpen) {
      if (restoreFocus && drawerPrevFocus && document.contains(drawerPrevFocus)) {
        drawerPrevFocus.focus();
      }
      drawerPrevFocus = null;
    }
  };

  const syncTocActive = (sectionId: string) => {
    activeSectionId = sectionId;
    root.querySelectorAll<HTMLAnchorElement>('a[data-toc-id]').forEach((a) => {
      a.dataset.active = String(a.dataset.tocId === sectionId);
    });
  };

  const bindTocObserver = (guide: DocGuide) => {
    if (cleanupTocSync) {
      cleanupTocSync();
      cleanupTocSync = null;
    }
    const sectionEls = guide.sections
      .map((s) => document.getElementById(s.id))
      .filter((el): el is HTMLElement => el !== null);
    if (sectionEls.length === 0) return;

    syncTocActive(activeSectionId || guide.sections[0].id);

    let rafPending = false;
    const resolveActiveFromScroll = () => {
      rafPending = false;
      const docEl = document.documentElement;
      const atBottom =
        docEl.scrollHeight > window.innerHeight + 16 &&
        window.scrollY + window.innerHeight >= docEl.scrollHeight - 8;
      if (atBottom) {
        syncTocActive(sectionEls[sectionEls.length - 1].id);
        return;
      }
      let current = sectionEls[0].id;
      for (const el of sectionEls) {
        if (el.getBoundingClientRect().top <= 112) {
          current = el.id;
        } else {
          break;
        }
      }
      syncTocActive(current);
    };

    const onScroll = () => {
      if (rafPending) return;
      rafPending = true;
      window.requestAnimationFrame(resolveActiveFromScroll);
    };

    window.addEventListener('scroll', onScroll, { passive: true });
    window.addEventListener('resize', onScroll, { passive: true });
    cleanupTocSync = () => {
      window.removeEventListener('scroll', onScroll);
      window.removeEventListener('resize', onScroll);
    };
  };

  const renderGuide = (slug: string, sectionId = '', pushHistory = false) => {
    const idx = DOC_GUIDES.findIndex((g) => g.slug === slug);
    const guide = DOC_GUIDES[idx >= 0 ? idx : 0];
    activeSlug = guide.slug;
    activeSectionId = sectionId || guide.sections[0]?.id || '';

    document.title = `${guide.title} | Siembox Docs`;

    if (pushHistory) {
      const nextUrl = sectionId ? `/${guide.slug}#${sectionId}` : `/${guide.slug}`;
      try {
        window.history.pushState({ slug: guide.slug, sectionId }, '', nextUrl);
      } catch {
        window.location.hash = sectionId ? `${guide.slug}/${sectionId}` : guide.slug;
      }
    }

    root.querySelectorAll<HTMLAnchorElement>('a[data-guide-link]').forEach((a) => {
      const isCurrent = a.dataset.guideLink === guide.slug;
      a.setAttribute('aria-current', isCurrent ? 'page' : 'false');
    });
    root.querySelectorAll<HTMLElement>('[data-sublist-for]').forEach((ul) => {
      ul.hidden = ul.dataset.sublistFor !== guide.slug;
    });

    for (const timer of copyTimers.values()) window.clearTimeout(timer);
    copyTimers.clear();
    codeStore.clear();
    const codeIdxRef = { n: 0 };

    const sectionsHtml = guide.sections
      .map(
        (sec) => `
      <section class="doc-section" id="${escapeHtml(sec.id)}">
        <h2 class="doc-h2">
          <a class="heading-anchor" href="#${escapeHtml(sec.id)}" data-section-anchor="${escapeHtml(sec.id)}" aria-label="Copy link to ${escapeHtml(sec.heading)}">
            <span>${escapeHtml(sec.heading)}</span>
            <span class="heading-anchor-hash" aria-hidden="true">#</span>
          </a>
        </h2>
        ${sec.blocks.map((b) => renderBlock(b, codeStore, codeIdxRef)).join('')}
      </section>
    `
      )
      .join('');

    const prevGuide = idx > 0 ? DOC_GUIDES[idx - 1] : null;
    const nextGuide = idx >= 0 && idx < DOC_GUIDES.length - 1 ? DOC_GUIDES[idx + 1] : null;

    articleEl.innerHTML = `
      <header class="article-head">
        <h1>${escapeHtml(guide.title)}</h1>
        <p class="article-summary">${renderInlineCode(guide.summary)}</p>
      </header>
      <div class="article-body">
        ${sectionsHtml}
      </div>
      <nav class="article-pager" aria-label="Adjacent guides">
        ${
          prevGuide
            ? `<a class="pager-card" href="/${prevGuide.slug}" data-guide-link="${prevGuide.slug}">
                <span class="pager-dir">Previous</span>
                <span class="pager-title">${escapeHtml(prevGuide.shortTitle)}</span>
              </a>`
            : '<span></span>'
        }
        ${
          nextGuide
            ? `<a class="pager-card pager-next" href="/${nextGuide.slug}" data-guide-link="${nextGuide.slug}">
                <span class="pager-dir">Next</span>
                <span class="pager-title">${escapeHtml(nextGuide.shortTitle)}</span>
              </a>`
            : '<span></span>'
        }
      </nav>
    `;

    tocListEl.innerHTML = guide.sections
      .map(
        (sec) => `
      <a
        class="toc-link"
        href="#${escapeHtml(sec.id)}"
        data-toc-id="${escapeHtml(sec.id)}"
        data-active="${sec.id === activeSectionId}"
      >
        ${escapeHtml(sec.heading)}
      </a>
    `
      )
      .join('');

    bindTocObserver(guide);

    if (sectionId) {
      const target = document.getElementById(sectionId);
      if (target) {
        target.scrollIntoView({ behavior: 'auto', block: 'start' });
        syncTocActive(sectionId);
        return;
      }
    }
    window.scrollTo({ top: 0, behavior: 'auto' });
  };

  const renderSearchResults = (query: string) => {
    searchResults = searchDocs(searchIndex, query);
    searchActiveIdx = 0;

    if (searchResults.length === 0) {
      searchInput.setAttribute('aria-expanded', 'false');
      searchInput.removeAttribute('aria-activedescendant');
      searchResultsEl.innerHTML = `
        <div class="search-empty">
          No matching guides for <code>${escapeHtml(query.trim())}</code>. Try searching for a flag, SiQL clause, or MCP tool name.
        </div>
      `;
      return;
    }

    searchInput.setAttribute('aria-expanded', String(searchOpen));
    searchInput.setAttribute('aria-activedescendant', 'search-opt-0');
    searchResultsEl.innerHTML = searchResults
      .map(
        (res, idx) => `
      <button
        type="button"
        id="search-opt-${idx}"
        role="option"
        aria-selected="${idx === searchActiveIdx}"
        class="search-result-item${idx === searchActiveIdx ? ' active' : ''}"
        data-result-idx="${idx}"
      >
        <div class="search-result-top">
          <span class="search-result-heading">${res.headingHtml}</span>
          <span class="search-result-meta">${escapeHtml(res.entry.guideTitle)}</span>
        </div>
        ${res.snippetHtml ? `<div class="search-result-snippet">${res.snippetHtml}</div>` : ''}
      </button>
    `
      )
      .join('');
  };

  const syncSearchActive = (nextIdx: number) => {
    if (searchResults.length === 0) return;
    searchActiveIdx = (nextIdx + searchResults.length) % searchResults.length;
    searchInput.setAttribute('aria-activedescendant', `search-opt-${searchActiveIdx}`);
    const items = searchResultsEl.querySelectorAll<HTMLButtonElement>('[data-result-idx]');
    items.forEach((el, idx) => {
      const active = idx === searchActiveIdx;
      el.classList.toggle('active', active);
      el.setAttribute('aria-selected', String(active));
      if (active) el.scrollIntoView({ block: 'nearest' });
    });
  };

  const setSearchOpen = (open: boolean) => {
    searchOpen = open;
    searchBackdrop.dataset.open = String(open);
    searchBackdrop.setAttribute('aria-hidden', String(!open));
    if (open) {
      searchPrevFocus = document.activeElement instanceof HTMLElement ? document.activeElement : null;
      renderSearchResults(searchInput.value);
      searchInput.focus();
      searchInput.select();
    } else {
      searchInput.setAttribute('aria-expanded', 'false');
      if (searchPrevFocus && document.contains(searchPrevFocus)) {
        searchPrevFocus.focus();
        searchPrevFocus = null;
      }
    }
  };

  const selectSearchResult = (idx: number) => {
    const picked = searchResults[idx];
    if (!picked) return;
    setSearchOpen(false);
    renderGuide(picked.entry.guideSlug, picked.entry.sectionId, true);
  };

  // Event delegation for guide links, TOC links, and copy buttons
  root.addEventListener('click', (e) => {
    const target = e.target as HTMLElement | null;
    if (!target) return;

    const copyBtn = target.closest<HTMLButtonElement>('[data-copy-id]');
    if (copyBtn) {
      const id = copyBtn.dataset.copyId ?? '';
      const text = codeStore.get(id) ?? '';
      void copyText(text).then((ok) => {
        if (!document.contains(copyBtn)) return;
        copyBtn.textContent = ok ? 'Copied' : 'Copy failed';
        const prev = copyTimers.get(id);
        if (prev !== undefined) window.clearTimeout(prev);
        copyTimers.set(
          id,
          window.setTimeout(() => {
            if (document.contains(copyBtn)) copyBtn.textContent = 'Copy';
            copyTimers.delete(id);
          }, 1400)
        );
      });
      return;
    }

    const resultBtn = target.closest<HTMLButtonElement>('[data-result-idx]');
    if (resultBtn) {
      selectSearchResult(Number(resultBtn.dataset.resultIdx ?? 0));
      return;
    }

    const guideLink = target.closest<HTMLAnchorElement>('a[data-guide-link]');
    if (guideLink && !e.metaKey && !e.ctrlKey && !e.shiftKey && !e.altKey) {
      e.preventDefault();
      setDrawerOpen(false, false);
      renderGuide(guideLink.dataset.guideLink ?? DOC_GUIDES[0].slug, '', true);
      return;
    }

    const tocLink = target.closest<HTMLAnchorElement>('a[data-toc-id], a[data-section-anchor]');
    if (tocLink) {
      e.preventDefault();
      setDrawerOpen(false, false);
      const secId = tocLink.dataset.tocId ?? tocLink.dataset.sectionAnchor ?? '';
      const secEl = document.getElementById(secId);
      if (secEl) {
        secEl.scrollIntoView({ behavior: 'auto', block: 'start' });
        syncTocActive(secId);
        const nextPath = `/${activeSlug}#${secId}`;
        try {
          window.history.replaceState({ slug: activeSlug, sectionId: secId }, '', nextPath);
        } catch {
          // ignore
        }
        if (tocLink.hasAttribute('data-section-anchor')) {
          const shareUrl = `${window.location.origin}${nextPath}`;
          void copyText(shareUrl).then((ok) => {
            if (!ok || !document.contains(tocLink)) return;
            tocLink.dataset.copied = 'true';
            let badge = tocLink.querySelector<HTMLElement>('.heading-anchor-copied');
            if (!badge) {
              badge = document.createElement('span');
              badge.className = 'heading-anchor-copied';
              tocLink.appendChild(badge);
            }
            badge.textContent = 'Copied link';
            const timerKey = `anchor:${secId}`;
            const prev = copyTimers.get(timerKey);
            if (prev !== undefined) window.clearTimeout(prev);
            copyTimers.set(
              timerKey,
              window.setTimeout(() => {
                if (document.contains(tocLink)) {
                  delete tocLink.dataset.copied;
                  badge?.remove();
                }
                copyTimers.delete(timerKey);
              }, 1400)
            );
          });
        }
      }
    }
  });

  searchOpenBtn.addEventListener('click', () => setSearchOpen(true));
  searchCloseBtn.addEventListener('click', () => setSearchOpen(false));
  searchBackdrop.addEventListener('click', (e) => {
    if (e.target === searchBackdrop) setSearchOpen(false);
  });

  searchInput.addEventListener('input', () => {
    renderSearchResults(searchInput.value);
  });

  searchModalEl.addEventListener('keydown', (e) => {
    if (e.key === 'Tab') {
      trapFocus(searchModalEl, e);
    } else if (e.key === 'ArrowDown') {
      e.preventDefault();
      syncSearchActive(searchActiveIdx + 1);
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      syncSearchActive(searchActiveIdx - 1);
    } else if (e.key === 'Enter' && document.activeElement === searchInput) {
      e.preventDefault();
      selectSearchResult(searchActiveIdx);
    } else if (e.key === 'Escape') {
      e.preventDefault();
      setSearchOpen(false);
    }
  });

  drawerPanelEl.addEventListener('keydown', (e) => {
    if (e.key === 'Tab') {
      trapFocus(drawerPanelEl, e);
    }
  });

  drawerOpenBtn.addEventListener('click', () => setDrawerOpen(true));
  drawerCloseBtn.addEventListener('click', () => setDrawerOpen(false));
  drawerBackdrop.addEventListener('click', (e) => {
    if (e.target === drawerBackdrop) setDrawerOpen(false);
  });

  window.addEventListener('keydown', (e: KeyboardEvent) => {
    if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
      e.preventDefault();
      setSearchOpen(!searchOpen);
      return;
    }
    if (e.key === 'Escape') {
      if (searchOpen) {
        e.preventDefault();
        setSearchOpen(false);
        return;
      }
      if (drawerBackdrop.dataset.open === 'true') {
        e.preventDefault();
        setDrawerOpen(false);
        return;
      }
    }
    const t = e.target;
    if (
      t instanceof HTMLElement &&
      (t.tagName === 'INPUT' || t.tagName === 'TEXTAREA' || t.tagName === 'SELECT' || t.isContentEditable)
    ) {
      return;
    }
    if (!e.metaKey && !e.ctrlKey && !e.altKey && e.key === '/') {
      e.preventDefault();
      setSearchOpen(true);
    }
  });

  window.addEventListener('popstate', () => {
    const next = parseRouteFromLocation();
    renderGuide(next.slug, next.sectionId, false);
  });

  renderGuide(activeSlug, activeSectionId, false);
}

renderDocsApp();
