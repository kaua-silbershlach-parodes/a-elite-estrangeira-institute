import { configureDocsSpa } from './canonical-docs-spa.js';

const frame = document.getElementById('canonical-docs');
const shell = document.documentElement;
const preference = matchMedia('(prefers-color-scheme: dark)');
let documentRoot;
let captureRoot;

function syncTheme() {
  if (!documentRoot) return;
  const dark = shell.matches('.dark, .dark-theme') ||
    (!shell.matches('.light, .light-theme') && preference.matches);
  documentRoot.classList.toggle('dark-theme', dark);
  documentRoot.classList.toggle('light-theme', !dark);
  documentRoot.style.colorScheme = dark ? 'dark' : 'light';
  const theme = getComputedStyle(shell);
  documentRoot.style.setProperty('--institute-docs-background', dark ? '#000' : '#fff');
  documentRoot.style.setProperty('--institute-docs-width',
    theme.getPropertyValue('--ds-page-width-with-margin').trim());
  documentRoot.style.removeProperty('background-color');
  if (!captureRoot) return;
  captureRoot.className = 'institute-docs-capture ' + documentRoot.className;
  captureRoot.toggleAttribute('data-institute-ask-ai-open', shell.hasAttribute('data-ask-ai-open'));
  captureRoot.style.colorScheme = documentRoot.style.colorScheme;
  const source = frame.contentWindow.getComputedStyle(documentRoot);
  for (const name of source) {
    if (name.startsWith('--')) captureRoot.style.setProperty(name, source.getPropertyValue(name));
  }
  captureRoot.style.color = source.color;
  captureRoot.style.fontFamily = 'GeistSans, system-ui, sans-serif';
}

function redactSidebar(pane, preservedItem) {
  const startHeading = [...pane.querySelectorAll('[class*="text-label-13"]')].find(element => element.textContent.trim() === 'Start');
  const titles = 'h1, h2, h3, h4, [class*="text-label-13"], a, button';
  const descriptions = 'p, [data-description], [class*="description" i]';
  const texts = pane.ownerDocument.createTreeWalker(pane, NodeFilter.SHOW_TEXT);
  for (let text = texts.nextNode(); text; text = texts.nextNode()) {
    if (!text.nodeValue.trim() || text.parentElement.closest('svg, script, style') ||
        preservedItem?.contains(text) || startHeading?.contains(text)) continue;
    if (text.parentElement.closest('[data-slot="badge-label"]') && /^new$/i.test(text.nodeValue.trim())) {
      text.nodeValue = 'Novo';
      continue;
    }
    if (text.parentElement.closest(descriptions)) text.nodeValue = 'Redacted description';
    else if (text.parentElement.closest(titles)) text.nodeValue = 'Redacted title';
  }
  for (const item of pane.querySelectorAll('a, button')) {
    if (item === preservedItem) continue;
    if (item.hasAttribute('title')) item.title = 'Redacted title';
    if (item.matches('a[aria-label]')) item.setAttribute('aria-label', 'Redacted title');
    if (item.hasAttribute('aria-description')) item.setAttribute('aria-description', 'Redacted description');
  }
}

const commanderProviders = ['Muse', 'ChatGPT', 'Grok', 'Claude', 'DeepSeek', 'Gemini', 'NotebookLM'];

const sidebarSubmenus = {
  "fundamentals": commanderProviders.length,
  "frameworks": 31,
  "ai-gateway": 130,
  "ai-gateway/token-pass": 5,
  "chat-sdk": 17,
  "mcp": 6,
  "connect": 31,
  "board": 17,
  "agent-harnesses": 12,
  "agent-resources": 29,
  "functions": 31,
  "routing-middleware": 4,
  "schedules": 21,
  "queues": 9,
  "daemons": 5,
  "workflows": 4,
  "sandbox": 25,
  "drives": 6,
  "container-registry": 6,
  "projects": 13,
  "git": 7,
  "cli": 98,
  "monorepos": 98,
  "builds": 7,
  "ci": 9,
  "deployments": 22,
  "domains": 24,
  "platforms": 22,
  "routing": 8,
  "cdn": 29,
  "microfrontends": 9,
  "storage": 26,
  "integrations": 37,
  "agent": 15,
  "services": 6,
  "observability": 48,
  "vercel-toolbar": 16,
  "flags": 16,
  "rolling-releases": 2,
  "vercel-firewall": 21,
  "botid": 7,
  "deployment-protection": 14,
  "kms": 10,
  "passport": 8,
  "rbac": 27,
  "networking": 16,
  "security": 8,
  "pricing": 27,
  "plans": 8,
  "limits": 2,
  "project-configuration": 10,
  "build-output-api": 6,
  "webhooks": 2,
  "checks": 3
};

function markPendingLink(link) {
  link.removeAttribute('href');
  link.removeAttribute('target');
  link.removeAttribute('rel');
  link.setAttribute('role', 'link');
  link.setAttribute('aria-disabled', 'true');
  link.tabIndex = 0;
  link.classList.add('institute-pending-link');
}

function configureSidebar(doc, navigate) {
  const nav = doc.querySelector('[data-sidebar-nav]');
  const source = nav?.querySelector('[data-sidebar-pane]');
  if (!source) return;
  const viewport = source.parentElement;
  const linkStyle = source.querySelector('a[class*="hover:bg-gray-100"]').className;
  let panel;
  let activeTrigger;
  let highlight;
  let selectedPath;
  let selectedIndex;
  const triggers = new Map();

  function updateHighlight(container) {
    if (!highlight) return;
    const items = [...container.querySelectorAll('a, button')];
    highlight.items.splice(0, highlight.items.length, ...items);
    highlight.current?.removeAttribute('data-context-highlight-active');
    highlight.current = null;
    viewport.dataset.contextHighlightVisible = 'false';
    for (const item of items) item.dataset.slidingHighlightItem = 'true';
  }

  function reveal(element, direction) {
    if (!frame.contentWindow.matchMedia('(prefers-reduced-motion: reduce)').matches) {
      element.animate([
        { translate: direction + 'px', opacity: 0, filter: 'blur(2px)' },
        { translate: '0', opacity: 1, filter: 'none' },
      ], { duration: 200, easing: 'ease' });
    }
    nav.scrollTop = 0;
  }

  function open(trigger, path, size, arrow) {
    if (activeTrigger === trigger && panel?.isConnected) {
      updateSelection();
      return;
    }
    if (panel?.isConnected) {
      panel.remove();
      activeTrigger.setAttribute('aria-expanded', 'false');
    }
    source.hidden = true;
    activeTrigger = trigger;
    trigger.setAttribute('aria-expanded', 'true');
    panel = doc.createElement('div');
    panel.id = 'institute-sidebar-submenu';
    panel.className = 'flex flex-col gap-1 px-2';
    const back = doc.createElement('button');
    back.type = 'button';
    back.className = trigger.className;
    back.setAttribute('aria-label', 'Back to all documentation sections');
    arrow.style.transform = 'rotate(180deg)';
    back.append(arrow, path === 'fundamentals' ? 'Commander AI' : 'Redacted title');
    const list = doc.createElement('ul');
    list.className = 'list-none m-0 p-0';
    for (let index = 0; index < size; index++) {
      const item = doc.createElement('li');
      const label = doc.createElement('a');
      label.className = linkStyle;
      markPendingLink(label);
      label.removeAttribute('aria-disabled');
      label.href = '#';
      label.dataset.docsIndex = index;
      label.addEventListener('click', event => {
        event.preventDefault();
        navigate(path, index);
      });
      label.textContent = path === 'fundamentals' ? commanderProviders[index] : 'Redacted title';
      if (path === 'sandbox' && index === 12) {
        const badge = doc.querySelector('[data-sidebar-nav] [data-slot="badge-label"]');
        if (badge) label.append(badge.parentElement.cloneNode(true));
      }
      item.append(label);
      list.append(item);
    }
    panel.append(back, list);
    viewport.append(panel);
    updateSelection();
    updateHighlight(panel);
    reveal(panel, 8);
    back.focus({ preventScroll: true });
    back.addEventListener('click', () => {
      panel.remove();
      source.hidden = false;
      updateHighlight(source);
      activeTrigger.setAttribute('aria-expanded', 'false');
      reveal(source, -8);
      activeTrigger.focus({ preventScroll: true });
    });
  }

  const homeItem = source.querySelector('a[href$="/docs/getting-started-with-vercel"]');
  homeItem?.classList.replace('text-gray-1000', 'text-gray-900');
  homeItem?.classList.remove('active:bg-gray-300');
  homeItem?.classList.add('hover:bg-gray-100', 'hover:text-gray-1000');
  redactSidebar(source, homeItem);
  for (const link of source.querySelectorAll('a')) {
    const path = new URL(link.href).pathname.replace(/^\/docs\//, '');
    const size = sidebarSubmenus[path];
    const arrow = link.querySelector('svg');
    if (!size || !arrow) {
      markPendingLink(link);
      link.removeAttribute('aria-disabled');
      link.href = '#';
      link.dataset.docsPath = path;
      link.addEventListener('click', event => {
        event.preventDefault();
        navigate(path);
      });
      arrow?.remove();
      continue;
    }
    const trigger = doc.createElement('button');
    trigger.type = 'button';
    trigger.className = link.className + ' w-full border-0 bg-transparent text-left';
    trigger.setAttribute('aria-controls', 'institute-sidebar-submenu');
    trigger.setAttribute('aria-expanded', 'false');
    if (path === 'fundamentals') link.querySelector('span').textContent = 'Commander AI';
    trigger.append(...link.childNodes);
    link.replaceWith(trigger);
    triggers.set(path, () => open(trigger, path, size, arrow.cloneNode(true)));
    trigger.dataset.docsPath = path;
    trigger.addEventListener('click', () => navigate(path));
  }

  highlight = window.AEliteSlidingHighlight?.register(viewport, source.querySelectorAll('a, button'), 'sidebar');
  viewport.addEventListener('pointerover', (event) => {
    if (event.pointerType === 'touch') return;
    const item = event.target.closest('a, button');
    if (!item || event.relatedTarget && item.contains(event.relatedTarget)) return;
    window.AEliteSound?.playHover();
  });

  function updateSelection() {
    for (const item of source.querySelectorAll('[data-docs-path]')) {
      item.classList.remove('bg-gray-200');
      if (item.dataset.docsPath === selectedPath) item.setAttribute('aria-current', 'page');
      else item.removeAttribute('aria-current');
    }
    if (!panel?.isConnected) return;
    for (const item of panel.querySelectorAll('[data-docs-index]')) {
      if (activeTrigger.dataset.docsPath === selectedPath && Number(item.dataset.docsIndex) === selectedIndex) {
        item.setAttribute('aria-current', 'page');
      } else item.removeAttribute('aria-current');
    }
  }

  return (path, index) => {
    selectedPath = path;
    selectedIndex = index;
    if (triggers.has(path)) triggers.get(path)();
    else if (panel?.isConnected) panel.querySelector('button').click();
    updateSelection();
  };
}


function mountCapture(main, links, rules) {
  const mount = document.createElement('div');
  mount.id = 'canonical-docs-content';
  const shadow = mount.attachShadow({mode: 'open'});
  captureRoot = document.createElement('div');
  captureRoot.lang = 'en';
  frame.before(mount);

  function updateInset() {
    const height = document.querySelector('header')?.getBoundingClientRect().height || 0;
    mount.style.setProperty('--institute-sticky-top', height + 'px');
    mount.style.setProperty('--institute-docs-viewport', 'calc(100dvh - ' + height + 'px)');
  }

  window.addEventListener('resize', updateInset);
  updateInset();
  shadow.append(...links, rules, captureRoot);
  const container = main.parentElement.cloneNode(false);
  container.append(main);
  captureRoot.append(container);
  frame.style.cssText = 'position:absolute;width:100%;height:0;visibility:hidden;pointer-events:none;border:0';
  frame.setAttribute('aria-hidden', 'true');
  syncTheme();
}

function setEnglishBrand(doc, main) {
  const replaceBrand = (value) => value.split(/(`[^`]*`)/g)
    .map((part, index) => index % 2 ? part : part.replace(/\bVercel\b/g, 'Elite')).join('');
  doc.documentElement.lang = 'en';
  doc.title = replaceBrand(doc.title);
  frame.title = doc.title;
  const walker = doc.createTreeWalker(main, NodeFilter.SHOW_TEXT);
  for (let node = walker.nextNode(); node; node = walker.nextNode()) {
    if (!node.parentElement.closest('pre, code, kbd, script, style')) {
      node.nodeValue = replaceBrand(node.nodeValue);
    }
  }
  for (const element of main.querySelectorAll('[title], [aria-label]')) {
    for (const attribute of ['title', 'aria-label']) {
      if (element.hasAttribute(attribute)) {
        element.setAttribute(attribute, replaceBrand(element.getAttribute(attribute)));
      }
    }
  }
}

function connectArticleControls(main) {
  const lifecycle = new AbortController();
  const { signal } = lifecycle;
  const inset = () => (document.querySelector('header')?.getBoundingClientRect().height || 0) + 16;
  const contents = main.querySelector('aside[aria-labelledby="toc-heading"]');
  const entries = [...(contents?.querySelectorAll('li > a[href^="#"]') ?? [])].flatMap((link) => {
    const target = main.querySelector('#' + CSS.escape(link.hash.slice(1)));
    if (!target) return [];
    link.parentElement.classList.remove('text-gray-1000', 'font-medium', 'after:absolute',
      'after:left-0', 'after:top-1', 'after:bottom-1', 'after:w-px', 'after:bg-gray-1000', 'after:content-[""]');
    link.parentElement.classList.add('text-gray-900');
    return [{ link, target: target.closest('[data-components-heading]') || target }];
  });

  let active;
  let scheduled = false;
  function updateContents() {
    scheduled = false;
    const edge = inset() + 2;
    const entry = entries.findLast(({ target }) => target.getBoundingClientRect().top <= edge);
    if (active === entry) return;
    active?.link.removeAttribute('aria-current');
    entry?.link.setAttribute('aria-current', 'location');
    active = entry;
  }

  function queueContents() {
    if (scheduled) return;
    scheduled = true;
    window.requestAnimationFrame(updateContents);
  }

  function scrollToSection(target) {
    const scroller = document.scrollingElement;
    const top = scroller.scrollTop + target.getBoundingClientRect().top - inset();
    scroller.scrollTo({ top, behavior: 'instant' });
    queueContents();
  }

  for (const { link, target } of entries) {
    const activate = (event) => {
      if (event.type === 'keydown' && event.key !== 'Enter') return;
      event.preventDefault();
      scrollToSection(target);
    };
    link.addEventListener('click', activate);
    link.addEventListener('keydown', activate);
  }

  main.addEventListener('click', (event) => {
    if (event.defaultPrevented) return;
    const link = event.target.closest('a[href^="#"]');
    const href = link?.getAttribute('href');
    const target = href && main.querySelector('#' + CSS.escape(href.slice(1)));
    if (!target) return;
    event.preventDefault();
    scrollToSection(target.closest('[data-components-heading]') || target);
  }, { signal });

  for (const button of main.querySelectorAll('button')) {
    if (button.textContent.trim() !== 'Show more') continue;
    const card = button.closest('.relative.isolate');
    const prompt = card?.querySelector('[data-nosnippet]');
    const label = button.querySelector('span');
    if (!prompt || !label) continue;
    const fade = prompt.querySelector(':scope > .pointer-events-none');
    button.setAttribute('aria-expanded', 'false');
    button.addEventListener('click', () => {
      const expanded = button.getAttribute('aria-expanded') === 'false';
      button.setAttribute('aria-expanded', String(expanded));
      prompt.classList.toggle('max-h-12', !expanded);
      if (fade) fade.hidden = expanded;
      label.textContent = expanded ? 'Show less' : 'Show more';
      queueContents();
    });
  }

  window.addEventListener('scroll', queueContents, { passive: true, signal });
  window.addEventListener('resize', queueContents, { signal });
  const sizeObserver = new ResizeObserver(queueContents);
  sizeObserver.observe(main);
  queueContents();
  return () => {
    lifecycle.abort();
    sizeObserver.disconnect();
  };
}

function connectCapture() {
  const doc = frame.contentDocument;
  if (doc?.readyState !== 'complete' || doc.URL === 'about:blank' ||
      doc.documentElement === documentRoot) return;
  if (!doc.querySelector('#marketing-header')) {
    frame.removeAttribute('data-loading');
    return;
  }
  documentRoot = doc.documentElement;
  const captureStyle = doc.createElement('style');
  captureStyle.textContent = `
    :host { display: block; }

    .institute-doc-actions {
      position: fixed;
      inset: auto;
      margin: 0;
      width: min(240px, calc(100vw - 16px));
      max-width: calc(100vw - 16px);
      padding: 6px;
      border: 1px solid var(--ds-gray-alpha-400);
      border-radius: 12px;
      color: var(--ds-gray-1000);
      background: var(--ds-background-100);
      box-shadow: var(--ds-shadow-menu);
    }
    .institute-doc-actions[data-menu-type="page"] { width: min(320px, calc(100vw - 16px)); }
    .institute-doc-actions button {
      display: grid;
      grid-template-columns: 20px minmax(0, 1fr);
      align-items: center;
      gap: 12px;
      min-height: 36px;
      width: 100%;
      padding: 7px 9px;
      text-align: left;
      border: 0;
      border-radius: 6px;
      background: transparent;
      color: inherit;
      cursor: pointer;
    }
    .institute-doc-actions[data-menu-type="page"] button { min-height: 56px; }
    .institute-doc-actions button:is(:hover, :focus-visible) { background: var(--ds-gray-100); }
    .institute-doc-actions small { display: block; color: var(--ds-gray-900); }
    .institute-markdown-dialog {
      width: min(48rem, 92vw);
      max-height: 80dvh;
      padding: 16px;
      border: 1px solid var(--ds-gray-alpha-400);
      border-radius: 12px;
      color: var(--ds-gray-1000);
      background: var(--ds-background-100);
      overscroll-behavior: contain;
    }
    .institute-markdown-dialog::backdrop { background: rgb(0 0 0 / 40%); }
    .institute-markdown-dialog pre { white-space: pre-wrap; overflow-wrap: anywhere; }
    button[aria-label="Copy page"][data-copied="true"] svg:first-child {
      opacity: 0; scale: .75;
    }
    button[aria-label="Copy page"][data-copied="true"] svg:nth-child(2) {
      opacity: 1; scale: 1;
    }
    button[aria-label="Copy prompt"][data-copied="true"] .relative.size-4 > div:first-child {
      opacity: 1; scale: 1;
    }
    button[aria-label="Copy prompt"][data-copied="true"] .relative.size-4 > div:nth-child(2) {
      opacity: 0; scale: .5;
    }
    .commander-provider {
      position: relative;
      min-height: 420px;
      height: min(64vh, 760px);
      margin-block: 0 32px;
      border: 1px solid var(--ds-gray-400);
      background: var(--ds-background-100);
      color: var(--ds-gray-900);
      padding: 12px;
    }
    .commander-provider-status { margin: 0; }
    .institute-copy-tooltip {
      display: none;
      position: absolute;
      left: 50%;
      bottom: calc(100% + 8px);
      translate: -50%;
      padding: 4px 8px;
      border-radius: 6px;
      background: var(--ds-gray-1000);
      color: var(--ds-background-100);
      white-space: nowrap;
      pointer-events: none;
      z-index: 5;
    }
    button[data-copied="true"] > .institute-copy-tooltip { display: block; }


    #marketing-header, footer, div:has(> footer) { display: none !important; }
    aside[aria-labelledby="toc-heading"] li:has(> a[aria-current="location"]) {
      color: var(--ds-gray-1000);
      font-weight: 500;
    }
    aside[aria-labelledby="toc-heading"] li:has(> a[aria-current="location"])::after {
      content: '';
      position: absolute;
      inset: 4px auto 4px 0;
      width: 1px;
      background: var(--ds-gray-1000);
    }
    [data-sidebar-nav] [aria-current="page"] {
      background-color: var(--ds-gray-200) !important;
      color: var(--ds-gray-1000);
    }
    [data-sidebar-nav] .institute-pending-link {
      cursor: pointer;
    }
    [data-sidebar-nav] .institute-pending-link:focus-visible {
      outline: 2px solid var(--ds-focus-color);
      outline-offset: -2px;
    }
    :root { --header-height: 0px !important; overflow: hidden !important; }
    body { margin: 0 !important; min-height: 0 !important; overflow: hidden !important; }
    .FPY_ma_main, .FPY_ma_wrapper { min-height: var(--institute-docs-viewport, 0px) !important; }
    :root, body { scrollbar-gutter: auto !important; }
    .institute-docs-capture,
    .institute-docs-capture .FPY_ma_main,
    .institute-docs-capture .FPY_ma_wrapper {
      background-color: var(--institute-docs-background) !important;
    }
    main.FPY_ma_main > .FPY_ma_wrapper {
      max-width: var(--institute-docs-width, var(--ds-page-width-with-margin)) !important;
      margin-inline: auto !important;
    }
    .FPY_ma_main { margin-block-end: 0 !important; border-block-end: 0 !important; }
    @media (min-width: 1024px) {
      .FPY_ma_wrapper > div:first-child,
      .FPY_ma_wrapper > aside[aria-labelledby="toc-heading"] {
        position: sticky !important;
        align-self: flex-start;
        top: var(--institute-sticky-top) !important;
        height: var(--institute-docs-viewport) !important;
      }
      .FPY_ma_wrapper > aside[aria-labelledby="toc-heading"] {
        top: calc(var(--institute-sticky-top) + 24px) !important;
        margin-block-start: 24px;
        height: calc(var(--institute-docs-viewport) - 24px) !important;
      }
    }
    @media (max-width: 1023px) {
      .FPY_ma_wrapper > aside[aria-labelledby="toc-heading"] {
        display: block !important;
        position: static !important;
        width: auto;
        max-width: none;
        height: auto !important;
        margin: 16px var(--geist-page-margin) 0;
        order: 0;
      }
    }
    @media (width < 2300px) {
      [data-institute-ask-ai-open] .FPY_ma_wrapper > aside[aria-labelledby="toc-heading"] {
        display: none !important;
      }
    }
  `;
  const hoverStyle = doc.createElement('link');
  hoverStyle.rel = 'stylesheet';
  hoverStyle.href = new URL('./src/css/navigation-hover-original.css', import.meta.url).href;
  const docsStyle = document.createElement('link');
  docsStyle.rel = 'stylesheet';
  docsStyle.href = new URL('./canonical-docs/assets/site.css', import.meta.url).href;
  const styles = [docsStyle, hoverStyle];
  const styleReady = Promise.all(styles.map((style) => new Promise((resolve) => {
    style.addEventListener('load', resolve, { once: true });
    style.addEventListener('error', resolve, { once: true });
  })));
  const main = doc.querySelector('main');
  for (const anchor of doc.querySelectorAll('main a[href]')) {
    if (anchor.closest('[data-sidebar-nav]')) continue;
    if (anchor.hash && anchor.hostname === 'vercel.com' &&
        anchor.pathname === '/docs/getting-started-with-vercel' &&
        doc.getElementById(anchor.hash.slice(1))) {
      anchor.href = anchor.hash;
    }
    else if (/^https?:/.test(anchor.getAttribute('href'))) {
      anchor.target = '_blank';
      anchor.rel = 'noopener noreferrer';
    }
  }
  setEnglishBrand(doc, main);
  for (const element of main.querySelectorAll('script, iframe, object, embed')) element.remove();
  for (const element of main.querySelectorAll('*')) {
    for (const { name, value } of [...element.attributes]) {
      if (name.startsWith('on') || name === 'srcdoc' || name === 'action' || name === 'formaction' ||
          /^(?:href|src|xlink:href)$/i.test(name) && /^\s*(?:javascript|vbscript):/i.test(value)) {
        element.removeAttribute(name);
      }
    }
  }
  for (const element of main.querySelectorAll('[src], [href], [poster]')) {
    for (const name of ['src', 'href', 'poster']) {
      const value = element.getAttribute(name);
      if (value && !value.startsWith('#')) element.setAttribute(name, new URL(value, doc.baseURI).href);
    }
  }
  const spa = configureDocsSpa(main, sidebarSubmenus, connectArticleControls, commanderProviders);
  spa.setSidebar(configureSidebar(doc, spa.navigate));
  mountCapture(main, styles, captureStyle);
  spa.revealLocation();
  const siteReady = shell.classList.contains('site-ready') ? Promise.resolve() :
    new Promise((resolve) => window.addEventListener('site:ready', resolve, { once: true }));
  const fontAssets = [
    ['GeistSans', 'Geist_Variable-s.p.2wz-lhd5-5z0---018cdd6a.woff2'],
    ['Geist Mono', '07a39a8a4660cc7c.p.1v5bejj26fx9h--e7a4787b.woff2'],
  ];
  const fontsReady = Promise.all(fontAssets.map(async ([family, filename]) => {
    const url = new URL('./canonical-docs/assets/media/' + filename, import.meta.url);
    try {
      const face = await new FontFace(family, 'url(' + url.href + ')', { weight: '100 900' }).load();
      document.fonts.add(face);
    } catch {
      // The system font keeps the documentation legible if an asset fails.
    }
  }));
  Promise.all([siteReady, styleReady, fontsReady]).then(() => {
    window.requestAnimationFrame(() => {
      if (!window.location.hash) document.scrollingElement.scrollTo({ top: 0, behavior: 'instant' });
        frame.removeAttribute('data-loading');
    });
  });
}

if (!window.location.hash) history.scrollRestoration = 'manual';
frame.addEventListener('load', connectCapture);
new MutationObserver(syncTheme).observe(shell, { attributes: true, attributeFilter: ['class', 'style', 'data-ask-ai-open'] });
preference.addEventListener('change', syncTheme);
connectCapture();

