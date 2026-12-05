
function placeDragNoticeAbove(overlay) {
  const notice = document.getElementById('elite-original-drag-notice');
  if (!notice || !matchMedia('(min-width: 1024px)').matches) return;
  const root = overlay.getRootNode();
  if (notice.matches(':popover-open')) notice.hidePopover();
  notice.setAttribute('popover', 'manual');
  notice.showPopover();

  function restoreNotice() {
    if (overlay.matches(':popover-open, :modal')) return;
    overlay.removeEventListener('toggle', restoreNotice);
    overlay.removeEventListener('close', restoreNotice);
    if (root.querySelector('.institute-doc-actions:popover-open, .institute-markdown-dialog:modal')) return;
    if (notice.matches(':popover-open')) notice.hidePopover();
    notice.removeAttribute('popover');
  }

  overlay.addEventListener('toggle', restoreNotice);
  overlay.addEventListener('close', restoreNotice);
}

export function bindDocsActions(article) {
  const page = article.querySelector('#page-content');
  const prompt = page?.querySelector('[data-nosnippet] > p');
  if (!page) return;
  const notice = document.createElement('span');
  notice.setAttribute('role', 'status');
  notice.className = 'sr-only';
  article.append(notice);

  function markdown() {
    const prose = page.querySelector('[data-docs-prose]');
    if (!prose) return renderMarkdown(page).trim();
    const title = page.querySelector('h1');
    return [title ? renderMarkdown(title).trim() : '', renderMarkdown(prose).trim()].filter(Boolean).join('\n\n');
  }

  async function copy(text, button) {
    try {
      await navigator.clipboard.writeText(text);
      notice.textContent = 'Copied to clipboard';
      if (!button) return;
      const isPage = button.getAttribute('aria-label') === 'Copy page';
      const label = isPage ? button.querySelector('span.absolute.inset-0') : null;
      if (label) label.textContent = 'Copied';
      button.dataset.copied = 'true';
      clearTimeout(button.copyTimer);
      button.copyTimer = setTimeout(() => {
        delete button.dataset.copied;
        if (label) label.textContent = 'Copy page';
      }, 2000);
    } catch {
      notice.textContent = 'Clipboard unavailable';
      showMarkdown(text);
    }
  }

  function showMarkdown(text) {
    const dialog = document.createElement('dialog');
    dialog.className = 'institute-markdown-dialog';
    dialog.setAttribute('aria-label', 'View as Markdown');
    const close = document.createElement('button');
    close.type = 'button';
    close.textContent = 'Close';
    const pre = document.createElement('pre');
    pre.textContent = text;
    dialog.append(close, pre);
    close.addEventListener('click', () => dialog.close());
    dialog.addEventListener('close', () => dialog.remove(), { once: true });
    article.append(dialog);
    dialog.showModal();
    placeDragNoticeAbove(dialog);
  }

  function openProvider(url, text) {
    void copy(text);
    window.open(url, '_blank', 'noopener,noreferrer');
  }

  const providers = [
    ['Open in v0', 'https://v0.app/'],
    ['Open in Claude', 'https://claude.ai/new'],
    ['Open in ChatGPT', 'https://chatgpt.com/'],
    ['Open in Cursor', 'https://cursor.com/'],
  ];

  for (const control of page.querySelectorAll('button[aria-label="Copy page"]')) {
    control.addEventListener('click', () => copy(markdown(), control));
  }
  for (const control of page.querySelectorAll('button[aria-label="Copy prompt"]')) {
    const tip = document.createElement('span');
    tip.className = 'institute-copy-tooltip';
    tip.textContent = 'Copied!';
    tip.setAttribute('aria-hidden', 'true');
    control.append(tip);
    control.addEventListener('click', () => copy(prompt?.textContent.trim() || '', control));
  }
  for (const toggle of page.querySelectorAll('button[aria-label^="Open "][data-geist-menu-button]')) {
    const isPage = toggle.getAttribute('aria-label') === 'Open page actions';
    const isPrompt = toggle.getAttribute('aria-label') === 'Open prompt actions';
    if (!isPage && !isPrompt) continue;
    const entries = isPage ? [
      ['Copy page', 'Copy page as Markdown for LLMs', () => copy(markdown())],
      ['View as Markdown', 'Open this page as plain text', () => showMarkdown(markdown())],
      ['Open in v0', 'Ask v0 to help apply this page', () => openProvider(providers[0][1], markdown())],
      ['Ask AI about this page', 'Chat with this page as context', (opener) => {
        void copy(markdown());
        window.UIOverlayManager?.open('ask-ai', { source: 'documentation', opener });
      }],
    ] : providers.map(([name, url]) => [name, '', () => openProvider(url, prompt?.textContent.trim() || '')]);
    attachMenu(article, toggle, entries, isPage);
  }
}

let nextMenuId = 0;
function attachMenu(article, toggle, entries, isPage) {
  const menu = document.createElement('div');
  menu.id = 'institute-doc-actions-' + ++nextMenuId;
  menu.popover = 'auto';
  menu.className = 'institute-doc-actions';
  menu.dataset.menuType = isPage ? 'page' : 'prompt';
  menu.setAttribute('role', 'menu');
  menu.setAttribute('aria-label', toggle.getAttribute('aria-label'));
  toggle.setAttribute('aria-haspopup', 'menu');
  toggle.setAttribute('aria-controls', menu.id);
  toggle.setAttribute('aria-expanded', 'false');
  const items = entries.map(([name, description, action]) => {
    const item = document.createElement('button');
    item.type = 'button';
    item.setAttribute('role', 'menuitem');
    const icon = menuIcon(name);
    const label = document.createElement('span');
    label.textContent = name;
    if (description) {
      const detail = document.createElement('small');
      detail.textContent = description;
      label.append(detail);
    }
    item.append(icon, label);
    item.addEventListener('click', () => {
      menu.hidePopover();
      toggle.focus({ preventScroll: true });
      action(toggle);
    });
    menu.append(item);
    return item;
  });
  article.append(menu);

  function show() {
    menu.showPopover();
    placeDragNoticeAbove(menu);
    const anchor = toggle.getBoundingClientRect();
    const size = menu.getBoundingClientRect();
    menu.style.left = Math.max(8, Math.min(innerWidth - size.width - 8, anchor.right - size.width)) + 'px';
    const top = anchor.bottom + size.height + 6 > innerHeight ? anchor.top - size.height - 6 : anchor.bottom + 6;
    menu.style.top = Math.max(8, top) + 'px';
    toggle.setAttribute('aria-expanded', 'true');
    items[0].focus({ preventScroll: true });
  }

  toggle.addEventListener('click', () => menu.matches(':popover-open') ? menu.hidePopover() : show());
  toggle.addEventListener('keydown', event => {
    if (event.key !== 'ArrowDown' || menu.matches(':popover-open')) return;
    event.preventDefault();
    show();
  });
  menu.addEventListener('toggle', () => {
    const expanded = String(menu.matches(':popover-open'));
    toggle.setAttribute('aria-expanded', expanded);
    toggle.dataset.isOpen = expanded;
    if (expanded === 'false') toggle.removeAttribute('data-state');
    else toggle.dataset.state = 'open';
  });
  menu.addEventListener('keydown', event => {
    if (event.key === 'Escape') {
      event.preventDefault();
      menu.hidePopover();
      toggle.focus({ preventScroll: true });
      return;
    }
    const index = items.indexOf(event.target);
    const next = { ArrowDown: (index + 1) % items.length, ArrowUp: (index - 1 + items.length) % items.length,
      Home: 0, End: items.length - 1 }[event.key];
    if (next === undefined) return;
    event.preventDefault();
    items[next].focus({ preventScroll: true });
  });
}

const docsActionIcons = {
  "Copy page": [
    16,
    "M8.25 2c.14 0 .25.11.25.25V3H10v-.75C10 1.28 9.22.5 8.25.5h-5.5C1.78.5 1 1.28 1 2.25v7.5c0 .97.78 1.75 1.75 1.75H4.5V10H2.75a.25.25 0 0 1-.25-.25v-7.5c0-.14.11-.25.25-.25zm5 4c.14 0 .25.11.25.25v7.5q-.02.23-.25.25h-5.5a.25.25 0 0 1-.25-.25v-7.5a.25.25 0 0 1 .25-.25zm0 9.5c.97 0 1.75-.78 1.75-1.75v-7.5c0-.97-.78-1.75-1.75-1.75h-5.5C6.78 4.5 6 5.28 6 6.25v7.5c0 .97.78 1.75 1.75 1.75z"
  ],
  "View as Markdown": [
    22,
    "M1.25 12.5c0 .69.56 1.25 1.25 1.25h17c.69 0 1.25-.56 1.25-1.25v-9c0-.69-.56-1.25-1.25-1.25h-17c-.69 0-1.25.56-1.25 1.25zM19.5 15h-17A2.5 2.5 0 0 1 0 12.5v-9A2.5 2.5 0 0 1 2.5 1h17A2.5 2.5 0 0 1 22 3.5v9a2.5 2.5 0 0 1-2.5 2.5M4.69 4.5l.3.32L7 7.02l2.01-2.2.3-.32H11v7H9V7.8L7.74 9.18l-.74.8-.74-.8L5 7.8v3.7H3v-7zm10.31 6L12.5 8H15V4.5h2V8h2.5L17 10.5l-1 1z"
  ],
  "Open in v0": [
    16,
    "M6.1 9.46V5.52h1.52v5.03c0 .59-.48 1.07-1.07 1.07-.28 0-.56-.11-.76-.31L0 5.52h2.15zM16 10.1h-1.52V6.6l-3.5 3.5h3.5v1.52h-3.96a2.14 2.14 0 0 1-2.14-2.14V5.52H9.9v3.5l3.5-3.5H9.9V4h3.96C15.04 4 16 4.96 16 6.14z"
  ],
  "Ask AI about this page": [
    16,
    "M8 0c4.42 0 8 3.13 8 7s-3.58 7-8 7q-.68 0-1.33-.1Q6.01 14.5 5 15c-2 1-4 1-4 1s1-1.6 1-3q-.01-.71-.25-1.39l-.16-.42 1.4-.56.09.24a5.26 5.26 0 0 1 .31 3.18 8 8 0 0 0 2.32-1.3l.51-.43.67.1q.54.08 1.11.08c3.78 0 6.5-2.64 6.5-5.5S11.78 1.5 8 1.5 1.5 4.14 1.5 7c0 1.18.44 2.3 1.23 3.21l.16.2.1.22-1.4.56A6.4 6.4 0 0 1 0 7c0-3.87 3.58-7 8-7"
  ],
  "Open in Cursor": [
    16,
    "M14.72 3.79 8.33.09a.7.7 0 0 0-.66 0l-6.4 3.7a.6.6 0 0 0-.27.48v7.46q0 .32.28.48l6.39 3.7c.2.12.46.12.66 0l6.4-3.7q.25-.16.27-.48V4.27q0-.32-.28-.48m-.4.78L8.15 15.28c-.04.07-.15.04-.15-.04V8.23a.4.4 0 0 0-.2-.34L1.75 4.38c-.08-.04-.05-.15.04-.15h12.33c.18 0 .29.19.2.34"
  ],
  "Open in Claude": [
    16,
    "m3.14 10.61 3.15-1.76.05-.15-.05-.09h-.16l-.52-.03-1.8-.05-1.56-.06-1.51-.08-.38-.09L0 7.84l.04-.24.32-.21.45.04 1.02.07 1.1.07 1.63.17h.26l.04-.1-.1-.07-.06-.07-1.57-1.06-1.7-1.12-.9-.65-.48-.33-.24-.3-.1-.67.43-.48.59.04.15.04.6.45 1.27.99 1.66 1.21.24.2.1-.06V5.8l-.1-.18L5.27 4 4.3 2.35l-.43-.7-.11-.4a2 2 0 0 1-.07-.49l.5-.67.27-.09.67.09.28.24.41.94.67 1.48 1.04 2.02.3.6.16.55.06.17h.1v-.1l.1-1.13.15-1.4.15-1.79.06-.5.25-.6.5-.34.39.19.32.46-.05.3-.19 1.22-.37 1.93-.24 1.3h.14l.16-.17.66-.87 1.1-1.37.48-.54.57-.6.36-.3h.7l.5.76-.23.77-.7.9-.6.76-.84 1.13L11 7l.05.08.12-.02 1.9-.4 1.03-.18 1.23-.21.56.25.06.27-.22.53-1.31.33-1.54.3-2.3.54-.02.02.03.04 1.03.1.44.03h1.08l2.02.15.52.34.32.43-.05.32-.81.41-1.1-.26-2.55-.6-.87-.22h-.12v.07l.72.71 1.34 1.2 1.67 1.56.09.38-.22.3-.22-.03-1.47-1.1-.57-.5-1.28-1.08h-.09v.12l.3.43 1.56 2.34.08.72-.11.23-.4.14-.45-.08-.92-1.28-.94-1.44-.76-1.29-.1.05-.45 4.83-.2.24-.5.19-.4-.3-.21-.5.21-.99.26-1.28.21-1.01.2-1.27.1-.42v-.02h-.1L6.9 11.5l-1.46 1.95-1.15 1.23-.27.11-.48-.25.04-.44.27-.39 1.6-2.02.95-1.25.62-.72v-.1h-.04l-4.23 2.73-.75.1-.32-.3.04-.5.15-.16z"
  ],
  "Open in ChatGPT": [
    16,
    "M6.14 5.84v-1.5q-.01-.2.16-.29l3.02-1.74q.63-.35 1.42-.35c1.9 0 3.1 1.47 3.1 3.04l-.01.37-3.14-1.84a.5.5 0 0 0-.57 0zm7.07 5.87v-3.6q0-.32-.29-.5l-3.98-2.3 1.3-.75q.16-.09.32 0L13.6 6.3c.87.51 1.46 1.59 1.46 2.64 0 1.2-.71 2.31-1.84 2.77m-8-3.17-1.3-.76q-.17-.1-.17-.29V4c0-1.7 1.3-2.98 3.06-2.98q1.02.01 1.81.62L5.5 3.44a.5.5 0 0 0-.29.5zM8 10.16 6.14 9.1V6.89L8 5.84 9.86 6.9v2.22zm1.2 4.82q-1.02-.01-1.81-.62l3.12-1.8a.5.5 0 0 0 .29-.5v-4.6l1.31.76q.17.1.16.29V12c0 1.7-1.31 2.98-3.07 2.98m-3.76-3.54L2.4 9.7A3.1 3.1 0 0 1 .95 7.06c0-1.22.73-2.31 1.86-2.77V7.9q0 .34.28.5l3.97 2.3-1.3.74a.3.3 0 0 1-.32 0m-.18 2.6c-1.79 0-3.1-1.35-3.1-3.01q0-.19.03-.38l3.12 1.8q.3.18.57 0l3.98-2.3v1.51q.01.2-.16.29l-3.02 1.74q-.63.35-1.42.35m3.94 1.89a3.96 3.96 0 0 0 3.88-3.17 3.97 3.97 0 0 0 1.59-6.79q.12-.5.12-1a3.96 3.96 0 0 0-5.21-3.76 3.97 3.97 0 0 0-6.66 2.03 3.97 3.97 0 0 0-1.59 6.79q-.12.5-.12 1a3.96 3.96 0 0 0 5.21 3.76c.72.7 1.7 1.14 2.78 1.14"
  ]
};

function menuIcon(name) {
  const [width, shape] = docsActionIcons[name];
  const ns = 'http://www.w3.org/2000/svg';
  const icon = document.createElementNS(ns, 'svg');
  icon.setAttribute('viewBox', '0 0 ' + width + ' 16');
  icon.setAttribute('width', String(width));
  icon.setAttribute('height', '16');
  icon.setAttribute('aria-hidden', 'true');
  const path = document.createElementNS(ns, 'path');
  path.setAttribute('fill', 'currentColor');
  path.setAttribute('d', shape);
  icon.append(path);
  return icon;
}

function renderMarkdown(node) {
  if (node.nodeType === Node.TEXT_NODE) return node.nodeValue;
  if (node.nodeType !== Node.ELEMENT_NODE ||
      node.matches('button, svg, [hidden], [aria-hidden="true"], [data-exclude-from-llms]')) return '';
  const tag = node.tagName;
  if (tag === 'PRE') {
    const text = node.textContent.trimEnd();
    const fence = '\x60'.repeat(Math.max(3, ...Array.from(text.matchAll(/\x60+/g), m => m[0].length + 1)));
    return '\n\n' + fence + '\n' + text + '\n' + fence + '\n\n';
  }
  const text = [...node.childNodes].map(renderMarkdown).join('');
  if (/^H[1-6]$/.test(tag)) return '\n\n' + '#'.repeat(Number(tag[1])) + ' ' + text.trim() + '\n\n';
  if (tag === 'P') return text.trim() + '\n\n';
  if (tag === 'LI') return '- ' + text.trim() + '\n';
  if (tag === 'CODE') return '\x60' + text + '\x60';
  if (tag === 'STRONG' || tag === 'B') return '**' + text + '**';
  if (tag === 'BR') return '\n';
  if (tag === 'A' && text.trim() && node.getAttribute('href')) return '[' + text.trim() + '](' + node.getAttribute('href') + ')';
  return text;
}

