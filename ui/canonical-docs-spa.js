import { bindDocsActions } from './canonical-docs-actions.js';
import { mountCommanderProvider } from './commander-provider.js';

const homeRoute = 'getting-started-with-vercel';
const routePrefix = '#docs/';
const redactedTitle = 'Redacted title';
const redactedDescription = 'Redacted description';

export function configureDocsSpa(main, submenus, bindArticle, commanderProviders) {
  const wrapper = main.querySelector('.FPY_ma_wrapper');
  const [home, fundamentals, ...extra] = [...wrapper.children].filter(node => node.classList.contains('_6uRq_q_content'));
  const [homeToc, fundamentalsToc, ...extraTocs] = wrapper.querySelectorAll(':scope > aside[aria-labelledby="toc-heading"]');
  const templates = new Map([[homeRoute, [home, homeToc]]]);
  fundamentals?.remove();
  fundamentalsToc?.remove();
  const legacySlugs = {
    'fundamentals/infrastructure': 'fundamentals/chatgpt',
    'fundamentals/builds': 'fundamentals/grok',
    'fundamentals/what-is-compute': 'fundamentals/claude',
  };
  const routes = new Map();
  for (const link of main.querySelectorAll('[data-sidebar-pane] a[href]')) {
    const path = new URL(link.href).pathname.replace(/^\/docs\/?/, '') || homeRoute;
    const size = submenus[path] || 1;
    for (let index = 0; index < size; index++) {
      const provider = path === 'fundamentals' ? commanderProviders[index] : null;
      const slug = index === 0 ? path : path + '/' + (provider ? provider.toLowerCase() : 'topic-' + (index + 1));
      const title = provider || (slug === homeRoute ? 'Getting started with Elite' : redactedTitle);
      routes.set(slug, { path, index, title, slug, provider });
    }
  }
  const ordered = [...routes.values()];
  const articleSlot = document.createComment('docs article');
  const tocSlot = document.createComment('docs contents');
  home.before(articleSlot);
  homeToc.before(tocSlot);
  for (const [article, toc] of templates.values()) {
    article?.remove();
    toc?.remove();
  }
  for (const node of [...extra, ...extraTocs]) node.remove();
  let shown = [];
  let cleanup = () => {};
  let selectSidebar = () => {};
  let current;

  function slugAt(path, index = 0) {
    return ordered.find(route => route.path === path && route.index === index)?.slug;
  }

  function setSidebar(callback) {
    selectSidebar = callback;
  }

  function navigate(path, index = 0) {
    const slug = slugAt(path, index);
    if (!slug) return;
    if (location.hash !== routePrefix + slug) history.pushState(history.state, '', routePrefix + slug);
    render(slug, true);
  }

  function render(slug, scroll) {
    const route = routes.get(legacySlugs[slug] || slug) || routes.get(homeRoute);
    if (!route) return;
    if (current?.slug === route.slug) {
      selectSidebar(route.path, route.index);
      return;
    }
    current = route;
    cleanup();
    for (const node of shown) node.remove();

    const [articleSource, tocSource] = templates.get(route.slug) || templates.get(homeRoute);
    const article = articleSource.cloneNode(true);
    const toc = tocSource.cloneNode(true);
    article.style.removeProperty('display');
    toc.style.removeProperty('display');

    let disposeProvider = () => {};
    if (!templates.has(route.slug)) {
      const content = article.querySelector('#page-content');
      const updated = [...content.children].find(element => element.textContent.startsWith('Last updated'));
      if (updated) updated.textContent = 'Last updated December 4, 2026';

      if (route.provider) {
        content.replaceChildren();
        disposeProvider = mountCommanderProvider(content, route.provider);
      } else {
        const title = content.querySelector('h1');
        title.querySelector('.rvMliW_title').textContent = route.title;
        const heading = content.querySelector('h2');
        heading.querySelector('.rvMliW_target').id = 'overview';
        heading.querySelector('.rvMliW_title').textContent = 'Overview';
        for (const link of heading.querySelectorAll('a')) link.href = '#overview';
        const note = document.createElement('p');
        note.textContent = redactedDescription;
        content.replaceChildren(title.parentElement, heading.parentElement, note);

        const row = toc.querySelector('li');
        const link = row.querySelector('a');
        row.id = 'toc_overview';
        link.href = '#overview';
        link.title = 'Overview';
        link.textContent = 'Overview';
        row.parentElement.replaceChildren(row);
      }
      if (updated) content.append(updated);
    }

    const position = ordered.indexOf(route);
    for (const [direction, neighbor] of [['previous', ordered[position - 1]], ['next', ordered[position + 1]]]) {
      const link = article.querySelector('[data-testid="bottomnav/' + direction + '"]');
      if (!link) continue;
      if (!neighbor) {
        link.hidden = true;
        continue;
      }
      link.href = routePrefix + neighbor.slug;
      link.querySelector('.P3AUTG_title').textContent = neighbor.title;
      link.addEventListener('click', event => {
        if (event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return;
        event.preventDefault();
        navigate(neighbor.path, neighbor.index);
      });
    }

    articleSlot.after(article);
    if (!route.provider) tocSlot.after(toc);
    shown = [article, toc];
    const disposeArticle = bindArticle(main);
    cleanup = () => {
      disposeArticle();
      disposeProvider();
    };
    bindFeedback(article);
    bindDocsActions(article);
    selectSidebar(route.path, route.index);
    if (scroll) document.scrollingElement.scrollTo({ top: 0, behavior: 'instant' });
  }

  function revealLocation(scroll = false) {
    render(location.hash.startsWith(routePrefix) ? location.hash.slice(routePrefix.length) : homeRoute, scroll);
  }
  window.addEventListener('popstate', () => revealLocation(true));
  window.addEventListener('hashchange', () => revealLocation(true));
  return { navigate, setSidebar, revealLocation };
}

function bindFeedback(article) {
  const input = article.querySelector('#feedback-textarea');
  const form = input?.form;
  if (!form) return;
  const body = form.parentElement;
  const box = body.parentElement;
  const reactions = [...box.querySelectorAll('button[role="radio"]')];
  const error = document.createElement('p');
  error.className = 'text-label-12';
  error.style.color = 'var(--ds-red-900)';
  error.setAttribute('role', 'alert');
  error.hidden = true;
  error.textContent = 'Please enter your feedback';
  input.closest('label').after(error);
  const header = box.firstElementChild;
  const success = document.createElement('p');
  success.className = 'text-copy-14 p-3 text-center';
  success.setAttribute('role', 'status');
  success.textContent = 'Thank you for your feedback!';
  let selected;

  function showError(visible) {
    error.hidden = !visible;
    input.setAttribute('aria-invalid', String(visible));
  }

  function expand(open) {
    body.inert = !open;
    body.dataset.phase = open ? 'entered' : 'exiting';
    box.style.height = open ? '271px' : '48px';
    box.style.width = open ? 'min(336px, 100%)' : 'min(274px, 100%)';
    box.style.borderRadius = open ? '12px' : '30px';
    if (!open) showError(false);
  }

  expand(false);
  for (const button of reactions) {
    button.addEventListener('click', () => {
      if (selected === button) {
        selected = null;
        button.setAttribute('aria-checked', 'false');
        expand(false);
        return;
      }
      selected = button;
      for (const item of reactions) item.setAttribute('aria-checked', String(item === button));
      expand(true);
      input.focus({ preventScroll: true });
    });
  }
  box.addEventListener('keydown', event => {
    if (event.key !== 'Escape' || !selected) return;
    selected.focus();
    selected.setAttribute('aria-checked', 'false');
    selected = null;
    expand(false);
  });
  input.addEventListener('input', () => showError(false));
  form.addEventListener('submit', event => {
    event.preventDefault();
    if (!input.value.trim()) {
      showError(true);
      input.focus({ preventScroll: true });
      return;
    }
    form.querySelector('button[type="submit"]')?.setAttribute('disabled', '');
    body.dataset.phase = 'exiting';
    window.setTimeout(() => {
      if (!box.isConnected) return;
      header.replaceWith(success);
      body.remove();
      expand(false);
    }, 200);
  });
}

