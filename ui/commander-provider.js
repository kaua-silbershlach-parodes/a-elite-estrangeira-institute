const invoke = window.__TAURI__?.core?.invoke;
const preference = window.matchMedia('(prefers-color-scheme: dark)');

export function mountCommanderProvider(content, provider) {
  const slot = document.createElement('div');
  slot.className = 'commander-provider';
  slot.dataset.commanderProvider = provider.toLowerCase();
  slot.setAttribute('role', 'region');
  slot.setAttribute('aria-label', provider);
  if (!invoke) {
    slot.textContent = 'Abra o aplicativo Institute para usar a página integrada.';
    content.append(slot);
    return () => {};
  }

  const status = document.createElement('p');
  status.className = 'commander-provider-status';
  status.setAttribute('role', 'status');
  status.textContent = 'Abrindo ' + provider + '…';
  slot.append(status);
  content.append(slot);

  let frame = 0;
  let last = '';
  let disposed = false;
  const shell = document.documentElement;
  const header = document.querySelector('header');
  const themeSwitch = document.querySelector('input[name="theme"]:checked');
  const observer = new MutationObserver(schedule);
  observer.observe(shell, {attributes: true, attributeFilter: ['class', 'style', 'data-theme']});
  const resize = new ResizeObserver(schedule);
  resize.observe(slot);
  if (header) resize.observe(header);
  window.addEventListener('scroll', schedule, true);
  window.addEventListener('resize', schedule);
  preference.addEventListener('change', schedule);
  themeSwitch?.form?.addEventListener('change', schedule);
  document.addEventListener('visibilitychange', schedule);
  schedule();

  function schedule() {
    if (!disposed && !frame) frame = requestAnimationFrame(sync);
  }

  function sync() {
    frame = 0;
    const bounds = slot.getBoundingClientRect();
    const top = Math.max(0, bounds.top, header?.getBoundingClientRect().bottom || 0);
    const bottom = Math.min(window.innerHeight, bounds.bottom);
    const left = Math.max(0, bounds.left);
    const right = Math.min(window.innerWidth, bounds.right);
    const rect = !document.hidden && bottom > top && right > left
      ? [Math.ceil(left), Math.ceil(top), Math.floor(right - left), Math.floor(bottom - top)]
      : null;
    const dark = shell.matches('.dark, .dark-theme, [data-theme="dark"]') ||
      (!shell.matches('.light, .light-theme, [data-theme="light"]') && preference.matches);
    const state = JSON.stringify([rect, dark]);
    if (state === last) return;
    last = state;
    enqueue({provider: slot.dataset.commanderProvider, rect, dark}).catch(() => {
      if (!disposed) status.textContent = 'Não foi possível abrir ' + provider + ' nesta janela.';
    });
  }

  return () => {
    disposed = true;
    cancelAnimationFrame(frame);
    observer.disconnect();
    resize.disconnect();
    window.removeEventListener('scroll', schedule, true);
    window.removeEventListener('resize', schedule);
    preference.removeEventListener('change', schedule);
    themeSwitch?.form?.removeEventListener('change', schedule);
    document.removeEventListener('visibilitychange', schedule);
    enqueue({provider: null, rect: null, dark: false}).catch(() => {});
  };
}

let pending = Promise.resolve();
function enqueue(args) {
  pending = pending.catch(() => {}).then(() => invoke('commander_provider', args));
  return pending;
}
