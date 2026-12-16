(() => {
  "use strict";
  if (window.__sla_first_frame === undefined) {
    requestAnimationFrame(() => {
      if (window.__sla_first_frame === undefined) {
        window.__sla_first_frame = performance.now();
      }
    });
  }
  if (window.__sla_first_heartbeat === undefined) {
    window.__sla_first_heartbeat = performance.now();
  }
  window.__eliteBackoff = async (url, options = {}, attempt = 0) => {
    const response = await fetch(url, options);
    if (response.status !== 429 || attempt >= 5) return response;
    const retryAfter = Number(response.headers.get("retry-after")) || 0;
    const base = Math.min(30000, 1000 * 2 ** attempt);
    const wait = Math.max(retryAfter * 1000, base / 2 + Math.random() * (base / 2));
    await new Promise((resolve) => setTimeout(resolve, wait));
    return window.__eliteBackoff(url, options, attempt + 1);
  };
})();
