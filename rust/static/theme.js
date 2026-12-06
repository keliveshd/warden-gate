// Applies the saved colour scheme before first paint. Kept separate from app.js
// so it can be a plain <script> in <head> (no inline script, so a strict CSP
// works) and still runs early enough to avoid a flash.
(() => {
  try {
    const saved = localStorage.getItem('wg-theme');
    if (saved) document.documentElement.dataset.theme = saved;
    else if (matchMedia('(prefers-color-scheme: light)').matches)
      document.documentElement.dataset.theme = 'light';
  } catch (e) {}
})();
