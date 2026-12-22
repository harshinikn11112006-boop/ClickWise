// Runs before first paint (loaded synchronously in <head>) so the page never flashes the wrong theme.
(function () {
  var saved = null;
  try { saved = localStorage.getItem('cw_theme'); } catch (e) {}
  var theme = saved === 'dark' || saved === 'light'
    ? saved
    : (window.matchMedia && matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light');
  document.documentElement.dataset.theme = theme;
})();
