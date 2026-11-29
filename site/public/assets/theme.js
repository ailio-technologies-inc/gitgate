// Runs in <head> before first paint: apply a saved theme choice, if any. Storage can be blocked; the page works without it.
(function () {
  try {
    var t = localStorage.getItem('gitgate-theme');
    if (t === 'light' || t === 'dark') document.documentElement.setAttribute('data-theme', t);
  } catch (e) {}
  document.documentElement.classList.add('js');
})();
