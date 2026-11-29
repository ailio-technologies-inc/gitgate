// Theme toggle, copy buttons, the terminal replay and the scroll reveal. Everything is readable without it.
(function () {
  var root = document.documentElement;
  var reduce = window.matchMedia && matchMedia('(prefers-reduced-motion: reduce)').matches;
  var dark = function () {
    var t = root.getAttribute('data-theme');
    return t ? t === 'dark' : window.matchMedia && matchMedia('(prefers-color-scheme: dark)').matches;
  };

  var toggle = document.querySelector('.theme');
  if (toggle) {
    toggle.addEventListener('click', function () {
      var next = dark() ? 'light' : 'dark';
      root.setAttribute('data-theme', next);
      try { localStorage.setItem('gitgate-theme', next); } catch (e) {}
    });
  }

  document.querySelectorAll('.copy').forEach(function (b) {
    b.addEventListener('click', function () {
      var pre = b.parentNode.querySelector('pre');
      var text = pre.innerText.replace(/\n$/, '');
      var done = function () { b.textContent = 'Copied'; setTimeout(function () { b.textContent = 'Copy'; }, 1600); };
      if (navigator.clipboard && navigator.clipboard.writeText) navigator.clipboard.writeText(text).then(done, function () {});
    });
  });

  var reveal = function (el) { el.classList.add('in'); };
  if ('IntersectionObserver' in window && !reduce) {
    var io = new IntersectionObserver(function (es) {
      es.forEach(function (e) { if (e.isIntersecting) { reveal(e.target); io.unobserve(e.target); } });
    }, { threshold: 0.15 });
    document.querySelectorAll('.deal').forEach(function (el) { io.observe(el); });
  } else {
    document.querySelectorAll('.deal').forEach(reveal);
  }

  // The terminal replays its lines once, when it scrolls into view. Without JS or with reduced motion it is all there.
  document.querySelectorAll('.term[data-play]').forEach(function (term) {
    var lines = Array.prototype.slice.call(term.querySelectorAll('.l'));
    var show = function (l) { l.classList.add('on'); if (l.querySelector('.c') && !reduce) l.classList.add('typed'); };
    if (reduce || !('IntersectionObserver' in window)) { lines.forEach(function (l) { l.classList.add('on'); }); return; }
    var started = false;
    new IntersectionObserver(function (es, obs) {
      if (started || !es[0].isIntersecting) return;
      started = true; obs.disconnect();
      var i = 0, step = function () {
        if (i >= lines.length) return;
        var l = lines[i++]; show(l);
        setTimeout(step, l.querySelector('.c') ? 1000 : 130);
      };
      step();
    }, { threshold: 0.4 }).observe(term);
  });
})();
