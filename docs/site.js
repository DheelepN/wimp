(function () {
  document.querySelectorAll('[data-copy]').forEach(function (btn) {
    btn.addEventListener('click', function () {
      var el = document.querySelector(btn.getAttribute('data-copy'));
      if (!el) return;
      var text = el.textContent.trim();
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(text).then(function () {
          var prev = btn.textContent;
          btn.textContent = 'Copied';
          setTimeout(function () { btn.textContent = prev; }, 1400);
        });
      }
    });
  });

  var tabs = document.querySelectorAll('.tab-btn');
  var panels = document.querySelectorAll('[data-code-panel]');
  var copyBtn = document.getElementById('code-copy');
  tabs.forEach(function (btn) {
    btn.addEventListener('click', function () {
      var id = btn.getAttribute('data-tab');
      tabs.forEach(function (b) {
        var on = b === btn;
        b.classList.toggle('active', on);
        b.setAttribute('aria-selected', on ? 'true' : 'false');
      });
      panels.forEach(function (p) {
        p.hidden = p.getAttribute('data-code-panel') !== id;
      });
      if (copyBtn) copyBtn.setAttribute('data-copy', '#code-' + id);
    });
  });

  var sw = document.querySelectorAll('[data-bench]');
  var bPanels = document.querySelectorAll('[data-bench-panel]');
  sw.forEach(function (btn) {
    btn.addEventListener('click', function () {
      var id = btn.getAttribute('data-bench');
      sw.forEach(function (b) {
        var on = b === btn;
        b.classList.toggle('active', on);
        b.setAttribute('aria-pressed', on ? 'true' : 'false');
      });
      bPanels.forEach(function (p) {
        p.hidden = p.getAttribute('data-bench-panel') !== id;
      });
    });
  });

  var flts = document.querySelectorAll('[data-filter]');
  var chips = document.querySelectorAll('.spec-chip');
  flts.forEach(function (btn) {
    btn.addEventListener('click', function () {
      var cat = btn.getAttribute('data-filter');
      flts.forEach(function (b) {
        var on = b === btn;
        b.classList.toggle('active', on);
        b.setAttribute('aria-pressed', on ? 'true' : 'false');
      });
      chips.forEach(function (c) {
        c.hidden = cat !== 'all' && c.getAttribute('data-cat') !== cat;
      });
    });
  });
})();
