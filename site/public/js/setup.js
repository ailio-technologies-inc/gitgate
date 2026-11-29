// "Set up with AI": a split button beside the hero's install button. The main half copies a short prompt that
// sends an AI assistant to this site's llms.txt; the menu copies the install commands or jumps to the install
// section. If the clipboard is refused, the prompt (or command) is shown, selected, to copy by hand.
// Markup: #setup-split holding #ai-setup, #setup-toggle and #setup-menu; #ai-setup-note; textarea#ai-prompt.
// A menu item with data-copy="<text>" copies that text and says data-done; a link item is a plain link.
const split = document.getElementById('setup-split');
if (split) {
  const btn = document.getElementById('ai-setup');
  const box = document.getElementById('ai-prompt');
  const note = document.getElementById('ai-setup-note');
  const toggle = document.getElementById('setup-toggle');
  const menu = document.getElementById('setup-menu');
  const label = btn.querySelector('span');
  const idleLabel = label.textContent;
  const idleNote = note.textContent;
  let timer = 0;
  const later = () => {
    clearTimeout(timer);
    timer = setTimeout(() => { label.textContent = idleLabel; note.textContent = idleNote; }, 4000);
  };
  const copy = (text) => navigator.clipboard && navigator.clipboard.writeText
    ? navigator.clipboard.writeText(text)
    : Promise.reject(new Error('no clipboard'));
  const copyPrompt = () => copy(box.value).then(() => {
    label.textContent = 'Prompt copied';
    note.textContent = 'Paste it into Claude, ChatGPT or Cursor. It walks you through the setup.';
    later();
  }, () => {
    box.hidden = false; box.focus(); box.select();
    note.textContent = 'Copy this prompt into your AI assistant.';
  });
  btn.addEventListener('click', copyPrompt);

  const items = () => [...menu.querySelectorAll('[role="menuitem"]')];
  const open = (focusFirst) => { menu.hidden = false; toggle.setAttribute('aria-expanded', 'true'); if (focusFirst) items()[0].focus(); };
  const close = (refocus) => {
    if (menu.hidden) return;
    menu.hidden = true; toggle.setAttribute('aria-expanded', 'false');
    if (refocus) toggle.focus();
  };
  toggle.addEventListener('click', () => (menu.hidden ? open(false) : close(false)));
  toggle.addEventListener('keydown', (e) => { if (e.key === 'ArrowDown') { e.preventDefault(); open(true); } });
  menu.addEventListener('keydown', (e) => {
    const list = items(), i = list.indexOf(document.activeElement);
    if (e.key === 'ArrowDown') { e.preventDefault(); list[(i + 1) % list.length].focus(); }
    else if (e.key === 'ArrowUp') { e.preventDefault(); list[(i - 1 + list.length) % list.length].focus(); }
  });
  document.addEventListener('keydown', (e) => { if (e.key === 'Escape' && !menu.hidden) { e.preventDefault(); close(true); } });
  document.addEventListener('click', (e) => { if (!menu.hidden && !split.contains(e.target)) close(false); });
  menu.addEventListener('click', (e) => {
    const item = e.target.closest('[role="menuitem"]');
    if (!item) return;
    close(false);
    if (item.dataset.setup === 'ai') { copyPrompt(); return; }
    const text = item.dataset.copy;
    if (!text) return; // a link: it goes where it points
    copy(text).then(() => { note.textContent = item.dataset.done || 'Copied. Paste it into a terminal.'; later(); },
      () => { note.textContent = text; });
  });
}
