/* global document, window */
// These specimens only update their own example nodes. They have no app context.
const id = (name) => document.getElementById(name);
const act = (name, handler) => id(name).addEventListener('click', handler);
const write = (name, value) => {
  id(name).textContent = value;
};
const press = (button, value) => button.setAttribute('aria-pressed', String(value));
const tag = (name, text, tone = '') => {
  write(name, text);
  id(name).dataset.tone = tone;
};
const frame = document.querySelector('.frame-lab');
const layouts = {
  desktop: ['240 px', 'Desktop with a 240 px sidebar and 32 px insets.'],
  rail: ['56 px', 'Compact rail with 56 px for icons. Keep the full name available on focus.'],
  phone: ['', 'Phone with a menu sheet for the areas and 16 px insets.'],
};
frame.querySelectorAll('button').forEach((button) =>
  button.addEventListener('click', () => {
    const mode = button.dataset.size;
    frame.querySelectorAll('button').forEach((other) => press(other, other === button));
    frame.dataset.mode = mode;
    frame.querySelector('.plan-side').textContent = layouts[mode][0];
    frame.querySelector('[role="status"]').textContent = layouts[mode][1];
  })
);
const preview = id('preview-report'),
  clear = id('clear-report');
let selected = true;
act('clear-report', () => {
  if (preview.hasAttribute('aria-busy')) return;
  selected = !selected;
  clear.textContent = selected ? 'Clear file' : 'Choose example';
  preview.disabled = !selected;
  document.querySelector('.action-lab .data-type').textContent = selected
    ? 'northwind.issues.json'
    : 'No file selected';
  tag('preview-state', selected ? 'Selected' : 'Empty');
  write(
    'preview-result',
    selected ? 'Review the file before importing.' : 'Choose an example file to enable preview.'
  );
});
act('preview-report', () => {
  if (!selected || preview.hasAttribute('aria-busy')) return;
  preview.setAttribute('aria-busy', 'true');
  preview.setAttribute('aria-disabled', 'true');
  clear.disabled = true;
  tag('preview-state', 'Checking');
  write('preview-result', 'Checking the example report.');
  window.setTimeout(() => {
    preview.removeAttribute('aria-busy');
    preview.removeAttribute('aria-disabled');
    clear.disabled = false;
    tag('preview-state', 'Checked', 'go');
    write('preview-result', '2 findings in the example report. No records were created.');
  }, 700);
});
const cap = id('attempts');
id('limits-demo').addEventListener('submit', (event) => {
  event.preventDefault();
  if (!/^(?:[1-9][0-9]?|100)$/.test(cap.value.trim())) {
    cap.setAttribute('aria-invalid', 'true');
    write('attempts-error', 'Enter a whole number from 1 to 100.');
    write('attempts-status', 'The saved limit has not changed.');
    cap.focus();
    return;
  }
  cap.removeAttribute('aria-invalid');
  write('attempts-error', '');
  const n = Number(cap.value);
  write('recorded-limit', 'Saved limit ' + n);
  write(
    'attempts-status',
    'Example saved. ' + n + (n === 1 ? ' attempt' : ' attempts') + ' per 24 hours.'
  );
});
cap.addEventListener('input', () => {
  write('attempts-error', '');
  cap.removeAttribute('aria-invalid');
  write('attempts-status', 'Unsaved example');
});
const revoke = id('revoke-open');
const modal = document.querySelector('.example-modal');
let revoked = false;
act('revoke-open', () => {
  if (revoked) {
    revoked = false;
    revoke.dataset.variant = 'danger';
    revoke.textContent = 'Revoke token';
    tag('token-state', 'Active', 'go');
    write('revoke-result', 'The example has been reset.');
    return;
  }
  modal.returnValue = 'keep';
  modal.showModal();
});
modal.addEventListener('close', () => {
  revoked = modal.returnValue === 'revoke';
  if (revoked) {
    tag('token-state', 'Revoked', 'stop');
    revoke.dataset.variant = 'secondary';
    revoke.textContent = 'Reset example';
  }
  write(
    'revoke-result',
    revoked
      ? 'Example token revoked. The synthetic pipeline has lost access.'
      : 'The example token is still active.'
  );
  revoke.focus();
});
const states = {
  first: ['No reports yet', 'Import a report to add your first workspace.', 'Load example'],
  empty: ['No matches', 'Clear the filters to see all reports.', 'Clear filters'],
  loading: ['Loading reports', 'Waiting for the example response.', 'Finish loading'],
  failed: [
    'Reports unavailable',
    'The request failed. Check your connection and try again.',
    'Retry',
  ],
  stale: [
    'Last updated at 18:04 UTC',
    'The refresh failed. The previous result is still visible.',
    'Refresh',
  ],
  ready: [
    'Northwind API report',
    '2 findings in the last complete example report.',
    'Reset example',
  ],
};
const selectState = id('state-select');
function drawState() {
  const key = selectState.value;
  const [title, copy, action] = states[key];
  write('state-title', title);
  write('state-description', copy);
  write('state-action', action);
  selectState.closest('.lab').dataset.state = key;
}
selectState.addEventListener('change', drawState);
act('state-action', () => {
  selectState.value = selectState.value === 'ready' ? 'first' : 'ready';
  drawState();
});
const save = id('assignment-save');
const owner = id('owner-select');
let retry = false;
function resetAssignment() {
  retry = false;
  owner.value = 'Payments';
  write('recorded-owner', 'Current owner: Core Platform');
  save.textContent = 'Save owner';
  write('owner-result', 'The first save simulates a failed request. Retry to save this example.');
}
act('assignment-save', () => {
  if (!retry) {
    write('owner-result', 'Save failed. Check your connection and try again.');
    retry = true;
    save.textContent = 'Retry save';
  } else {
    write('recorded-owner', 'Current owner: ' + owner.value);
    write('owner-result', 'Example saved. ' + owner.value + ' owns this item.');
    retry = false;
    save.textContent = 'Save owner';
  }
});
act('assignment-reset', resetAssignment);
owner.addEventListener('change', () => {
  retry = false;
  save.textContent = 'Save owner';
  write('owner-result', 'The proposed change is unsaved.');
});
const scope = id('scope-edit'),
  options = document.querySelector('.scope-line');
let expanded = false;
function endEdit() {
  options.hidden = true;
  scope.textContent = 'Edit scope';
  id('include-more').checked = expanded;
}
function switchRole(edit) {
  endEdit();
  press(id('view-scope'), !edit);
  press(id('manage-scope'), edit);
  scope.hidden = !edit;
  id('readonly-tag').hidden = edit;
  write(
    'scope-result',
    edit
      ? 'You can change the scope of this example.'
      : 'Ask a console administrator to change the review scope.'
  );
}
act('view-scope', () => switchRole(false));
act('manage-scope', () => switchRole(true));
act('scope-edit', () => {
  if (options.hidden) {
    options.hidden = false;
    scope.textContent = 'Save scope';
    write(
      'scope-result',
      'Choose whether to include the service. Changes apply only to this example.'
    );
    id('include-more').focus();
    return;
  }
  expanded = id('include-more').checked;
  write('scope-count', (expanded ? '4' : '3') + ' identities in scope');
  endEdit();
  write('scope-result', 'Example scope saved.');
});
act('scope-cancel', () => {
  endEdit();
  write('scope-result', 'Scope unchanged.');
  scope.focus();
});
const reduced = window.matchMedia('(prefers-reduced-motion: reduce)');
function describeMotion() {
  write(
    'motion-result',
    reduced.matches
      ? 'Reduced motion is on. The final positions appear immediately.'
      : 'Each line travels the same distance.'
  );
}
describeMotion();
reduced.addEventListener('change', describeMotion);
act('play-motion', () => {
  for (const dot of document.querySelectorAll('.track i')) {
    for (const animation of dot.getAnimations()) animation.cancel();
    if (!reduced.matches)
      dot.animate([{ left: '0%' }, { left: 'calc(100% - 12px)' }], {
        duration: Number.parseFloat(dot.closest('div').querySelector('span').textContent),
        easing: 'cubic-bezier(.2,0,0,1)',
      });
  }
  describeMotion();
});
const queue = document.querySelector('.queue-lab');
const queueFilter = id('queue-filter');
function filterQueue() {
  let count = 0;
  for (const row of queue.querySelectorAll('tr[data-check]')) {
    row.hidden = queueFilter.value !== 'all' && queueFilter.value !== row.dataset.check;
    if (!row.hidden) count++;
  }
  id('queue-clear').hidden = count > 0;
  const touch = window.matchMedia('(max-width:640px),(pointer:coarse)').matches;
  write(
    'queue-summary',
    count +
      ' example decision' +
      (count === 1 ? '' : 's') +
      (touch ? ' | Touch spacing stays at 48 px or more.' : '')
  );
}
queueFilter.addEventListener('change', filterQueue);
act('clear-filter', () => {
  queueFilter.value = 'all';
  filterQueue();
  queueFilter.focus();
});
for (const size of ['comfortable', 'compact'])
  act(size, () => {
    queue.dataset.density = size;
    for (const option of ['comfortable', 'compact']) press(id(option), option === size);
    filterQueue();
  });
filterQueue();
window.matchMedia('(max-width:640px),(pointer:coarse)').addEventListener('change', filterQueue);
const slider = id('day-index'),
  dayPlot = document.querySelector('.day-plot');
const markers = [...dayPlot.querySelectorAll('.specimen-day')];
const days = [...id('chart-table').querySelectorAll('tbody tr')];
function readDay() {
  markers.forEach((item, i) => item.classList.toggle('current', i === slider.valueAsNumber));
  const [date, opened, closed] = Array.from(days[slider.valueAsNumber].cells, (c) => c.textContent);
  const message = date + ', 2026 UTC. ' + opened + ' opened, ' + closed + ' closed.';
  slider.setAttribute('aria-valuetext', message);
  write('daily-value', message);
}
slider.addEventListener('input', readDay);
function dayAt(event) {
  const rect = slider.getBoundingClientRect();
  slider.value = String(
    Math.max(
      0,
      Math.min(
        days.length - 1,
        Math.floor(((event.clientX - rect.left) / rect.width) * days.length)
      )
    )
  );
  readDay();
}
slider.addEventListener('pointermove', (event) => {
  if (event.pointerType === 'mouse' || event.buttons) dayAt(event);
});
slider.addEventListener('click', dayAt);
readDay();
act('table-toggle', () => {
  const table = id('chart-table');
  table.hidden = !table.hidden;
  id('table-toggle').setAttribute('aria-expanded', String(!table.hidden));
  write('table-toggle', table.hidden ? 'View totals' : 'Hide totals');
});
