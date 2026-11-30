const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');

const template = fs.readFileSync(path.join(__dirname, '../templates/EnvironmentHealthDashboard.html'), 'utf8');
const start = template.indexOf('function formatLegacyDate(');
const end = template.indexOf('\nfunction makeTable(', start);
assert.ok(start !== -1 && end !== -1, 'Dashboard formatting functions must exist');
const context = vm.createContext({});
vm.runInContext(template.slice(start, end), context);

test('formats Windows PowerShell JSON dates as UTC', () => {
  assert.equal(context.fmt('/Date(1760443336949)/'), '2025-10-14 12:02');
  assert.equal(context.fmt('/Date(1760443336949+0200)/'), '2025-10-14 12:02');
  assert.equal(context.fmt('/Date(-1000)/'), '1969-12-31 23:59');
});

test('formats ISO timestamps and preserves already formatted dates', () => {
  assert.equal(context.fmt('2026-11-24T08:38:37.8323463Z'), '2026-11-24 08:38');
  assert.equal(context.fmt('2026-11-24T10:38:37+02:00'), '2026-11-24 08:38');
  assert.equal(context.fmt('2026-11-24 08:38'), '2026-11-24 08:38');
});

test('formats nested dates and preserves non-date and invalid values', () => {
  assert.equal(
    context.fmt({ LastLogon: '/Date(1760443336949)/', values: ['/Date(0)/'] }),
    '{"LastLogon":"2025-10-14 12:02","values":["1970-01-01 00:00"]}'
  );
  assert.equal(context.fmt('/Date(not-a-date)/'), '/Date(not-a-date)/');
  assert.equal(context.fmt('/Date(999999999999999999)/'), '/Date(999999999999999999)/');
  assert.equal(context.fmt('ordinary text'), 'ordinary text');
  assert.equal(context.fmt(null), '');
});
