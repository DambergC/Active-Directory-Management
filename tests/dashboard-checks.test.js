const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');

const template = fs.readFileSync(path.join(__dirname, '../templates/EnvironmentHealthDashboard.html'), 'utf8');
const start = template.indexOf('function groupChecks(');
const end = template.indexOf('\ntabs.push(', start);
assert.ok(start !== -1 && end !== -1);
const context = vm.createContext({ order: { Critical: 0, Warning: 1, Info: 2, Good: 3 } });
vm.runInContext(template.slice(start, end), context);
const severity = { Error: 'Critical', Warning: 'Warning', Partial: 'Warning', NotConfigured: 'Info', OK: 'Good' };
const row = (Check, Target, Status) => ({ Check, Target, Status, _sev: severity[Status], Data: [{ value: Target }] });

test('one tile per check retains every target and uses the worst status', () => {
  const rows = [
    row('Disks', 'srv01', 'OK'),
    row('Certificates', 'srv01', 'OK'),
    row('Disks', 'srv02', 'Error'),
    row('Disks', 'srv03', 'Warning'),
  ];
  const checks = context.groupChecks(rows);
  assert.equal(checks.length, 2);
  assert.equal(checks[0].Check, 'Disks');
  assert.equal(checks[0].Status, 'Error');
  assert.equal(checks[0]._sev, 'Critical');
  assert.deepEqual(Array.from(checks[0].rows), [rows[0], rows[2], rows[3]]);
  assert.equal(checks[0].rows[0].Data, rows[0].Data);
  assert.equal(checks[1].Status, 'OK');
});

test('warning, partial and not-configured results cannot be hidden by healthy servers', () => {
  for (const status of ['Warning', 'Partial', 'NotConfigured']) {
    for (const rows of [[row('Test', 'a', 'OK'), row('Test', 'b', status)], [row('Test', 'b', status), row('Test', 'a', 'OK')]]) {
      assert.equal(context.groupChecks(rows)[0].Status, status);
    }
  }
  assert.equal(context.groupChecks([row('Test', 'a', 'Partial'), row('Test', 'b', 'Warning')])[0].Status, 'Warning');
  assert.equal(context.groupChecks([]).length, 0);
});

test('clicking a check opens all target rows with the existing detail handler', () => {
  const nodes = { mb: { textContent: '', appendChild() {} }, mt: {}, mask: { classList: { add(value) { assert.equal(value, 'on'); } } } };
  const check = context.groupChecks([row('Disks', 'a', 'OK'), row('Disks', 'b', 'Error')])[0];
  let drawn = false;
  context.document = { getElementById: id => nodes[id] };
  context.resultCols = [];
  context.showRow = () => {};
  context.panel = (title, node) => node;
  context.makeTable = (rows, cols, handler) => {
    assert.equal(rows, check.rows);
    assert.equal(handler, context.showRow);
    return { node: {}, draw() { drawn = true; } };
  };
  context.showCheck(check);
  assert.equal(nodes.mt.textContent, 'Disks');
  assert.equal(drawn, true);
});
