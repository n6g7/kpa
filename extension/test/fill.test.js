// The fill script's side of the focus: which field is left focused, and which
// events the page sees. The fields are fakes that log what the script does to
// them; the real browsers' behaviour is checked by the find check.

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { test } = require('node:test');
const { plain } = require('./helpers');

const ORIGIN = 'https://shop.example';

// A page: the log holds what its fields' own code would see and what the
// script called on them, in order. A window without the focus, as the page's
// is while the popup is open, gets no native focus events.
class FakePage {
  constructor(windowFocused) {
    this.windowFocused = windowFocused;
    this.log = [];
    this.active = null;
    this.location = { origin: ORIGIN };
  }
}

class FakeField {
  constructor(page, id, maxLength = -1) {
    this.page = page;
    this.ownerDocument = page;
    this.id = id;
    this.maxLength = maxLength;
    this.isConnected = true;
    this.value = '';
    this.listeners = {};
  }

  addEventListener(type, listener) {
    (this.listeners[type] ||= []).push(listener);
  }

  removeEventListener(type, listener) {
    this.listeners[type] = (this.listeners[type] || []).filter((each) => each !== listener);
  }

  dispatchEvent(event) {
    this.page.log.push(`${this.id}:${event.type}`);
    (this.listeners[event.type] || []).forEach((listener) => listener(event));
    return true;
  }

  focus() {
    this.page.log.push(`${this.id}.focus()`);
    this.page.active = this;
    if (this.page.windowFocused) {
      this.dispatchEvent({ type: 'focus' });
      this.dispatchEvent({ type: 'focusin' });
    }
  }

  blur() {
    this.page.log.push(`${this.id}.blur()`);
    if (this.page.active === this) {
      this.page.active = null;
      if (this.page.windowFocused) {
        this.dispatchEvent({ type: 'blur' });
        this.dispatchEvent({ type: 'focusout' });
      }
    }
  }
}

// The fill script run on a page whose find script found `fields`, as
// `[kind, id, maxLength]`: a fill of `values`, and what happened. `prepare` is
// given the fields by id before the fill, to make the page do something.
function fill(fields, values, { windowFocused = false, prepare = () => {} } = {}) {
  const page = new FakePage(windowFocused);
  const found = fields.map(([kind, id, maxLength]) => ({ kind, element: new FakeField(page, id, maxLength) }));
  prepare(Object.fromEntries(found.map((field) => [field.element.id, field.element])));
  const sandbox = {
    kpaFound: { fields: found, isUsable: () => true },
    kpaOutlines: { restore() {} },
    Event: class { constructor(type) { this.type = type; } },
    InputEvent: class { constructor(type) { this.type = type; } },
    FocusEvent: class { constructor(type) { this.type = type; } },
  };
  const source = fs.readFileSync(path.join(__dirname, '..', 'fill.js'), 'utf8');
  vm.runInNewContext(source, sandbox, { filename: 'fill.js' });
  const result = plain(sandbox.kpaFill({ origin: ORIGIN, values }));
  return {
    result,
    log: page.log,
    active: page.active && page.active.id,
    // What the page's own code saw, not what the script called.
    seen: page.log.filter((entry) => !entry.endsWith(')')),
    // The calls the script made.
    calls: page.log.filter((entry) => entry.endsWith(')')),
    values: Object.fromEntries(found.map((field) => [field.element.id, field.element.value])),
  };
}

const LOGIN = [['username', 'user'], ['password', 'pass']];

test('the password, written last, keeps the focus; the username is blurred', () => {
  const filled = fill(LOGIN, { username: 'alice', password: 'hunter2' });
  assert.deepEqual(filled.result, { written: ['username', 'password'], left: [] });
  assert.deepEqual(filled.calls, ['user.focus()', 'user.blur()', 'pass.focus()']);
  assert.equal(filled.active, 'pass');
});

test('the page sees the password focused, changed and not blurred', () => {
  const filled = fill(LOGIN, { username: 'alice', password: 'hunter2' });
  assert.deepEqual(filled.seen, [
    'user:focus', 'user:focusin', 'user:input', 'user:change', 'user:blur', 'user:focusout',
    'pass:focus', 'pass:focusin', 'pass:input', 'pass:change',
  ]);
});

test('the page sees the same when its window has the focus', () => {
  const filled = fill(LOGIN, { username: 'alice', password: 'hunter2' }, { windowFocused: true });
  assert.deepEqual(filled.seen, [
    'user:focus', 'user:focusin', 'user:input', 'user:change', 'user:blur', 'user:focusout',
    'pass:focus', 'pass:focusin', 'pass:input', 'pass:change',
  ]);
  assert.equal(filled.active, 'pass');
});

test('on a page with only a username, the username keeps the focus', () => {
  const filled = fill([['username', 'user']], { username: 'alice' });
  assert.deepEqual(filled.calls, ['user.focus()']);
  assert.equal(filled.active, 'user');
});

test('on a page with only a code, the code keeps the focus', () => {
  const filled = fill([['totp', 'code']], { totp: '123456' });
  assert.deepEqual(filled.calls, ['code.focus()']);
  assert.equal(filled.active, 'code');
});

test('of a row of digits, the last cell keeps the focus', () => {
  const cells = ['c1', 'c2', 'c3'].map((id) => ['totp', id, 1]);
  const filled = fill(cells, { totp: '123' });
  assert.deepEqual(filled.calls, ['c1.focus()', 'c1.blur()', 'c2.focus()', 'c2.blur()', 'c3.focus()']);
  assert.deepEqual(filled.values, { c1: '1', c2: '2', c3: '3' });
  assert.equal(filled.active, 'c3');
});

test('with all three kinds, the code keeps the focus, whatever order they are passed in', () => {
  const fields = [['username', 'user'], ['password', 'pass'], ['totp', 'code']];
  const filled = fill(fields, { totp: '123456', password: 'hunter2', username: 'alice' });
  assert.deepEqual(filled.calls, ['user.focus()', 'user.blur()', 'pass.focus()', 'pass.blur()', 'code.focus()']);
  assert.equal(filled.active, 'code');
});

test('a fill that leaves a kind alone keeps the focus on the last field written', () => {
  const fields = [['username', 'user'], ['password', 'pass', 3]];
  const filled = fill(fields, { username: 'alice', password: 'hunter2' });
  assert.deepEqual(filled.result, { written: ['username'], left: [{ kind: 'password', reason: 'too_short' }] });
  assert.deepEqual(filled.calls, ['user.focus()']);
  assert.equal(filled.active, 'user');
});

test('a fill that writes nothing moves no focus', () => {
  const filled = fill([['password', 'pass', 3]], { password: 'hunter2' });
  assert.deepEqual(filled.result, { written: [], left: [{ kind: 'password', reason: 'too_short' }] });
  assert.deepEqual(filled.log, []);
  assert.equal(filled.active, null);
});

test('a field the page removes when the one before it is blurred is left alone', () => {
  const prepare = (by) => by.user.addEventListener('blur', () => { by.pass.isConnected = false; });
  const filled = fill(LOGIN, { username: 'alice', password: 'hunter2' }, { prepare });
  assert.deepEqual(filled.result, { written: ['username'], left: [{ kind: 'password', reason: 'gone' }] });
  assert.deepEqual(filled.calls, ['user.focus()', 'user.blur()']);
  assert.equal(filled.values.pass, '');
});

test('only the fields it was asked to fill are touched', () => {
  const filled = fill(LOGIN, { password: 'hunter2' });
  assert.deepEqual(filled.calls, ['pass.focus()']);
  assert.deepEqual(filled.values, { user: '', pass: 'hunter2' });
  assert.equal(filled.active, 'pass');
});
