// The popup: what kpa has for the tab's page, an Unlock line for each locked
// database, and the pick of a login, which fills the page. Everything kpa or
// the browser says goes into the page as text, never as markup.
//
// The popup takes the keyboard: the first login a pick can fill is selected,
// Enter picks the selected one, the arrow keys move the selection and 1 to 9
// pick the login of that number.

const statusLine = document.getElementById('status');
const loginList = document.getElementById('logins');
const lockedList = document.getElementById('locked');
const keyList = document.getElementById('key');

// What a kind of field is called in the popup.
const KIND_NAMES = { username: 'username', password: 'password', totp: 'code' };

let tabId;
// The origin the logins listed are for, which a pick says it is for, and the
// document, if the browser names it, which a pick is for alone.
let listedOrigin;
let listedDocumentId;
// The logins listed, each with the kinds of field a pick of it fills, and the
// one selected.
let rows = [];
let selected;
// Whether a pick is waiting for its answer.
let picking = false;

function element(tag, className, text) {
  const node = document.createElement(tag);
  node.className = className;
  node.textContent = text;
  return node;
}

const isPickable = (row) => row.kinds.length > 0;

function lineClass(row) {
  return ['login', isPickable(row) ? '' : 'unpickable', row === selected ? 'selected' : '']
    .filter(Boolean)
    .join(' ');
}

function select(row) {
  selected = row;
  rows.forEach((each) => { each.line.className = lineClass(each); });
}

// A match's number, title, username and database, then what a pick would
// fill. A field kpa left out is absent. A login with nothing to fill can't be
// picked.
function loginLine(row, index) {
  const { login } = row;
  const line = document.createElement('li');
  line.className = lineClass(row);
  line.addEventListener('click', () => pick(row));
  line.append(element('span', 'number', index < 9 ? String(index + 1) : ''));
  if (login.title) {
    line.append(element('span', 'title', login.title));
  }
  if (login.username) {
    line.append(element('span', 'username', login.username));
  }
  line.append(element('span', 'db', login.db));
  const names = row.kinds.map((kind) => KIND_NAMES[kind]);
  line.append(element('span', 'fills', isPickable(row) ? names.join(', ') : 'nothing to fill'));
  return line;
}

// The kinds of field a pick of this login fills: those the page has a field
// for and the login has a value for.
function fillsOf(login, page) {
  const found = page ? page.fields.map((field) => field.kind) : [];
  return Object.keys(KIND_NAMES).filter((kind) => found.includes(kind) && login.has.includes(kind));
}

// What each outline colour stands for.
function keyLine(field) {
  const line = document.createElement('li');
  const swatch = element('span', 'swatch', '');
  swatch.style.borderColor = field.color;
  line.append(swatch, element('span', 'kind', KIND_NAMES[field.kind]));
  return line;
}

// Why nothing is outlined, when that is so.
function pageText(page) {
  if (page === null) {
    return "kpa couldn't read this page's fields.";
  }
  if (page.signup) {
    return 'This page looks like a sign-up form: kpa fills nothing here.';
  }
  return 'kpa found no field it can see on this page. If the form is further down, scroll to it and open kpa again.';
}

function unlockLine(db) {
  const line = document.createElement('li');
  const button = element('button', 'unlock', `Unlock ${db}`);
  button.addEventListener('click', () => unlock(db).catch(showError));
  line.append(button);
  return line;
}

function versionMismatch(answer) {
  const versions = `kpa speaks version ${answer.v} of the browser protocol, this extension version ${answer.extension_v}`;
  return answer.v > answer.extension_v
    ? `${versions}: update the extension.`
    : `${versions}: update kpa.`;
}

// What a failed answer means for the person looking at the popup. `db` is the
// database an unlock was for.
function failureText(answer, db) {
  switch (answer.error) {
    case 'unsupported_page':
      return 'kpa fills pages on http and https only.';
    case 'no_display':
      return "kpa can't fill here: the browser isn't on the desktop, or the screen is locked.";
    case 'daemon_unreachable':
      return 'kpa is not reachable. Is kpa serve running?';
    case 'host_unavailable':
      return 'The kpa browser host is not installed, or the browser could not start it.' +
        (answer.detail ? ` (${answer.detail})` : '');
    case 'version_mismatch':
      return versionMismatch(answer);
    case 'unlock_in_progress':
      return `The unlock prompt for ${db} is already open.`;
    case 'prompt_cancelled':
      return `The unlock prompt for ${db} was dismissed.`;
    case 'wrong_credentials':
      return `${db} did not open with what was entered.`;
    case 'unlock_failed':
      return `${db} could not be unlocked` + (answer.detail ? `: ${answer.detail}` : '.');
    case 'not_found':
      return 'kpa no longer offers that login for this page.';
    case 'field_empty':
      return 'That login has no value for a field this page asks for.';
    case 'locked':
      return 'That database is locked: unlock it to go on.';
    case 'stale':
      return 'That database changed on disk and is locked: unlock it to go on.';
    case 'fill_failed':
      return "kpa couldn't write into this page." + (answer.detail ? ` (${answer.detail})` : '');
    default:
      return `kpa answered ${answer.error}` + (answer.detail ? `: ${answer.detail}` : '.');
  }
}

function showError(error) {
  statusLine.textContent = `Something went wrong: ${error.message}`;
}

function showLogins(answer) {
  const page = answer.page || null;
  listedOrigin = answer.origin;
  listedDocumentId = answer.documentId;
  rows = answer.logins.map((login) => ({ login, kinds: fillsOf(login, page) }));
  rows.forEach((row, index) => { row.line = loginLine(row, index); });
  select(rows.find(isPickable));
  loginList.replaceChildren(...rows.map((row) => row.line));
  lockedList.replaceChildren(...answer.locked.map(unlockLine));
  keyList.replaceChildren(...(page ? page.fields.map(keyLine) : []));
  if (answer.logins.length > 0) {
    statusLine.textContent = page && page.fields.length > 0 ? '' : pageText(page);
  } else if (answer.locked.length > 0) {
    statusLine.textContent = 'No login for this site in an unlocked database.';
  } else {
    statusLine.textContent = 'No login for this site.';
  }
}

async function listLogins() {
  const answer = await chrome.runtime.sendMessage({ type: 'logins', tabId });
  if (answer.ok) {
    showLogins(answer);
  } else {
    rows = [];
    selected = undefined;
    loginList.replaceChildren();
    lockedList.replaceChildren();
    keyList.replaceChildren();
    statusLine.textContent = failureText(answer);
  }
}

// The unlock's answer comes after kpa's prompt is answered, and the popup may
// be gone by then: the background keeps the request open either way. A popup
// still there lists the database's logins.
async function unlock(db) {
  statusLine.textContent = `Waiting for the unlock prompt for ${db}.`;
  const answer = await chrome.runtime.sendMessage({ type: 'unlock', tabId, db });
  if (answer.ok) {
    await listLogins();
  } else {
    statusLine.textContent = failureText(answer, db);
  }
}

// What a fill left alone, and why.
const LEFT_REASONS = {
  gone: 'no longer in the page',
  too_short: 'too short for the value',
  code_length: 'no field for each digit',
};

function leftText(left) {
  const fields = left.map(({ kind, reason }) => `${KIND_NAMES[kind]} field (${LEFT_REASONS[reason]})`);
  return `Not filled: ${fields.join('; ')}.`;
}

// Answers that mean the list is out of date: it is listed again, and the
// reason shown under it.
const OUT_OF_DATE = ['not_found', 'locked', 'stale'];

// A pick: kpa is asked for the kinds the page has fields for, and the values
// go into the page. The popup closes once every value is written; otherwise
// it stays to say what was left alone.
async function fill(row) {
  const answer = await chrome.runtime.sendMessage({
    type: 'fill',
    tabId,
    origin: listedOrigin,
    documentId: listedDocumentId,
    db: row.login.db,
    uuid: row.login.uuid,
    fields: row.kinds,
  });
  if (answer.ok && answer.left.length === 0) {
    window.close();
  } else if (answer.ok) {
    statusLine.textContent = leftText(answer.left);
  } else if (answer.error === 'origin_changed') {
    await listLogins();
  } else if (OUT_OF_DATE.includes(answer.error)) {
    await listLogins();
    statusLine.textContent = failureText(answer);
  } else {
    statusLine.textContent = failureText(answer);
  }
}

async function pick(row) {
  if (picking || !isPickable(row)) {
    return;
  }
  picking = true;
  try {
    await fill(row);
  } catch (error) {
    showError(error);
  } finally {
    picking = false;
  }
}

// Moves the selection to the next login a pick can fill, in a direction.
function moveSelection(step) {
  const pickable = rows.filter(isPickable);
  const next = pickable[pickable.indexOf(selected) + step];
  if (next) {
    select(next);
  }
}

document.addEventListener('keydown', (event) => {
  // A button has its own use of Enter.
  if (event.target && event.target.tagName === 'BUTTON') {
    return;
  }
  if (event.key === 'Enter' && selected) {
    pick(selected);
  } else if (event.key === 'ArrowDown' || event.key === 'ArrowUp') {
    event.preventDefault();
    moveSelection(event.key === 'ArrowDown' ? 1 : -1);
  } else if (/^[1-9]$/.test(event.key) && rows[Number(event.key) - 1]) {
    pick(rows[Number(event.key) - 1]);
  }
});

async function start() {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  tabId = tab.id;
  await listLogins();
}

start().catch(showError);
