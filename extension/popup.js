// The popup: what kpa has for the tab's page, and an Unlock line for each
// locked database. Everything kpa or the browser says goes into the page as
// text, never as markup.

const statusLine = document.getElementById('status');
const loginList = document.getElementById('logins');
const lockedList = document.getElementById('locked');
const keyList = document.getElementById('key');

// What a kind of field is called in the popup.
const KIND_NAMES = { username: 'username', password: 'password', totp: 'code' };

let tabId;

function element(tag, className, text) {
  const node = document.createElement(tag);
  node.className = className;
  node.textContent = text;
  return node;
}

// A match's title, username and database, then what a pick would fill. A
// field kpa left out is absent. A login with nothing to fill can't be picked.
function loginLine(login, fills) {
  const line = document.createElement('li');
  line.className = fills.length > 0 ? 'login' : 'login unpickable';
  if (login.title) {
    line.append(element('span', 'title', login.title));
  }
  if (login.username) {
    line.append(element('span', 'username', login.username));
  }
  line.append(element('span', 'db', login.db));
  line.append(element('span', 'fills', fills.length > 0 ? fills.join(', ') : 'nothing to fill'));
  return line;
}

// The kinds of field a pick of this login fills: those the page has a field
// for and the login has a value for.
function fillsOf(login, page) {
  const found = page ? page.fields.map((field) => field.kind) : [];
  return Object.keys(KIND_NAMES)
    .filter((kind) => found.includes(kind) && login.has.includes(kind))
    .map((kind) => KIND_NAMES[kind]);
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
  return 'kpa found no field to fill on this page.';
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
    default:
      return `kpa answered ${answer.error}` + (answer.detail ? `: ${answer.detail}` : '.');
  }
}

function showError(error) {
  statusLine.textContent = `Something went wrong: ${error.message}`;
}

function showLogins(answer) {
  const page = answer.page || null;
  loginList.replaceChildren(...answer.logins.map((login) => loginLine(login, fillsOf(login, page))));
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

async function start() {
  // The background outlines the page's fields while this port is open, and
  // takes the outlines off when the popup closes.
  chrome.runtime.connect();
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  tabId = tab.id;
  await listLogins();
}

start().catch(showError);
