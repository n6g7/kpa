// The popup: what kpa has for the tab's page, and an Unlock line for each
// locked database. Everything kpa or the browser says goes into the page as
// text, never as markup.

const statusLine = document.getElementById('status');
const loginList = document.getElementById('logins');
const lockedList = document.getElementById('locked');

let tabId;

function element(tag, className, text) {
  const node = document.createElement(tag);
  node.className = className;
  node.textContent = text;
  return node;
}

// A match's title, username and database. A field kpa left out is absent.
function loginLine(login) {
  const line = document.createElement('li');
  line.className = 'login';
  if (login.title) {
    line.append(element('span', 'title', login.title));
  }
  if (login.username) {
    line.append(element('span', 'username', login.username));
  }
  line.append(element('span', 'db', login.db));
  return line;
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
  loginList.replaceChildren(...answer.logins.map(loginLine));
  lockedList.replaceChildren(...answer.locked.map(unlockLine));
  if (answer.logins.length > 0) {
    statusLine.textContent = '';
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
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  tabId = tab.id;
  await listLogins();
}

start().catch(showError);
