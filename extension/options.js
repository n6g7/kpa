// The settings page: two switches, for the badge on the toolbar icon and for
// signing in with passkeys. Each runs while its setting is on and the extension
// is allowed to look at every page, which the browser lets the user allow or
// take back, and which the two share. The settings are kept in `storage.local`
// as `badge` and `passkeys`, booleans; a switch shows whether its feature
// runs, and a click on it stores both settings as the page then shows them and
// asks the browser for the permission, or gives it back once both are off. The
// page sends the background nothing; the background hears of the settings and
// of the permission from the browser (background.js).

// As in the manifest's `optional_host_permissions`.
const SITES = { origins: ['http://*/*', 'https://*/*'] };

const badge = document.getElementById('badge');
const passkeys = document.getElementById('passkeys');
const statusLine = document.getElementById('status');

// Shows whether each feature runs, whoever changed the settings or the
// permission: this page, or the user in the browser's own settings. A badge
// setting never stored counts as on, so an install that held the permission
// before the setting was stored shows its badge; a passkeys setting never
// stored counts as off. The background applies the same rules.
async function show() {
  try {
    const stored = await chrome.storage.local.get(['badge', 'passkeys']);
    const wants = {
      badge: stored.badge === undefined || stored.badge === true,
      passkeys: stored.passkeys === true,
    };
    // A setting that is off needs no question to the browser.
    const held = (wants.badge || wants.passkeys) && (await chrome.permissions.contains(SITES));
    badge.checked = wants.badge && held;
    passkeys.checked = wants.passkeys && held;
  } catch (e) {
    badge.checked = false;
    passkeys.checked = false;
  }
}

// Runs `work`, which resolves to what the browser answered. A browser that
// refuses is said so on the page, and counts as an answer of no.
async function attempt(work) {
  try {
    return await work();
  } catch (e) {
    statusLine.textContent = `The browser refused: ${e.message || e}`;
    return false;
  }
}

// The browser accepts a request for a permission only as the answer to a click
// of the user's, so the settings and the permission are all asked of it in the
// click's own turn, before anything is awaited. The settings go first, as the
// switches show them, so that the background, which hears from the browser that
// the permission was granted, finds them stored and starts only what the user
// turned on. A request the user declines leaves the feature off, and its
// setting goes back to say so. The permission is given back only when both
// switches are off; when the browser won't take it back, the feature is off all
// the same, and the switch shows it.
async function onClick(clicked, other) {
  statusLine.textContent = '';
  const turningOn = clicked.checked;
  const settings = { [clicked.id]: clicked.checked, [other.id]: other.checked };
  const answer = await attempt(async () => {
    const [, answered] = await Promise.all([
      chrome.storage.local.set(settings),
      turningOn ? chrome.permissions.request(SITES) : (!other.checked && chrome.permissions.remove(SITES)),
    ]);
    return answered;
  });
  if (turningOn && !answer) {
    await attempt(() => chrome.storage.local.set({ ...settings, [clicked.id]: false }));
  }
  await show();
}

badge.addEventListener('click', () => onClick(badge, passkeys));
passkeys.addEventListener('click', () => onClick(passkeys, badge));

chrome.permissions.onAdded.addListener(show);
chrome.permissions.onRemoved.addListener(show);
show();
