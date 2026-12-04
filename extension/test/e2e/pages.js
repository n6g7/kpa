// The pages the end-to-end test fills, and the frames some embed. Each is a
// form of a shape docs/browser.md § 5.2 names, served on a made-up host that
// the test's databases have logins for.

const form = (inner) => `<form>${inner}</form>`;
const text = (id, attributes = '') => `<input type="text" id="${id}" ${attributes}>`;
const password = (id, attributes = '') => `<input type="password" id="${id}" ${attributes}>`;
const LOGIN = `${text('user', 'name="user"')}${password('pass')}<button>Log in</button>`;
const ROW = ['c1', 'c2', 'c3', 'c4', 'c5', 'c6'];

const pages = {
  // A username and a password.
  'login': form(LOGIN),
  // A sign-in over two pages: the username, then the password.
  'username-step': form(`${text('mail', 'autocomplete="username"')}<button>Next</button>`),
  'password-step': form(`${password('pass', 'autocomplete="current-password"')}<button>Sign in</button>`),
  // A page asking for a code: one field, and a row of fields for one digit
  // each.
  'code': form(text('code', 'autocomplete="one-time-code"')),
  'code-row': form(ROW.map((id) => text(id, 'maxlength="1" style="width:24px"')).join('')),
  // A login form in a frame of the page's own origin.
  'same-origin-frame': '<iframe src="/frame/login" width="400" height="200"></iframe>',
  // A page with no login form: a search box.
  'no-form': `<p>Nothing to sign in to here.</p>${form(text('q', 'name="q" placeholder="Search"'))}`,
  // A page whose login form arrives when the test clicks in it.
  'login-late': `<p>Nothing to sign in to yet.</p><script>
    document.addEventListener('click', () => document.body.insertAdjacentHTML('beforeend', ${JSON.stringify(form(LOGIN))}), { once: true });
  </script>`,
  // A login form of the page's own, and a frame of another origin (an IP
  // address is another host to a browser) with a form that reports to the
  // server any field that is changed.
  'other-origin-frame': `${form(LOGIN)}<iframe id="f" width="400" height="200"></iframe><script>
    document.getElementById('f').src = 'http://127.0.0.1:' + location.port + '/frame/watched-login';
  </script>`,
};

// Served at `/frame/<name>`.
const frames = {
  'login': form(LOGIN),
  // Tells the server, by field, of every input, change and focus event it
  // gets, so the test can tell that a fill never reached it.
  'watched-login': `${form(LOGIN)}<script>
    for (const input of document.querySelectorAll('input')) {
      for (const type of ['input', 'change', 'focus']) {
        input.addEventListener(type, () => fetch('/event?frame=' + input.id + ':' + type, { method: 'POST' }));
      }
    }
  </script>`,
  // The page a browser starts from to reach a page of the extension.
  'blank': '',
};

module.exports = { pages, frames };
