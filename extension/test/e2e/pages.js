// The pages the end-to-end test fills, and the frames some embed. Each is a
// form of a shape docs/browser.md § 5.2 names, served on a made-up host that
// the test's databases have logins for.

const form = (inner) => `<form>${inner}</form>`;

// What a site's page does to sign in with a passkey, in a script: `signIn(site,
// mediation)` gets a challenge from the server, asks the browser for a passkey
// for `site`, and gives the server what it got to check. It reports the server's
// verdict, or the error the browser gave, under the `key` of the page's URL.
const PASSKEY_SIGN_IN = `const params = new URLSearchParams(location.search);
    const key = params.get('key');
    const encode = (buffer) => btoa(String.fromCharCode(...new Uint8Array(buffer)))
      .replaceAll('+', '-').replaceAll('/', '_').replaceAll('=', '');
    const decode = (text) => Uint8Array.from(atob(text.replaceAll('-', '+').replaceAll('_', '/')), (c) => c.charCodeAt(0));
    const report = (value) => fetch('/result?page=' + encodeURIComponent(key), { method: 'POST', body: JSON.stringify(value) });
    const signIn = async (site, mediation) => {
      const issued = await (await fetch('/passkey/challenge', { method: 'POST' })).json();
      let credential;
      try {
        credential = await navigator.credentials.get({
          publicKey: { challenge: decode(issued.challenge), rpId: site, timeout: 120000 },
          ...(mediation && { mediation }),
        });
      } catch (error) {
        await report({ error: error.name });
        return;
      }
      const verdict = await (await fetch('/passkey/verify', {
        method: 'POST',
        body: JSON.stringify({
          id: issued.id,
          rawId: encode(credential.rawId),
          clientDataJSON: encode(credential.response.clientDataJSON),
          authenticatorData: encode(credential.response.authenticatorData),
          signature: encode(credential.response.signature),
          userHandle: credential.response.userHandle && encode(credential.response.userHandle),
        }),
      })).json();
      await report({ signedIn: verdict });
    };`;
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
  // A site's "sign in with a passkey" button: it gets a challenge from the
  // server, asks the browser for a passkey for its own host, and gives the
  // server what it got to check, as a site does. It reports the server's verdict,
  // or the error the browser gave, under the `key` of its URL. It asks for its
  // own host unless the `site` of its URL says another.
  'passkey-login': `<button id="signin">Sign in with a passkey</button><script>
    ${PASSKEY_SIGN_IN}
    document.getElementById('signin').addEventListener('click', () => signIn(params.get('site') || location.hostname));
  </script>`,
  // A login page that waits for a passkey, as one does that has passkey autofill:
  // it asks as it loads, for its own host, with `mediation: "conditional"`, and
  // reports as the button's page does. The browser's own request waits for a
  // passkey to be picked, which no security key does in the test.
  'passkey-waiting': `<p>Sign in with a passkey.</p><script>
    ${PASSKEY_SIGN_IN}
    signIn(location.hostname, 'conditional');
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
