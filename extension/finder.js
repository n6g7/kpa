// The finder: what tells a form kpa fills from the rest of a page. It looks
// through the page, its frames of the same origin and the shadow roots in
// both, and sets `globalThis.kpaFinder`:
//
// - `KINDS`: the kinds of field, in the order username, password, totp;
// - `plansOfPage()`: the forms of the page that have a field the user can use,
//   each as `{inputs, plan}`, `plan` being `{signup}` for a sign-up form or
//   the field or fields of each kind that a pick would fill;
// - `choosePlan(plans)`: the plan a pick fills: the form the user last
//   focused, else the first that has a field to fill, else the first sign-up;
// - `fieldsOf(plan)`: the plan as `{kind, element}` entries;
// - `pageHasLogin()`: whether any form of the page has a field to fill,
//   whichever the user focused;
// - `isUsable(input)`: the gate a field passes to count, which fill.js has it
//   pass again before it writes.
//
// It only reads the page. The find script, which outlines what a pick fills,
// and the content script, which watches for a login form while the popup is
// closed, both load it into the extension's isolated world. It holds no
// state, so loading it again replaces it with an equal.
(() => {
  const KINDS = ['username', 'password', 'totp'];
  const MIN_SIZE = 10;
  const MIN_OPACITY = 0.7;
  const TEXT_TYPES = ['text', 'email', 'tel'];
  const CODE_TYPES = ['text', 'number', 'tel'];
  const HTML_NAMESPACE = 'http://www.w3.org/1999/xhtml';

  // Words are matched in English only. A word ends where a letter does, so
  // `sign_up-form` has the words `sign up` and `form`.
  const word = (pattern) => new RegExp(`(?<![a-z])(?:${pattern})(?![a-z])`);
  const SEP = '[\\s_-]?';
  const SIGNUP = word(`register|registration|sign${SEP}up|create${SEP}(?:an?${SEP}|your${SEP}|new${SEP})?account|join|new${SEP}account`);
  const SIGNIN = word(`sign${SEP}in|log${SEP}in|log${SEP}on`);
  const CHANGE = word(`change${SEP}(?:your${SEP})?password|(?:current|old|update)${SEP}password|password${SEP}change`);
  const SEARCH = word('search');
  const NEWSLETTER = word(`newsletter|subscribe|subscription|mailing${SEP}list`);
  const LOGIN = word(`user(?:${SEP}?name|${SEP}?id)?|log${SEP}in|sign${SEP}in|e?${SEP}mail|account|identifier`);
  const CODE = word(`otp|totp|2fa|mfa|tfa|one${SEP}time|(?:verification|security|authentication|auth|sms)${SEP}code|authenticator|two${SEP}(?:factor|step)|2${SEP}step`);
  const NOT_CODE = word(`postal|zip|post${SEP}code|promo|promotion|coupon|voucher|discount|gift|recovery|backup|referral|invite`);

  // The shadow root of an element, closed ones included, or null. Only HTML
  // elements host one, and Chromium's `chrome.dom.openOrClosedShadowRoot`
  // throws for any other element (an SVG icon, say), which would end the walk
  // through the page. The namespace says what an element is whichever window it
  // belongs to, which `instanceof` doesn't for the elements of a frame. If the
  // call throws all the same, the open shadow root is the one found.
  function shadowRootOf(element) {
    if (element.namespaceURI !== HTML_NAMESPACE) {
      return null;
    }
    if ('openOrClosedShadowRoot' in element) {
      return element.openOrClosedShadowRoot;
    }
    if (chrome.dom) {
      try {
        return chrome.dom.openOrClosedShadowRoot(element);
      } catch (e) {
        return element.shadowRoot;
      }
    }
    return element.shadowRoot;
  }

  // The document of a frame of the page's own origin, which is the only kind
  // the browser lets the script into.
  function frameDocumentOf(element) {
    const isFrame = element.tagName === 'IFRAME' || element.tagName === 'FRAME';
    return isFrame ? element.contentDocument : null;
  }

  // The elements of the page in document order, the frames of its own origin
  // and the shadow roots, closed ones included, taken where they stand.
  function allElements() {
    const elements = [];
    const pending = [document];
    while (pending.length > 0) {
      const node = pending.pop();
      const inside = [];
      if (node.nodeType === Node.ELEMENT_NODE) {
        elements.push(node);
        inside.push(shadowRootOf(node), frameDocumentOf(node));
      }
      for (const child of node.children) {
        inside.push(child);
      }
      for (let i = inside.length - 1; i >= 0; i--) {
        if (inside[i]) {
          pending.push(inside[i]);
        }
      }
    }
    return elements;
  }

  // The slot an element is shown in, closed shadow roots included: the
  // `assignedSlot` of an element in a closed one is null, so the root of its
  // parent, if it has one, is asked.
  function slotOf(element) {
    if (element.assignedSlot) {
      return element.assignedSlot;
    }
    const host = element.parentElement;
    const root = host && shadowRootOf(host);
    if (!root) {
      return null;
    }
    return [...root.querySelectorAll('slot')].find((slot) => slot.assignedNodes().includes(element)) || null;
  }

  // The element a browser draws an element inside: the slot it is assigned to,
  // else its parent, else the host of its shadow root.
  function composedParent(element) {
    return slotOf(element) || element.parentElement || element.getRootNode().host || null;
  }

  function windowOf(element) {
    return element.ownerDocument.defaultView;
  }

  function hiddenByStyle(element) {
    for (let node = element; node; node = composedParent(node)) {
      const style = windowOf(node).getComputedStyle(node);
      if (style.display === 'none' || Number(style.opacity) < MIN_OPACITY) {
        return true;
      }
    }
    const { visibility } = windowOf(element).getComputedStyle(element);
    return visibility !== 'visible';
  }

  function isItsLabel(top, field) {
    const label = top && top.closest('label');
    return Boolean(label) && label.control === field;
  }

  // Whether a frame's content is drawn only moved and scaled, which is what
  // `pointInParent` can map: no rotation, skew, mirroring, 3D, `zoom` or
  // `offset-path` on the frame or the elements around it in its own document.
  // A browser that lacks `zoom` or `offset-path` has none of either, which
  // reads as their initial values.
  function isMovedAndScaled(frame) {
    for (let node = frame; node; node = composedParent(node)) {
      const style = windowOf(node).getComputedStyle(node);
      const unzoomed = style.zoom === undefined || ['1', 'normal', '100%'].includes(style.zoom);
      if (!unzoomed || (style.offsetPath || 'none') !== 'none') {
        return false;
      }
      const scales = style.scale === 'none'
        || (style.scale.split(' ').length <= 2 && style.scale.split(' ').every((value) => parseFloat(value) > 0));
      const flat = style.translate.split(' ').length <= 2 && style.perspective === 'none';
      if (!scales || !flat || style.rotate !== 'none') {
        return false;
      }
      if (style.transform !== 'none') {
        const matrix = new DOMMatrixReadOnly(style.transform);
        const plain = matrix.is2D && Math.abs(matrix.b) < 1e-6 && Math.abs(matrix.c) < 1e-6
          && matrix.a > 0 && matrix.d > 0;
        if (!plain) {
          return false;
        }
      }
    }
    return true;
  }

  // Where a point of a frame's viewport is in the viewport of the document
  // that holds the frame, or null where that can't be told.
  function pointInParent(frame, x, y) {
    if (!isMovedAndScaled(frame) || frame.offsetWidth === 0 || frame.offsetHeight === 0) {
      return null;
    }
    const rect = frame.getBoundingClientRect();
    const style = windowOf(frame).getComputedStyle(frame);
    const inset = (side) => parseFloat(style[`border${side}Width`]) + parseFloat(style[`padding${side}`]);
    const scaleX = rect.width / frame.offsetWidth;
    const scaleY = rect.height / frame.offsetHeight;
    return {
      x: rect.left + (inset('Left') + x) * scaleX,
      y: rect.top + (inset('Top') + y) * scaleY,
    };
  }

  // Whether an element is drawn at a size the user can see: not hidden, and at
  // least MIN_SIZE wide and high.
  function isShown(element) {
    const rect = element.getBoundingClientRect();
    return !hiddenByStyle(element) && rect.width >= MIN_SIZE && rect.height >= MIN_SIZE;
  }

  // Whether the user can see the element: it is shown, and the topmost element
  // at its centre is it or its label. The same goes for each frame around it,
  // at the place in the frame's parent that the centre is drawn at: the frame
  // must be shown and the topmost element there.
  function isSeen(element) {
    if (!isShown(element)) {
      return false;
    }
    const rect = element.getBoundingClientRect();
    let point = { x: rect.left + rect.width / 2, y: rect.top + rect.height / 2 };
    for (let node = element; ;) {
      const top = node.getRootNode().elementFromPoint(point.x, point.y);
      if (top !== node && !(node === element && isItsLabel(top, element))) {
        return false;
      }
      const frame = windowOf(node).frameElement;
      if (frame === null) {
        return true;
      }
      point = isShown(frame) ? pointInParent(frame, point.x, point.y) : null;
      if (point === null) {
        return false;
      }
      node = frame;
    }
  }

  function isUsable(input) {
    return !input.disabled && !input.readOnly && isSeen(input);
  }

  // What a field says about itself, as words: its name, id, placeholder,
  // label and accessible name.
  function wordsOf(parts) {
    return parts
      .filter(Boolean)
      .join(' ')
      .replace(/([a-z])([A-Z])/g, '$1 $2')
      .toLowerCase();
  }

  function fieldWords(input) {
    const labels = [...input.labels].map((label) => label.textContent);
    return wordsOf([
      input.getAttribute('name'),
      input.getAttribute('id'),
      input.getAttribute('placeholder'),
      input.getAttribute('aria-label'),
      ...labels,
    ]);
  }

  // A form's words: its id, name, class and action, the headings in it and
  // its submit buttons' text. Inputs outside any form have none.
  function formWords(form) {
    if (!form) {
      return '';
    }
    const submits = [...form.querySelectorAll('button, input[type="submit"]')]
      .filter((button) => button.type === 'submit')
      .map((button) => button.value || button.textContent);
    const headings = [...form.querySelectorAll('h1, h2, h3, h4, h5, h6')]
      .map((heading) => heading.textContent);
    return wordsOf([
      form.getAttribute('id'),
      form.getAttribute('name'),
      form.getAttribute('class'),
      form.getAttribute('action'),
      form.getAttribute('role'),
      ...headings,
      ...submits,
    ]);
  }

  function isMarked(input, token) {
    return (input.getAttribute('autocomplete') || '').toLowerCase().split(/\s+/).includes(token);
  }

  // The fields that take a one-time code: the one marked for it, a row of
  // four to eight one-character fields, or one that reads as a code.
  function codeFields(inputs) {
    const candidates = inputs.filter((input) => CODE_TYPES.includes(input.type));
    const row = candidates.filter((input) => input.maxLength === 1);
    const marked = candidates.find((input) => isMarked(input, 'one-time-code'));
    if (marked && !row.includes(marked)) {
      return [marked];
    }
    if (row.length >= 4 && row.length <= 8) {
      return row;
    }
    if (marked) {
      return [marked];
    }
    const reading = candidates.find((input) => {
      const words = fieldWords(input);
      return CODE.test(words) && !NOT_CODE.test(words);
    });
    return reading ? [reading] : [];
  }

  // Whether a form's words read as a sign-up: a sign-in page may offer to
  // create an account in a heading, so sign-up words count only if the words
  // don't also read as a sign-in.
  function readsAsSignUp(words) {
    return SIGNUP.test(words) && !SIGNIN.test(words);
  }

  function nearestBefore(candidates, inputs, password) {
    const before = candidates.filter((input) => inputs.indexOf(input) < inputs.indexOf(password));
    return before.at(-1);
  }

  // The fields of a form with a password field. A sign-up form has none, a
  // change-password form its current password alone, a login form all.
  function planPasswordForm(inputs, passwords, words) {
    const newMarked = passwords.filter((input) => isMarked(input, 'new-password'));
    const currentMarked = passwords.filter((input) => isMarked(input, 'current-password'));
    const noneMarked = newMarked.length === 0 && currentMarked.length === 0;
    const readsChange = CHANGE.test(words);

    const signup = newMarked.length === passwords.length
      || (noneMarked && passwords.length === 2 && !readsChange)
      || (currentMarked.length === 0 && readsAsSignUp(words));
    if (signup) {
      return { signup: true };
    }

    const password = currentMarked[0] || passwords[0];
    const change = (currentMarked.length > 0 && newMarked.length > 0)
      || (noneMarked && (passwords.length === 3 || (passwords.length === 2 && readsChange)));
    if (change) {
      return { password };
    }

    const totp = codeFields(inputs);
    const names = inputs.filter((input) => TEXT_TYPES.includes(input.type) && !totp.includes(input));
    const username = names.find((input) => isMarked(input, 'username'))
      || inputs.find((input) => isMarked(input, 'email'))
      || nearestBefore(names, inputs, password);
    return { username, password, totp };
  }

  // The first step of a sign-in split across pages: a code, or a username
  // alone in a form that isn't a search, a newsletter or a sign-up.
  function planPasswordlessForm(inputs, words) {
    const totp = codeFields(inputs);
    if (totp.length > 0) {
      return { totp };
    }
    const names = inputs.filter((input) => ['text', 'email'].includes(input.type));
    const formSignsUp = readsAsSignUp(words);
    const allowed = (input) => {
      const own = `${words} ${fieldWords(input)}`;
      return !SEARCH.test(own) && !NEWSLETTER.test(own) && !formSignsUp && !SIGNUP.test(fieldWords(input));
    };
    const marked = names.find((input) => (isMarked(input, 'username') || isMarked(input, 'email')) && allowed(input));
    if (marked) {
      return { username: marked };
    }
    const reading = names.filter((input) => LOGIN.test(fieldWords(input)) && allowed(input));
    return reading.length === 1 ? { username: reading[0] } : {};
  }

  function planForm(inputs, words) {
    const passwords = inputs.filter((input) => input.type === 'password');
    return passwords.length > 0
      ? planPasswordForm(inputs, passwords, words)
      : planPasswordlessForm(inputs, words);
  }

  function fieldsOf(plan) {
    return KINDS.flatMap((kind) => [plan[kind] || []].flat().map((element) => ({ kind, element })));
  }

  // The input the user last focused, through frames and shadow roots.
  function focusedInput() {
    let root = document;
    for (;;) {
      const active = root.activeElement;
      const next = active && (shadowRootOf(active) || frameDocumentOf(active));
      if (!next) {
        return active;
      }
      root = next;
    }
  }

  // The forms of the page that have a usable field, each with the plan for
  // it. The inputs outside any form of a document count as one form.
  function plansOfPage() {
    const forms = new Map();
    for (const element of allElements()) {
      if (element.tagName === 'INPUT' && isUsable(element)) {
        const key = element.form || element.ownerDocument;
        forms.set(key, [...(forms.get(key) || []), element]);
      }
    }
    return [...forms].map(([key, inputs]) => ({
      inputs,
      plan: planForm(inputs, formWords(key.tagName === 'FORM' ? key : null)),
    }));
  }

  function choosePlan(plans) {
    const fills = (entry) => fieldsOf(entry.plan).length > 0;
    const focused = focusedInput();
    const focusedEntry = plans.find((entry) => entry.inputs.includes(focused));
    if (focusedEntry && (fills(focusedEntry) || focusedEntry.plan.signup)) {
      return focusedEntry.plan;
    }
    return (plans.find(fills) || plans.find((entry) => entry.plan.signup) || { plan: {} }).plan;
  }

  function pageHasLogin() {
    return plansOfPage().some((entry) => fieldsOf(entry.plan).length > 0);
  }

  globalThis.kpaFinder = { KINDS, plansOfPage, choosePlan, fieldsOf, pageHasLogin, isUsable };
})();
