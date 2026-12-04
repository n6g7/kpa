// Writes the values kpa answered into the fields find.js found, as typing
// would. Injected into the tab's top frame, in the extension's isolated world,
// where setting a field's value reaches the browser's own setter, below the
// one frameworks put on their fields, so they see the change.
//
// It defines `globalThis.kpaFill({origin, values})`, which the background
// calls with `values`, the value of each kind asked for, and `origin`, the
// origin kpa matched. It writes a kind's field only if the field is still in
// the page, still passes find.js's gate, and its document's origin is still
// `origin`; and never a value longer than the field's `maxlength`. It never
// submits a form and keeps nothing. The field written last is left focused,
// not blurred: when the popup closes and the page's window gets the focus
// back, the caret is in that field, and Enter submits the form. Its value is
// `{written, left}`: the kinds written, and each kind left alone with the
// reason: `gone` (the field isn't there any more, isn't usable, or its frame
// moved to another origin), `too_short` (its `maxlength` is shorter than the
// value) or `code_length` (a row of fields isn't as long as the code).
(() => {
  const KINDS = ['username', 'password', 'totp'];

  function fieldsOfKind(kind) {
    const found = globalThis.kpaFound ? globalThis.kpaFound.fields : [];
    return found.filter((field) => field.kind === kind).map((field) => field.element);
  }

  // Whether a field is still the one found: in the page, in a document of the
  // matched origin, and passing the gate.
  function stillThere(element, origin) {
    return element.isConnected
      && element.ownerDocument.location.origin === origin
      && globalThis.kpaFound.isUsable(element);
  }

  function fitsIn(element, text) {
    return element.maxLength < 0 || element.maxLength >= text.length;
  }

  // Moves the focus to or from a field. A window that doesn't have the focus,
  // as a page doesn't while the popup is open, gets none of the focus events
  // from it, so the ones a page's own code listens for are raised here.
  function moveFocus(element, move, events) {
    let raised = false;
    const note = () => { raised = true; };
    element.addEventListener(events[0], note);
    move();
    element.removeEventListener(events[0], note);
    if (!raised) {
      element.dispatchEvent(new FocusEvent(events[0]));
      element.dispatchEvent(new FocusEvent(events[1], { bubbles: true }));
    }
  }

  // Types into fields one after the other, raising the events a page's own
  // code listens for, in the order typing raises them. A field's blur waits
  // for the next field to be typed in: the one typed in last is never blurred,
  // and is the page's active element when the fill is done.
  function typist() {
    let focused = null;

    // Blurs the field typed in last. Whether there was one.
    function release() {
      const element = focused;
      focused = null;
      if (element) {
        moveFocus(element, () => element.blur(), ['blur', 'focusout']);
      }
      return element !== null;
    }

    function type(element, text) {
      release();
      moveFocus(element, () => element.focus(), ['focus', 'focusin']);
      element.value = text;
      element.dispatchEvent(new InputEvent('input', {
        bubbles: true,
        composed: true,
        inputType: 'insertText',
        data: text,
      }));
      element.dispatchEvent(new Event('change', { bubbles: true }));
      focused = element;
    }

    return { release, type };
  }

  // The reason a kind's fields can't take the value, or null if they can: one
  // digit goes into each field of a row, which must be as long as the code.
  function refusal(elements, text, origin) {
    if (elements.length === 0 || !elements.every((element) => stillThere(element, origin))) {
      return 'gone';
    }
    if (elements.length > 1) {
      const digitsFit = elements.every((element) => fitsIn(element, text[0]));
      return elements.length === text.length && digitsFit ? null : 'code_length';
    }
    return fitsIn(elements[0], text) ? null : 'too_short';
  }

  globalThis.kpaFill = ({ origin, values }) => {
    const written = [];
    const left = [];
    const typing = typist();
    // In a fixed order: the browser may reorder what it passes in.
    for (const kind of KINDS.filter((each) => each in values)) {
      const text = values[kind];
      const elements = fieldsOfKind(kind);
      let reason = refusal(elements, text, origin);
      if (!reason && typing.release()) {
        // The blur of the field typed in before may have changed the page.
        reason = refusal(elements, text, origin);
      }
      if (reason) {
        left.push({ kind, reason });
      } else {
        elements.forEach((element, i) => typing.type(element, elements.length > 1 ? text[i] : text));
        written.push(kind);
      }
    }
    // The fill is done: the outlines have nothing more to show.
    if (globalThis.kpaOutlines) {
      globalThis.kpaOutlines.restore();
    }
    return { written, left };
  };
})();
