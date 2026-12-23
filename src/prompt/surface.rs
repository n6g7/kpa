//! Where a secret is asked for: on screen, or on a terminal a requester
//! passed. A pure decision.

use super::{PromptOn, Terminal};

/// The places a secret may be asked, as the front end that asks knows them.
#[derive(Debug, Clone, Copy)]
pub struct Surfaces<'a> {
    /// Whether a prompt may appear on screen: the front end's own gate
    /// (`authz::may_prompt_on_screen`, or the display session's state) allows
    /// it.
    pub screen: bool,
    /// The terminal the requester passed, if any.
    pub terminal: Option<&'a Terminal>,
    /// The place the request names (`kpa unlock --terminal`), if it does.
    pub preferred: Option<PromptOn>,
}

impl Surfaces<'_> {
    /// The screen alone, for a front end that has gated it already: the
    /// browser, the SSH agent and the tray.
    pub fn screen() -> Surfaces<'static> {
        Surfaces {
            screen: true,
            terminal: None,
            preferred: None,
        }
    }
}

impl Surfaces<'_> {
    /// Whether a secret is asked for on screen.
    pub fn on_screen(&self) -> bool {
        pick(self.screen, self.terminal.is_some(), self.preferred) == Some(Surface::Screen)
    }
}

/// Where a secret is asked for, once a [`Surfaces`] is decided on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Surface {
    Screen,
    Terminal,
}

/// Where to ask: a request that names a place is asked there or nowhere, the
/// screen only where a prompt may appear on it and the terminal only if one
/// was passed. Otherwise the screen where a prompt may appear, and the
/// terminal where not. `None` where there is nowhere to ask, since nobody
/// could answer.
pub(super) fn pick(
    screen_allowed: bool,
    has_terminal: bool,
    preferred: Option<PromptOn>,
) -> Option<Surface> {
    match preferred {
        Some(PromptOn::Screen) => screen_allowed.then_some(Surface::Screen),
        Some(PromptOn::Terminal) => has_terminal.then_some(Surface::Terminal),
        None if screen_allowed => Some(Surface::Screen),
        None => has_terminal.then_some(Surface::Terminal),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A secret is asked on screen exactly where `pick` says so.
    #[test]
    fn on_screen_follows_the_pick() {
        use PromptOn::{Screen, Terminal};
        for (screen, preferred, expected) in [
            (true, None, true),
            (false, None, false),
            (true, Some(Screen), true),
            (false, Some(Screen), false),
            (true, Some(Terminal), false),
            (false, Some(Terminal), false),
        ] {
            let surfaces = Surfaces {
                screen,
                terminal: None,
                preferred,
            };
            assert_eq!(
                surfaces.on_screen(),
                expected,
                "screen {screen}, {preferred:?}"
            );
        }
    }

    #[test]
    fn a_prompt_is_asked_on_screen_where_one_may_appear_and_otherwise_on_the_terminal() {
        use PromptOn::{Screen, Terminal};
        use Surface::{Screen as OnScreen, Terminal as OnTerminal};

        // (screen allowed, terminal passed, where the request prefers) and
        // where it is asked.
        for (screen_allowed, has_terminal, preferred, expected) in [
            (true, true, None, Some(OnScreen)),
            (true, false, None, Some(OnScreen)),
            (false, true, None, Some(OnTerminal)),
            (false, false, None, None),
            // The terminal, even where the screen would do.
            (true, true, Some(Terminal), Some(OnTerminal)),
            (false, true, Some(Terminal), Some(OnTerminal)),
            (true, false, Some(Terminal), None),
            (false, false, Some(Terminal), None),
            // The screen only, never the terminal.
            (true, true, Some(Screen), Some(OnScreen)),
            (true, false, Some(Screen), Some(OnScreen)),
            (false, true, Some(Screen), None),
            (false, false, Some(Screen), None),
        ] {
            assert_eq!(
                pick(screen_allowed, has_terminal, preferred),
                expected,
                "screen allowed: {screen_allowed}, terminal passed: {has_terminal}, \
                 preferred: {preferred:?}"
            );
        }
    }
}
