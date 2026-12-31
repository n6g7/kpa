# Glossary

kpa is a **daemon** for Linux and macOS that holds KeePass **databases** and
serves what they hold to SSH, the browser and the command line. Names in the
code, the docs and the messages users see follow this file.

## Databases

**Daemon**:
kpa itself, running: the one process that holds the **databases** and answers
every **front end**.
_Avoid_: agent (except in "SSH agent", "launch agent" and the tagline)

**Database**:
A KeePass file kpa is configured to hold, under its own name. It is
**unlocked** and **locked** as a whole.
_Avoid_: vault, kdbx

**Entry**:
One record in a **database**: a title, fields and attachments. It may serve as
a **login**, an SSH key or a **passkey**.
_Avoid_: item, record

**Secret**:
A value an **entry** holds in a field or an attachment, such as a password, a
TOTP seed or a private key. Each is **shareable** or **derive-only**.

**Shareable**:
Said of a **secret** that may leave kpa as it is, as a **fill** or a copy
hands it on. A field's text is shareable unless it is a TOTP seed or a
passkey's private key; KeePass marking a field protected doesn't change that.

**Derive-only**:
Said of a **secret** kpa only uses to make something new: a TOTP seed makes a
code, a private key a signature. Every attachment is derive-only.

**Master password**:
What unlocks a **database**, with its keyfile if it has one.
_Avoid_: passphrase, secret, password (bare)

**Use**:
One time kpa hands on or uses a **secret** for a **requester**: an SSH
signature, a **passkey** sign-in, a **fill** or a copy.

## Locking

**Unlock / lock**:
To unlock is to open a **database** with its **master password** or a
**quick unlock**; to lock is to close it and drop all that the unlock made.
An unlock is also the span between the two, as in "once per unlock".
_Avoid_: unlocked session, session (bare)

**Auto-lock**:
The **front end** that locks **databases** without being asked: on a
**screen lock**, at sleep and after idle time.
_Avoid_: lock triggers, autolock

**Screen lock**:
The user's screen locker engaging on the **display session**.
_Avoid_: lock screen, locked screen

**Quick unlock**:
On a Mac, **unlocking** a **database** with Touch ID instead of the **master
password**, for a while after the password last unlocked it.

## Who asks

**Front end**:
One of kpa's five ways in: the control socket, the browser, the **SSH
agent**, the **tray** and **auto-lock**. All but auto-lock can unlock.
_Avoid_: frontend, interface

**SSH agent**:
The **front end** that signs with the SSH keys of unlocked **databases** for
ssh.
_Avoid_: agent (bare)

**Tray**:
kpa's icon and its menu, which shows which **databases** are locked and locks
or unlocks them. On a Mac it sits in the menu bar.
_Avoid_: status icon, status item, menu bar icon

**Requester**:
The program on the other end of a connection to a **front end**, with what kpa
knows of it: its user, its command and its **request origin**.
_Avoid_: caller, client, peer (except where code reads the OS socket)

**Request origin**:
Where a **requester** runs: inside the **display session**, outside it, or
kpa can't tell.
_Avoid_: origin (bare), place

**Display session**:
The graphical session the user sits at, where kpa's on-screen **prompts**
appear.
_Avoid_: session (bare)

## Asking the user

**Prompt**:
A question kpa puts to the user, on screen or on the terminal a **requester**
passed: a **password prompt**, a **confirm prompt**, or a choice of
**entries**.

**Prompt program**:
The external program the config names to show a **prompt** on screen.
_Avoid_: approval program

**Password prompt**:
The **prompt** that asks for a **master password**.
_Avoid_: unlock prompt

**Confirm prompt**:
The **prompt** that asks the user to allow or deny one **use** of an SSH key
or a **passkey**.
_Avoid_: approval prompt

**Approval**:
The user allowing one **use**, at a **confirm prompt** or through the
**device check**.

**Grant**:
What an **approval** leaves when its key or site is confirmed once per
**unlock**: later **uses** go through without a **confirm prompt** until the
lock.
_Avoid_: kept approval, remembered approval

**Device check**:
On a Mac, Touch ID answering a **confirm prompt** in place of the **prompt
program**, on a **Touch ID sheet**.

**Touch ID sheet**:
macOS's Touch ID dialog, which the **device check** and **quick unlock** both
raise.
_Avoid_: sheet (bare), fingerprint sheet; fingerprint for a finger (an SSH
key's fingerprint keeps the word)

## Browser

**Browser extension**:
kpa's extension for Chromium and Firefox, which **fills** **logins** and signs
in with **passkeys**.
_Avoid_: autofill (for the whole feature)

**Login**:
An **entry** a **database** serves to the **browser extension** for the pages
it matches.
_Avoid_: credential, account; SSH login (say SSH session)

**Fill**:
The **browser extension** writing a **login**'s fields into a page the user
picked it for.
_Avoid_: autofill

**Passkey**:
A WebAuthn key stored in an **entry**, which kpa signs in to a site with.
_Avoid_: credential (except "credential id")

**Passkey autofill**:
kpa answering a page that waits for a **passkey** as it loads, for a site
that has it on.

**Page origin**:
The web origin of the page the **browser extension** acts on, which a
**login** or **passkey** must match.
_Avoid_: origin (bare)

## Notifications

**Notification**:
The desktop notification kpa posts for a **use**: a headline naming the kind
of use, with nothing from the **database** in it, and the details below.
_Avoid_: notice (the code type only); for the OS's own lock, sleep and
session messages, say OS event
