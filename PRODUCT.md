# Product

<!-- impeccable:product-schema 1 -->

## Platform

web

The desktop app (`apps/desktop`) is a Tauri 2 window with a TypeScript page and no
framework. It runs in the system webview: WebView2 on Windows, WebKit on macOS and Linux.

## Users

People who want to keep private files private on their own computer: a passport scan, tax
returns, a folder of personal documents. They use Windows, macOS or Linux, and sometimes
keep items on a NAS share. They aren't security experts, and they reach Lockwell from the
file manager's right-click menu or by double-clicking a locked item. The main window is
where they see every item at once, recover an interrupted task, and change settings.
(Confirmed with the user, 2026-12-12.)

## Product Purpose

Lockwell puts a password on a folder or a single file. It encrypts the contents in place and
replaces the folder or file with a locked item. Unlocking shows the files on a new drive,
and locking again makes the drive go away. Success is a user who locks, unlocks and locks
again without ever wondering whether their files are safe or lost.

## Positioning

Free and local: no account, no cloud service, no tracking. 1 password per item. Every
locked item is a standard Cryptomator vault (format 8), so the files can be opened without
Lockwell.

## Operating Context

- Entry points: the file manager's right-click menu (Lock folder, Lock file, and on a protected
  item Unlock or Lock with Remove protection, each with the padlock), double-clicking a
  `.lwfolder` or `.lwfile`, and the main window.
- Windows: the main window (Protected items, Recovery, Settings) at 1056 by 690, and 1 small
  dialog per item and action, from 468 by 400 (unlock, lock now) to 560 by 710 (lock a
  folder or file).
- An unlocked item stays unlocked until the user locks it. Lockwell locks items after the
  computer sleeps (a setting, on by default) and at logout and shutdown.

## Capabilities and Constraints

- Lock, unlock, lock now, lock all, change password, password reminder, remove protection,
  recovery of interrupted tasks, and settings (lock after sleep, items in sync folders, keep
  the original).
- The page's content security policy allows styles, scripts, fonts and images only from
  the app itself: no hosted fonts, no data URIs, no inline styles.
- Every dialog must keep its buttons in view when its window is small, and keyboard focus
  must stay where the user was when a window is built again.
- Errors name what happened and what to do. Lockwell never claims files are saved without
  confirmation.

## Brand Commitments

- Name: Lockwell. Extensions `.lwfolder` and `.lwfile`.
- The look is chrome: every surface of every window is polished silver metal, like the
  user's simple chrome padlock (`lockwellimg2.png`, supplied 2026-12-12). That padlock is
  the logo in the main window and the app icon on Windows, macOS and Linux. (Confirmed with
  the user, 2026-12-12. A first design, navy with a grid and only chrome details, was
  rejected as "not chrome at all".)
- Always bright chrome, whatever the system's light or dark mode. (Confirmed with the user,
  2026-12-12.)
- Writing: simple, direct language. Digits for numbers, contractions, no em dashes, no
  semicolons.

## Evidence on Hand

- README screenshots in `docs/images/`, made from synthetic data (Finance, Passport.pdf,
  Tax returns).
- No testimonials, user counts or security audit exist. No security review has been done,
  and the README says so. Never claim otherwise.

## Product Principles

1. The user's files are never at risk from the interface: every destructive step says what
   it does before it does it.
2. State is always visible: locked, unlocked, open on another device, or needing recovery.
3. Simple verbs for every action: Lock, Unlock, Lock now, Remove protection.
4. Local and private by default. Nothing leaves the computer.

## Accessibility & Inclusion

Full keyboard use with visible focus. Text and controls meet WCAG 2.1 AA contrast on the
chrome surfaces. Screen readers get labels for every row action, and status changes are
announced without reading timers aloud.
