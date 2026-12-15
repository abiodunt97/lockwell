---
version: 1
slug: "apps-desktop-src-main-ts"
primary_target: "apps/desktop/src/main.ts"
related_targets: ["apps/desktop/src/style.css"]
---

# Lockwell desktop app

Scope: every window of `apps/desktop` (the main window and each item dialog). Visitor mode: Operate.

Audience and job: people protecting private files on their own computer. They lock, unlock, lock again, change a password or recover an interrupted task, and must see each item's state at a glance.

Constraints: CSP allows styles, fonts and images from the app only. Always bright chrome, whatever the system mode. Every dialog keeps its buttons in view. Text and state labels stay exactly as they are (tests and screen readers depend on them).

Chosen direction: chrome on every surface, pinned by the user after rejecting a navy design with chrome details. Memorable moment: the lamp state plate on each item.

## Direction contract

THESIS: Every surface of Lockwell is polished chrome, like the user's padlock: the ground, the pillar, the title bars and the keys. Words are stamped into the metal. It refuses a flat app with a few metallic buttons, and the dark navy look the user rejected.

OWN-WORLD: Mirror-bright silver with soft reflections and a dark bevelled edge on every part. A polished pillar for the navigation with the padlock logo, chrome title and base bars, silver keys with a soft horizon reflection, black chrome for the 1 action a window is for, slots cut into the metal for fields and states, engraved grooves. Blue only for focus, ticks and progress. Chakra Petch for the wordmark and headings, system UI for the rest.

STORY: The user sees every item and its state, knows which ones are open, acts in 1 click, and feels the app is made of the same metal as the lock.

FIRST VIEWPORT: Main window 1056 by 690. A 200px chrome pillar with the padlock logo at 64px and the stamped LOCKWELL wordmark, then 3 nav keys, the current one held down with its lamp lit. A chrome title bar across the workspace: "Protected items" left, Lock file (silver) and Lock folder (black chrome) right. Below on the polished ground: the search slot with Refresh and Lock all, then items between engraved grooves, each with its lamp state plate and Unlock or Show as a silver key.

FORM: Pinned by the user's answers on 2026-12-12 (every surface chrome, the padlock as logo, always bright), so no roll and no seed key. Signature move: the lamp state plate, blue when locked, amber while unlocked, red when it needs attention, steel when it's busy or open on another device.

FINISH: unreviewed and undocumented is unfinished; this build ends with the finish review, the verdict, DESIGN.md, and every shipping raster carrying its provenance
