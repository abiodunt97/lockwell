import { Channel, invoke } from '@tauri-apps/api/core';
import { advance, bytes, canCancel, changedOriginal, claimInUse, claimReview, claimWait, countdown, counted, damagedLeftOut, dismissal, FIRST_WARNINGS, folderClaimReview, heldBy, itemKind, itemState, KEEP_ORIGINAL_DISCLAIMER, kindText, launcherKind, leftAfterClear, leftBehind, lostChangesWarning, mayRunAgain, needsRecovery, NEW_PASSWORD_RULE, newPasswordProblem, noticeFor, nothingToClear, originalChoice, recentClaim, recoveryPlan, takenOverWarning, warningsCut, type ClaimReview, type InspectedClaim, type ItemState, type Kind, type LockAllReply, type LockedReply, type LockNoticesReply, type Marker, type OperationEvent, type ProgressState, type RecoveryDecision } from './model';
import './style.css';

type Route = { action: 'manage' | 'invalid' } | { action: 'open' | 'lock' | 'lockWarning' | 'claim' | 'reminder' | 'protect' | 'protectFile' | 'changePassword' | 'restore'; path: string };
// fromUrl: a lockwell:// URL asked for this window, which any program or web page can send.
type Boot = (Route | { action: 'recovery' }) & { fromUrl?: boolean };
type SyncPolicy = 'readOnly' | 'ask' | 'allow';
// `entry`: the file or folder inside the item an error is about (a name remove protection
// can't restore). It may be a decrypted name: shown here, never logged. A problem the page
// found itself has no code, and may say which field to fix (`focus`).
type Problem = { code: string; message: string; userAction?: string; entry?: string; focus?: HTMLElement };
type Item = { displayName: string; launcher: string; kind: string; packageId: string; unlockedSession?: string; claim?: { state: string; purpose?: string; description?: string; thisDevice?: boolean }; pendingOperation?: Marker; hasReminder?: boolean; sync?: { service: string; policy: SyncPolicy; readOnly: boolean } };
// `needsAttentionMessage`: why the last lock left it unlocked, and what to do.
type Session = { sessionId: string; displayName: string; launcher: string; packageId: string; kind?: string; mountPoint?: string; primaryFile?: string; notice?: string; needsAttention?: string; needsAttentionMessage?: string };
// truncated: the controller cut the list to fit 1 message, so a session missing from it may still be unlocked.
type Sessions = { sessions: Session[]; truncated?: boolean };
type Opened = { needsPassword?: { item: Item }; unlocked?: { session: Session }; alreadyUnlocked?: { session: Session } };
type Pending = { operationId: string; kind: string; phase: string; parent: string; description: string; needsPassword: boolean; lastError?: string };
type Unreadable = { path: string; message: string; code: string };
type Preflight = { name: string; source: string; parent?: string; kind: string; files: number; bytes: number; availableBytes: number; requiredBytes: number; warnings: string[]; warningsTotal: number };
type Settings = { lockOnSessionLock: boolean; sessionEventsSupported: boolean; keepOriginal: boolean; syncFolders?: SyncPolicy; touchIdUnlock?: boolean; settingsNotice?: string };
// Touch ID unlock (macOS): the app has it, the setting allows it, the item has a kept password.
type TouchIdState = { available: boolean; allowed: boolean; enrolled: boolean };
// macFUSE on a Mac: what the guided setup needs to know (only Macs answer).
type MacFuse = { installed: boolean; version?: string | null; current: boolean; fskit: boolean; enabled?: boolean | null; offered: string };
type Diagnostics = { engine?: string; java?: string; mountProviders: string[]; logFolder: string; issue?: Problem };
type About = { version: string; source: string };

// Where a claim is read and cleared: on an item, or on a folder, where it lets only 1 lock run
// at a time.
type ClaimPlace = { path: string; kind: Kind; folder?: boolean };
// What happens once nothing holds the item any more, and what the key that does both says.
type Afterwards = { label: string; run: () => void };
// `retained.changed`: what Lockwell kept of an original it was asked to delete, and why.
type Protected = { launcher: string; original: { retained?: { path: string; changed?: string } } };
type Removed = { restored: string; extraFiles?: string; package: { retained?: { launcher: string } }; damaged?: { total: number; names: string[] } };

const app = document.querySelector<HTMLElement>('#app')!;
let closeWhileBusy = false;
// Requests and native message boxes the page is waiting for.
let waiting = 0;
// The page shown can go out of date, so the same dialog asked for again may run it afresh
// (mayGoStale). Every new page starts without it: a page that reports what an action did
// may hold the only copy of a warning, and must stay until the user closes it.
let stale = false;

function tracked<T>(promise: Promise<T>): Promise<T> {
  waiting += 1;
  return promise.finally(() => { waiting -= 1; });
}

// The same dialog asked for again (desktop.rs, Placement::Again) runs afresh, so it never
// shows a page that's out of date, such as "already locked" for an item unlocked since. Only
// a page that can go out of date, and only when it's idle: no field the user may be typing
// in, and no operation, request or message box under way. Otherwise the request only brings
// the window forward.
Reflect.set(window, 'lockwellAgain', () => {
  if (mayRunAgain({ stale, busy: closeWhileBusy, pending: waiting, fields: app.querySelectorAll('input, select, textarea').length })) location.reload();
});

function el<K extends keyof HTMLElementTagNameMap>(tag: K, text?: string, className?: string): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag);
  if (text !== undefined) node.textContent = text;
  if (className) node.className = className;
  return node;
}

function button(text: string, action?: () => void, variant = 'secondary'): HTMLButtonElement {
  const node = el('button', text, variant);
  node.type = 'button';
  if (action) node.onclick = action;
  return node;
}

function show(...nodes: Node[]) {
  app.replaceChildren(...nodes);
  app.setAttribute('aria-busy', 'false');
  stale = false;
}

// The page just shown says what was true when it ran, and may run again (see `stale`).
function mayGoStale() { stale = true; }

// A mistake the page found before sending anything.
function mistake(message: string, focus?: HTMLElement): Problem {
  return { code: '', message, focus };
}

const encoder = new TextEncoder();

// The command travels as bytes, so the desktop process reads each password straight into a
// buffer it wipes, without a JSON value in between. The WebView copies the bytes into its
// request before invoke returns, so they're zeroed here at once. The progress channel goes
// in a header.
function request<T>(name: string, args: object = {}, onEvent?: (event: OperationEvent) => void, headers: Record<string, string> = {}): Promise<T> {
  const events = new Channel<OperationEvent>();
  events.onmessage = event => onEvent?.(event);
  const body = encoder.encode(JSON.stringify({ [name]: args }));
  try {
    return tracked(invoke<T>('controller', body, { headers: { ...headers, 'Lockwell-Events': events.toJSON() } }));
  } finally {
    body.fill(0);
  }
}

function problem(error: unknown): Problem {
  if (typeof error === 'object' && error !== null && 'code' in error && 'message' in error) return error as Problem;
  return { code: 'INTERNAL', message: 'Lockwell couldn’t complete this request.' };
}

function alert(error: unknown): HTMLElement {
  const issue = problem(error);
  const node = el('section', undefined, 'alert');
  node.setAttribute('role', 'alert');
  node.append(el('strong', issue.message));
  if (typeof issue.entry === 'string' && issue.entry) {
    const entry = el('p', `Inside the item: ${issue.entry}`, 'path');
    entry.title = issue.entry;
    node.append(entry);
  }
  if (issue.userAction && issue.userAction !== issue.message) node.append(el('p', issue.userAction));
  if (issue.code) node.append(el('small', issue.code));
  return node;
}

function close() { void invoke('close_dialog'); }
function dialog(action: string, path: string) { return invoke('open_dialog', { action, path }); }

function heading(title: string, path?: string): HTMLElement {
  const section = el('header', undefined, 'dialog-heading');
  section.append(el('h1', title));
  if (path) {
    const location = el('p', path, 'path');
    location.title = path;
    section.append(location);
  }
  return section;
}

// What the page is waiting for. A controller that's just starting can take 30 seconds to
// answer, so after a few seconds the page also says how long it has been. Screen readers get
// `text` only, never the seconds.
const SLOW_AFTER_SECS = 3;
function waitingFor(text: string): HTMLElement {
  const box = el('div', undefined, 'waiting');
  const status = el('p', text, 'muted');
  status.setAttribute('role', 'status');
  const hint = el('p', undefined, 'muted');
  hint.setAttribute('aria-hidden', 'true');
  hint.hidden = true;
  box.append(status, hint);
  const since = Date.now();
  const timer = window.setInterval(() => {
    if (!box.isConnected) { window.clearInterval(timer); return; }
    const seconds = Math.floor((Date.now() - since) / 1000);
    if (seconds < SLOW_AFTER_SECS) return;
    hint.textContent = `Still working, ${counted(seconds, 'second')} so far.${seconds <= 30 ? ' If Lockwell is just starting, this can take up to 30 seconds.' : ''}`;
    hint.hidden = false;
  }, 1000);
  return box;
}

const viewRecovery = () => void invoke('open_recovery');

// `review`: shows what holds the item. `main` makes it the key to press, instead of Retry or
// View recovery. `keep`: the error says what an action did to the files, not what a look found.
type ErrorOptions = { review?: { run: () => void; main: boolean }; keep?: boolean };
function errorPage(title: string, path: string, error: unknown, retry?: () => void, options: ErrorOptions = {}) {
  const issue = problem(error);
  const { review, keep } = options;
  const recover = needsRecovery(issue.code);
  // Trying again can't work then, and would replace the message that says where the files are.
  const again = recover ? undefined : retry;
  const choices: Array<{ label: string; run: () => void; main: boolean }> = [];
  if (recover && !review?.main) choices.push({ label: 'View recovery', run: viewRecovery, main: true });
  if (review) choices.push({ label: 'Review', run: review.run, main: review.main });
  if (again) choices.push({ label: 'Retry', run: again, main: !review?.main });
  // The key to press comes last, where every dialog has it.
  choices.sort((one, other) => Number(one.main) - Number(other.main));
  const actions = el('div', undefined, 'actions');
  const dismiss = button(again ? 'Cancel' : 'Close', close, choices.length ? 'secondary' : 'primary');
  const keys = choices.map(choice => button(choice.label, choice.run, choice.main ? 'primary' : 'secondary'));
  actions.append(dismiss, ...keys);
  // Open files: 1 plate says the item is still unlocked and why, with the unlocked light.
  const plate = alert(issue);
  if (issue.code === 'OPEN_HANDLES') {
    plate.classList.add('still-unlocked');
    plate.prepend(el('p', 'Still unlocked. Close the item’s files, then try again.', 'attention'));
  }
  show(heading(title, path), plate, actions);
  // A message that may be the only one to say where the files are never goes by itself.
  if (!(keep && recover)) mayGoStale();
  (keys.at(-1) ?? dismiss).focus();
}

async function inspectClaim(place: ClaimPlace): Promise<InspectedClaim> {
  if (!place.folder) return (await request<{ claimInspected: InspectedClaim }>('inspectClaim', { path: place.path })).claimInspected;
  return (await request<{ conversionClaimInspected: InspectedClaim }>('inspectConversionClaim', { path: place.path })).conversionClaimInspected;
}

// An error whose item, or folder, has a claim to look at. "In use" becomes who uses it. Any
// other error keeps its message, which says what happened, and loses the command line's advice.
function heldProblem(issue: Problem, place: ClaimPlace, view?: InspectedClaim): Problem {
  if (issue.code !== 'ITEM_BUSY') return { ...issue, userAction: 'Review shows what still holds the item, and can clear it.' };
  // `inspectClaim` refused: this computer still uses the item itself.
  if (!view) return { ...issue, userAction: 'This computer still uses it. Close what uses its files, then try again.' };
  return { ...issue, ...heldBy(view, place.kind, place.folder) };
}

// What an error about an item in use, or one that needs recovery, can lead to. The controller
// knows: `inspectClaim` shows what holds the item, and refuses when this computer has an
// unfinished operation to recover first. It changes nothing.
async function behind(place: ClaimPlace, issue: Problem): Promise<{ view?: InspectedClaim; review: boolean; recover: boolean }> {
  if (issue.code !== 'ITEM_BUSY' && issue.code !== 'RECOVERY_REQUIRED') return { review: false, recover: false };
  try {
    const view = await inspectClaim(place);
    return nothingToClear(view) ? { review: false, recover: false } : { view, review: true, recover: false };
  } catch (refused) {
    const { code } = problem(refused);
    // Still in use on this computer (a drive that's closing, for example): the page says so.
    return { review: issue.code === 'ITEM_BUSY' && code === 'ITEM_BUSY' && !place.folder, recover: code === 'RECOVERY_REQUIRED' };
  }
}

// The error of an item's dialog. An item that's surely left over, from a crash here or from an
// operation cut off on another computer, goes straight to the page that clears it, unless the
// error says what an action did (`keep`).
async function itemError(title: string, place: ClaimPlace, shownPath: string, error: unknown, retry: () => void, afterwards: Afterwards, keep = false) {
  const issue = problem(error);
  const { view, review, recover } = await behind(place, issue);
  if (view && leftBehind(view) && !keep) { claimPage(place, view, afterwards); return; }
  const main = Boolean(view && (leftBehind(view) || issue.code === 'RECOVERY_REQUIRED'));
  const shown = review ? heldProblem(issue, place, view)
    : recover ? { ...issue, code: 'RECOVERY_REQUIRED', userAction: 'An operation on this computer didn’t finish. Finish it under Recovery.' } : issue;
  errorPage(title, shownPath, shown, retry, { keep, review: review ? { run: () => void reviewClaim(place, afterwards), main } : undefined });
}

// What holds the item now. From a dialog's error, and from the item's row in the list.
async function reviewClaim(place: ClaimPlace, afterwards: Afterwards) {
  show(heading(place.folder ? 'Checking the folder' : kindText(place.kind).checking, place.path), waitingFor('Reading its claim…'));
  try {
    const view = await inspectClaim(place);
    if (nothingToClear(view)) afterwards.run();
    else claimPage(place, view, afterwards);
  } catch (error) { errorPage(place.folder ? 'Couldn’t check the folder' : 'Couldn’t check the item', place.path, error, () => void reviewClaim(place, afterwards)); }
}

const review = (place: ClaimPlace, view: InspectedClaim): ClaimReview => {
  const now = Math.floor(Date.now() / 1000);
  return place.folder ? folderClaimReview(view, now) : claimReview(view, place.kind, now);
};

// Files and folders an operation left next to the item, and why to keep them.
function leftoverList(warning: string, paths: string[]): HTMLElement {
  const box = el('section', undefined, 'facts leftovers');
  box.setAttribute('aria-label', 'Left next to the item');
  const list = el('ul');
  for (const path of paths) list.append(el('li', path));
  box.append(el('strong', warning), list);
  return box;
}

function factList(facts: Array<[string, string]>): HTMLElement {
  const list = el('dl');
  for (const [name, value] of facts) list.append(el('dt', name), el('dd', value));
  return list;
}

// What holds an item or a folder, whose it is, and 1 key that clears it once the user confirms
// that nothing uses it. Clearing never touches the item's files.
function claimPage(place: ClaimPlace, view: InspectedClaim, afterwards: Afterwards) {
  const page = review(place, view);
  const confirm = checked(page.confirm, true);
  const fields: Node[] = page.text.map(text => el('p', text));
  if (page.leftovers) fields.push(leftoverList(page.leftovers, view.leftovers ?? []));
  if (page.facts.length) fields.push(factList(page.facts));
  if (page.warning) fields.push(el('p', page.warning, 'status attention'));
  fields.push(confirm.row);
  form(page.title, place.path, afterwards.label, fields, () => clearClaim(place, view, afterwards), undefined, 'Clearing the claim…');
  // The text comes first, so focus starts at the title instead of the box below it.
  const title = app.querySelector<HTMLElement>('h1');
  if (title) { title.tabIndex = -1; title.focus(); }
}

// `waited`: how many seconds the page waited since the controller last said that the claim was
// written too recently.
async function clearClaim(place: ClaimPlace, view: InspectedClaim, afterwards: Afterwards, waited?: number) {
  const again = () => void reviewClaim(place, afterwards);
  const clearFailed = place.folder ? 'Couldn’t clear the claim on this folder' : kindText(place.kind).clearFailed;
  try {
    await request(place.folder ? 'clearConversionClaim' : 'clearStaleClaim', {
      path: place.path, observed: view.claim, confirmed: true, interruptedOperation: view.interruptedOperation?.operationId,
    });
  } catch (error) {
    const issue = problem(error);
    const age = recentClaim(issue);
    if (age === undefined) errorPage(clearFailed, place.path, issue, again);
    else if (waited !== undefined && claimInUse(age, waited)) {
      errorPage('Still in use', place.path, {
        code: issue.code,
        message: `A device is using ${place.folder ? 'this folder' : view.displayName ?? 'this item'} right now: it wrote its claim again while Lockwell waited.`,
        userAction: place.folder ? 'Let the lock there finish, then try again. Nothing was cleared.' : 'Lock it on that device, then try again. Nothing was cleared.',
      }, again);
    } else claimWaitPage(place, view, afterwards, claimWait(age));
    return;
  }
  const page = review(place, view);
  if (!page.after) { afterwards.run(); return; }
  // An operation that was cut off: what to know before the item is opened stays on screen, with
  // what it left next to the item. Nothing else lists that any more.
  const actions = el('div', undefined, 'actions');
  const go = button('Unlock', () => void open(place.path), 'primary');
  const left = leftAfterClear(view.leftovers);
  actions.append(button('Close', close), go);
  show(heading('Cleared', place.path), el('p', page.after, 'outcome'), ...(page.leftovers && left.length ? [leftoverList(page.leftovers, left)] : []), actions);
  go.focus();
}

// A claim written in the last 3 minutes may be a device's that's using the item right now, so
// the controller doesn't clear it yet. The page waits and goes on by itself.
function claimWaitPage(place: ClaimPlace, view: InspectedClaim, afterwards: Afterwards, seconds: number) {
  const panel = el('section', undefined, 'progress-panel');
  const status = el('h2', 'Making sure no device is using it');
  status.setAttribute('role', 'status');
  status.tabIndex = -1;
  const meter = el('progress');
  meter.max = seconds;
  meter.setAttribute('aria-label', 'Time waited');
  const left = el('p', undefined, 'muted');
  left.setAttribute('aria-hidden', 'true');
  panel.append(status, meter, left, el('p', 'Lockwell clears a claim once it has been left alone for 3 minutes, so it never takes an item from a device that’s still using it. Keep this window open. It goes on by itself.', 'muted'));
  const actions = el('div', undefined, 'actions');
  actions.append(button('Cancel', close));
  show(heading(review(place, view).title, place.path), panel, actions);
  status.focus();
  // By the clock, not by ticks: a computer that slept meanwhile has waited too.
  const end = Date.now() + seconds * 1000;
  const tick = () => {
    if (!panel.isConnected) { window.clearInterval(timer); return; }
    const rest = Math.max(0, Math.ceil((end - Date.now()) / 1000));
    meter.value = seconds - rest;
    left.textContent = `${countdown(rest)} left`;
    if (rest) return;
    window.clearInterval(timer);
    if (actions.contains(document.activeElement)) status.focus();
    actions.hidden = true;
    status.textContent = 'Clearing the claim…';
    left.textContent = '';
    closeWhileBusy = true;
    void clearClaim(place, view, afterwards, seconds).finally(() => { closeWhileBusy = false; });
  };
  const timer = window.setInterval(tick, 1000);
  tick();
}

// `stale`: the page says only what was true when it ran ("already locked"), so asking for
// the dialog again may run it afresh. Without it, the page reports what an action did.
function done(title: string, message: string, path?: string, stale = false) {
  const actions = el('div', undefined, 'actions');
  const finish = button('Done', close, 'primary');
  actions.append(finish);
  show(heading(title, path), el('p', message, 'outcome'), actions);
  if (stale) mayGoStale();
  finish.focus();
}

function field(label: string, type = 'text'): { row: HTMLElement; input: HTMLInputElement } {
  const row = el('label', undefined, 'field');
  const input = el('input');
  input.type = type;
  row.append(el('span', label), input);
  return { row, input };
}

// `rule`: what a new password needs, shown under the field and read with it.
function passwordField(label: string, rule?: string) {
  const { row, input } = field(label, 'password');
  input.required = true;
  input.autocomplete = 'off';
  input.spellcheck = false;
  const control = el('div', undefined, 'secret-control');
  const toggle = button('Show', () => {
    input.type = input.type === 'password' ? 'text' : 'password';
    toggle.textContent = input.type === 'password' ? 'Show' : 'Hide';
    toggle.setAttribute('aria-pressed', String(input.type === 'text'));
    input.focus();
  }, 'quiet');
  toggle.setAttribute('aria-label', `Show or hide ${label.toLowerCase()}`);
  toggle.setAttribute('aria-pressed', 'false');
  // Keep the toggle outside the input label so it has its own accessible name.
  control.append(row, toggle);
  if (!rule) return { row: control, input };
  const group = el('div', undefined, 'field-group');
  const hint = el('p', rule, 'muted');
  hint.id = `rule-${Math.random().toString(36).slice(2)}`;
  input.setAttribute('aria-describedby', hint.id);
  group.append(control, hint);
  return { row: group, input };
}

function checked(label: string, required = false) {
  const row = el('label', undefined, 'check');
  const input = el('input');
  input.type = 'checkbox';
  input.required = required;
  row.append(input, el('span', label));
  return { row, input };
}

function cleanupChoice(legend: string, keepText: string, deleteText: string) {
  const group = el('fieldset');
  group.append(el('legend', legend));
  const options = [keepText, deleteText].map(text => {
    const option = checked(text, true);
    option.input.type = 'radio';
    option.input.name = 'cleanup';
    group.append(option.row);
    return option.input;
  });
  return { group, keep: options[0], delete: options[1] };
}

const REMINDER_NOTE = 'Anyone who can see this item’s folder can read the reminder, so don’t put the password or part of it in it.';

// The reminder is kept with the item and isn't encrypted. It's only shown when asked for.
function reminderButton(path: string): HTMLElement {
  const box = el('div', undefined, 'reminder');
  const text = el('p', '', 'outcome');
  text.setAttribute('role', 'status');
  text.hidden = true;
  const reveal = button('Show password reminder', async () => {
    reveal.disabled = true;
    const waiting = waitingFor('Reading the reminder…');
    box.append(waiting);
    try {
      const { reminder } = await request<{ reminder: { reminder?: string } }>('showReminder', { path });
      text.textContent = reminder.reminder ? `Reminder: ${reminder.reminder}` : 'This item has no password reminder.';
      text.hidden = false;
      reveal.hidden = true;
    } catch (error) { box.append(alert(error)); reveal.disabled = false; }
    finally { waiting.remove(); }
  }, 'quiet');
  box.append(reveal, text);
  return box;
}

function reminderField(label: string, value = '') {
  const reminder = field(label);
  reminder.input.maxLength = 200;
  reminder.input.autocomplete = 'off';
  reminder.input.spellcheck = false;
  reminder.input.value = value;
  const note = el('p', REMINDER_NOTE, 'muted');
  note.id = `reminder-note-${Math.random().toString(36).slice(2)}`;
  reminder.input.setAttribute('aria-describedby', note.id);
  return { row: reminder.row, input: reminder.input, note };
}

// An item in a folder a sync service copies to other devices: what the unlock does there.
function syncChoice(sync: NonNullable<Item['sync']>) {
  const group = el('fieldset');
  group.append(el('legend', `This item is in a folder that ${sync.service} syncs`));
  if (sync.policy !== 'ask') {
    group.append(el('p', sync.policy === 'readOnly'
      ? 'It opens read-only, so 2 devices can’t make conflicting changes. You can change this in Lockwell’s settings.'
      : 'Unlock it on 1 device at a time, and let the service finish syncing before you unlock it on another device. Edits made on 2 devices before they sync can conflict.', 'muted'));
    return { group, edit: undefined as HTMLInputElement | undefined };
  }
  const [readOnly, edit] = ['Open read-only (2 devices can’t make conflicting changes)', 'Allow editing (only if no other device has it open)'].map(text => {
    const option = checked(text);
    option.input.type = 'radio';
    option.input.name = 'sync';
    group.append(option.row);
    return option.input;
  });
  (sync.readOnly ? readOnly : edit).checked = true;
  return { group, edit };
}

// `explain`: more to say under an error the form shows, such as what a wrong password costs.
// `place`: where to look for a claim when the item, or the folder a lock runs in, is in use. The
// form stays, with a key to the page that shows what holds it. An error only recovery sorts out
// gets a page of its own: sending the form again can't work.
type FormOptions = { explain?: (issue: Problem) => Node | undefined; place?: ClaimPlace; afterwards?: Afterwards };
function form(title: string, path: string, submit: string, fields: Node[], task: () => Promise<void>, focus?: HTMLInputElement, pending?: string, options: FormOptions = {}) {
  const { explain, place, afterwards } = options;
  const element = el('form');
  const feedback = el('div', undefined, 'feedback');
  const actions = el('div', undefined, 'actions');
  const primary = button(submit, undefined, 'primary');
  primary.type = 'submit';
  actions.append(button('Cancel', close), primary);
  // Errors go first, above the fields: the field to fix is focused, and both stay in view,
  // while the buttons below stay pinned to the bottom of a long dialog.
  element.append(feedback, ...fields, actions);
  element.onsubmit = async event => {
    event.preventDefault();
    primary.disabled = true;
    closeWhileBusy = true;
    feedback.replaceChildren();
    if (pending) feedback.append(waitingFor(pending));
    try { await task(); }
    catch (error) {
      if (place && afterwards && needsRecovery(problem(error).code)) {
        await itemError(title, place, path, error, () => undefined, afterwards, true);
      } else if (!element.isConnected) {
        const dismiss = button('Close', close, 'primary');
        app.append(alert(error), dismiss);
        dismiss.focus();
      } else {
        const issue = problem(error);
        const { view, review, recover } = place ? await behind(place, issue) : { view: undefined, review: false, recover: false };
        const more = explain?.(issue);
        feedback.replaceChildren(alert(review && place ? heldProblem(issue, place, view) : issue), ...(more ? [more] : []));
        if (review && place && afterwards) feedback.append(button('Review', () => void reviewClaim(place, afterwards)));
        if (recover) feedback.append(button('View recovery', viewRecovery));
        // The message first, then the field to fix, which sits below it.
        feedback.scrollIntoView({ block: 'start' });
        (issue.focus ?? focus)?.focus({ preventScroll: true });
      }
    } finally { closeWhileBusy = false; primary.disabled = false; }
  };
  show(heading(title, path), element);
  focus?.focus();
}

// Only the short-lived invoke payload holds these strings. Clear it and the controls
// synchronously after invoking Tauri, including if the invocation throws.
function sendSecrets<T>(name: string, args: Record<string, unknown>, entries: Record<string, HTMLInputElement>, onEvent?: (event: OperationEvent) => void, headers?: Record<string, string>): Promise<T> {
  try {
    for (const [key, input] of Object.entries(entries)) args[key] = input.value;
    return request<T>(name, args, onEvent, headers);
  } finally {
    for (const [key, input] of Object.entries(entries)) {
      input.value = '';
      input.type = 'password';
      const toggle = input.closest('.secret-control')?.querySelector('button');
      if (toggle) { toggle.textContent = 'Show'; toggle.setAttribute('aria-pressed', 'false'); }
      delete args[key];
    }
  }
}

// The controller opens what it unlocked: a folder in the file manager, a file with its
// default app. A notice (a program that wasn't started, a file that isn't there any more)
// stays on screen. Otherwise the dialog closes.
function opened(reply: Opened, kind: Kind) {
  const session = reply.unlocked?.session ?? reply.alreadyUnlocked?.session;
  if (!session?.notice) { close(); return; }
  done(kindText(session.kind ? itemKind(session.kind) : kind).unlocked, session.notice, session.mountPoint);
}

// With the item's launcher, a kept password from before the item's password changed is
// forgotten first, so the dialog offers to set Touch ID up again instead.
function touchIdState(packageId?: string, path?: string): Promise<TouchIdState> {
  return tracked(invoke<TouchIdState>('touch_id_state', { packageId: packageId ?? null, path: path ?? null })).catch(() => ({ available: false, allowed: false, enrolled: false }));
}

// Unlock with the password Touch ID keeps for the item. The password field stays as the
// other way in: a cancel, or a kept password that stopped working, leaves the user there.
function touchIdUnlock(path: string, packageId: string, kind: Kind, syncEdit: () => boolean | undefined, failed: (error: unknown) => Promise<boolean>) {
  const section = el('section', undefined, 'touch-id');
  const status = el('div');
  status.setAttribute('aria-live', 'polite');
  const trigger = button('Unlock with Touch ID', undefined, 'primary');
  const attempt = async () => {
    trigger.disabled = true;
    closeWhileBusy = true;
    status.replaceChildren(el('p', 'Waiting for Touch ID…', 'muted'));
    try {
      opened(await tracked(invoke<Opened>('unlock_with_touch_id', { path, syncEdit: syncEdit() ?? null })), kind);
    } catch (error) {
      if (problem(error).code === 'CANCELLED') status.replaceChildren(el('p', 'Touch ID was cancelled. Try again, or enter the password.', 'muted'));
      else if (!await failed(error)) {
        status.replaceChildren(alert(error));
        if (!(await touchIdState(packageId, path)).enrolled) trigger.hidden = true;
      }
    } finally { trigger.disabled = false; closeWhileBusy = false; }
  };
  trigger.onclick = () => void attempt();
  section.append(trigger, status, el('p', 'Or enter the password.', 'muted'));
  return { section, attempt };
}

// fromUrl: a lockwell:// URL asked for this dialog, and any program or web page can send one
// (threat model T23). Then 1 touch must never be all it takes: the user clicks Unlock with
// Touch ID first, instead of the fingerprint being asked for as soon as the dialog shows. And
// an item that's unlocked already isn't opened again until the user clicks: opening it shows
// its files and counts as using it, which would put off its automatic lock.
async function open(path: string, fromUrl = false) {
  const again = () => void open(path, fromUrl);
  const place: ClaimPlace = { path, kind: launcherKind(path) };
  const afterwards: Afterwards = { label: 'Clear and unlock', run: again };
  let text = kindText(launcherKind(path));
  show(heading(text.checking, path), waitingFor('Checking the item…'));
  try {
    if (fromUrl) {
      const { item } = await request<{ item: Item }>('inspectItem', { path });
      if (item.unlockedSession) { alreadyUnlocked(path, item); return; }
    }
    const reply = await request<Opened>('openProtectedItem', { path });
    if (!reply.needsPassword) { opened(reply, launcherKind(path)); return; }
    const item = reply.needsPassword.item;
    const kind = itemKind(item.kind);
    text = kindText(kind);
    const touch = await touchIdState(item.packageId, item.launcher);
    const password = passwordField('Password');
    // The desktop process waits longer after each wrong password for this launcher. Said
    // after a wrong password, where it matters, rather than on every unlock.
    const wrongPassword = (issue: Problem) => issue.code === 'AUTH_FAILED_OR_KEY_METADATA_INVALID'
      ? el('p', 'Each wrong password makes the next try wait longer. That delay doesn’t stop someone with a copy of the encrypted files from guessing offline.', 'muted')
      : undefined;
    const sync = item.sync ? syncChoice(item.sync) : undefined;
    const useTouchId = touch.available && touch.allowed;
    // An item that's in use, or that needs recovery, isn't about the fingerprint or the password.
    const failed = async (error: unknown) => {
      const { code } = problem(error);
      if (code !== 'ITEM_BUSY' && !needsRecovery(code)) return false;
      await itemError(text.unlockFailed, place, path, error, again, afterwards, true);
      return true;
    };
    const quick = useTouchId && touch.enrolled ? touchIdUnlock(path, item.packageId, kind, () => sync?.edit?.checked, failed) : undefined;
    const fields: Node[] = quick ? [quick.section, password.row] : [password.row];
    if (item.hasReminder) fields.push(reminderButton(item.launcher));
    // Offered only when the setting is on: it keeps the password on this Mac (ADR-005).
    const remember = useTouchId && !touch.enrolled ? checked('Unlock this item with Touch ID next time') : undefined;
    if (remember) {
      const hint = el('p', 'Lockwell keeps the password on this Mac, sealed so that only a fingerprint enrolled on this Mac now opens it.', 'muted');
      hint.id = 'touch-id-note';
      remember.input.setAttribute('aria-describedby', hint.id);
      fields.push(remember.row, hint);
    }
    if (sync) fields.push(sync.group);
    form(`Unlock ${item.displayName}`, item.launcher, 'Unlock', fields, async () => {
      const args: Record<string, unknown> = { path };
      if (sync?.edit) args.syncEdit = sync.edit.checked;
      const headers = remember?.input.checked ? { 'Lockwell-Touch-Id': 'remember' } : undefined;
      const reply = await sendSecrets<Opened>('openProtectedItem', args, { password: password.input }, undefined, headers);
      if (reply.needsPassword) throw { code: 'INTERNAL', message: 'The password didn’t reach the controller. Enter it again.' };
      opened(reply, kind);
    }, password.input, 'Checking the password…', { explain: wrongPassword, place, afterwards });
    // Ask for the fingerprint straight away, as Mac apps do. The password stays available.
    if (quick && !fromUrl) void quick.attempt();
  } catch (error) {
    if (problem(error).code === 'DEPENDENCY_MISSING' && await macFuseSetup(path, again)) return;
    await itemError(text.unlockFailed, place, path, error, again, afterwards);
  }
}

// An item a lockwell:// URL asked to open that's unlocked already: nothing is opened until the
// user clicks.
function alreadyUnlocked(path: string, item: Item) {
  const kind = itemKind(item.kind);
  const text = kindText(kind);
  const actions = el('div', undefined, 'actions');
  const dismiss = button('Close', close);
  const feedback = el('div', undefined, 'feedback');
  const reveal = button(text.show, async () => {
    reveal.disabled = true;
    feedback.replaceChildren(waitingFor('Opening it…'));
    try { opened(await request<Opened>('openProtectedItem', { path }), kind); }
    catch (error) { errorPage(text.unlockFailed, path, error, () => alreadyUnlocked(path, item)); }
  }, 'primary');
  actions.append(dismiss, reveal);
  show(heading(text.unlocked, item.launcher), el('p', `${item.displayName} is already unlocked.`, 'outcome'), feedback, actions);
  mayGoStale();
  dismiss.focus();
}

// On a Mac without a usable macFUSE: offer to install it, or to turn it on, then unlock.
// Nothing is installed until the user clicks, and macOS asks for the password itself
// (ADR-008). Answers false where it can't help, so the plain error shows instead.
async function macFuseSetup(path: string, retry: () => void): Promise<boolean> {
  let status: MacFuse;
  try { status = await tracked(invoke<MacFuse>('macfuse_status')); } catch { return false; }
  const ready = status.installed && status.current && !(status.fskit && status.enabled === false);
  if (ready) return false;
  const actions = el('div', undefined, 'actions');
  const feedback = el('div', undefined, 'feedback');
  feedback.setAttribute('aria-live', 'polite');
  const body = el('section', undefined, 'setup');
  if (!status.installed || !status.current) {
    body.append(
      el('p', status.installed
        ? `Lockwell needs macFUSE 5 or later to show unlocked files. This Mac has macFUSE ${status.version ?? 'of an older version'}.`
        : 'Lockwell needs macFUSE to show unlocked files. macFUSE is a free add-on that lets apps show files as a folder.'),
      el('p', `Lockwell downloads macFUSE ${status.offered} (about 21 MB) from its official release, checks that Apple notarized it and that its author signed it, then installs it. macOS asks for your password. You can still lock items, change passwords and remove protection without it.`, 'muted'));
    const install = button('Install macFUSE', undefined, 'primary');
    install.onclick = async () => {
      install.disabled = true;
      closeWhileBusy = true;
      const working = el('p', 'Downloading and checking macFUSE…', 'muted');
      working.setAttribute('role', 'status');
      feedback.replaceChildren(working);
      try {
        await tracked(invoke('install_macfuse'));
        closeWhileBusy = false;
        if (!await macFuseSetup(path, retry)) retry();
      } catch (error) {
        if (problem(error).code === 'CANCELLED') feedback.replaceChildren(el('p', 'macFUSE wasn’t installed. Install it when you’re ready.', 'muted'));
        else feedback.replaceChildren(alert(error));
      } finally { install.disabled = false; closeWhileBusy = false; }
    };
    actions.append(button('Cancel', close), install);
    show(heading('Install macFUSE', path), body, feedback, actions);
    mayGoStale();
    install.focus();
    return true;
  }
  const steps = el('ol');
  for (const step of ['Open System Settings, then General, then Login Items & Extensions.', 'Under Extensions, click the ⓘ button next to File System Extensions.', 'Turn on macFUSE, then click Done.']) steps.append(el('li', step));
  body.append(el('p', 'macFUSE is installed. Turn it on once, so Lockwell can show unlocked files:'), steps);
  const settings = button('Open System Settings', () => void invoke('open_macfuse_settings').catch(error => feedback.replaceChildren(alert(error))), 'primary');
  actions.append(button('Cancel', close), settings);
  const waiting = el('p', 'Lockwell continues as soon as macFUSE is on.', 'muted');
  waiting.setAttribute('role', 'status');
  feedback.append(waiting);
  show(heading('Turn on macFUSE', path), body, feedback, actions);
  mayGoStale();
  settings.focus();
  // Check every 2 seconds while this page is shown.
  const timer = window.setInterval(async () => {
    if (!body.isConnected) { window.clearInterval(timer); return; }
    const now = await tracked(invoke<MacFuse>('macfuse_status')).catch(() => undefined);
    if (now && now.enabled !== false && body.isConnected) { window.clearInterval(timer); retry(); }
  }, 2000);
  return true;
}

const phases: Record<string, string> = {
  enumerating: 'Counting files', encrypting: 'Encrypting', verifying: 'Checking the encrypted copy',
  finalising: 'Finishing', cleaningUp: 'Cleaning up', rewrapping: 'Changing password',
  restoring: 'Restoring', decrypting: 'Decrypting',
};

// The progress of a long operation. Its page replaces the form only when the controller
// reports progress, which it does once it has checked the request (the passwords, the
// reminder, the item). So a mistake shows in the form, which still has the user's choices.
// `shown` says whether the form is gone.
function operation(title: string, path: string, protect = false) {
  let state: ProgressState = { committed: false };
  let page: { phase: HTMLElement; counts: HTMLElement; meter: HTMLProgressElement; cancel: HTMLButtonElement } | undefined;
  const build = () => {
    const phase = el('h2', 'Working');
    const counts = el('p', '', 'muted');
    const meter = el('progress');
    meter.setAttribute('aria-label', 'Progress');
    const panel = el('section', undefined, 'progress-panel');
    phase.setAttribute('role', 'status');
    phase.tabIndex = -1;
    const feedback = el('div');
    const cancel = button('Cancel', () => {
      if (!state.id || !canCancel(state, protect)) return;
      cancel.disabled = true;
      void request('cancel', { operationId: state.id }).then(() => {
        feedback.replaceChildren(el('p', 'Stopping…', 'muted'));
      }, error => feedback.replaceChildren(alert(error)));
    });
    cancel.hidden = true;
    panel.append(phase, meter, counts, feedback, cancel);
    show(heading(title, path), panel);
    // The form that started this is gone, so keep keyboard focus in the dialog.
    phase.focus();
    return { phase, counts, meter, cancel };
  };
  const onEvent = (event: OperationEvent) => {
    state = advance(state, event);
    if (!state.progress) return;
    page ??= build();
    const { phase, counts, meter, cancel } = page;
    const hide = !canCancel(state, protect);
    if (hide && document.activeElement === cancel) phase.focus();
    cancel.hidden = hide;
    const current = state.progress;
    phase.textContent = phases[current.phase] ?? 'Working';
    const maximum = current.bytesTotal || current.filesTotal;
    if (maximum) { meter.max = maximum; meter.value = current.bytesTotal ? current.bytesDone : current.filesDone; }
    else meter.removeAttribute('value');
    counts.textContent = `${current.filesDone.toLocaleString()} of ${counted(current.filesTotal, 'file')} · ${bytes(current.bytesDone)} of ${bytes(current.bytesTotal)}`;
  };
  return { onEvent, shown: () => page !== undefined };
}

function preflightWarnings(preflight: Preflight): HTMLElement | undefined {
  if (!preflight.warnings.length) return undefined;
  const box = el('section', undefined, 'warnings');
  box.setAttribute('aria-label', 'Preflight warnings');
  box.append(el('strong', counted(preflight.warningsTotal, 'warning')));
  const first = el('ul');
  for (const warning of preflight.warnings.slice(0, FIRST_WARNINGS)) first.append(el('li', warning));
  box.append(first);
  const rest = preflight.warnings.slice(FIRST_WARNINGS);
  if (rest.length) {
    const more = el('details');
    more.append(el('summary', `Show ${counted(rest.length, 'more warning')}`));
    const list = el('ul');
    for (const warning of rest) list.append(el('li', warning));
    more.append(list);
    box.append(more);
  }
  const cut = warningsCut(preflight.warnings.length, preflight.warningsTotal);
  if (cut) box.append(el('p', cut, 'muted'));
  return box;
}

// A folder or a single file: the same dialog, the same safety texts, its own 2 commands.
async function protect(path: string, kind: Kind = 'folder') {
  const text = kindText(kind);
  const commands = kind === 'file' ? { preflight: 'preflightProtectFile', protect: 'protectFile' } : { preflight: 'preflightProtect', protect: 'protectFolder' };
  const again = () => void protect(path, kind);
  show(heading(text.preparing, path), waitingFor(text.scanning));
  try {
    const [{ preflight }, keepOriginal] = await Promise.all([
      request<{ preflight: Preflight }>(commands.preflight, { path }),
      // The setting only pre-selects a choice. If it can't be read, nothing is selected.
      request<{ settings: Settings }>('getSettings').then(reply => reply.settings.keepOriginal, () => undefined),
    ]);
    // Only 1 lock runs at a time in a folder. One that stopped can leave its claim there.
    const place: ClaimPlace = { path: preflight.parent ?? path.replace(/[\\/][^\\/]*$/, ''), kind: 'folder', folder: true };
    const afterwards: Afterwards = { label: 'Clear and continue', run: again };
    const password = passwordField('New password', NEW_PASSWORD_RULE);
    const confirmation = passwordField('Confirm password');
    const acknowledgement = checked(text.acknowledgement, true);
    const policy = cleanupChoice(text.original, 'Keep the original', 'Delete the original after verification');
    const choice = originalChoice(keepOriginal);
    if (choice) policy[choice].checked = true;
    const policyNote = el('p', undefined, 'muted');
    policyNote.id = 'policy-note';
    policyNote.setAttribute('aria-live', 'polite');
    policy.group.setAttribute('aria-describedby', policyNote.id);
    const describe = () => {
      policyNote.textContent = policy.delete.checked ? 'Backups and snapshots may still hold unencrypted copies.'
        : policy.keep.checked ? text.notProtected : 'Choose what to do with the original.';
    };
    policy.group.onchange = describe;
    describe();
    const details = el('section', undefined, 'facts');
    details.append(el('strong', kind === 'file' ? bytes(preflight.bytes) : `${counted(preflight.files, 'file')} · ${bytes(preflight.bytes)}`), el('p', `${bytes(preflight.requiredBytes)} needed · ${bytes(preflight.availableBytes)} available`));
    const warnings = preflightWarnings(preflight);
    if (warnings) details.append(warnings);
    const reminder = reminderField('Password reminder (optional)');
    form(`Lock ${preflight.name}`, preflight.source, text.lock, [details, password.row, confirmation.row, reminder.row, reminder.note, policy.group, policyNote, acknowledgement.row], async () => {
      const issue = newPasswordProblem(password.input.value, confirmation.input.value);
      if (issue) {
        const mismatch = password.input.value !== confirmation.input.value && confirmation.input.value !== '';
        if (mismatch) confirmation.input.value = '';
        throw mistake(issue, mismatch ? confirmation.input : password.input);
      }
      const progress = operation(text.locking, path, true);
      try {
        const { protected: outcome } = await sendSecrets<{ protected: Protected }>(commands.protect, {
          path, keepOriginal: !policy.delete.checked, acknowledgedQuiescence: acknowledgement.input.checked, reminder: reminder.input.value.trim() || undefined,
        }, { password: password.input, confirmation: confirmation.input }, progress.onEvent);
        const retained = outcome.original.retained;
        if (retained?.changed) { changedPage(kind, outcome.launcher, retained.path, retained.changed); return; }
        done(retained ? 'Encrypted copy created' : text.locked, retained ? text.keptAt(retained.path) : text.unlockHint, outcome.launcher);
      } catch (error) {
        // Refused before it started: the form is still there, and says why.
        if (!progress.shown()) throw error;
        await itemError('Couldn’t finish protection', place, path, error, again, afterwards, true);
      }
    }, password.input, 'Checking…', { place, afterwards });
  } catch (error) { errorPage(text.prepareFailed, path, error, again); }
}

// The lock worked, but files changed meanwhile and Lockwell kept them: what's at `kept` may be
// the only copy of the newest changes. So this page never says that the kept files leave the
// item unprotected "until you delete them", which the page after a chosen "keep" does.
function changedPage(kind: Kind, launcher: string, kept: string, changed: string) {
  const text = changedOriginal(kind);
  const plate = el('section', undefined, 'alert caution');
  plate.setAttribute('role', 'alert');
  const location = el('p', kept, 'path');
  location.title = kept;
  plate.append(el('strong', text.headline), location, el('p', text.advice));
  const actions = el('div', undefined, 'actions');
  const finish = button('Close', close, 'primary');
  actions.append(finish);
  show(heading(text.title, launcher), plate, el('p', changed, 'outcome'), actions);
  finish.focus();
}

// Lock always runs: an item unlocked here is locked, and anything else says why not.
async function lock(path: string) {
  let text = kindText(launcherKind(path));
  let name = '';
  // Whether the lock itself ran. Its error then says what happened to the item's files.
  let asked = false;
  show(heading(text.locking, path), waitingFor('Closing the decrypted view…'));
  try {
    const { item } = await request<{ item: Item }>('inspectItem', { path });
    name = item.displayName;
    if (item.kind) text = kindText(itemKind(item.kind));
    if (item.unlockedSession) {
      asked = true;
      const reply = await request<LockedReply>('lock', { sessionId: item.unlockedSession });
      const warnings = [
        reply.locked?.claimTakenOver ? takenOverWarning(item.displayName) : undefined,
        lostChangesWarning(item.displayName, reply.locked?.failedWrites),
      ].filter(text => text !== undefined);
      if (warnings.length) {
        // The lock worked, but another device took the item over or changes were lost: the
        // warning stays until it's dismissed, instead of the plain confirmation. Nothing else
        // keeps a copy of it, so the page never runs again by itself.
        const actions = el('div', undefined, 'actions');
        const finish = button('OK', close, 'primary');
        actions.append(finish);
        show(heading(text.locked, path), ...warnings.map(warning => el('p', warning, 'status attention')), actions);
        finish.focus();
        return;
      }
      show(heading(text.locked, path), el('p', `${item.displayName} is locked.`, 'outcome'));
      // A native modal message box confirms the lock. The window closes after OK. The lock
      // already worked, so a message box that can't open doesn't turn it into an error.
      await tracked(invoke('show_locked', { displayName: item.displayName })).catch(() => undefined);
      close();
      return;
    }
    if (item.pendingOperation) throw { code: 'RECOVERY_REQUIRED', message: text.pendingFirst };
    if (item.claim && item.claim.state !== 'free') {
      throw { code: 'ITEM_BUSY', message: text.usedElsewhere, userAction: item.claim.description ? `Details: ${item.claim.description}.` : undefined };
    }
    done(text.alreadyLocked, text.nothingToLock, path, true);
  } catch (error) {
    // Nothing is unlocked here, so clearing what was left behind is all there is to do.
    const afterwards: Afterwards = { label: 'Clear the claim', run: () => done(text.locked, text.claimCleared(name || 'The item'), path) };
    await itemError(text.lockFailed, { path, kind: launcherKind(path) }, path, error, () => void lock(path), afterwards, asked);
  }
}

// The notice of a lock nobody asked for (inactivity, a lost claim, a shutdown): lost changes,
// or a session that ended without a clean lock. The controller starts it and keeps the notice
// until it's dismissed here or shown by `lockwell sessions`. Nothing to show closes the window.
// OK dismisses only the notice shown: one a later lock added to in the meantime has a later
// time, so it stays, and shows next. Some notices are about an item that's still unlocked (a
// lost claim with files open, failing heartbeats, a stalled check): the heading says "locked"
// only when the item isn't unlocked here any more.
async function lockWarning(path: string) {
  try {
    const [{ lockNotices }, stillUnlocked] = await Promise.all([
      request<LockNoticesReply>('listLockNotices'),
      request<{ sessions: Sessions }>('listSessions').then(
        reply => reply.sessions.truncated === true || reply.sessions.sessions.some(entry => entry.launcher === path),
        () => true,
      ),
    ]);
    const notice = noticeFor(lockNotices.notices, path);
    if (!notice) { close(); return; }
    const text = kindText(launcherKind(path));
    const actions = el('div', undefined, 'actions');
    const finish = button('OK', async () => {
      finish.disabled = true;
      const dismissed = await request('dismissLockNotice', dismissal(notice)).then(() => true, () => false);
      if (dismissed) void lockWarning(path);
      else close();
    }, 'primary');
    // A lock that didn't end cleanly leaves the item's claim: the same page clears it.
    if (!stillUnlocked && notice.message.includes('recover-claim')) actions.append(button('Review', () => void dialog('claim', path)));
    actions.append(finish);
    show(heading(stillUnlocked ? text.attention : text.locked, path), el('p', notice.message, 'status attention'), actions);
    // The controller keeps the notice until OK, so running again shows it again.
    mayGoStale();
    finish.focus();
  } catch (error) { errorPage(kindText(launcherKind(path)).locked, path, error); }
}

// Set, change or remove an item's reminder. The password proves it's the owner, and a
// reminder that holds the password is refused.
async function reminderDialog(path: string) {
  const place: ClaimPlace = { path, kind: launcherKind(path) };
  const again = () => void reminderDialog(path);
  const afterwards: Afterwards = { label: 'Clear and continue', run: again };
  show(heading('Password reminder', path), waitingFor('Reading the item…'));
  try {
    const [{ item }, { reminder: current }] = await Promise.all([
      request<{ item: Item }>('inspectItem', { path }),
      request<{ reminder: { reminder?: string } }>('showReminder', { path }),
    ]);
    const password = passwordField('Password');
    const reminder = reminderField('Reminder (leave empty to remove it)', current.reminder ?? '');
    form(`Password reminder for ${item.displayName}`, item.launcher, 'Save reminder', [password.row, reminder.row, reminder.note], async () => {
      const { reminderSet } = await sendSecrets<{ reminderSet: { reminder?: string } }>('setReminder', { path, reminder: reminder.input.value.trim() || undefined }, { password: password.input });
      done('Password reminder', reminderSet.reminder ? 'The reminder is saved.' : 'The reminder is removed.', path);
    }, password.input, 'Checking the password…', { place, afterwards });
  } catch (error) { await itemError('Couldn’t read the item', place, path, error, again, afterwards); }
}

function maintenance(path: string, restore: boolean) {
  const text = kindText(launcherKind(path));
  const title = restore ? 'Remove protection' : 'Change password';
  const place: ClaimPlace = { path, kind: launcherKind(path) };
  const again = () => maintenance(path, restore);
  const afterwards: Afterwards = { label: 'Clear and continue', run: again };
  const old = passwordField(restore ? 'Password' : 'Current password');
  const replacement = passwordField('New password', NEW_PASSWORD_RULE);
  const confirm = passwordField('Confirm new password');
  const destination = field(text.restoredName);
  // A file or folder name has at most 255 characters, and the request must fit 1 message.
  destination.input.maxLength = 255;
  const acknowledgement = checked(text.plaintext, true);
  const choice = cleanupChoice('Encrypted copy', 'Keep the encrypted copy', 'Delete the encrypted copy after checking the restored item');
  const reminder = reminderField('Password reminder for the new password (optional)');
  const fields = restore ? [old.row, reminderButton(path), destination.row, acknowledgement.row, choice.group]
    : [old.row, reminderButton(path), replacement.row, confirm.row, reminder.row, reminder.note, el('p', 'The current reminder is replaced. Backups and snapshots may still accept the original password.', 'muted')];
  form(title, path, restore ? text.restore : 'Change password', fields, async () => {
    if (!restore) {
      const issue = newPasswordProblem(replacement.input.value, confirm.input.value);
      if (issue) {
        const mismatch = replacement.input.value !== confirm.input.value && confirm.input.value !== '';
        if (mismatch) confirm.input.value = '';
        throw mistake(issue, mismatch ? confirm.input : replacement.input);
      }
    }
    const progress = operation(title, path);
    try {
      if (restore) {
        const { protectionRemoved: result } = await sendSecrets<{ protectionRemoved: Removed }>('removeProtection', {
          path, destinationName: destination.input.value || undefined, deletePackage: choice.delete.checked, acknowledgedPlaintext: acknowledgement.input.checked,
        }, { password: old.input }, progress.onEvent);
        restored(result, text);
      } else {
        const { passwordChanged } = await sendSecrets<{ passwordChanged: { notice?: string } }>('changePassword', { path, reminder: reminder.input.value.trim() || undefined }, { old: old.input, new: replacement.input, confirmation: confirm.input }, progress.onEvent);
        done('Password changed', passwordChanged?.notice ?? 'Backups and snapshots may still accept the original password.', path);
      }
    } catch (error) {
      if (restore && damagedInside(error)) { damagedPage(path, error, destination.input.value || undefined); return; }
      // Refused before it started (a wrong password): the form is still there, and says why.
      if (!progress.shown()) throw error;
      await itemError(restore ? text.restoreFailed : 'Couldn’t change password', place, path, error, again, afterwards, true);
    }
  }, old.input, 'Checking the password…', { place, afterwards });
}

// What a restore did: where the files are, whether the encrypted copy is still there, and what
// was left out because it's damaged.
function restored(result: Removed, text: ReturnType<typeof kindText>) {
  // A protected file's other files from its unlocked folder are never dropped.
  const extra = result.extraFiles ? ` The other files from its unlocked folder are in ${result.extraFiles}` : '';
  const kept = result.package.retained;
  if (!result.damaged?.total) {
    done(text.restored, `${kept ? `The encrypted copy is kept at ${kept.launcher}` : text.packageRemoved}${extra}`, result.restored);
    return;
  }
  const { total, names } = result.damaged;
  const plate = el('section', undefined, 'alert caution');
  plate.setAttribute('role', 'alert');
  const list = el('ul');
  for (const name of names) list.append(el('li', name));
  plate.append(el('strong', damagedLeftOut(total)), list);
  if (total > names.length) plate.append(el('p', `Showing ${names.length.toLocaleString()} of ${total.toLocaleString()}.`, 'muted'));
  plate.append(el('p', 'Look for good copies of them in a backup.'));
  const actions = el('div', undefined, 'actions');
  const finish = button('Done', close, 'primary');
  actions.append(finish);
  show(heading(text.restored, result.restored), plate,
    el('p', `Everything else is restored. The encrypted copy was kept${kept ? ` at ${kept.launcher}` : ''}.${extra}`, 'outcome'), actions);
  finish.focus();
}

// A file that's damaged inside the encrypted copy stops the whole restore, every time.
function damagedInside(error: unknown): boolean {
  const issue = problem(error);
  return issue.code === 'VERIFICATION_FAILED' && Boolean(issue.entry);
}

function damagedPage(path: string, error: unknown, destinationName?: string) {
  const text = kindText(launcherKind(path));
  const issue = problem(error);
  const actions = el('div', undefined, 'actions');
  const rest = button('Restore everything else', () => restoreRest(path, destinationName), 'primary');
  actions.append(button('Close', close), rest);
  show(heading(text.restoreFailed, path), alert({
    code: issue.code,
    message: 'A file or folder is damaged inside the encrypted copy.',
    entry: issue.entry,
    userAction: 'Trying again won’t help. Nothing was deleted.',
  }), el('p', 'Lockwell can restore everything else. It leaves out what’s damaged, lists it, and keeps the encrypted copy.'), actions);
  rest.focus();
}

// The same restore again, without what's damaged, and with the encrypted copy kept whatever was
// chosen before. The password was wiped when it was sent, so it's asked for again.
function restoreRest(path: string, destinationName?: string) {
  const text = kindText(launcherKind(path));
  const title = 'Restore everything else';
  const password = passwordField('Password');
  form(title, path, 'Restore', [password.row, reminderButton(path), el('p', 'Damaged files and folders are left out and listed afterwards. The encrypted copy is kept.', 'muted')], async () => {
    const progress = operation(title, path);
    try {
      const { protectionRemoved: result } = await sendSecrets<{ protectionRemoved: Removed }>('removeProtection', {
        path, destinationName, deletePackage: false, acknowledgedPlaintext: true, skipDamaged: true,
      }, { password: password.input }, progress.onEvent);
      restored(result, text);
    } catch (error) {
      if (!progress.shown()) throw error;
      await itemError(text.restoreFailed, { path, kind: launcherKind(path) }, path, error, () => restoreRest(path, destinationName), { label: 'Clear and continue', run: () => restoreRest(path, destinationName) }, true);
    }
  }, password.input, 'Checking the password…', { place: { path, kind: launcherKind(path) }, afterwards: { label: 'Clear and continue', run: () => restoreRest(path, destinationName) } });
}

function recoveryForm(entry: Pending) {
  const plan = recoveryPlan(entry.kind, entry.phase);
  const continues = plan.options.some(option => option.decision === 'rollForward');
  const first = passwordField(plan.passwordLabel);
  const second = passwordField('Replacement password');
  const usePassword = entry.needsPassword || plan.twoPasswords || continues;
  const confirm = checked('I’ve checked the restored item and want to continue package deletion.', true);
  const fields: Node[] = [el('p', plan.text, 'muted')];
  if (plan.warning) fields.push(el('p', plan.warning, 'status attention'));
  if (entry.lastError) fields.push(el('p', `Last error: ${entry.lastError}`, 'muted'));
  if (usePassword) fields.push(first.row);
  if (plan.twoPasswords) fields.push(second.row);
  if (continues) fields.push(confirm.row);
  const element = el('form', undefined, 'recovery-form');
  element.dataset.back = `review-${entry.operationId}`;
  const controls = el('div', undefined, 'actions');
  const back = () => void management('recovery', `review-${entry.operationId}`);
  controls.append(button('Back to recovery', back));
  const choices = plan.options.map(option => {
    const choice = button(option.label, undefined, option.decision === 'rollForward' && plan.options.length > 1 ? 'secondary' : 'primary');
    choice.type = 'submit';
    choice.value = option.decision;
    // Keeping the package never needs the deletion check, and the password only where the
    // plan says so (checked on submit, below).
    if (option.decision === 'automatic' && continues) choice.formNoValidate = true;
    controls.append(choice);
    return choice;
  });
  const feedback = el('div', undefined, 'feedback');
  element.append(...fields, feedback, controls);
  element.onsubmit = async event => {
    event.preventDefault();
    const submitter = (event as SubmitEvent).submitter;
    const decision: RecoveryDecision = submitter instanceof HTMLButtonElement && submitter.value === 'rollForward' ? 'rollForward' : 'automatic';
    const option = plan.options.find(entry => entry.decision === decision);
    if (option?.needsPassword && !first.input.value) {
      feedback.replaceChildren(alert(mistake('Enter the password first. Lockwell reads the whole encrypted copy before it puts it back.')));
      first.input.focus();
      return;
    }
    for (const choice of choices) choice.disabled = true;
    closeWhileBusy = true;
    const working = waitingFor('Recovering…');
    feedback.replaceChildren(working);
    const secrets: Record<string, HTMLInputElement> = {};
    if (usePassword && first.input.value) secrets.password = first.input;
    if (plan.twoPasswords) secrets.replacementPassword = second.input;
    try {
      const { recovered } = await sendSecrets<{ recovered: { message: string } }>('recover', { operationId: entry.operationId, decision }, secrets);
      const outcome = el('p', recovered.message, 'outcome');
      outcome.setAttribute('role', 'status');
      feedback.append(outcome);
    } catch (error) {
      feedback.append(alert(error));
      for (const choice of choices) choice.disabled = false;
    } finally { closeWhileBusy = false; working.remove(); }
  };
  show(heading(entry.description, entry.parent), element);
  if (usePassword) first.input.focus();
  else choices[0]?.focus();
}

type Tab = 'folders' | 'recovery' | 'settings';
function managementShell(tab: Tab, body: HTMLElement) {
  const nav = el('nav', undefined, 'nav');
  nav.setAttribute('aria-label', 'Lockwell');
  const brand = el('div', undefined, 'brand');
  const icon = el('img', undefined, 'logo');
  icon.src = new URL('./assets/lockwell-logo.png', import.meta.url).href;
  icon.alt = '';
  brand.append(icon, el('span', 'Lockwell'));
  nav.append(brand);
  for (const [target, title] of [['folders', 'Protected items'], ['recovery', 'Recovery'], ['settings', 'Settings']] as const) {
    const link = button(title, () => void management(target, `nav-${target}`), 'nav-item');
    link.dataset.focus = `nav-${target}`;
    if (target === tab) link.setAttribute('aria-current', 'page');
    nav.append(link);
  }
  const shell = el('div', undefined, 'shell');
  shell.append(nav, body);
  show(shell);
}

// The main window is built again for every tab and every refresh. `focus` names the control
// (its data-focus) that keyboard focus returns to, so a keyboard user keeps their place.
// Without it, or when that control is gone, focus goes to the heading.
async function management(tab: Tab = 'folders', focus?: string) {
  const panel = el('section', undefined, 'workspace');
  const title = { folders: 'Protected items', recovery: 'Recovery', settings: 'Settings' }[tab];
  const header = el('header', undefined, 'workspace-header');
  const h1 = el('h1', title);
  h1.tabIndex = -1;
  header.append(h1);
  panel.append(header);
  const content = el('div', undefined, 'workspace-content');
  content.append(waitingFor('Loading…'));
  panel.append(content);
  managementShell(tab, panel);
  try {
    if (tab === 'folders') await folders(header, content);
    if (tab === 'recovery') await pending(content);
    if (tab === 'settings') await settings(content);
  } catch (error) {
    const retry = button('Retry', () => void management(tab, 'retry'));
    retry.dataset.focus = 'retry';
    content.replaceChildren(alert(error), retry);
  }
  if (!h1.isConnected) return;
  const target = focus ? app.querySelector<HTMLElement>(`[data-focus="${CSS.escape(focus)}"]`) : null;
  (target ?? h1).focus();
}

// Items not unlocked here are checked 4 at a time, so a slow share doesn't hold up the list.
const ITEM_CHECKS = 4;
// The list keeps itself up to date while the window is shown: what's unlocked here is asked
// for every 2 seconds (the controller keeps it in memory), the known items every 10 (that
// look reads each launcher's folder), and the state of an item not unlocked here once a minute
// (that reads its files, maybe on a share), and only while its row is in view. Coming back to
// the window asks for all of it, but not again for a state that's only just been read.
const SESSIONS_EVERY_MS = 2000;
const ITEMS_EVERY_MS = 10_000;
const STATES_EVERY_MS = 60_000;
const STATES_ON_RETURN_MS = 10_000;
// Missed answers in a row before the list says it may be out of date.
const MISSES_BEFORE_NOTICE = 3;

async function folders(header: HTMLElement, content: HTMLElement) {
  const picker = (label: string, chooser: string, verb: string, variant: string) => button(label, async () => {
    try {
      const path = await invoke<string | null>(chooser);
      if (path) await dialog(verb, path);
    } catch (error) { content.prepend(alert(error)); }
  }, variant);
  const picks = el('div', undefined, 'header-actions');
  picks.append(picker('Lock file', 'choose_file', 'protect-file', 'secondary'), picker('Lock folder', 'choose_folder', 'protect-folder', 'primary'));
  header.append(picks);
  type Known = { knownItems: { items: Item[]; truncated: boolean } };
  const [known, active] = await Promise.all([request<Known>('listKnownItems'), request<{ sessions: Sessions }>('listSessions')]);
  let items = known.knownItems.items;
  let itemsCut = known.knownItems.truncated;
  let sessions = active.sessions.sessions;
  let sessionsCut = active.sessions.truncated ?? false;
  const toolbar = el('div', undefined, 'toolbar');
  const search = field('Search items', 'search');
  search.input.placeholder = 'Name or place';
  const refresh = button('Refresh', () => { void sync(true); recheck(0); });
  refresh.dataset.focus = 'refresh';
  const lockAllButton = button('Lock all', async () => {
    try {
      const { lockAll } = await request<LockAllReply>('lockAll');
      const lost = (lockAll.failedWrites ?? []).map(entry => lostChangesWarning(entry.displayName, entry.failedWrites)).filter(text => text !== undefined);
      const ended = lockAll.ended ?? [];
      const takenOver = (lockAll.claimTakenOver ?? []).map(entry => takenOverWarning(entry.displayName));
      for (const entry of lockAll.stillUnlocked) content.prepend(alert({ code: entry.code, message: `Still unlocked: ${entry.displayName}. ${entry.message}` }));
      for (const entry of ended) content.prepend(alert({ code: entry.code, message: `No longer unlocked: ${entry.displayName}. ${entry.message}` }));
      for (const text of [...lost, ...takenOver]) content.prepend(el('p', text, 'status attention'));
    } catch (error) { content.prepend(alert(error)); }
    void sync(false);
  });
  lockAllButton.dataset.focus = 'lock-all';
  toolbar.append(search.row, refresh, lockAllButton);
  // What each item not unlocked here is doing (locked, unlocked on another device, needing
  // recovery), as its launcher on disk says. Kept across searches and updates.
  const states = new Map<string, ItemState>();
  // The rows on screen of items not unlocked here: the state line, and what it changes in the
  // item's keys.
  const shown = new Map<string, { line: HTMLElement; keys: (state?: ItemState) => void }>();
  // When each item was last checked, and which rows are in view. Only those are checked.
  const checkedAt = new Map<string, number>();
  const inView = new Set<string>();
  const watcher = new IntersectionObserver(entries => {
    for (const { target, isIntersecting } of entries) {
      // A row that was built again since says nothing about the one that took its place.
      if (!target.isConnected) continue;
      const launcher = (target as HTMLElement).dataset.launcher!;
      if (isIntersecting) inView.add(launcher);
      else inView.delete(launcher);
    }
    recheck(STATES_EVERY_MS);
  }, { rootMargin: '120px 0px' });
  // The words carry the state. `data-state` only lights the item's indicator to match.
  const describe = (node: HTMLElement, kind: string, state: ItemState) => {
    node.textContent = `${kind} · ${state.text}`;
    node.classList.toggle('attention', state.attention);
    node.dataset.state = state.tone;
  };
  const table = el('div', undefined, 'item-list');
  const notes = el('div');
  // Said only while the controller isn't answering, so an old state isn't taken for a fact.
  const outdated = el('p', 'Lockwell isn’t answering right now, so this list may be out of date. It updates again as soon as Lockwell answers.', 'status attention');
  outdated.setAttribute('role', 'status');
  outdated.hidden = true;
  const filtered = () => {
    // Rows are built again when something changed. The control that had keyboard focus gets
    // it back, so an update never moves the user's place.
    const focused = document.activeElement instanceof HTMLElement && table.contains(document.activeElement) ? document.activeElement.dataset.focus : undefined;
    lockAllButton.hidden = !sessions.length;
    table.replaceChildren();
    shown.clear();
    watcher.disconnect();
    inView.clear();
    for (const item of items.filter(item => `${item.displayName} ${item.launcher}`.toLowerCase().includes(search.input.value.toLowerCase()))) {
      const row = el('article', undefined, 'item');
      const info = el('div', undefined, 'item-info');
      // The session of this copy of the package, or of any copy when the paths are spelled
      // differently. Lock now asks the controller, which tells copies apart.
      const active = sessions.find(session => session.packageId === item.packageId && session.launcher === item.launcher)
        ?? sessions.find(session => session.packageId === item.packageId);
      const kind = item.kind === 'directory' ? 'Folder' : 'File';
      info.dataset.kind = item.kind;
      const stateLine = el('p', '', 'item-state');
      const state: ItemState = active
        ? active.needsAttention ? { text: 'Still unlocked, needs attention', attention: true, tone: 'attention' } : { text: 'Unlocked', attention: false, tone: 'unlocked' }
        : states.get(item.launcher) ?? { text: 'Checking…', attention: false, tone: 'checking' };
      describe(stateLine, kind, state);
      info.append(el('h2', item.displayName), el('p', item.launcher, 'path'), stateLine);
      if (active?.needsAttention && active.needsAttentionMessage) info.append(el('p', active.needsAttentionMessage, 'item-state'));
      const options = el('div', undefined, 'item-actions');
      const key = (verb: string, label: string) => {
        const action = button(label, () => void dialog(verb, item.launcher).catch(error => content.prepend(alert(error))), verb === 'open' ? 'secondary' : 'quiet');
        // The visible label comes first, so voice control still finds the button by it.
        action.setAttribute('aria-label', `${label} ${item.displayName}`);
        action.dataset.focus = `${verb}:${item.launcher}`;
        if (verb === 'lock' && !active) action.disabled = true;
        return action;
      };
      const main = key('open', active ? (item.kind === 'directory' ? 'Show' : 'Open') : 'Unlock');
      // An item that isn't unlocked here has nothing to lock. When something else holds it, the
      // same place in the rail leads to the page that says what, and can clear it.
      const secondKey = (next?: ItemState) => next?.review && !active ? key('claim', 'Review') : key('lock', 'Lock now');
      let second = secondKey(state);
      options.append(main, second, key('change-password', 'Change password'), key('reminder', 'Password reminder'), key('restore', 'Remove protection'));
      if (!active) {
        shown.set(item.launcher, {
          line: stateLine,
          keys: next => {
            const replacement = secondKey(next);
            if (replacement.dataset.focus === second.dataset.focus) return;
            const focused = document.activeElement === second;
            second.replaceWith(replacement);
            second = replacement;
            if (focused) (second.disabled ? main : second).focus();
          },
        });
        row.dataset.launcher = item.launcher;
        watcher.observe(row);
      }
      row.append(info, options);
      table.append(row);
    }
    if (!table.childElementCount) table.append(el('p', items.length ? 'No items match this search.' : 'Folders and files you lock, or open with Lockwell, show here.', 'empty'));
    notes.replaceChildren();
    if (itemsCut) notes.append(el('p', 'Some items are outside this view.', 'muted'));
    if (sessionsCut) notes.append(el('p', 'More items are unlocked than this view can show, so an item shown as locked may still be unlocked.', 'muted'));
    const back = focused ? table.querySelector<HTMLElement>(`[data-focus="${CSS.escape(focused)}"]`) : null;
    if (back) back.focus();
    else if (focused === 'lock-all' && lockAllButton.hidden) refresh.focus();
  };
  search.input.oninput = filtered;
  filtered();
  content.replaceChildren(outdated, toolbar, table, notes);

  // Items not unlocked here are checked in the background, a few at a time. A check already
  // waiting isn't queued twice, and an item that got unlocked meanwhile is skipped.
  const unlockedHere = (item: Item) => sessions.some(session => session.packageId === item.packageId);
  const queue: Item[] = [];
  let checking = 0;
  const work = async () => {
    for (let item = queue.shift(); item; item = queue.shift()) {
      if (!table.isConnected) return;
      if (unlockedHere(item)) continue;
      checkedAt.set(item.launcher, Date.now());
      const state = await request<{ item: Item }>('inspectItem', { path: item.launcher })
        // An operation whose record is damaged, or that had set the encrypted copy aside,
        // answers RECOVERY_REQUIRED. Review says what happened, and what to do.
        .then(reply => itemState(reply.item), (error): ItemState => problem(error).code === 'RECOVERY_REQUIRED' ? { text: 'An operation was cut off', attention: true, tone: 'attention', review: true }
          : { text: `Can’t be checked: ${problem(error).message}`, attention: true, tone: 'attention' });
      states.set(item.launcher, state);
      const row = shown.get(item.launcher);
      if (!row) continue;
      describe(row.line, item.kind === 'directory' ? 'Folder' : 'File', state);
      row.keys(state);
    }
  };
  const enqueue = (list: Item[]) => {
    for (const item of list) if (!queue.some(waiting => waiting.launcher === item.launcher)) queue.push(item);
    while (checking < ITEM_CHECKS && queue.length) {
      checking += 1;
      void work().finally(() => { checking -= 1; });
    }
  };
  // Check the rows in view again whose state is older than `age`.
  const recheck = (age: number) => {
    const now = Date.now();
    enqueue(items.filter(item => inView.has(item.launcher) && !unlockedHere(item) && now - (checkedAt.get(item.launcher) ?? -Infinity) >= age));
  };

  // What makes the rows: a change in any of it builds them again.
  const shape = () => JSON.stringify([
    items.map(item => [item.launcher, item.displayName, item.kind, item.packageId]),
    sessions.map(session => [session.sessionId, session.packageId, session.launcher, session.needsAttention, session.needsAttentionMessage]),
    itemsCut, sessionsCut,
  ]);
  let asking = false;
  let misses = 0;
  // Ask the controller what's unlocked here now, and with `full` which items it knows.
  // Items that were locked meanwhile, and new ones, are checked at once.
  async function sync(full: boolean) {
    if (asking || !table.isConnected) return;
    asking = true;
    try {
      const [nextKnown, nextActive] = await Promise.all([full ? request<Known>('listKnownItems') : undefined, request<{ sessions: Sessions }>('listSessions')]);
      if (!table.isConnected) return;
      misses = 0;
      outdated.hidden = true;
      const before = shape();
      const wasUnlocked = new Set(sessions.map(session => session.packageId));
      const seen = new Set(items.map(item => item.launcher));
      if (nextKnown) { items = nextKnown.knownItems.items; itemsCut = nextKnown.knownItems.truncated; }
      sessions = nextActive.sessions.sessions;
      sessionsCut = nextActive.sessions.truncated ?? false;
      const fresh = items.filter(item => !unlockedHere(item) && (wasUnlocked.has(item.packageId) || !seen.has(item.launcher)));
      for (const item of fresh) { states.delete(item.launcher); checkedAt.delete(item.launcher); }
      // New rows are looked at as soon as they're in view.
      if (shape() !== before) filtered();
      else recheck(STATES_EVERY_MS);
    } catch {
      misses += 1;
      if (misses >= MISSES_BEFORE_NOTICE) outdated.hidden = false;
    } finally { asking = false; }
  }
  let lastItems = Date.now();
  const tick = () => {
    if (!table.isConnected) { stop(); return; }
    if (document.hidden) return;
    const now = Date.now();
    const full = now - lastItems >= ITEMS_EVERY_MS;
    if (full) lastItems = now;
    void sync(full);
  };
  // Back in the window: everything is asked for at once.
  const comeBack = () => {
    if (!table.isConnected) { stop(); return; }
    if (document.hidden) return;
    lastItems = Date.now();
    void sync(true);
    recheck(STATES_ON_RETURN_MS);
  };
  const timer = window.setInterval(tick, SESSIONS_EVERY_MS);
  window.addEventListener('focus', comeBack);
  document.addEventListener('visibilitychange', comeBack);
  function stop() {
    window.clearInterval(timer);
    watcher.disconnect();
    window.removeEventListener('focus', comeBack);
    document.removeEventListener('visibilitychange', comeBack);
  }
}

async function pending(content: HTMLElement) {
  const { pendingOperations } = await request<{ pendingOperations: { operations: Pending[]; unreadable?: Unreadable[]; truncated: boolean } }>('listPendingOperations');
  content.replaceChildren();
  for (const entry of pendingOperations.operations) {
    const row = el('article', undefined, 'recovery-entry');
    const info = el('div');
    info.append(el('h2', entry.description), el('p', entry.parent, 'path'));
    if (entry.lastError) info.append(el('p', `The last try stopped with ${entry.lastError}.`, 'item-state'));
    // For support and the runbook: the operation's own folders are named after it.
    info.append(el('small', `Reference ${entry.operationId}`));
    const review = button('Review', () => recoveryForm(entry));
    review.dataset.focus = `review-${entry.operationId}`;
    review.setAttribute('aria-label', `Review ${entry.description}`);
    row.append(info, review);
    content.append(row);
  }
  for (const record of pendingOperations.unreadable ?? []) {
    const warning = alert({ code: record.code, message: `A recovery record can’t be read: ${record.path}`, userAction: record.message });
    warning.append(el('p', 'Don’t delete it, or any copy of the item’s files. The recovery runbook says what to do next.'));
    content.append(warning);
  }
  if (!content.childElementCount) content.append(el('p', 'Nothing was interrupted.', 'empty'));
  if (pendingOperations.truncated) content.append(el('p', 'Resolve some operations and refresh to see the rest.', 'muted'));
}

// Where unlocking needs a driver Lockwell can't set up itself, what to install.
function driverAdvice(): string | undefined {
  const agent = navigator.userAgent;
  if (/Windows/i.test(agent)) return 'Unlocking needs WinFsp, a free driver that shows unlocked items as a drive. Install it from winfsp.dev, then open Lockwell again.';
  if (/Mac/i.test(agent)) return undefined;
  return 'Unlocking needs FUSE 3. Install your distribution’s fuse3 package, then open Lockwell again.';
}

async function settings(content: HTMLElement) {
  const { settings } = await request<{ settings: Settings }>('getSettings');
  const touch = await touchIdState();
  // An option that can't take effect shows off, whatever is stored.
  const sessionLock = checked('Lock items after my computer sleeps');
  sessionLock.input.checked = settings.sessionEventsSupported && settings.lockOnSessionLock;
  sessionLock.input.disabled = !settings.sessionEventsSupported;
  const syncRow = el('label', undefined, 'field');
  const syncSelect = el('select');
  for (const [value, label] of [['readOnly', 'Read-only (recommended)'], ['ask', 'Ask each time I unlock'], ['allow', 'Allow editing, with a warning']]) {
    const option = el('option', label);
    option.value = value;
    syncSelect.append(option);
  }
  syncSelect.value = settings.syncFolders ?? 'readOnly';
  syncRow.append(el('span', 'Items in sync folders (OneDrive, Dropbox and others)'), syncSelect);
  const syncNote = el('p', 'A sync service gives each device its own copy. If 2 devices change an item before they sync, the changes can conflict. Read-only unlocks can’t conflict.', 'muted');
  syncNote.id = 'sync-note';
  syncSelect.setAttribute('aria-describedby', syncNote.id);
  const keepOriginal = checked('Keep the original after locking');
  keepOriginal.input.checked = settings.keepOriginal;
  // Always shown, on or off: it says what turning this on costs.
  const disclaimer = el('p', KEEP_ORIGINAL_DISCLAIMER, 'muted');
  disclaimer.id = 'keep-original-note';
  keepOriginal.input.setAttribute('aria-describedby', disclaimer.id);
  const preferences = el('form', undefined, 'settings-form');
  const save = button('Save settings', undefined, 'primary');
  save.type = 'submit';
  const feedback = el('div');
  feedback.setAttribute('aria-live', 'polite');
  // The saved settings were lost (a damaged catalogue): say so first.
  if (settings.settingsNotice) preferences.append(el('p', settings.settingsNotice, 'status attention'));
  preferences.append(sessionLock.row);
  preferences.append(el('p', settings.sessionEventsSupported
    ? 'Lockwell can’t act before your computer sleeps, so it locks items as soon as it wakes up. A screen that’s only locked isn’t noticed. Logging out or shutting down always locks what can be locked.'
    : 'Noticing when your computer sleeps isn’t available in this build.', 'muted'));
  preferences.append(syncRow, syncNote, keepOriginal.row, disclaimer);
  // Only where Touch ID works (a Mac with a fingerprint): an opt-in that weakens the rule that
  // every unlock needs the password (ADR-005), so it says what it costs.
  const touchId = touch.available ? checked('Allow unlocking with Touch ID on this Mac') : undefined;
  if (touchId) {
    touchId.input.checked = settings.touchIdUnlock ?? false;
    const cost = el('p', 'When this is on, the unlock dialog can keep an item’s password on this Mac, sealed so that only a fingerprint enrolled now opens it. Anyone with a fingerprint on this Mac can then open those items without the password. Adding or removing a fingerprint, or turning this off, forgets every kept password.', 'muted');
    cost.id = 'touch-id-cost';
    touchId.input.setAttribute('aria-describedby', cost.id);
    preferences.append(touchId.row, cost);
  }
  preferences.append(save, feedback);
  preferences.onsubmit = async event => {
    event.preventDefault();
    save.disabled = true;
    feedback.replaceChildren(waitingFor('Saving…'));
    try {
      const update: Record<string, unknown> = { keepOriginal: keepOriginal.input.checked, syncFolders: syncSelect.value };
      // An option shown off because it can't take effect keeps what's stored.
      if (settings.sessionEventsSupported) update.lockOnSessionLock = sessionLock.input.checked;
      if (touchId) update.touchIdUnlock = touchId.input.checked;
      await request('updateSettings', update);
      feedback.replaceChildren(el('p', 'Settings saved.', 'status'));
    } catch (error) { feedback.replaceChildren(alert(error)); }
    finally { save.disabled = false; }
  };
  const dependencies = el('section', undefined, 'dependencies');
  dependencies.append(el('h2', 'What Lockwell uses'), el('p', 'Checking…', 'muted'));
  const about = aboutSection();
  content.replaceChildren(preferences, dependencies, about);
  try {
    const info = await invoke<Diagnostics>('diagnostics');
    const rows = el('dl');
    for (const [key, value] of [['Encryption engine', info.engine ?? 'Not found'], ['Java runtime', info.java ?? 'Not found'], ['Drive support', info.mountProviders.join(', ') || 'Not found'], ['Log folder', info.logFolder]]) rows.append(el('dt', key), el('dd', value));
    const fuse = await invoke<MacFuse>('macfuse_status').catch(() => undefined);
    if (fuse) {
      const state = !fuse.installed ? 'Not installed' : !fuse.current ? `${fuse.version ?? 'Old version'}, too old (5 or later is needed)`
        : fuse.fskit && fuse.enabled === false ? `${fuse.version}, turned off in System Settings` : `${fuse.version}, ready`;
      rows.append(el('dt', 'macFUSE'), el('dd', state));
    }
    dependencies.replaceChildren(el('h2', 'What Lockwell uses'), rows);
    if (fuse && !(fuse.installed && fuse.current && !(fuse.fskit && fuse.enabled === false))) {
      dependencies.append(el('p', 'Unlocking needs macFUSE. Lockwell offers to set it up the next time you unlock an item.', 'muted'));
    }
    const advice = !info.mountProviders.length && !fuse ? driverAdvice() : undefined;
    if (advice) dependencies.append(el('p', advice, 'status attention'));
    if (info.issue) dependencies.append(alert(info.issue));
  } catch (error) { dependencies.replaceChildren(el('h2', 'What Lockwell uses'), alert(error)); }
}

// What the AGPL asks a program with a window to show: the copyright, that there's no
// warranty, and where to read the licence and get the source code.
function aboutSection(): HTMLElement {
  const section = el('section', undefined, 'about');
  const rows = el('dl');
  const version = el('dd', '…');
  const source = el('dd', '…');
  rows.append(el('dt', 'Version'), version, el('dt', 'Licence'), el('dd', 'GNU AGPL, version 3 or later'), el('dt', 'Source code'), source);
  const feedback = el('div', undefined, 'feedback');
  feedback.setAttribute('aria-live', 'polite');
  const link = (label: string, page: string) => button(label, () => {
    feedback.replaceChildren();
    void invoke('open_web_page', { page }).catch(error => feedback.replaceChildren(alert(error)));
  });
  const links = el('div', undefined, 'about-links');
  links.append(link('Read the licence', 'licence'), link('Get the source code', 'source'));
  section.append(
    el('h2', 'About Lockwell'),
    rows,
    el('p', 'Copyright 2026 the Lockwell contributors.'),
    el('p', 'Lockwell is free software. You can share it and change it under the terms of the GNU Affero General Public License, version 3 or any later version. It comes with no warranty.', 'muted'),
    links,
    feedback,
  );
  invoke<About>('about').then(info => {
    version.textContent = info.version;
    source.textContent = info.source.replace(/^https:\/\//, '');
  }).catch(() => { version.textContent = 'Unknown'; source.textContent = 'github.com/abiodunt97/lockwell'; });
  return section;
}

document.addEventListener('keydown', event => {
  if (event.key !== 'Escape' || closeWhileBusy) return;
  // Escape on a recovery form goes back to the list, like its Back button.
  const recovering = app.querySelector<HTMLElement>('.recovery-form');
  if (recovering) { event.preventDefault(); void management('recovery', recovering.dataset.back); return; }
  if (!app.querySelector('.shell')) close();
});

async function boot() {
  const route = await invoke<Boot>('boot');
  if (route.action === 'manage') return management();
  if (route.action === 'recovery') return management('recovery');
  if (route.action === 'invalid') return errorPage('Invalid Lockwell request', '', { code: 'INVALID_SELECTION', message: 'Select a folder, a file, or a .lwfolder or .lwfile document.' });
  if (!('path' in route)) return;
  if (route.action === 'open') return open(route.path, route.fromUrl);
  if (route.action === 'protect') return protect(route.path);
  if (route.action === 'protectFile') return protect(route.path, 'file');
  if (route.action === 'lock') return lock(route.path);
  if (route.action === 'lockWarning') return lockWarning(route.path);
  if (route.action === 'claim') return reviewClaim({ path: route.path, kind: launcherKind(route.path) }, { label: 'Clear and unlock', run: () => void open(route.path) });
  if (route.action === 'reminder') return reminderDialog(route.path);
  maintenance(route.path, route.action === 'restore');
}

void boot().catch(error => errorPage('Lockwell couldn’t start', '', error));
