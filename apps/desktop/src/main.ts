import { Channel, invoke } from '@tauri-apps/api/core';
import { advance, bytes, canCancel, counted, FIRST_WARNINGS, itemKind, KEEP_ORIGINAL_DISCLAIMER, kindText, launcherKind, lostChangesWarning, noticeFor, originalChoice, recoveryPlan, warningsCut, type Kind, type LockAllReply, type LockedReply, type LockNoticesReply, type OperationEvent, type ProgressState, type RecoveryDecision } from './model';
import './style.css';

type Route = { action: 'manage' | 'invalid' } | { action: 'open' | 'lock' | 'autoLock' | 'lockWarning' | 'reminder' | 'protect' | 'protectFile' | 'changePassword' | 'restore'; path: string };
// fromUrl: a lockwell:// URL asked for this window, which any program or web page can send.
type Boot = (Route | { action: 'recovery' }) & { fromUrl?: boolean };
type SyncPolicy = 'readOnly' | 'ask' | 'allow';
type Problem = { code: string; message: string; userAction?: string };
type Item = { displayName: string; launcher: string; kind: string; packageId: string; unlockedSession?: string; claim?: { state: string; description?: string }; pendingOperation?: object; hasReminder?: boolean; sync?: { service: string; policy: SyncPolicy; readOnly: boolean } };
type Session = { sessionId: string; displayName: string; launcher: string; packageId: string; kind?: string; mountPoint?: string; primaryFile?: string; notice?: string; needsAttention?: string; autoLockAtUnix?: number };
// truncated: the controller cut the list to fit 1 message, so a session missing from it may still be unlocked.
type Sessions = { sessions: Session[]; truncated?: boolean };
type Opened = { needsPassword?: { item: Item }; unlocked?: { session: Session }; alreadyUnlocked?: { session: Session } };
type Pending = { operationId: string; kind: string; phase: string; parent: string; description: string; needsPassword: boolean; lastError?: string };
type Unreadable = { path: string; message: string; code: string };
type Preflight = { name: string; source: string; kind: string; files: number; bytes: number; availableBytes: number; requiredBytes: number; warnings: string[]; warningsTotal: number };
type Settings = { idleTimeoutSecs: number; lockOnSessionLock: boolean; idleDefinition: string; sessionEventsSupported: boolean; keepOriginal: boolean; syncFolders?: SyncPolicy; touchIdUnlock?: boolean };
// Touch ID unlock (macOS): the app has it, the setting allows it, the item has a kept password.
type TouchIdState = { available: boolean; allowed: boolean; enrolled: boolean };
// macFUSE on a Mac: what the guided setup needs to know (only Macs answer).
type MacFuse = { installed: boolean; version?: string | null; current: boolean; fskit: boolean; enabled?: boolean | null; offered: string };
type Diagnostics = { engine?: string; java?: string; mountProviders: string[]; logFolder: string; issue?: Problem };

const app = document.querySelector<HTMLElement>('#app')!;
let closeWhileBusy = false;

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
    return invoke<T>('controller', body, { headers: { ...headers, 'Lockwell-Events': events.toJSON() } });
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
  if (issue.userAction && issue.userAction !== issue.message) node.append(el('p', issue.userAction));
  node.append(el('small', issue.code));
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

function errorPage(title: string, path: string, error: unknown, retry?: () => void) {
  const issue = problem(error);
  const actions = el('div', undefined, 'actions');
  const dismiss = button(retry ? 'Cancel' : 'Close', close, retry ? 'secondary' : 'primary');
  actions.append(dismiss);
  const again = retry ? button('Retry', retry, 'primary') : undefined;
  if (again) actions.append(again);
  if (issue.code === 'RECOVERY_REQUIRED') actions.append(button('View recovery', () => void invoke('open_recovery')));
  const nodes = [heading(title, path)];
  if (issue.code === 'OPEN_HANDLES') nodes.push(el('p', 'Still unlocked. Close files in the decrypted view before retrying.', 'status attention'));
  nodes.push(alert(issue), actions);
  show(...nodes);
  (again ?? dismiss).focus();
}

function done(title: string, message: string, path?: string) {
  const actions = el('div', undefined, 'actions');
  const finish = button('Done', close, 'primary');
  actions.append(finish);
  show(heading(title, path), el('p', message, 'outcome'), actions);
  finish.focus();
}

function field(label: string, type = 'text'): { row: HTMLElement; input: HTMLInputElement } {
  const row = el('label', undefined, 'field');
  const input = el('input');
  input.type = type;
  row.append(el('span', label), input);
  return { row, input };
}

function passwordField(label: string) {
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
  return { row: control, input };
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
    try {
      const { reminder } = await request<{ reminder: { reminder?: string } }>('showReminder', { path });
      text.textContent = reminder.reminder ? `Reminder: ${reminder.reminder}` : 'This item has no password reminder.';
      text.hidden = false;
      reveal.hidden = true;
    } catch (error) { box.append(alert(error)); reveal.disabled = false; }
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

function form(title: string, path: string, submit: string, fields: Node[], task: () => Promise<void>, focus?: HTMLInputElement, pending?: string) {
  const element = el('form');
  const feedback = el('div', undefined, 'feedback');
  const actions = el('div', undefined, 'actions');
  const primary = button(submit, undefined, 'primary');
  primary.type = 'submit';
  actions.append(button('Cancel', close), primary);
  element.append(...fields, feedback, actions);
  element.onsubmit = async event => {
    event.preventDefault();
    primary.disabled = true;
    closeWhileBusy = true;
    feedback.replaceChildren();
    if (pending) {
      const status = el('p', pending, 'muted');
      status.setAttribute('role', 'status');
      feedback.append(status);
    }
    try { await task(); }
    catch (error) {
      if (!element.isConnected) {
        const dismiss = button('Close', close, 'primary');
        app.append(alert(error), dismiss);
        dismiss.focus();
      } else { feedback.replaceChildren(alert(error)); focus?.focus(); }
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

function touchIdState(packageId?: string): Promise<TouchIdState> {
  return invoke<TouchIdState>('touch_id_state', { packageId: packageId ?? null }).catch(() => ({ available: false, allowed: false, enrolled: false }));
}

// Unlock with the password Touch ID keeps for the item. The password field stays as the
// other way in: a cancel, or a kept password that stopped working, leaves the user there.
function touchIdUnlock(path: string, packageId: string, kind: Kind, syncEdit: () => boolean | undefined) {
  const section = el('section', undefined, 'touch-id');
  const status = el('div');
  status.setAttribute('aria-live', 'polite');
  const trigger = button('Unlock with Touch ID', undefined, 'primary');
  const attempt = async () => {
    trigger.disabled = true;
    closeWhileBusy = true;
    status.replaceChildren(el('p', 'Waiting for Touch ID…', 'muted'));
    try {
      opened(await invoke<Opened>('unlock_with_touch_id', { path, syncEdit: syncEdit() ?? null }), kind);
    } catch (error) {
      if (problem(error).code === 'CANCELLED') status.replaceChildren(el('p', 'Touch ID was cancelled. Try again, or enter the password.', 'muted'));
      else {
        status.replaceChildren(alert(error));
        if (!(await touchIdState(packageId)).enrolled) trigger.hidden = true;
      }
    } finally { trigger.disabled = false; closeWhileBusy = false; }
  };
  trigger.onclick = () => void attempt();
  section.append(trigger, status, el('p', 'Or enter the password.', 'muted'));
  return { section, attempt };
}

// autoTouchId: ask for the fingerprint as soon as the dialog shows. Not for a window a
// lockwell:// URL opened: any program or web page can send one, so there 1 touch must never
// be all it takes, and the user clicks Unlock with Touch ID first (threat model T23).
async function open(path: string, autoTouchId = true) {
  const again = () => void open(path, autoTouchId);
  let text = kindText(launcherKind(path));
  show(heading(text.checking, path), el('p', 'Checking storage and mount support…', 'muted'));
  try {
    const reply = await request<Opened>('openProtectedItem', { path });
    if (!reply.needsPassword) { opened(reply, launcherKind(path)); return; }
    const item = reply.needsPassword.item;
    const kind = itemKind(item.kind);
    text = kindText(kind);
    const touch = await touchIdState(item.packageId);
    const password = passwordField('Password');
    // The desktop process waits longer after each wrong password for this launcher.
    const note = el('p', 'Wrong passwords make the next try wait longer. This delay doesn’t stop someone with a copy of the encrypted files from guessing offline.', 'muted');
    note.id = 'password-note';
    password.input.setAttribute('aria-describedby', note.id);
    const sync = item.sync ? syncChoice(item.sync) : undefined;
    const useTouchId = touch.available && touch.allowed;
    const quick = useTouchId && touch.enrolled ? touchIdUnlock(path, item.packageId, kind, () => sync?.edit?.checked) : undefined;
    const fields: Node[] = quick ? [quick.section, password.row] : [password.row];
    if (item.hasReminder) fields.push(reminderButton(item.launcher));
    fields.push(note);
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
    }, password.input, 'Checking the password…');
    // Ask for the fingerprint straight away, as Mac apps do. The password stays available.
    if (quick && autoTouchId) void quick.attempt();
  } catch (error) {
    if (problem(error).code === 'DEPENDENCY_MISSING' && await macFuseSetup(path, again)) return;
    errorPage(text.unlockFailed, path, error, again);
  }
}

// On a Mac without a usable macFUSE: offer to install it, or to turn it on, then unlock.
// Nothing is installed until the user clicks, and macOS asks for the password itself
// (ADR-008). Answers false where it can't help, so the plain error shows instead.
async function macFuseSetup(path: string, retry: () => void): Promise<boolean> {
  let status: MacFuse;
  try { status = await invoke<MacFuse>('macfuse_status'); } catch { return false; }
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
        await invoke('install_macfuse');
        closeWhileBusy = false;
        if (!await macFuseSetup(path, retry)) retry();
      } catch (error) {
        if (problem(error).code === 'CANCELLED') feedback.replaceChildren(el('p', 'macFUSE wasn’t installed. Install it when you’re ready.', 'muted'));
        else feedback.replaceChildren(alert(error));
      } finally { install.disabled = false; closeWhileBusy = false; }
    };
    actions.append(button('Cancel', close), install);
    show(heading('Install macFUSE', path), body, feedback, actions);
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
  settings.focus();
  // Check every 2 seconds while this page is shown.
  const timer = window.setInterval(async () => {
    if (!body.isConnected) { window.clearInterval(timer); return; }
    const now = await invoke<MacFuse>('macfuse_status').catch(() => undefined);
    if (now && now.enabled !== false && body.isConnected) { window.clearInterval(timer); retry(); }
  }, 2000);
  return true;
}

const phases: Record<string, string> = {
  enumerating: 'Enumerating', encrypting: 'Encrypting', verifying: 'Verifying',
  finalising: 'Finalising', cleaningUp: 'Cleaning up', rewrapping: 'Changing password',
  restoring: 'Restoring', decrypting: 'Decrypting',
};

function operation(title: string, path: string, protect = false) {
  let state: ProgressState = { committed: false };
  const phase = el('h2', protect ? 'Enumerating' : 'Starting');
  const counts = el('p', 'Waiting for the controller…', 'muted');
  const meter = el('progress');
  meter.setAttribute('aria-label', 'Operation progress');
  const panel = el('section', undefined, 'progress-panel');
  phase.setAttribute('role', 'status');
  phase.tabIndex = -1;
  const feedback = el('div');
  const cancel = button('Cancel operation', () => {
    if (!state.id || !canCancel(state, protect)) return;
    cancel.disabled = true;
    void request('cancel', { operationId: state.id }).then(() => {
      feedback.replaceChildren(el('p', 'Cancellation requested.', 'muted'));
    }, error => feedback.replaceChildren(alert(error)));
  });
  cancel.hidden = true;
  panel.append(phase, meter, counts, feedback, cancel);
  show(heading(title, path), panel);
  // The form that started this is gone, so keep keyboard focus in the dialog.
  phase.focus();
  return (event: OperationEvent) => {
    state = advance(state, event);
    const hide = !canCancel(state, protect);
    if (hide && document.activeElement === cancel) phase.focus();
    cancel.hidden = hide;
    if (!state.progress) return;
    const current = state.progress;
    phase.textContent = phases[current.phase] ?? 'Working';
    const maximum = current.bytesTotal || current.filesTotal;
    if (maximum) { meter.max = maximum; meter.value = current.bytesTotal ? current.bytesDone : current.filesDone; }
    else meter.removeAttribute('value');
    counts.textContent = `${current.filesDone.toLocaleString()} of ${counted(current.filesTotal, 'file')} · ${bytes(current.bytesDone)} of ${bytes(current.bytesTotal)}`;
  };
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
  show(heading(text.preparing, path), el('p', text.scanning, 'muted'));
  try {
    const [{ preflight }, keepOriginal] = await Promise.all([
      request<{ preflight: Preflight }>(commands.preflight, { path }),
      // The setting only pre-selects a choice. If it can't be read, nothing is selected.
      request<{ settings: Settings }>('getSettings').then(reply => reply.settings.keepOriginal, () => undefined),
    ]);
    const password = passwordField('New password');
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
      policyNote.textContent = policy.delete.checked ? 'Backups and snapshots may still contain plaintext.'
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
      if (password.input.value !== confirmation.input.value) {
        password.input.value = confirmation.input.value = '';
        throw { code: 'INVALID_SELECTION', message: 'The passwords don’t match.' };
      }
      try {
        const { protected: outcome } = await sendSecrets<{ protected: { launcher: string; original: { retained?: { path: string } } } }>(commands.protect, {
          path, keepOriginal: !policy.delete.checked, acknowledgedQuiescence: acknowledgement.input.checked, reminder: reminder.input.value.trim() || undefined,
        }, { password: password.input, confirmation: confirmation.input }, operation(text.locking, path, true));
        const retained = outcome.original.retained;
        done(retained ? 'Encrypted copy created' : text.locked, retained ? text.keptAt(retained.path) : text.unlockHint, outcome.launcher);
      } catch (error) { errorPage('Couldn’t finish protection', path, error, () => void protect(path, kind)); }
    }, password.input);
  } catch (error) { errorPage(text.prepareFailed, path, error, () => void protect(path, kind)); }
}

// Lock always runs: an item unlocked here is locked, and anything else says why not.
async function lock(path: string) {
  let text = kindText(launcherKind(path));
  show(heading(text.locking, path), el('p', 'Closing the decrypted view…', 'muted'));
  try {
    const { item } = await request<{ item: Item }>('inspectItem', { path });
    if (item.kind) text = kindText(itemKind(item.kind));
    if (item.unlockedSession) {
      const reply = await request<LockedReply>('lock', { sessionId: item.unlockedSession });
      const lost = lostChangesWarning(item.displayName, reply.locked?.failedWrites);
      if (lost) {
        // The lock worked, but changes were lost: the warning stays until it's dismissed,
        // instead of the plain confirmation.
        const actions = el('div', undefined, 'actions');
        const finish = button('OK', close, 'primary');
        actions.append(finish);
        show(heading(text.locked, path), el('p', lost, 'status attention'), actions);
        finish.focus();
        return;
      }
      show(heading(text.locked, path), el('p', `${item.displayName} is locked.`, 'outcome'));
      // A native modal message box confirms the lock. The window closes after OK. The lock
      // already worked, so a message box that can't open doesn't turn it into an error.
      await invoke('show_locked', { displayName: item.displayName }).catch(() => undefined);
      close();
      return;
    }
    if (item.pendingOperation) throw { code: 'RECOVERY_REQUIRED', message: text.pendingFirst };
    if (item.claim && item.claim.state !== 'free') {
      throw { code: 'ITEM_BUSY', message: text.usedElsewhere, userAction: item.claim.description ? `Claim: ${item.claim.description}.` : undefined };
    }
    done(text.alreadyLocked, text.nothingToLock, path);
  } catch (error) { errorPage(text.lockFailed, path, error, () => void lock(path)); }
}

// The notice of a lock nobody asked for (inactivity, a lost claim, a shutdown): lost changes,
// or a session that ended without a clean lock. The controller starts it and keeps the notice
// until it's dismissed here or shown by `lockwell sessions`. Nothing to show closes the window.
async function lockWarning(path: string) {
  try {
    const { lockNotices } = await request<LockNoticesReply>('listLockNotices');
    const notice = noticeFor(lockNotices.notices, path);
    if (!notice) { close(); return; }
    const text = kindText(launcherKind(path));
    const actions = el('div', undefined, 'actions');
    const finish = button('OK', async () => {
      finish.disabled = true;
      await request('dismissLockNotice', { packageId: notice.packageId }).catch(() => undefined);
      close();
    }, 'primary');
    actions.append(finish);
    show(heading(text.locked, path), el('p', notice.message, 'status attention'), actions);
    finish.focus();
  } catch (error) { errorPage(kindText(launcherKind(path)).locked, path, error); }
}

// The warning before an automatic lock. The controller starts it when an unlocked item has
// gone unused for its whole timeout, and locks the item about a minute later unless it's
// used or kept unlocked first.
async function autoLock(path: string) {
  const text = kindText(launcherKind(path));
  show(heading('Locking soon', path), el('p', 'Checking the item…', 'muted'));
  const listed = () => request<{ sessions: Sessions }>('listSessions').then(reply => reply.sessions);
  try {
    const [{ item }, first] = await Promise.all([request<{ item: Item }>('inspectItem', { path }), listed()]);
    const session = first.sessions.find(entry => entry.sessionId === item.unlockedSession);
    if (!session?.autoLockAtUnix) { close(); return; }
    const lockAt = session.autoLockAtUnix;
    // No live region: the countdown changes every 2 seconds, and a screen reader would read
    // every change. The heading and the focused Keep unlocked button say what's going on.
    const message = el('p', '', 'outcome');
    let timer = 0;
    const stop = () => window.clearInterval(timer);
    const update = async () => {
      const left = Math.max(0, Math.round(lockAt - Date.now() / 1000));
      if (left > 0) {
        message.textContent = `${item.displayName} hasn’t been used for a while. It locks in about ${left} seconds unless you keep it unlocked.`;
        return;
      }
      message.textContent = `Locking ${item.displayName}…`;
      const now = await listed().catch(() => undefined);
      if (!now) return;
      const current = now.sessions.find(entry => entry.sessionId === session.sessionId);
      // Locked only once the controller's whole list no longer has the session. A session
      // that's being checked or locked is still in the list, and a cut list proves nothing.
      if (!current) { if (!now.truncated) { stop(); done(text.locked, `${item.displayName} is locked.`, path); } }
      else if (!current.autoLockAtUnix) { stop(); close(); }
      else if (current.needsAttention) message.textContent = `${item.displayName} is still unlocked. Lockwell tries again in a moment. Save your work and close its files.`;
    };
    void update();
    timer = window.setInterval(() => void update(), 2000);
    const actions = el('div', undefined, 'actions');
    const keep = button('Keep unlocked', async () => {
      stop();
      try {
        await request('keepUnlocked', { sessionId: session.sessionId });
        close();
      } catch (error) { errorPage('Couldn’t keep the item unlocked', path, error, () => void autoLock(path)); }
    }, 'primary');
    const lockNow = button('Lock now', () => { stop(); void lock(path); }, 'secondary');
    actions.append(lockNow, keep);
    show(heading('Locking soon', path), message, el('p', 'Save your work first. A program that keeps unsaved changes in memory can’t save them to the item once it’s locked.', 'muted'), actions);
    keep.focus();
  } catch (error) { errorPage(text.lockFailed, path, error, () => void autoLock(path)); }
}

// Set, change or remove an item's reminder. The password proves it's the owner, and a
// reminder that holds the password is refused.
async function reminderDialog(path: string) {
  show(heading('Password reminder', path), el('p', 'Reading the item…', 'muted'));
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
    }, password.input, 'Checking the password…');
  } catch (error) { errorPage('Couldn’t read the item', path, error, () => void reminderDialog(path)); }
}

function maintenance(path: string, restore: boolean) {
  const text = kindText(launcherKind(path));
  const title = restore ? 'Remove protection' : 'Change password';
  const old = passwordField(restore ? 'Vault password' : 'Current password');
  const replacement = passwordField('New password');
  const confirm = passwordField('Confirm new password');
  const destination = field(text.restoredName);
  // A file or folder name has at most 255 characters, and the request must fit 1 message.
  destination.input.maxLength = 255;
  const acknowledgement = checked(text.plaintext, true);
  const choice = cleanupChoice('Encrypted package', 'Keep the encrypted package', 'Delete the package after verifying the restore');
  const reminder = reminderField('Password reminder for the new password (optional)');
  const fields = restore ? [old.row, reminderButton(path), destination.row, acknowledgement.row, choice.group]
    : [old.row, reminderButton(path), replacement.row, confirm.row, reminder.row, reminder.note, el('p', 'The current reminder is replaced. Backups and snapshots may still accept the original password.', 'muted')];
  form(title, path, restore ? text.restore : 'Change password', fields, async () => {
    const events = operation(title, path);
    try {
      if (restore) {
        const { protectionRemoved: result } = await sendSecrets<{ protectionRemoved: { restored: string; extraFiles?: string; package: { retained?: { launcher: string } } } }>('removeProtection', {
          path, destinationName: destination.input.value || undefined, deletePackage: choice.delete.checked, acknowledgedPlaintext: acknowledgement.input.checked,
        }, { password: old.input }, events);
        const outcome = result.package.retained ? `Encrypted package kept at ${result.package.retained.launcher}` : text.packageRemoved;
        // A protected file's other files from its unlocked folder are never dropped.
        const extra = result.extraFiles ? ` The other files from its unlocked folder are in ${result.extraFiles}` : '';
        done(text.restored, `${outcome}${extra}`, result.restored);
      } else {
        const { passwordChanged } = await sendSecrets<{ passwordChanged: { notice?: string } }>('changePassword', { path, reminder: reminder.input.value.trim() || undefined }, { old: old.input, new: replacement.input, confirmation: confirm.input }, events);
        done('Password changed', passwordChanged?.notice ?? 'Backups and snapshots may still accept the original password.', path);
      }
    } catch (error) { errorPage(restore ? text.restoreFailed : 'Couldn’t change password', path, error, () => maintenance(path, restore)); }
  }, old.input);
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
  const controls = el('div', undefined, 'actions');
  controls.append(button('Back to recovery', () => void management('recovery')));
  const choices = plan.options.map(option => {
    const choice = button(option.label, undefined, option.decision === 'rollForward' && plan.options.length > 1 ? 'secondary' : 'primary');
    choice.type = 'submit';
    choice.value = option.decision;
    // Keeping the package needs neither the password nor the deletion check.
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
    for (const choice of choices) choice.disabled = true;
    closeWhileBusy = true;
    feedback.replaceChildren();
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
    } finally { closeWhileBusy = false; }
  };
  show(heading('Recover operation', entry.parent), element);
  if (usePassword) first.input.focus();
  else choices[0]?.focus();
}

type Tab = 'folders' | 'recovery' | 'settings';
function managementShell(tab: Tab, body: HTMLElement) {
  const nav = el('nav', undefined, 'nav');
  nav.setAttribute('aria-label', 'Lockwell');
  const brand = el('div', undefined, 'brand');
  const icon = el('img');
  icon.src = new URL('../src-tauri/icons/icon.png', import.meta.url).href;
  icon.alt = '';
  brand.append(icon, el('span', 'Lockwell'));
  nav.append(brand);
  for (const [target, title] of [['folders', 'Protected items'], ['recovery', 'Recovery'], ['settings', 'Settings']] as const) {
    const link = button(title, () => void management(target), 'nav-item');
    if (target === tab) link.setAttribute('aria-current', 'page');
    nav.append(link);
  }
  const shell = el('div', undefined, 'shell');
  shell.append(nav, body);
  show(shell);
}

async function management(tab: Tab = 'folders') {
  const panel = el('section', undefined, 'workspace');
  const title = { folders: 'Protected items', recovery: 'Recovery', settings: 'Settings' }[tab];
  const header = el('header', undefined, 'workspace-header');
  header.append(el('h1', title));
  panel.append(header);
  const content = el('div', undefined, 'workspace-content');
  content.append(el('p', 'Loading…', 'muted'));
  panel.append(content);
  managementShell(tab, panel);
  try {
    if (tab === 'folders') await folders(header, content);
    if (tab === 'recovery') await pending(content);
    if (tab === 'settings') await settings(content);
  } catch (error) { content.replaceChildren(alert(error), button('Retry', () => void management(tab))); }
}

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
  const [known, active] = await Promise.all([
    request<{ knownItems: { items: Item[]; truncated: boolean } }>('listKnownItems'),
    request<{ sessions: Sessions }>('listSessions'),
  ]);
  const items = known.knownItems.items;
  const sessions = active.sessions.sessions;
  const toolbar = el('div', undefined, 'toolbar');
  const search = field('Search items', 'search');
  search.input.placeholder = 'Name or path';
  toolbar.append(search.row, button('Refresh', () => void management()));
  if (sessions.length) toolbar.append(button('Lock all', async () => {
    try {
      const { lockAll } = await request<LockAllReply>('lockAll');
      const lost = (lockAll.failedWrites ?? []).map(entry => lostChangesWarning(entry.displayName, entry.failedWrites)).filter(text => text !== undefined);
      const ended = lockAll.ended ?? [];
      if (lockAll.stillUnlocked.length || lost.length || ended.length) {
        for (const entry of lockAll.stillUnlocked) content.prepend(alert({ code: entry.code, message: `Still unlocked: ${entry.displayName}. ${entry.message}` }));
        for (const entry of ended) content.prepend(alert({ code: entry.code, message: `No longer unlocked: ${entry.displayName}. ${entry.message}` }));
        for (const text of lost) content.prepend(el('p', text, 'status attention'));
      } else void management();
    } catch (error) { content.prepend(alert(error)); }
  }));
  const table = el('div', undefined, 'item-list');
  const filtered = () => {
    table.replaceChildren();
    for (const item of items.filter(item => `${item.displayName} ${item.launcher}`.toLowerCase().includes(search.input.value.toLowerCase()))) {
      const row = el('article', undefined, 'item');
      const info = el('div');
      const active = sessions.find(session => session.packageId === item.packageId);
      const state = active?.needsAttention ? 'Still unlocked · needs attention' : active?.autoLockAtUnix ? `Unlocked · locks at ${new Date(active.autoLockAtUnix * 1000).toLocaleTimeString()} unless it’s used` : active ? 'Unlocked' : 'No local session';
      info.append(el('h2', item.displayName), el('p', item.launcher, 'path'), el('p', `${item.kind === 'directory' ? 'Folder' : 'File'} · ${state}`, 'item-state'));
      const options = el('div', undefined, 'item-actions');
      if (active?.autoLockAtUnix) {
        const keep = button('Keep unlocked', async () => {
          try { await request('keepUnlocked', { sessionId: active.sessionId }); void management(); }
          catch (error) { content.prepend(alert(error)); }
        }, 'secondary');
        keep.setAttribute('aria-label', `Keep unlocked ${item.displayName}`);
        options.append(keep);
      }
      for (const [verb, label] of [['open', 'Open'], ['lock', 'Lock now'], ['change-password', 'Change password'], ['reminder', 'Password reminder'], ['restore', 'Remove protection']]) {
        const action = button(label, () => void dialog(verb, item.launcher).catch(error => content.prepend(alert(error))), verb === 'open' ? 'secondary' : 'quiet');
        // The visible label comes first, so voice control still finds the button by it.
        action.setAttribute('aria-label', `${label} ${item.displayName}`);
        if (verb === 'lock' && !active) action.disabled = true;
        options.append(action);
      }
      row.append(info, options);
      table.append(row);
    }
    if (!table.childElementCount) table.append(el('p', items.length ? 'No items match this search.' : 'Protected folders and files you open or create appear here.', 'empty'));
  };
  search.input.oninput = filtered;
  filtered();
  content.replaceChildren(toolbar, table);
  if (known.knownItems.truncated) content.append(el('p', 'Some items are outside this view.', 'muted'));
  if (active.sessions.truncated) content.append(el('p', 'More items are unlocked than this view can show, so an item shown without a session may still be unlocked.', 'muted'));
}

async function pending(content: HTMLElement) {
  const { pendingOperations } = await request<{ pendingOperations: { operations: Pending[]; unreadable?: Unreadable[]; truncated: boolean } }>('listPendingOperations');
  content.replaceChildren();
  for (const entry of pendingOperations.operations) {
    const row = el('article', undefined, 'item');
    const info = el('div');
    info.append(el('h2', entry.description), el('p', entry.parent, 'path'), el('small', entry.operationId));
    if (entry.lastError) info.append(el('p', `Last error: ${entry.lastError}`, 'item-state'));
    const review = button('Review', () => recoveryForm(entry));
    review.setAttribute('aria-label', `Review ${entry.description}`);
    row.append(info, review);
    content.append(row);
  }
  for (const record of pendingOperations.unreadable ?? []) {
    const warning = alert({ code: record.code, message: `Unreadable journal record: ${record.path}`, userAction: record.message });
    warning.append(el('p', 'Keep the record and all data copies. See the recovery runbook for manual recovery.'));
    content.append(warning);
  }
  if (!content.childElementCount) content.append(el('p', 'There are no interrupted operations.', 'empty'));
  if (pendingOperations.truncated) content.append(el('p', 'Resolve some operations and refresh to see the rest.', 'muted'));
}

async function settings(content: HTMLElement) {
  const { settings } = await request<{ settings: Settings }>('getSettings');
  const touch = await touchIdState();
  const timeout = field('Idle timeout in seconds (0 turns the automatic lock off)', 'number');
  timeout.input.min = '0'; timeout.input.max = '86400'; timeout.input.required = true;
  timeout.input.value = String(settings.idleTimeoutSecs);
  timeout.input.oninput = () => {
    const secs = timeout.input.valueAsNumber;
    timeout.input.setCustomValidity(secs > 0 && secs < 60 ? 'Use 0 to turn the automatic lock off, or at least 60 seconds.' : '');
  };
  const sessionLock = checked('Lock when I lock my computer');
  sessionLock.input.checked = settings.lockOnSessionLock;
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
  preferences.append(timeout.row, el('p', settings.idleDefinition, 'muted'), sessionLock.row);
  if (!settings.sessionEventsSupported) preferences.append(el('p', 'Detecting when you lock your computer isn’t available in this build.', 'muted'));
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
    try {
      const update: Record<string, unknown> = { idleTimeoutSecs: timeout.input.valueAsNumber, lockOnSessionLock: sessionLock.input.checked, keepOriginal: keepOriginal.input.checked, syncFolders: syncSelect.value };
      if (touchId) update.touchIdUnlock = touchId.input.checked;
      await request('updateSettings', update);
      feedback.replaceChildren(el('p', 'Settings saved.', 'status'));
    } catch (error) { feedback.replaceChildren(alert(error)); }
    finally { save.disabled = false; }
  };
  const dependencies = el('section', undefined, 'dependencies');
  dependencies.append(el('h2', 'Dependencies'), el('p', 'Checking worker and mount support…', 'muted'));
  content.replaceChildren(preferences, dependencies);
  try {
    const info = await invoke<Diagnostics>('diagnostics');
    const rows = el('dl');
    for (const [key, value] of [['Worker', info.engine ?? 'Unavailable'], ['Java', info.java ?? 'Unavailable'], ['Mount provider', info.mountProviders.join(', ') || 'No supported provider detected'], ['Log folder', info.logFolder]]) rows.append(el('dt', key), el('dd', value));
    const fuse = await invoke<MacFuse>('macfuse_status').catch(() => undefined);
    if (fuse) {
      const state = !fuse.installed ? 'Not installed' : !fuse.current ? `${fuse.version ?? 'Old version'}, too old (5 or later is needed)`
        : fuse.fskit && fuse.enabled === false ? `${fuse.version}, turned off in System Settings` : `${fuse.version}, ready`;
      rows.append(el('dt', 'macFUSE'), el('dd', state));
    }
    dependencies.replaceChildren(el('h2', 'Dependencies'), rows);
    if (fuse && !(fuse.installed && fuse.current && !(fuse.fskit && fuse.enabled === false))) {
      dependencies.append(el('p', 'Unlocking needs macFUSE. Lockwell offers to set it up the next time you unlock an item.', 'muted'));
    }
    if (info.issue) dependencies.append(alert(info.issue));
  } catch (error) { dependencies.replaceChildren(el('h2', 'Dependencies'), alert(error)); }
}

document.addEventListener('keydown', event => {
  if (event.key !== 'Escape' || closeWhileBusy) return;
  // Escape on a recovery form goes back to the list, like its Back button.
  if (app.querySelector('.recovery-form')) { event.preventDefault(); void management('recovery'); return; }
  if (!app.querySelector('.shell')) close();
});

async function boot() {
  const route = await invoke<Boot>('boot');
  if (route.action === 'manage') return management();
  if (route.action === 'recovery') return management('recovery');
  if (route.action === 'invalid') return errorPage('Invalid Lockwell request', '', { code: 'INVALID_SELECTION', message: 'Select a folder, a file, or a .lwfolder or .lwfile document.' });
  if (!('path' in route)) return;
  if (route.action === 'open') return open(route.path, !route.fromUrl);
  if (route.action === 'protect') return protect(route.path);
  if (route.action === 'protectFile') return protect(route.path, 'file');
  if (route.action === 'lock') return lock(route.path);
  if (route.action === 'autoLock') return autoLock(route.path);
  if (route.action === 'lockWarning') return lockWarning(route.path);
  if (route.action === 'reminder') return reminderDialog(route.path);
  maintenance(route.path, route.action === 'restore');
}

void boot().catch(error => errorPage('Lockwell couldn’t start', '', error));
