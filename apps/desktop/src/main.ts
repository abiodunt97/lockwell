import { Channel, invoke } from '@tauri-apps/api/core';
import { advance, bytes, canCancel, counted, FIRST_WARNINGS, itemKind, KEEP_ORIGINAL_DISCLAIMER, kindText, launcherKind, originalChoice, recoveryPlan, warningsCut, type Kind, type OperationEvent, type ProgressState, type RecoveryDecision } from './model';
import './style.css';

type Route = { action: 'manage' | 'invalid' } | { action: 'open' | 'lock' | 'protect' | 'protectFile' | 'changePassword' | 'restore'; path: string };
type Problem = { code: string; message: string; userAction?: string };
type Item = { displayName: string; launcher: string; kind: string; packageId: string; unlockedSession?: string; claim?: { state: string; description?: string }; pendingOperation?: object };
type Session = { sessionId: string; displayName: string; launcher: string; packageId: string; kind?: string; mountPoint?: string; primaryFile?: string; notice?: string; needsAttention?: string };
type Opened = { needsPassword?: { item: Item }; unlocked?: { session: Session }; alreadyUnlocked?: { session: Session } };
type Pending = { operationId: string; kind: string; phase: string; parent: string; description: string; needsPassword: boolean; lastError?: string };
type Unreadable = { path: string; message: string; code: string };
type Preflight = { name: string; source: string; kind: string; files: number; bytes: number; availableBytes: number; requiredBytes: number; warnings: string[]; warningsTotal: number };
type Settings = { idleTimeoutSecs: number; lockOnSessionLock: boolean; idleDefinition: string; sessionEventsSupported: boolean; keepOriginal: boolean };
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
function request<T>(name: string, args: object = {}, onEvent?: (event: OperationEvent) => void): Promise<T> {
  const events = new Channel<OperationEvent>();
  events.onmessage = event => onEvent?.(event);
  const body = encoder.encode(JSON.stringify({ [name]: args }));
  try {
    return invoke<T>('controller', body, { headers: { 'Lockwell-Events': events.toJSON() } });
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
function sendSecrets<T>(name: string, args: Record<string, unknown>, entries: Record<string, HTMLInputElement>, onEvent?: (event: OperationEvent) => void): Promise<T> {
  try {
    for (const [key, input] of Object.entries(entries)) args[key] = input.value;
    return request<T>(name, args, onEvent);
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

async function open(path: string) {
  let text = kindText(launcherKind(path));
  show(heading(text.checking, path), el('p', 'Checking storage and mount support…', 'muted'));
  try {
    const reply = await request<Opened>('openProtectedItem', { path });
    if (!reply.needsPassword) { opened(reply, launcherKind(path)); return; }
    const item = reply.needsPassword.item;
    const kind = itemKind(item.kind);
    text = kindText(kind);
    const password = passwordField('Password');
    // The desktop process waits longer after each wrong password for this launcher.
    const note = el('p', 'Wrong passwords make the next try wait longer. This delay doesn’t stop someone with a copy of the encrypted files from guessing offline.', 'muted');
    note.id = 'password-note';
    password.input.setAttribute('aria-describedby', note.id);
    form(`Unlock ${item.displayName}`, item.launcher, 'Unlock', [password.row, note], async () => {
      const reply = await sendSecrets<Opened>('openProtectedItem', { path }, { password: password.input });
      if (reply.needsPassword) throw { code: 'INTERNAL', message: 'The password didn’t reach the controller. Enter it again.' };
      opened(reply, kind);
    }, password.input, 'Checking the password…');
  } catch (error) { errorPage(text.unlockFailed, path, error, () => void open(path)); }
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
    form(`Lock ${preflight.name}`, preflight.source, text.lock, [details, password.row, confirmation.row, policy.group, policyNote, acknowledgement.row], async () => {
      if (password.input.value !== confirmation.input.value) {
        password.input.value = confirmation.input.value = '';
        throw { code: 'INVALID_SELECTION', message: 'The passwords don’t match.' };
      }
      try {
        const { protected: outcome } = await sendSecrets<{ protected: { launcher: string; original: { retained?: { path: string } } } }>(commands.protect, {
          path, keepOriginal: !policy.delete.checked, acknowledgedQuiescence: acknowledgement.input.checked,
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
      await request('lock', { sessionId: item.unlockedSession });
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

function maintenance(path: string, restore: boolean) {
  const text = kindText(launcherKind(path));
  const title = restore ? 'Remove protection' : 'Change password';
  const old = passwordField(restore ? 'Vault password' : 'Current password');
  const replacement = passwordField('New password');
  const confirm = passwordField('Confirm new password');
  const destination = field(text.restoredName);
  const acknowledgement = checked(text.plaintext, true);
  const choice = cleanupChoice('Encrypted package', 'Keep the encrypted package', 'Delete the package after verifying the restore');
  const fields = restore ? [old.row, destination.row, acknowledgement.row, choice.group] : [old.row, replacement.row, confirm.row, el('p', 'Backups and snapshots may still accept the original password.', 'muted')];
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
        await sendSecrets('changePassword', { path }, { old: old.input, new: replacement.input, confirmation: confirm.input }, events);
        done('Password changed', 'Backups and snapshots may still accept the original password.', path);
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
    request<{ sessions: { sessions: Session[] } }>('listSessions'),
  ]);
  const items = known.knownItems.items;
  const sessions = active.sessions.sessions;
  const toolbar = el('div', undefined, 'toolbar');
  const search = field('Search items', 'search');
  search.input.placeholder = 'Name or path';
  toolbar.append(search.row, button('Refresh', () => void management()));
  if (sessions.length) toolbar.append(button('Lock all', async () => {
    try {
      const { lockAll } = await request<{ lockAll: { stillUnlocked: Array<{ displayName: string; code: string; message: string }> } }>('lockAll');
      if (lockAll.stillUnlocked.length) for (const entry of lockAll.stillUnlocked) content.prepend(alert({ code: entry.code, message: `Still unlocked: ${entry.displayName}. ${entry.message}` }));
      else void management();
    } catch (error) { content.prepend(alert(error)); }
  }));
  const table = el('div', undefined, 'item-list');
  const filtered = () => {
    table.replaceChildren();
    for (const item of items.filter(item => `${item.displayName} ${item.launcher}`.toLowerCase().includes(search.input.value.toLowerCase()))) {
      const row = el('article', undefined, 'item');
      const info = el('div');
      const active = sessions.find(session => session.packageId === item.packageId);
      info.append(el('h2', item.displayName), el('p', item.launcher, 'path'), el('p', `${item.kind === 'directory' ? 'Folder' : 'File'} · ${active?.needsAttention ? 'Still unlocked · needs attention' : active ? 'Unlocked' : 'No local session'}`, 'item-state'));
      const options = el('div', undefined, 'item-actions');
      for (const [verb, label] of [['open', 'Open'], ['lock', 'Lock now'], ['change-password', 'Change password'], ['restore', 'Remove protection']]) {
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
  const timeout = field('Idle timeout (seconds)', 'number');
  timeout.input.min = '60'; timeout.input.max = '86400'; timeout.input.required = true;
  timeout.input.value = String(settings.idleTimeoutSecs);
  const sessionLock = checked('Lock when I lock my Windows session');
  sessionLock.input.checked = settings.lockOnSessionLock;
  sessionLock.input.disabled = !settings.sessionEventsSupported;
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
  if (!settings.sessionEventsSupported) preferences.append(el('p', 'Windows session lock detection is unavailable in this build.', 'muted'));
  preferences.append(keepOriginal.row, disclaimer, save, feedback);
  preferences.onsubmit = async event => {
    event.preventDefault();
    save.disabled = true;
    try {
      await request('updateSettings', { idleTimeoutSecs: timeout.input.valueAsNumber, lockOnSessionLock: sessionLock.input.checked, keepOriginal: keepOriginal.input.checked });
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
    dependencies.replaceChildren(el('h2', 'Dependencies'), rows);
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
  const route = await invoke<Route | { action: 'recovery' }>('boot');
  if (route.action === 'manage') return management();
  if (route.action === 'recovery') return management('recovery');
  if (route.action === 'invalid') return errorPage('Invalid Lockwell request', '', { code: 'INVALID_SELECTION', message: 'Select a folder, a file, or a .lwfolder or .lwfile document.' });
  if (!('path' in route)) return;
  if (route.action === 'open') return open(route.path);
  if (route.action === 'protect') return protect(route.path);
  if (route.action === 'protectFile') return protect(route.path, 'file');
  if (route.action === 'lock') return lock(route.path);
  maintenance(route.path, route.action === 'restore');
}

void boot().catch(error => errorPage('Lockwell couldn’t start', '', error));
