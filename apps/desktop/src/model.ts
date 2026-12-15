export type Progress = {
  phase: string;
  filesDone: number;
  filesTotal: number;
  bytesDone: number;
  bytesTotal: number;
};

export type OperationEvent =
  | { operationStarted: { operationId: string; kind: string } }
  | { progress: { operationId: string; progress: Progress } };

export type ProgressState = { id?: string; committed: boolean; progress?: Progress };

export function advance(state: ProgressState, event: OperationEvent): ProgressState {
  if ('operationStarted' in event) return { ...state, id: event.operationStarted.operationId };
  const { operationId, progress } = event.progress;
  if (state.id !== operationId) return state;
  const committed = state.committed || ['finalising', 'cleaningUp'].includes(progress.phase);
  return { id: operationId, committed, progress };
}

export function canCancel(state: ProgressState, protect: boolean): boolean {
  return protect && Boolean(state.id) && !state.committed;
}

export function bytes(size: number): string {
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];
  let unit = 0;
  while (size >= 1024 && unit < units.length - 1) { size /= 1024; unit++; }
  return `${new Intl.NumberFormat(undefined, { maximumFractionDigits: unit ? 1 : 0 }).format(size)} ${units[unit]}`;
}

/** "1 warning", "3 warnings". */
export function counted(count: number, noun: string): string {
  return `${count.toLocaleString()} ${noun}${count === 1 ? '' : 's'}`;
}

/** How many preflight warnings show at once before the rest are folded away. */
export const FIRST_WARNINGS = 3;

/** Shown when the controller cut the warning list. */
export function warningsCut(shown: number, total: number): string | undefined {
  return total > shown ? `Showing ${shown.toLocaleString()} of ${total.toLocaleString()} warnings.` : undefined;
}

export type RecoveryDecision = 'automatic' | 'rollForward';
/** `needsPassword`: this choice needs the password even where the other one doesn't ask for it. */
export type RecoveryOption = { decision: RecoveryDecision; label: string; needsPassword?: boolean };
export type RecoveryPlan = {
  /** What stopped where, and what recovery does (recovery runbook sections 4 to 6). */
  text: string;
  /** A copy of the data that may be the only readable one. */
  warning?: string;
  passwordLabel: string;
  twoPasswords: boolean;
  options: RecoveryOption[];
};

const recover: RecoveryOption = { decision: 'automatic', label: 'Recover' };
const keepPackage: RecoveryOption = { decision: 'automatic', label: 'Keep the encrypted copy' };
const continueDeletion: RecoveryOption = { decision: 'rollForward', label: 'Continue the deletion' };

function plan(text: string, more: Partial<RecoveryPlan> = {}): RecoveryPlan {
  return { text, passwordLabel: 'Password', twoPasswords: false, options: [recover], ...more };
}

export function recoveryPlan(kind: string, phase: string): RecoveryPlan {
  if (kind === 'protect') {
    if (['validated', 'claimed', 'staged', 'copying'].includes(phase)) {
      return plan('The conversion stopped before the original was renamed. The original is the good copy. Recovery removes the unfinished encrypted copy and leaves the original alone.');
    }
    return plan('The original folder or file may have been renamed to “<name>.lockwell-retired-<operation ID>”. It isn’t encrypted. Recovery checks the encrypted copy with the password before it deletes anything.', {
      warning: 'Don’t delete a retired folder or file yourself until the protected item opens and shows everything. Until then it may be your only readable copy.',
    });
  }
  if (kind === 'changePassword') {
    if (['committing', 'committed'].includes(phase)) {
      return plan('The change may have reached the live key file. Enter the original and the replacement password. Lockwell checks which one opens the item before it finishes.', {
        passwordLabel: 'Original password', twoPasswords: true,
      });
    }
    if (['staging', 'staged'].includes(phase)) {
      return plan('The live key file still uses the current password. Enter it to finish recovery.', { passwordLabel: 'Current password' });
    }
    if (['validated', 'claimed'].includes(phase)) {
      return plan('The password change stopped before anything changed. Recovery releases the item.');
    }
  }
  if (kind === 'removeProtection') {
    if (['validated', 'claimed', 'staging', 'publishing'].includes(phase)) {
      return plan('The restore stopped before the restored folder or file was published. A “<name>.lockwell-restoring-<operation ID>” folder may hold unencrypted files that are incomplete. If the protected item still opens, recovery reads the whole vault with the password, then removes that folder. If the restored item was already published, recovery finishes the restore instead.', {
        warning: 'If the protected item is gone or doesn’t open, don’t recover. The restoring folder may be your only readable copy. Copy it somewhere safe first.',
      });
    }
    if (['published', 'complete'].includes(phase)) {
      return plan('The restored item was published. Recovery finishes the restore and keeps the encrypted copy.');
    }
    if (phase === 'quarantining') {
      return plan('The restored item was published and its encrypted copy was about to be deleted. Keep the encrypted copy to finish the restore without deleting it. Continue the deletion only after checking that nothing is missing from the restored item.', {
        options: [keepPackage, continueDeletion],
      });
    }
    if (['deleting', 'deleted'].includes(phase)) {
      return plan('The encrypted copy was being deleted. Keep the encrypted copy puts it back when nothing of it was deleted yet. Continue the deletion first checks that the restored item still matches the copy checked during the restore. If the restored item changed since and part of the encrypted copy is gone, recovery deletes nothing more and says where the rest is.', {
        warning: 'If the restored item is missing or incomplete, don’t continue the deletion. What’s left of the encrypted copy is in the “.deleting-<operation ID>” folder in .lockwell-data. Keep it until you’ve checked your files.',
        options: [{ ...keepPackage, needsPassword: true }, continueDeletion],
      });
    }
  }
  return plan('Lockwell checks the journal and the copies on disk before it resumes or rolls back.');
}

/** What a protected item is, as the dialogs name it. */
export type Kind = 'folder' | 'file';

/** A launcher's kind from its extension: `.lwfile` is a protected file. */
export function launcherKind(path: string): Kind {
  return /\.lwfile$/i.test(path) ? 'file' : 'folder';
}

/** The kind the controller reports (`directory` or `file`). */
export function itemKind(kind: string): Kind {
  return kind === 'file' ? 'file' : 'folder';
}

/** Every dialog text that names the item, for a folder or a file. */
export function kindText(kind: Kind) {
  const noun = kind;
  const title = kind === 'file' ? 'File' : 'Folder';
  return {
    checking: `Checking protected ${noun}`,
    unlockFailed: `Couldn’t unlock ${noun}`,
    unlocked: `${title} unlocked`,
    show: kind === 'file' ? 'Open file' : 'Show folder',
    preparing: `Preparing ${noun} protection`,
    scanning: kind === 'file' ? 'Checking the file…' : 'Scanning the folder…',
    prepareFailed: `Couldn’t prepare ${noun}`,
    acknowledgement: `I’ve closed apps that are using this ${noun}, and I understand backups may still hold unencrypted copies.`,
    original: `Original ${noun}`,
    notProtected: `The ${noun} isn’t protected while the original still exists.`,
    keptAt: (path: string) => `The ${noun} isn’t protected while the original still exists at ${path}`,
    clearFailed: `Couldn’t clear the claim on this ${noun}`,
    claimCleared: (name: string) => `The claim is cleared. ${name} is locked, and you can unlock it again.`,
    lock: `Lock ${noun}`,
    locking: `Locking ${noun}`,
    locked: `${title} locked`,
    attention: `${title} needs attention`,
    unlockHint: `Open the Lockwell document to unlock this ${noun}.`,
    alreadyLocked: `${title} already locked`,
    nothingToLock: `This ${noun} isn’t unlocked on this computer, so there was nothing to lock.`,
    lockFailed: `Couldn’t lock ${noun}`,
    pendingFirst: `An interrupted operation on this ${noun} needs recovery first.`,
    usedElsewhere: `This ${noun} is in use on another device, or by another Lockwell task, so it can’t be locked from here.`,
    restoredName: `Restored ${noun} name (optional)`,
    plaintext: `I understand the restored ${noun} won’t be encrypted.`,
    restore: `Restore ${noun}`,
    restored: `${title} restored`,
    packageRemoved: `The encrypted copy was deleted after the restored ${noun} was checked.`,
    restoreFailed: `Couldn’t restore ${noun}`,
  };
}

/**
 * The controller's reply to `lock`. `failedWrites` is left out when it's 0. `claimTakenOver`:
 * another device had cleared or taken over the item's claim before this lock.
 */
export type LockedReply = { locked: { sessionId: string; failedWrites?: number; claimTakenOver?: boolean } };

/**
 * A `lockAll` result. `failedWrites` is left out when no locked item lost changes, and
 * `ended` when no session ended without a clean lock.
 */
export type LockAllReply = {
  lockAll: {
    locked: string[];
    stillUnlocked: Array<{ displayName: string; code: string; message: string }>;
    failedWrites?: Array<{ sessionId: string; displayName: string; failedWrites: number }>;
    ended?: Array<{ sessionId: string; displayName: string; code: string; message: string }>;
    claimTakenOver?: Array<{ sessionId: string; displayName: string }>;
  };
};

/** What a lock nobody asked for has to tell the user about 1 item. */
export type LockNotice = { packageId: string; launcher: string; displayName: string; message: string; atUnix: number };

/** The controller's reply to `listLockNotices`. */
export type LockNoticesReply = { lockNotices: { notices: LockNotice[]; truncated?: boolean } };

/** The notice for the item with `launcher`, exactly as the controller started this window with it. */
export function noticeFor(notices: LockNotice[], launcher: string): LockNotice | undefined {
  return notices.find(notice => notice.launcher === launcher);
}

/**
 * The `dismissLockNotice` request for a notice the user saw. Its time names it: a later lock
 * of the item adds to the notice and gives it a later time, so the controller keeps that one.
 */
export function dismissal(notice: LockNotice): { packageId: string; atUnix: number } {
  return { packageId: notice.packageId, atUnix: notice.atUnix };
}

/**
 * Whether a dialog that's asked for again may run afresh. Only a page that can go out of
 * date (`stale`: "already locked", a lock notice, the countdown before an automatic lock, an
 * error) does, never one that reports what an action did: that may be the only copy of a
 * warning, such as changes that didn't reach storage. And only when it's idle, with no field
 * the user may be typing in (`fields`), no operation running (`busy`) and nothing it's
 * waiting for (`pending` requests and message boxes).
 */
export function mayRunAgain(page: { stale: boolean; busy: boolean; pending: number; fields: number }): boolean {
  return page.stale && !page.busy && page.pending === 0 && page.fields === 0;
}

/**
 * The advice shown under every new password field. It's advice, not a rule: a password's
 * strength is the user's choice.
 */
export const NEW_PASSWORD_RULE = 'A few unrelated words make a strong one.';

/**
 * What's wrong with a new password and its confirmation, checked in the page before anything
 * is sent, so a mistake never costs the form. The controller checks the same rules again.
 */
export function newPasswordProblem(password: string, confirmation: string): string | undefined {
  if (!password) return 'Enter a password.';
  if (password !== confirmation) return 'The passwords don’t match. Type them again.';
  return undefined;
}

/**
 * The codes that say the item's files may be somewhere else now, or in a state only recovery
 * sorts out. Trying the same thing again can't work, and would replace the message that says
 * where the files are.
 */
export function needsRecovery(code: string): boolean {
  return ['RECOVERY_REQUIRED', 'PLAINTEXT_CLEANUP_INCOMPLETE', 'WRITE_OUTCOME_UNKNOWN'].includes(code);
}

/** The operation `item.pendingOperation` and `claimInspected.interruptedOperation` name. */
export type Marker = { operationId: string; kind: string; phase: string; elsewhere?: boolean };

/** A claim's record. It's sent back as it came, so every field stays, known here or not. */
export type ClaimRecord = { createdAtUnix: number; purpose?: string; deviceLabel?: string };
export type ObservedClaim = { free: object } | { held: { record: ClaimRecord } } | { incomplete: object } | { unreadable: { reason: string } };

/**
 * What `inspectClaim` answers for an item, and `inspectConversionClaim` for the claim that lets
 * only 1 lock run at a time in a folder (`folder`, `movedProtect`).
 */
export type InspectedClaim = {
  claim: ObservedClaim;
  displayName?: string;
  lastSeenUnix?: number;
  damagedMarker?: string;
  thisDevice?: boolean;
  interruptedOperation?: Marker;
  leftovers?: string[];
  folder?: string;
  movedProtect?: { operationId: string; recordedFolder: string };
};

/** Nothing holds the item any more, so there's nothing to ask and nothing to clear. */
export function nothingToClear(view: InspectedClaim): boolean {
  return 'free' in view.claim && !view.damagedMarker && !view.interruptedOperation;
}

/**
 * What holds the item is surely left over: from this computer, where the item isn't unlocked,
 * or from an operation no computer can finish from here. Waiting or trying again never helps.
 */
export function leftBehind(view: InspectedClaim): boolean {
  return Boolean(view.thisDevice || view.damagedMarker || view.interruptedOperation || view.movedProtect);
}

/** "just now", "5 minutes ago", "3 days ago". Undefined for a time to come. */
export function ago(unix: number, now: number): string | undefined {
  const seconds = now - unix;
  if (seconds < 0) return undefined;
  if (seconds < 60) return 'just now';
  if (seconds < 3600) return `${counted(Math.floor(seconds / 60), 'minute')} ago`;
  if (seconds < 86_400) return `${counted(Math.floor(seconds / 3600), 'hour')} ago`;
  return `${counted(Math.floor(seconds / 86_400), 'day')} ago`;
}

function when(unix: number, now: number): string {
  const date = new Date(unix * 1000);
  // A record can hold any number. A date that doesn't exist shows as unknown.
  if (Number.isNaN(date.getTime())) return 'Unknown';
  const year = date.getFullYear() === new Date(now * 1000).getFullYear() ? undefined : 'numeric';
  const text = date.toLocaleString(undefined, { year, month: 'short', day: 'numeric', hour: 'numeric', minute: '2-digit' });
  const since = ago(unix, now);
  return since ? `${text} (${since})` : text;
}

/**
 * What holds an item or a folder, as the first line of an error, and what to do about it. The
 * controller's own message names the claim's record, which only means something to a developer.
 */
export function heldBy(view: InspectedClaim, kind: Kind, folder = false): { message: string; userAction: string } {
  const name = view.displayName ?? `This ${kind}`;
  const record = 'held' in view.claim ? view.claim.held.record : undefined;
  const device = record?.deviceLabel ?? 'another device';
  if (folder) {
    return {
      message: record?.deviceLabel ? `${record.deviceLabel} is locking another item in this folder.` : 'Another lock holds this folder.',
      userAction: 'Let it finish, then try again. If it stopped for good, Review can clear what it left.',
    };
  }
  if (view.interruptedOperation) return { message: `An operation on ${name} was cut off on another computer.`, userAction: 'Review shows what to do about it.' };
  if (view.damagedMarker) return { message: `A record of an operation on ${name} is damaged.`, userAction: 'Review shows what to do about it.' };
  if (view.thisDevice) return { message: `${name} was left ${record?.purpose === 'session' ? 'unlocked' : 'in use'} on this computer.`, userAction: 'Review can clear what’s left, so you can go on.' };
  if (record?.purpose === 'session') return { message: `${name} is unlocked on ${device}.`, userAction: 'Lock it there, then try again. If that device crashed or is gone, Review can clear what it left.' };
  return { message: `${name} is in use on ${device}.`, userAction: 'Let that device finish, then try again. If it crashed or is gone, Review can clear what it left.' };
}

/** The page that shows a claim and asks before it's cleared. */
export type ClaimReview = {
  title: string;
  /** What happened, and what to do about it. */
  text: string[];
  facts: Array<[string, string]>;
  /** What to know once it's cleared. `text` says it too, and it's shown again afterwards. */
  after?: string;
  /** What clearing costs when the user is wrong about it. */
  warning?: string;
  /** Shown above `leftovers`. */
  leftovers?: string;
  confirm: string;
};

const interrupted: Record<string, (name: string) => { what: string; after: string }> = {
  changePassword: name => ({
    what: `A password change of ${name} didn’t finish.`,
    after: 'Either the old or the new password may open the item afterwards. If 1 of them doesn’t, try the other.',
  }),
  removeProtection: name => ({
    what: `Removing the protection of ${name} didn’t finish.`,
    after: 'Clearing doesn’t change the encrypted copy. Unlock it afterwards and check that everything is there.',
  }),
  protect: name => ({
    what: `Locking ${name} didn’t finish.`,
    after: 'The encrypted copy may be incomplete. Keep every other copy of the files until it opens and shows everything.',
  }),
};

const LEFTOVERS = (name: string) => `Don’t delete these before ${name} opens and shows everything. They may hold files that aren’t encrypted, or the only whole copy.`;

/**
 * What's still left of `leftovers` after the clear. An encrypted copy that a remove protection
 * had set aside to delete it (`.deleting-<operation>`) is back at its place by then.
 */
export function leftAfterClear(leftovers: string[] = []): string[] {
  return leftovers.filter(path => !/[\\/]\.deleting-[^\\/]*$/.test(path));
}

/** Everything the page says about the claim of an item. `now` is in Unix seconds. */
export function claimReview(view: InspectedClaim, kind: Kind, now: number): ClaimReview {
  const name = view.displayName ?? (kind === 'file' ? 'this file' : 'this folder');
  const record = 'held' in view.claim ? view.claim.held.record : undefined;
  const session = record?.purpose === 'session';
  const device = record?.deviceLabel;
  const facts: Array<[string, string]> = [];
  if (record && view.thisDevice) facts.push([session ? 'Unlocked' : 'In use since', when(record.createdAtUnix, now)]);
  else if (record) {
    facts.push([session ? 'Unlocked on' : 'In use on', device ?? 'A device without a name']);
    facts.push(['Since', when(record.createdAtUnix, now)]);
    facts.push(['Last seen', view.lastSeenUnix === undefined ? 'Not since then' : when(view.lastSeenUnix, now)]);
  }
  const leftovers = view.leftovers?.length ? LEFTOVERS(name) : undefined;

  if (view.interruptedOperation) {
    const { what, after } = interrupted[view.interruptedOperation.kind]?.(name)
      ?? { what: `An operation on ${name} didn’t finish.`, after: 'Keep every other copy of the files until the item opens and shows everything.' };
    return {
      title: 'Cut off on another computer',
      text: [
        `${what} It ran on another computer, or this item comes from a backup made in the middle of it.`,
        'If that computer still works, finish it there: open Lockwell on it and go to Recovery.',
        `If it’s gone, clear the operation here. ${after}`,
      ],
      facts,
      after,
      leftovers,
      confirm: `That computer can’t finish it any more, and no device has ${name} open.`,
    };
  }
  if (view.thisDevice) {
    return {
      title: session ? 'Left unlocked on this computer' : 'Left over on this computer',
      text: [
        session
          ? `Your files are safe. Lockwell stopped before it could lock ${name}, for example in a crash or a power cut.`
          : `Your files are safe. Lockwell stopped while it was working on ${name}, for example in a crash or a power cut.`,
        'The claim it left keeps the item closed. Clear it to go on. Changes that weren’t saved yet may be missing.',
      ],
      facts,
      leftovers,
      confirm: `No other device has ${name} open, and no program on this computer still uses its files.`,
    };
  }
  const shared = 'If another device still has it open, 2 devices could then change the same files, and changes would be lost.';
  if (view.damagedMarker) {
    return {
      title: 'A damaged record is in the way',
      text: [
        `An operation on ${name} didn’t finish, and the record of it can’t be read. So no computer can finish it.`,
        'Clearing removes the damaged record, and any claim left with it. It doesn’t touch your files.',
        'If a password change was cut off, either the old or the new password may open the item.',
      ],
      facts,
      leftovers,
      warning: shared,
      confirm: `I’ve checked that no device has ${name} open or is changing it.`,
    };
  }
  return {
    title: session ? 'Unlocked on another device' : record ? 'In use on another device' : 'In use, or left over',
    text: [
      'Lockwell keeps a claim on an item while a device uses it, so 2 devices can’t change it at the same time.',
      record
        ? `If ${device ?? 'that device'} still has ${name} open, lock it there. Clear the claim only when that device crashed, was turned off or is gone.`
        : 'This claim’s record is missing or damaged, so Lockwell can’t tell which device made it. Clear it only when the device that did crashed, was turned off or is gone.',
    ],
    facts,
    warning: shared,
    confirm: `I’ve checked that no device has ${name} open.`,
  };
}

/** The same page for the claim that lets only 1 lock run at a time in a folder. */
export function folderClaimReview(view: InspectedClaim, now: number): ClaimReview {
  const record = 'held' in view.claim ? view.claim.held.record : undefined;
  const facts: Array<[string, string]> = record ? [['Started on', record.deviceLabel ?? 'A device without a name'], ['Since', when(record.createdAtUnix, now)]] : [];
  if (view.movedProtect) {
    return {
      title: 'This folder was moved',
      text: [
        `A lock that didn’t finish on this computer ran in ${view.movedProtect.recordedFolder}, which isn’t there any more. This looks like the same folder, renamed or moved.`,
        'Confirm it, and Lockwell looks for that lock here. Then finish it under Recovery.',
      ],
      facts,
      confirm: 'This is the same folder, and no device is locking anything in it right now.',
    };
  }
  return {
    title: 'Another lock holds this folder',
    text: [
      'Lockwell locks 1 item at a time in a folder, and keeps a claim on the folder meanwhile.',
      record
        ? 'If that lock is still running, let it finish. If it stopped, finish it on the computer that started it: open Lockwell there and go to Recovery.'
        : 'This claim’s record is missing or damaged. A lock that stopped while it was starting can leave it like that.',
      'Clear the claim only when no computer shows that lock under Recovery.',
    ],
    facts,
    warning: 'A lock that still runs on another device would stop and need recovery there.',
    confirm: 'No device is locking anything in this folder, and no computer shows an unfinished lock for it.',
  };
}

/** How long a claim has to be left alone before the controller clears it, in seconds. */
export const CLAIM_WAIT_SECS = 180;

/**
 * How many seconds ago the claim was last written, when that's why the controller didn't clear
 * it yet. Its message is the only place that says so.
 */
export function recentClaim(issue: { code: string; message: string }): number | undefined {
  const age = issue.code === 'ITEM_BUSY' ? /\bwritten (\d+) seconds? ago\b/.exec(issue.message)?.[1] : undefined;
  return age === undefined ? undefined : Number(age);
}

/** How long to wait before the next try, with 2 seconds to spare for clocks that differ a bit. */
export function claimWait(age: number): number {
  return Math.max(0, CLAIM_WAIT_SECS - age) + 2;
}

/**
 * Whether a device wrote the claim while the page waited `waited` seconds, so one is using the
 * item right now. Devices write it about every 30 seconds. A time that's only a bit younger
 * than expected comes from a clock that's ahead, and the page waits once more.
 */
export function claimInUse(age: number, waited: number): boolean {
  return age < 40 && age + 5 < waited;
}

/** "2:05" for 125 seconds. */
export function countdown(seconds: number): string {
  return `${Math.floor(seconds / 60)}:${String(seconds % 60).padStart(2, '0')}`;
}

/** After a lock that kept the original, or part of it, because files changed meanwhile. */
export function changedOriginal(kind: Kind) {
  return {
    title: 'Files changed during the lock',
    headline: `The newest changes may only be in the ${kind} Lockwell kept.`,
    advice: `That ${kind} isn’t encrypted, and it may hold the only copy of those changes. Unlock the item, compare the 2, and copy what’s newer into the item.`,
  };
}

/** What a restore that left damaged files out says first. */
export function damagedLeftOut(total: number): string {
  return total === 1 ? '1 damaged file or folder was left out.' : `${total.toLocaleString()} damaged files and folders were left out.`;
}

/** What the item list says about an item that isn't unlocked on this computer. */
export type ItemFacts = { claim?: { state: string; purpose?: string; thisDevice?: boolean }; pendingOperation?: { elsewhere?: boolean } };

/**
 * Which light an item's state shows in the list: locked, unlocked here, in use elsewhere (on
 * another device or by another Lockwell task), needing attention, or not checked yet.
 */
export type Tone = 'locked' | 'unlocked' | 'elsewhere' | 'attention' | 'checking';
/** `review`: the page that shows what holds the item, and can clear it, has something to say. */
export type ItemState = { text: string; attention: boolean; tone: Tone; review?: boolean };

export function itemState(facts: ItemFacts): ItemState {
  if (facts.pendingOperation?.elsewhere) return { text: 'Cut off on another computer', attention: true, tone: 'attention', review: true };
  if (facts.pendingOperation) return { text: 'Needs recovery', attention: true, tone: 'attention' };
  const claim = facts.claim;
  if (claim && claim.state !== 'free') {
    if (claim.thisDevice) return { text: claim.purpose === 'session' ? 'Left unlocked on this computer' : 'Left over on this computer', attention: true, tone: 'attention', review: true };
    if (claim.state === 'held' && claim.purpose === 'session') return { text: 'Unlocked on another device', attention: false, tone: 'elsewhere', review: true };
    if (claim.state === 'held') return { text: 'In use by another Lockwell task', attention: false, tone: 'elsewhere', review: true };
    return { text: 'In use, or left over from an interruption', attention: true, tone: 'attention', review: true };
  }
  return { text: 'Locked', attention: false, tone: 'locked' };
}

/**
 * The warning after a lock whose last changes to `files` files didn't reach storage, or
 * undefined when nothing was lost. It says how many files, never which: names from inside a
 * vault never reach the app.
 */
export function lostChangesWarning(displayName: string, files: number | undefined): string | undefined {
  if (!files) return undefined;
  return `${displayName} is locked, but the last changes to ${counted(files, 'file')} didn’t reach storage. Saving them failed, for example because the disk was full or the share went away, and the apps that saved them may not have said so. Open the item and check the files you changed last.`;
}

/**
 * The warning after a lock that found another device had taken the item over. Changes saved
 * here since then may conflict with that device's.
 */
export function takenOverWarning(displayName: string): string {
  return `${displayName} is locked, but another device had taken it over before. Changes saved here after that may conflict with the other device’s changes. Check the files you changed last.`;
}

/** Always shown under the keep-original setting (ADR-010). */
export const KEEP_ORIGINAL_DISCLAIMER = "Lockwell won't delete the original. It stays unprotected next to the locked copy. Anyone who can open it can read your files until you delete it yourself.";

/** The lock dialog's pre-selected choice for the original. Without the setting nothing is
 *  selected, so the user must pick. */
export function originalChoice(keepOriginal: boolean | undefined): 'keep' | 'delete' | undefined {
  if (keepOriginal === undefined) return undefined;
  return keepOriginal ? 'keep' : 'delete';
}
