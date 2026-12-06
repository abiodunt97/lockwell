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
export type RecoveryOption = { decision: RecoveryDecision; label: string };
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
const keepPackage: RecoveryOption = { decision: 'automatic', label: 'Keep the encrypted package' };
const continueDeletion: RecoveryOption = { decision: 'rollForward', label: 'Continue the deletion' };

function plan(text: string, more: Partial<RecoveryPlan> = {}): RecoveryPlan {
  return { text, passwordLabel: 'Vault password', twoPasswords: false, options: [recover], ...more };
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
      return plan('The restored item was published. Recovery finishes the restore and keeps the encrypted package.');
    }
    if (phase === 'quarantining') {
      return plan('The restored item was published and the encrypted package was about to be deleted. Keep the encrypted package to finish the restore without deleting it. Continue the deletion only after checking that nothing is missing from the restored item. If the package was already moved for deletion, only Continue the deletion works.', {
        options: [keepPackage, continueDeletion],
      });
    }
    if (['deleting', 'deleted'].includes(phase)) {
      return plan('The encrypted package was being deleted. Before it deletes the rest, recovery checks that the restored item still matches the copy verified during the restore.', {
        warning: 'If the restored item is missing or incomplete, don’t continue. The “.deleting-<operation ID>” folder in .lockwell-data may be your only copy. Recover from it with Cryptomator, as the recovery runbook describes in section 3.',
        options: [continueDeletion],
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
    preparing: `Preparing ${noun} protection`,
    scanning: kind === 'file' ? 'Checking the file…' : 'Scanning the folder…',
    prepareFailed: `Couldn’t prepare ${noun}`,
    acknowledgement: `I’ve closed apps writing to this ${noun} and understand backups may still hold plaintext.`,
    original: `Original ${noun}`,
    notProtected: `The ${noun} isn’t protected while the original still exists.`,
    keptAt: (path: string) => `The ${noun} isn’t protected while the original still exists at ${path}`,
    lock: `Lock ${noun}`,
    locking: `Locking ${noun}`,
    locked: `${title} locked`,
    unlockHint: `Open the Lockwell document to unlock this ${noun}.`,
    alreadyLocked: `${title} already locked`,
    nothingToLock: `This ${noun} isn’t unlocked on this computer, so there was nothing to lock.`,
    lockFailed: `Couldn’t lock ${noun}`,
    pendingFirst: `An interrupted operation on this ${noun} needs recovery first.`,
    usedElsewhere: `Another Lockwell operation or device is using this ${noun}, so it can’t be locked from here.`,
    restoredName: `Restored ${noun} name (optional)`,
    plaintext: `I understand this creates a plaintext ${noun}.`,
    restore: `Restore ${noun}`,
    restored: `${title} restored`,
    packageRemoved: `Encrypted package removed after verifying the restored ${noun}.`,
    restoreFailed: `Couldn’t restore ${noun}`,
  };
}

/** The controller's reply to `lock`. `failedWrites` is left out when it's 0. */
export type LockedReply = { locked: { sessionId: string; failedWrites?: number } };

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
 * The warning after a lock whose last changes to `files` files didn't reach storage, or
 * undefined when nothing was lost. It says how many files, never which: names from inside a
 * vault never reach the app.
 */
export function lostChangesWarning(displayName: string, files: number | undefined): string | undefined {
  if (!files) return undefined;
  return `${displayName} is locked, but the last changes to ${counted(files, 'file')} didn’t reach storage. Saving them failed, for example because the disk was full or the share went away, and the apps that saved them may not have said so. Open the item and check the files you changed last.`;
}

/** Always shown under the keep-original setting (ADR-010). */
export const KEEP_ORIGINAL_DISCLAIMER = "Lockwell won't delete the original. It stays unprotected next to the locked copy. Anyone who can open it can read your files until you delete it yourself.";

/** The lock dialog's pre-selected choice for the original. Without the setting nothing is
 *  selected, so the user must pick. */
export function originalChoice(keepOriginal: boolean | undefined): 'keep' | 'delete' | undefined {
  if (keepOriginal === undefined) return undefined;
  return keepOriginal ? 'keep' : 'delete';
}
