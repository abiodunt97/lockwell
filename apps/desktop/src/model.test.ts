import { describe, expect, it } from 'vitest';
import { advance, ago, bytes, canCancel, changedOriginal, claimInUse, claimReview, claimWait, countdown, counted, damagedLeftOut, dismissal, folderClaimReview, heldBy, itemKind, itemState, KEEP_ORIGINAL_DISCLAIMER, kindText, launcherKind, leftAfterClear, leftBehind, lostChangesWarning, mayRunAgain, needsRecovery, nothingToClear, takenOverWarning, NEW_PASSWORD_RULE, newPasswordProblem, noticeFor, originalChoice, recentClaim, recoveryPlan, warningsCut, type ClaimReview, type InspectedClaim, type Progress } from './model';

const WRITING_RULES = /;|—|\b(could|does|do|is|are|can) not\b|\bplain(er|ly)?\b|honest|showy|crowds|reads well/i;

const progress = (phase: string): Progress => ({ phase, filesDone: 2, filesTotal: 3, bytesDone: 1000, bytesTotal: 3000 });

describe('operation progress', () => {
  it('stops offering cancellation once retirement starts', () => {
    const start = advance({ committed: false }, { operationStarted: { operationId: 'one', kind: 'protect' } });
    expect(canCancel(start, true)).toBe(true);
    expect(canCancel(start, false)).toBe(false);
    const update = (phase: string) => ({ progress: { operationId: 'one', progress: progress(phase) } });
    const commit = advance(start, update('finalising'));
    expect(canCancel(commit, true)).toBe(false);
    expect(canCancel(advance(commit, update('verifying')), true)).toBe(false);
    expect(advance(start, { progress: { operationId: 'another', progress: progress('cleaningUp') } })).toBe(start);
  });
});

describe('recovery guidance', () => {
  it('shows the inputs the journal phase needs', () => {
    expect(recoveryPlan('changePassword', 'committing').twoPasswords).toBe(true);
    expect(recoveryPlan('changePassword', 'staged').passwordLabel).toBe('Current password');
    expect(recoveryPlan('protect', 'published').options).toEqual([{ decision: 'automatic', label: 'Recover' }]);
    expect(recoveryPlan('protect', 'published').passwordLabel).toBe('Password');
    expect(bytes(1024)).toBe('1 KiB');
  });

  it('offers keeping the package next to continuing the deletion while quarantining', () => {
    const options = recoveryPlan('removeProtection', 'quarantining').options;
    expect(options).toEqual([
      { decision: 'automatic', label: 'Keep the encrypted copy' },
      { decision: 'rollForward', label: 'Continue the deletion' },
    ]);
    // Recovery puts a whole package back at `deleting` too, which needs the password.
    expect(recoveryPlan('removeProtection', 'deleting').options).toEqual([
      { decision: 'automatic', label: 'Keep the encrypted copy', needsPassword: true },
      { decision: 'rollForward', label: 'Continue the deletion' },
    ]);
    expect(recoveryPlan('removeProtection', 'published').options.map(option => option.decision)).toEqual(['automatic']);
  });

  it('warns when a copy may be the only readable one', () => {
    expect(recoveryPlan('removeProtection', 'staging').warning).toContain('only readable copy');
    expect(recoveryPlan('removeProtection', 'deleting').warning).toContain('Keep it until you’ve checked your files');
    expect(recoveryPlan('protect', 'retired').warning).toContain('only readable copy');
    expect(recoveryPlan('protect', 'copying').warning).toBeUndefined();
  });

  it('follows the writing rules', () => {
    const phases = ['validated', 'claimed', 'staging', 'staged', 'copying', 'retired', 'publishing', 'published', 'quarantining', 'deleting', 'committing', 'other'];
    for (const kind of ['protect', 'changePassword', 'removeProtection', 'other']) {
      for (const phase of phases) {
        const plan = recoveryPlan(kind, phase);
        for (const text of [plan.text, plan.warning ?? '']) {
          expect(text).not.toMatch(/;|—|\b(could|does|do|is|are|can) not\b|\bplain(er|ly)?\b|honest|showy|crowds|reads well/i);
        }
      }
    }
  });
});

describe('counts', () => {
  it('uses the singular for 1', () => {
    expect(counted(1, 'warning')).toBe('1 warning');
    expect(counted(0, 'warning')).toBe('0 warnings');
    expect(counted(3, 'file')).toBe('3 files');
  });

  it('says when the warning list was cut', () => {
    expect(warningsCut(50, 50)).toBeUndefined();
    expect(warningsCut(50, 120)).toBe('Showing 50 of 120 warnings.');
  });
});

describe('folders and files', () => {
  it('tells a protected file from a folder by its launcher or its kind', () => {
    expect(launcherKind('C:\\Fixtures\\Passport.pdf.lwfile')).toBe('file');
    expect(launcherKind('C:\\Fixtures\\PASSPORT.PDF.LWFILE')).toBe('file');
    expect(launcherKind('C:\\Fixtures\\Finance.lwfolder')).toBe('folder');
    expect(launcherKind('C:\\Fixtures\\Notes.lwfile.txt')).toBe('folder');
    expect(itemKind('file')).toBe('file');
    expect(itemKind('directory')).toBe('folder');
  });

  it('names the item in every text', () => {
    const file = kindText('file');
    expect(file.lock).toBe('Lock file');
    expect(file.locked).toBe('File locked');
    expect(file.acknowledgement).toBe('I’ve closed apps that are using this file, and I understand backups may still hold unencrypted copies.');
    expect(file.restoredName).toBe('Restored file name (optional)');
    expect(kindText('folder').lock).toBe('Lock folder');
    expect(kindText('folder').plaintext).toBe('I understand the restored folder won’t be encrypted.');
    expect(file.keptAt('D:/Kept/Passport.pdf')).toBe('The file isn’t protected while the original still exists at D:/Kept/Passport.pdf');
    for (const kind of ['file', 'folder'] as const) {
      for (const value of Object.values(kindText(kind))) {
        const text = typeof value === 'function' ? value('D:/Kept') : value;
        expect(text).not.toMatch(/;|—|\b(could|does|do|is|are|can) not\b|\bplain(er|ly)?\b|honest|showy|crowds|reads well/i);
        expect(text).not.toMatch(kind === 'file' ? /folder/i : /\bfile\b/i);
      }
    }
  });
});

describe('keeping the original', () => {
  it('pre-selects from the setting and leaves the choice open without it', () => {
    expect(originalChoice(false)).toBe('delete');
    expect(originalChoice(true)).toBe('keep');
    expect(originalChoice(undefined)).toBeUndefined();
  });

  it('says what keeping costs, in the writing rules', () => {
    // The wording the user picked, character for character (the CLI's settings prints the same).
    expect(KEEP_ORIGINAL_DISCLAIMER).toBe("Lockwell won't delete the original. It stays unprotected next to the locked copy. Anyone who can open it can read your files until you delete it yourself.");
    expect(KEEP_ORIGINAL_DISCLAIMER).not.toMatch(/;|—|\b(could|does|do|is|are|can) not\b|\bplain(er|ly)?\b|honest|showy|crowds|reads well/i);
  });
});

describe('lost changes after a lock', () => {
  it('warns only when files lost their last changes, and never names them', () => {
    expect(lostChangesWarning('Finance', undefined)).toBeUndefined();
    expect(lostChangesWarning('Finance', 0)).toBeUndefined();
    expect(lostChangesWarning('Finance', 1)).toContain('Finance is locked, but the last changes to 1 file didn’t reach storage');
    expect(lostChangesWarning('Finance', 3)).toContain('to 3 files didn’t');
  });
});

describe('lock notices', () => {
  it('picks the notice of the item the window is for', () => {
    const notice = (launcher: string) => ({ packageId: launcher, launcher, displayName: 'x', message: 'm', atUnix: 1 });
    const notices = [notice('/a/One.lwfolder'), notice('/a/Two.lwfile')];
    expect(noticeFor(notices, '/a/Two.lwfile')?.packageId).toBe('/a/Two.lwfile');
    expect(noticeFor(notices, '/a/Three.lwfolder')).toBeUndefined();
  });

  it('dismisses the notice that was shown by its time, not every notice of the item', () => {
    const shown = { packageId: 'one', launcher: '/a/One.lwfolder', displayName: 'One', message: 'm', atUnix: 1_700_000_000 };
    expect(dismissal(shown)).toEqual({ packageId: 'one', atUnix: 1_700_000_000 });
  });
});

describe('a dialog asked for again', () => {
  it('runs afresh only when nothing is typed, running or awaited', () => {
    expect(mayRunAgain({ stale: true, busy: false, pending: 0, fields: 0 })).toBe(true);
    expect(mayRunAgain({ stale: true, busy: false, pending: 0, fields: 1 })).toBe(false);
    expect(mayRunAgain({ stale: true, busy: true, pending: 0, fields: 0 })).toBe(false);
    expect(mayRunAgain({ stale: true, busy: false, pending: 1, fields: 0 })).toBe(false);
  });

  it('never runs a page again that reports what an action did', () => {
    expect(mayRunAgain({ stale: false, busy: false, pending: 0, fields: 0 })).toBe(false);
  });

  it('offers to show an item that’s unlocked already, in the writing rules', () => {
    expect(kindText('folder').show).toBe('Show folder');
    expect(kindText('file').show).toBe('Open file');
  });
});

describe('new passwords', () => {
  it('asks for a password and a matching confirmation, and leaves its strength to the user', () => {
    expect(newPasswordProblem('', '')).toBe('Enter a password.');
    // No minimum length, as in the controller.
    expect(newPasswordProblem('a', 'a')).toBeUndefined();
    expect(newPasswordProblem('short', 'short')).toBeUndefined();
    const accented = 'e\u0301'.repeat(6);
    expect(newPasswordProblem(accented, accented)).toBeUndefined();
    expect(newPasswordProblem('long enough pass', 'long enough pasz')).toBe('The passwords don’t match. Type them again.');
    expect(newPasswordProblem('  spaces count  ', '  spaces count  ')).toBeUndefined();
    for (const text of [NEW_PASSWORD_RULE, newPasswordProblem('a', 'a') ?? '']) expect(text).not.toMatch(WRITING_RULES);
  });
});

describe('the item list', () => {
  it('says what an item that isn’t unlocked here is doing', () => {
    expect(itemState({ claim: { state: 'free' } })).toEqual({ text: 'Locked', attention: false, tone: 'locked' });
    expect(itemState({})).toEqual({ text: 'Locked', attention: false, tone: 'locked' });
    expect(itemState({ claim: { state: 'free' }, pendingOperation: {} })).toEqual({ text: 'Needs recovery', attention: true, tone: 'attention' });
    expect(itemState({ claim: { state: 'held', purpose: 'session' } })).toEqual({ text: 'Unlocked on another device', attention: false, tone: 'elsewhere', review: true });
    expect(itemState({ claim: { state: 'held', purpose: 'maintenance' } })).toEqual({ text: 'In use by another Lockwell task', attention: false, tone: 'elsewhere', review: true });
    expect(itemState({ claim: { state: 'unreadable' } })).toEqual({ text: 'In use, or left over from an interruption', attention: true, tone: 'attention', review: true });
  });

  it('tells what this computer left behind from what another device is using', () => {
    expect(itemState({ claim: { state: 'held', purpose: 'session', thisDevice: true } })).toEqual({ text: 'Left unlocked on this computer', attention: true, tone: 'attention', review: true });
    expect(itemState({ claim: { state: 'held', purpose: 'maintenance', thisDevice: true } }).text).toBe('Left over on this computer');
    // Recovery can't finish an operation of another computer, so it isn't sent there.
    expect(itemState({ claim: { state: 'free' }, pendingOperation: { elsewhere: true } })).toEqual({ text: 'Cut off on another computer', attention: true, tone: 'attention', review: true });
    expect(itemState({ claim: { state: 'free' }, pendingOperation: {} }).review).toBeUndefined();
  });
});

describe('what holds an item', () => {
  const NOW = 1_797_000_000;
  const held = (purpose: string, deviceLabel?: string) => ({ held: { record: { createdAtUnix: NOW - 7200, purpose, deviceLabel } } });
  const marker = (kind: string) => ({ operationId: 'one', kind, phase: 'committing', elsewhere: true });
  const words = (page: ClaimReview) => [page.title, ...page.text, ...page.facts.flat(), page.after ?? '', page.warning ?? '', page.leftovers ?? '', page.confirm].join('\n');

  it('says that an item left unlocked here is safe, and why it doesn’t open', () => {
    const view: InspectedClaim = { claim: held('session', 'DESK'), displayName: 'Finance', thisDevice: true };
    const page = claimReview(view, 'folder', NOW);
    expect(page.title).toBe('Left unlocked on this computer');
    expect(page.text[0]).toContain('Your files are safe. Lockwell stopped before it could lock Finance');
    expect(page.facts).toHaveLength(1);
    expect(page.facts[0][1]).toContain('(2 hours ago)');
    expect(page.warning).toBeUndefined();
    expect(leftBehind(view)).toBe(true);
    expect(nothingToClear(view)).toBe(false);
  });

  it('names the other device and when it was last seen, and warns before its claim is cleared', () => {
    const view: InspectedClaim = { claim: held('session', 'Laptop'), displayName: 'Finance', lastSeenUnix: NOW - 300 };
    const page = claimReview(view, 'folder', NOW);
    expect(page.title).toBe('Unlocked on another device');
    expect(page.facts[0]).toEqual(['Unlocked on', 'Laptop']);
    expect(page.facts[1][1]).toContain('(2 hours ago)');
    expect(page.facts[2][1]).toContain('(5 minutes ago)');
    expect(page.text.join(' ')).toContain('If Laptop still has Finance open, lock it there.');
    expect(page.warning).toContain('changes would be lost');
    // It may really be in use, so nothing leads there by itself.
    expect(leftBehind(view)).toBe(false);
    expect(claimReview({ ...view, lastSeenUnix: undefined }, 'folder', NOW).facts[2]).toEqual(['Last seen', 'Not since then']);
    expect(claimReview({ claim: { unreadable: { reason: 'x' } }, displayName: 'Finance' }, 'folder', NOW).text.join(' ')).toContain('can’t tell which device made it');
    // A record can hold any number, so a date that doesn't exist must not break the page.
    expect(claimReview({ claim: { held: { record: { createdAtUnix: 1e17 } } } }, 'file', NOW).facts[1]).toEqual(['Since', 'Unknown']);
  });

  it('sends an operation cut off elsewhere back to that computer first', () => {
    const view: InspectedClaim = { claim: { free: {} }, displayName: 'Finance', interruptedOperation: marker('changePassword'), leftovers: ['C:\\Fixtures\\Finance.old'] };
    const page = claimReview(view, 'folder', NOW);
    expect(page.title).toBe('Cut off on another computer');
    expect(page.text.join(' ')).toContain('If that computer still works, finish it there: open Lockwell on it and go to Recovery.');
    expect(page.after).toContain('Either the old or the new password may open the item');
    expect(page.leftovers).toContain('Don’t delete these before Finance opens and shows everything.');
    expect(claimReview({ ...view, leftovers: [] }, 'folder', NOW).leftovers).toBeUndefined();
    expect(claimReview({ ...view, interruptedOperation: marker('removeProtection') }, 'folder', NOW).after).toContain('check that everything is there');
    expect(claimReview({ ...view, interruptedOperation: marker('somethingNew') }, 'folder', NOW).text[0]).toContain('An operation on Finance didn’t finish.');
    // The claim is free, but the item still doesn't open.
    expect(nothingToClear(view)).toBe(false);
    expect(nothingToClear({ claim: { free: {} } })).toBe(true);
    expect(nothingToClear({ claim: { free: {} }, damagedMarker: 'x' })).toBe(false);
  });

  it('doesn’t list an encrypted copy that the clear puts back', () => {
    const left = 'C:\\Fixtures\\Finance.lockwell-restoring-1a';
    expect(leftAfterClear([left, 'C:\\Fixtures\\.lockwell-data\\.deleting-1a'])).toEqual([left]);
    expect(leftAfterClear(['/home/sam/.lockwell-data/.deleting-1a', '/home/sam/.deleting-x/Finance'])).toEqual(['/home/sam/.deleting-x/Finance']);
    expect(leftAfterClear()).toEqual([]);
  });

  it('says which lock holds a folder', () => {
    expect(folderClaimReview({ claim: held('conversion', 'Laptop'), folder: 'C:\\Fixtures' }, NOW).facts[0]).toEqual(['Started on', 'Laptop']);
    const moved: InspectedClaim = { claim: held('conversion'), movedProtect: { operationId: 'one', recordedFolder: 'C:\\Old' } };
    expect(folderClaimReview(moved, NOW).text[0]).toContain('C:\\Old');
    expect(leftBehind(moved)).toBe(true);
  });

  it('follows the writing rules on every page', () => {
    const base: InspectedClaim = { claim: held('session', 'Laptop'), displayName: 'Finance', leftovers: ['x'] };
    const views: InspectedClaim[] = [
      base, { ...base, thisDevice: true }, { ...base, claim: held('maintenance'), thisDevice: true }, { ...base, claim: { incomplete: {} } }, { ...base, damagedMarker: 'x' },
      ...['protect', 'changePassword', 'removeProtection', 'move'].map(kind => ({ ...base, interruptedOperation: marker(kind) })),
    ];
    for (const view of views) expect(words(claimReview(view, 'folder', NOW))).not.toMatch(WRITING_RULES);
    for (const view of [base, { claim: { incomplete: {} } }, { ...base, movedProtect: { operationId: 'one', recordedFolder: 'C:\\Old' } }]) expect(words(folderClaimReview(view, NOW))).not.toMatch(WRITING_RULES);
  });

  it('names what holds the item in an error, and what to do about it', () => {
    const view: InspectedClaim = { claim: held('session', 'Laptop'), displayName: 'Finance' };
    expect(heldBy(view, 'folder').message).toBe('Finance is unlocked on Laptop.');
    expect(heldBy(view, 'folder').userAction).toContain('Lock it there, then try again.');
    expect(heldBy({ ...view, thisDevice: true }, 'folder').message).toBe('Finance was left unlocked on this computer.');
    expect(heldBy({ claim: { incomplete: {} } }, 'file').message).toBe('This file is in use on another device.');
    expect(heldBy({ claim: held('conversion', 'Laptop') }, 'folder', true).message).toBe('Laptop is locking another item in this folder.');
    const views = [view, { ...view, thisDevice: true }, { ...view, damagedMarker: 'x' }, { ...view, interruptedOperation: marker('protect') }, { claim: held('maintenance') }];
    for (const entry of views) for (const folder of [false, true]) expect(Object.values(heldBy(entry, 'folder', folder)).join(' ')).not.toMatch(WRITING_RULES);
  });

  it('counts time the way people do', () => {
    expect(ago(NOW - 59, NOW)).toBe('just now');
    expect(ago(NOW - 60, NOW)).toBe('1 minute ago');
    expect(ago(NOW - 3 * 86_400, NOW)).toBe('3 days ago');
    expect(ago(NOW + 60, NOW)).toBeUndefined();
    expect(countdown(125)).toBe('2:05');
    expect(countdown(0)).toBe('0:00');
  });
});

describe('a claim that was written too recently', () => {
  it('is read from the controller’s 2 messages, and only from an item that’s in use', () => {
    const item = 'the claim on Finance was written 12 seconds ago, so a device may be using the item right now. Lock it on that device.';
    const folder = 'the protect claim in C:\\Fixtures was written 1 seconds ago, so a protect may be starting or running there.';
    expect(recentClaim({ code: 'ITEM_BUSY', message: item })).toBe(12);
    expect(recentClaim({ code: 'ITEM_BUSY', message: folder })).toBe(1);
    expect(recentClaim({ code: 'RECOVERY_REQUIRED', message: item })).toBeUndefined();
    expect(recentClaim({ code: 'ITEM_BUSY', message: 'the claim changed since it was shown' })).toBeUndefined();
  });

  it('is tried again once it’s 3 minutes old', () => {
    expect(claimWait(12)).toBe(170);
    expect(claimWait(179)).toBe(3);
    expect(claimWait(500)).toBe(2);
  });

  it('tells a device that’s writing it from a clock that’s ahead', () => {
    // Nothing was written while the page waited, so the claim is at least as old as the wait.
    expect(claimInUse(172, 170)).toBe(false);
    // A device with the item unlocked writes about every 30 seconds.
    expect(claimInUse(20, 170)).toBe(true);
    expect(claimInUse(3, 12)).toBe(true);
    // A clock 2 minutes ahead: the age started from 0, and reaches only 50 seconds.
    expect(claimInUse(50, 170)).toBe(false);
  });
});

describe('errors that only recovery sorts out', () => {
  it('are the 3 that may leave the files somewhere else', () => {
    for (const code of ['RECOVERY_REQUIRED', 'PLAINTEXT_CLEANUP_INCOMPLETE', 'WRITE_OUTCOME_UNKNOWN']) expect(needsRecovery(code)).toBe(true);
    for (const code of ['ITEM_BUSY', 'OPEN_HANDLES', 'VERIFICATION_FAILED', 'INTERNAL', '']) expect(needsRecovery(code)).toBe(false);
  });
});

describe('files that changed or were left out', () => {
  it('never makes deleting what was kept the next step', () => {
    for (const kind of ['folder', 'file'] as const) {
      const text = Object.values(changedOriginal(kind)).join(' ');
      expect(text).toContain('may hold the only copy of those changes');
      expect(text).toContain(`the ${kind} Lockwell kept`);
      expect(text).not.toMatch(/delete|isn’t protected while/i);
      expect(text).not.toMatch(WRITING_RULES);
    }
  });

  it('counts what was left out', () => {
    expect(damagedLeftOut(1)).toBe('1 damaged file or folder was left out.');
    expect(damagedLeftOut(12)).toBe('12 damaged files and folders were left out.');
  });
});

describe('a lock after another device took the item over', () => {
  it('says so, in the writing rules', () => {
    const text = takenOverWarning('Finance');
    expect(text).toContain('Finance is locked, but another device had taken it over before.');
    expect(text).not.toMatch(WRITING_RULES);
  });
});
