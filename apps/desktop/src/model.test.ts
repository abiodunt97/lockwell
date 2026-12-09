import { describe, expect, it } from 'vitest';
import { advance, bytes, canCancel, counted, dismissal, itemKind, itemState, KEEP_ORIGINAL_DISCLAIMER, kindText, launcherKind, lostChangesWarning, mayRunAgain, takenOverWarning, NEW_PASSWORD_RULE, newPasswordProblem, noticeFor, originalChoice, recoveryPlan, timeoutMinutes, timeoutSeconds, warningsCut, type Progress } from './model';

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
  it('checks length after NFC, as the controller does, and then the match', () => {
    expect(newPasswordProblem('', '')).toBe('Enter a password.');
    expect(newPasswordProblem('short', 'short')).toBe('Use at least 12 characters. This password has 5.');
    // 12 accented letters typed as a base letter plus a combining accent are 12 characters.
    const accented = 'e\u0301'.repeat(12);
    expect(newPasswordProblem(accented, accented)).toBeUndefined();
    expect(newPasswordProblem('e\u0301'.repeat(6), 'e\u0301'.repeat(6))).toContain('This password has 6.');
    expect(newPasswordProblem('long enough pass', 'long enough pasz')).toBe('The passwords don’t match. Type them again.');
    expect(newPasswordProblem('  spaces count  ', '  spaces count  ')).toBeUndefined();
    for (const text of [NEW_PASSWORD_RULE, newPasswordProblem('a', 'a') ?? '']) expect(text).not.toMatch(WRITING_RULES);
  });
});

describe('the item list', () => {
  it('says what an item that isn’t unlocked here is doing', () => {
    expect(itemState({ claim: { state: 'free' } })).toEqual({ text: 'Locked', attention: false });
    expect(itemState({})).toEqual({ text: 'Locked', attention: false });
    expect(itemState({ claim: { state: 'free' }, pendingOperation: {} })).toEqual({ text: 'Needs recovery', attention: true });
    expect(itemState({ claim: { state: 'held', purpose: 'session' } }).text).toBe('Unlocked on another device');
    expect(itemState({ claim: { state: 'held', purpose: 'maintenance' } }).text).toBe('In use by another Lockwell task');
    expect(itemState({ claim: { state: 'unreadable' } }).attention).toBe(true);
  });
});

describe('the idle timeout', () => {
  it('is shown in minutes and keeps stored seconds the user didn’t change', () => {
    expect(timeoutMinutes(300)).toBe(5);
    expect(timeoutMinutes(90)).toBe(2);
    expect(timeoutSeconds(2, 2, 90)).toBe(90);
    expect(timeoutSeconds(10, 2, 90)).toBe(600);
    expect(timeoutSeconds(0, 5, 300)).toBe(0);
  });
});

describe('a lock after another device took the item over', () => {
  it('says so, in the writing rules', () => {
    const text = takenOverWarning('Finance');
    expect(text).toContain('Finance is locked, but another device had taken it over before.');
    expect(text).not.toMatch(WRITING_RULES);
  });
});
