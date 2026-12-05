import { expect, test, type Page } from '@playwright/test';

type TestState = {
  closed: boolean;
  passwordSent: boolean;
  settingsSaved: boolean;
  opened: unknown;
  verbs: string[];
  decisions: string[];
  lockedMessages: string[];
  bytesRequests: number;
  wiped: boolean;
  savedSettings?: Record<string, unknown>;
  protectArgs?: Record<string, unknown>;
  restoreArgs?: Record<string, unknown>;
};

async function start(page: Page, scenario: string) {
  await page.addInitScript((scenario) => {
    const file = scenario.includes('file');
    const launcher = file ? 'C:\\Fixtures\\Passport.pdf.lwfile' : 'C:\\Fixtures\\Finance.lwfolder';
    // A protect route carries the item to protect, every other route its launcher.
    const path = scenario.startsWith('protect') ? (file ? 'C:\\Fixtures\\Passport.pdf' : 'C:\\Fixtures\\Finance') : launcher;
    const name = file ? 'Passport.pdf' : 'Finance';
    const kind = file ? 'file' : 'directory';
    const callbacks = new Map<number, (payload: unknown) => void>();
    let next = 0;
    let closed = false;
    let passwordSent = false;
    let settingsSaved = false;
    let opened: unknown;
    const bodies: Uint8Array[] = [];
    const verbs: string[] = [];
    const decisions: string[] = [];
    const lockedMessages: string[] = [];
    let savedSettings: Record<string, unknown> | undefined;
    let protectArgs: Record<string, unknown> | undefined;
    let restoreArgs: Record<string, unknown> | undefined;
    // The keep-original setting: on, off, or a getSettings that fails.
    let keepOriginal: boolean | undefined = scenario.includes('keep') ? true : scenario === 'protect' || scenario === 'protect-many' ? undefined : false;
    const win = window as unknown as Record<string, unknown>;
    win.testState = () => ({
      closed, passwordSent, settingsSaved, opened, verbs, decisions, lockedMessages, savedSettings, protectArgs, restoreArgs,
      bytesRequests: bodies.length,
      wiped: bodies.every(body => body.every(byte => byte === 0)),
    });
    const action = scenario === 'protect-file' || scenario === 'protect-file-keep' ? 'protectFile' : scenario.startsWith('protect') ? 'protect'
      : scenario.startsWith('auto-lock') ? 'autoLock' : scenario === 'reminder' ? 'reminder' : scenario.startsWith('lock') ? 'lock' : scenario.startsWith('restore') ? 'restore' : ['recovery', 'manage'].includes(scenario) ? scenario : 'open';
    const settings = () => ({ idleTimeoutSecs: 300, lockOnSessionLock: true, sessionEventsSupported: false, idleDefinition: 'Idle time counts from the last Lockwell open.', keepOriginal: keepOriginal ?? false });
    win.__TAURI_INTERNALS__ = {
      transformCallback(callback: (payload: unknown) => void) { callbacks.set(++next, callback); return next; },
      unregisterCallback(id: number) { callbacks.delete(id); },
      invoke(command: string, args: unknown, options?: { headers?: Record<string, string> }) {
        if (command === 'boot') return Promise.resolve({ action, path });
        if (command === 'close_dialog') { closed = true; return Promise.resolve(); }
        if (command === 'open_dialog') { opened = args; return Promise.resolve(); }
        if (command === 'choose_file') return Promise.resolve('C:\\Fixtures\\Passport.pdf');
        if (command === 'choose_folder') return Promise.resolve('C:\\Fixtures\\Finance');
        // The native message box stays open until the test presses OK.
        if (command === 'show_locked') {
          lockedMessages.push((args as { displayName: string }).displayName);
          return new Promise(resolve => { win.pressOk = resolve; });
        }
        if (command === 'diagnostics') return Promise.resolve({ engine: 'cryptomator-v8', java: '25', mountProviders: [], logFolder: 'C:\\Lockwell\\logs' });
        if (command !== 'controller' || !(args instanceof Uint8Array)) throw Error('Controller requests must be bytes');
        // Read the request now: the page zeroes the bytes as soon as invoke returns.
        bodies.push(args);
        const [verb, body] = Object.entries(JSON.parse(new TextDecoder().decode(args)) as Record<string, Record<string, unknown>>)[0];
        verbs.push(verb);
        const channel = Number(String(options?.headers?.['Lockwell-Events'] ?? '').replace('__CHANNEL__:', ''));
        const callback = callbacks.get(channel);
        const reply = (value: unknown) => { callback?.({ index: 0, end: true }); return Promise.resolve(value); };
        if (verb === 'openProtectedItem') {
          if (scenario === 'driver') return Promise.reject({ code: 'DEPENDENCY_MISSING', message: 'No supported mount provider detected' });
          if (body.password) {
            passwordSent = body.password === ' test passphrase ';
            if (scenario === 'unlock-sync') { opened = { syncEdit: body.syncEdit }; return reply({ unlocked: { session: { sessionId: 'session-3', displayName: name, launcher, packageId: 'one', kind, mountPoint: 'L:\\' } } }); }
            if (scenario === 'unlock-file') return reply({ unlocked: { session: { sessionId: 'session-2', displayName: name, launcher, packageId: 'two', kind, mountPoint: 'L:\\', primaryFile: 'L:\\Passport.pdf' } } });
            if (scenario === 'unlock-file-notice') return reply({ unlocked: { session: { sessionId: 'session-2', displayName: name, launcher, packageId: 'two', kind, mountPoint: 'L:\\', notice: 'The file couldn’t be opened with its default app, so the unlocked folder is shown instead.' } } });
            return Promise.reject({ code: 'AUTH_FAILED_OR_KEY_METADATA_INVALID', message: 'The password or key metadata is invalid.' });
          }
          if (scenario === 'unlock-sync') return reply({ needsPassword: { item: { displayName: name, launcher, kind, hasReminder: true, sync: { service: 'OneDrive', policy: 'ask', readOnly: true } } } });
          return reply({ needsPassword: { item: { displayName: name, launcher, kind } } });
        }
        if (verb === 'getSettings') {
          if (keepOriginal === undefined && scenario !== 'manage') return Promise.reject({ code: 'INTERNAL', message: 'catalogue preference read failed' });
          return reply({ settings: settings() });
        }
        if (verb === 'preflightProtectFile') {
          return reply({ preflight: { name, source: path, kind, files: 1, bytes: 2048, availableBytes: 100000, requiredBytes: 4000, warnings: [], warningsTotal: 0 } });
        }
        if (verb === 'protectFile') {
          protectArgs = { path: body.path, keepOriginal: body.keepOriginal, acknowledgedQuiescence: body.acknowledgedQuiescence };
          const original = body.keepOriginal ? { retained: { path: 'C:\\Fixtures\\Passport.pdf.lockwell-retired-one' } } : { deleted: {} };
          return reply({ protected: { launcher, original } });
        }
        if (verb === 'removeProtection') {
          restoreArgs = { path: body.path, deletePackage: body.deletePackage, acknowledgedPlaintext: body.acknowledgedPlaintext };
          return reply({ protectionRemoved: { restored: 'C:\\Fixtures\\Passport.pdf', extraFiles: 'C:\\Fixtures\\Passport.pdf.lockwell-extra-files', package: { retained: { launcher } } } });
        }
        if (verb === 'preflightProtect') {
          const many = scenario === 'protect-many';
          const warnings = many ? ['First warning', 'Second warning', 'Third warning', 'Fourth warning', 'Fifth warning'] : ['Read-only files will lose that attribute'];
          return reply({ preflight: { name: 'Finance', source: path, kind, files: 8, bytes: 2048, availableBytes: 100000, requiredBytes: 4000, warnings, warningsTotal: many ? 120 : 1 } });
        }
        if (verb === 'protectFolder') {
          protectArgs = { path: body.path, keepOriginal: body.keepOriginal, acknowledgedQuiescence: body.acknowledgedQuiescence };
          callback?.({ index: 0, message: { operationStarted: { operationId: 'one', kind: 'protect' } } });
          win.commitFixture = () => callback?.({ index: 1, message: { progress: { operationId: 'one', progress: { phase: 'finalising', filesDone: 2, filesTotal: 8, bytesDone: 1000, bytesTotal: 2048 } } } });
          const original = body.keepOriginal ? { retained: { path: 'C:\\Fixtures\\Retained' } } : { deleted: {} };
          return new Promise(resolve => { win.finishFixture = () => resolve({ protected: { launcher, original } }); });
        }
        if (verb === 'inspectItem') {
          if (['lock', 'lock-fails', 'lock-file', 'auto-lock'].includes(scenario)) return reply({ item: { displayName: name, launcher, kind, unlockedSession: 'session-1', claim: { state: 'held' } } });
          if (scenario === 'lock-busy') return reply({ item: { displayName: name, launcher, kind, claim: { state: 'held', description: 'claimed for maintenance by a device without a label' } } });
          return reply({ item: { displayName: name, launcher, kind, claim: { state: 'free' } } });
        }
        if (verb === 'lock') {
          if (scenario === 'lock-fails') return Promise.reject({ code: 'OPEN_HANDLES', message: 'Close files to lock.' });
          return reply({ locked: { sessionId: body.sessionId } });
        }
        if (verb === 'listPendingOperations') return reply({ pendingOperations: { operations: [
          { operationId: 'one', description: 'Password change interrupted', kind: 'changePassword', phase: 'committing', parent: 'C:\\Fixtures', needsPassword: true },
          { operationId: 'two', description: 'Restore stopped at phase quarantining', kind: 'removeProtection', phase: 'quarantining', parent: 'C:\\Fixtures', needsPassword: true, lastError: 'VERIFICATION_FAILED' },
        ], unreadable: [{ path: 'broken.json', code: 'RECOVERY_REQUIRED', message: 'Invalid journal' }] } });
        if (verb === 'recover') { decisions.push(`${body.decision}${body.password ? ' with password' : ''}`); return reply({ recovered: { message: `Recovered with ${body.decision}` } }); }
        if (verb === 'listKnownItems') return reply({ knownItems: { items: [
          { displayName: 'Finance', launcher: 'C:\\Fixtures\\Finance.lwfolder', kind: 'directory', packageId: 'one' },
          { displayName: 'Passport.pdf', launcher: 'C:\\Fixtures\\Passport.pdf.lwfile', kind: 'file', packageId: 'two' },
        ] } });
        if (verb === 'listSessions') {
          if (scenario === 'auto-lock') return reply({ sessions: { sessions: [{ sessionId: 'session-1', packageId: 'one', displayName: name, launcher, autoLockAtUnix: Math.round(Date.now() / 1000) + 50 }] } });
          return reply({ sessions: { sessions: [{ packageId: 'one', needsAttention: 'OPEN_HANDLES' }] } });
        }
        if (verb === 'showReminder') return reply({ reminder: { reminder: 'the street I grew up on' } });
        if (verb === 'setReminder') { restoreArgs = { reminder: body.reminder, password: body.password }; return reply({ reminderSet: { reminder: body.reminder } }); }
        if (verb === 'keepUnlocked') return reply({ keptUnlocked: { session: { sessionId: body.sessionId, packageId: 'one', displayName: name, launcher } } });
        if (verb === 'updateSettings') {
          savedSettings = body;
          settingsSaved = body.idleTimeoutSecs === 600;
          keepOriginal = Boolean(body.keepOriginal);
          return reply({ settings: settings() });
        }
        throw Error('Unexpected mock request');
      },
    };
  }, scenario);
  await page.goto('/');
}

const state = (page: Page): Promise<TestState> => page.evaluate(() => (Reflect.get(window, 'testState') as () => TestState)());

test('driver failure appears without a password prompt', async ({ page }) => {
  await page.setViewportSize({ width: 380, height: 420 });
  await start(page, 'driver');
  await expect(page.getByRole('alert')).toContainText('DEPENDENCY_MISSING');
  await expect(page.getByLabel('Password', { exact: true })).toHaveCount(0);
  await expect(page.getByRole('button', { name: 'Retry' })).toBeFocused();
});

test('unlock focuses, reveals, sends exact input as wiped bytes and clears it after Enter', async ({ page }) => {
  await start(page, 'unlock');
  const password = page.getByLabel('Password', { exact: true });
  await expect(password).toBeFocused();
  await expect(page.getByText('This delay doesn’t stop someone with a copy of the encrypted files from guessing offline.', { exact: false })).toBeVisible();
  await expect(password).toHaveAttribute('aria-describedby', 'password-note');
  await password.fill(' test passphrase ');
  await page.getByRole('button', { name: 'Show or hide password' }).click();
  await expect(password).toHaveAttribute('type', 'text');
  await password.press('Enter');
  await expect(page.getByRole('alert')).toContainText('AUTH_FAILED_OR_KEY_METADATA_INVALID');
  await expect(password).toHaveValue('');
  await expect(password).toHaveAttribute('type', 'password');
  const after = await state(page);
  expect(after.passwordSent).toBe(true);
  expect(after.bytesRequests).toBe(2);
  expect(after.wiped).toBe(true);
  await page.keyboard.press('Escape');
  expect((await state(page)).closed).toBe(true);
});

test('without the setting, protect requires a cleanup choice, explains it and hides cancel at commit', async ({ page }) => {
  await start(page, 'protect');
  await expect(page.locator('#policy-note')).toHaveText('Choose what to do with the original.');
  for (const name of ['Keep the original', 'Delete the original after verification']) await expect(page.getByRole('radio', { name })).not.toBeChecked();
  await expect(page.getByText('1 warning', { exact: true })).toBeVisible();
  await expect(page.getByText('Read-only files will lose that attribute')).toBeVisible();
  await expect(page.getByRole('group', { name: 'Original folder' })).toHaveAttribute('aria-describedby', 'policy-note');
  await expect(page.locator('#policy-note')).toHaveAttribute('aria-live', 'polite');
  await page.getByLabel('New password', { exact: true }).fill('test password 123');
  await page.getByLabel('Confirm password', { exact: true }).fill('test password 123');
  await page.getByRole('checkbox').check();
  await page.getByRole('button', { name: 'Lock folder' }).click();
  await expect(page.getByRole('heading', { name: 'Lock Finance' })).toBeVisible();
  await page.getByRole('radio', { name: 'Keep the original' }).check();
  await expect(page.locator('#policy-note')).toHaveText('The folder isn’t protected while the original still exists.');
  await page.getByRole('button', { name: 'Lock folder' }).click();
  await expect(page.getByRole('button', { name: 'Cancel operation' })).toBeVisible();
  await expect(page.locator('.progress-panel h2')).toBeFocused();
  await page.evaluate(() => Reflect.get(window, 'commitFixture')());
  await expect(page.getByRole('button', { name: 'Cancel operation' })).toBeHidden();
  await expect(page.getByText('2 of 8 files', { exact: false })).toBeVisible();
  await page.evaluate(() => Reflect.get(window, 'finishFixture')());
  await expect(page.getByText('The folder isn’t protected', { exact: false })).toBeVisible();
  await expect(page.getByRole('button', { name: 'Done' })).toBeFocused();
  const after = await state(page);
  expect(after.wiped).toBe(true);
  expect(after.protectArgs).toEqual({ path: 'C:\\Fixtures\\Finance', keepOriginal: true, acknowledgedQuiescence: true });
});

test('a file is locked with the same safety texts, delete pre-selected from the setting', async ({ page }) => {
  await start(page, 'protect-file');
  await expect(page.getByRole('heading', { name: 'Lock Passport.pdf' })).toBeVisible();
  await expect(page.getByText('2 KiB', { exact: true })).toBeVisible();
  await expect(page.getByRole('radio', { name: 'Delete the original after verification' })).toBeChecked();
  await expect(page.getByRole('group', { name: 'Original file' })).toHaveAttribute('aria-describedby', 'policy-note');
  await expect(page.locator('#policy-note')).toHaveText('Backups and snapshots may still contain plaintext.');
  await page.getByLabel('New password', { exact: true }).fill('test password 123');
  await page.getByLabel('Confirm password', { exact: true }).fill('test password 123');
  await page.getByRole('checkbox', { name: 'I’ve closed apps writing to this file and understand backups may still hold plaintext.' }).check();
  await page.getByRole('button', { name: 'Lock file', exact: true }).click();
  await expect(page.getByRole('heading', { name: 'File locked' })).toBeVisible();
  await expect(page.getByText('Open the Lockwell document to unlock this file.')).toBeVisible();
  const after = await state(page);
  expect(after.verbs).toEqual(['preflightProtectFile', 'getSettings', 'protectFile']);
  expect(after.protectArgs).toEqual({ path: 'C:\\Fixtures\\Passport.pdf', keepOriginal: false, acknowledgedQuiescence: true });
  expect(after.wiped).toBe(true);
});

test('with keep-original on, the lock dialogs pre-select keep and still report a copy', async ({ page }) => {
  await start(page, 'protect-file-keep');
  await expect(page.getByRole('radio', { name: 'Keep the original' })).toBeChecked();
  await expect(page.locator('#policy-note')).toHaveText('The file isn’t protected while the original still exists.');
  await page.getByLabel('New password', { exact: true }).fill('test password 123');
  await page.getByLabel('Confirm password', { exact: true }).fill('test password 123');
  await page.getByRole('checkbox').check();
  await page.getByRole('button', { name: 'Lock file', exact: true }).click();
  await expect(page.getByRole('heading', { name: 'Encrypted copy created' })).toBeVisible();
  await expect(page.getByText('The file isn’t protected while the original still exists at C:\\Fixtures\\Passport.pdf.lockwell-retired-one')).toBeVisible();
  expect((await state(page)).protectArgs?.keepOriginal).toBe(true);
});

test('the folder dialog follows the setting too, and the user can still switch', async ({ page }) => {
  await start(page, 'protect-keep');
  await expect(page.getByRole('radio', { name: 'Keep the original' })).toBeChecked();
  await expect(page.locator('#policy-note')).toHaveText('The folder isn’t protected while the original still exists.');
  await page.getByRole('radio', { name: 'Delete the original after verification' }).check();
  await expect(page.locator('#policy-note')).toHaveText('Backups and snapshots may still contain plaintext.');
});

test('a protected file unlocks and the controller opens it, so the dialog closes', async ({ page }) => {
  await start(page, 'unlock-file');
  await expect(page.getByRole('heading', { name: 'Unlock Passport.pdf' })).toBeVisible();
  const password = page.getByLabel('Password', { exact: true });
  await password.fill(' test passphrase ');
  await password.press('Enter');
  await expect.poll(async () => (await state(page)).closed).toBe(true);
  const after = await state(page);
  expect(after.verbs).toEqual(['openProtectedItem', 'openProtectedItem']);
  expect(after.wiped).toBe(true);
});

test('a notice from opening a protected file stays on screen', async ({ page }) => {
  await start(page, 'unlock-file-notice');
  const password = page.getByLabel('Password', { exact: true });
  await password.fill(' test passphrase ');
  await password.press('Enter');
  await expect(page.getByRole('heading', { name: 'File unlocked' })).toBeVisible();
  await expect(page.getByText('so the unlocked folder is shown instead', { exact: false })).toBeVisible();
  await expect(page.getByRole('button', { name: 'Done' })).toBeFocused();
  expect((await state(page)).closed).toBe(false);
});

test('lock on a protected file names it in the native message', async ({ page }) => {
  await start(page, 'lock-file');
  await expect.poll(async () => (await state(page)).lockedMessages).toEqual(['Passport.pdf']);
  await expect(page.getByRole('heading', { name: 'File locked' })).toBeVisible();
  await expect(page.getByText('Passport.pdf is locked.', { exact: true })).toBeVisible();
  await page.evaluate(() => Reflect.get(window, 'pressOk')());
  await expect.poll(async () => (await state(page)).closed).toBe(true);
});

test('restoring a file says where the other files from its unlocked folder went', async ({ page }) => {
  await start(page, 'restore-file');
  await expect(page.getByRole('heading', { name: 'Remove protection' })).toBeVisible();
  await page.getByLabel('Vault password', { exact: true }).fill('test password 123');
  await expect(page.getByLabel('Restored file name (optional)')).toBeVisible();
  await page.getByRole('checkbox', { name: 'I understand this creates a plaintext file.' }).check();
  await page.getByRole('radio', { name: 'Keep the encrypted package' }).check();
  await page.getByRole('button', { name: 'Restore file' }).click();
  await expect(page.getByRole('heading', { name: 'File restored' })).toBeVisible();
  await expect(page.getByText('The other files from its unlocked folder are in C:\\Fixtures\\Passport.pdf.lockwell-extra-files', { exact: false })).toBeVisible();
  const after = await state(page);
  expect(after.restoreArgs).toEqual({ path: 'C:\\Fixtures\\Passport.pdf.lwfile', deletePackage: false, acknowledgedPlaintext: true });
  expect(after.wiped).toBe(true);
});

test('protect shows the first warnings at once and says when the list was cut', async ({ page }) => {
  await start(page, 'protect-many');
  await expect(page.getByText('120 warnings', { exact: true })).toBeVisible();
  for (const warning of ['First warning', 'Second warning', 'Third warning']) await expect(page.getByText(warning)).toBeVisible();
  await expect(page.getByText('Fourth warning')).toBeHidden();
  await page.getByText('Show 2 more warnings').click();
  await expect(page.getByText('Fifth warning')).toBeVisible();
  await expect(page.getByText('Showing 5 of 120 warnings.')).toBeVisible();
});

test('unlock shows the reminder only on request and asks how to open an item in a sync folder', async ({ page }) => {
  await start(page, 'unlock-sync');
  await expect(page.getByText('the street I grew up on', { exact: false })).toHaveCount(0);
  await page.getByRole('button', { name: 'Show password reminder' }).click();
  await expect(page.getByText('Reminder: the street I grew up on')).toBeVisible();
  await expect(page.getByText('This item is in a folder that OneDrive syncs')).toBeVisible();
  await expect(page.getByRole('radio', { name: /Open read-only/ })).toBeChecked();
  await page.getByRole('radio', { name: /Allow editing/ }).check();
  await page.getByLabel('Password', { exact: true }).fill(' test passphrase ');
  await page.getByRole('button', { name: 'Unlock' }).click();
  await expect.poll(async () => (await state(page)).opened).toEqual({ syncEdit: true });
  expect((await state(page)).verbs).toEqual(['openProtectedItem', 'showReminder', 'openProtectedItem']);
});

test('the reminder dialog checks the password and saves the new reminder', async ({ page }) => {
  await start(page, 'reminder');
  const reminder = page.getByLabel('Reminder (leave empty to remove it)');
  await expect(reminder).toHaveValue('the street I grew up on');
  await expect(page.getByText('so don’t put the password or part of it in it')).toBeVisible();
  await reminder.fill('first pet ');
  await page.getByLabel('Password', { exact: true }).fill('synthetic password');
  await page.getByRole('button', { name: 'Save reminder' }).click();
  await expect(page.getByText('The reminder is saved.')).toBeVisible();
  expect((await state(page)).restoreArgs).toEqual({ reminder: 'first pet', password: 'synthetic password' });
});

test('the warning before an automatic lock counts down and keeps the item unlocked on request', async ({ page }) => {
  await start(page, 'auto-lock');
  await expect(page.getByRole('heading', { name: 'Locking soon' })).toBeVisible();
  await expect(page.getByText(/locks in about \d+ seconds unless you keep it unlocked/)).toBeVisible();
  await expect(page.getByRole('button', { name: 'Lock now' })).toBeVisible();
  await page.getByRole('button', { name: 'Keep unlocked' }).click();
  await expect.poll(async () => (await state(page)).closed).toBe(true);
  expect((await state(page)).verbs).toContain('keepUnlocked');
});

test('lock runs for an item unlocked here, shows the locked message, then closes after OK', async ({ page }) => {
  await start(page, 'lock');
  await expect.poll(async () => (await state(page)).lockedMessages).toEqual(['Finance']);
  await expect(page.getByRole('heading', { name: 'Folder locked' })).toBeVisible();
  await expect(page.getByText('Finance is locked.', { exact: true })).toBeVisible();
  expect((await state(page)).closed).toBe(false);
  await page.evaluate(() => Reflect.get(window, 'pressOk')());
  await expect.poll(async () => (await state(page)).closed).toBe(true);
  expect((await state(page)).verbs).toEqual(['inspectItem', 'lock']);
});

test('a lock that fails shows no locked message', async ({ page }) => {
  await start(page, 'lock-fails');
  await expect(page.getByRole('alert')).toContainText('OPEN_HANDLES');
  const after = await state(page);
  expect(after.lockedMessages).toEqual([]);
  expect(after.closed).toBe(false);
});

test('lock on an item that isn’t unlocked says so', async ({ page }) => {
  await start(page, 'lock-free');
  await expect(page.getByRole('heading', { name: 'Folder already locked' })).toBeVisible();
  await expect(page.getByRole('button', { name: 'Done' })).toBeFocused();
  expect((await state(page)).verbs).toEqual(['inspectItem']);
});

test('lock on an item used elsewhere explains the claim', async ({ page }) => {
  await start(page, 'lock-busy');
  await expect(page.getByRole('alert')).toContainText('ITEM_BUSY');
  await expect(page.getByRole('alert')).toContainText('claimed for maintenance');
  await expect(page.getByRole('button', { name: 'Retry' })).toBeFocused();
});

test('recovery shows unreadable records alongside interrupted operations', async ({ page }) => {
  await start(page, 'recovery');
  await expect(page.getByRole('alert')).toContainText('broken.json');
  await page.getByRole('button', { name: 'Review Password change interrupted' }).click();
  await expect(page.getByLabel('Original password', { exact: true })).toBeVisible();
  await expect(page.getByLabel('Replacement password', { exact: true })).toBeVisible();
});

test('an interrupted package deletion can keep the package or continue, and Escape goes back', async ({ page }) => {
  await start(page, 'recovery');
  const review = () => page.getByRole('button', { name: 'Review Restore stopped at phase quarantining' }).click();
  await expect(page.getByText('Last error: VERIFICATION_FAILED')).toBeVisible();
  await review();
  await expect(page.getByText('Keep the encrypted package to finish the restore', { exact: false })).toBeVisible();
  await expect(page.getByText('Last error: VERIFICATION_FAILED')).toBeVisible();
  const keep = page.getByRole('button', { name: 'Keep the encrypted package' });
  const proceed = page.getByRole('button', { name: 'Continue the deletion' });
  await expect(keep).toBeVisible();
  await expect(proceed).toBeVisible();
  // Continuing needs the password and the check of the restored folder.
  await proceed.click();
  expect((await state(page)).decisions).toEqual([]);
  await page.keyboard.press('Escape');
  await expect(page.getByRole('heading', { name: 'Recovery', exact: true })).toBeVisible();
  expect((await state(page)).closed).toBe(false);
  await review();
  await keep.click();
  await expect(page.getByText('Recovered with automatic')).toBeVisible();
  await page.getByRole('button', { name: 'Back to recovery' }).click();
  await review();
  await page.getByLabel('Vault password', { exact: true }).fill('test password 123');
  await page.getByRole('checkbox').check();
  await proceed.click();
  await expect(page.getByText('Recovered with rollForward')).toBeVisible();
  const after = await state(page);
  expect(after.decisions).toEqual(['automatic', 'rollForward with password']);
  expect(after.wiped).toBe(true);
});

test('management shows local session status, names row actions, filters items and updates settings', async ({ page }) => {
  await page.setViewportSize({ width: 1060, height: 690 });
  await start(page, 'manage');
  await expect(page.getByText('Still unlocked · needs attention', { exact: false })).toBeVisible();
  await expect(page.getByText('File · No local session')).toBeVisible();
  await expect(page.getByRole('button', { name: 'Lock now Passport.pdf', exact: true })).toBeDisabled();
  await page.getByRole('button', { name: 'Open Passport.pdf', exact: true }).click();
  expect((await state(page)).opened).toEqual({ action: 'open', path: 'C:\\Fixtures\\Passport.pdf.lwfile' });
  await page.getByRole('button', { name: 'Lock file', exact: true }).click();
  await expect.poll(async () => (await state(page)).opened).toEqual({ action: 'protect-file', path: 'C:\\Fixtures\\Passport.pdf' });
  await page.getByRole('button', { name: 'Lock folder', exact: true }).click();
  await expect.poll(async () => (await state(page)).opened).toEqual({ action: 'protect-folder', path: 'C:\\Fixtures\\Finance' });
  const search = page.getByRole('searchbox', { name: 'Search items' });
  await search.fill('passport');
  await expect(page.getByRole('heading', { name: 'Finance' })).toHaveCount(0);
  await search.fill('unknown');
  await expect(page.getByText('No items match this search.')).toBeVisible();
  await search.clear();
  for (const name of ['Change password Finance', 'Password reminder Finance', 'Remove protection Finance']) await expect(page.getByRole('button', { name, exact: true })).toBeVisible();
  await page.getByRole('button', { name: 'Lock now Finance', exact: true }).click();
  expect((await state(page)).opened).toEqual({ action: 'lock', path: 'C:\\Fixtures\\Finance.lwfolder' });
  await page.getByRole('button', { name: 'Open Finance', exact: true }).click();
  expect((await state(page)).opened).toEqual({ action: 'open', path: 'C:\\Fixtures\\Finance.lwfolder' });
  await page.getByRole('button', { name: 'Settings', exact: true }).click();
  await expect(page.getByText('No supported provider detected')).toBeVisible();
  await expect(page.getByRole('checkbox', { name: 'Lock when I lock my Windows session' })).toBeDisabled();
  const keep = page.getByRole('checkbox', { name: 'Keep the original after locking' });
  await expect(keep).not.toBeChecked();
  // The disclaimer is there before the setting is turned on, not only after.
  await expect(page.locator('#keep-original-note')).toBeVisible();
  await expect(keep).toHaveAttribute('aria-describedby', 'keep-original-note');
  await expect(page.locator('#keep-original-note')).toHaveText("Lockwell won't delete the original. It stays unprotected next to the locked copy. Anyone who can open it can read your files until you delete it yourself.");
  await keep.check();
  await page.getByRole('spinbutton').fill('600');
  const sync = page.getByRole('combobox', { name: 'Items in sync folders (OneDrive, Dropbox and others)' });
  await expect(sync).toHaveValue('readOnly');
  await sync.selectOption('ask');
  await page.getByRole('button', { name: 'Save settings' }).click();
  await expect(page.getByText('Settings saved.')).toBeVisible();
  const after = await state(page);
  expect(after.settingsSaved).toBe(true);
  expect(after.savedSettings).toEqual({ idleTimeoutSecs: 600, lockOnSessionLock: true, keepOriginal: true, syncFolders: 'ask' });
});
