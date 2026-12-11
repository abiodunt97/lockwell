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
  touchIdUnlocks: unknown[];
  touchIdHeader?: string;
  fuseInstalls: number;
  settingsOpened: number;
  loads: number;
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
    // Touch ID: 'touch-*' scenarios have it, 'touch-off' with the setting off.
    const touchIdUnlocks: unknown[] = [];
    let touchIdHeader: string | undefined;
    // macFUSE on a Mac: 'fuse-*' scenarios start without it.
    const fuse = { installed: false, version: null as string | null, current: false, fskit: true, enabled: null as boolean | null, offered: '5.5.0' };
    let fuseInstalls = 0;
    let settingsOpened = 0;
    // The keep-original setting: on, off, or a getSettings that fails.
    let keepOriginal: boolean | undefined = scenario.includes('keep') ? true : scenario === 'protect' || scenario === 'protect-many' ? undefined : false;
    const win = window as unknown as Record<string, unknown>;
    // How many times the page loaded in this tab: a dialog asked for again reloads itself.
    const loads = Number(sessionStorage.getItem('loads') ?? '0') + 1;
    sessionStorage.setItem('loads', String(loads));
    // The kept lock notices. 'lock-warning-newer': a later lock adds to the notice while it's shown.
    const notice = (message: string, atUnix: number) => ({ packageId: 'one', launcher: path, displayName: name, message, atUnix });
    let notices = scenario.startsWith('lock-warning') && scenario !== 'lock-warning-none' ? [notice(`${name} was locked, but the last changes to 2 files couldn't be saved.`, 1)] : [];
    win.enableFuse = () => { fuse.enabled = true; };
    win.testState = () => ({
      closed, passwordSent, settingsSaved, opened, verbs, decisions, lockedMessages, savedSettings, protectArgs, restoreArgs, touchIdUnlocks, touchIdHeader, fuseInstalls, settingsOpened, loads,
      bytesRequests: bodies.length,
      wiped: bodies.every(body => body.every(byte => byte === 0)),
    });
    const action = scenario === 'protect-file' || scenario === 'protect-file-keep' ? 'protectFile' : scenario.startsWith('protect') ? 'protect'
      : scenario.startsWith('auto-lock') ? 'autoLock' : scenario === 'reminder' ? 'reminder' : scenario.startsWith('lock-warning') ? 'lockWarning' : scenario.startsWith('lock') ? 'lock' : scenario.startsWith('restore') ? 'restore' : ['recovery', 'manage'].includes(scenario) ? scenario : scenario === 'manage-touch' ? 'manage' : 'open';
    const settings = () => ({ idleTimeoutSecs: 300, lockOnSessionLock: true, sessionEventsSupported: false, idleDefinition: 'Idle time counts from the last Lockwell open.', keepOriginal: keepOriginal ?? false, touchIdUnlock: false });
    win.__TAURI_INTERNALS__ = {
      transformCallback(callback: (payload: unknown) => void) { callbacks.set(++next, callback); return next; },
      unregisterCallback(id: number) { callbacks.delete(id); },
      invoke(command: string, args: unknown, options?: { headers?: Record<string, string> }) {
        // 'touch-url' and 'url-unlocked': a lockwell:// URL asked for the window.
        if (command === 'boot') return Promise.resolve(['touch-url', 'url-unlocked'].includes(scenario) ? { action, path, fromUrl: true } : { action, path });
        if (command === 'close_dialog') { closed = true; return Promise.resolve(); }
        if (command === 'open_dialog') { opened = args; return Promise.resolve(); }
        if (command === 'choose_file') return Promise.resolve('C:\\Fixtures\\Passport.pdf');
        if (command === 'choose_folder') return Promise.resolve('C:\\Fixtures\\Finance');
        // The native message box stays open until the test presses OK.
        if (command === 'show_locked') {
          lockedMessages.push((args as { displayName: string }).displayName);
          return new Promise(resolve => { win.pressOk = resolve; });
        }
        if (command === 'touch_id_state') {
          const available = scenario.startsWith('touch') || scenario === 'manage-touch';
          return Promise.resolve({ available, allowed: available && scenario !== 'touch-off', enrolled: ['touch-enrolled', 'touch-cancel', 'touch-url'].includes(scenario) });
        }
        if (command === 'unlock_with_touch_id') {
          touchIdUnlocks.push(args);
          if (scenario === 'touch-cancel' && touchIdUnlocks.length === 1) return Promise.reject({ code: 'CANCELLED', message: 'Touch ID was cancelled', userAction: 'Enter the password instead.' });
          return Promise.resolve({ unlocked: { session: { sessionId: 'session-t', displayName: name, launcher, packageId: 'one', kind, mountPoint: '/Volumes/x' } } });
        }
        if (scenario.startsWith('fuse')) {
          if (command === 'macfuse_status') return Promise.resolve({ ...fuse });
          if (command === 'install_macfuse') {
            fuseInstalls += 1;
            if (scenario === 'fuse-cancel') return Promise.reject({ code: 'CANCELLED', message: 'the password prompt was cancelled', userAction: 'The operation was cancelled.' });
            Object.assign(fuse, { installed: true, version: '5.5.0', current: true, enabled: false });
            return Promise.resolve();
          }
          if (command === 'open_macfuse_settings') { settingsOpened += 1; return Promise.resolve(); }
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
          if (scenario.startsWith('fuse') && !(fuse.installed && fuse.enabled)) return Promise.reject({ code: 'DEPENDENCY_MISSING', message: 'no supported local mount provider is available' });
          if (body.password) {
            passwordSent = body.password === ' test passphrase ';
            touchIdHeader = options?.headers?.['Lockwell-Touch-Id'];
            if (scenario === 'touch-offer') return reply({ unlocked: { session: { sessionId: 'session-4', displayName: name, launcher, packageId: 'one', kind, mountPoint: '/Volumes/x' } } });
            if (scenario === 'unlock-sync') { opened = { syncEdit: body.syncEdit }; return reply({ unlocked: { session: { sessionId: 'session-3', displayName: name, launcher, packageId: 'one', kind, mountPoint: 'L:\\' } } }); }
            if (scenario === 'unlock-file') return reply({ unlocked: { session: { sessionId: 'session-2', displayName: name, launcher, packageId: 'two', kind, mountPoint: 'L:\\', primaryFile: 'L:\\Passport.pdf' } } });
            if (scenario === 'unlock-file-notice') return reply({ unlocked: { session: { sessionId: 'session-2', displayName: name, launcher, packageId: 'two', kind, mountPoint: 'L:\\', notice: 'The file couldn’t be opened with its default app, so the unlocked folder is shown instead.' } } });
            return Promise.reject({ code: 'AUTH_FAILED_OR_KEY_METADATA_INVALID', message: 'The password or key metadata is invalid.' });
          }
          if (scenario === 'unlock-sync') return reply({ needsPassword: { item: { displayName: name, launcher, kind, hasReminder: true, sync: { service: 'OneDrive', policy: 'ask', readOnly: true } } } });
          // Opening an item that's unlocked already shows it again and resets its idle time.
          if (scenario === 'url-unlocked') return reply({ alreadyUnlocked: { session: { sessionId: 'session-1', displayName: name, launcher, packageId: 'one', kind, mountPoint: '/Volumes/x' } } });
          return reply({ needsPassword: { item: { displayName: name, launcher, kind, packageId: 'one' } } });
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
          // 'restore-unsafe': a name in the item that can't be restored, named by the engine.
          if (scenario === 'restore-unsafe') return Promise.reject({ code: 'PATH_UNSAFE', message: 'engine: a name contains a character that isn’t allowed on every platform', userAction: 'Remove or rename them and try again.', entry: 'Minutes/Meeting 12:08.txt' });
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
          // 'protect-refused': the controller turns the request down before it starts work.
          if (scenario === 'protect-refused') return Promise.reject({ code: 'INVALID_SELECTION', message: 'The reminder can’t contain the password.' });
          // As the controller does once it has checked the request.
          callback?.({ index: 1, message: { progress: { operationId: 'one', progress: { phase: 'enumerating', filesDone: 0, filesTotal: 0, bytesDone: 0, bytesTotal: 0 } } } });
          win.commitFixture = () => callback?.({ index: 2, message: { progress: { operationId: 'one', progress: { phase: 'finalising', filesDone: 2, filesTotal: 8, bytesDone: 1000, bytesTotal: 2048 } } } });
          const original = body.keepOriginal ? { retained: { path: 'C:\\Fixtures\\Retained' } } : { deleted: {} };
          return new Promise(resolve => { win.finishFixture = () => resolve({ protected: { launcher, original } }); });
        }
        if (verb === 'inspectItem') {
          // 'lock-again': the item was unlocked after the first page said it's already locked.
          const unlocked = ['lock', 'lock-fails', 'lock-lost', 'lock-taken', 'lock-file', 'auto-lock', 'auto-lock-due', 'url-unlocked'].includes(scenario) || (scenario === 'lock-again' && loads > 1);
          if (unlocked) return reply({ item: { displayName: name, launcher, kind, packageId: 'one', unlockedSession: 'session-1', claim: { state: 'held' } } });
          if (scenario === 'lock-busy') return reply({ item: { displayName: name, launcher, kind, claim: { state: 'held', description: 'claimed for maintenance by a device without a label' } } });
          // The main window checks each item that isn't unlocked here: the file is open on another device.
          if (scenario === 'manage' && String(body.path).endsWith('.lwfile')) return reply({ item: { displayName: 'Passport.pdf', launcher: body.path, kind: 'file', packageId: 'two', claim: { state: 'held', purpose: 'session', description: 'unlocked by Laptop' } } });
          return reply({ item: { displayName: name, launcher, kind, claim: { state: 'free' } } });
        }
        if (verb === 'lock') {
          if (scenario === 'lock-fails') return Promise.reject({ code: 'OPEN_HANDLES', message: 'Close files to lock.' });
          if (scenario === 'lock-lost') return reply({ locked: { sessionId: body.sessionId, failedWrites: 2 } });
          if (scenario === 'lock-taken') return reply({ locked: { sessionId: body.sessionId, claimTakenOver: true } });
          return reply({ locked: { sessionId: body.sessionId } });
        }
        if (verb === 'listPendingOperations') return reply({ pendingOperations: { operations: [
          { operationId: 'one', description: 'Changing the password of the folder Finance was interrupted', kind: 'changePassword', phase: 'committing', parent: 'C:\\Fixtures', needsPassword: true },
          { operationId: 'two', description: 'Removing protection from the folder Finance was interrupted', kind: 'removeProtection', phase: 'quarantining', parent: 'C:\\Fixtures', needsPassword: true, lastError: 'VERIFICATION_FAILED' },
        ], unreadable: [{ path: 'broken.json', code: 'RECOVERY_REQUIRED', message: 'Invalid journal' }] } });
        if (verb === 'recover') { decisions.push(`${body.decision}${body.password ? ' with password' : ''}`); return reply({ recovered: { message: `Recovered with ${body.decision}` } }); }
        if (verb === 'listKnownItems') return reply({ knownItems: { items: [
          { displayName: 'Finance', launcher: 'C:\\Fixtures\\Finance.lwfolder', kind: 'directory', packageId: 'one' },
          { displayName: 'Passport.pdf', launcher: 'C:\\Fixtures\\Passport.pdf.lwfile', kind: 'file', packageId: 'two' },
        ] } });
        if (verb === 'listSessions') {
          if (scenario === 'auto-lock') return reply({ sessions: { sessions: [{ sessionId: 'session-1', packageId: 'one', displayName: name, launcher, autoLockAtUnix: Math.round(Date.now() / 1000) + 50 }] } });
          if (scenario === 'auto-lock-due') {
            // Due now. The controller then checks the session (still listed), sends a list it
            // had to cut, and only after that a whole list without it.
            const due = { sessionId: 'session-1', packageId: 'one', displayName: name, launcher, autoLockAtUnix: Math.round(Date.now() / 1000) - 1 };
            const calls = verbs.filter(entry => entry === 'listSessions').length;
            if (calls <= 2) return reply({ sessions: { sessions: [due] } });
            if (calls === 3) return reply({ sessions: { sessions: [], truncated: true } });
            return reply({ sessions: { sessions: [] } });
          }
          // 'lock-warning-unlocked': a notice about an item that's still unlocked here.
          if (scenario === 'lock-warning-unlocked') return reply({ sessions: { sessions: [{ sessionId: 'session-1', packageId: 'one', displayName: name, launcher: path, needsAttention: 'RECOVERY_REQUIRED' }] } });
          return reply({ sessions: { sessions: [{ packageId: 'one', needsAttention: 'OPEN_HANDLES' }] } });
        }
        if (verb === 'listLockNotices') {
          const listed = reply({ lockNotices: { notices } });
          // The controller adds a later lock's notice to the one shown, with a later time.
          if (scenario === 'lock-warning-newer' && notices[0]?.atUnix === 1) notices = [notice(`${notices[0].message} Finance ended without a clean lock.`, 2)];
          return listed;
        }
        if (verb === 'dismissLockNotice') {
          decisions.push(`dismissed ${body.packageId} at ${body.atUnix}`);
          // Only the notice that was shown.
          notices = notices.filter(kept => kept.packageId !== body.packageId || kept.atUnix !== body.atUnix);
          return reply({ lockNoticeDismissed: {} });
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

test('an item with Touch ID asks for the fingerprint at once and sends no password', async ({ page }) => {
  await start(page, 'touch-enrolled');
  await expect.poll(async () => (await state(page)).closed).toBe(true);
  const after = await state(page);
  expect(after.touchIdUnlocks).toEqual([{ path: 'C:\\Fixtures\\Finance.lwfolder', syncEdit: null }]);
  expect(after.passwordSent).toBe(false);
  expect(after.verbs).toEqual(['openProtectedItem']);
});

test('a window a lockwell:// URL opened waits for a click before it asks for Touch ID', async ({ page }) => {
  await start(page, 'touch-url');
  const trigger = page.getByRole('button', { name: 'Unlock with Touch ID' });
  await expect(trigger).toBeVisible();
  await expect(page.getByLabel('Password', { exact: true })).toBeVisible();
  // Any web page or program can send such a URL, so 1 touch must never be enough.
  await page.waitForTimeout(500);
  expect((await state(page)).touchIdUnlocks).toEqual([]);
  await trigger.click();
  await expect.poll(async () => (await state(page)).closed).toBe(true);
  expect((await state(page)).touchIdUnlocks).toEqual([{ path: 'C:\\Fixtures\\Finance.lwfolder', syncEdit: null }]);
  expect((await state(page)).passwordSent).toBe(false);
});

test('a cancelled Touch ID leaves the password and a second try', async ({ page }) => {
  await start(page, 'touch-cancel');
  await expect(page.getByText('Touch ID was cancelled. Try again, or enter the password.')).toBeVisible();
  await expect(page.getByRole('alert')).toHaveCount(0);
  await expect(page.getByLabel('Password', { exact: true })).toBeVisible();
  await page.getByRole('button', { name: 'Unlock with Touch ID' }).click();
  await expect.poll(async () => (await state(page)).closed).toBe(true);
  expect((await state(page)).touchIdUnlocks).toHaveLength(2);
});

test('with the setting on, the unlock offers Touch ID for next time and asks for it only when ticked', async ({ page }) => {
  await start(page, 'touch-offer');
  await expect(page.getByRole('button', { name: 'Unlock with Touch ID' })).toHaveCount(0);
  const offer = page.getByRole('checkbox', { name: 'Unlock this item with Touch ID next time' });
  await expect(offer).not.toBeChecked();
  await expect(offer).toHaveAttribute('aria-describedby', 'touch-id-note');
  await page.getByLabel('Password', { exact: true }).fill(' test passphrase ');
  await offer.check();
  await page.getByRole('button', { name: 'Unlock', exact: true }).click();
  await expect.poll(async () => (await state(page)).closed).toBe(true);
  expect((await state(page)).touchIdHeader).toBe('remember');
});

test('with the setting off, the unlock shows nothing about Touch ID', async ({ page }) => {
  await start(page, 'touch-off');
  await expect(page.getByLabel('Password', { exact: true })).toBeFocused();
  await expect(page.getByText('Touch ID', { exact: false })).toHaveCount(0);
});

test('settings offer Touch ID where it works and say what it costs', async ({ page }) => {
  await start(page, 'manage-touch');
  await page.getByRole('button', { name: 'Settings', exact: true }).click();
  const allow = page.getByRole('checkbox', { name: 'Allow unlocking with Touch ID on this Mac' });
  await expect(allow).not.toBeChecked();
  await expect(page.getByText('Anyone with a fingerprint on this Mac can then open those items without the password.', { exact: false })).toBeVisible();
  await allow.check();
  await page.getByRole('button', { name: 'Save settings' }).click();
  await expect(page.getByText('Settings saved.')).toBeVisible();
  expect((await state(page)).savedSettings?.touchIdUnlock).toBe(true);
});

test('on a Mac without macFUSE, the unlock offers to install it, then to turn it on, then asks for the password', async ({ page }) => {
  await start(page, 'fuse-missing');
  await expect(page.getByRole('heading', { name: 'Install macFUSE' })).toBeVisible();
  await expect(page.getByText('macOS asks for your password.', { exact: false })).toBeVisible();
  const install = page.getByRole('button', { name: 'Install macFUSE' });
  await expect(install).toBeFocused();
  await install.click();
  await expect(page.getByRole('heading', { name: 'Turn on macFUSE' })).toBeVisible();
  await expect(page.getByText('click the ⓘ button next to File System Extensions', { exact: false })).toBeVisible();
  await page.getByRole('button', { name: 'Open System Settings' }).click();
  await page.evaluate(() => (Reflect.get(window, 'enableFuse') as () => void)());
  await expect(page.getByLabel('Password', { exact: true })).toBeVisible({ timeout: 15000 });
  const after = await state(page);
  expect([after.fuseInstalls, after.settingsOpened]).toEqual([1, 1]);
});

test('a cancelled macFUSE install installs nothing and can be tried again', async ({ page }) => {
  await start(page, 'fuse-cancel');
  await page.getByRole('button', { name: 'Install macFUSE' }).click();
  await expect(page.getByText('macFUSE wasn’t installed. Install it when you’re ready.')).toBeVisible();
  await expect(page.getByRole('button', { name: 'Install macFUSE' })).toBeEnabled();
  await expect(page.getByRole('heading', { name: 'Install macFUSE' })).toBeVisible();
});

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
  // What a wrong password costs is said after one, not on every unlock.
  await expect(page.getByText('guessing offline', { exact: false })).toHaveCount(0);
  await password.fill(' test passphrase ');
  await page.getByRole('button', { name: 'Show or hide password' }).click();
  await expect(password).toHaveAttribute('type', 'text');
  await password.press('Enter');
  await expect(page.getByRole('alert')).toContainText('AUTH_FAILED_OR_KEY_METADATA_INVALID');
  await expect(page.getByText('That delay doesn’t stop someone with a copy of the encrypted files from guessing offline.', { exact: false })).toBeVisible();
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
  await expect(page.getByRole('button', { name: 'Cancel', exact: true })).toBeVisible();
  await expect(page.locator('.progress-panel h2')).toBeFocused();
  await page.evaluate(() => Reflect.get(window, 'commitFixture')());
  await expect(page.getByRole('button', { name: 'Cancel', exact: true })).toBeHidden();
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
  await expect(page.locator('#policy-note')).toHaveText('Backups and snapshots may still hold unencrypted copies.');
  await page.getByLabel('New password', { exact: true }).fill('test password 123');
  await page.getByLabel('Confirm password', { exact: true }).fill('test password 123');
  await page.getByRole('checkbox', { name: 'I’ve closed apps that are using this file, and I understand backups may still hold unencrypted copies.' }).check();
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
  await expect(page.locator('#policy-note')).toHaveText('Backups and snapshots may still hold unencrypted copies.');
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
  await page.getByLabel('Password', { exact: true }).fill('test password 123');
  await expect(page.getByLabel('Restored file name (optional)')).toBeVisible();
  // A name has at most 255 characters, so the request always fits 1 controller message.
  await expect(page.getByLabel('Restored file name (optional)')).toHaveAttribute('maxlength', '255');
  await page.getByRole('checkbox', { name: 'I understand the restored file won’t be encrypted.' }).check();
  await page.getByRole('radio', { name: 'Keep the encrypted copy' }).check();
  await page.getByRole('button', { name: 'Restore file' }).click();
  await expect(page.getByRole('heading', { name: 'File restored' })).toBeVisible();
  await expect(page.getByText('The other files from its unlocked folder are in C:\\Fixtures\\Passport.pdf.lockwell-extra-files', { exact: false })).toBeVisible();
  const after = await state(page);
  expect(after.restoreArgs).toEqual({ path: 'C:\\Fixtures\\Passport.pdf.lwfile', deletePackage: false, acknowledgedPlaintext: true });
  expect(after.wiped).toBe(true);
});

test('a name that can’t be restored is named under the error', async ({ page }) => {
  await start(page, 'restore-unsafe');
  await expect(page.getByRole('heading', { name: 'Remove protection' })).toBeVisible();
  await page.getByLabel('Password', { exact: true }).fill('test password 123');
  await page.getByRole('checkbox', { name: 'I understand the restored folder won’t be encrypted.' }).check();
  await page.getByRole('radio', { name: 'Keep the encrypted copy' }).check();
  await page.getByRole('button', { name: 'Restore folder' }).click();
  await expect(page.getByRole('alert')).toContainText('PATH_UNSAFE');
  await expect(page.getByRole('alert').getByText('Inside the item: Minutes/Meeting 12:08.txt', { exact: true })).toBeVisible();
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

test('the warning before an automatic lock says locked only once the session is gone from the whole list', async ({ page }) => {
  await start(page, 'auto-lock-due');
  await expect(page.getByText('Locking Finance…')).toBeVisible();
  const listed = async () => (await state(page)).verbs.filter(verb => verb === 'listSessions').length;
  // Still listed, then a list that was cut: neither says the item is locked.
  await expect.poll(listed, { timeout: 10_000 }).toBeGreaterThanOrEqual(3);
  await expect(page.getByText('Finance is locked.')).toHaveCount(0);
  await expect(page.getByText('Finance is locked.', { exact: true })).toBeVisible({ timeout: 10_000 });
  expect(await listed()).toBeGreaterThanOrEqual(4);
  expect((await state(page)).verbs).not.toContain('lock');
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

test('a lock that lost changes warns instead of the plain locked message', async ({ page }) => {
  await start(page, 'lock-lost');
  await expect(page.getByRole('heading', { name: 'Folder locked' })).toBeVisible();
  await expect(page.getByText('Finance is locked, but the last changes to 2 files didn’t reach storage', { exact: false })).toBeVisible();
  await expect(page.getByText('Finance is locked.', { exact: true })).toHaveCount(0);
  await expect(page.getByRole('button', { name: 'OK' })).toBeFocused();
  expect((await state(page)).lockedMessages).toEqual([]);
  await page.getByRole('button', { name: 'OK' }).click();
  await expect.poll(async () => (await state(page)).closed).toBe(true);
});

test('the notice of a lock nobody asked for shows until OK, then is dismissed', async ({ page }) => {
  await start(page, 'lock-warning');
  await expect(page.getByRole('heading', { name: 'Folder locked' })).toBeVisible();
  await expect(page.getByText("Finance was locked, but the last changes to 2 files couldn't be saved.")).toBeVisible();
  await page.getByRole('button', { name: 'OK' }).click();
  await expect.poll(async () => (await state(page)).closed).toBe(true);
  expect((await state(page)).decisions).toEqual(['dismissed one at 1']);
  expect((await state(page)).verbs).toEqual(['listLockNotices', 'listSessions', 'dismissLockNotice', 'listLockNotices', 'listSessions']);
});

test('a notice about an item that’s still unlocked doesn’t say it’s locked', async ({ page }) => {
  await start(page, 'lock-warning-unlocked');
  await expect(page.getByRole('heading', { name: 'Folder needs attention' })).toBeVisible();
  await expect(page.getByRole('heading', { name: 'Folder locked' })).toHaveCount(0);
  await page.getByRole('button', { name: 'OK' }).click();
  await expect.poll(async () => (await state(page)).closed).toBe(true);
});

test('a notice that a later lock added to while it was shown isn’t dismissed unseen', async ({ page }) => {
  await start(page, 'lock-warning-newer');
  await expect(page.getByText("Finance was locked, but the last changes to 2 files couldn't be saved.", { exact: true })).toBeVisible();
  await page.getByRole('button', { name: 'OK' }).click();
  // OK dismissed only the notice shown. The newer one shows next.
  await expect(page.getByText('Finance ended without a clean lock.', { exact: false })).toBeVisible();
  expect((await state(page)).closed).toBe(false);
  await page.getByRole('button', { name: 'OK' }).click();
  await expect.poll(async () => (await state(page)).closed).toBe(true);
  expect((await state(page)).decisions).toEqual(['dismissed one at 1', 'dismissed one at 2']);
});

// Lock now asked for again, after the item was unlocked since the first request said it was
// already locked: the idle page runs afresh and locks it.
test('a dialog asked for again runs afresh when it’s idle', async ({ page }) => {
  await start(page, 'lock-again');
  await expect(page.getByRole('heading', { name: 'Folder already locked' })).toBeVisible();
  // As desktop.rs runs it: the page reloads itself, after this call returns.
  await page.evaluate(() => { window.setTimeout(() => (Reflect.get(window, 'lockwellAgain') as () => void)(), 0); });
  await expect.poll(async () => (await state(page).catch(() => undefined))?.lockedMessages).toEqual(['Finance']);
  const after = await state(page);
  expect(after.loads).toBe(2);
  expect(after.verbs).toEqual(['inspectItem', 'lock']);
  // While the message box is open the page waits for it, so it doesn't run again.
  await page.evaluate(() => (Reflect.get(window, 'lockwellAgain') as () => void)());
  await page.waitForTimeout(300);
  expect((await state(page)).loads).toBe(2);
});

test('a dialog asked for again doesn’t interrupt a password being typed', async ({ page }) => {
  await start(page, 'unlock');
  const password = page.getByLabel('Password', { exact: true });
  await password.fill('half a pass');
  await page.evaluate(() => (Reflect.get(window, 'lockwellAgain') as () => void)());
  await page.waitForTimeout(300);
  await expect(password).toHaveValue('half a pass');
  expect((await state(page)).loads).toBe(1);
});

test('a lockwell:// URL for an item that’s unlocked already only shows it after a click', async ({ page }) => {
  await start(page, 'url-unlocked');
  await expect(page.getByRole('heading', { name: 'Folder unlocked' })).toBeVisible();
  await expect(page.getByText('Finance is already unlocked.')).toBeVisible();
  await expect(page.getByRole('button', { name: 'Close' })).toBeFocused();
  // Reopening it would show its files and reset its idle time: nothing happens without a click.
  await page.waitForTimeout(300);
  expect((await state(page)).verbs).toEqual(['inspectItem']);
  await page.getByRole('button', { name: 'Show folder' }).click();
  await expect.poll(async () => (await state(page)).closed).toBe(true);
  expect((await state(page)).verbs).toEqual(['inspectItem', 'openProtectedItem']);
});

test('a lock notice window with nothing to show closes', async ({ page }) => {
  await start(page, 'lock-warning-none');
  await expect.poll(async () => (await state(page)).closed).toBe(true);
  expect((await state(page)).verbs).toEqual(['listLockNotices', 'listSessions']);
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
  await page.getByRole('button', { name: 'Review Changing the password of the folder Finance was interrupted' }).click();
  await expect(page.getByLabel('Original password', { exact: true })).toBeVisible();
  await expect(page.getByLabel('Replacement password', { exact: true })).toBeVisible();
});

test('an interrupted package deletion can keep the package or continue, and Escape goes back', async ({ page }) => {
  await start(page, 'recovery');
  const review = () => page.getByRole('button', { name: 'Review Removing protection from the folder Finance was interrupted' }).click();
  await expect(page.getByText('The last try stopped with VERIFICATION_FAILED.')).toBeVisible();
  await review();
  await expect(page.getByText('Keep the encrypted copy to finish the restore', { exact: false })).toBeVisible();
  await expect(page.getByText('Last error: VERIFICATION_FAILED')).toBeVisible();
  const keep = page.getByRole('button', { name: 'Keep the encrypted copy' });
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
  await page.getByLabel('Password', { exact: true }).fill('test password 123');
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
  await expect(page.getByText('Folder · Still unlocked, needs attention', { exact: true })).toBeVisible();
  // Not unlocked here: the controller's view of its launcher says what it's doing.
  await expect(page.getByText('File · Unlocked on another device')).toBeVisible();
  await expect(page.getByRole('button', { name: 'Lock now Passport.pdf', exact: true })).toBeDisabled();
  await page.getByRole('button', { name: 'Unlock Passport.pdf', exact: true }).click();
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
  await page.getByRole('button', { name: 'Show Finance', exact: true }).click();
  expect((await state(page)).opened).toEqual({ action: 'open', path: 'C:\\Fixtures\\Finance.lwfolder' });
  await page.getByRole('button', { name: 'Settings', exact: true }).click();
  await expect(page.getByRole('definition').filter({ hasText: 'Not found' }).first()).toBeVisible();
  // Stored on, but it can't take effect here: shown off and never saved.
  const sessionLock = page.getByRole('checkbox', { name: 'Lock items after my computer sleeps' });
  await expect(sessionLock).toBeDisabled();
  await expect(sessionLock).not.toBeChecked();
  const keep = page.getByRole('checkbox', { name: 'Keep the original after locking' });
  await expect(keep).not.toBeChecked();
  // The disclaimer is there before the setting is turned on, not only after.
  await expect(page.locator('#keep-original-note')).toBeVisible();
  await expect(keep).toHaveAttribute('aria-describedby', 'keep-original-note');
  await expect(page.locator('#keep-original-note')).toHaveText("Lockwell won't delete the original. It stays unprotected next to the locked copy. Anyone who can open it can read your files until you delete it yourself.");
  await keep.check();
  // Shown in minutes, saved in seconds.
  await expect(page.getByRole('spinbutton')).toHaveValue('5');
  await page.getByRole('spinbutton').fill('10');
  const sync = page.getByRole('combobox', { name: 'Items in sync folders (OneDrive, Dropbox and others)' });
  await expect(sync).toHaveValue('readOnly');
  await sync.selectOption('ask');
  await page.getByRole('button', { name: 'Save settings' }).click();
  await expect(page.getByText('Settings saved.')).toBeVisible();
  const after = await state(page);
  expect(after.settingsSaved).toBe(true);
  expect(after.savedSettings).toEqual({ idleTimeoutSecs: 600, keepOriginal: true, syncFolders: 'ask' });
});

test('a page that reports lost changes isn’t run again when the dialog is asked for again', async ({ page }) => {
  await start(page, 'lock-lost');
  const warning = page.getByText('the last changes to 2 files didn’t reach storage', { exact: false });
  await expect(warning).toBeVisible();
  // The controller keeps no copy of this warning, so running the page again would lose it.
  await page.evaluate(() => (Reflect.get(window, 'lockwellAgain') as () => void)());
  await page.waitForTimeout(300);
  expect((await state(page)).loads).toBe(1);
  await expect(warning).toBeVisible();
});

test('a short or mismatched new password is caught in the form, which keeps the user’s choices', async ({ page }) => {
  await start(page, 'protect-keep');
  const password = page.getByLabel('New password', { exact: true });
  const confirmation = page.getByLabel('Confirm password', { exact: true });
  await expect(password).toHaveAccessibleDescription(/At least 12 characters/);
  await password.fill('short');
  await confirmation.fill('short');
  await page.getByRole('checkbox').check();
  await page.getByRole('button', { name: 'Lock folder' }).click();
  await expect(page.getByRole('alert')).toHaveText('Use at least 12 characters. This password has 5.');
  await expect(password).toBeFocused();
  await expect(page.getByRole('radio', { name: 'Keep the original' })).toBeChecked();
  await password.fill('long enough password');
  await confirmation.fill('long enough passw0rd');
  await page.getByRole('button', { name: 'Lock folder' }).click();
  await expect(page.getByRole('alert')).toHaveText('The passwords don’t match. Type them again.');
  await expect(confirmation).toBeFocused();
  await expect(confirmation).toHaveValue('');
  await expect(password).toHaveValue('long enough password');
  // Nothing was sent, and the folder wasn't scanned again.
  expect((await state(page)).verbs).toEqual(['preflightProtect', 'getSettings']);
});

test('a request the controller turns down before it starts stays in the form', async ({ page }) => {
  await start(page, 'protect-refused');
  await page.getByLabel('New password', { exact: true }).fill('test password 123');
  await page.getByLabel('Confirm password', { exact: true }).fill('test password 123');
  await page.getByRole('checkbox').check();
  await page.getByRole('button', { name: 'Lock folder' }).click();
  await expect(page.getByRole('alert')).toContainText('The reminder can’t contain the password.');
  await expect(page.getByRole('heading', { name: 'Lock Finance' })).toBeVisible();
  await expect(page.getByRole('radio', { name: 'Delete the original after verification' })).toBeChecked();
  await expect(page.getByLabel('New password', { exact: true })).toBeFocused();
  const after = await state(page);
  expect(after.verbs).toEqual(['preflightProtect', 'getSettings', 'protectFolder']);
  expect(after.wiped).toBe(true);
});

test('keyboard focus stays where the user was when the main window is built again', async ({ page }) => {
  await page.setViewportSize({ width: 1060, height: 690 });
  await start(page, 'manage');
  await expect(page.getByRole('heading', { name: 'Protected items' })).toBeFocused();
  await page.getByRole('button', { name: 'Recovery', exact: true }).focus();
  await page.keyboard.press('Enter');
  await expect(page.getByRole('heading', { name: 'Recovery', exact: true })).toBeVisible();
  await expect(page.getByRole('button', { name: 'Recovery', exact: true })).toBeFocused();
  await page.getByRole('button', { name: 'Protected items', exact: true }).click();
  await page.getByRole('button', { name: 'Refresh' }).focus();
  await page.keyboard.press('Enter');
  await expect(page.getByRole('button', { name: 'Refresh' })).toBeFocused();
});

test('a lock that finds another device took the item over warns and stays until OK', async ({ page }) => {
  await start(page, 'lock-taken');
  await expect(page.getByRole('heading', { name: 'Folder locked' })).toBeVisible();
  await expect(page.getByText('Finance is locked, but another device had taken it over before.', { exact: false })).toBeVisible();
  expect((await state(page)).lockedMessages).toEqual([]);
  await page.evaluate(() => (Reflect.get(window, 'lockwellAgain') as () => void)());
  await page.waitForTimeout(300);
  expect((await state(page)).loads).toBe(1);
  await page.getByRole('button', { name: 'OK' }).click();
  await expect.poll(async () => (await state(page)).closed).toBe(true);
});
