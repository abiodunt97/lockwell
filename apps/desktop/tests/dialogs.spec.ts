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
  recoveryOpened: number;
  cleared: Array<Record<string, unknown>>;
  inspected: string[];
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
    let recoveryOpened = 0;
    // 'claim-*' and 'restore-busy': something holds the item until it's cleared. Each clear is
    // kept, to check what was sent.
    const cleared: Array<Record<string, unknown>> = [];
    const inspected: string[] = [];
    const now = Math.floor(Date.now() / 1000);
    const record = (purpose: string, deviceLabel: string) => ({ held: { record: { schemaVersion: 1, token: 'ab'.repeat(32), purpose, appVersion: '0.1.0', createdAtUnix: now - 7500, deviceLabel } } });
    const leftovers = ['C:\\Fixtures\\.lockwell-data\\.deleting-3f2c9a', 'C:\\Fixtures\\Finance.lockwell-restoring-3f2c9a', 'C:\\Fixtures\\Finance.lockwell-retired-3f2c9a'];
    const claims: Record<string, object> = {
      'claim-here': { claim: record('session', 'DESK-01'), thisDevice: true, lastSeenUnix: now - 7300 },
      'claim-away': { claim: record('session', 'Laptop'), lastSeenUnix: now - 40 },
      'claim-cutoff': { claim: record('maintenance', 'Old PC'), interruptedOperation: { operationId: 'cut', kind: 'changePassword', phase: 'committing', elsewhere: true } },
      'claim-leftovers': { claim: { free: {} }, interruptedOperation: { operationId: 'cut', kind: 'removeProtection', phase: 'publishing', elsewhere: true }, leftovers },
      'claim-damaged': { claim: { incomplete: {} }, damagedMarker: 'the marker is empty' },
    };
    const holder = scenario === 'restore-busy' ? 'claim-away' : Object.keys(claims).find(name => scenario.startsWith(name));
    const held = () => holder !== undefined && !cleared.length;
    const busy = (message: string) => Promise.reject({ code: 'ITEM_BUSY', message, userAction: 'This item is in use or being changed on this or another device. Try again later.' });
    const recover = (message: string) => Promise.reject({ code: 'RECOVERY_REQUIRED', message, userAction: 'This item needs recovery before it can be used.' });
    let refusals = 0;
    // The keep-original setting: on, off, or a getSettings that fails.
    let keepOriginal: boolean | undefined = scenario.includes('keep') ? true : scenario === 'protect' || scenario === 'protect-many' ? undefined : false;
    const win = window as unknown as Record<string, unknown>;
    // How many times the page loaded in this tab: a dialog asked for again reloads itself.
    const loads = Number(sessionStorage.getItem('loads') ?? '0') + 1;
    sessionStorage.setItem('loads', String(loads));
    // The kept lock notices. 'lock-warning-newer': a later lock adds to the notice while it's shown.
    const notice = (message: string, atUnix: number) => ({ packageId: 'one', launcher: path, displayName: name, message, atUnix });
    let notices = scenario.startsWith('lock-warning') && scenario !== 'lock-warning-none' ? [notice(scenario === 'lock-warning-claim' ? `${name}’s drive went away. Check the item’s files, then clear its claim with lockwell recover-claim "${path}" to open it again.` : `${name} was locked, but the last changes to 2 files couldn't be saved.`, 1)] : [];
    win.enableFuse = () => { fuse.enabled = true; };
    win.testState = () => ({
      closed, passwordSent, settingsSaved, opened, verbs, decisions, lockedMessages, savedSettings, protectArgs, restoreArgs, touchIdUnlocks, touchIdHeader, fuseInstalls, settingsOpened, loads, recoveryOpened, cleared, inspected,
      bytesRequests: bodies.length,
      wiped: bodies.every(body => body.every(byte => byte === 0)),
    });
    const action = scenario === 'claim-away-row' ? 'claim' : scenario === 'claim-here-lock' ? 'lock' : scenario === 'protect-file' || scenario === 'protect-file-keep' ? 'protectFile' : scenario.startsWith('protect') ? 'protect'
      : scenario === 'reminder' ? 'reminder' : scenario.startsWith('lock-warning') ? 'lockWarning' : scenario.startsWith('lock') ? 'lock' : scenario.startsWith('restore') ? 'restore' : ['recovery', 'manage'].includes(scenario) ? scenario : ['manage-touch', 'manage-live', 'manage-down', 'manage-about-fails', 'manage-claims', 'manage-long'].includes(scenario) ? 'manage' : 'open';
    const settings = () => ({ lockOnSessionLock: true, sessionEventsSupported: false, keepOriginal: keepOriginal ?? false, touchIdUnlock: false });
    win.__TAURI_INTERNALS__ = {
      transformCallback(callback: (payload: unknown) => void) { callbacks.set(++next, callback); return next; },
      unregisterCallback(id: number) { callbacks.delete(id); },
      invoke(command: string, args: unknown, options?: { headers?: Record<string, string> }) {
        // 'touch-url' and 'url-unlocked': a lockwell:// URL asked for the window.
        if (command === 'boot') return Promise.resolve(['touch-url', 'url-unlocked'].includes(scenario) ? { action, path, fromUrl: true } : { action, path });
        if (command === 'close_dialog') { closed = true; return Promise.resolve(); }
        if (command === 'open_dialog') { opened = args; return Promise.resolve(); }
        if (command === 'open_recovery') { recoveryOpened += 1; return Promise.resolve(); }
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
        if (command === 'about') return Promise.resolve({ version: '1.2.3', source: 'https://github.com/abiodunt97/lockwell/tree/v1.2.3' });
        // 'manage-about-fails': the browser couldn't be started.
        if (command === 'open_web_page') {
          opened = args;
          return scenario === 'manage-about-fails' ?Promise.reject({ code: 'DEPENDENCY_MISSING', message: 'no file opener was found' }) : Promise.resolve();
        }
        if (command !== 'controller' || !(args instanceof Uint8Array)) throw Error('Controller requests must be bytes');
        // Read the request now: the page zeroes the bytes as soon as invoke returns.
        bodies.push(args);
        const [verb, body] = Object.entries(JSON.parse(new TextDecoder().decode(args)) as Record<string, Record<string, unknown>>)[0];
        verbs.push(verb);
        const channel = Number(String(options?.headers?.['Lockwell-Events'] ?? '').replace('__CHANNEL__:', ''));
        const callback = callbacks.get(channel);
        const reply = (value: unknown) => { callback?.({ index: 0, end: true }); return Promise.resolve(value); };
        // 'slow': a controller that's just starting, and doesn't answer yet.
        if (scenario === 'slow') return new Promise(() => undefined);
        if (verb === 'inspectClaim') {
          // 'recover': the unfinished operation is this computer's, so Recovery finishes it.
          if (scenario === 'recover') return recover('changePassword operation one on Finance didn’t finish on this computer (phase committing). Nothing was cleared');
          return reply({ claimInspected: { launcher, displayName: name, packageId: 'one', description: 'claimed', ...(held() ? claims[holder!] : { claim: { free: {} } }) } });
        }
        if (verb === 'inspectConversionClaim') {
          inspected.push(String(body.path));
          if (scenario === 'protect-stopped') return recover('protect operation one in C:\\Fixtures didn’t finish on this computer (phase retired). Nothing was cleared');
          return reply({ conversionClaimInspected: { folder: 'C:\\Fixtures', description: 'claimed for a conversion', claim: cleared.length ? { free: {} } : record('conversion', 'Laptop') } });
        }
        if (verb === 'clearStaleClaim' || verb === 'clearConversionClaim') {
          refusals += 1;
          const written = (age: number) => busy(`the claim on Finance was written ${age} seconds ago, so a device may be using the item right now. Nothing was cleared`);
          // '-recent': written moments ago, then left alone. '-live': a device writes it again.
          if (scenario.endsWith('-recent') && refusals === 1) return written(20);
          if (scenario.endsWith('-live')) return written(refusals === 1 ? 20 : 9);
          if (scenario.endsWith('-changed')) return busy('the claim changed since it was shown. Nothing was cleared');
          cleared.push({ verb, ...body });
          return reply(verb === 'clearStaleClaim' ? { claimCleared: { launcher, displayName: name, packageId: 'one', cleared: true } } : { conversionClaimCleared: { folder: 'C:\\Fixtures', cleared: true } });
        }
        if (verb === 'openProtectedItem' && scenario === 'recover') return recover('finish the pending operation before opening the item');
        if (verb === 'openProtectedItem' && held()) {
          return 'interruptedOperation' in claims[holder!] || 'damagedMarker' in claims[holder!] ? recover('finish the pending operation before opening the item') : busy('claimed for an unlock session by device ‘DESK-01’ with Lockwell 0.1.0');
        }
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
          // Opening an item that's unlocked already shows it again.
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
          if (scenario === 'restore-busy') return busy('claimed for an unlock session by device ‘Laptop’ with Lockwell 0.1.0');
          // 'restore-damaged': 1 damaged file stops the restore, until it may be left out.
          if (scenario === 'restore-damaged') {
            restoreArgs = { ...body };
            callback?.({ index: 0, message: { operationStarted: { operationId: 'one', kind: 'removeProtection' } } });
            callback?.({ index: 1, message: { progress: { operationId: 'one', progress: { phase: 'verifying', filesDone: 1, filesTotal: 8, bytesDone: 1000, bytesTotal: 2048 } } } });
            if (!body.skipDamaged) return Promise.reject({ code: 'VERIFICATION_FAILED', message: 'engine: a file can’t be decrypted', userAction: 'The encrypted copy didn’t match the original. Nothing was deleted. Try again.', entry: '2025/Statements/March.pdf' });
            return Promise.resolve({ protectionRemoved: { restored: 'C:\\Fixtures\\Finance back', package: { retained: { launcher } }, damaged: { total: 12, names: ['2025/Statements/March.pdf', '2025/Statements/April.pdf'] } } });
          }
          // 'restore-unsafe': a name in the item that can't be restored, named by the engine.
          if (scenario === 'restore-unsafe') return Promise.reject({ code: 'PATH_UNSAFE', message: 'engine: a name contains a character that isn’t allowed on every platform', userAction: 'Remove or rename them and try again.', entry: 'Minutes/Meeting 12:08.txt' });
          return reply({ protectionRemoved: { restored: 'C:\\Fixtures\\Passport.pdf', extraFiles: 'C:\\Fixtures\\Passport.pdf.lockwell-extra-files', package: { retained: { launcher } } } });
        }
        if (verb === 'preflightProtect') {
          const many = scenario === 'protect-many';
          // As crates/storage/src/scan.rs words them (describe_warnings).
          const attributes = ["'Archive/2019/Statement (final).pdf' is read-only, but the protected copy doesn't keep that, so it comes back writable after restore", "The hidden or system attribute on 12 items won't be kept: 'desktop.ini', 'Archive/2019/Scans/Thumbs.db', 'Archive/.settings' and 9 more"];
          const warnings = scenario === 'protect-attributes' ? attributes : many ? ['First warning', 'Second warning', 'Third warning', 'Fourth warning', 'Fifth warning'] : ['Read-only files will lose that attribute'];
          return reply({ preflight: { name: 'Finance', source: path, kind, files: 8, bytes: 2048, availableBytes: 100000, requiredBytes: 4000, parent: 'C:\\Fixtures', warnings, warningsTotal: many ? 120 : warnings.length } });
        }
        if (verb === 'protectFolder') {
          protectArgs = { path: body.path, keepOriginal: body.keepOriginal, acknowledgedQuiescence: body.acknowledgedQuiescence };
          // 'protect-claim': a lock that stopped left its claim on the folder.
          if (scenario === 'protect-claim' && !cleared.length) return busy('another protect is running in this folder (claimed for a conversion by device ‘Laptop’)');
          callback?.({ index: 0, message: { operationStarted: { operationId: 'one', kind: 'protect' } } });
          // 'protect-refused': the controller turns the request down before it starts work.
          if (scenario === 'protect-refused') return Promise.reject({ code: 'INVALID_SELECTION', message: 'The reminder can’t contain the password.' });
          // As the controller does once it has checked the request.
          callback?.({ index: 1, message: { progress: { operationId: 'one', progress: { phase: 'enumerating', filesDone: 0, filesTotal: 0, bytesDone: 0, bytesTotal: 0 } } } });
          // 'protect-stopped': it failed after the original was renamed. The message says where it is.
          if (scenario === 'protect-stopped') return recover('The original is at C:\\Fixtures\\Finance.lockwell-retired-one, and it isn’t encrypted. The encrypted copy couldn’t be checked.');
          // 'protect-changed': files changed meanwhile, so part of the original was kept.
          if (scenario === 'protect-changed') return reply({ protected: { launcher, original: { retained: { path: 'C:\\Fixtures\\Finance.lockwell-retired-3f2c9a', changed: '2 files in the folder changed while Lockwell was working, so they were kept: Budget.xlsx and Notes.docx.' } } } });
          win.commitFixture = () => callback?.({ index: 2, message: { progress: { operationId: 'one', progress: { phase: 'finalising', filesDone: 2, filesTotal: 8, bytesDone: 1000, bytesTotal: 2048 } } } });
          const original = body.keepOriginal ? { retained: { path: 'C:\\Fixtures\\Retained' } } : { deleted: {} };
          return new Promise(resolve => { win.finishFixture = () => resolve({ protected: { launcher, original } }); });
        }
        if (verb === 'inspectItem') {
          inspected.push(String(body.path));
          if (scenario === 'claim-here-lock') return reply({ item: { displayName: name, launcher, kind, packageId: 'one', claim: { state: 'held', purpose: 'session', thisDevice: true, description: 'unlocked by DESK-01' } } });
          if (scenario === 'manage-claims') {
            const item = /([^\\]+)\.lwfolder$/.exec(String(body.path))![1];
            const facts: Record<string, object> = {
              Left: { claim: { state: 'held', purpose: 'session', thisDevice: true } },
              Laptop: { claim: { state: 'held', purpose: 'session' } },
              Cut: { claim: { state: 'free' }, pendingOperation: { operationId: 'cut', kind: 'changePassword', phase: 'committing', elsewhere: true } },
              // Held at the first look, and not any more at the next.
              Soon: { claim: { state: inspected.filter(path => path === body.path).length === 1 ? 'held' : 'free', purpose: 'session' } },
            };
            if (item === 'Damaged') return recover('the operation marker can’t be read. If no device is changing this item, clear the damaged marker with lockwell recover-claim');
            return reply({ item: { displayName: item, launcher: body.path, kind, packageId: item, ...facts[item] } });
          }
          // 'lock-again': the item was unlocked after the first page said it's already locked.
          const unlocked = ['lock', 'lock-fails', 'lock-lost', 'lock-taken', 'lock-file', 'url-unlocked'].includes(scenario) || (scenario === 'lock-again' && loads > 1);
          if (unlocked) return reply({ item: { displayName: name, launcher, kind, packageId: 'one', unlockedSession: 'session-1', claim: { state: 'held' } } });
          if (scenario === 'lock-busy') return reply({ item: { displayName: name, launcher, kind, claim: { state: 'held', description: 'claimed for maintenance by a device without a label' } } });
          // The main window checks each item that isn't unlocked here: the file is open on another device.
          if (['manage', 'manage-live'].includes(scenario) && String(body.path).endsWith('.lwfile')) return reply({ item: { displayName: 'Passport.pdf', launcher: body.path, kind: 'file', packageId: 'two', claim: { state: 'held', purpose: 'session', description: 'unlocked by Laptop' } } });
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
        if (verb === 'listKnownItems') {
          const listed = scenario === 'manage-claims' ? ['Left', 'Laptop', 'Cut', 'Damaged', 'Soon'] : scenario === 'manage-long' ? Array.from({ length: 40 }, (_, index) => `Item ${index + 1}`) : [];
          if (listed.length) return reply({ knownItems: { items: listed.map(item => ({ displayName: item, launcher: `C:\\Fixtures\\${item}.lwfolder`, kind: 'directory', packageId: item })), truncated: false } });
          const items = [
            { displayName: 'Finance', launcher: 'C:\\Fixtures\\Finance.lwfolder', kind: 'directory', packageId: 'one' },
            { displayName: 'Passport.pdf', launcher: 'C:\\Fixtures\\Passport.pdf.lwfile', kind: 'file', packageId: 'two' },
          ];
          // 'manage-live': a folder locked elsewhere shows up from the second look on.
          if (scenario === 'manage-live' && verbs.filter(entry => entry === 'listKnownItems').length > 1) items.push({ displayName: 'Tax returns', launcher: 'C:\\Fixtures\\Tax returns.lwfolder', kind: 'directory', packageId: 'three' });
          return reply({ knownItems: { items } });
        }
        if (verb === 'listSessions') {
          if (['manage-claims', 'manage-long', 'lock-warning-claim'].includes(scenario)) return reply({ sessions: { sessions: [] } });
          // 'manage-down': the controller stops answering after the first look, for 3 looks.
          if (scenario === 'manage-down') {
            const looks = verbs.filter(entry => entry === 'listSessions').length;
            if (looks >= 2 && looks <= 4) return Promise.reject({ code: 'INTERNAL', message: 'The controller isn’t running.' });
            return reply({ sessions: { sessions: [] } });
          }
          // 'manage-live': Finance is unlocked for the first 2 looks, then locked elsewhere.
          if (scenario === 'manage-live') {
            const looks = verbs.filter(entry => entry === 'listSessions').length;
            return reply({ sessions: { sessions: looks <= 2 ? [{ sessionId: 'session-1', packageId: 'one', displayName: 'Finance', launcher: 'C:\\Fixtures\\Finance.lwfolder', kind: 'directory' }] : [] } });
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
        if (verb === 'updateSettings') {
          savedSettings = body;
          settingsSaved = true;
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
  // Reopening it would show its files: nothing happens without a click.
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
  // There's nothing to lock here, so that key leads to what holds the item instead.
  await expect(page.getByRole('button', { name: 'Lock now Passport.pdf', exact: true })).toHaveCount(0);
  await page.getByRole('button', { name: 'Review Passport.pdf', exact: true }).click();
  expect((await state(page)).opened).toEqual({ action: 'claim', path: 'C:\\Fixtures\\Passport.pdf.lwfile' });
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
  // There's no idle timer to set: an unlocked item stays unlocked until it's locked.
  await expect(page.getByRole('spinbutton')).toHaveCount(0);
  const sync = page.getByRole('combobox', { name: 'Items in sync folders (OneDrive, Dropbox and others)' });
  await expect(sync).toHaveValue('readOnly');
  await sync.selectOption('ask');
  await page.getByRole('button', { name: 'Save settings' }).click();
  await expect(page.getByText('Settings saved.')).toBeVisible();
  const after = await state(page);
  expect(after.settingsSaved).toBe(true);
  expect(after.savedSettings).toEqual({ keepOriginal: true, syncFolders: 'ask' });
});

test('settings show the version, the licence and where the source code is, as the AGPL asks', async ({ page }) => {
  await page.setViewportSize({ width: 1060, height: 690 });
  await start(page, 'manage');
  await page.getByRole('button', { name: 'Settings', exact: true }).click();
  const about = page.locator('section.about');
  await expect(about.getByRole('heading', { name: 'About Lockwell' })).toBeVisible();
  await expect(about.getByRole('definition').getByText('1.2.3', { exact: true })).toBeVisible();
  await expect(about.getByText('github.com/abiodunt97/lockwell/tree/v1.2.3', { exact: true })).toBeVisible();
  await expect(about.getByText('GNU AGPL, version 3 or later')).toBeVisible();
  await expect(about.getByText(/^Copyright 2026 /)).toBeVisible();
  await expect(about.getByText(/It comes with no warranty\.$/)).toBeVisible();
  // The page names the page to open, never an address.
  await about.getByRole('button', { name: 'Read the licence' }).click();
  await expect.poll(async () => (await state(page)).opened).toEqual({ page: 'licence' });
  await about.getByRole('button', { name: 'Get the source code' }).click();
  await expect.poll(async () => (await state(page)).opened).toEqual({ page: 'source' });
});

test('the About section says so when the browser can’t be started', async ({ page }) => {
  await page.setViewportSize({ width: 1060, height: 690 });
  await start(page, 'manage-about-fails');
  await page.getByRole('button', { name: 'Settings', exact: true }).click();
  const about = page.locator('section.about');
  await about.getByRole('button', { name: 'Get the source code' }).click();
  await expect(about.getByRole('alert')).toContainText('DEPENDENCY_MISSING');
  // The address stays on screen to copy by hand.
  await expect(about.getByText('github.com/abiodunt97/lockwell/tree/v1.2.3', { exact: true })).toBeVisible();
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

test('a mismatched new password is caught in the form, which keeps the user’s choices, and any length is allowed', async ({ page }) => {
  await start(page, 'protect-keep');
  const password = page.getByLabel('New password', { exact: true });
  const confirmation = page.getByLabel('Confirm password', { exact: true });
  // Advice, not a rule: a password's strength is the user's choice.
  await expect(password).toHaveAccessibleDescription('A few unrelated words make a strong one.');
  await password.fill('x');
  await confirmation.fill('y');
  await page.getByRole('checkbox').check();
  await page.getByRole('button', { name: 'Lock folder' }).click();
  await expect(page.getByRole('alert')).toHaveText('The passwords don’t match. Type them again.');
  await expect(confirmation).toBeFocused();
  await expect(confirmation).toHaveValue('');
  await expect(password).toHaveValue('x');
  await expect(page.getByRole('radio', { name: 'Keep the original' })).toBeChecked();
  // Nothing was sent, and the folder wasn't scanned again.
  expect((await state(page)).verbs).toEqual(['preflightProtect', 'getSettings']);
  // A 1-character password that matches is the user's choice, and it's sent.
  await confirmation.fill('x');
  await page.getByRole('button', { name: 'Lock folder' }).click();
  await expect.poll(async () => (await state(page)).verbs).toContain('protectFolder');
  expect((await state(page)).protectArgs).toMatchObject({ path: 'C:\\Fixtures\\Finance', keepOriginal: true });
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

test('the item list keeps up with locks made elsewhere, and keeps the search and the keyboard place', async ({ page }) => {
  await page.setViewportSize({ width: 1060, height: 690 });
  await page.clock.install();
  await start(page, 'manage-live');
  await expect(page.getByText('Folder · Unlocked', { exact: true })).toBeVisible();
  await expect(page.getByRole('button', { name: 'Lock all' })).toBeVisible();
  const change = page.getByRole('button', { name: 'Change password Finance', exact: true });
  await change.focus();
  // Finance is locked from Explorer: the list says so within seconds, without a reload.
  await page.clock.runFor(4500);
  await expect(page.getByText('Folder · Locked', { exact: true })).toBeVisible();
  await expect(page.getByRole('button', { name: 'Lock now Finance', exact: true })).toBeDisabled();
  await expect(page.getByRole('button', { name: 'Lock all' })).toBeHidden();
  await expect(change).toBeFocused();
  // A folder locked elsewhere shows up, and what the user typed in the search stays.
  const search = page.getByRole('searchbox', { name: 'Search items' });
  await search.fill('tax');
  await expect(page.getByText('No items match this search.')).toBeVisible();
  await page.clock.runFor(10_500);
  await expect(page.getByRole('heading', { name: 'Tax returns' })).toBeVisible();
  await expect(search).toHaveValue('tax');
  expect((await state(page)).loads).toBe(1);
});

test('the item list says it may be out of date while Lockwell isn’t answering', async ({ page }) => {
  await page.setViewportSize({ width: 1060, height: 690 });
  await page.clock.install();
  await start(page, 'manage-down');
  await expect(page.getByRole('heading', { name: 'Finance' })).toBeVisible();
  const notice = page.getByText('this list may be out of date', { exact: false });
  await page.clock.runFor(4500);
  await expect(notice).toBeHidden();
  await page.clock.runFor(2000);
  await expect(notice).toBeVisible();
  await page.clock.runFor(2000);
  await expect(notice).toBeHidden();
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

// The windows' real sizes (show_from in src-tauri/src/desktop.rs).
const UNLOCK = { width: 468, height: 400 };
const ITEM = { width: 492, height: 545 };
const PROTECT = { width: 560, height: 710 };
const MAIN = { width: 1056, height: 690 };

const tick = (page: Page, label: RegExp) => page.getByRole('checkbox', { name: label }).check();

test('an item left unlocked on this computer goes to the page that clears its claim, then on to the password', async ({ page }) => {
  await page.setViewportSize(UNLOCK);
  await start(page, 'claim-here');
  await expect(page.getByRole('heading', { name: 'Left unlocked on this computer' })).toBeFocused();
  await expect(page.getByText('Your files are safe. Lockwell stopped before it could lock Finance', { exact: false })).toBeVisible();
  await expect(page.locator('dl')).toContainText('(2 hours ago)');
  // Both the explanation and what to confirm are in view, even in the smallest window.
  await expect(page.getByRole('checkbox')).toBeInViewport({ ratio: 1 });
  await expect(page.getByRole('button', { name: 'Retry' })).toHaveCount(0);
  const clear = page.getByRole('button', { name: 'Clear and unlock' });
  // The key stays in view in a small window, and does nothing without the confirmation.
  await expect(clear).toBeInViewport();
  await clear.click();
  expect((await state(page)).verbs).not.toContain('clearStaleClaim');
  await tick(page, /No other device has Finance open/);
  await clear.click();
  await expect(page.getByLabel('Password', { exact: true })).toBeFocused();
  const sent = (await state(page)).cleared;
  expect(sent).toHaveLength(1);
  // The claim goes back exactly as it came, or the controller refuses it.
  expect(sent[0]).toMatchObject({ verb: 'clearStaleClaim', path: 'C:\\Fixtures\\Finance.lwfolder', confirmed: true, observed: { held: { record: { token: 'ab'.repeat(32), deviceLabel: 'DESK-01', schemaVersion: 1 } } } });
  expect(sent[0]).not.toHaveProperty('interruptedOperation');
});

test('a claim written moments ago is waited for, with a countdown, and then cleared by itself', async ({ page }) => {
  await page.clock.install();
  await page.setViewportSize(UNLOCK);
  await start(page, 'claim-here-recent');
  await tick(page, /No other device has Finance open/);
  await page.getByRole('button', { name: 'Clear and unlock' }).click();
  await expect(page.getByRole('status')).toHaveText('Making sure no device is using it');
  // A wait, not an error.
  await expect(page.getByRole('alert')).toHaveCount(0);
  await expect(page.getByText(/^2:4\d left$/)).toBeVisible();
  await page.clock.runFor(60_000);
  await expect(page.getByText(/^1:[34]\d left$/)).toBeVisible();
  expect((await state(page)).cleared).toEqual([]);
  // The window may close meanwhile: nothing is running.
  await expect(page.getByRole('button', { name: 'Cancel' })).toBeEnabled();
  await page.clock.runFor(110_000);
  await expect(page.getByLabel('Password', { exact: true })).toBeVisible();
  expect((await state(page)).cleared).toHaveLength(1);
});

test('a claim a device keeps writing is never cleared, and the page says it’s in use', async ({ page }) => {
  await page.clock.install();
  await start(page, 'claim-here-live');
  await tick(page, /No other device has Finance open/);
  await page.getByRole('button', { name: 'Clear and unlock' }).click();
  await expect(page.getByText(/^2:4\d left$/)).toBeVisible();
  await page.clock.runFor(165_000);
  await expect(page.getByRole('heading', { name: 'Still in use' })).toBeVisible();
  await expect(page.getByRole('alert')).toContainText('A device is using Finance right now');
  await expect(page.getByRole('alert')).toContainText('Nothing was cleared.');
  expect((await state(page)).cleared).toEqual([]);
  // Trying again reads the claim again, and asks again.
  await page.getByRole('button', { name: 'Retry' }).click();
  await expect(page.getByRole('checkbox')).not.toBeChecked();
});

test('a claim that changed since it was shown isn’t cleared, and is read again', async ({ page }) => {
  await start(page, 'claim-here-changed');
  await tick(page, /No other device has Finance open/);
  await page.getByRole('button', { name: 'Clear and unlock' }).click();
  await expect(page.getByRole('alert')).toContainText('the claim changed since it was shown');
  const looks = (await state(page)).verbs.filter(verb => verb === 'inspectClaim').length;
  await page.getByRole('button', { name: 'Retry' }).click();
  await expect(page.getByRole('heading', { name: 'Left unlocked on this computer' })).toBeVisible();
  expect((await state(page)).verbs.filter(verb => verb === 'inspectClaim')).toHaveLength(looks + 1);
});

test('Lock now on an item left unlocked here clears its claim and says that it’s locked', async ({ page }) => {
  await page.setViewportSize(UNLOCK);
  await start(page, 'claim-here-lock');
  await expect(page.getByRole('heading', { name: 'Left unlocked on this computer' })).toBeVisible();
  await tick(page, /No other device has Finance open/);
  await page.getByRole('button', { name: 'Clear the claim' }).click();
  await expect(page.getByRole('heading', { name: 'Folder locked' })).toBeVisible();
  await expect(page.getByText('The claim is cleared. Finance is locked, and you can unlock it again.')).toBeVisible();
});

test('an item another device uses keeps Retry first, and Review shows whose it is with a warning', async ({ page }) => {
  await page.setViewportSize(UNLOCK);
  await start(page, 'claim-away');
  await expect(page.getByRole('button', { name: 'Retry' })).toBeFocused();
  await expect(page.locator('button.primary')).toHaveText(['Retry']);
  await expect(page.getByRole('alert')).toContainText('Finance is unlocked on Laptop.');
  await expect(page.getByRole('alert')).toContainText('If that device crashed or is gone, Review can clear what it left.');
  await page.getByRole('button', { name: 'Review' }).click();
  await expect(page.getByRole('heading', { name: 'Unlocked on another device' })).toBeVisible();
  await expect(page.getByText('If Laptop still has Finance open, lock it there.', { exact: false })).toBeVisible();
  await expect(page.locator('dl')).toContainText('(just now)');
  await expect(page.getByText('2 devices could then change the same files, and changes would be lost.', { exact: false })).toBeAttached();
});

test('the item’s row opens the same page in a window of its own', async ({ page }) => {
  await page.setViewportSize(ITEM);
  await start(page, 'claim-away-row');
  await expect(page.getByRole('heading', { name: 'Unlocked on another device' })).toBeVisible();
  await tick(page, /I’ve checked that no device has Finance open/);
  await page.getByRole('button', { name: 'Clear and unlock' }).click();
  await expect(page.getByLabel('Password', { exact: true })).toBeFocused();
});

test('an operation cut off on another computer can be cleared here, and says what to know afterwards', async ({ page }) => {
  await page.setViewportSize(UNLOCK);
  await start(page, 'claim-cutoff');
  await expect(page.getByRole('heading', { name: 'Cut off on another computer' })).toBeVisible();
  await expect(page.getByText('If that computer still works, finish it there', { exact: false })).toBeVisible();
  await expect(page.getByText('Either the old or the new password may open the item', { exact: false })).toBeAttached();
  await tick(page, /That computer can’t finish it any more/);
  await page.getByRole('button', { name: 'Clear and unlock' }).click();
  // What to know stays on screen until the user goes on.
  await expect(page.getByRole('heading', { name: 'Cleared' })).toBeVisible();
  await expect(page.getByText('Either the old or the new password may open the item', { exact: false })).toBeVisible();
  expect((await state(page)).cleared[0]).toMatchObject({ interruptedOperation: 'cut', confirmed: true });
  await page.getByRole('button', { name: 'Unlock' }).click();
  await expect(page.getByLabel('Password', { exact: true })).toBeFocused();
});

test('what the cut-off operation left is listed by path, before and after the clear, with a warning to keep it', async ({ page }) => {
  await page.setViewportSize(ITEM);
  await start(page, 'claim-leftovers');
  const left = page.getByRole('region', { name: 'Left next to the item' });
  const listed = async () => {
    await expect(left).toContainText('Don’t delete these before Finance opens and shows everything.');
    await expect(left.getByText('C:\\Fixtures\\Finance.lockwell-restoring-3f2c9a')).toBeVisible();
    await expect(left.getByText('C:\\Fixtures\\Finance.lockwell-retired-3f2c9a')).toBeVisible();
  };
  await listed();
  await expect(left.getByText('C:\\Fixtures\\.lockwell-data\\.deleting-3f2c9a')).toBeVisible();
  await tick(page, /That computer can’t finish it any more/);
  await page.getByRole('button', { name: 'Clear and unlock' }).click();
  await expect(page.getByRole('heading', { name: 'Cleared' })).toBeVisible();
  await listed();
  // The encrypted copy that was set aside is back at its place.
  await expect(left.getByText('.deleting-', { exact: false })).toHaveCount(0);
});

test('a damaged record of an operation leads to the same page', async ({ page }) => {
  await start(page, 'claim-damaged');
  await expect(page.getByRole('heading', { name: 'A damaged record is in the way' })).toBeVisible();
  await tick(page, /I’ve checked that no device has Finance open/);
  await page.getByRole('button', { name: 'Clear and unlock' }).click();
  await expect(page.getByLabel('Password', { exact: true })).toBeFocused();
});

test('an operation to recover on this computer offers Recovery, focused, and no Retry', async ({ page }) => {
  await page.setViewportSize(UNLOCK);
  await start(page, 'recover');
  const recovery = page.getByRole('button', { name: 'View recovery' });
  await expect(recovery).toBeFocused();
  await expect(page.locator('button.primary')).toHaveText(['View recovery']);
  await expect(page.getByRole('button', { name: 'Retry' })).toHaveCount(0);
  await expect(page.getByRole('button', { name: 'Review' })).toHaveCount(0);
  await recovery.click();
  expect((await state(page)).recoveryOpened).toBe(1);
  await expect(page.getByRole('alert')).toContainText('finish the pending operation');
});

async function fillProtect(page: Page) {
  await page.getByLabel('New password', { exact: true }).fill('synthetic password');
  await page.getByLabel('Confirm password', { exact: true }).fill('synthetic password');
  await page.getByRole('radio', { name: 'Delete the original after verification' }).check();
  await page.getByRole('checkbox', { name: /I’ve closed apps/ }).check();
  await page.getByRole('button', { name: 'Lock folder' }).click();
}

test('a lock that stopped after the original was renamed keeps its message and leads to Recovery', async ({ page }) => {
  await page.setViewportSize(PROTECT);
  await start(page, 'protect-stopped');
  await fillProtect(page);
  await expect(page.getByRole('heading', { name: 'Couldn’t finish protection' })).toBeVisible();
  await expect(page.getByRole('button', { name: 'View recovery' })).toBeFocused();
  await expect(page.getByRole('button', { name: 'Retry' })).toHaveCount(0);
  // Asked for again, the window only comes forward: this is the only message with the path.
  await page.evaluate(() => (Reflect.get(window, 'lockwellAgain') as () => void)());
  await page.waitForTimeout(300);
  await expect(page.getByRole('alert')).toContainText('C:\\Fixtures\\Finance.lockwell-retired-one');
  expect((await state(page)).loads).toBe(1);
});

test('a folder another lock holds keeps the form, and Review clears what’s left over there', async ({ page }) => {
  await page.setViewportSize(PROTECT);
  await start(page, 'protect-claim');
  await fillProtect(page);
  await expect(page.getByRole('alert')).toContainText('Laptop is locking another item in this folder.');
  // The user's choices are still there.
  await expect(page.getByRole('radio', { name: 'Delete the original after verification' })).toBeChecked();
  await page.getByRole('button', { name: 'Review' }).click();
  await expect(page.getByRole('heading', { name: 'Another lock holds this folder' })).toBeVisible();
  expect((await state(page)).inspected).toContain('C:\\Fixtures');
  await tick(page, /No device is locking anything in this folder/);
  await page.getByRole('button', { name: 'Clear and continue' }).click();
  await expect(page.getByRole('heading', { name: 'Lock Finance' })).toBeVisible();
  expect((await state(page)).cleared[0]).toMatchObject({ verb: 'clearConversionClaim', path: 'C:\\Fixtures', confirmed: true });
});

test('files that changed during a lock are shown first, and deleting them is never the next step', async ({ page }) => {
  await page.setViewportSize(PROTECT);
  await start(page, 'protect-changed');
  await fillProtect(page);
  await expect(page.getByRole('heading', { name: 'Files changed during the lock' })).toBeVisible();
  const plate = page.getByRole('alert');
  await expect(plate).toContainText('The newest changes may only be in the folder Lockwell kept.');
  await expect(plate).toContainText('C:\\Fixtures\\Finance.lockwell-retired-3f2c9a');
  await expect(plate).toContainText('compare the 2');
  await expect(page.getByText('Budget.xlsx and Notes.docx', { exact: false })).toBeVisible();
  await expect(page.getByText(/isn’t protected while|delete/i)).toHaveCount(0);
});

test('hidden and system attributes a lock can’t keep show in the warnings', async ({ page }) => {
  await page.setViewportSize(PROTECT);
  await start(page, 'protect-attributes');
  const warnings = page.getByRole('region', { name: 'Preflight warnings' });
  await expect(warnings).toContainText('2 warnings');
  await expect(warnings.getByText("The hidden or system attribute on 12 items won't be kept: 'desktop.ini'", { exact: false })).toBeVisible();
  // Shown at once, not folded away, and the first field is still in view below it.
  await expect(warnings.locator('details')).toHaveCount(0);
  await expect(page.getByLabel('New password', { exact: true })).toBeInViewport({ ratio: 1 });
});

test('a busy item keeps the remove protection form, and Review leads to what holds it', async ({ page }) => {
  await page.setViewportSize(ITEM);
  await start(page, 'restore-busy');
  await page.getByLabel('Password', { exact: true }).fill('synthetic password');
  await page.getByRole('checkbox', { name: /won’t be encrypted/ }).check();
  await page.getByRole('radio', { name: 'Keep the encrypted copy' }).check();
  await page.getByRole('button', { name: 'Restore folder' }).click();
  await expect(page.getByRole('alert')).toContainText('ITEM_BUSY');
  await expect(page.getByRole('radio', { name: 'Keep the encrypted copy' })).toBeChecked();
  await page.getByRole('button', { name: 'Review' }).click();
  await tick(page, /I’ve checked that no device has Finance open/);
  await page.getByRole('button', { name: 'Clear and continue' }).click();
  await expect(page.getByRole('heading', { name: 'Remove protection' })).toBeVisible();
});

test('1 damaged file is named, and the rest can be restored with the encrypted copy kept', async ({ page }) => {
  await page.setViewportSize(ITEM);
  await start(page, 'restore-damaged');
  await page.getByLabel('Password', { exact: true }).fill('synthetic password');
  await page.getByLabel('Restored folder name (optional)').fill('Finance back');
  await page.getByRole('checkbox', { name: /won’t be encrypted/ }).check();
  await page.getByRole('radio', { name: /Delete the encrypted copy/ }).check();
  await page.getByRole('button', { name: 'Restore folder' }).click();
  const alert = page.getByRole('alert');
  await expect(alert).toContainText('Inside the item: 2025/Statements/March.pdf');
  await expect(alert).not.toContainText('Try again.');
  await expect(page.getByRole('button', { name: 'Retry' })).toHaveCount(0);
  const rest = page.getByRole('button', { name: 'Restore everything else' });
  await expect(rest).toBeFocused();
  await rest.click();
  // The password was wiped, so it's asked for again. Nothing else is.
  const password = page.getByLabel('Password', { exact: true });
  await expect(password).toBeFocused();
  await expect(password).toHaveValue('');
  await password.fill('synthetic password');
  await page.getByRole('button', { name: 'Restore', exact: true }).click();
  await expect(alert).toContainText('12 damaged files and folders were left out.');
  await expect(alert).toContainText('2025/Statements/April.pdf');
  await expect(alert).toContainText('Showing 2 of 12.');
  await expect(page.getByText('The encrypted copy was kept at C:\\Fixtures\\Finance.lwfolder.', { exact: false })).toBeAttached();
  const after = await state(page);
  // Never deleted, whatever was chosen before.
  expect(after.restoreArgs).toEqual({ path: 'C:\\Fixtures\\Finance.lwfolder', password: 'synthetic password', destinationName: 'Finance back', deletePackage: false, acknowledgedPlaintext: true, skipDamaged: true });
  expect(after.wiped).toBe(true);
});

test('a slow start says that it’s still working, and for how long', async ({ page }) => {
  await page.clock.install();
  await page.setViewportSize(UNLOCK);
  await start(page, 'slow');
  await expect(page.getByText('Checking the item…')).toBeVisible();
  await expect(page.getByText('Still working', { exact: false })).toHaveCount(0);
  await page.clock.runFor(6000);
  await expect(page.getByText(/Still working, \d seconds so far\. If Lockwell is just starting, this can take up to 30 seconds\./)).toBeVisible();
  // Screen readers hear what's happening once, not every second.
  await expect(page.getByRole('status')).toHaveText('Checking the item…');
  await page.clock.runFor(30_000);
  await expect(page.getByText(/Still working, 3\d seconds so far\.$/)).toBeVisible();
});

test('a lock notice about a claim that’s left leads to the page that clears it', async ({ page }) => {
  await page.setViewportSize(UNLOCK);
  await start(page, 'lock-warning-claim');
  await page.getByRole('button', { name: 'Review' }).click();
  expect((await state(page)).opened).toEqual({ action: 'claim', path: 'C:\\Fixtures\\Finance.lwfolder' });
  // The notice stays until OK.
  await expect(page.getByText('drive went away', { exact: false })).toBeVisible();
  await expect(page.getByRole('button', { name: 'OK' })).toBeVisible();
});

test('the list says what was left behind, and Review replaces Lock now while something holds the item', async ({ page }) => {
  await page.setViewportSize({ ...MAIN, height: 1000 });
  await start(page, 'manage-claims');
  await expect(page.getByText('Folder · Left unlocked on this computer')).toBeVisible();
  await expect(page.getByText('Folder · Cut off on another computer')).toBeVisible();
  await expect(page.getByText('Folder · An operation was cut off')).toBeVisible();
  for (const name of ['Left', 'Laptop', 'Cut', 'Damaged', 'Soon']) await expect(page.getByRole('button', { name: `Review ${name}`, exact: true })).toBeEnabled();
  await page.getByRole('button', { name: 'Review Left', exact: true }).click();
  expect((await state(page)).opened).toEqual({ action: 'claim', path: 'C:\\Fixtures\\Left.lwfolder' });
  // Once the item is free, the key goes back, and the keyboard keeps its place in the row.
  await page.getByRole('button', { name: 'Review Soon', exact: true }).focus();
  await page.evaluate(() => [...document.querySelectorAll('button')].find(button => button.textContent === 'Refresh')!.click());
  await expect(page.getByRole('button', { name: 'Lock now Soon', exact: true })).toBeDisabled();
  await expect(page.getByRole('button', { name: 'Unlock Soon', exact: true })).toBeFocused();
});

test('only items in view are checked, and once a minute at most', async ({ page }) => {
  await page.clock.install();
  await page.setViewportSize(MAIN);
  await start(page, 'manage-long');
  await expect(page.getByText('Folder · Locked').nth(2)).toBeVisible();
  const looks = async () => (await state(page)).inspected;
  const first = await looks();
  expect(first.length).toBeGreaterThan(2);
  expect(first.length).toBeLessThan(12);
  // Half a minute of updates reads no item again.
  await page.clock.runFor(30_000);
  expect(await looks()).toEqual(first);
  await page.clock.runFor(40_000);
  await expect.poll(async () => (await looks()).length).toBe(first.length * 2);
  // The last row is checked when it's scrolled to.
  expect(first.some(path => path.includes('Item 40.'))).toBe(false);
  await page.getByRole('heading', { name: 'Item 40', exact: true }).scrollIntoViewIfNeeded();
  await expect.poll(async () => (await looks()).some(path => path.includes('Item 40.'))).toBe(true);
});

// Each new page at its window's real size, with the system's light and dark setting. Lockwell is
// always bright chrome, so both look the same (DESIGN.md).
const PAGES: Array<{ name: string; scenario: string; size: { width: number; height: number }; go?: (page: Page) => Promise<unknown> }> = [
  { name: 'left unlocked here', scenario: 'claim-here', size: UNLOCK },
  { name: 'left unlocked here, from its row', scenario: 'claim-here', size: ITEM },
  { name: 'unlocked on another device', scenario: 'claim-away-row', size: ITEM },
  { name: 'in use on another device', scenario: 'claim-away', size: UNLOCK },
  { name: 'cut off on another computer', scenario: 'claim-leftovers', size: ITEM },
  { name: 'a damaged record', scenario: 'claim-damaged', size: ITEM },
  {
    name: 'the wait', scenario: 'claim-here-recent', size: UNLOCK, go: async page => {
      await tick(page, /No other device has Finance open/);
      await page.getByRole('button', { name: 'Clear and unlock' }).click();
      await page.getByText(/ left$/).waitFor();
    },
  },
  { name: 'recovery needed', scenario: 'recover', size: UNLOCK },
  { name: 'a folder another lock holds', scenario: 'protect-claim', size: PROTECT, go: async page => { await fillProtect(page); await page.getByRole('button', { name: 'Review' }).click(); await page.getByRole('checkbox').waitFor(); } },
  { name: 'files changed', scenario: 'protect-changed', size: PROTECT, go: async page => { await fillProtect(page); await page.getByRole('alert').waitFor(); } },
  { name: 'attribute warnings', scenario: 'protect-attributes', size: PROTECT },
  {
    name: 'damaged inside', scenario: 'restore-damaged', size: ITEM, go: async page => {
      await page.getByLabel('Password', { exact: true }).fill('synthetic password');
      await page.getByRole('checkbox', { name: /won’t be encrypted/ }).check();
      await page.getByRole('radio', { name: /Delete the encrypted copy/ }).check();
      await page.getByRole('button', { name: 'Restore folder' }).click();
      await page.getByRole('button', { name: 'Restore everything else' }).waitFor();
    },
  },
  {
    name: 'the rest restored', scenario: 'restore-damaged', size: ITEM, go: async page => {
      await PAGES.find(entry => entry.name === 'damaged inside')!.go!(page);
      await page.getByRole('button', { name: 'Restore everything else' }).click();
      await page.getByLabel('Password', { exact: true }).fill('synthetic password');
      await page.getByRole('button', { name: 'Restore', exact: true }).click();
      await page.getByText('were left out', { exact: false }).waitFor();
    },
  },
  { name: 'the list', scenario: 'manage-claims', size: MAIN, go: page => page.getByRole('button', { name: 'Review Cut', exact: true }).waitFor() },
  { name: 'a slow start', scenario: 'slow', size: UNLOCK, go: page => page.getByText('Still working', { exact: false }).waitFor() },
];

for (const colorScheme of ['light', 'dark'] as const) {
  for (const entry of PAGES) {
    test(`${entry.name} fits its window (${entry.size.width} by ${entry.size.height}, ${colorScheme})`, async ({ page }) => {
      await page.emulateMedia({ colorScheme });
      await page.setViewportSize(entry.size);
      await start(page, entry.scenario);
      await page.locator('h1').waitFor();
      await entry.go?.(page);
      expect(await page.evaluate(() => document.documentElement.scrollWidth <= document.documentElement.clientWidth), 'nothing is cut off at the side').toBe(true);
      expect(await page.evaluate(() => getComputedStyle(document.body).color)).toBe('rgb(11, 22, 33)');
      // Every key of a dialog's bar stays in view, whatever is above it.
      for (const key of await page.locator('.actions > button:visible').all()) await expect(key).toBeInViewport({ ratio: 1 });
    });
  }
}
