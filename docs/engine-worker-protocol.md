# Engine worker protocol, version 1

Status: binding contract between `crates/engine-api` (Rust client) and
`engine/cryptomator-worker` (Java worker). Change both sides together and bump
`protocolVersion` on any incompatible change.

## 1. Process model

- The controller starts one worker process per operation or per unlocked item. The
  worker is a child process. Nothing else talks to it.
- Launch: `java <hardening flags> [-XX:AOTCache=<cache>] -jar lockwell-worker.jar`. No other
  arguments. Paths, passwords and options never go on the command line or in
  environment variables.
- Environment: only an allow-list of the controller's variables (`WORKER_ENV` in
  `crates/engine-api/src/worker.rs`): the search path, the home and temporary folders, the
  user's names, the locale, `XDG_RUNTIME_DIR`, and on Windows the system folders and settings
  system libraries expect. Everything else is left out, so nothing that injects code or options
  into the JVM, the C library or the dynamic linker (`JAVA_TOOL_OPTIONS`, `_JAVA_OPTIONS`,
  `JDK_JAVA_OPTIONS`, `CLASSPATH`, `_JAVA_SPLASH_FILE`, `LD_PRELOAD`, `LD_LIBRARY_PATH`,
  `DYLD_*` and others) reaches the worker. On Linux without a UTF-8 locale the client adds
  `LC_ALL=C.UTF-8`, because Java reads file names in the locale's character set there.
- Hardening flags set by the Rust client: `-XX:+DisableAttachMechanism`,
  `-XX:-CreateCoredumpOnCrash`, `-XX:+DisplayVMOutputToStderr`, `-Xlog:disable`,
  `-Xlog:all=warning:stderr`, `-XX:ErrorFile=<private per-user dir>/hs_err_%p.log`,
  `-XX:ReplayDataFile=<private per-user dir>/replay_pid%p.log`, `-Xmx512m`, `-Xss2m`,
  `-XX:+UseSerialGC`, `--enable-native-access=ALL-UNNAMED`, `-Dfile.encoding=UTF-8`,
  `-Dstdout.encoding=UTF-8`, and on macOS and Linux `-Xrs`.
  - The startup cache: when `lockwell-worker.aot` is next to the jar, the client adds
    `-XX:AOTCache=<that file>` just before `-jar` (`WorkerConfig::aot_cache`). It's a Java
    ahead-of-time cache that the build makes from a training run of this jar on this runtime
    (`scripts/worker_aot.py`), so the worker's classes start already loaded and linked. That
    saves about half a second for each lock and unlock (measured on Windows: the first answer
    after about 200 ms instead of 450 ms). The cache is as trusted as the jar beside it. Java
    checks that it was made from this runtime and this jar (size and modification time) with
    compatible options, and starts without it when it wasn't, with a warning on stderr. So a
    stale cache only costs speed. The script makes it with the options above, minus the 2
    crash file paths, and a test in `worker.rs` checks that they match.
  - macOS and Linux: the worker starts with SIGHUP, SIGINT and SIGTERM ignored, in a process
    group of its own, and `-Xrs` keeps the JVM from handling them. Logout and shutdown send
    SIGTERM to every process at once, and the controller still needs its workers to lock
    cleanly. The controller stops workers through stdin, never by signal, so a worker whose
    controller died still ends by itself (stdin EOF, below).
  - Windows: the worker is started outside the job object of the controller where the job
    allows it (`CREATE_BREAKAWAY_FROM_JOB`, tried again without it when the job refuses). A
    host that closes its job, such as an SSH session or a CI runner, would otherwise end the
    worker with its drive mounted. The controller is started the same way.
  - A JIT compiler crash writes a replay file as well as the crash log. Without
    `ReplayDataFile` it lands in the working directory or the temp directory, which is shared
    on Linux.
  - The JVM falls back to the working directory and then the temp directory when it can't
    create a crash file at the given path. The Rust client creates the private directory before
    it starts the worker, so the fallback is only for a directory removed while the worker runs,
    or for a path that the Java launcher can't pass on (next point).
  - Windows limit, measured with Temurin 25.0.5.1: the `java.exe` launcher handles its own
    location and its arguments in the ANSI code page. From a folder whose path has a character
    outside that code page it stops with "could not find java.dll", and a jar path with such a
    character gives "Unable to access jarfile". The bundled runtime and the jar must therefore
    be installed under a path without such characters. Packaging owns that rule
    (`packaging/windows/README.md`). The Rust client checks both paths against the active ANSI
    code page (`GetACP`) before it starts anything. A character without an exact equivalent
    (best-fit mappings such as fullwidth `Ａ` to `A` don't count) gives `DEPENDENCY_MISSING`
    with a message that names the runtime or the worker and asks for a folder whose path uses
    only ASCII characters. With the UTF-8 code page (65001) every valid path passes. The crash
    file directory isn't checked: the JVM starts anyway and uses the fallback above.
- Before it reads the first request, the worker keeps its own memory out of crash dumps
  (threat model T7, `Hardening`): on macOS and Linux no core file (`RLIMIT_CORE` 0, also the
  hard limit), and on Linux not dumpable (`PR_SET_DUMPABLE` 0). The controller sets both for
  itself, but the dumpable flag goes back to 1 when a program starts, and a `core_pattern` that
  pipes to a crash collector (apport, systemd-coredump) ignores the core limit. Not dumpable
  also keeps other processes of the user from attaching to the worker or reading its memory.
  A step that fails is logged and the worker goes on.
- On Windows the worker asks at the same point to be ended late at shutdown and sign-out
  (`SetProcessShutdownParameters` with level 0x180). Windows ends higher levels first: programs
  (0x280), then the controller (0x200), then the worker. The unlocked drive ends with the worker,
  so programs can still save to it and the controller can still lock it.
- stdin carries requests. stdout carries responses and events. stderr carries
  diagnostic log lines only. The worker never writes anything else to stdout.
  - The JVM itself writes to stdout by default: unified logging starts as
    `-Xlog:all=warning:stdout`, and VM messages such as crash banners go to stdout too. One
    such line would break the protocol, so the 3 flags `-XX:+DisplayVMOutputToStderr`,
    `-Xlog:disable` and `-Xlog:all=warning:stderr` (in this order) send all of it to stderr.
    Inside the worker, `System.out` is pointed at stderr before anything else runs.
- stdin EOF means the controller is gone. The worker then closes every handle, tries a
  graceful unmount of every mount, and exits. If a graceful unmount fails because files
  are open, it keeps that mount alive and retries every 10 seconds until it succeeds.
  It never force-unmounts, except a Windows drive that failed the privacy check (section
  4.11). The running request is cancelled at its next safe point and
  requests that haven't started are dropped without an answer. A controller that wants
  answers sends `shutdown` and waits for it instead of closing stdin.

## 2. Framing

- One JSON object per line, UTF-8, terminated by `\n`. No pretty printing.
- Maximum line length 1 MiB (1048576 bytes, terminator excluded). A longer request
  line gets a `PROTOCOL` error response with `id` 0 and the worker exits with status 2.
- Every object has `"v": 1`.
- Requests carry a client-chosen `"id"` (positive integer, unique per process).
  Requests are handled one at a time, in order. Exception: `cancel` (section 4.12) is
  read and acted on while another request runs.
- For each request the worker writes zero or more event lines with the same `id`,
  then exactly one final response line with the same `id`.
- Malformed requests. A line that isn't valid UTF-8 JSON, has no valid positive `id`, or
  repeats an earlier `id` gets a `PROTOCOL` error with `id` 0, and the worker exits with
  status 2 after its graceful cleanup. A well formed line with a valid `id` but a bad request
  (unknown `op`, unknown or missing field, wrong field type, wrong `v`) gets a `PROTOCOL` error
  for that `id`, and the worker carries on. Every field is checked against a fixed list per
  `op`: unknown fields are refused. The Rust client maps every `PROTOCOL` error to `INTERNAL`,
  and an answer with `id` 0 stops it trusting the worker.

Request:

```json
{"v":1,"id":7,"op":"authenticate","vaultDir":"Z:\\Shared\\.lockwell-data\\<uuid>\\vault","password":"..."}
```

Success response:

```json
{"v":1,"id":7,"ok":true,"result":{ ... }}
```

Error response:

```json
{"v":1,"id":7,"ok":false,"error":{"code":"AUTH_FAILED_OR_KEY_METADATA_INVALID","message":"wrong password or damaged key file"}}
```

An error about 1 entry of a tree walk names it in `path`, apart from the message: the entry's
relative path in the grammar of section 3, or the folder that holds it when the entry's own
name can't be written in that grammar. `importTree`, `listTree` and `exportTree` add it to every
error that stops the walk at an entry, whatever its code, except `CANCELLED`: a name that isn't
portable, the second of 2 names that differ only in letter case or Unicode form, a link or
special file, a name collision in `destRoot` (all `PATH_UNSAFE`), and a file or folder that
can't be read, written or listed (`PERMISSION_DENIED` for an encrypted file whose permissions
don't let the worker read it, `VERIFICATION_FAILED` for a damaged one, a storage error). So the
user knows which item to rename, move, delete or look at. It's left out everywhere else, and for
an error at the root of the walk. The path may hold decrypted names: a client may show it to the user, but
never logs it or puts it in an error message. Clients that don't know the field ignore it.

```json
{"v":1,"id":9,"ok":false,"error":{"code":"PATH_UNSAFE","message":"a name contains a character that isn't allowed on every platform","path":"Minutes/Meeting 12:08.txt"}}
```

Event line:

```json
{"v":1,"id":7,"event":"progress","filesDone":10,"filesTotal":0,"bytesDone":1048576,"bytesTotal":0}
{"v":1,"id":7,"event":"entry","path":"Finance/2024/report.pdf","kind":"file","size":1234,"mtimeMs":1733300000000,"sha256":"<64 hex>"}
```

`filesTotal` and `bytesTotal` are 0 when unknown.

A `progress` event is written at most every 250 ms, and only when `filesDone` or `bytesDone`
changed since the last one. The client counts every line as a sign of life, so a line that
repeats the last one would hide storage that has stopped answering.

An `entry` event with `"damaged":true` names an item that can't be read (`skipDamaged`, sections
4.5 and 4.6). It has no `sha256`, and `size` is 0 for a file. Other entries don't have the field.

```json
{"v":1,"id":7,"event":"entry","path":"Finance/2024/scan.pdf","kind":"file","size":0,"mtimeMs":1733300000000,"damaged":true}
```

## 3. Common rules

- Error `code` values are exactly the Lockwell error codes in `lockwell_core::ErrorCode`
  (`SCREAMING_SNAKE_CASE`), plus `PROTOCOL` for malformed requests. `message` is short
  and never contains a password, key material, a decrypted file name or a stack trace.
- Paths in requests (`vaultDir`, `sourceRoot`, `destRoot`, `mountPoint`) are absolute
  native paths chosen by the controller. The worker rejects with `PATH_UNSAFE` a path that is
  relative, empty, contains NUL, has a `.` or `..` segment, or on Windows starts with a device
  namespace prefix (`\\?\` or `\\.\`, which skip normalisation and can name raw devices).
- Paths inside a vault (`path` in `entry` events) are relative, use `/` as the
  separator, have no leading or trailing `/`, and are made of Unicode NFC names. No name is
  empty, `.` or `..`, and no name has a character below U+0020. DEL (U+007F) and the C1
  controls (U+0080 to U+009F) are allowed, as in the name rule below. The root directory itself
  is never reported.
- Paths inside a vault in requests (`destPath`, `srcPath`, `path` and the mount `root`) follow
  the same grammar, else `PATH_UNSAFE`. They must already be NFC: the worker never normalises
  them. A path that creates an item (`destPath` of `importFile`, `path` of `writeMetadata` and
  `readMetadata`) must also pass the portable name rule below in every name. No message ever
  repeats such a path: it can hold the original name of a protected file.
- `kind` is `"file"` or `"dir"`, or `"symlink"` from `listTree` only (section 4.5).
- `mtimeMs` is milliseconds since the Unix epoch, or omitted if unavailable.
- `sha256` is lowercase hex of the SHA-256 of the cleartext bytes.
- Passwords: the worker extracts the password field into a `char[]` (Jackson streaming
  parser, `getTextCharacters`), normalises it to Unicode NFC (matching the Cryptomator
  desktop password field), wipes the request byte buffer and every `char[]` copy after
  use. It never builds a `String` from a password where avoidable. NFC isn't NFKC: a
  compatibility character such as `ﬁ` stays different from `fi`.
- Password limits: every password field must be 1 to 1024 UTF-8 bytes (counted before
  normalisation) with no NUL and no unpaired surrogate, else `PROTOCOL`. Nothing is trimmed or
  cut. The worker doesn't apply the new-password minimum length. The controller validates
  passwords first (`lockwell_core::secret::validate_new_password` or
  `validate_existing_password`), and the Rust client refuses a password outside these limits
  with `INTERNAL` before anything is sent.
- Names: `importTree` and `exportTree` refuse names that aren't portable to Windows, macOS and
  Linux with `PATH_UNSAFE`, using the rule of `lockwell_storage::names::check_portable_name`:
  not empty, `.` or `..`, no character below U+0020, none of `< > : " | ? * / \`, no trailing dot or
  space, not a Windows device name (`CON`, `PRN`, `AUX`, `NUL`, `CONIN$`, `CONOUT$`, `COM0` to
  `COM9`, `LPT0` to `LPT9` and the superscript digit forms, with any extension, any case), at most 255 UTF-16
  units and 255 UTF-8 bytes. Two names in one folder that are equal after NFC and lowercasing,
  or after NFC, uppercasing and lowercasing (full case folding: `Straße` and `STRASSE`, the 2
  keys of `lockwell_storage::names`), are refused with `PATH_UNSAFE` too. The error names the
  entry (`path`, section 2). A mount refuses such names when a program makes them (section
  4.11).
- Handles (`handle`) are opaque random strings (32 hex characters) issued by the worker.
  A handle is bound to the worker process and to one opened vault. Unknown handles give
  `PROTOCOL`.
- The worker never follows symbolic links, junctions or other reparse points when it
  reads a source tree, and never creates links. In Java terms: walk with no
  `FOLLOW_LINKS`, read attributes with `LinkOption.NOFOLLOW_LINKS`, and treat any entry
  where `isSymbolicLink()` or `isOther()` is true as unsupported. On Windows a junction is
  reported as both `isDirectory()` and `isOther()`, so `isOther()` must be checked first.
  `isOther()` is true for every Windows reparse point that isn't a symbolic link, which
  includes OneDrive Files On-Demand placeholders and deduplicated files, so a source that
  contains them is refused with `PATH_UNSAFE`.

## 4. Operations

### 4.1 `hello`

Request: `{}`. Result:

```json
{"protocolVersion":1,"engine":"cryptomator-v8","engineVersion":"cryptofs 2.12.1","javaVersion":"25.0.5",
 "capabilities":{"initialize":true,"authenticate":true,"importTree":true,"listTree":true,"exportTree":true,
                 "rewrap":true,"importFile":true,"exportFile":true,"metadata":true,"mountRoot":true,
                 "auditVault":true,"mountActivity":true,"failedWrites":true,"readOnlySwitch":true,
                 "skipDamaged":true,"mount":true,"mountProviders":["WinFsp"]}}
```

`mount` is true only when at least one supported, local-only mount provider reports
itself available on this machine. `mountProviders` lists the available ones.

`importFile`, `exportFile`, `metadata` (`writeMetadata` and `readMetadata`) and `mountRoot`
(the `root` field of `mount`) were added for protected files without a new protocol version:
they're new operations and a new optional field. `auditVault` (4.18) and `mountActivity`
(4.17) were added the same way. `failedWrites` was added the same way too: it says that the
`unmount` result carries `failedWrites` and `mounted`, and the `mountActivity` result
`failedWrites` (section 4.11). `readOnlySwitch` (`setReadOnly`, 4.19) and `skipDamaged` (the
optional field of `listTree` and `exportTree`, 4.5 and 4.6) were added the same way.
A worker that doesn't report a flag doesn't
have the feature, and the Rust client refuses it locally (section 6). A worker without
`failedWrites` answers `unmount` with `status` alone, which the Rust client reads as no failed
writes and a mount state it knows only for `clean`. A worker without
`mountRoot` would refuse the unknown `root` field with `PROTOCOL`.

### 4.2 `initialize`

Request: `{"vaultDir": "...", "password": "..."}`.

- `vaultDir` must not exist yet. Its parent must exist (else `INVALID_SELECTION`). The worker
  creates it with `Files.createDirectory` (fails if present: `DESTINATION_EXISTS`). On a
  failure after the directory was created, the worker leaves it for the controller.
- Generates a new 512-bit masterkey from `SecureRandom.getInstanceStrong()`.
- Writes `masterkey.cryptomator` with `MasterkeyFileAccess` (upstream default scrypt
  parameters, empty pepper) and initialises a standard vault format 8 with
  `CryptoFileSystemProvider.initialize`: cipher combo `SIV_GCM`, shortening threshold 220,
  key ID `masterkeyfile:masterkey.cryptomator`.
  - Checked against cryptolib 2.4.0: the defaults are scrypt cost 2^15 (32768), block size 8,
    an 8 byte salt and file version 999. `MasterkeyFileAccess.persist(Masterkey, Path, ...)`
    writes a `.tmp` sibling and moves it over the target with `REPLACE_EXISTING`, without
    forcing it. So the worker serialises with
    `persist(Masterkey, OutputStream, CharSequence, 999)` and writes the bytes itself with
    `CREATE_NEW` and `force(true)`. It then reads the file back and checks that the password
    unlocks the same raw key.
  - Checked against cryptofs 2.12.1: `initialize` needs `vaultDir` to exist already, writes
    `vault.cryptomator` with `CREATE_NEW` but doesn't force it, and creates
    `d/<2 chars>/<30 chars>/` with the root `dirid.c9r` backup.
- Forces both files to storage (`FileChannel.force(true)`) where possible.
- Writes the spare copy of the key file last, once the password has opened the key file and its
  key has verified the vault config (below, 4.3).
- Result: `{"engineVaultId": "<canonical uuid from the vault config jti>"}`.

### 4.3 `authenticate`

Request: `{"vaultDir": "...", "password": "..."}`.

- Reads `masterkey.cryptomator` (bounded 64 KiB) and validates the KDF parameters
  before running scrypt: `scryptCostParam` must be a power of 2 between 2^14 and 2^17,
  `scryptBlockSize` between 1 and 8 (at most 128 MiB of scrypt memory), `version` 999 (Cryptomator's masterkey file
  version marker for format 8). Out of range: `UNSUPPORTED_FORMAT`.
  - Why the worker checks this itself (cryptolib 2.4.0): `MasterkeyFileAccess.load` checks
    neither `version` nor `versionMac`, and its own limits allow a cost of 2^20, a block size of
    64 and 1 GiB of memory, so a crafted file could still ask for a long CPU run and more memory
    than the worker has. cryptolib parses the file with Gson, which is lenient and keeps the last
    of duplicate keys. The worker's check is strict JSON with duplicate keys and trailing
    data refused, and the exact bytes that passed are handed to cryptolib.
  - A key file that isn't well formed JSON with the expected fields is reported as a damaged
    key file (`AUTH_FAILED_OR_KEY_METADATA_INVALID`).
- Reads `vault.cryptomator` (bounded 64 KiB). Unknown vault format: `UNSUPPORTED_FORMAT`.
  A key ID other than `masterkeyfile:masterkey.cryptomator` (for example a Hub vault) is
  `UNSUPPORTED_FORMAT` too. Both format 8 cipher combos, `SIV_GCM` and the older
  `SIV_CTRMAC`, are accepted for existing vaults.
- Loads the masterkey with the password. Wrong password or damaged key file:
  `AUTH_FAILED_OR_KEY_METADATA_INVALID`. Missing files: `PAYLOAD_MISSING`.
  (cryptolib reports a failed AES key unwrap as `InvalidPassphraseException`, so a wrong
  password and a tampered wrapped key can't be told apart.)
- Verifies the vault config signature with the masterkey and takes the vault ID from
  the verified config only. cryptofs creates the `jti` with `UUID.randomUUID()`. The worker
  returns it in canonical lowercase form, and a `jti` that isn't a UUID is
  `UNSUPPORTED_FORMAT`. A config signed with a different key is
  `AUTH_FAILED_OR_KEY_METADATA_INVALID`.
- Opens the CryptoFS filesystem (not mounted) and keeps it under a new handle.
  - Checked against cryptofs 2.12.1: `newFileSystem` reads and verifies `vault.cryptomator`
    again, and on every open writes a backup copy named
    `vault.cryptomator.<8 hex digits>.bkup` next to it (`CREATE_NEW`, an existing backup is
    compared instead). So the vault directory gains that file the first time a vault is
    opened. It contains no secret and must be kept with the vault. A missing encrypted root
    directory under `d/` is `PAYLOAD_MISSING`. One process can open a vault path only once,
    so a second `authenticate` for an open vault is `ITEM_BUSY`.
- Result: `{"handle": "<32 hex>", "engineVaultId": "<uuid>"}`, with `"keyFileRestored": true` when
  the key file was put back from its spare copy (below). Left out otherwise.

The spare copy of the key file. Without a key file the right password opens nothing, so the vault
folder holds a second copy, `masterkey.cryptomator.lockwell-spare`. The name is Lockwell's own:
Cryptomator writes `.bkup` files of its own, which can hold an old password. 2 rules keep the
spare from doing harm:

- It's only written as a copy of the live key file, right after a password opened that file and its
  key verified the vault config: at the end of `initialize` and `rewrapFinish`, and by a
  read-write `mount` when it's missing or differs (4.11). Written as every key file is (4.8) and
  read back.
- It's deleted before the live key file is replaced by one with another password (4.9), so it never
  opens the vault with a password that was changed.

When the live key file is missing, empty, larger than 64 KiB or can't be parsed, `authenticate`
tries the spare. If it opens with the password and its key verifies the vault config:

- A damaged live key file is kept as `masterkey.cryptomator.lockwell-damaged`, replacing an older
  one. An empty one is deleted.
- A copy of the spare is written as the live key file, and the request goes on. The spare stays,
  so a stop at any point leaves it for the next try.

If the spare refuses the password, the answer is `AUTH_FAILED_OR_KEY_METADATA_INVALID` and nothing
changes. Without a spare, or with one that can't be parsed or belongs to another vault, the answers
are those above.

A live key file that can be parsed is never replaced. When it refuses the password and the spare
accepts it, nothing changes and the answer is `AUTH_FAILED_OR_KEY_METADATA_INVALID` with a message
that says so: either another program changed the password, or the file is damaged, and the worker
can't tell which. A key file with another version or with KDF parameters out of range isn't
replaced either: a newer program may have written it. It stays `UNSUPPORTED_FORMAT`.

### 4.4 `importTree`

Request: `{"handle": "...", "sourceRoot": "..."}`.

- Copies the cleartext tree under `sourceRoot` (a real directory, not a link) into the
  vault root, which must be empty (else `DESTINATION_EXISTS`). The checks run in this order:
  a mounted handle gives `ITEM_BUSY`, a missing `sourceRoot` gives `INVALID_SELECTION`, a
  `sourceRoot` that is a link, junction or reparse point gives `PATH_UNSAFE`, anything else
  that isn't a directory gives `INVALID_SELECTION`, then the empty vault check.
- Every name in a folder is checked (section 3) before anything in that folder is copied.
- Walks without following links. Directories first, files streamed with a 1 MiB buffer.
  The walk itself runs on 1 thread, in sorted order: names are checked, links refused and
  folders created before anything in a folder is copied. Up to 4 files are copied at once
  (`TreeOps.THREADS`), each with its own buffer, and their `entry` events still come in walk
  order. When something fails, files after it in the walk stop, files before it finish, and the
  error is the first one in walk order, the same as when files were copied 1 at a time. On
  failure the worker answers only after every file it started has stopped, apart from a cancelled
  walk whose storage doesn't answer (below).
  Never overwrites (`CREATE_NEW`). Forces every written file to storage
  (`FileChannel.force(true)`), and a big one every 256 MiB on the way: nothing is reported during
  a flush, so a single one of many GB to a slow disk would look like stalled storage.
  Applies last-modified time to files and directories
  (directories after their contents), so `mtimeMs` from a later `listTree` equals the
  source's, to the millisecond.
- Keeps creation times too, on the encrypted file or folder, where the platform and the file
  system can set one (Linux can't). That's best effort: it's never an error, no event reports it
  and nothing verifies it. On macOS, closing a vault file that was only read can move its creation
  time, so `exportTree`, `exportFile` and a `listTree` with hashes set it again afterwards.
- Carries only the bytes and these 2 times. The read-only attribute, other DOS
  attributes and Unix permission bits aren't carried, and no request or event field holds
  them (`docs/limitations.md` section 10 says why).
- Refuses symbolic links, junctions, reparse points and special files: stops with
  `PATH_UNSAFE`. Names that aren't valid in the vault give `PATH_UNSAFE`. Each of these errors
  names the entry (`path`, section 2).
- Emits one `entry` event per copied item. For files, `size` and `sha256` describe the
  bytes the worker actually read from the source during the copy.
- Emits `progress` events (section 2).
- Checks for cancellation between files and before every read inside a file (1 MiB), and while it
  waits for a file that storage doesn't answer. A cancelled walk waits up to 20 seconds for the
  files it started, then answers `CANCELLED` without them, so a stalled disk or share can't hold
  up the answer. Such a file job ends once storage answers it, and creates nothing after that. The
  handle can't be closed any more then: `close` gives `NETWORK_UNAVAILABLE`, and the client ends
  the worker. Without a cancel, a walk always waits for its files.
- Result: `{"files": N, "dirs": N, "bytes": N}`.

### 4.5 `listTree`

Request: `{"handle": "...", "hashes": true, "skipDamaged": false}`. `hashes` and `skipDamaged` are
optional and default to false.

- Walks the vault's cleartext view. Emits one `entry` event per item. With
  `hashes: true`, reads every file fully and includes `sha256`. Files are read up to 4 at once
  and reported in walk order, as for `importTree`.
- A symbolic link inside the vault (possible in vaults made by other clients) is reported
  with `kind: "symlink"` and no hash. Lockwell treats that as unsupported.
- A name that the path grammar of section 3 can't carry (possible in vaults made by other
  clients, for example a newline from Linux) stops the walk with `PATH_UNSAFE` before anything
  in that folder is reported. The full portable name rule isn't applied here. `exportTree`
  applies it.
- With `hashes: true`, a file that fails its integrity check stops the walk with
  `VERIFICATION_FAILED`, and the error names it (`path`, section 2). That includes a file cut short
  at a size that can't exist (4.18), which cryptofs reads as an empty file.
- With `skipDamaged: true` the walk goes on instead, and reports a damaged item as an `entry` with
  `"damaged": true` (section 2):
  - a file whose header or content fails its integrity check, or that was cut short as above. Only
    `hashes: true` reads the content, so only then is it found,
  - a folder whose record (`dir.c9r`) is empty, too large or missing, or points to no content
    folder. cryptofs leaves most of these out of its listings, so the worker compares each folder
    with its storage and names what's missing. Nothing inside such a folder is listed, and it has
    no `mtimeMs`,
  - a long-named item that lost the file with its content. It's reported as a file.

  An item whose own name can't be read has no path to report. `auditVault` (4.18) counts those.
  Every other error still stops the walk: storage that went away, a disk error, access denied.
- Result: `{"files": N, "dirs": N, "bytes": N}`, plus `"damagedEntries": N` when there are any.
  `files` and `dirs` count the damaged entries too, and `bytes` is the sum of every `size`.

### 4.6 `exportTree`

Request: `{"handle": "...", "destRoot": "...", "skipDamaged": false}`. `skipDamaged` is optional and
defaults to false.

- `destRoot` must not exist (else `DESTINATION_EXISTS`). Its parent must exist (else
  `INVALID_SELECTION`). Created with `createDirectory`.
- Copies the whole vault cleartext tree to `destRoot` with `CREATE_NEW`, forcing every file to
  storage and restoring last-modified times, and creation times as in 4.4. New files get the
  default attributes and
  permissions of `destRoot`'s file system, so a file that was read-only comes back writable.
  Names are written in NFC. A symbolic link in the
  vault stops the export with `PATH_UNSAFE`, and so does a name collision inside `destRoot`
  or a name section 3 refuses. Each of these errors names the entry (`path`, section 2).
- A damaged file stops the export with `VERIFICATION_FAILED` and is named, as in 4.5. With
  `skipDamaged: true` it's reported with `"damaged": true` as there, and the export goes on.
  Nothing of a damaged entry is left in `destRoot`: what was written of a file before the damage
  was found is deleted again, and a damaged folder isn't created.
- Emits `entry` events with the hash of the bytes written. Progress and cancellation as
  for `importTree`.
- On failure the worker leaves `destRoot` in place for the controller to inspect and
  clean up. It never deletes anything outside `destRoot`.
- Result: as for `listTree`, with `damagedEntries` when there are any.

### 4.7 `close`

Request: `{"handle": "..."}`. Closes the filesystem, destroys the masterkey copy and
forgets the handle. Fails with `ITEM_BUSY` if the handle is mounted. Result: `{}`.
(The worker destroys its own key copy as soon as the filesystem is open. The open cryptofs
filesystem then holds the only copy inside its cryptor, and closing the filesystem destroys
it.)

### 4.8 `rewrapStage`

Request: `{"vaultDir": "...", "operationId": "<uuid>", "oldPassword": "...", "newPassword": "..."}`.

- Validates KDF bounds as in 4.3, loads the current `masterkey.cryptomator` with
  `oldPassword` (`AUTH_FAILED_OR_KEY_METADATA_INVALID` on failure).
- Produces new masterkey file bytes with `MasterkeyFileAccess.changePassphrase`.
  (cryptolib 2.4.0 keeps the original file version and scrypt cost, writes a fresh salt and
  always uses block size 8. The worker also checks that the old key verifies the vault
  config, so a key file from another vault can't be staged.)
- Writes them to `masterkey.cryptomator.lockwell-new-<operationId>` and forces them to
  storage. Every key file the worker writes (this one, the backup in 4.9 and the key file of
  a new vault in 4.2) goes to `<name>.lockwell-tmp` first, is forced to storage, and is then
  renamed to its name without replacing anything. A stop during the write leaves only the
  temporary file, never a partly written key file, and the next write of that name removes
  it. A staged file that already exists for this operation gives `DESTINATION_EXISTS` and is
  never overwritten.
- Reads that file back and checks that `newPassword` loads the same raw key.
- Result: `{}`. The live key file is unchanged.

### 4.9 `rewrapCommit`

Request: `{"vaultDir": "...", "operationId": "...", "newPassword": "..."}`.

- Requires the staged file from 4.8, and that it accepts `newPassword`
  (`AUTH_FAILED_OR_KEY_METADATA_INVALID` otherwise). It is idempotent: with no staged file, it
  succeeds if the backup exists and the live file accepts `newPassword` (the move already
  happened), else it gives `RECOVERY_REQUIRED`.
- Copies the live `masterkey.cryptomator` to `masterkey.cryptomator.lockwell-old-<operationId>`
  (written as in 4.8: temporary file, forced, renamed without replacing). A backup that
  already exists is reused if it's byte-identical to the live file. One that differs gives
  `RECOVERY_REQUIRED`.
- Deletes the spare copy of the key file (4.3), which has the old password, and only then goes on.
  If it can't be deleted, nothing is replaced and the answer is the mapped I/O error. Until
  `rewrapFinish` there's no spare: the backup and the staged file are the copies a stop is
  recovered from.
- Moves the staged file over the live one with `ATOMIC_MOVE` and `REPLACE_EXISTING`.
  If the atomic move isn't supported: `UNSUPPORTED_FS`, nothing replaced.
  (Java correction: when `ATOMIC_MOVE` is given, `Files.move` ignores every other option, and
  whether an existing target is replaced is up to the platform. On Windows it uses
  `MoveFileEx` with `MOVEFILE_REPLACE_EXISTING`, and on Linux and macOS `rename(2)`, which
  all replace. The worker passes both options to state the intent.)
- Verifies that `newPassword` loads the live file. If the move call failed, the worker
  inspects the files: if nothing was replaced it reports the mapped I/O error, otherwise the
  outcome is unknown and the error is `WRITE_OUTCOME_UNKNOWN`.
- Result: `{}`.

### 4.10 `rewrapFinish`, `rewrapAbort` and `rewrapStatus`

Whether a change was committed is decided from its own key files, never from which
password opens the vault. A staged file that differs from the live one, or a backup equal
to it, means the live file was never replaced. A backup that differs from the live file,
or a staged file equal to it (a replace that left the name behind), means it was.

`rewrapFinish {"vaultDir","operationId","newPassword","oldPassword"}`: refuses with
`RECOVERY_REQUIRED`, changing nothing, when the files show the commit didn't happen. With
no live key file, a staged file without a backup is the committed one: once it has opened the
vault with `newPassword` (`AUTH_FAILED_OR_KEY_METADATA_INVALID` otherwise, and nothing changes), a
spare that's still there is deleted and a copy of the staged file is written to the live name (as
every key file is written, see 4.8). A backup means the
replace never finished: `RECOVERY_REQUIRED`. Then it checks that the
live file accepts `newPassword` (`AUTH_FAILED_OR_KEY_METADATA_INVALID` otherwise) and
rejects `oldPassword` (`VERIFICATION_FAILED` otherwise), then deletes the `lockwell-old-`
backup and any leftover `lockwell-new-` file for this operation. It also deletes every
other `masterkey.cryptomator.lockwell-old-<uuid>` and `-new-<uuid>` file (and their
`.lockwell-tmp` files) that earlier, interrupted password changes left: each holds the same
key wrapped with an older password, so it's never needed to read the vault, and it would
still open it with that password. `masterkey.cryptomator.lockwell-damaged` (4.3) goes for the
same reason. Only regular files with exactly those names are deleted.
Last, it writes the spare copy for the new password. A finish that stops before that, or can't
write it, can be run again. Result: `{"oldPasswordRejected": true}`. The value is always true: a live file that still
accepts the old password is an error, never `false`.

`rewrapAbort {"vaultDir","operationId"}`: if a `lockwell-old-` backup exists and differs
from the live file, or the `lockwell-new-` file is byte-identical to it (the commit
happened), it changes nothing and gives `RECOVERY_REQUIRED`. Otherwise it deletes the
`lockwell-new-` file, the backup (byte-identical to the live file, so nothing is lost) and
their temporary files, whichever exist, and a spare copy that differs from the live file. No step
of a change leaves such a spare. Another program must have changed the live file, and the
client has opened the vault with it just before. A live file that can't be parsed opens nothing,
so then every other key file is kept: `RECOVERY_REQUIRED`. It never changes an existing live file. A replace
that isn't crash-safe (FAT, exFAT, some SMB servers) can leave no live file: then a copy
of the backup, the live file as it was before the change, is written to the live name
first. Without a backup the staged file may be the only key file left, so nothing is
deleted and the answer is `RECOVERY_REQUIRED`. Result: `{}`. Before 2026-12-05 the backup
was kept, which left a second key file that opened with the same password for good.

`rewrapStatus {"vaultDir","operationId"}`: reads, without a password and without changing
anything, which key files of this operation exist and how each compares with the live file
byte for byte. Result:
`{"live": true, "staged": "missing" | "sameAsLive" | "differs", "backup": ...}`, where
`differs` is also the answer when there's no live file. The spare copy isn't part of it. No key is
unwrapped. Part of the
`rewrap` capability from 2026-12-08: an older worker answers `PROTOCOL` (unknown op), and
recovery then stops without changing anything.

### 4.11 `mount` and `unmount`

`mount {"handle","mountPoint","readOnly":false,"volumeName":"Personal","root":"content"}`:

- Uses the `org.cryptomator.integrations.mount.MountService` providers bundled with the
  worker. Only local, single-user providers are allowed (WinFsp local, not WinFsp
  network. macFUSE or FUSE-T. Linux FUSE without `allow_other`). WebDAV providers are
  never used.
- `mountPoint` is a drive letter root such as `V:\` on Windows, or an existing empty
  private directory on macOS and Linux.
- `readOnly` (default false) and `volumeName` are optional. `volumeName` is 1 to 32
  characters, each a letter (Unicode `Alphabetic`), a digit (Unicode `Numeric`), a space, `.`,
  `-` or `_`, starting with a letter or digit and not ending with a space or dot. FUSE parses
  commas and equals signs as option syntax, so they're never allowed. Anything else is
  `PROTOCOL`. The Rust client checks the same rule first and gives `INVALID_SELECTION`.
- `root` is optional. Without it the whole vault is mounted. With it, only that vault folder
  is: a protected file's vault is mounted with `root: "content"`, so `.lockwell/` (section 4.16)
  is never visible to programs. `root` follows the vault path grammar of section 3
  (`PATH_UNSAFE`) and must name an existing folder with no link on the way: missing is
  `PAYLOAD_MISSING`, a link, junction or reparse point `PATH_UNSAFE`, and a file (anywhere on
  the way) `INVALID_SELECTION`.
- The checks run in this order: a handle that is already mounted gives `ITEM_BUSY`, then
  `mountPoint` (`PATH_UNSAFE`), `volumeName` (`PROTOCOL`), the `root` rules above, no provider
  available `DEPENDENCY_MISSING`, the mount point rules below, and a mount failure
  `MOUNT_FAILED`. So a refused `root` never mounts anything, also where no provider is
  installed.
- A read-write mount writes the spare copy of the key file (4.3) when it's missing or differs, for
  vaults made before there was one. Only when the live key file still is byte for byte the one
  that this handle's password opened. Best effort: a failure is logged and the mount goes on.
- Result: `{"mountPoint": "...", "provider": "WinFsp"}` after the mount is ready.

The mount is private to the current user (plan section 4.4, threat model T6):

- WinFsp turns a FUSE file's owner, group and other permission bits into an access control
  list for the owner, the owner's primary group and Everyone. fuse-nio-adapter reports `0555`
  or more for every item of a vault on Windows, so without a mask every local account could
  read and run the unlocked files through the volume's device path, even though only the
  owner's session sees the drive letter (measured with WinFsp 2.2: Everyone had read and
  execute). On Windows the worker therefore always passes `-oumask=0077` (`0277` for a
  read-only mount, instead of WinFsp's own read-only switch, which uses a mask that lets
  everyone read). Items then show as `0700` (`0500`).
- After the mount is ready, the worker reads the access control list Windows reports for the
  mount root. Its owner must be the current user, compared by security ID with the user of the
  worker's own access token (`GetFileSecurityW` and `GetTokenInformation`), not looked up by
  name, which can fail for Microsoft Entra ID accounts or find another account of the same
  name. No entry for any other account but SYSTEM may allow reading, writing, running,
  deleting or changing anything. The baseline
  WinFsp gives Everyone on every item (read attributes, the access list, extended attributes,
  synchronize) is allowed: fuse-nio-adapter turns extended attributes off on Windows. If the
  check fails, the worker removes the drive by force at once (WinFsp's forced unmount), also
  while another account holds a file open on it: the drive is seconds old and was never handed
  out, so nothing of the user's can be pending. Then it answers `MOUNT_FAILED`. If even the
  forced unmount fails, every later `unmount`, `shutdown` and the cleanup after stdin ends force
  it again. A provider without mount
  flags can't be made private on Windows and also gives `MOUNT_FAILED`.
- On macOS and Linux, a FUSE mount without `allow_other` is only reachable by the user who
  mounted it, and the mount folder must be private (checked above).

Nothing outside `root` can be reached through the mount. The counting view below is confined
to the root folder (`CountingFileSystem` with a root):

- Every path the provider hands over is normalised, and anything that isn't the root folder or
  inside it doesn't exist (`ENOENT` to the program). fuse-nio-adapter 7.1.0 builds its paths with
  `root.resolve(path)` and doesn't normalise them itself.
- No link is ever followed. Opens, attribute reads and writes, access checks, copies and
  `toRealPath` act on a link itself. cryptofs 2.12.1 resolves a link's target inside the vault
  when it follows one (`../.lockwell/item.json` from `content/` reaches the metadata), and the
  adapter opens files without `NOFOLLOW_LINKS`. cryptofs never follows a link in the middle of a
  path, so a link as a folder on the way fails as a missing folder.
- The root folder can't be deleted, moved or replaced.
- The view hands cryptofs the normalised path it checked, so the check and the use always see
  the same path.

Without `root` the view behaves as before: links in a vault made by another client are followed
the way cryptofs follows them.

On every mount, with or without `root`, new links (symbolic and hard) can't be created.
Lockwell can't restore a vault that holds a link (remove protection stops with `PATH_UNSAFE`),
so a package manager or version control tool on macOS or Linux that makes one gets an error
then, instead of a vault that can't be turned back into a folder later. The counting view
refuses them with access denied. On macOS and Linux a program gets `EPERM` ("Operation not
permitted") for a symbolic link, what a file system without links answers. jfuse 0.8.1 has no
`link` callback, so libfuse answers a hard link with `ENOSYS`: Linux's FUSE module turns that
into `EPERM` too, and macOS passes on "Function not implemented" (measured with FUSE 3 on
Ubuntu 24.04 and macFUSE 5.5 on macOS 26). On Windows the provider turns the refusal into an
I/O error.

The same goes for names (`NameGuard`). A new name that the name rule of section 3 refuses, or
that Lockwell reserves (`.lockwell-data`, names with `.lockwell-retired-`,
`.lockwell-restoring-` or `.lockwell-tmp-`, as `lockwell_core::layout::is_reserved_name`), is
refused when a file or folder is created, or renamed or copied to a name that isn't there yet:
`EINVAL` on macOS and Linux. So is a name that differs from another one in its folder only in
letter case or Unicode form, by either key of section 3: `EEXIST`. The view checks it, so every
provider gets the rule. On Windows, where the provider can't be given these errors, the program
gets an I/O error, and Windows refuses most such names itself. Names already in the vault keep
working: they open, change, rename away and delete as before, and replacing an item by its
exact name is no new name. To find twins the view lists a folder once and keeps a 64-bit hash
of each key of each name (about 20 bytes a name, never logged), updated with each change
through the mount. A taken hash doesn't refuse a name by itself: the folder is listed again,
and a twin found there is looked up before the name is refused. At most 64 folders and
1,000,000 names are kept. A folder with more names isn't checked for twins: listing it for
every new name would stall the programs that use it (0.7 seconds per new file at 250,000
names). Remove protection still refuses such twins, naming them. The check and the change
happen under the lock of the folder (and of the source folder of a move, taken in path order),
so 2 programs can't make twins in 1 folder at the same moment, and a folder that takes long to
list holds up only the changes in that folder.

A new file gets read and write permission for its owner, and a new folder search permission
too, whatever mode the program asked for. fuse-nio-adapter passes the mode on and cryptofs
gives it to the encrypted file, while `chmod` changes nothing (below). So `0444` (git's
objects, files from archives) made later opens for writing fail with `EROFS` and `git add`
failed, and `0200` or `0000` left an encrypted file that remove protection couldn't read.
Files made before this keep their mode: remove protection then stops with `PERMISSION_DENIED`
naming the file (section 2).

A file channel opened for writing forces its file to storage before it closes, also when
nothing was written through it: cryptofs writes a new file's header, and a truncation on
open, only at close. So a file a program saved and closed is on storage, not only in a cache,
by the time the mount reports nothing open and a lock can go ahead.

Failed writes. cryptofs 2.12.1 holds back the error of a chunk it couldn't write (a full disk, a
share that went away, storage that took only part of it) until the next flush, force or close of
that file. fuse-nio-adapter 7.1.0
forces a file only in its FUSE `release`, where it logs the error, and every kernel ignores what
`release` answers. So the worker counts them itself:

- A channel opened for writing whose write, truncation, transfer into the file, writable
  mapping, force or close fails adds its file to the failed writes. A failed write, flush or
  close of an output stream counts the same way. A write can fail on its own, when cryptofs
  can't load the chunk it changes (a share that went away for a moment), after the kernel
  told the program it worked (macOS and Windows cache writes), and the next force can then
  succeed. Each file counts once, however many of its handles fail: the worker keeps the path
  the file had in the vault when it was opened, in its own memory only.
- The count belongs to the handle and stays until `close`: every `unmount` reports it as
  `failedWrites`, also a repeated one, and `mountActivity` reports it while the mount is there.
  No name is ever reported or logged, only the number.
- On macOS (FSKit and the kernel extension) and Linux the worker serves the mount itself
  (below) with a FUSE `flush`, which the kernel sends when a program closes the file. It forces
  the open file, so the error comes before the program's `close` returns. A file nothing changed through since its
  last force isn't forced again, so closing a file that was only read stays cheap. On Linux the
  program gets `EIO` from `close`. macFUSE's FSKit backend calls the flush but drops its error
  (measured with macFUSE 5.5 on macOS 26): the program's `close` succeeds there.
- Windows can't do the same: WinFsp's `Cleanup` and `Close` callbacks, where a FUSE `flush`
  could run, have no result, and `CloseHandle` never reports a failed save. A program that calls
  `FlushFileBuffers` first gets the error from that call. Otherwise only the lock can tell.

The lock still completes when the unmount is clean and `failedWrites` is above 0: the vault is
consistent, only the last changes to those files are lost. The controller tells the user how
many files (section 6).

On macOS and Linux the worker doesn't use fuse-nio-adapter's own mount providers but builds the
mount the way they do (`MacFuseMount` for macFUSE through FSKit or, before macOS 15.4, its kernel
extension, `LinuxFuseMount` for Linux), with the same library, names, flags and program name, and
serves their file system wrapped (`LockwellFuseAdapter`): the flush above, the unmount rules
above, the name errors above, and:

- On Linux a `rename` that answers `EINVAL` to any `renameat2` flag. fuse-nio-adapter 7.1.0
  ignores the flags and replaces the target, so `RENAME_EXCHANGE` (`mv --exchange a b`)
  destroyed `b`. Programs fall back to a plain rename when they get `EINVAL`.
- On macOS no flag gets that far. FSKit hands `renamex_np` with `RENAME_SWAP` to macFUSE as a
  plain rename over the target, although the volume reports no swap support, so the target is
  replaced and the program is told it worked. A `renamex` callback registered with libfuse
  sees the same (measured with macFUSE 5.5 on macOS 26), so the worker registers none.
  `RENAME_EXCL` onto an existing item is refused by the kernel (`EEXIST`) and `exchangedata`
  with `ENOTSUP`. Only a fix in macFUSE or FSKit can refuse the swap.
- An `rmdir` that deletes only an empty folder, counting every entry, and never anything in
  it. fuse-nio-adapter's deleted the folder's `._*` and `.DS_Store` files first, also when they
  were all it held (or when the `rmdir` then failed), and FSKit mounts hide those names, so a
  tool that removes "empty" folders deleted protected files for good. A folder with any entry
  now gives `ENOTEMPTY`. On Windows, fuse-nio-adapter's `rmdir` still runs, but WinFsp only
  calls it for a folder whose listing (which shows those names there) was empty when the
  delete was requested.
- A `chmod` that's accepted and changes nothing, like `chown`: fuse-nio-adapter's changed the
  permissions of the encrypted file in storage, and `chmod 000` could stop a later restore. On
  a read-only FSKit mount `chown` and `chmod` are refused with `EROFS`, like every other change.
- macFUSE's library (`/usr/local/lib/libfuse.2.dylib`) is loaded only when the file and every
  folder above it, as named and as links resolve, belong to root or to the user and can't be
  changed by other accounts, by their group only when that's `wheel` or `admin`. The same goes
  for the files of macFUSE's bundle the library loads and runs, where they exist: its mount
  framework (`/Library/Filesystems/macfuse.fs/Contents/Frameworks/MFMount.framework/Versions/A/MFMount`)
  and its mount helper (`.../Contents/Resources/mount_macfuse`). Otherwise `mount` answers
  `DEPENDENCY_MISSING`, with a message that names the first item that fails, its owner or group,
  and the command an administrator can run: `sudo chown -h root <item>`, `sudo chmod g-w
  <item>` or `sudo chmod o-w <item>`, or to reinstall macFUSE when the item can't be checked.
  A Homebrew set up by another account on an Intel Mac owns `/usr/local/lib`, for example.

Java programs on a Windows mount: `java.nio.file.Files.move` without `ATOMIC_MOVE` compares the
volume serial number and file index of source and target first and does nothing if they're
equal. fuse-nio-adapter 7.1.0 reports no file index (every file has index 0), so such a move on
the mount silently does nothing, measured with Temurin 25.0.5.1 and WinFsp 2.2. `ATOMIC_MOVE`
calls `MoveFileEx` directly and works, as does every native rename (`MoveFileExW`, `ReplaceFileW`,
Rust's `fs::rename`, editors). This affects whole-vault mounts the same way. jfuse 0.8.1, which
fuse-nio-adapter is built on, has no way to report a file's inode number, so the worker can't
fix it. The README tells users about it, and how to avoid it in JetBrains IDEs (turn off
"safe write").

`unmount {"handle"}`: graceful unmount only. Result:
`{"status": "clean" | "openHandles" | "storageUnavailable" | "uncertain", "mounted": false, "failedWrites": 0}`.

- `clean` means the mount is gone and every change reached storage, apart from the
  `failedWrites` files above. On macOS and Linux the worker first syncs the volume that holds the
  vault (below). `openHandles` and `storageUnavailable` leave the mount in place.
- `uncertain` leaves the mount in place when the provider's unmount failed (`mounted: true`).
  When the mount is gone but the worker can't confirm the write state, it says
  `mounted: false`: releasing the mount failed, a writable volume was detached with open handles
  or failed writes, the FUSE loop didn't stop within 10 seconds, or the vault flush failed. On
  Windows the provider's unmount itself stops the loop, and jfuse 0.8.1 lets go of the drive even
  when that takes too long, so that counts as gone too.
- An externally ejected read-only volume can report `clean` once its resources have closed.
  A writable volume also needs zero open handles, zero failed writes and a successful flush.
  Open handles count at the moment the volume went away, not when the worker's unmount runs:
  a forced eject (`umount -f`, `diskutil unmount force`) ends the FUSE session without closing
  the files programs have open, and fuse-nio-adapter closes them itself then, so afterwards
  nothing looks open. The worker keeps what was open when the session ended (measured with
  macFUSE 5.5 on macOS 26: the program's next write fails with `EIO`).
- That uncertainty sticks to the handle. Every later `unmount` answers `uncertain` with
  `mounted: false`, and `shutdown` answers `WRITE_OUTCOME_UNKNOWN` (section 4.13), never clean:
  a retry would otherwise find nothing to do and look clean. If the handle is mounted again,
  the unmount of that mount answers `uncertain` too, never `clean`. So does every unmount after the
  provider failed with an exception it doesn't announce, which leaves the mount in place: how far it
  got isn't known.
- A handle that isn't mounted, and never ended uncertain, gives `clean`.
- `mounted` is whether the mount is still there after this call. `failedWrites` is the handle's
  count of failed writes (above).

Durable folder changes. cryptofs forces file contents (above), but not what it changes in
folders: a new folder's `dir.c9r`, renames and deletes. A power cut after a lock could leave an
empty `dir.c9r`, which hides the whole folder. So before it answers `clean` on macOS and Linux,
after the provider's unmount, the worker syncs the volume that holds the vault. Linux calls
`syncfs` on a descriptor of the vault folder. macOS calls `sync_volume_np` with
`SYNC_VOLUME_WAIT` and `SYNC_VOLUME_FULLSYNC`. If the filesystem refuses the full sync as
unsupported, macOS retries with `SYNC_VOLUME_WAIT`. If both requests are unsupported, as on
the Samba test share, the worker flushes the vault's record files and directories individually.
That fallback takes longer on large vaults. A NAS controls whether an acknowledged flush reaches
its physical storage. Read-only mounts skip this step. Windows volume flushes require administrator
rights, so the worker skips them there too.

Open files block the unmount (plan section 6.4, "Close files to lock"):

- The worker mounts a counting view of the vault, not the vault itself. The view passes
  every call on unchanged and counts what the mount provider opens through it: file
  channels, byte channels, input and output streams, and directory streams. A handle counts
  from just before its open until its close. A failed open gives its count back at once. A
  close gives it back exactly once, also when the close fails.
- So a file counts while any program has it open on the mount: for reading or writing, with
  or without changes that reached the worker, and while it's memory-mapped (the provider
  hears about the close only when the mapping is gone). A folder counts only while the
  provider is reading its entries.
- Open folders don't count. fuse-nio-adapter 7.1.0 keeps nothing for an open folder
  (`opendir` and `releasedir` do nothing), so a terminal whose current folder is on the
  mount, or an Explorer window that shows it, doesn't block the unmount. They lose the folder
  when the mount goes. No data is lost.
- `unmount` first waits up to 3 seconds for the count to reach 0, because Explorer, previews
  and virus scanners open files for a moment. If something is still open after 3 seconds,
  the answer is `openHandles` and the provider isn't asked at all.
- With nothing open, the provider's own graceful unmount runs. If it refuses as busy
  (WinFsp: unsaved changes or a running operation on the root. Linux and macOS: "Device or
  resource busy"), the worker asks again every 250 ms until the same 3 seconds are up, then
  answers `openHandles`. Other failures are answered at once. Nothing is ever forced, apart
  from a Windows drive that failed the privacy check (above).
- The count is checked just before the provider unmounts. A file that a program opens in the
  few milliseconds between that check and the unmount isn't seen.
- Every graceful unmount works this way: `unmount`, `shutdown` (section 4.13) and the
  cleanup after stdin ends, which tries again every 10 seconds until the mount is free.

The worker build pins integrations-api 1.10.1 and fuse-nio-adapter 7.1.0:

- `MountService.get()` also loads provider jars from a directory named by the
  `cryptomator.pluginDir` system property. The worker doesn't call it. It loads providers
  with `ServiceLoader` and its own class loader, and clears that property at startup.
- `WinFspNetworkMountProvider` (a UNC network mount) extends `WinFspMountProvider` (the local
  drive), so a type check would let it through. Providers are matched by exact class name:
  `WinFspMountProvider`, `MacFuseMountProvider`, `FuseTMountProvider` and
  `LinuxFuseMountProvider`. Providers that advertise a loopback host or port capability are
  refused as well.
- The local WinFsp provider's graceful `unmount()` refuses only while the mount has files
  with unsaved changes (or a busy root lock). Files that are merely open don't block it: the
  mount goes away and a write still in a program's own buffer is lost (its later flush fails
  with "The device is not ready"). That's why the worker counts open files itself (above).
  No public API of fuse-nio-adapter 7.1.0 reports open files: `isInUse()` reports only unsaved
  changes, and the table of open files is private.
- On Linux and macOS the graceful unmount runs `fusermount3 -u` (from `/usr/bin`, `/bin` or
  `/usr/local/bin`, else the search path) or `/sbin/umount` (never one found through the search
  path). When it fails, an upstream exception's message only says that the command failed, and
  the reason ("Device or resource busy", "Resource busy") is in the command's stderr, which the
  exception keeps in a private field. The worker's own mounts put it in the message. The worker reads that text (for classification only, it's never logged or sent),
  so files in use give `openHandles` there too instead of `uncertain`.
- On macOS, `Mount.close()` force-unmounts when a graceful unmount hasn't succeeded yet, and
  the shared `close()` stops the FUSE loop whatever is open. The worker calls `close()` only
  after `unmount()` succeeded and calls `unmountForced()` only for a Windows drive that failed
  the privacy check.
- A read-only mount (`readOnly: true`) is enforced by the counting view itself: opening for
  writing, creating, deleting, moving, copying to and setting attributes (also through an
  attribute view) are refused with access denied, whatever the provider does. The
  provider's own read-only switch is used only where it exists and isn't WinFsp's (which
  uses a mask that lets everyone read, see above). macFUSE mounts get `-r` and Linux mounts
  `-oro`, so the kernel refuses changes there first, with "Read-only file system". On Windows a program's delete is
  reported as done before the file system is asked (the deletion happens when the file
  closes), so a refused delete looks successful to the program, but the file stays on the
  drive and in the vault (measured on WinFsp 2.2). Writes, new files, new folders and
  renames get access denied as usual.
- FUSE-T is disabled by default. Its default mount flags select an SMB backend served
  through a local loopback server. The development override is the Java system property
  `lockwell.mount.allowFuseT`, which the Rust launcher leaves unset.

### 4.17 `mountActivity`

`mountActivity {"handle"}`: what is happening on the handle's mount. Result:
`{"openHandles": 0, "idleMillis": 41250, "failedWrites": 0}`. `openHandles` counts what is open
through the mount right now (as for `unmount` above). `idleMillis` is the time since a file or
folder was last opened or closed through the mount, or since the mount started if nothing ever
was, and 0 while anything is open: a program reading or writing through an open handle is
activity too. `failedWrites` is the handle's count of files whose changes failed to reach
storage so far (section 4.11). A handle that isn't mounted gives `INVALID_SELECTION`.

The controller doesn't send this request: Lockwell has no lock for inactivity, so an
unlocked item stays unlocked until it's locked. Older builds counted `idleMillis` as use of
the item for that lock.

### 4.18 `auditVault`

`auditVault {"handle"}`: checks that a listing of the vault shows every item its storage
holds. Result: `{"listedItems": 9, "storedItems": 9, "hiddenItems": 0}`.

cryptofs 2.12.1 leaves out of a listing, with only a log warning, every item it can't read: a
name that doesn't decrypt, a folder whose `dir.c9r` is empty or damaged, a folder whose
content folder is missing, a long name whose `name.c9s` is missing, and a content folder no
item points to. Every check built on a listing (`listTree`, `exportTree`, the hashes) then
agrees with a tree that lacks those items, and deleting the package after a restore would
delete them for good. So the worker counts the storage itself:

- Every `.c9r` or `.c9s` name in a content folder (`d/XX/YYYY...`) is 1 item, except the
  folder ID backup `dirid.c9r`. The listing must show the same number of items (files,
  folders and links).
- Every content folder belongs to 1 listed folder, and 1 to the vault root, so there are
  listed folders plus 1 of them.
- A link in the storage counts as hidden too: cryptofs never makes one.
- A file whose stored size can't exist counts as hidden too. cryptofs writes a header (68 bytes with
  `SIV_GCM`, 88 with `SIV_CTRMAC`), then full chunks of 32 KiB plus an overhead (28 or 48 bytes),
  and a last chunk that holds at least 1 byte. An empty file is the header alone. So a file
  shorter than its header, or with 1 to 28 (1 to 48) bytes after its last full chunk, was cut
  short. cryptofs shows the second kind as an empty file, whatever its full chunks hold. A cut at
  any other size is for the hashes to find.

`hiddenItems` is the sum of all that. Only 0 means every item can be read and copied.
Names without either suffix (`desktop.ini`, `.DS_Store`) aren't vault items and are ignored,
and so are names that start with a dot. cryptofs never lists those (`C9rConflictResolver` skips
them), and macOS writes an AppleDouble file `._<name>.c9r` next to every item it touches on
exFAT, FAT and SMB shares without stream support.
Nothing is changed and no file content is read. A mounted handle gives `ITEM_BUSY`, a missing
`d/` folder `PAYLOAD_MISSING`. The walk can be cancelled.

It emits `progress` events like the other walks (section 2), so a long audit on slow storage is
never silent: `filesDone` counts every item and folder that the 2 walks (the listing, then the
storage) have looked at so far, and `bytesDone` is 0.

The Rust workflows require `hiddenItems: 0` before they delete an original after a lock
(every verifying listing) and before they delete a package after a restore (right before the
package is moved aside, and again on the moved package). A restore that keeps the package
doesn't require it: nothing is deleted, and every readable file is restored.

### 4.19 `setReadOnly`

`setReadOnly {"handle"}`: the handle's mount refuses every change from now on, until the
handle closes. Result: `{}`. A handle that isn't mounted gives `INVALID_SELECTION`.

- Refused like on a read-only mount (4.11): opening for writing, creating, deleting, moving,
  copying to and setting attributes, with access denied. A file that was open for writing
  before the switch refuses every further write, truncation and writable mapping too. Programs
  on macOS (FSKit) and Linux (FUSE 3) see an input/output error (measured).
- Reading still works. What was written before the switch is still forced at its close, and
  `unmount` still writes out the volume as for any read-write mount.
- A refused change that would have saved data counts its file once in `failedWrites` (4.11),
  so the lock reports it like any other lost change: a write or truncation through a file open
  from before, an open that truncates a file or creates a new one, and a copy. The kernel may
  have taken a refused write into its own cache first (macOS), so the program may hear about it
  only at the close, or not at all. Other refusals don't count, as no data is lost that the
  program doesn't hear about at once: opening for writing without writing (programs do that to
  read, or to check access), a time or attribute change, a writable mapping, a delete, a move
  and a new folder.
- The controller sends it when the item's claim was cleared or taken over on another device
  while it was unlocked here, so 2 devices never write the item at once. It then locks the
  item as soon as its files are closed.

### 4.12 `cancel`

`{"v":1,"id":<new id>,"op":"cancel","target":<id of running request>}`. Sets the
running request's cancellation flag and immediately answers `{}` for the cancel id.
The target request then ends with error `CANCELLED` at its next safe point, for a copy or a listing
with hashes within about 20 seconds, also when storage doesn't answer a file (4.4). The walk
itself, which lists folders and reads attributes, still has to wait for storage.

### 4.13 `shutdown`

Closes every handle (graceful unmounts only, each with the wait for open files of section
4.11), answers `{}`, and exits with status 0. If a mount can't be removed it answers with
`OPEN_HANDLES` and stays running. If every mount is gone but a handle's write state is unknown
(an `unmount` of it answered `uncertain` with `mounted: false`, section 4.11), it closes every
handle, answers `WRITE_OUTCOME_UNKNOWN` and exits with status 0: nothing is left to retry.

### 4.14 `importFile`

Request: `{"handle": "...", "sourceFile": "...", "destPath": "content/Passport.pdf"}`.

- Copies the one regular local file `sourceFile` (absolute, section 3) to the new vault path
  `destPath` (section 3, portable names). Missing folders on the vault path are created. Nothing
  is ever overwritten (`CREATE_NEW`).
- The checks run in this order: a mounted handle `ITEM_BUSY`, `sourceFile` (`PATH_UNSAFE`),
  `destPath` (`PATH_UNSAFE`), then `sourceFile` on disk without following links: missing
  `INVALID_SELECTION`, a link, junction or other reparse point (OneDrive placeholders included)
  `PATH_UNSAFE`, a folder `INVALID_SELECTION`, anything else that isn't a regular file
  `PATH_UNSAFE`. Cancellation is checked next, so a cancelled request creates nothing. Then the
  folders on the vault path: a link `PATH_UNSAFE`, a file `INVALID_SELECTION`. An item that
  already exists at `destPath` (file or folder) is `DESTINATION_EXISTS`.
- Copies like `importTree`: the source opened without following links, a 1 MiB buffer, the copy
  forced to storage, its last-modified and creation time set to the source's, cancellation checked
  before every read, `progress` events as in section 2.
- Emits exactly one `entry` event: `path` is `destPath`, `kind` `file`, and `size`, `mtimeMs`
  and `sha256` describe the bytes the worker actually read. Folders it created aren't reported.
- On a failure after the copy started, the partial file stays in the vault, as with `importTree`.
  The controller discards that vault.
- Result: `{"files": 1, "dirs": 0, "bytes": N}`.

### 4.15 `exportFile`

Request: `{"handle": "...", "srcPath": "content/Passport.pdf", "destFile": "..."}`.

- Copies the regular vault file `srcPath` (section 3 grammar) to the new local file `destFile`
  (absolute, section 3). Allowed while the handle is mounted, like `exportTree`.
- The checks run in this order: `srcPath` (`PATH_UNSAFE`), `destFile` (`PATH_UNSAFE`), the
  parent of `destFile`: missing or not a folder `INVALID_SELECTION`, a link or reparse point
  `PATH_UNSAFE`. Then `srcPath` in the vault without following links: a link anywhere on the way
  `PATH_UNSAFE`, a file as a folder on the way `INVALID_SELECTION`, missing `PAYLOAD_MISSING`, a
  folder `INVALID_SELECTION`. Then `destFile` is created with `CREATE_NEW`: an existing item is
  `DESTINATION_EXISTS` and stays untouched.
- Copies like `exportTree`: forced to storage, the vault file's last-modified and creation time
  restored, new default attributes and permissions. A damaged file is `VERIFICATION_FAILED`, also
  one that was cut short (4.18).
- Emits exactly one `entry` event for `srcPath` with the hash of the bytes written.
- On a failure after `destFile` was created, the worker leaves it in place for the controller
  to inspect and clean up, as with `exportTree`.
- Result: `{"files": 1, "dirs": 0, "bytes": N}`.

### 4.16 `writeMetadata` and `readMetadata`

Small JSON documents of Lockwell's own inside the vault, only under the folder `.lockwell/`.
They're vault files like any other, so cryptofs encrypts their names and contents. A protected
file's vault holds `.lockwell/item.json`, for example
`{"schemaVersion":1,"kind":"file","primaryName":"Passport.pdf","createdAtUnix":1733300000}`. The
worker checks the JSON, never its meaning. Neither the path nor the document ever reaches a
message or a log line.

`path` follows section 3 with portable names, starts with `.lockwell/` and has at least one more
name, else `PATH_UNSAFE`. Paths are case-sensitive: `.Lockwell/item.json` is refused.

The document rule, applied on the way in and on the way out:

- at most 65536 UTF-8 bytes,
- strict JSON (RFC 8259): no comments, no `NaN` or `Infinity`, no single quotes, no trailing
  commas, no leading zeros, no raw control characters in strings, no byte order mark,
- valid Unicode: no unpaired surrogate, also not from a `\u` escape,
- exactly one top-level object, and only white space after it,
- no duplicate key in any object,
- at most 32 levels of objects and arrays (the top-level object is level 1),
- every number finite when read as a double (`1e400` is refused, `1e-400` is fine).

`writeMetadata {"handle","path","json"}`:

- The checks run in this order: a mounted handle `ITEM_BUSY`, `path` (`PATH_UNSAFE`), the
  document rule (`PROTOCOL`, nothing written), the folders on the way (a link `PATH_UNSAFE`, a
  file `INVALID_SELECTION`), then an existing item at `path`: a link `PATH_UNSAFE`, a folder
  `INVALID_SELECTION`.
- Missing folders on the way are created. The bytes go to a new file
  `.lockwell-tmp-<32 hex digits>` next to the target (`CREATE_NEW`, forced to storage), which is
  then moved over the target with `ATOMIC_MOVE` and `REPLACE_EXISTING`. cryptofs passes the move
  to the storage's own rename, which replaces the target in one step. If the storage can't move
  atomically: `UNSUPPORTED_FS`. Any other failed move: the mapped I/O error, `WRITE_OUTCOME_UNKNOWN`
  when the cause is unknown. The temporary file is deleted after a failed move when it's still
  there.
- The target is read back and compared: a difference is `VERIFICATION_FAILED`.
- Result: `{}`.

`readMetadata {"handle","path"}`:

- Allowed while the handle is mounted. `path` (`PATH_UNSAFE`), then the folders on the way as
  for `writeMetadata`.
- Missing (the document or a folder on the way): `{"json": null}`. A link `PATH_UNSAFE`, a
  folder `INVALID_SELECTION`.
- Reads at most 65536 bytes without following links. Larger, not UTF-8, or breaking the
  document rule: `UNSUPPORTED_FORMAT`.
- Result: `{"json": "<the document>"}`.

## 5. Exit codes

0 normal shutdown, also after stdin EOF. 2 protocol violation. 3 unexpected internal error
(after writing an `INTERNAL` error response if possible). Any other status means the JVM died.

## 6. What the Rust client adds

`WorkerEngine` (`crates/engine-api`) checks these before sending, so the worker never sees
them:

- On Windows, a runtime or jar path with a character outside the ANSI code page (section 1):
  `DEPENDENCY_MISSING`, and nothing is started.
- Paths the worker would refuse: relative, not Unicode, containing NUL, with a `.` or `..`
  segment, or on Windows with a `\\?\` or `\\.\` prefix: `PATH_UNSAFE`. `std::fs::canonicalize`
  returns `\\?\` paths on Windows, so the controller must not pass its result unchanged.
- Vault paths outside the grammar of section 3, a `destPath` or metadata path with a name that
  isn't portable, or a metadata path outside `.lockwell/`: `PATH_UNSAFE`
  (`lockwell_engine_api::is_portable_vault_path` and `is_metadata_path`).
- A metadata document that breaks the rule of section 4.16: `INTERNAL`, a caller bug
  (`lockwell_engine_api::metadata_json_problem`). A document that `readMetadata` returns and that
  breaks the rule is `UNSUPPORTED_FORMAT`, without breaking the worker.
- An `importFile` or `exportFile` answer with anything but exactly one file entry for the
  requested path, with a hash and a matching summary: a protocol violation.
- Passwords outside the limits of section 3: `INTERNAL`.
- A volume name outside the rule of section 4.11: `INVALID_SELECTION`.
- A handle issued by another engine instance: `INTERNAL`.
- A `hello` with another `protocolVersion`, or with an `engine` other than `cryptomator-v8` (the
  only format a descriptor can name): `UNSUPPORTED_FORMAT`, and the worker isn't used.
- An operation whose `hello` capability is false: `DEPENDENCY_MISSING` (so `mount` without a
  local provider fails in the client).
- `close` of a handle it counts as mounted, or a second `mount` of one: `ITEM_BUSY`. A handle
  stays counted as mounted after any answer other than a clean error, and after `ITEM_BUSY`.
  The client never kills a worker that may be serving a mount.

Failures of the worker itself:

- No answer to the first `hello` within 30 seconds of the start (`WorkerConfig::start_timeout`):
  the worker is killed (no mount can exist yet) and the start fails with `DEPENDENCY_MISSING`.
  No `cancel` is sent. A JVM that hangs while it starts is given up on after 30 seconds, not
  after the inactivity timeout plus the grace (330 seconds). Later `hello` requests use the
  normal timings below.
- Exit or broken stdout during a request: `WRITE_OUTCOME_UNKNOWN` for `importTree`,
  `exportTree`, `importFile`, `exportFile`, `writeMetadata` and `rewrapCommit`, else `INTERNAL`.
  Later calls fail at once.
- No output for the inactivity timeout (300 seconds by default): one `cancel`, then after 30
  more seconds the worker is declared unresponsive (`WRITE_OUTCOME_UNKNOWN` for the 6 writing
  operations, else `NETWORK_UNAVAILABLE`).
- A line that breaks this document (wrong id, bad shape, oversize, a summary that doesn't match
  the entries): `INTERNAL`, and the worker isn't used again.

Entries reach callers as `TreeEntry` values. Their `Debug` output hides the decrypted `path`
(it shows the length in bytes and a 32-bit tag from SipHash with a random per-process key) and
the `sha256` (it shows only whether one is present), so a stray `{:?}` in a log reveals neither.
Error messages never repeat a path from an `entry` event. Vault paths and metadata documents in
requests are `InnerStr` values, whose `Debug` output shows only their length, and the `Debug`
output of a `readMetadata` result hides the document.

The `VaultEngine` trait gives the newer methods (`mount_with_root`, `import_file`,
`export_file`, `write_metadata`, `read_metadata`, `audit_vault`, `mount_activity`,
`set_read_only`, `has_exited` and `unmount_outcome`) default implementations, so engines and wrappers written before them still
compile. The defaults fail closed with `INTERNAL` (only `mount_with_root` with no root is
served, by `mount`), and `has_exited` says false. A wrapper must forward all of them.

`has_exited` is true once the worker's process has exited. A lock that fails because the
worker exited ends the session and keeps the claim for the guided stale claim recovery,
because whether every write reached storage isn't known. A WinFsp drive ends with the process
that served it, and a dead FUSE mount on macOS and Linux is detached first. An unlock whose
worker exited after the mount was asked for does the same, so the dead mount doesn't make the
recovery refuse.

`unmount_outcome` gives the whole `unmount` answer:
`UnmountOutcome { report, mounted, failed_writes }`. The default calls `unmount` and reports no
failed writes, and `mounted: Some(false)` only for `Clean`. `WorkerEngine` stops counting a handle
as mounted when the answer says `mounted: false`. The lock (`lockwell_operations::session::lock`)
acts on it:

- `Clean` with `failed_writes` above 0 locks and releases the claim (`LockResult::Locked` carries
  the count), and the controller's `locked` reply and `lockAll` result carry `failedWrites`, left
  out when 0. The CLI warns and exits with 4, and the desktop app shows a warning instead of the
  plain confirmation. They say how many files, never which.
- `Uncertain` with `mounted: false` ends the session like an exited worker
  (`LockResult::WritesUnconfirmed`): the worker's vault is closed and it's stopped, the mount
  location is released, and the claim stays with a `RECOVERY_REQUIRED` message that says to check
  the item's files and then run `lockwell recover-claim`.
- Whenever a session ends with its claim kept, this device's heartbeat is removed from the claim
  first. The guided recovery refuses while a heartbeat is recent, and it would point at this
  computer, where the item isn't open any more.
- A `lockAll` result lists sessions that ended that way under `ended`, not under
  `stillUnlocked`, so they don't keep a shutdown waiting.
- A lock nobody asked for (after sleep, a lost claim, a maintenance step that locks the item
  first, the lock-all of a shutdown) keeps what the user must hear (lost changes, or the message
  of a session that ended) as a lock notice in the catalogue, and starts
  `lockwell-desktop lock-warning <launcher>`, which shows it. A `lockwell://` URL can't ask for
  that window. Without the desktop app, `lockwell sessions` shows the notices. Showing one
  dismisses it (`listLockNotices`, then `dismissLockNotice` with its `atUnix`). A later lock
  adds to the item's notice and gives it a later `atUnix`, so that one stays until it's shown.
- A session whose claim was cleared or taken over on another device is switched to read-only
  at once (`set_read_only`, 4.19), the user is told, and it locks as soon as its files are
  closed. Until then its status stays `RECOVERY_REQUIRED`, and the lock reports the changes the
  switch refused as failed writes. A session whose worker exited is locked at the next check,
  which ends it as above, so its heartbeat doesn't keep telling other devices it's in use.

On Unix every worker starts in a process group of its own (`process_group(0)`), with the
termination signals ignored and `-Xrs` (section 1). Ctrl-C or a hang-up in the terminal that
started the controller then doesn't reach the workers, and neither does the SIGTERM of a logout,
which would otherwise end them through the JVM's signal handler with no graceful unmount of the
mounts they serve. The controller stops workers through the protocol, never by signal.

`WorkerConfig::discover` looks for the runtime and the worker next to the real program
(`program_path`): on macOS and Linux a program started through a link resolves it first, so
files someone put next to the link are never started.

Release builds ignore `LOCKWELL_JAVA` and `LOCKWELL_WORKER_JAR` (`WorkerConfig::discover`)
and only start the runtime and the worker installed next to the program. The worker receives
every password, so a variable left in the environment, or set by another program, must never
be able to swap it. Debug builds (tests, CI and the e2e harness) still read both.

## 7. Conformance tests

`crates/engine-api/tests/real_worker.rs` runs the Rust client against the real worker jar when
`LOCKWELL_WORKER_JAR` and `LOCKWELL_JAVA` are set (`LOCKWELL_REQUIRE_WORKER=1` turns a
skip into a failure). Its `conformance` scenario runs the same edge cases against the real
worker and against `MockEngine`, so tests of higher layers that use the mock see the worker's
error codes.

Its `file_conformance` scenario does the same for `importFile`, `exportFile`, the metadata
operations and the mount root refusals, on a vault laid out like a protected file. The worker's
own tests of these rules are `FileOpsTest`, `MetadataTest` and `ConfinedViewTest` (in-process,
on a real vault) and `WorkerEndToEndIT.fileOpsMetadataAndMountRootOverTheProtocol`.

More of the worker's own tests, in-process on real vaults: `SpareKeyFileTest` stops a password
change before every change it makes to the storage and checks the rules of 4.3. `TreeOpsDamageTest`
damages a vault in 10 ways and checks `skipDamaged`. `TreeOpsParallelTest` covers stalled storage and
cancelling. `CryptofsDataSafetyTest` holds the cryptofs 2.8.0 bugs that lost a saved file or froze
the drive, each of which fails there, and `MountIT.aFileSavedWhileTheOldOneIsStillOpenStaysReadable`
repeats the worst of them on a real drive.

With `LOCKWELL_EXPECT_MOUNT=1`, real mounts are tested too: the worker's `MountIT` (run by
`mvn verify`, skipped where no provider is installed, with
`aSaveThatCantReachStorageIsCounted`, which runs the worker under a file size limit so a large
save fails, `aMountSwitchedToReadOnlyRefusesChangesAndCountsThem` (4.19), and on Linux
`renameFlagsAreRefusedOnLinux` and
`aReadOnlyLinuxMountIsReadOnlyInTheKernel`), `real_worker.rs`
`mount_reads_writes_and_refuses_unmount_while_a_file_is_open` and
`mount_with_a_content_root_shows_only_the_content_folder`, and the operations test
`real_worker_lock_is_busy_while_a_file_is_open`. The 2 mount tests in `real_worker.rs` run one
at a time, so they never pick the same drive letter. `MountIT.aSubfolderRootShowsOnlyThatFolder`
and the Rust content root test mount a protected file's vault with `root: "content"` and check
that only the content folder is visible, that `.lockwell/` can't be reached, that an editor's
save (a temporary file renamed over the original) and its lock file reach the vault, that an
open file blocks the unmount, and that the metadata is unchanged afterwards. Each mounts a new synthetic vault in a
temporary folder at a drive letter nothing uses (picked in `lockwell_platform`'s order), or
at a new private folder on Linux and macOS, and unmounts it on every path, also after a
failure. They check reads and writes through the mount, `openHandles` while a file is held
open with a write still in the program's buffer and while a file is open for reading, `clean`
once it's closed, that the drive letter is gone, and that the vault holds every change.
