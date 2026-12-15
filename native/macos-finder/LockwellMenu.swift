import Foundation
import UniformTypeIdentifiers

/// A choice in Lockwell's Finder menu. `name` is the desktop app's verb and `title` the menu
/// label, the same as the Windows Explorer entries (`crates/platform-api/src/assoc.rs`, whose
/// tests check that this file still matches).
enum LockwellVerb: Int, CaseIterable {
    case protectFolder = 1
    case protectFile
    case open
    case lock
    case restore

    var name: String {
        switch self {
        case .protectFolder: return "protect-folder"
        case .protectFile: return "protect-file"
        case .open: return "open"
        case .lock: return "lock"
        case .restore: return "restore"
        }
    }

    var title: String {
        switch self {
        case .protectFolder: return "Lock folder"
        case .protectFile: return "Lock file"
        case .open: return "Unlock"
        case .lock: return "Lock"
        case .restore: return "Remove protection"
        }
    }
}

/// What the menu offers for a selection, and the request each choice sends to the Lockwell
/// app. Free of Finder and AppKit, so `tests/main.swift` can check it on its own.
enum LockwellMenu {
    /// The URL scheme the app registers in its `CFBundleURLTypes`.
    static let scheme = "lockwell"

    static let launcherExtensions: Set<String> = ["lwfolder", "lwfile"]

    /// The file in `~/Library/Application Support/Lockwell` where the Lockwell app lists the
    /// unlocked items: a JSON array of their paths (`UNLOCKED_ITEMS_FILE` in
    /// `crates/platform-api/src/assoc.rs`).
    static let unlockedItemsFile = "unlocked-items.json"

    /// The choices for the selected items. A protected item (a `.lwfolder` or `.lwfile` file)
    /// gets Unlock when it's locked and Lock when it's unlocked, each with Remove protection.
    /// When the list of `unlocked` items is unknown (nil), it gets both Unlock and Lock: Unlock
    /// on an unlocked item shows its unlocked view. Any other folder gets Lock folder, any other
    /// file Lock file. Nothing for no selection, for more than 1 item (multi-selection isn't
    /// supported, plan section 9.1) or for a package: Finder shows an app, a bundle or a
    /// document such as `.rtfd` or `.pages` as 1 file, so "Lock folder" would be wrong there,
    /// and protecting one would break it. The app checks the item itself. `isPackage` is there
    /// for the checks.
    static func verbs(
        for selection: [URL], unlocked: Set<String>? = nil, isPackage: (URL) -> Bool = isPackage
    ) -> [LockwellVerb] {
        guard selection.count == 1, let item = selection.first, item.isFileURL else { return [] }
        if !item.hasDirectoryPath && launcherExtensions.contains(item.pathExtension.lowercased()) {
            guard let unlocked else { return [.open, .lock, .restore] }
            return unlocked.contains(comparable(item.standardizedFileURL.path)) ? [.lock, .restore] : [.open, .restore]
        }
        if item.hasDirectoryPath && isPackage(item) { return [] }
        return [item.hasDirectoryPath ? .protectFolder : .protectFile]
    }

    /// True when the folder's extension makes it a package, as the system's type list says
    /// (`com.apple.package`: apps, bundles, plug-ins and document packages). Judged by name, so
    /// the sandboxed extension reads nothing on disk. A folder that's a package only through
    /// its bundle bit isn't caught. The app refuses to protect it anyway, as its own checks see
    /// what's inside.
    static func isPackage(_ item: URL) -> Bool {
        let ext = item.pathExtension
        guard !ext.isEmpty, let type = UTType(filenameExtension: ext, conformingTo: .directory) else { return false }
        return type.conforms(to: .package)
    }

    /// The unlocked items' paths from the list's contents, in the form `verbs` compares. Nil when
    /// there's no list or it can't be read: then a protected item gets both Unlock and Lock.
    static func unlockedItems(from data: Data?) -> Set<String>? {
        guard let data, let paths = try? JSONDecoder().decode([String].self, from: data) else { return nil }
        return Set(paths.map(comparable))
    }

    /// A path with its accents in 1 form: Finder may give "e" and a combining accent where the
    /// list has "\u{e9}".
    static func comparable(_ path: String) -> String {
        path.precomposedStringWithCanonicalMapping
    }

    /// `lockwell://<verb>?path=<absolute path>`, or nil for anything that isn't a local file.
    /// The path is percent-encoded, `+`, `&`, `=` and `#` included, so the app reads back
    /// exactly the path Finder gave.
    static func request(_ verb: LockwellVerb, for item: URL) -> URL? {
        guard item.isFileURL else { return nil }
        let path = item.standardizedFileURL.path
        guard path.hasPrefix("/") else { return nil }
        var allowed = CharacterSet.urlQueryAllowed
        allowed.remove(charactersIn: "+&=#?")
        guard let encoded = path.addingPercentEncoding(withAllowedCharacters: allowed) else { return nil }
        var components = URLComponents()
        components.scheme = scheme
        components.host = verb.name
        components.percentEncodedQuery = "path=" + encoded
        return components.url
    }
}
