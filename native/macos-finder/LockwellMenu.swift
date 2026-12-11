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
    case changePassword
    case restore

    var name: String {
        switch self {
        case .protectFolder: return "protect-folder"
        case .protectFile: return "protect-file"
        case .open: return "open"
        case .lock: return "lock"
        case .changePassword: return "change-password"
        case .restore: return "restore"
        }
    }

    var title: String {
        switch self {
        case .protectFolder: return "Lock folder\u{2026}"
        case .protectFile: return "Lock file\u{2026}"
        case .open: return "Unlock"
        case .lock: return "Lock now"
        case .changePassword: return "Change password\u{2026}"
        case .restore: return "Remove protection\u{2026}"
        }
    }
}

/// What the menu offers for a selection, and the request each choice sends to the Lockwell
/// app. Free of Finder and AppKit, so `tests/main.swift` can check it on its own.
enum LockwellMenu {
    /// The URL scheme the app registers in its `CFBundleURLTypes`.
    static let scheme = "lockwell"

    static let launcherExtensions: Set<String> = ["lwfolder", "lwfile"]

    /// The choices for the selected items. A protected item (a `.lwfolder` or `.lwfile` file)
    /// gets Unlock, Lock now, Change password and Remove protection. Any other folder gets
    /// Lock folder, any other file Lock file. Nothing for no selection, for more than 1 item
    /// (multi-selection isn't supported, plan section 9.1) or for a package: Finder shows an
    /// app, a bundle or a document such as `.rtfd` or `.pages` as 1 file, so "Lock folder"
    /// would be wrong there, and protecting one would break it. The app checks the item itself.
    /// `isPackage` is there for the checks.
    static func verbs(for selection: [URL], isPackage: (URL) -> Bool = isPackage) -> [LockwellVerb] {
        guard selection.count == 1, let item = selection.first, item.isFileURL else { return [] }
        if !item.hasDirectoryPath && launcherExtensions.contains(item.pathExtension.lowercased()) {
            return [.open, .lock, .changePassword, .restore]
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
