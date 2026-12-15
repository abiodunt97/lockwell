import Foundation

// Checks LockwellMenu without Finder. Build and run with:
//   swiftc native/macos-finder/LockwellMenu.swift native/macos-finder/tests/main.swift -o <out> && <out>
// scripts/bundle-macos.sh runs it before it builds the extension.

var failures = 0

func check(_ ok: Bool, _ what: String) {
    if !ok {
        failures += 1
        print("FAIL: \(what)")
    }
}

let folder = URL(fileURLWithPath: "/Users/sam/Finance", isDirectory: true)
let file = URL(fileURLWithPath: "/Users/sam/Passport.pdf", isDirectory: false)
let launcher = URL(fileURLWithPath: "/Users/sam/Tax.LWFOLDER", isDirectory: false)
let fileLauncher = URL(fileURLWithPath: "/Users/sam/Scan.pdf.lwfile", isDirectory: false)

check(LockwellMenu.verbs(for: [folder]) == [.protectFolder], "a folder gets Lock folder")
check(LockwellMenu.verbs(for: [file]) == [.protectFile], "a file gets Lock file")
// Without the list of unlocked items, a protected item gets both Unlock and Lock.
check(LockwellMenu.verbs(for: [launcher]) == [.open, .lock, .restore], "a .lwfolder in any case")
check(LockwellMenu.verbs(for: [fileLauncher]) == [.open, .lock, .restore], "a .lwfile")
// With it, a locked item gets Unlock and an unlocked one Lock.
let list = Data(#"["/Users/sam/Tax.LWFOLDER", "/Users/sam/Café.lwfile"]"#.utf8)
let unlocked = LockwellMenu.unlockedItems(from: list)
check(unlocked?.count == 2, "the list is read")
check(LockwellMenu.verbs(for: [launcher], unlocked: unlocked) == [.lock, .restore], "an unlocked item gets Lock")
check(LockwellMenu.verbs(for: [fileLauncher], unlocked: unlocked) == [.open, .restore], "a locked item gets Unlock")
check(LockwellMenu.verbs(for: [fileLauncher], unlocked: []) == [.open, .restore], "nothing unlocked")
// Finder gives a name's accents in decomposed form: e and U+0301.
let decomposed = URL(fileURLWithPath: "/Users/sam/Cafe\u{301}.lwfile", isDirectory: false)
check(LockwellMenu.verbs(for: [decomposed], unlocked: unlocked) == [.lock, .restore], "accents in either form")
check(LockwellMenu.verbs(for: [folder], unlocked: unlocked) == [.protectFolder], "a folder still gets Lock folder")
check(LockwellMenu.unlockedItems(from: nil) == nil, "no list")
check(LockwellMenu.unlockedItems(from: Data("not json".utf8)) == nil, "a damaged list")
check(LockwellMenu.unlockedItems(from: Data("[]".utf8)) == [], "an empty list")
check(LockwellMenu.verbs(for: []).isEmpty, "nothing selected")
check(LockwellMenu.verbs(for: [folder, file]).isEmpty, "2 items selected")
check(LockwellMenu.verbs(for: [URL(string: "https://example.com/a.lwfolder")!]).isEmpty, "not a local file")
let folderNamedLikeLauncher = URL(fileURLWithPath: "/Users/sam/Odd.lwfolder", isDirectory: true)
check(LockwellMenu.verbs(for: [folderNamedLikeLauncher]) == [.protectFolder], "a folder named .lwfolder")

// Packages are 1 item in Finder: no Lock folder on apps, bundles or document packages.
// Frameworks open as folders in Finder, so they get Lock folder like any folder.
for name in ["Safari.app", "Notes.rtfd", "Plugin.bundle", "X.APP"] {
    let package = URL(fileURLWithPath: "/Users/sam/\(name)", isDirectory: true)
    check(LockwellMenu.isPackage(package), "\(name) is a package")
    check(LockwellMenu.verbs(for: [package]).isEmpty, "nothing for the package \(name)")
}
for name in ["Finance", "Photos 2024", "v1.2", "Odd.lwfolder", "Kit.framework"] {
    let folder = URL(fileURLWithPath: "/Users/sam/\(name)", isDirectory: true)
    check(!LockwellMenu.isPackage(folder), "\(name) is a plain folder")
}
// A file with a package's extension is a file: Lock file.
check(LockwellMenu.verbs(for: [URL(fileURLWithPath: "/Users/sam/Old.app", isDirectory: false)]) == [.protectFile], "a file named .app")
check(LockwellMenu.verbs(for: [folder], isPackage: { _ in true }).isEmpty, "the package check decides for folders")

check(Set(LockwellVerb.allCases.map(\.name)).count == 5, "5 distinct verbs")
check(LockwellVerb.allCases.allSatisfy { !$0.title.contains("\u{2026}") && !$0.title.contains("now") }, "simple labels")
check(LockwellVerb.allCases.allSatisfy { LockwellVerb(rawValue: $0.rawValue) == $0 }, "tags round-trip")

// The same URLs as the desktop app's test `finder_requests_become_the_same_routes_as_arguments`.
// A file URL holds the decomposed form of a name, as Finder gives it: e and U+0301 for \u{e9}.
let tricky = URL(fileURLWithPath: "/Users/sam/Tax + receipts & more =#?\u{e9}.lwfolder", isDirectory: false)
check(
    LockwellMenu.request(.lock, for: tricky)?.absoluteString
        == "lockwell://lock?path=/Users/sam/Tax%20%2B%20receipts%20%26%20more%20%3D%23%3Fe%CC%81.lwfolder",
    "special characters are encoded: \(LockwellMenu.request(.lock, for: tricky)?.absoluteString ?? "nil")")
check(
    LockwellMenu.request(.protectFolder, for: folder)?.absoluteString == "lockwell://protect-folder?path=/Users/sam/Finance",
    "a folder's trailing slash is dropped")
check(LockwellMenu.request(.open, for: URL(string: "https://example.com/x")!) == nil, "only local files")

if failures > 0 {
    print("\(failures) check(s) failed")
    exit(1)
}
print("LockwellMenu: all checks passed")
