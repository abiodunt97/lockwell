import Cocoa
import FinderSync

/// Lockwell's Finder Sync extension (plan section 9.2): Lockwell's entries in Finder's
/// right-click menu. It only offers the entries and hands the choice to the Lockwell app as a
/// `lockwell://` request (`LockwellMenu`). Passwords, encryption and every file check stay in
/// the app and its controller. The only file it reads is the app's list of unlocked items, so
/// a locked item offers Unlock and an unlocked one Lock.
@objc(LockwellFinderSync)
final class LockwellFinderSync: FIFinderSync {
    override init() {
        super.init()
        // Finder only asks for menus in monitored folders. Lockwell's entries belong wherever
        // a user keeps files, other volumes included, so it monitors every local folder.
        // Monitoring only the home folder and /Volumes wouldn't help: the sync services whose
        // own Finder Sync extensions can collide with this one keep their folders in the home
        // folder, and /Users/Shared and volumes mounted elsewhere would lose the entries
        // (native/macos-finder/README.md).
        FIFinderSyncController.default().directoryURLs = [URL(fileURLWithPath: "/")]
    }

    override func menu(for menuKind: FIMenuKind) -> NSMenu? {
        guard menuKind == .contextualMenuForItems else { return nil }
        let selection = FIFinderSyncController.default().selectedItemURLs() ?? []
        let verbs = LockwellMenu.verbs(for: selection, unlocked: Self.unlockedItems())
        guard !verbs.isEmpty else { return nil }
        let menu = NSMenu(title: "")
        for verb in verbs {
            // Finder copies the items. The tag survives the copy, other properties may not.
            let item = NSMenuItem(title: verb.title, action: #selector(choose(_:)), keyEquivalent: "")
            item.tag = verb.rawValue
            // The app's icon, so each entry shows it's Lockwell's.
            item.image = Self.menuIcon
            menu.addItem(item)
        }
        return menu
    }

    @IBAction func choose(_ sender: AnyObject?) {
        guard let tag = (sender as? NSMenuItem)?.tag,
              let verb = LockwellVerb(rawValue: tag),
              let selection = FIFinderSyncController.default().selectedItemURLs(),
              // Any verb the item could get: it may have been locked or unlocked since the menu
              // showed, and the app handles each verb in either state.
              LockwellMenu.verbs(for: selection).contains(verb),
              let request = LockwellMenu.request(verb, for: selection[0])
        else { return }
        NSWorkspace.shared.open(request)
    }

    /// The app's icon at menu size, from the extension's own Resources, where
    /// scripts/bundle-macos.sh puts it. Nil without it: the entries then have no icon.
    static let menuIcon: NSImage? = {
        guard let image = Bundle.main.image(forResource: "MenuIcon") else { return nil }
        image.size = NSSize(width: 16, height: 16)
        return image
    }()

    /// The paths of the unlocked items, from the list the Lockwell app keeps in the user's own
    /// Application Support folder. The sandbox moves the home folder, so the account's real one
    /// comes from the user database. The entitlements allow reading this 1 file. Nil when it
    /// can't be read.
    static func unlockedItems() -> Set<String>? {
        guard let home = getpwuid(getuid())?.pointee.pw_dir else { return nil }
        let list = URL(fileURLWithPath: String(cString: home), isDirectory: true)
            .appendingPathComponent("Library/Application Support/Lockwell", isDirectory: true)
            .appendingPathComponent(LockwellMenu.unlockedItemsFile, isDirectory: false)
        return LockwellMenu.unlockedItems(from: try? Data(contentsOf: list))
    }
}
