import Cocoa
import FinderSync

/// Lockwell's Finder Sync extension (plan section 9.2): Lockwell's entries in Finder's
/// right-click menu. It only offers the entries and hands the choice to the Lockwell app as a
/// `lockwell://` request (`LockwellMenu`). Passwords, encryption and every file check stay in
/// the app and its controller.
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
        let verbs = LockwellMenu.verbs(for: FIFinderSyncController.default().selectedItemURLs() ?? [])
        guard !verbs.isEmpty else { return nil }
        let menu = NSMenu(title: "")
        for verb in verbs {
            // Finder copies the items. The tag survives the copy, other properties may not.
            let item = NSMenuItem(title: verb.title, action: #selector(choose(_:)), keyEquivalent: "")
            item.tag = verb.rawValue
            menu.addItem(item)
        }
        return menu
    }

    @IBAction func choose(_ sender: AnyObject?) {
        guard let tag = (sender as? NSMenuItem)?.tag,
              let verb = LockwellVerb(rawValue: tag),
              let selection = FIFinderSyncController.default().selectedItemURLs(),
              LockwellMenu.verbs(for: selection).contains(verb),
              let request = LockwellMenu.request(verb, for: selection[0])
        else { return }
        NSWorkspace.shared.open(request)
    }
}
