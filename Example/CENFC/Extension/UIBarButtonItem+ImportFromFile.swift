import UIKit

extension UIBarButtonItem {
    /// The primary button of a record list on a device that cannot read NFC: it
    /// takes the place of Scan, Dump or Read Passport.
    ///
    /// A tap opens the file picker; touch and hold shows `menu` (the list's sort
    /// options). Its title is the existing "Import from File", which VoiceOver
    /// and overflow menus show next to the icon the import menu item already uses.
    static func importFromFile(menu: UIMenu?, action: @escaping () -> Void) -> UIBarButtonItem {
        UIBarButtonItem(
            image: UIImage(systemName: "square.and.arrow.down"),
            primaryAction: UIAction { _ in action() },
            menu: menu
        ).accessibilityLabeled(String(localized: "Import from File"))
    }
}
