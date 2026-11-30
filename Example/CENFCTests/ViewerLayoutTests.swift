@testable import CENFC
import Foundation
import Testing
import UIKit

/// The layout for a device that cannot read NFC (iPad): records arrive as files.
///
/// Tests that change ``AppCapabilities/canReadNFC`` are synchronous, so no other
/// main-actor test runs before they set it back.
@MainActor
struct ViewerLayoutTests {
    // MARK: - NFC switch

    @Test
    func `An override wins over what Core NFC reports`() {
        #expect(AppCapabilities.resolveCanReadNFC(systemAvailable: false, override: nil) == false)
        #expect(AppCapabilities.resolveCanReadNFC(systemAvailable: true, override: nil) == true)
        #expect(AppCapabilities.resolveCanReadNFC(systemAvailable: false, override: true) == true)
        #expect(AppCapabilities.resolveCanReadNFC(systemAvailable: true, override: false) == false)
    }

    @Test
    func `Override flags accept 1, 0, YES, NO, true and false`() {
        #expect(AppCapabilities.parseFlag("1") == true)
        #expect(AppCapabilities.parseFlag("YES") == true)
        #expect(AppCapabilities.parseFlag(" true ") == true)
        #expect(AppCapabilities.parseFlag("0") == false)
        #expect(AppCapabilities.parseFlag("no") == false)
        #expect(AppCapabilities.parseFlag("False") == false)
        #expect(AppCapabilities.parseFlag("") == nil)
        #expect(AppCapabilities.parseFlag("maybe") == nil)
    }

    @Test
    func `The override comes from the environment first, then the launch arguments`() throws {
        let suite = "ViewerLayoutTests.\(UUID().uuidString)"
        let defaults = try #require(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }

        #expect(AppCapabilities.nfcOverride(environment: [:], defaults: defaults) == nil)

        defaults.set(true, forKey: AppCapabilities.nfcOverrideArgument)
        #expect(AppCapabilities.nfcOverride(environment: [:], defaults: defaults) == true)

        let environment = [AppCapabilities.nfcOverrideEnvironmentKey: "0"]
        #expect(AppCapabilities.nfcOverride(environment: environment, defaults: defaults) == false)

        defaults.set("NO", forKey: AppCapabilities.nfcOverrideArgument)
        #expect(AppCapabilities.nfcOverride(environment: [:], defaults: defaults) == false)
    }

    // MARK: - Tools and welcome

    @Test
    func `Transit Balance is hidden where NFC cannot be read`() {
        let transitBalance = String(localized: "Transit Balance")
        let withNFC = ToolsViewController.availableTools(canReadNFC: true).map(\.title)
        let withoutNFC = ToolsViewController.availableTools(canReadNFC: false).map(\.title)

        #expect(withNFC.contains(transitBalance))
        #expect(!withoutNFC.contains(transitBalance))
        #expect(withoutNFC.count == withNFC.count - 1)
    }

    @Test
    func `The welcome page without NFC lists only the features that need no card`() {
        let withNFC = WelcomePageViewController.Configuration.make(canReadNFC: true)
        let withoutNFC = WelcomePageViewController.Configuration.make(canReadNFC: false)

        #expect(withNFC.features.count == 10)
        #expect(withoutNFC.features.map(\.title) == [
            String(localized: "Protocol Tools"),
            String(localized: "Offline & Private"),
            String(localized: "Import & Export"),
        ])
        #expect(withoutNFC.subtitle == String(localized: "View and inspect NFC records exported from your iPhone. Everything stays on this device."))
        #expect(withNFC.subtitle != withoutNFC.subtitle)
    }

    @Test
    func `The welcome sheet goes on the leading side only on iPhone`() {
        #expect(!WelcomePageViewController.placesSheetOnLeadingSide(idiom: .pad))
        #expect(WelcomePageViewController.placesSheetOnLeadingSide(idiom: .phone))
    }

    @Test
    func `The welcome sheet is 150 points shorter only without NFC`() throws {
        let saved = AppCapabilities.canReadNFC
        defer { AppCapabilities.canReadNFC = saved }

        // The page's own size; the navigation controller adds its bar to its own.
        func pageHeight() throws -> CGFloat {
            let presented = try #require(
                WelcomePageViewController.makePresentedController() as? UINavigationController
            )
            let page = try #require(presented.viewControllers.first as? WelcomePageViewController)
            return page.preferredContentSize.height
        }

        AppCapabilities.canReadNFC = true
        #expect(try pageHeight() == 620)

        AppCapabilities.canReadNFC = false
        #expect(try pageHeight() == 470)
    }

    // MARK: - Empty state

    @Test
    func `The import empty state has a button and lets other touches through`() throws {
        var imported = 0
        let emptyState = EmptyStateView.importFromFile { imported += 1 }
        emptyState.frame = CGRect(x: 0, y: 0, width: 400, height: 600)
        emptyState.layoutIfNeeded()

        let button = try #require(emptyState.actionButton)
        #expect(button.configuration?.title == String(localized: "Import from File"))
        #expect(emptyState.label.text == String(localized: "Export records from CENFC on your iPhone, then import them here or drag them in."))

        let buttonCenter = button.convert(CGPoint(x: button.bounds.midX, y: button.bounds.midY), to: emptyState)
        let hit = emptyState.hitTest(buttonCenter, with: nil)
        #expect(hit != nil)
        #expect(hit === button || hit?.isDescendant(of: button) == true)
        #expect(emptyState.hitTest(CGPoint(x: 10, y: 10), with: nil) == nil)
        let labelCenter = emptyState.label.convert(CGPoint(x: emptyState.label.bounds.midX, y: emptyState.label.bounds.midY), to: emptyState)
        #expect(emptyState.hitTest(labelCenter, with: nil) == nil)

        button.sendActions(for: .primaryActionTriggered)
        #expect(imported == 1)
    }

    @Test
    func `The scan empty state has no button and takes no touches`() {
        let emptyState = EmptyStateView.scan()
        emptyState.frame = CGRect(x: 0, y: 0, width: 400, height: 600)
        emptyState.layoutIfNeeded()

        #expect(emptyState.actionButton == nil)
        #expect(emptyState.hitTest(CGPoint(x: 200, y: 300), with: nil) == nil)
    }

    // MARK: - Lists

    @Test
    func `Without NFC the record lists offer Import from File instead of reading a card`() throws {
        let original = AppCapabilities.canReadNFC
        AppCapabilities.canReadNFC = false
        defer { AppCapabilities.canReadNFC = original }

        let importTitle = String(localized: "Import from File")
        for list in [ScannerViewController(), DumpViewController(), PassportViewController()] as [UIViewController] {
            let items = try rightBarButtonItems(of: list)
            #expect(items.count == 1, "\(type(of: list))")
            let primary = try #require(items.first)
            #expect(primary.accessibilityLabel == importTitle, "\(type(of: list))")
            // Touch and hold offers only the sort options.
            let titles = menuTitles(primary.menu)
            #expect(titles.contains(String(localized: "Sort By")), "\(type(of: list))")
            #expect(!titles.contains(importTitle), "\(type(of: list))")
        }
    }

    @Test
    func `Without NFC the NDEF add menu has no card actions`() throws {
        let original = AppCapabilities.canReadNFC
        AppCapabilities.canReadNFC = false
        defer { AppCapabilities.canReadNFC = original }

        let titles = try menuTitles(addMenu(of: NDEFViewController()))
        #expect(titles.contains(String(localized: "Text")))
        #expect(titles.contains(String(localized: "Import from File")))
        #expect(titles.contains(String(localized: "Sort By")))
        #expect(!titles.contains(String(localized: "Scan from Card")))
        #expect(!titles.contains(String(localized: "Format Tag")))
    }

    @Test
    func `Without NFC the NDEF editor has no write button`() {
        let original = AppCapabilities.canReadNFC
        AppCapabilities.canReadNFC = false
        defer { AppCapabilities.canReadNFC = original }

        let editor = NDEFTextEditorViewController()
        editor.loadViewIfNeeded()
        #expect(editor.navigationItem.rightBarButtonItem == nil)
    }

    @Test
    func `With NFC the lists keep their card actions`() throws {
        let original = AppCapabilities.canReadNFC
        AppCapabilities.canReadNFC = true
        defer { AppCapabilities.canReadNFC = original }

        let scanner = try #require(rightBarButtonItems(of: ScannerViewController()).first)
        #expect(scanner.accessibilityLabel != String(localized: "Import from File"))
        #expect(menuTitles(scanner.menu).contains(String(localized: "Import from File")))

        let titles = try menuTitles(addMenu(of: NDEFViewController()))
        #expect(titles.contains(String(localized: "Scan from Card")))
        #expect(titles.contains(String(localized: "Format Tag")))
    }

    // MARK: - Helpers

    /// The trailing bar buttons of `list` once it is on screen in a navigation controller.
    private func rightBarButtonItems(of list: UIViewController) throws -> [UIBarButtonItem] {
        let scene = try #require(UIApplication.shared.connectedScenes.first as? UIWindowScene)
        let window = UIWindow(windowScene: scene)
        window.rootViewController = UINavigationController(rootViewController: list)
        window.isHidden = false
        window.layoutIfNeeded()
        defer { window.isHidden = true }
        return list.navigationItem.rightBarButtonItems ?? []
    }

    private func addMenu(of ndef: NDEFViewController) throws -> UIMenu? {
        let items = try rightBarButtonItems(of: ndef)
        return items.first { $0.menu != nil }?.menu
    }

    /// Every title in `menu`, submenus included.
    private func menuTitles(_ menu: UIMenu?) -> [String] {
        guard let menu else { return [] }
        return menu.children.flatMap { element -> [String] in
            if let submenu = element as? UIMenu {
                return (submenu.title.isEmpty ? [] : [submenu.title]) + menuTitles(submenu)
            }
            return [element.title]
        }
    }
}
