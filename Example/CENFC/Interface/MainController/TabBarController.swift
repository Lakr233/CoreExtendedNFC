import UIKit

class TabBarController: UITabBarController {
    private var hasScheduledWelcome = false
    /// The root screen of each tab, in tab order (Scanner, Dump, NDEF, Passport, Tools).
    private(set) var rootControllers: [UIViewController] = []
    /// Takes files dropped anywhere on the window (iPad only).
    private var dropController: RecordFileDropController?
    private enum Accessibility {
        static let tabBar = "main.tabbar"
    }

    override func viewDidLoad() {
        super.viewDidLoad()
        tabBar.accessibilityIdentifier = Accessibility.tabBar

        let scannerVC = ScannerViewController()
        let dumpVC = DumpViewController()
        let ndefVC = NDEFViewController()
        let passportVC = PassportViewController()
        let toolsVC = ToolsViewController()

        // Scanner, Dump, NDEF and Passport show the open record beside the list
        // when the window is wide enough; Tools stays a single navigation stack.
        let tabs: [(UIViewController, String, String, String, Bool)] = [
            (scannerVC, String(localized: "Scanner"), "sensor.tag.radiowaves.forward", "scanner", true),
            (dumpVC, String(localized: "Dump"), "internaldrive", "dump", true),
            (ndefVC, String(localized: "NDEF"), "doc.text", "ndef", true),
            (passportVC, String(localized: "Passport"), "person.text.rectangle", "passport", true),
            (toolsVC, String(localized: "Tools"), "wrench.and.screwdriver", "tools", false),
        ]

        rootControllers = tabs.map { tab -> UIViewController in
            let (vc, title, icon, identifier, showsRecordColumns) = tab
            vc.title = title
            let tabBarItem = UITabBarItem(
                title: title,
                image: UIImage(systemName: icon),
                selectedImage: nil
            )
            tabBarItem.accessibilityIdentifier = "tab.\(identifier)"
            vc.tabBarItem = tabBarItem
            let nav = UINavigationController(rootViewController: vc)
            nav.navigationBar.prefersLargeTitles = true
            nav.navigationBar.accessibilityIdentifier = "nav.\(identifier)"
            guard showsRecordColumns else {
                nav.tabBarItem = tabBarItem
                return nav
            }
            let split = UISplitViewController.makeRecordSplit(listNavigation: nav, delegate: self)
            split.tabBarItem = tabBarItem
            return split
        }

        if #available(iOS 18.0, *), AppCapabilities.usesPadLayout {
            // iPad: the tabs become a sidebar the system shows or collapses into
            // a tab bar as the window changes. No groups, and no tab can be
            // hidden or moved, so the sidebar has no Edit button.
            self.tabs = zip(tabs, rootControllers).map { tab, root in
                let (_, title, icon, identifier, _) = tab
                let item = UITab(
                    title: title,
                    image: UIImage(systemName: icon),
                    identifier: "tab.\(identifier)"
                ) { _ in root }
                item.preferredPlacement = .fixed
                return item
            }
            mode = .tabSidebar
        } else {
            viewControllers = rootControllers
        }

        if AppCapabilities.usesPadLayout {
            dropController = RecordFileDropController(tabBarController: self)
        }
    }

    /// Selects the tab at `index` (in the sidebar too).
    func selectTab(at index: Int) {
        guard rootControllers.indices.contains(index) else { return }
        if #available(iOS 18.0, *), !tabs.isEmpty {
            selectedTab = tabs[index]
        } else {
            selectedIndex = index
        }
    }

    override func viewDidAppear(_ animated: Bool) {
        super.viewDidAppear(animated)
        scheduleWelcomeIfNeeded()
    }

    private func scheduleWelcomeIfNeeded() {
        guard WelcomeExperience.shouldPresent else { return }
        guard !hasScheduledWelcome else { return }
        hasScheduledWelcome = true
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.5) { [weak self] in
            guard let self else { return }
            guard WelcomeExperience.shouldPresent else { return }
            guard presentedViewController == nil else { return }
            let controller = WelcomePageViewController.makePresentedController {
                WelcomeExperience.markPresented()
            }
            present(controller, animated: true)
        }
    }
}

// MARK: - UISplitViewControllerDelegate

extension TabBarController: UISplitViewControllerDelegate {
    /// Collapsing onto the list while only the placeholder is open, so the
    /// compact screen shows the list rather than "Select a record".
    func splitViewController(
        _ svc: UISplitViewController,
        topColumnForCollapsingToProposedTopColumn proposedTopColumn: UISplitViewController.Column
    ) -> UISplitViewController.Column {
        svc.isShowingRecordPlaceholder ? .primary : proposedTopColumn
    }

    func splitViewControllerDidExpand(_ svc: UISplitViewController) {
        svc.tidyRecordColumnsAfterExpanding()
    }
}

// MARK: - Opening Record Files

extension TabBarController {
    /// Hands `url` to the import of the tab for `destination`, after selecting
    /// that tab and bringing its list back.
    /// - Returns: Whether an import screen took the file (it then deletes the Inbox copy).
    @discardableResult
    func openRecordFile(_ url: URL, at destination: OpenURLDestination) -> Bool {
        switch destination {
        case .scanner:
            guard let scanner: ScannerViewController = showList(at: 0) else { return false }
            scanner.importFile(at: url)
        case .ndef:
            guard let ndef: NDEFViewController = showList(at: 2) else { return false }
            ndef.importFile(at: url)
        case .passport:
            guard let passport: PassportViewController = showList(at: 3) else { return false }
            passport.importFile(at: url)
        }
        return true
    }

    /// Hands several files of one kind to the tab for `destination`. NDEF
    /// records are imported together, so they give one summary.
    /// - Returns: Whether an import screen took the files.
    @discardableResult
    func openRecordFiles(_ urls: [URL], at destination: OpenURLDestination) -> Bool {
        guard !urls.isEmpty else { return false }
        if destination == .ndef {
            guard let ndef: NDEFViewController = showList(at: 2) else { return false }
            ndef.importFiles(at: urls)
            return true
        }
        for url in urls {
            guard openRecordFile(url, at: destination) else { return false }
        }
        return true
    }

    /// Selects the tab at `index` and brings its list back: pops the list's
    /// navigation stack to the root and puts the placeholder back in the detail
    /// column of the tab's split view.
    /// - Returns: The list screen, or `nil` when the tab is not a `List` list.
    func showList<List: UIViewController>(at index: Int) -> List? {
        guard rootControllers.indices.contains(index) else { return nil }
        let tab = rootControllers[index]
        let split = tab as? UISplitViewController
        guard let nav = split?.recordListNavigationController ?? (tab as? UINavigationController),
              let list = nav.viewControllers.first as? List
        else { return nil }
        selectTab(at: index)
        nav.popToRootViewController(animated: false)
        split?.showRecordPlaceholder()
        return list
    }
}
