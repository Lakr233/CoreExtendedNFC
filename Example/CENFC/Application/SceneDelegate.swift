import UIKit

@objc(SceneDelegate)
class SceneDelegate: UIResponder, UIWindowSceneDelegate {
    var window: UIWindow?
    private let privacyCover = PrivacyCover()

    func scene(
        _ scene: UIScene,
        willConnectTo _: UISceneSession,
        options connectionOptions: UIScene.ConnectionOptions
    ) {
        guard let windowScene = (scene as? UIWindowScene) else { return }
        let window = UIWindow(windowScene: windowScene)
        defer {
            window.makeKeyAndVisible()
            self.window = window
        }
        window.rootViewController = TabBarController()

        // Remove Inbox copies (AirDrop, Mail) left by imports that never
        // finished; keep the file this launch is opening, its import deletes it.
        let openingURLs = connectionOptions.urlContexts.map(\.url)
        Task.detached(priority: .utility) {
            ImportFileReader.purgeInbox(keeping: openingURLs)
        }

        if let urlContext = connectionOptions.urlContexts.first {
            DispatchQueue.main.async { [weak self] in
                self?.handleOpenURL(urlContext.url)
            }
        }

        // A launch from the App Clip's link (see `scene(_:continue:)`).
        if let invocation = connectionOptions.userActivities.lazy.compactMap(ClipInvocation.init(userActivity:)).first {
            DispatchQueue.main.async { [weak self] in
                self?.route(invocation)
            }
        }
    }

    /// The App Clip's link reaches the full app once it is installed.
    func scene(_: UIScene, continue userActivity: NSUserActivity) {
        if let invocation = ClipInvocation(userActivity: userActivity) {
            route(invocation)
        }
    }

    /// Lands on the Scanner tab, where the App Clip's one task (scan a card) lives.
    /// Routing the same link again changes nothing.
    private func route(_: ClipInvocation) {
        (window?.rootViewController as? TabBarController)?.selectTab(at: 0)
    }

    func sceneWillResignActive(_: UIScene) {
        // Hide passport data from the app switcher snapshot.
        // The cover is its own window above alerts and modals, so a sheet
        // presented while inactive cannot appear on top of it.
        if let window {
            privacyCover.show(over: window)
        }
    }

    func sceneDidBecomeActive(_: UIScene) {
        privacyCover.hide()
    }

    func sceneDidEnterBackground(_: UIScene) {
        // Record saves run asynchronously; finish them before the app can be suspended or killed.
        RecordStores.flushInBackgroundTask()
    }

    func scene(_: UIScene, openURLContexts URLContexts: Set<UIOpenURLContext>) {
        for context in URLContexts {
            handleOpenURL(context.url)
        }
    }

    private func handleOpenURL(_ url: URL) {
        Task {
            // Routing may read the file to sniff its type; keep that off the main thread.
            let destination = await Task.detached(priority: .userInitiated) {
                OpenURLRouter.destination(for: url)
            }.value
            // A file that is not imported must not stay in Documents/Inbox.
            guard let destination, open(url, at: destination) else {
                ImportFileReader.removeIfInInbox(url)
                // Where records only arrive as files, say why nothing was imported.
                if destination == nil, !AppCapabilities.canReadNFC {
                    window?.rootViewController?.presentNotACENFCRecordAlert()
                }
                return
            }
        }
    }

    /// Hands `url` to the import screen for `destination`.
    /// - Returns: Whether an import screen took the file (it then deletes the Inbox copy).
    private func open(_ url: URL, at destination: OpenURLDestination) -> Bool {
        guard let tabBar = window?.rootViewController as? TabBarController else { return false }
        return tabBar.openRecordFile(url, at: destination)
    }
}
