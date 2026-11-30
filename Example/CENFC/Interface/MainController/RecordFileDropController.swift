import SnapKit
import UIKit
import UniformTypeIdentifiers

/// Takes record files dropped anywhere on the window (iPad only).
///
/// Files from other apps go through the same route as a file opened from the
/// Files app or AirDrop: each is copied into `Documents/Inbox`, routed with
/// ``OpenURLRouter`` to the Scanner, NDEF or Passport tab (which is selected),
/// and imported there; the import deletes the Inbox copy.
final class RecordFileDropController: NSObject, UIDropInteractionDelegate {
    /// The types the import pickers open.
    nonisolated static let acceptedTypes: [UTType] = [.cenfc, .cndef, .cenfcPassport, .propertyList]

    private weak var tabBarController: TabBarController?
    private let overlay = RecordDropOverlayView()

    init(tabBarController: TabBarController) {
        self.tabBarController = tabBarController
        super.init()
        tabBarController.view.addInteraction(UIDropInteraction(delegate: self))
    }

    /// Whether a drop carries at least one file the import accepts.
    static func canImport(_ session: UIDropSession) -> Bool {
        session.localDragSession == nil
            && session.hasItemsConforming(toTypeIdentifiers: acceptedTypes.map(\.identifier))
    }

    // MARK: - UIDropInteractionDelegate

    func dropInteraction(_: UIDropInteraction, canHandle session: UIDropSession) -> Bool {
        // Drags inside the app (reordering a list) are left to the lists.
        session.localDragSession == nil
    }

    func dropInteraction(_: UIDropInteraction, sessionDidUpdate session: UIDropSession) -> UIDropProposal {
        guard Self.canImport(session) else {
            setOverlayVisible(false)
            return UIDropProposal(operation: .forbidden)
        }
        setOverlayVisible(true)
        return UIDropProposal(operation: .copy)
    }

    func dropInteraction(_: UIDropInteraction, sessionDidExit _: UIDropSession) {
        setOverlayVisible(false)
    }

    func dropInteraction(_: UIDropInteraction, sessionDidEnd _: UIDropSession) {
        setOverlayVisible(false)
    }

    func dropInteraction(_: UIDropInteraction, performDrop session: UIDropSession) {
        setOverlayVisible(false)
        let providers = session.items.map(\.itemProvider)
        Task { [weak self] in
            var urls: [URL] = []
            for provider in providers {
                if let url = await Self.copyToInbox(provider) {
                    urls.append(url)
                }
            }
            await self?.importFiles(urls)
        }
    }

    // MARK: - Import

    /// Routes and imports `urls`. Files of one kind are imported together, so
    /// NDEF records give one summary; the tab of the last file ends up selected.
    private func importFiles(_ urls: [URL]) async {
        var routed: [(url: URL, destination: OpenURLDestination)] = []
        var hasUnknownFile = false
        for url in urls {
            let destination = await Task.detached(priority: .userInitiated) {
                OpenURLRouter.destination(for: url)
            }.value
            if let destination {
                routed.append((url, destination))
            } else {
                ImportFileReader.removeIfInInbox(url)
                hasUnknownFile = true
            }
        }

        guard let tabBarController else {
            routed.forEach { ImportFileReader.removeIfInInbox($0.url) }
            return
        }
        if let last = routed.last?.destination {
            let order: [OpenURLDestination] = [.scanner, .ndef, .passport].filter { $0 != last } + [last]
            for destination in order {
                let files = routed.filter { $0.destination == destination }.map(\.url)
                guard !files.isEmpty else { continue }
                if !tabBarController.openRecordFiles(files, at: destination) {
                    files.forEach { ImportFileReader.removeIfInInbox($0) }
                }
            }
        }
        if hasUnknownFile || urls.isEmpty {
            tabBarController.presentNotACENFCRecordAlert()
        }
    }

    /// Copies the dropped file into the Inbox, where the import deletes it after
    /// reading and a launch purges what an interrupted import left behind.
    private nonisolated static func copyToInbox(_ provider: NSItemProvider) async -> URL? {
        let accepted = acceptedTypes
        guard let typeIdentifier = provider.registeredTypeIdentifiers.first(where: { identifier in
            guard let type = UTType(identifier) else { return false }
            return accepted.contains { type.conforms(to: $0) }
        }) else { return nil }

        return await withCheckedContinuation { continuation in
            _ = provider.loadFileRepresentation(forTypeIdentifier: typeIdentifier) { url, _ in
                // The file only exists until this handler returns.
                guard let url else {
                    continuation.resume(returning: nil)
                    return
                }
                let directory = ImportFileReader.inboxDirectory
                    .appendingPathComponent("Drop-\(UUID().uuidString)", isDirectory: true)
                let destination = directory.appendingPathComponent(url.lastPathComponent)
                do {
                    try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
                    try FileManager.default.copyItem(at: url, to: destination)
                    continuation.resume(returning: destination)
                } catch {
                    continuation.resume(returning: nil)
                }
            }
        }
    }

    // MARK: - Overlay

    private func setOverlayVisible(_ visible: Bool) {
        guard let rootView = tabBarController?.view else { return }
        if visible {
            guard overlay.superview == nil || overlay.isHiddenForDrop else { return }
            if overlay.superview == nil {
                rootView.addSubview(overlay)
            }
            rootView.bringSubviewToFront(overlay)
            overlay.frame = contentFrame(in: rootView)
            overlay.show()
            UIAccessibility.post(notification: .announcement, argument: overlay.message)
        } else if overlay.superview != nil, !overlay.isHiddenForDrop {
            overlay.hide()
        }
    }

    /// The window minus the sidebar: the frame of the selected tab, without the
    /// part the sidebar covers (its leading safe area beyond the window's own).
    private func contentFrame(in rootView: UIView) -> CGRect {
        guard let content = tabBarController?.selectedViewController?.view, content.window != nil else {
            return rootView.bounds
        }
        var frame = content.convert(content.bounds, to: rootView)
        let sidebarInset = max(0, content.safeAreaInsets.left - rootView.safeAreaInsets.left)
        frame.origin.x += sidebarInset
        frame.size.width -= sidebarInset
        return frame.intersection(rootView.bounds)
    }
}

/// What the window shows while record files are dragged over it.
final class RecordDropOverlayView: UIView {
    private enum Layout {
        static let backgroundAlpha: CGFloat = 0.9
        static let inset: CGFloat = 16
        static let cornerRadius: CGFloat = 20
        static let borderWidth: CGFloat = 2
        static let dashPattern: [NSNumber] = [8, 6]
        static let fadeDuration: TimeInterval = 0.15
    }

    let message = String(localized: "Drop to Import")
    private let border = CAShapeLayer()
    private let label = UILabel()
    /// Whether the overlay is fading out or gone (it stays in the hierarchy).
    private(set) var isHiddenForDrop = true

    override init(frame: CGRect) {
        super.init(frame: frame)
        isUserInteractionEnabled = false
        alpha = 0
        backgroundColor = UIColor.systemBackground.withAlphaComponent(Layout.backgroundAlpha)

        border.fillColor = nil
        border.lineWidth = Layout.borderWidth
        border.lineDashPattern = Layout.dashPattern
        layer.addSublayer(border)

        label.text = message
        label.font = UIFont.preferredFont(forTextStyle: .title3).withWeight(.semibold)
        label.adjustsFontForContentSizeCategory = true
        label.textColor = AppTheme.accent
        label.textAlignment = .center
        label.numberOfLines = 0
        addSubview(label)
        label.snp.makeConstraints { make in
            make.center.equalToSuperview()
            make.leading.greaterThanOrEqualToSuperview().offset(Layout.inset * 2)
            make.trailing.lessThanOrEqualToSuperview().offset(-Layout.inset * 2)
        }
        isAccessibilityElement = false
    }

    @available(*, unavailable)
    required init?(coder _: NSCoder) {
        fatalError("init(coder:) has not been implemented")
    }

    override func layoutSubviews() {
        super.layoutSubviews()
        let box = bounds.insetBy(dx: Layout.inset, dy: Layout.inset)
        border.frame = bounds
        border.path = UIBezierPath(
            roundedRect: box,
            cornerRadius: Layout.cornerRadius
        ).cgPath
        border.strokeColor = AppTheme.accent.resolvedColor(with: traitCollection).cgColor
    }

    override func traitCollectionDidChange(_ previousTraitCollection: UITraitCollection?) {
        super.traitCollectionDidChange(previousTraitCollection)
        setNeedsLayout()
    }

    func show() {
        isHiddenForDrop = false
        animate { self.alpha = 1 }
    }

    func hide() {
        isHiddenForDrop = true
        animate { self.alpha = 0 }
    }

    private func animate(_ changes: @escaping () -> Void) {
        if UIAccessibility.isReduceMotionEnabled {
            changes()
        } else {
            UIView.animate(withDuration: Layout.fadeDuration, delay: 0, options: [.beginFromCurrentState], animations: changes)
        }
    }
}

private extension UIFont {
    /// This font at `weight`, keeping its size (and Dynamic Type scaling).
    func withWeight(_ weight: UIFont.Weight) -> UIFont {
        let descriptor = fontDescriptor.addingAttributes([
            .traits: [UIFontDescriptor.TraitKey.weight: weight],
        ])
        return UIFont(descriptor: descriptor, size: 0)
    }
}

extension UIViewController {
    /// "Import Failed": the file is not a record exported from CENFC.
    func presentNotACENFCRecordAlert() {
        presentInfoAlert(
            title: String(localized: "Import Failed"),
            message: String(localized: "Only records exported from CENFC can be imported.")
        )
    }
}
