import SnapKit
import UIKit

/// The placeholder of an empty list (and of the detail column with no record).
///
/// A message, and optionally one button under it. Only the button takes
/// touches: everywhere else touches reach the list below, as before.
final class EmptyStateView: UIView {
    let label = UILabel()
    /// The button under the message, if there is one.
    private(set) var actionButton: UIButton?

    private enum Layout {
        static let horizontalInset: CGFloat = 40
        static let buttonSpacing: CGFloat = 12
    }

    private let stack = UIStackView()

    init(message: String, actionTitle: String? = nil, action: (() -> Void)? = nil) {
        super.init(frame: .zero)

        label.text = message
        label.font = .preferredFont(forTextStyle: .footnote)
        label.adjustsFontForContentSizeCategory = true
        label.numberOfLines = 0
        label.textColor = .tertiaryLabel
        label.textAlignment = .center

        stack.axis = .vertical
        stack.alignment = .center
        stack.spacing = Layout.buttonSpacing
        stack.addArrangedSubview(label)
        // Pinned (not just bounded) so the text re-wraps to the full width
        // when the list column grows, e.g. after unfolding a foldable.
        label.snp.makeConstraints { make in
            make.width.equalTo(stack)
        }

        if let actionTitle {
            var configuration = UIButton.Configuration.bordered()
            configuration.buttonSize = .medium
            configuration.title = actionTitle
            let button = UIButton(configuration: configuration, primaryAction: UIAction { _ in action?() })
            button.titleLabel?.adjustsFontForContentSizeCategory = true
            stack.addArrangedSubview(button)
            actionButton = button
        }

        addSubview(stack)
        stack.snp.makeConstraints { make in
            make.center.equalToSuperview()
            make.leading.equalToSuperview().offset(Layout.horizontalInset).priority(.high)
            make.trailing.equalToSuperview().offset(-Layout.horizontalInset).priority(.high)
            make.leading.greaterThanOrEqualToSuperview()
            make.trailing.lessThanOrEqualToSuperview()
        }
    }

    override func layoutSubviews() {
        // A multi-line label keeps the wrap width it measured at; after the
        // view changes width (a foldable folding or unfolding) it would stay
        // wrapped to the old, narrower width. Re-measure against the new width.
        let wrapWidth = max(0, bounds.width - Layout.horizontalInset * 2)
        if label.preferredMaxLayoutWidth != wrapWidth {
            label.preferredMaxLayoutWidth = wrapWidth
            label.invalidateIntrinsicContentSize()
        }
        super.layoutSubviews()
    }

    /// Only the button takes touches; the rest passes through to the list.
    override func hitTest(_ point: CGPoint, with event: UIEvent?) -> UIView? {
        guard let actionButton, !isHidden, alpha > 0.01 else { return nil }
        let pointInButton = convert(point, to: actionButton)
        guard actionButton.point(inside: pointInButton, with: event) else { return nil }
        return actionButton.hitTest(pointInButton, with: event)
    }

    @available(*, unavailable)
    required init?(coder _: NSCoder) {
        fatalError("init(coder:) has not been implemented")
    }

    func install(on tableView: UITableView) {
        tableView.addSubview(self)
    }

    /// Reposition in content space and fade based on scroll offset.
    /// Call from both `viewDidLayoutSubviews` and `scrollViewDidScroll`.
    ///
    /// The message stays between the left and right safe area insets: a
    /// vertically scrolling list does not inset its content sideways, and on
    /// the iPhone Duo the status bar and the vertical tab bar sit there.
    func update(in scrollView: UIScrollView) {
        let inset = scrollView.adjustedContentInset
        let safeArea = scrollView.safeAreaInsets
        let visibleHeight = scrollView.bounds.height - inset.top - inset.bottom
        let newFrame = CGRect(
            x: safeArea.left,
            y: 0,
            width: max(0, scrollView.bounds.width - safeArea.left - safeArea.right),
            height: visibleHeight
        )
        if frame != newFrame {
            frame = newFrame
            layoutIfNeeded()
        }

        let offset = scrollView.contentOffset.y + inset.top
        alpha = max(0, 1 - abs(offset) / 60)
    }

    static func scan() -> EmptyStateView {
        EmptyStateView(
            message: String(localized: "Tap Scan to add a card. Touch and hold an item for options, or swipe with two fingers to select several.")
        )
    }

    /// For a device that cannot read NFC: records come from files exported on
    /// an iPhone, and the button imports one.
    static func importFromFile(action: @escaping () -> Void) -> EmptyStateView {
        EmptyStateView(
            message: String(localized: "Export records from CENFC on your iPhone, then import them here or drag them in."),
            actionTitle: String(localized: "Import from File"),
            action: action
        )
    }

    /// The empty state of a record list: ``scan()`` where NFC can be read,
    /// ``importFromFile(action:)`` elsewhere.
    static func recordList(importAction: @escaping () -> Void) -> EmptyStateView {
        AppCapabilities.canReadNFC ? scan() : importFromFile(action: importAction)
    }
}
