import ConfigurableKit
import SnapKit
import UIKit

class ConfigurableInfoView: ConfigurableView {
    var valueLabel: EasyHitButton {
        contentView as! EasyHitButton
    }

    private var onTapBlock: ((ConfigurableInfoView) -> Void) = { _ in }
    /// The height of the icon once the title has wrapped; `nil` before.
    private var iconHeight: Constraint?

    override init() {
        super.init()
        valueLabel.titleLabel?.font = .preferredFont(forTextStyle: .subheadline)
        valueLabel.titleLabel?.numberOfLines = 1
        valueLabel.titleLabel?.lineBreakMode = .byTruncatingMiddle
        valueLabel.titleLabel?.textAlignment = .right
        valueLabel.contentHorizontalAlignment = .right
        // ConfigurableKit keeps the value beside the title only while it fits
        // there in full, and otherwise moves it to its own line under the title
        // where it wraps. Beside the title it gets its whole width; the title
        // and explanation take what is left.
        valueLabel.setContentCompressionResistancePriority(.required - 1, for: .horizontal)
        valueLabel.setContentHuggingPriority(.required, for: .horizontal)
        valueLabel.addTarget(self, action: #selector(tapped), for: .touchUpInside)
        valueLabel.snp.makeConstraints {
            $0.top.bottom.equalTo(contentContainer)
            $0.leading.greaterThanOrEqualTo(contentContainer)
            $0.trailing.equalTo(contentContainer)
        }
    }

    override func layoutSubviews() {
        if let title = valueLabel.attributedTitle(for: .normal), title.length > 0,
            let font = title.attribute(.font, at: 0, effectiveRange: nil) as? UIFont,
            font.pointSize != valueFont.pointSize
        {
            let scaled = NSMutableAttributedString(attributedString: title)
            scaled.addAttribute(.font, value: valueFont, range: NSRange(location: 0, length: scaled.length))
            valueLabel.setAttributedTitle(scaled, for: .normal)
        }
        makeRoomForTitle()
        super.layoutSubviews()
    }

    /// Keeps the title readable in full. ConfigurableKit reserves at most half
    /// of the row for the title and cuts off a longer one when the value stays
    /// beside it, so such a value goes under the title unless both fit on one
    /// line. A title wider than the whole row (large text sizes) wraps.
    private func makeRoomForTitle() {
        guard bounds.width > 0 else { return }
        let unlimited = CGRect(x: 0, y: 0, width: CGFloat.greatestFiniteMagnitude, height: .greatestFiniteMagnitude)
        let title = titleLabel.textRect(forBounds: unlimited, limitedToNumberOfLines: 1)
        // The header is the icon, a square as tall as one line of the title,
        // then the title and an empty view.
        let lineHeight = ceil(title.height)
        let titleRoom = bounds.width - lineHeight - headerStackView.spacing * 2
        let titleWidth = ceil(title.width)

        // ConfigurableKit keeps at least 64 points for the value, and gives a
        // wrapped one a point more than its text.
        let value = valueLabel.attributedTitle(for: .normal)?.size().width ?? 0
        let valueWidth = max(ceil(value) + 1, 64)
        let isLongTitle = titleWidth > titleRoom - bounds.width / 2
        let fitsBesideValue = titleWidth + spacing + valueWidth <= titleRoom
        valuePlacement = isLongTitle && !fitsBesideValue ? .belowTitle : .automatic

        let wraps = titleWidth > titleRoom
        if wraps || iconHeight != nil {
            keepIconHeight(lineHeight)
        }
        let wrappingWidth = wraps ? titleRoom : 0
        guard titleLabel.preferredMaxLayoutWidth != wrappingWidth else { return }
        titleLabel.numberOfLines = wraps ? 0 : 1
        titleLabel.lineBreakMode = wraps ? .byWordWrapping : .byTruncatingTail
        titleLabel.preferredMaxLayoutWidth = wrappingWidth
        superview?.setNeedsLayout()
    }

    /// ConfigurableKit makes the icon as tall as the whole title. Beside a title
    /// over several lines it stays as tall as the first one.
    private func keepIconHeight(_ height: CGFloat) {
        if let iconHeight {
            iconHeight.update(offset: height)
            return
        }
        headerStackView.constraints
            .filter { $0.firstItem === iconContainer && $0.firstAttribute == .height && $0.secondItem === titleLabel }
            .forEach { $0.isActive = false }
        headerStackView.alignment = .top
        iconContainer.snp.makeConstraints {
            iconHeight = $0.height.equalTo(height).constraint
        }
    }

    private var valueFont: UIFont {
        .systemFont(ofSize: UIFont.preferredFont(forTextStyle: .subheadline, compatibleWith: traitCollection).pointSize, weight: .semibold)
    }

    func configure(value: String, isDestructive: Bool = false) {
        // Break lines the way labels do (Korean only between words).
        // ConfigurableKit measures the text without the label, and would
        // otherwise find a wrapped value shorter than it is drawn.
        let paragraphStyle = NSMutableParagraphStyle()
        paragraphStyle.lineBreakStrategy = .standard
        // Must be the edge ConfigurableKit aligns a wrapped value to. The button
        // applies this style in every layout pass and ConfigurableKit corrects a
        // different alignment in every pass, so the layout would never end.
        paragraphStyle.alignment = effectiveUserInterfaceLayoutDirection == .rightToLeft ? .left : .right
        let attrString = NSAttributedString(
            string: value,
            attributes: [
                .foregroundColor: isDestructive ? UIColor.systemRed : UIColor.tintColor,
                .font: valueFont,
                .underlineStyle: NSUnderlineStyle.single.rawValue,
                .paragraphStyle: paragraphStyle,
            ])
        valueLabel.setAttributedTitle(attrString, for: .normal)
        setNeedsLayout()
    }

    @discardableResult
    func setTapBlock(_ block: @escaping (ConfigurableInfoView) -> Void) -> Self {
        onTapBlock = block
        return self
    }

    @objc private func tapped() {
        onTapBlock(self)
    }

    override class func createContentView() -> UIView {
        EasyHitButton()
    }

    func use(menu: @escaping () -> [UIMenuElement]) {
        valueLabel.removeTarget(self, action: #selector(tapped), for: .touchUpInside)
        valueLabel.showsMenuAsPrimaryAction = true
        valueLabel.menu = .init(children: [
            UIDeferredMenuElement.uncached { completion in
                completion(menu())
            }
        ])
    }
}
