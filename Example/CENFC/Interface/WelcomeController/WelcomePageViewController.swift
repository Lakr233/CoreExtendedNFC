//
//  WelcomePageViewController.swift
//  CENFC
//

import ColorfulX
import SnapKit
import SwifterSwift
import Then
import UIKit

class WelcomePageViewController: UIViewController {
    var onComplete: (() -> Void)?

    let config: Configuration
    let scrollView = UIScrollView()
    let contentView = UIView()
    let stackView: UIStackView = {
        let stack = UIStackView()
        stack.axis = .vertical
        stack.spacing = 18
        stack.alignment = .fill
        stack.distribution = .fillProportionally
        return stack
    }()

    let ourColorView = AnimatedMulticolorGradientView().with { view in
        view.setColors([
            .accent,
            .accent,
            .clear, .clear, .clear,
            .clear, .clear, .clear,
        ], animated: false)
        view.renderScale = 0.1
        view.noise = 0
        view.speed /= 2
        view.frameLimit = 30
    }

    let actionContainer = UIView()
    let actionButton = UIButton(type: .system)
    var featureViews: [FeatureRowView] = []

    let contentInsets = UIEdgeInsets(top: 28, left: 24, bottom: 28, right: 24)

    init(config: Configuration = .default, onComplete: (() -> Void)? = nil) {
        self.config = config
        self.onComplete = onComplete
        super.init(nibName: nil, bundle: nil)
        modalPresentationStyle = .formSheet
        modalTransitionStyle = .coverVertical
        isModalInPresentation = true
        preferredContentSize = .init(width: 520, height: 620)
    }

    @available(*, unavailable)
    required init?(coder _: NSCoder) {
        nil
    }

    override func viewDidLoad() {
        super.viewDidLoad()
        view.backgroundColor = .systemBackground
        view.tintColor = config.accentColor
        setupLayout()
        applyConfiguration()

        ourColorView.alpha = 0.1
        view.addSubview(ourColorView)
        view.sendSubviewToBack(ourColorView)
        ourColorView.snp.makeConstraints { make in
            make.edges.equalToSuperview()
        }
    }

    override func viewWillAppear(_ animated: Bool) {
        super.viewWillAppear(animated)
        navigationController?.setNavigationBarHidden(true, animated: false)
        navigationController?.view.tintColor = config.accentColor
    }

    override func viewDidAppear(_ animated: Bool) {
        super.viewDidAppear(animated)
        animateFeatures()
        // The features scroll above the footer; show that when they do not all fit
        // (a short sheet, such as on a half-folded iPhone Duo).
        scrollView.flashScrollIndicators()
    }

    private func setupLayout() {
        scrollView.alwaysBounceVertical = true
        view.addSubview(scrollView)
        scrollView.addSubview(contentView)
        contentView.addSubview(stackView)

        view.addSubview(actionContainer)
        actionContainer.addSubview(actionButton)

        scrollView.snp.makeConstraints { make in
            make.top.leading.trailing.equalTo(view.safeAreaLayoutGuide)
            make.bottom.equalTo(actionContainer.snp.top)
        }

        contentView.snp.makeConstraints { make in
            make.edges.equalToSuperview()
            make.width.equalTo(scrollView.snp.width)
        }

        stackView.snp.makeConstraints { make in
            make.edges.equalToSuperview().inset(contentInsets)
        }

        let effect = UIVisualEffectView(effect: UIBlurEffect(style: .regular))
        actionContainer.addSubview(effect)
        actionContainer.sendSubviewToBack(effect)
        effect.snp.makeConstraints { make in
            make.edges.equalToSuperview()
        }
        actionContainer.snp.makeConstraints { make in
            make.leading.trailing.bottom.equalToSuperview()
        }

        let separator = UIView()
        separator.backgroundColor = .separator
        actionContainer.addSubview(separator)
        separator.snp.makeConstraints { make in
            make.top.leading.trailing.equalToSuperview()
            make.height.equalTo(0.5)
        }

        actionButton.snp.makeConstraints { make in
            make.top.equalTo(separator.snp.bottom).offset(12)
            make.leading.trailing.equalTo(view.safeAreaLayoutGuide).inset(contentInsets.left)
            make.bottom.equalTo(view.safeAreaLayoutGuide).inset(contentInsets.bottom)
            make.height.equalTo(48)
        }

        actionButton.layer.cornerRadius = 12
        actionButton.clipsToBounds = true
        actionButton.titleLabel?.font = .preferredFont(forTextStyle: .headline)
        actionButton.addTarget(self, action: #selector(handleComplete), for: .touchUpInside)
    }

    private func applyConfiguration() {
        for view in stackView.arrangedSubviews {
            stackView.removeArrangedSubview(view)
            view.removeFromSuperview()
        }
        featureViews.removeAll()

        let iconContainer = UIView()
        let iconView = UIImageView(image: config.icon)
        iconContainer.addSubview(iconView)
        iconView.contentMode = .scaleAspectFill
        iconView.layer.cornerRadius = 14
        iconView.layer.cornerCurve = .continuous
        iconView.addShadow(ofColor: .black, radius: 4, offset: CGSize(width: 0, height: 0), opacity: 0.1)
        iconView.clipsToBounds = true
        iconView.snp.makeConstraints { make in
            make.width.height.equalTo(64)
            make.center.equalToSuperview()
            make.height.equalToSuperview()
        }
        stackView.addArrangedSubview(iconContainer)
        stackView.setCustomSpacing(12, after: iconView)

        let titleLabel = UILabel()
        titleLabel.numberOfLines = 0
        titleLabel.textAlignment = .left
        let titleText = NSMutableAttributedString(
            string: config.title,
            attributes: [
                .font: UIFont.systemFont(ofSize: 32, weight: .bold),
                .foregroundColor: UIColor.label,
            ]
        )
        titleText.append(NSAttributedString(
            string: "\n" + config.highlightedTitle,
            attributes: [
                .font: UIFont.systemFont(ofSize: 32, weight: .bold),
                .foregroundColor: config.accentColor,
            ]
        ))
        titleLabel.attributedText = titleText
        stackView.addArrangedSubview(titleLabel)

        let subtitleLabel = UILabel()
        subtitleLabel.text = config.subtitle
        subtitleLabel.font = .preferredFont(forTextStyle: .body)
        subtitleLabel.textColor = .secondaryLabel
        subtitleLabel.numberOfLines = 0
        stackView.addArrangedSubview(subtitleLabel)

        let sep = UIView()
        sep.backgroundColor = .separator
        sep.snp.makeConstraints { make in
            make.height.equalTo(0.75)
        }
        stackView.addArrangedSubview(sep)

        for (index, feature) in config.features.enumerated() {
            let row = FeatureRowView()
            row.configure(feature: feature, accentColor: config.accentColor)
            row.alpha = 0
            featureViews.append(row)
            stackView.addArrangedSubview(row)
            if index != config.features.indices.last {
                stackView.setCustomSpacing(10, after: row)
            }
        }

        let spacer = UIView()
        spacer.snp.makeConstraints { make in
            make.height.greaterThanOrEqualTo(12)
        }
        stackView.addArrangedSubview(spacer)

        var buttonConfig = UIButton.Configuration.filled()
        buttonConfig.cornerStyle = .large
        buttonConfig.baseBackgroundColor = config.accentColor
        buttonConfig.baseForegroundColor = .white
        buttonConfig.title = config.buttonTitle
        actionButton.configuration = buttonConfig
    }

    @objc
    private func handleComplete() {
        onComplete?()
        onComplete = nil
        dismiss(animated: true)
    }

    private func animateFeatures() {
        for (idx, view) in featureViews.enumerated() {
            let delay = 0.1 * Double(idx)
            UIView.animate(
                withDuration: 0.5,
                delay: delay,
                usingSpringWithDamping: 0.9,
                initialSpringVelocity: 0.4,
                options: [.curveEaseInOut]
            ) {
                view.alpha = 1
            }
        }
    }
}

extension WelcomePageViewController {
    /// Widest the sheet gets when it is placed on the leading side.
    static let leadingSheetMaxWidth: CGFloat = 440

    /// How much shorter the sheet is where NFC cannot be read. Leaves room
    /// for the three rows in French, Spanish and Vietnamese, whose texts wrap
    /// to more lines than English.
    static let viewerHeightReduction: CGFloat = 80

    static func makePresentedController(
        config: Configuration = .default,
        onComplete: (() -> Void)? = nil
    ) -> UIViewController {
        let controller = WelcomePageViewController(config: config, onComplete: onComplete)
        // Where NFC cannot be read the page lists 3 rows instead of 10, so the
        // form sheet is shorter. The page sheet on a compact iPhone ignores it.
        if !AppCapabilities.canReadNFC {
            controller.preferredContentSize.height -= Self.viewerHeightReduction
        }
        controller.navigationItem.largeTitleDisplayMode = .never

        let navigationController = UINavigationController(rootViewController: controller)
        navigationController.navigationBar.prefersLargeTitles = false
        navigationController.view.backgroundColor = .systemBackground
        navigationController.view.tintColor = config.accentColor
        navigationController.navigationBar.tintColor = config.accentColor
        navigationController.isModalInPresentation = true
        navigationController.modalTransitionStyle = .coverVertical
        navigationController.modalPresentationStyle = .formSheet
        navigationController.preferredContentSize = controller.preferredContentSize
        // On a wide window (iPhone Duo fully open) a centred sheet sits across the
        // fold; place it on the leading side, where its bars stay horizontal.
        // Only when it is presented as a sheet; its size is unchanged.
        // An iPad has no fold, so its sheet stays centred in the window.
        #if CENFC_HAS_IOS27_SDK
            if #available(iOS 27.0, *),
               Self.placesSheetOnLeadingSide(idiom: UIDevice.current.userInterfaceIdiom),
               let sheet = navigationController.sheetPresentationController
            {
                sheet.preferredPlacement = .leading
                // Narrow enough for the leading half of an open iPhone Duo, so the
                // sheet and its Get Started button stay clear of the fold.
                navigationController.preferredContentSize.width = min(
                    navigationController.preferredContentSize.width,
                    Self.leadingSheetMaxWidth
                )
            }
        #endif
        return navigationController
    }

    /// Whether the sheet goes on the leading side of a wide window. Only for
    /// the iPhone Duo; an iPad keeps the centred form sheet.
    static func placesSheetOnLeadingSide(idiom: UIUserInterfaceIdiom) -> Bool {
        idiom == .phone
    }
}
