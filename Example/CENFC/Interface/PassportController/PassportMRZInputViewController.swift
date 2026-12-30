import AVFoundation
import ConfigurableKit
import CoreExtendedNFC
import SnapKit
import Then
import UIKit

class PassportMRZInputViewController: StackScrollController, PrivacySensitiveScreen, ClosingAwareScreen {
    /// Saves a record and returns the saved one.
    var onPassportRead: ((PassportRecord) -> PassportRecord)?
    /// Shows a saved record once the user is done on this screen.
    var onFinish: ((PassportRecord) -> Void)?
    /// Reads the chip with the given MRZ key, in a new NFC session each time.
    var readChip: (String) async throws -> PassportModel = { mrzKey in
        try await CoreExtendedNFC.readPassport(
            mrzKey: mrzKey,
            dataGroups: [.com, .dg1, .dg2, .dg7, .dg11, .dg12, .dg14, .dg15, .sod],
            performActiveAuth: true,
            message: String(localized: "Hold your iPhone near your passport")
        )
    }

    private lazy var documentNumberField: UITextField = makeTextField(
        placeholder: String(localized: "e.g. AA0000000"),
        keyboardType: .asciiCapable
    )

    private lazy var dobPicker: UIDatePicker = makeDatePicker()
    private lazy var expiryPicker: UIDatePicker = makeDatePicker()

    private let readTask = SingleTaskRunner()

    init() {
        super.init(nibName: nil, bundle: nil)
        title = String(localized: "Passport Info")
    }

    @available(*, unavailable)
    required init?(coder _: NSCoder) {
        fatalError()
    }

    override func viewDidLoad() {
        super.viewDidLoad()
        setupDismissKeyboardOnTap()
        view.backgroundColor = .systemBackground
        navigationItem.largeTitleDisplayMode = .never
        enableExtendedEdge()

        navigationItem.rightBarButtonItem = UIBarButtonItem(
            image: UIImage(systemName: "sensor.tag.radiowaves.forward"),
            style: .plain,
            target: self,
            action: #selector(scanTapped)
        ).accessibilityLabeled(String(localized: "Read Chip"))
    }

    /// Cancels the chip read when the screen goes away for good: popped, or
    /// removed with its navigation controller from a split view's detail column.
    /// Switching tabs keeps it running.
    override func viewDidDisappear(_ animated: Bool) {
        super.viewDidDisappear(animated)
        if isLeavingForGood {
            screenWillClose()
        }
    }

    // MARK: - ClosingAwareScreen

    func screenWillClose() {
        readTask.cancel()
    }

    // MARK: - MRZ Fields

    /// Formats a picker date as the MRZ `YYMMDD` field.
    ///
    /// The MRZ always uses Gregorian years, whatever calendar the device is set to
    /// (a Buddhist or Japanese calendar would otherwise produce the wrong year and
    /// a wrong BAC key). The time zone matches the picker, which reports local midnight.
    nonisolated static func mrzDate(_ date: Date, timeZone: TimeZone = .current) -> String {
        let formatter = DateFormatter()
        formatter.calendar = Calendar(identifier: .gregorian)
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.timeZone = timeZone
        formatter.dateFormat = "yyMMdd"
        return formatter.string(from: date)
    }

    /// Normalises a typed document number for the MRZ key: uppercase, no spaces.
    ///
    /// ICAO 9303 check digits only assign values to `0-9`, `A-Z` and `<`, so a
    /// lowercase letter would produce a wrong check digit and BAC would fail.
    nonisolated static func mrzDocumentNumber(_ text: String) -> String {
        text.filter { !$0.isWhitespace }.uppercased()
    }

    override func setupContentViews() {
        super.setupContentViews()

        addCameraRow()

        addSectionHeader(String(localized: "Document Number"))
        stackView.addArrangedSubviewWithMargin(documentNumberField) { $0.top = 8; $0.bottom = 8 }
        stackView.addArrangedSubview(SeparatorView())

        addSectionHeader(String(localized: "Date of Birth"))
        stackView.addArrangedSubviewWithMargin(dobPicker) { $0.top = 8; $0.bottom = 8 }
        stackView.addArrangedSubview(SeparatorView())

        addSectionHeader(String(localized: "Date of Expiry"))
        stackView.addArrangedSubviewWithMargin(expiryPicker) { $0.top = 8; $0.bottom = 8 }
        stackView.addArrangedSubview(SeparatorView())

        addSectionFooter(String(localized: "Enter the document number, date of birth, and date of expiry from the machine-readable zone of your passport. They are used to unlock the chip."))
    }

    // MARK: - Camera

    /// Looks like a `ConfigurablePageView`, whose title cannot wrap at large text sizes.
    private func addCameraRow() {
        var configuration = UIButton.Configuration.plain()
        configuration.title = String(localized: "Fill In with Camera")
        configuration.image = UIImage(systemName: "camera")
        configuration.imagePadding = 8
        configuration.baseForegroundColor = .label
        configuration.contentInsets = NSDirectionalEdgeInsets(top: 12, leading: 0, bottom: 12, trailing: 32)
        configuration.titleTextAttributesTransformer = UIConfigurationTextAttributesTransformer { attributes in
            var attributes = attributes
            attributes.font = UIFontMetrics(forTextStyle: .subheadline)
                .scaledFont(for: .systemFont(ofSize: 15, weight: .semibold))
            return attributes
        }
        let row = UIButton(configuration: configuration, primaryAction: UIAction { [weak self] _ in
            Task { await self?.openCamera() }
        })
        row.contentHorizontalAlignment = .leading
        row.snp.makeConstraints { $0.height.greaterThanOrEqualTo(44) }

        let chevron = UIImageView(image: UIImage(systemName: "chevron.right"))
        chevron.tintColor = .secondaryLabel
        row.addSubview(chevron)
        chevron.snp.makeConstraints { $0.trailing.centerY.equalToSuperview() }

        stackView.addArrangedSubviewWithMargin(row) { $0.top = 8; $0.bottom = 8 }
        stackView.addArrangedSubview(SeparatorView())
    }

    private func openCamera() async {
        view.endEditing(true)
        // Asks the first time only.
        guard await AVCaptureDevice.requestAccess(for: .video) else {
            presentOpenSettingsAlert(
                title: String(localized: "Camera Access Needed"),
                message: String(localized: "Allow camera access in Settings, or enter the details by hand.")
            )
            return
        }
        // A second tap, or a chip read that has started, comes too late.
        guard navigationController?.topViewController === self, !readTask.isRunning else { return }
        let device = PassportCamera.rearCamera
        guard let camera = device.flatMap(PassportCamera.init(device:)) else {
            AppLogStore.shared.error(
                device.map { "Cannot use \($0.deviceType.rawValue)" } ?? "No rear camera found",
                source: "PassportCamera"
            )
            presentCameraFailedAlert()
            return
        }
        let page = PassportCameraViewController(camera: camera)
        page.onFinish = { [weak self] fields in
            guard let self else { return }
            navigationController?.popToViewController(self, animated: true)
            if let fields {
                fill(with: fields)
            } else {
                presentCameraFailedAlert()
            }
        }
        navigationController?.pushViewController(page, animated: true)
    }

    private func presentCameraFailedAlert() {
        presentInfoAlert(
            title: String(localized: "Unable to Open Camera"),
            message: String(localized: "Try again, or enter the details by hand.")
        )
    }

    /// Fills in what the camera read. Reading the chip stays up to the user.
    func fill(with fields: MRZFields) {
        documentNumberField.text = fields.documentNumber
        dobPicker.date = fields.dateOfBirth
        expiryPicker.date = fields.dateOfExpiry

        // After what VoiceOver says about the page coming back.
        let announcement = NSAttributedString(
            string: String(localized: "Details filled in. Check them, then read the chip."),
            attributes: [.accessibilitySpeechQueueAnnouncement: true]
        )
        UIAccessibility.post(notification: .announcement, argument: announcement)
    }

    // MARK: - Scan

    @objc private func scanTapped() {
        guard !readTask.isRunning, validateInput() else { return }

        let docNumber = Self.mrzDocumentNumber(documentNumberField.text ?? "")
        let dobString = Self.mrzDate(dobPicker.date)
        let doeString = Self.mrzDate(expiryPicker.date)

        let mrzKey = MRZKeyGenerator.computeMRZKey(
            documentNumber: docNumber,
            dateOfBirth: dobString,
            dateOfExpiry: doeString
        )

        view.endEditing(true)
        startReading(mrzKey: mrzKey)
    }

    func startReading(mrzKey: String) {
        guard !readTask.isRunning else { return }
        navigationItem.rightBarButtonItem?.isEnabled = false
        readTask.run { [weak self] in
            await self?.readPassport(mrzKey: mrzKey)
        }
    }

    private func readPassport(mrzKey: String) async {
        do {
            let passport = try await readChip(mrzKey)
            try Task.checkCancellation()
            navigationItem.rightBarButtonItem?.isEnabled = true
            let record = PassportRecord(from: passport)
            let stored = onPassportRead?(record) ?? record
            if stored.isPhotoMissing {
                presentPhotoNotReadAlert(for: stored, mrzKey: mrzKey)
            } else {
                onFinish?(stored)
            }
        } catch {
            navigationItem.rightBarButtonItem?.isEnabled = true
            if !presentNFCErrorAlertIfNeeded(for: error) {
                presentErrorAlert(for: error, title: String(localized: "Unable to Read Passport"))
            }
        }
    }

    /// The record is saved already; a complete read takes its place.
    func presentPhotoNotReadAlert(for record: PassportRecord, mrzKey: String) {
        let alert = UIAlertController(
            title: String(localized: "Photo Not Read"),
            message: String(localized: "Reading stopped partway. What was read has been saved."),
            preferredStyle: .alert
        )
        alert.addAction(UIAlertAction(title: String(localized: "OK"), style: .cancel) { [weak self] _ in
            self?.onFinish?(record)
        })
        alert.addAction(UIAlertAction(title: String(localized: "Read Again"), style: .default) { [weak self] _ in
            self?.startReading(mrzKey: mrzKey)
        })
        presentQueued(alert)
    }

    private func validateInput() -> Bool {
        let docNumber = Self.mrzDocumentNumber(documentNumberField.text ?? "")
        if docNumber.isEmpty {
            presentValidationAlert(String(localized: "Please enter the document number."))
            return false
        }
        return true
    }

    private func presentValidationAlert(_ message: String) {
        let alert = UIAlertController(
            title: String(localized: "Missing Information"),
            message: message,
            preferredStyle: .alert
        )
        alert.addAction(UIAlertAction(title: String(localized: "OK"), style: .default))
        presentQueued(alert)
    }

    // MARK: - UI Helpers

    private func makeTextField(
        placeholder: String,
        keyboardType: UIKeyboardType = .default
    ) -> UITextField {
        UITextField().then {
            $0.placeholder = placeholder
            $0.borderStyle = .roundedRect
            $0.font = .monospacedSystemFont(ofSize: 16, weight: .regular)
            $0.keyboardType = keyboardType
            $0.autocapitalizationType = .allCharacters
            $0.autocorrectionType = .no
            $0.spellCheckingType = .no
            $0.smartQuotesType = .no
            $0.smartDashesType = .no
            $0.smartInsertDeleteType = .no
            $0.clearButtonMode = .whileEditing
            $0.snp.makeConstraints { $0.height.greaterThanOrEqualTo(44) }
        }
    }

    private func makeDatePicker() -> UIDatePicker {
        UIDatePicker().then {
            $0.datePickerMode = .date
            $0.preferredDatePickerStyle = .compact
        }
    }
}
