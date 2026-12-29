import ConfigurableKit
import CoreExtendedNFC
import SnapKit
import SPIndicator
import Then
import UIKit

class RawCommunicationViewController: StackScrollController, ClosingAwareScreen {
    private let cardInfo: CardInfo

    init(cardInfo: CardInfo) {
        self.cardInfo = cardInfo
        super.init(nibName: nil, bundle: nil)
        title = String(localized: "Raw Communication")
    }

    @available(*, unavailable)
    required init?(coder _: NSCoder) {
        fatalError()
    }

    // MARK: - UI Elements

    private lazy var hexInputField = UITextField().then {
        $0.placeholder = "e.g. 30 04"
        $0.borderStyle = .roundedRect
        $0.font = .monospacedSystemFont(ofSize: 16, weight: .regular)
        $0.autocapitalizationType = .allCharacters
        $0.autocorrectionType = .no
        $0.spellCheckingType = .no
        $0.smartQuotesType = .no
        $0.smartDashesType = .no
        $0.smartInsertDeleteType = .no
        $0.clearButtonMode = .whileEditing
        $0.returnKeyType = .send
        $0.delegate = self
        $0.snp.makeConstraints { $0.height.greaterThanOrEqualTo(44) }
    }

    private lazy var sendButton = UIButton(configuration: {
        var config = UIButton.Configuration.filled()
        config.contentInsets = NSDirectionalEdgeInsets(top: 12, leading: 20, bottom: 12, trailing: 20)
        return config
    }()).then {
        $0.setTitle(String(localized: "Send"), for: .normal)
        $0.addTarget(self, action: #selector(sendTapped), for: .touchUpInside)
    }

    private lazy var logTextView = UITextView().then {
        $0.isEditable = false
        $0.font = .monospacedSystemFont(ofSize: 13, weight: .regular)
        $0.backgroundColor = .secondarySystemBackground
        $0.layer.cornerRadius = 8
        $0.layer.cornerCurve = .continuous
        $0.textContainerInset = UIEdgeInsets(top: 12, left: 8, bottom: 12, right: 8)
        $0.snp.makeConstraints { $0.height.greaterThanOrEqualTo(200) }
    }

    // MARK: - State

    private var logEntries: [String] = []
    private let sendTask = SingleTaskRunner()

    /// Whether the card can be recognised again by its UID. Passports and many
    /// ISO 7816 / DESFire EV cards present a fresh random UID on every activation.
    private var canVerifyUID: Bool {
        cardInfo.type.family != .passport && cardInfo.uid.isStableCardUID
    }

    // MARK: - Lifecycle

    override func viewDidLoad() {
        super.viewDidLoad()
        setupDismissKeyboardOnTap()
        view.backgroundColor = .systemBackground
        navigationItem.largeTitleDisplayMode = .never
        enableExtendedEdge()
        setupCopyButton()
    }

    /// Cancels a pending exchange when the screen goes away for good: popped, or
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
        sendTask.cancel()
    }

    override func setupContentViews() {
        super.setupContentViews()
        buildCardInfoSection()
        buildInputSection()
        buildLogSection()
    }

    // MARK: - Navigation Bar

    private func setupCopyButton() {
        navigationItem.rightBarButtonItem = UIBarButtonItem(
            image: UIImage(systemName: "doc.on.doc"),
            style: .plain,
            target: self,
            action: #selector(copyLog)
        ).accessibilityLabeled(String(localized: "Copy Log"))
    }

    @objc private func copyLog() {
        guard !logEntries.isEmpty else { return }
        UIPasteboard.general.string = logEntries.joined(separator: "\n")
        SPIndicator.present(
            title: String(localized: "Copied"),
            preset: .done,
            haptic: .success
        )
    }

    // MARK: - Sections

    private func buildCardInfoSection() {
        addSectionHeader(String(localized: "Target Card"))

        addInfoRow(
            icon: "rectangle.badge.checkmark",
            title: String(localized: "Card Type"),
            value: cardInfo.type.description
        )
        addInfoRow(
            icon: "number",
            title: String(localized: "UID"),
            value: cardInfo.uid.hexDump
        )

        let mode = communicationMode
        addInfoRow(
            icon: "antenna.radiowaves.left.and.right",
            title: String(localized: "Mode"),
            description: mode.description,
            value: mode.title
        )

        if canVerifyUID {
            addSectionFooter(String(localized: "Commands are sent only after the card UID is verified."))
        } else {
            addSectionFooter(String(localized: "This card uses a random UID and cannot be verified. Present the same card."))
        }
    }

    private func buildInputSection() {
        addSectionHeader(String(localized: "Command"))

        stackView.addArrangedSubviewWithMargin(hexInputField)
        stackView.setCustomSpacing(12, after: hexInputField)
        stackView.addArrangedSubviewWithMargin(sendButton)
        stackView.setCustomSpacing(12, after: sendButton)

        addSectionFooter(inputHintText)
    }

    private func buildLogSection() {
        addSectionHeader(String(localized: "Log"))
        stackView.addArrangedSubviewWithMargin(logTextView)
    }

    // MARK: - Communication Mode

    private enum CommunicationMode {
        case rawBytes // MiFare, FeliCa, ISO15693
        case apdu // ISO7816

        var title: String {
            switch self {
            case .rawBytes: String(localized: "Raw Bytes")
            case .apdu: String(localized: "APDU (ISO 7816)")
            }
        }

        var description: String {
            switch self {
            case .rawBytes: String(localized: "Sends raw byte sequence directly to the chip.")
            case .apdu: String(localized: "Parses input as ISO 7816 APDU: CLA INS P1 P2 [Data] [Le].")
            }
        }
    }

    private var communicationMode: CommunicationMode {
        Self.usesAPDU(cardInfo) ? .apdu : .rawBytes
    }

    /// Whether commands for this card are APDUs, judged before it is presented again.
    /// The scan sets `initialSelectedAID` (possibly empty) for every tag Core NFC reaches
    /// over ISO 7816, whatever card type it was then identified as.
    nonisolated static func usesAPDU(_ cardInfo: CardInfo) -> Bool {
        switch cardInfo.type.family {
        case .type4, .passport: true
        default: cardInfo.initialSelectedAID != nil
        }
    }

    private var inputHintText: String {
        switch communicationMode {
        case .rawBytes:
            String(localized: "Enter hex bytes separated by spaces. Example: 30 04 (MIFARE READ page 4)")
        case .apdu:
            String(localized: "Enter APDU hex: CLA INS P1 P2 [Lc Data...] [Le]. Example: 00 A4 04 00 07 D2760000850101 00")
        }
    }

    // MARK: - Polling Target

    private var pollingTargets: [NFCSessionManager.PollingTarget] {
        switch cardInfo.type.family {
        case .felica:
            [.iso18092]
        case .iso15693:
            [.iso15693]
        default:
            [.iso14443]
        }
    }

    // MARK: - Send

    @objc private func sendTapped() {
        guard !sendTask.isRunning else { return }
        guard let commandData = parseHexInput() else {
            presentInfoAlert(
                title: String(localized: "Invalid Hex"),
                message: String(localized: "Enter whole bytes as hex digits, for example 30 04.")
            )
            return
        }

        var apdu: CommandAPDU?
        if communicationMode == .apdu {
            guard commandData.count >= 4 else {
                presentInfoAlert(
                    title: String(localized: "APDU Too Short"),
                    message: String(localized: "Enter at least 4 bytes: CLA, INS, P1, and P2.")
                )
                return
            }
            guard let parsed = Self.parseAPDU(commandData) else {
                presentInfoAlert(
                    title: String(localized: "Invalid APDU"),
                    message: String(localized: "The Lc byte does not match the number of data bytes. Extended-length APDUs are not supported.")
                )
                return
            }
            apdu = parsed
        }

        hexInputField.resignFirstResponder()
        sendButton.isEnabled = false
        sendButton.configuration?.showsActivityIndicator = true

        sendTask.run { [weak self] in
            guard let self else { return }
            await performSend(commandData, apdu: apdu)
            sendButton.isEnabled = true
            sendButton.configuration?.showsActivityIndicator = false
        }
    }

    private func performSend(_ commandData: Data, apdu: CommandAPDU?) async {
        let manager = NFCSessionManager()
        do {
            let (_, transport) = try await manager.scan(
                for: pollingTargets,
                message: String(localized: "Hold your iPhone near the card.")
            )

            try Task.checkCancellation()

            // Verify UID when the card has a stable one.
            guard !canVerifyUID || transport.identifier == cardInfo.uid else {
                let expected = cardInfo.uid.hexDump
                let got = transport.identifier.hexDump
                manager.invalidate(errorMessage: String(localized: "This is a different card. Present the original card and try again."))
                appendLog("ERROR: UID mismatch\n  Expected: \(expected)\n  Got:      \(got)")
                return
            }

            manager.setAlertMessage(String(localized: "Sending…"))

            guard let response = try await Self.send(commandData, apdu: apdu, over: transport) else {
                manager.invalidate(errorMessage: String(localized: "Invalid APDU"))
                appendLog("TX: \(commandData.hexDump)\nERROR: \(String(localized: "Invalid APDU"))")
                return
            }

            manager.setAlertMessage(String(localized: "Done"))
            manager.invalidate()

            appendLog("TX: \(commandData.hexDump)\nRX: \(response.hexDump)")

        } catch {
            manager.invalidate(after: error)
            if !presentNFCErrorAlertIfNeeded(for: error, session: manager) {
                appendLog("TX: \(commandData.hexDump)\nERROR: \(NFCErrorMessage.message(for: error))")
            }
        }
    }

    /// Sends the command as an APDU when the connected tag takes only APDUs (ISO 7816) or
    /// `apdu` is set, and as raw bytes otherwise. An APDU's answer is its data, SW1 and SW2.
    /// Returns `nil`, with nothing sent, when an ISO 7816 tag would get bytes that are not an APDU.
    nonisolated static func send(
        _ commandData: Data,
        apdu: CommandAPDU?,
        over transport: any NFCTagTransport
    ) async throws -> Data? {
        let needsAPDU = transport is any ISO7816TagTransporting
        guard let apdu = apdu ?? (needsAPDU ? parseAPDU(commandData) : nil) else {
            return needsAPDU ? nil : try await transport.send(commandData)
        }
        let response = try await transport.sendAPDU(apdu)
        return response.data + Data([response.sw1, response.sw2])
    }

    // MARK: - APDU Parsing

    /// Parses a short command APDU (ISO/IEC 7816-4 §5.1).
    ///
    /// Accepted layouts are case 1 `CLA INS P1 P2`, case 2 `… Le`,
    /// case 3 `… Lc Data(Lc)` and case 4 `… Lc Data(Lc) Le`. Anything else —
    /// an Lc that disagrees with the data length, trailing bytes, or an
    /// extended-length APDU (Lc = 00 followed by more bytes) — returns `nil`
    /// instead of silently sending a different command.
    nonisolated static func parseAPDU(_ bytes: Data) -> CommandAPDU? {
        let data = Data(bytes)
        guard data.count >= 4 else { return nil }
        let cla = data[0]
        let ins = data[1]
        let p1 = data[2]
        let p2 = data[3]

        if data.count == 4 {
            return CommandAPDU(cla: cla, ins: ins, p1: p1, p2: p2)
        }
        if data.count == 5 {
            return CommandAPDU(cla: cla, ins: ins, p1: p1, p2: p2, le: data[4])
        }

        let lc = Int(data[4])
        guard lc > 0 else { return nil }
        let body = Data(data[5 ..< min(data.count, 5 + lc)])
        switch data.count {
        case 5 + lc:
            return CommandAPDU(cla: cla, ins: ins, p1: p1, p2: p2, data: body)
        case 6 + lc:
            return CommandAPDU(cla: cla, ins: ins, p1: p1, p2: p2, data: body, le: data[5 + lc])
        default:
            return nil
        }
    }

    // MARK: - Hex Parsing

    private func parseHexInput() -> Data? {
        let text = hexInputField.text?.trimmingCharacters(in: .whitespaces) ?? ""
        guard !text.isEmpty else { return nil }

        // Remove all whitespace, then parse pairs
        let cleaned = text.replacingOccurrences(of: " ", with: "")
        guard cleaned.count.isMultiple(of: 2) else { return nil }

        var data = Data()
        var index = cleaned.startIndex
        while index < cleaned.endIndex {
            let nextIndex = cleaned.index(index, offsetBy: 2)
            let byteString = String(cleaned[index ..< nextIndex])
            guard let byte = UInt8(byteString, radix: 16) else { return nil }
            data.append(byte)
            index = nextIndex
        }

        return data.isEmpty ? nil : data
    }

    // MARK: - Log

    private func appendLog(_ entry: String) {
        let timestamp = DateFormatter().then {
            $0.dateFormat = "HH:mm:ss"
        }.string(from: Date())

        let formatted = "[\(timestamp)] \(entry)"
        logEntries.append(formatted)
        logTextView.text = logEntries.joined(separator: "\n\n")

        // Scroll to bottom
        let range = NSRange(location: logTextView.text.count - 1, length: 1)
        logTextView.scrollRangeToVisible(range)
    }
}

// MARK: - UITextFieldDelegate

extension RawCommunicationViewController: UITextFieldDelegate {
    func textFieldShouldReturn(_: UITextField) -> Bool {
        sendTapped()
        return true
    }
}
