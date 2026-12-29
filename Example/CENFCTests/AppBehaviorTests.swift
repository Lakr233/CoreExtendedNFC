@testable import CENFC
import CoreExtendedNFC
import Foundation
import ImageIO
import Testing
import UIKit

/// Records what is sent and answers every command with `0A` and every APDU with `AA 9000`.
private nonisolated class RecordingTransport: NFCTagTransport, @unchecked Sendable {
    let identifier = Data([0x04, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06])
    var sentCommands: [Data] = []
    var sentAPDUs: [CommandAPDU] = []

    func send(_ data: Data) async throws -> Data {
        sentCommands.append(data)
        return Data([0x0A])
    }

    func sendAPDU(_ apdu: CommandAPDU) async throws -> ResponseAPDU {
        sentAPDUs.append(apdu)
        return ResponseAPDU(data: Data([0xAA]), sw1: 0x90, sw2: 0x00)
    }
}

private nonisolated final class RecordingISO7816Transport: RecordingTransport, ISO7816TagTransporting, @unchecked Sendable {
    let initialAID = ""

    func sendAPDUWithChaining(_ apdu: CommandAPDU) async throws -> ResponseAPDU {
        try await sendAPDU(apdu)
    }
}

struct RawCommunicationParsingTests {
    @Test
    func `Short APDU cases 1 to 4 parse per ISO 7816-4`() throws {
        let case1 = try #require(RawCommunicationViewController.parseAPDU(Data([0x00, 0xA4, 0x04, 0x00])))
        #expect(case1 == CommandAPDU(cla: 0x00, ins: 0xA4, p1: 0x04, p2: 0x00))

        let case2 = try #require(RawCommunicationViewController.parseAPDU(Data([0x00, 0xB0, 0x00, 0x00, 0x0F])))
        #expect(case2 == CommandAPDU(cla: 0x00, ins: 0xB0, p1: 0x00, p2: 0x00, le: 0x0F))

        let aid = Data([0xD2, 0x76, 0x00, 0x00, 0x85, 0x01, 0x01])
        let case3 = try #require(RawCommunicationViewController.parseAPDU(Data([0x00, 0xA4, 0x04, 0x00, 0x07]) + aid))
        #expect(case3 == CommandAPDU(cla: 0x00, ins: 0xA4, p1: 0x04, p2: 0x00, data: aid))

        let case4 = try #require(RawCommunicationViewController.parseAPDU(Data([0x00, 0xA4, 0x04, 0x00, 0x07]) + aid + Data([0x00])))
        #expect(case4 == CommandAPDU(cla: 0x00, ins: 0xA4, p1: 0x04, p2: 0x00, data: aid, le: 0x00))
    }

    @Test
    func `APDU whose Lc disagrees with the data is rejected`() {
        // Lc = 7 but only 2 data bytes: used to be sent as a case-2 APDU with Le = 07.
        #expect(RawCommunicationViewController.parseAPDU(Data([0x00, 0xA4, 0x04, 0x00, 0x07, 0xD2, 0x76])) == nil)
        // Bytes after Le.
        #expect(RawCommunicationViewController.parseAPDU(Data([0x00, 0xA4, 0x04, 0x00, 0x01, 0xAA, 0x00, 0x00])) == nil)
        // Extended Lc (00 followed by more bytes).
        #expect(RawCommunicationViewController.parseAPDU(Data([0x00, 0xA4, 0x04, 0x00, 0x00, 0x00, 0x01, 0xAA])) == nil)
        #expect(RawCommunicationViewController.parseAPDU(Data([0x00, 0xA4, 0x04])) == nil)
    }

    // MARK: - APDU mode

    @Test
    func `Cards reached over ISO 7816 use APDU mode whatever their type`() {
        func usesAPDU(_ type: CardType, initialAID: String? = nil) -> Bool {
            RawCommunicationViewController.usesAPDU(
                CardInfo(type: type, uid: Data([0x04, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06]), initialSelectedAID: initialAID)
            )
        }
        #expect(usesAPDU(.type4NDEF))
        #expect(usesAPDU(.ePassport))
        // before: raw bytes, which an ISO 7816 tag never accepts. Core NFC gives an empty AID
        // when none of the app's AIDs was selected.
        #expect(usesAPDU(.smartMX, initialAID: ""))
        #expect(usesAPDU(.myNumberCard, initialAID: "D392F000260100000001"))
        #expect(usesAPDU(.mifareDesfireEV2, initialAID: ""))
        // A DESFire card reached as a MIFARE tag takes native commands.
        #expect(!usesAPDU(.mifareDesfireEV2))
        #expect(!usesAPDU(.ntag215))
        #expect(!usesAPDU(.felicaStandard))
    }

    @Test
    func `An ISO 7816 tag is sent an APDU even when raw bytes were entered`() async throws {
        let bytes = Data([0x00, 0x84, 0x00, 0x00, 0x08])
        let iso7816 = RecordingISO7816Transport()
        let answer = try await RawCommunicationViewController.send(bytes, apdu: nil, over: iso7816)
        #expect(answer == Data([0xAA, 0x90, 0x00]))
        #expect(iso7816.sentAPDUs == [CommandAPDU(cla: 0x00, ins: 0x84, p1: 0x00, p2: 0x00, le: 0x08)])
        // Bytes that are not an APDU are not sent at all.
        #expect(try await RawCommunicationViewController.send(Data([0x30, 0x04]), apdu: nil, over: iso7816) == nil)
        #expect(iso7816.sentAPDUs.count == 1)
        #expect(iso7816.sentCommands.isEmpty)
    }

    @Test
    func `Other tags get the raw bytes, or an APDU when the card needs one`() async throws {
        let mifare = RecordingTransport()
        #expect(try await RawCommunicationViewController.send(Data([0x30, 0x04]), apdu: nil, over: mifare) == Data([0x0A]))
        #expect(mifare.sentCommands == [Data([0x30, 0x04])])
        let apdu = CommandAPDU(cla: 0x00, ins: 0x84, p1: 0x00, p2: 0x00, le: 0x08)
        #expect(try await RawCommunicationViewController.send(Data(), apdu: apdu, over: mifare) == Data([0xAA, 0x90, 0x00]))
        #expect(mifare.sentAPDUs == [apdu])
    }

    @Test
    func `Random and empty UIDs are not treated as card identity`() {
        // ISO/IEC 14443-3: single-size UID0 = 0x08 means a random ID.
        #expect(!Data([0x08, 0x12, 0x34, 0x56]).isStableCardUID)
        #expect(!Data().isStableCardUID)
        #expect(Data([0x04, 0x57, 0x01, 0xCA, 0x53, 0x28, 0x80]).isStableCardUID)
        #expect(Data([0x1A, 0x2B, 0x3C, 0x4D]).isStableCardUID)
    }
}

struct ExportFileTests {
    @Test
    func `Exporting two dumps of the same card writes two distinct files`() throws {
        let info = CardInfo(type: .ntag213, uid: Data([0x04, 0x57, 0x01, 0xCA, 0x53, 0x28, 0x80]))
        let first = DumpRecord(from: MemoryDump(cardInfo: info, pages: [.init(number: 0, data: Data([0x01, 0x02, 0x03, 0x04]))]))
        let second = DumpRecord(from: MemoryDump(cardInfo: info, pages: [.init(number: 0, data: Data([0x05, 0x06, 0x07, 0x08]))]))

        let firstURL = try CardDocument.exportToFile(first)
        let secondURL = try CardDocument.exportToFile(second)

        #expect(firstURL != secondURL)
        #expect(try CardDocument.importEnvelope(from: firstURL).dumpRecord?.id == first.id)
        #expect(try CardDocument.importEnvelope(from: secondURL).dumpRecord?.id == second.id)
    }

    @Test
    func `NDEF records with the same or an empty name export to distinct visible files`() throws {
        let message = NDEFMessage(records: [.text("hi", languageCode: "en")]).data
        let first = try NDEFDocument.exportToFile(NDEFDataRecord(name: "Text", messageData: message))
        let second = try NDEFDocument.exportToFile(NDEFDataRecord(name: "Text", messageData: message))
        let unnamed = try NDEFDocument.exportToFile(NDEFDataRecord(name: "", messageData: message))

        #expect(first != second)
        #expect(unnamed.lastPathComponent == "NDEF.cndef")
        #expect(ExportFileLocation.sanitized(".hidden/name") == "hidden-name")
    }
}

struct RecordPersistenceTests {
    @Test
    func `Undecodable store file is backed up and readable records are kept`() throws {
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("cenfc-persistence-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        let fileURL = directory.appendingPathComponent("ndef_records.json")

        let valid = NDEFDataRecord(name: "ok", messageData: Data([0xD0, 0x00, 0x00]))
        let validJSON = try RecordJSON.makeEncoder().encode(valid)
        let contents = "[" + String(decoding: validJSON, as: UTF8.self) + ", {\"id\": \"not-a-record\"}]"
        try Data(contents.utf8).write(to: fileURL)

        let result = RecordFilePersistence<NDEFDataRecord>(fileURL: fileURL).load()

        #expect(result.records.map(\.id) == [valid.id])
        #expect(result.droppedCount == 1)
        let backupURL = try #require(result.backupURL)
        #expect(try Data(contentsOf: backupURL) == Data(contents.utf8))
    }

    @Test
    func `A newer save is never overwritten by an older one`() async throws {
        let fileURL = FileManager.default.temporaryDirectory
            .appendingPathComponent("cenfc-persistence-\(UUID().uuidString).json")
        defer { try? FileManager.default.removeItem(at: fileURL) }
        let persistence = RecordFilePersistence<NDEFDataRecord>(fileURL: fileURL)
        let newer = [NDEFDataRecord(name: "new", messageData: Data())]

        await persistence.save(newer, generation: 2)
        await persistence.save([], generation: 1)

        #expect(persistence.load().records.map(\.id) == newer.map(\.id))
    }
}

@MainActor
struct SingleTaskRunnerTests {
    @Test
    func `A second NFC action is ignored while the first is running`() async {
        let runner = SingleTaskRunner()
        var started = 0
        var release: CheckedContinuation<Void, Never>?

        let first = runner.run {
            started += 1
            await withCheckedContinuation { release = $0 }
        }
        await Task.yield()
        let second = runner.run { started += 1 }

        #expect(first)
        #expect(!second)
        #expect(runner.isRunning)

        release?.resume()
        while runner.isRunning {
            await Task.yield()
        }
        #expect(started == 1)
        #expect(runner.run {})
    }
}

struct NFCErrorMessageTests {
    @Test
    func `Only user cancellation is silent`() {
        #expect(NFCErrorMessage.isCancellation(CancellationError()))
        #expect(NFCErrorMessage.isCancellation(NFCError.userCanceled))
        #expect(!NFCErrorMessage.isCancellation(NFCError.sessionInvalidated("Session invalidated unexpectedly")))
        #expect(!NFCErrorMessage.isCancellation(NFCError.sessionTimeout))
        #expect(!NFCErrorMessage.message(for: NFCError.tagLocked).contains("tagLocked"))
    }

    @Test
    @MainActor
    func `A session the user did not cancel does not silence errors`() {
        let session = NFCSessionManager()
        #expect(!session.wasCanceledByUser)
        #expect(!NFCErrorMessage.isCancellation(NFCError.tagLocked, session: session))
        #expect(NFCErrorMessage.isCancellation(NFCError.userCanceled, session: session))
        #expect(NFCErrorMessage.isCancellation(CancellationError(), session: nil))
    }

    @Test
    @MainActor
    func `Passport detail lists data groups that were not read`() {
        let passport = PassportModel(
            ldsVersion: nil, unicodeVersion: nil,
            availableDataGroups: [.dg1, .dg2, .dg3, .dg14],
            mrz: nil, faceImageData: nil, signatureImageData: nil,
            additionalPersonalDetails: nil, additionalDocumentDetails: nil,
            securityInfos: nil, securityInfoRaw: nil,
            activeAuthPublicKey: nil, activeAuthPublicKeyRaw: nil,
            sod: nil, sodRaw: nil,
            passiveAuthResult: nil, activeAuthResult: nil,
            rawDataGroups: [.dg1: Data([0x61])],
            dataGroupReadStatus: [
                .dg1: .init(state: .read),
                .dg2: .init(state: .notRead),
                .dg3: .init(state: .unavailable, detail: "6982"),
                .dg15: .init(state: .notPresent),
            ]
        )
        let summary = PassportDetailViewController.unreadDataGroupsSummary(passport)
        #expect(summary == "DG2 (Face Image): \(String(localized: "Not read")); DG3 (Fingerprints): \(String(localized: "Unavailable"))")
    }
}

@MainActor
struct PassportPhotoTests {
    static func record(
        dg2: Data? = nil,
        state: PassportDataGroupReadState?,
        listed: [DataGroupId] = [.dg1, .dg2]
    ) -> PassportRecord {
        var raw: [DataGroupId: Data] = [.dg1: Data([0x61])]
        raw[.dg2] = dg2
        return PassportRecord(from: PassportModel(
            ldsVersion: nil, unicodeVersion: nil,
            availableDataGroups: listed,
            mrz: nil, faceImageData: nil, signatureImageData: nil,
            additionalPersonalDetails: nil, additionalDocumentDetails: nil,
            securityInfos: nil, securityInfoRaw: nil,
            activeAuthPublicKey: nil, activeAuthPublicKeyRaw: nil,
            sod: nil, sodRaw: nil,
            passiveAuthResult: nil, activeAuthResult: nil,
            rawDataGroups: raw,
            dataGroupReadStatus: state.map { [.dg2: .init(state: $0)] }
        ))
    }

    /// 75 { 5F2E `content` }
    static func dg2(_ content: Data) -> Data {
        ASN1Parser.encodeTLV(tag: 0x75, value: ASN1Parser.encodeTLV(tag: 0x5F2E, value: content))
    }

    @Test
    func `A photo counts as missing only when the chip has one that was not read`() {
        #expect(Self.record(state: .notRead).isPhotoMissing)
        #expect(Self.record(state: .failed).isPhotoMissing)
        #expect(Self.record(state: .unavailable).isPhotoMissing)
        #expect(!Self.record(state: .unavailable, listed: [.dg1]).isPhotoMissing)
        #expect(!Self.record(state: .notPresent, listed: [.dg1]).isPhotoMissing)
        #expect(!Self.record(state: nil).isPhotoMissing)
        // Read, but not an image: that is another problem.
        #expect(!Self.record(dg2: Self.dg2(Data([1, 2, 3])), state: .read).isPhotoMissing)
    }

    private func texts(in view: UIView) -> [String] {
        var own: [String?] = []
        if let label = view as? UILabel { own.append(label.text) }
        if let button = view as? UIButton { own.append(button.currentAttributedTitle?.string) }
        return own.compactMap(\.self) + view.subviews.flatMap(texts(in:))
    }

    @Test
    func `The detail page says so when the photo was not read or cannot be shown`() async throws {
        let missing = PassportDetailViewController(record: Self.record(state: .notRead))
        missing.loadViewIfNeeded()
        let missingTexts = texts(in: missing.view)
        #expect(missingTexts.contains(String(localized: "Photo")))
        #expect(missingTexts.contains(String(localized: "Not read")))

        let unknown = PassportDetailViewController(
            record: Self.record(dg2: Self.dg2(Data([1, 2, 3])), state: .read)
        )
        unknown.loadViewIfNeeded()
        let sentence = String(localized: "This photo cannot be shown here.")
        for _ in 0 ..< 100 where !texts(in: unknown.view).contains(sentence) {
            try await Task.sleep(nanoseconds: 50_000_000)
        }
        #expect(texts(in: unknown.view).contains(sentence))

        let none = PassportDetailViewController(record: Self.record(state: .notPresent, listed: [.dg1]))
        none.loadViewIfNeeded()
        #expect(!texts(in: none.view).contains(String(localized: "Photo")))
    }

    /// Some passports hold the JPEG 2000 codestream without the JP2 file around it.
    @Test
    func `A raw JPEG 2000 codestream is shown`() throws {
        let image = UIGraphicsImageRenderer(size: CGSize(width: 64, height: 80)).image { context in
            UIColor.red.setFill()
            context.fill(CGRect(x: 0, y: 0, width: 40, height: 80))
        }
        let file = NSMutableData()
        let destination = try #require(CGImageDestinationCreateWithData(file, "public.jpeg-2000" as CFString, 1, nil))
        CGImageDestinationAddImage(destination, try #require(image.cgImage), nil)
        #expect(CGImageDestinationFinalize(destination))
        let start = try #require((file as Data).range(of: Data([0xFF, 0x4F, 0xFF, 0x51]))?.lowerBound)

        // `0000000C` in the header before it is not the start of a JP2 file.
        let content = Data([0x46, 0x41, 0x43, 0x00, 0x00, 0x00, 0x00, 0x0C]) + (file as Data)[start...]
        let previews = PassportDetailViewController.decodePreviews(
            for: Self.record(dg2: Self.dg2(content), state: .read).passport
        )

        #expect(previews.faceImage?.size == CGSize(width: 64 * image.scale, height: 80 * image.scale))
        #expect(previews.payloads[.dg2]?.sourceFormatName == "JPEG2000 Codestream")
    }
}

@MainActor
@Suite(.serialized)
struct AlertQueueTests {
    @Test
    func `A photo that was not read offers to read the passport again`() async throws {
        let scene = try #require(UIApplication.shared.connectedScenes.first as? UIWindowScene)
        let window = UIWindow(windowScene: scene)
        let input = PassportMRZInputViewController()
        window.rootViewController = UINavigationController(rootViewController: input)
        window.isHidden = false
        defer { window.isHidden = true }

        var keys: [String] = []
        var savedCount = 0
        input.readChip = { mrzKey in
            keys.append(mrzKey)
            return PassportPhotoTests.record(state: .notRead).passport
        }
        input.onPassportRead = { record in
            savedCount += 1
            return record
        }

        // The read is over when the alert is up, so another one can start from it.
        for count in 1 ... 2 {
            input.startReading(mrzKey: "KEY")
            try await waitUntil { input.presentedViewController is UIAlertController }
            let alert = try #require(input.presentedViewController as? UIAlertController)
            #expect(alert.title == String(localized: "Photo Not Read"))
            #expect(alert.message == String(localized: "Reading stopped partway. What was read has been saved."))
            #expect(alert.actions.map(\.title) == [String(localized: "OK"), String(localized: "Read Again")])
            #expect(keys == Array(repeating: "KEY", count: count))
            #expect(savedCount == count)
            await withCheckedContinuation { continuation in
                alert.dismiss(animated: false) { continuation.resume() }
            }
        }
    }

    @Test
    func `Back-to-back alerts are shown one after another`() async throws {
        let scene = try #require(UIApplication.shared.connectedScenes.first as? UIWindowScene)
        let window = UIWindow(windowScene: scene)
        let host = UIViewController()
        window.rootViewController = host
        window.isHidden = false
        defer { window.isHidden = true }

        let first = UIAlertController(title: "1", message: nil, preferredStyle: .alert)
        let second = UIAlertController(title: "2", message: nil, preferredStyle: .alert)
        host.presentQueued(first)
        host.presentQueued(second)

        try await waitUntil { host.presentedViewController === first }
        #expect(AlertQueue.shared.pendingCount == 1)

        await withCheckedContinuation { continuation in
            first.dismiss(animated: false) { continuation.resume() }
        }
        try await waitUntil { host.presentedViewController === second }

        await withCheckedContinuation { continuation in
            second.dismiss(animated: false) { continuation.resume() }
        }
    }

    @Test
    func `An alert for a screen that is off screen waits instead of being dropped`() async throws {
        let scene = try #require(UIApplication.shared.connectedScenes.first as? UIWindowScene)
        let window = UIWindow(windowScene: scene)
        let visible = UIViewController()
        let hidden = UIViewController()
        let tabs = UITabBarController()
        tabs.viewControllers = [visible, hidden]
        window.rootViewController = tabs
        window.isHidden = false
        defer { window.isHidden = true }
        #expect(hidden.viewIfLoaded?.window == nil)

        // An import on a tab that is not selected (e.g. opened from a URL) queues an alert there.
        let alert = UIAlertController(title: "later", message: nil, preferredStyle: .alert)
        hidden.presentQueued(alert)
        try await Task.sleep(nanoseconds: 400_000_000)
        #expect(AlertQueue.shared.pendingCount == 1)

        tabs.selectedIndex = 1
        for _ in 0 ..< 100 where alert.presentingViewController == nil {
            try await Task.sleep(nanoseconds: 50_000_000)
        }
        #expect(alert.presentingViewController != nil)
        await withCheckedContinuation { continuation in
            alert.dismiss(animated: false) { continuation.resume() }
        }
    }

    private func waitUntil(_ condition: () -> Bool) async throws {
        for _ in 0 ..< 100 where !condition() {
            try await Task.sleep(nanoseconds: 50_000_000)
        }
        #expect(condition())
    }
}
