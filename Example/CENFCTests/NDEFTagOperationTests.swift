@testable import CENFC
import CoreExtendedNFC
import Foundation
import Testing
import UIKit

/// A blank Type 2 tag with `pageCount` pages that answers GET_VERSION with `version` or a NAK.
private nonisolated final class BlankType2Tag: NFCTagTransport, @unchecked Sendable {
    let identifier: Data
    let version: Data?
    var pages: [Data]
    var refusesPage3 = false
    var writtenPages: [Int] = []

    init(uid0: UInt8 = 0x04, pageCount: Int, version: [UInt8]? = nil) {
        identifier = Data([uid0, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66])
        self.version = version.map { Data($0) }
        pages = Array(repeating: Data(count: 4), count: pageCount)
    }

    func send(_ command: Data) async throws -> Data {
        let bytes = [UInt8](command)
        let nak = Data([0x00])
        switch bytes[0] {
        case 0x60:
            return version ?? nak
        case 0x30:
            guard Int(bytes[1]) < pages.count, !(refusesPage3 && bytes[1] == 3) else { return nak }
            return (0 ..< 4).reduce(into: Data()) { $0 += pages[(Int(bytes[1]) + $1) % pages.count] }
        case 0xA2:
            guard Int(bytes[1]) < pages.count else { return nak }
            writtenPages.append(Int(bytes[1]))
            pages[Int(bytes[1])] = Data(bytes[2...])
            return Data([0x0A])
        default:
            return nak
        }
    }

    func sendAPDU(_: CommandAPDU) async throws -> ResponseAPDU {
        throw NFCError.unsupportedOperation("Type 2 tag")
    }
}

@MainActor
struct NDEFTagOperationTests {
    private static let operations: [NDEFTagOperation] = [
        .format,
        .write(.text("Hi"), summary: nil),
        .formatAndWrite(.text("Hi"), summary: nil),
    ]

    private func perform(_ operation: NDEFTagOperation, on tag: BlankType2Tag) async throws {
        let coarse = CardInfo(type: .mifareUltralight, uid: tag.identifier)
        let info = try await CoreExtendedNFC.refineCardInfo(coarse, transport: tag)
        try await operation.perform(on: info, transport: tag) { _ in }
    }

    @Test
    func `A blank tag whose chip or size is not certain is never written to`() async {
        let tags: [() -> BlankType2Tag] = [
            { BlankType2Tag(pageCount: 234, version: [0x00, 0x04, 0x04, 0x05, 0x02, 0x02, 0x13, 0x03]) }, // NTAG I2C plus
            { BlankType2Tag(pageCount: 42) }, // NTAG203
            { BlankType2Tag(uid0: 0x02, pageCount: 64) }, // ST25TN
            { BlankType2Tag(uid0: 0x05, pageCount: 16) }, // my-d move lean
            { // page 3 cannot be read
                let tag = BlankType2Tag(pageCount: 45, version: [0x00, 0x04, 0x04, 0x02, 0x01, 0x00, 0x0F, 0x03])
                tag.refusesPage3 = true
                return tag
            },
        ]
        for makeTag in tags {
            for operation in Self.operations {
                let tag = makeTag()
                let expected: NFCError = if case .write = operation, !tag.refusesPage3 {
                    .tagNotNDEFFormatted // the app then offers to format, which is refused as below
                } else if case .write = operation {
                    .invalidResponse(Data([0x00]))
                } else {
                    .tagNotSupported // "This tag is not supported."
                }
                await #expect(throws: expected) { try await perform(operation, on: tag) }
                #expect(tag.writtenPages.isEmpty)
            }
        }
    }

    @Test
    func `A blank NTAG213 is formatted and written in one session`() async throws {
        let tag = BlankType2Tag(pageCount: 45, version: [0x00, 0x04, 0x04, 0x02, 0x01, 0x00, 0x0F, 0x03])
        try await perform(.formatAndWrite(.text("Hi"), summary: nil), on: tag)
        #expect(tag.pages[3] == Data([0xE1, 0x10, 0x12, 0x00]))
        let info = CardInfo(type: .ntag213, uid: tag.identifier)
        #expect(try await CoreExtendedNFC.readNDEF(info: info, transport: tag) == .text("Hi"))
    }

    @Test
    func `Selected records are written in list order, not in selection order`() throws {
        let store = NDEFStore.shared
        let records = ["1", "2", "3"].map { NDEFDataRecord(name: $0, messageData: NDEFMessage.text("order \($0)").data) }
        #expect(store.addNew(records) == 3)
        defer { store.removeItems(Set(records.map(\.id))) }

        let scene = try #require(UIApplication.shared.connectedScenes.first as? UIWindowScene)
        let window = UIWindow(windowScene: scene)
        let controller = NDEFViewController()
        window.rootViewController = UINavigationController(rootViewController: controller)
        window.isHidden = false
        defer { window.isHidden = true }
        controller.view.layoutIfNeeded()
        controller.setEditing(true, animated: false)
        for row in [2, 0, 1] {
            controller.tableView.selectRow(at: IndexPath(row: row, section: 0), animated: false, scrollPosition: .none)
        }
        #expect(controller.selectedRecords().map(\.name) == ["1", "2", "3"])
    }
}
