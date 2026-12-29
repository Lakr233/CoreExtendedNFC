@testable import CENFC
import CoreExtendedNFC
import Foundation
import Testing
import UIKit

/// The "Signing Key" row of the passport detail page.
@MainActor
struct SigningKeyRowTests {
    // MARK: - Rows

    @Test
    func `Every result has its own value, icon and explanation`() {
        let row = PassportDetailViewController.signingKeyRow
        let weak = Set([SigningKeyWeakness.closePrimes])
        let rows = [
            row(nil),
            row(.noKnownWeakness),
            row(.weak(reasons: weak, isRevoked: false)),
            row(.weak(reasons: weak, isRevoked: true)),
            row(.notApplicable),
            row(.unableToCheck),
        ]
        #expect(rows.allSatisfy { $0.title == String(localized: "Signing Key") })
        #expect(rows.map(\.value) == [
            String(localized: "Verifying…"),
            String(localized: "No known weakness found"),
            String(localized: "Weak key"),
            String(localized: "Weak key"),
            String(localized: "Not applicable"),
            String(localized: "Unable to check"),
        ])
        #expect(rows.map(\.icon) == [
            "circle.dotted", "checkmark.circle.fill", "xmark.circle.fill", "xmark.circle.fill", "minus.circle", "minus.circle",
        ])
        // Only a weak key is red and explained on the page itself.
        #expect(rows.map(\.isDestructive) == [false, false, true, true, false, false])
        #expect(rows.map(\.showsDescription) == [false, false, true, true, false, false])
        #expect(rows[0].description == rows[1].description)
        #expect(Set(rows.map(\.description)).count == 5)
        #expect(rows.allSatisfy { !$0.isPassiveAuthentication && !$0.isActiveAuthentication })
    }

    @Test
    func `Only the revoked case says that the certificate was revoked, whatever the reasons`() {
        let revokedText = String(localized: "This key can be cracked, and the issuing country has revoked its certificate.")
        for reason in SigningKeyWeakness.allCases {
            let row = PassportDetailViewController.signingKeyRow
            #expect(row(.weak(reasons: [reason], isRevoked: true)).description == revokedText)
            #expect(row(.weak(reasons: [reason], isRevoked: false)).description != revokedText)
        }
    }

    // MARK: - Page

    /// Also when the photo broke off: the EF.SOD is read before it.
    @Test(arguments: [PassportRecord.Origin.chip, .imported], [PassportDataGroupReadState.read, .notRead])
    func `The page checks the stored EF.SOD of chip and imported records, with and without the photo`(
        origin: PassportRecord.Origin, photo: PassportDataGroupReadState
    ) async throws {
        let row = try await checkedRow(sod: Self.weakSOD, photo: photo, origin: origin)
        #expect(value(of: row) == String(localized: "Weak key"))
        #expect(row.descriptionStyle == .full)
        #expect(row.descriptionLabel.text == String(localized: "This key can be cracked, so the signature doesn't prove the data is genuine."))
    }

    @Test(arguments: [PassportRecord.Origin.chip, .imported])
    func `A record without an EF.SOD cannot be checked`(origin: PassportRecord.Origin) async throws {
        let row = try await checkedRow(sod: nil, photo: .read, origin: origin)
        #expect(value(of: row) == String(localized: "Unable to check"))
        #expect(row.descriptionStyle == nil)
    }

    // MARK: - Helpers

    /// The Signing Key row of a page for `sod`, after the check replaced "Verifying…" (or two seconds).
    private func checkedRow(
        sod: Data?, photo: PassportDataGroupReadState, origin: PassportRecord.Origin
    ) async throws -> ConfigurableInfoView {
        var groups: [DataGroupId: Data] = [:]
        groups[.sod] = sod
        groups[.dg2] = photo == .read ? Data([0x75, 0x00]) : nil
        let passport = PassportModel(
            rawDataGroups: groups,
            performPassiveAuthentication: false,
            dataGroupReadStatus: [.dg2: .init(state: photo)]
        )
        var record = PassportRecord(from: passport)
        if origin == .imported {
            record = try PassportDocument.importRecord(from: PassportDocument.export(record))
        }
        #expect(record.origin == origin)
        #expect(record.isPhotoMissing == (photo != .read))
        let page = PassportDetailViewController(record: record)
        page.loadViewIfNeeded()
        // The result is delivered to the main actor, so it cannot have arrived yet.
        #expect(try value(of: signingKeyRow(in: page)) == String(localized: "Verifying…"))
        for _ in 0 ..< 40 where try value(of: signingKeyRow(in: page)) == String(localized: "Verifying…") {
            try await Task.sleep(nanoseconds: 50_000_000)
        }
        return try signingKeyRow(in: page)
    }

    /// The only Signing Key row; it follows Passive Authentication.
    private func signingKeyRow(in page: PassportDetailViewController) throws -> ConfigurableInfoView {
        let rows = page.stackView.arrangedSubviews.flatMap { infoRows(in: $0) }
        let titles = rows.map(\.titleLabel.text)
        #expect(titles.filter { $0 == String(localized: "Signing Key") }.count == 1)
        let passiveAuthentication = try #require(titles.firstIndex(of: String(localized: "Passive Authentication")))
        let row = try #require(rows.dropFirst(passiveAuthentication + 1).first)
        #expect(row.titleLabel.text == String(localized: "Signing Key"))
        return row
    }

    private func value(of row: ConfigurableInfoView) -> String? {
        row.valueLabel.attributedTitle(for: .normal)?.string
    }

    private func infoRows(in view: UIView) -> [ConfigurableInfoView] {
        if let row = view as? ConfigurableInfoView { return [row] }
        return view.subviews.flatMap { infoRows(in: $0) }
    }

    /// An EF.SOD signed with OpenSSL for this test, with id-data as eContentType like Chinese
    /// passports: a made-up 2048-bit RSA key with two neighbouring primes, in a certificate
    /// "C=UT, O=Utopia, CN=Utopia DS 01".
    private static let weakSOD = Data(
        base64Encoded: [
            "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",
            "FxRv1V7aE4Ck",
        ].joined()
    )!
}
