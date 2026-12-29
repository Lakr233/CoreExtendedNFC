@testable import CENFC
import CoreExtendedNFC
import Foundation
import Testing
import UIKit

/// The title and the value of an info row are both readable in full, in every
/// language of the app: a value that does not fit beside its title goes under it.
@MainActor
struct InfoRowLayoutTests {
    nonisolated static let languages = ["de", "en", "es", "fr", "ja", "ko", "vi", "zh-Hans"]
    /// Row widths: an iPhone, a narrow row, and a row on a 320 pt wide screen.
    nonisolated static let phoneWidths: [CGFloat] = [361, 320, 280]

    @Test
    func `Every language of the app is covered`() {
        #expect(Set(Bundle.main.localizations).subtracting(["Base"]) == Set(Self.languages))
    }

    // MARK: - Security report

    @Test(arguments: languages, phoneWidths)
    func `Security rows show title and result in full`(language: String, rowWidth: CGFloat) throws {
        let text = try Localizer(language: language)
        try withPage(rowWidth: rowWidth) { page in
            for row in addRows(Self.securityRows(text), to: page) {
                expectNothingCutOff(row, language)
            }
        }
    }

    @Test
    func `The security rows of a record use the titles laid out here`() {
        let record = PassportRecord(from: PassportModel(rawDataGroups: [:], performPassiveAuthentication: false))
        let titles = PassportDetailViewController.securityRows(for: record).map(\.title)
        #expect(titles == Self.securityTitles.map { Bundle.main.localizedString(forKey: $0, value: nil, table: nil) })
    }

    @Test(arguments: languages)
    func `A short result stays beside a short title`(language: String) throws {
        let text = try Localizer(language: language)
        try withPage(rowWidth: 361) { page in
            for title in ["Card Access", "PACE", "BAC"] {
                let row = try #require(addRows([Row(title: text(title), value: text("Succeeded"))], to: page).first)
                #expect(!row.isValueWrapped, "\(language): \(title)")
                #expect(abs(frame(of: row.valueLabel, in: row).midY - frame(of: row.titleLabel, in: row).midY) <= 1, "\(language): \(title)")
            }
        }
    }

    @Test
    func `A long title keeps the result beside it only while both fit on one line`() throws {
        let text = try Localizer(language: "en")
        try withPage(rowWidth: 361) { page in
            let rows = addRows([
                Row(title: text("Active Authentication"), value: text("Not re-verified")),
                Row(title: text("Active Authentication"), value: text("Signature valid, issuer not verified")),
            ], to: page)
            #expect(rows.map(\.isValueBelowTitle) == [false, true])
            #expect(rows.first?.isValueWrapped == false)
            rows.forEach { expectNothingCutOff($0, "en") }

            // A shorter result goes back beside the title.
            let long = try #require(rows.last)
            long.configure(value: text("Failed"))
            layOut(page)
            #expect(!long.isValueWrapped)
            expectNothingCutOff(long, "en")
        }
    }

    @Test(arguments: languages)
    func `On iPad every security result stays beside its title on one line`(language: String) throws {
        let text = try Localizer(language: language)
        try withPage(rowWidth: 700) { page in
            for row in addRows(Self.securityRows(text), to: page) {
                #expect(!row.isValueWrapped, "\(language): \(row.titleLabel.text ?? "")")
                expectNothingCutOff(row, language)
            }
        }
    }

    // MARK: - Other rows

    @Test(arguments: languages, phoneWidths)
    func `The other passport rows show title and value in full`(language: String, rowWidth: CGFloat) throws {
        let text = try Localizer(language: language)
        try withPage(rowWidth: rowWidth) { page in
            for row in addRows(Self.otherPassportRows(text), to: page) {
                expectNothingCutOff(row, language)
            }
        }
    }

    @Test(arguments: [CGFloat(361), 320, 1000], [PassportRecord.Origin.chip, .imported])
    func `The passport page shows every row in full`(rowWidth: CGFloat, origin: PassportRecord.Origin) throws {
        let record = PassportRecord(from: Self.passport(), origin: origin)
        try withPage(record: record, rowWidth: rowWidth) { page in
            let rows = infoRows(in: page.view)
            #expect(rows.count > 20)
            rows.forEach { expectNothingCutOff($0, "\(origin)") }
        }
    }

    // MARK: - Large text

    @Test(arguments: languages, [UIContentSizeCategory.extraExtraExtraLarge, .accessibilityExtraExtraExtraLarge])
    func `Large text wraps instead of being cut off`(language: String, contentSize: UIContentSizeCategory) throws {
        let text = try Localizer(language: language)
        try withPage(rowWidth: 320, contentSize: contentSize) { page in
            for row in addRows(Self.securityRows(text) + Self.otherPassportRows(text), to: page) {
                expectNothingCutOff(row, "\(language), \(contentSize.rawValue)")
            }
        }
    }

    @Test
    func `A title wider than the row wraps beside an icon of one line`() throws {
        try withPage(rowWidth: 361, contentSize: .accessibilityExtraExtraExtraLarge) { page in
            let row = try #require(addRows([Row(title: "Active Authentication", value: "Failed")], to: page).first)
            let label = row.titleLabel
            let oneLine = label.font.lineHeight
            #expect(label.bounds.height > oneLine * 1.5)
            #expect(row.isValueBelowTitle)
            #expect(row.iconContainer.bounds.height < oneLine * 1.5)
            #expect(row.iconContainer.bounds.width == row.iconContainer.bounds.height)
            expectNothingCutOff(row, "en")

            page.traitOverrides.preferredContentSizeCategory = .large
            layOut(page)
            #expect(label.numberOfLines == 1)
            #expect(label.bounds.height < label.font.lineHeight * 1.5)
            #expect(abs(row.iconContainer.bounds.height - label.bounds.height) <= 1)
            #expect(!row.isValueBelowTitle)
            expectNothingCutOff(row, "en")
        }
    }

    // MARK: - Texts

    /// The app's texts in one language, whatever language the tests run in.
    private struct Localizer {
        let bundle: Bundle
        let locale: Locale

        init(language: String) throws {
            let path = try #require(Bundle.main.path(forResource: language, ofType: "lproj"))
            bundle = try #require(Bundle(path: path))
            locale = Locale(identifier: language)
        }

        func callAsFunction(_ key: String) -> String {
            let text = bundle.localizedString(forKey: key, value: "missing", table: nil)
            #expect(text != "missing", "\(locale.identifier): \(key)")
            return text
        }
    }

    private struct Row {
        let title: String
        let value: String
        /// Shown on the page when it is not empty.
        var explanation = ""
    }

    private static let securityTitles = [
        "Card Access", "PACE", "BAC", "Chip Authentication", "Passive Authentication", "Active Authentication",
    ]

    private static let results = [
        "Not Completed", "Succeeded", "Failed", "Fallback", "Skipped", "Not Advertised", "Not Supported", "Not re-verified",
    ]

    private static let passiveAuthenticationResults = [
        "Verifying…", "Verified against a trusted CSCA",
        "Signature valid, issuer not verified", "Hashes match, issuer not verified", "Hashes match; signature not verified",
        "Data group hash mismatch", "SOD could not be parsed", "No SOD available", "Unsupported hash algorithm",
        "SOD signature invalid", "Document Signer certificate not trusted",
    ]

    /// Every security row with every result it can show.
    private static func securityRows(_ text: Localizer) -> [Row] {
        securityTitles.flatMap { title in
            (results + (title == "Passive Authentication" ? passiveAuthenticationResults : []))
                .map { Row(title: text(title), value: text($0)) }
        } + signingKeyRows(text)
    }

    /// Only a weak key is explained on the page.
    private static func signingKeyRows(_ text: Localizer) -> [Row] {
        ["Verifying…", "No known weakness found", "Not applicable", "Unable to check"].map {
            Row(title: text("Signing Key"), value: text($0))
        } + [
            "This key can be cracked, so the signature doesn't prove the data is genuine.",
            "This key can be cracked, and the issuing country has revoked its certificate.",
        ].map {
            Row(title: text("Signing Key"), value: text("Weak key"), explanation: text($0))
        }
    }

    private static func otherPassportRows(_ text: Localizer) -> [Row] {
        let dateFormatter = DateFormatter()
        dateFormatter.locale = text.locale
        dateFormatter.dateStyle = .medium
        dateFormatter.timeStyle = .medium
        let date = dateFormatter.string(from: Date(timeIntervalSince1970: 1_798_538_399))
        let bytes = String(format: text("%@ bytes"), "1234567")
        let unread = DataGroupId.allCases.suffix(3).map { "\($0.name): \(text("Not read"))" }.joined(separator: "; ")
        let rows = [
            ("Full Name", "ERIKSSON, ANNA MARIA"),
            ("Full Name", "PAPANDROPOULOU, JONATHON ALEXANDER WARREN"),
            ("Document Number", "L898902C3"),
            ("Document Code", "P"),
            ("Nationality", "UTO"),
            ("Issuing State", "UTO"),
            ("Date of Birth", "12/08/74"),
            ("Sex", "F"),
            ("Date of Expiry", "15/04/12"),
            ("Scan Date", date),
            ("Imported", date),
            ("Open Photo Preview", "JPEG 2000"),
            ("LDS Version", "1.7"),
            ("Unicode Version", "4.0.0"),
            ("Available Data Groups", DataGroupId.dg1.name),
            ("Available Data Groups", DataGroupId.allCases.map(\.name).joined(separator: ", ")),
            ("Data Groups Not Read", "\(DataGroupId.dg3.name): \(text("Unavailable"))"),
            ("Data Groups Not Read", unread),
            ("Total Raw Size", bytes),
            ("MRZ String", mrz),
        ]
        return rows.map { Row(title: text($0.0), value: $0.1) }
            + DataGroupId.allCases.map { Row(title: $0.name, value: bytes) }
    }

    /// The specimen of ICAO 9303-4, Appendix A.
    private static let mrz = "P<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<<<<<<<<<" + "L898902C36UTO7408122F1204159ZE184226B<<<<<10"

    /// A passport with every row of the page.
    private static func passport() -> PassportModel {
        var groups = [DataGroupId.dg1: Data([0x61, 0x5B, 0x5F, 0x1F, 0x58]) + Data(mrz.utf8)]
        for dataGroup in DataGroupId.allCases where dataGroup != .dg1 {
            groups[dataGroup] = Data(repeating: 0, count: 1234)
        }
        let ok = PassportSecurityStageResult(status: .succeeded, detail: "")
        let model = PassportModel(
            rawDataGroups: groups,
            performPassiveAuthentication: false,
            dataGroupReadStatus: [.dg3: .init(state: .unavailable), .dg4: .init(state: .notRead)]
        )
        return PassportModel(
            ldsVersion: "1.7", unicodeVersion: "4.0.0",
            availableDataGroups: DataGroupId.allCases,
            mrz: model.mrz, faceImageData: nil, signatureImageData: nil,
            additionalPersonalDetails: nil, additionalDocumentDetails: nil,
            securityInfos: nil, securityInfoRaw: nil,
            activeAuthPublicKey: nil, activeAuthPublicKeyRaw: nil,
            sod: nil, sodRaw: nil,
            passiveAuthResult: nil, activeAuthResult: nil,
            rawDataGroups: groups,
            securityReport: PassportSecurityReport(
                cardAccess: ok, pace: ok, bac: .init(status: .notSupported, detail: ""),
                chipAuthentication: .init(status: .notAdvertised, detail: ""),
                passiveAuthentication: .init(status: .fallback, detail: ""), activeAuthentication: ok
            ),
            dataGroupReadStatus: model.dataGroupReadStatus
        )
    }

    // MARK: - Layout

    /// Runs `body` with a passport page on screen whose rows are `rowWidth` points wide.
    /// The page is empty unless it shows a `record`.
    private func withPage(
        record: PassportRecord? = nil,
        rowWidth: CGFloat,
        contentSize: UIContentSizeCategory = .large,
        _ body: (PassportDetailViewController) throws -> Void
    ) throws {
        let scene = try #require(UIApplication.shared.connectedScenes.first as? UIWindowScene)
        let page = PassportDetailViewController(
            record: record ?? PassportRecord(from: PassportModel(rawDataGroups: [:], performPassiveAuthentication: false))
        )
        page.traitOverrides.preferredContentSizeCategory = contentSize
        let window = UIWindow(windowScene: scene)
        // The page keeps 20 points on each side of a row.
        window.frame = CGRect(x: 0, y: 0, width: rowWidth + 40, height: 800)
        window.rootViewController = page
        window.isHidden = false
        defer { window.isHidden = true }
        if record == nil {
            page.stackView.arrangedSubviews.forEach { $0.removeFromSuperview() }
        }
        layOut(page)
        try body(page)
        #expect(infoRows(in: page.view).allSatisfy { $0.bounds.width == rowWidth })
    }

    /// Adds `rows` to `page` as the app does and lays them out.
    private func addRows(_ rows: [Row], to page: PassportDetailViewController) -> [ConfigurableInfoView] {
        let count = infoRows(in: page.view).count
        for row in rows {
            page.addInfoRow(
                icon: "checkmark.circle.fill",
                title: row.title,
                description: row.explanation,
                descriptionStyle: row.explanation.isEmpty ? nil : .full,
                value: row.value
            )
        }
        let added = Array(infoRows(in: page.view).dropFirst(count))
        #expect(added.map(\.titleLabel.text) == rows.map(\.title))
        #expect(added.map(\.descriptionLabel.isHidden) == rows.map(\.explanation.isEmpty))
        layOut(page)
        // The titles follow the text size of the page.
        let fontSize = UIFont.preferredFont(forTextStyle: .subheadline, compatibleWith: page.traitCollection).pointSize
        #expect(added.allSatisfy { $0.titleLabel.font.pointSize == fontSize })
        return added
    }

    private func layOut(_ page: UIViewController) {
        for _ in 0 ..< 3 {
            page.view.setNeedsLayout()
            page.view.layoutIfNeeded()
        }
    }

    private func infoRows(in view: UIView) -> [ConfigurableInfoView] {
        if let row = view as? ConfigurableInfoView { return [row] }
        return view.subviews.flatMap { infoRows(in: $0) }
    }

    private func frame(of view: UIView, in row: UIView) -> CGRect {
        view.convert(view.bounds, to: row)
    }

    private func expectNothingCutOff(_ row: ConfigurableInfoView, _ context: String, sourceLocation: SourceLocation = #_sourceLocation) {
        let title = row.titleLabel.text ?? ""
        let value = row.valueLabel.attributedTitle(for: .normal) ?? NSAttributedString()
        let name = "\(context), \(row.bounds.width) pt: \(title) / \(value.string)"
        #expect(isShownInFull(title, font: row.titleLabel.font, in: row.titleLabel), "title cut off: \(name)", sourceLocation: sourceLocation)
        // A record can lack a value.
        guard value.length > 0 else { return }
        guard let valueLabel = row.valueLabel.titleLabel,
              let valueFont = value.attribute(.font, at: 0, effectiveRange: nil) as? UIFont
        else {
            Issue.record("no value: \(name)", sourceLocation: sourceLocation)
            return
        }
        #expect(isShownInFull(value.string, font: valueFont, in: valueLabel), "value cut off: \(name)", sourceLocation: sourceLocation)

        // Both are inside the row and do not cover each other.
        let bounds = row.bounds.insetBy(dx: -1, dy: -1)
        let titleFrame = frame(of: row.titleLabel, in: row)
        let valueFrame = frame(of: valueLabel, in: row)
        #expect(bounds.contains(titleFrame), "title outside the row: \(name)", sourceLocation: sourceLocation)
        #expect(bounds.contains(valueFrame), "value outside the row: \(name)", sourceLocation: sourceLocation)
        #expect(!titleFrame.insetBy(dx: 1, dy: 1).intersects(valueFrame.insetBy(dx: 1, dy: 1)), "title and value overlap: \(name)", sourceLocation: sourceLocation)

        let explanation = row.descriptionLabel
        guard !explanation.isHidden else { return }
        #expect(isShownInFull(explanation.text ?? "", font: explanation.font, in: explanation), "explanation cut off: \(name)", sourceLocation: sourceLocation)
        let explanationFrame = frame(of: explanation, in: row)
        #expect(bounds.contains(explanationFrame), "explanation outside the row: \(name)", sourceLocation: sourceLocation)
        for other in [titleFrame, valueFrame] {
            #expect(!explanationFrame.insetBy(dx: 1, dy: 1).intersects(other.insetBy(dx: 1, dy: 1)), "explanation covered: \(name)", sourceLocation: sourceLocation)
        }
    }

    /// Whether `label` has the lines and the height `text` needs at the label's width.
    private func isShownInFull(_ text: String, font: UIFont, in label: UILabel) -> Bool {
        let paragraphStyle = NSMutableParagraphStyle()
        paragraphStyle.lineBreakStrategy = .standard
        let needed = (text as NSString).boundingRect(
            // Half a point of slack: labels are aligned to whole pixels.
            with: CGSize(width: label.bounds.width + 0.5, height: .greatestFiniteMagnitude),
            options: .usesLineFragmentOrigin,
            attributes: [.font: font, .paragraphStyle: paragraphStyle],
            context: nil
        )
        let lines = Int((needed.height / font.lineHeight).rounded())
        return (label.numberOfLines == 0 || lines <= label.numberOfLines) && label.bounds.height + 1 >= needed.height
    }
}
