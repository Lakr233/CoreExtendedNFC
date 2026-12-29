import Foundation

/// Parser for DG11 (Additional Personal Details).
///
/// TLV wrapper tag: 0x6B
///
/// Contains optional personal information such as full name in national characters,
/// other names, place of birth, address, telephone, profession, etc.
///
/// Tags within DG11:
/// - 0x5F0E: Full Name
/// - 0x5F0F: Other Name(s), inside 0xA0 or directly; several names are joined with a line break
/// - 0x5F10: Personal Number
/// - 0x5F2B: Full Date of Birth (YYYYMMDD, as text or BCD)
/// - 0x5F11: Place of Birth
/// - 0x5F42: Address
/// - 0x5F12: Telephone
/// - 0x5F13: Profession
/// - 0x5F14: Title
/// - 0x5F15: Personal Summary
/// - 0x5F16: Proof of Citizenship (image)
/// - 0x5F17: Other Travel Document Numbers
/// - 0x5F18: Custody Information
public enum DG11Parser {
    public static let tagMapping: [(UInt, String)] = [
        (0x5F0E, "fullName"),
        (0x5F0F, "otherNames"),
        (0x5F10, "personalNumber"),
        (0x5F2B, "dateOfBirth"),
        (0x5F11, "placeOfBirth"),
        (0x5F42, "address"),
        (0x5F12, "telephone"),
        (0x5F13, "profession"),
        (0x5F14, "title"),
        (0x5F15, "personalSummary"),
        (0x5F17, "otherTravelDocNumbers"),
        (0x5F18, "custodyInfo"),
    ]

    public static func parse(_ data: Data) throws -> [String: String] {
        let nodes = try ASN1Parser.parseTLV(data)

        guard let dg11Node = nodes.first(where: { $0.tag == 0x6B }) else {
            throw NFCError.dataGroupParseFailed("DG11: missing 0x6B wrapper tag")
        }

        let children = try dg11Node.children()
        var result: [String: String] = [:]

        for (tag, key) in tagMapping {
            if let node = children.first(where: { $0.tag == tag }) {
                if let str = tag == 0x5F2B ? dateString(node.value) : String(data: node.value, encoding: .utf8) {
                    result[key] = str
                }
            }
        }

        // ICAO 9303-10 §4.7.11 nests other names in A0, after their number.
        if result["otherNames"] == nil, let otherNames = try? children.first(where: { $0.tag == 0xA0 })?.children() {
            let names = otherNames.filter { $0.tag == 0x5F0F }.compactMap { String(data: $0.value, encoding: .utf8) }
            if !names.isEmpty {
                result["otherNames"] = names.joined(separator: "\n")
            }
        }

        return result
    }

    /// Digits of a DG11 or DG12 date. ICAO 9303-10 stores them as text (`YYYYMMDD`, or
    /// `YYYYMMDDhhmmss` with a time); some issuers store them as 4 or 7 bytes of BCD.
    public static func dateString(_ value: Data) -> String? {
        if [4, 7].contains(value.count), value.allSatisfy({ $0 >> 4 <= 9 && $0 & 0x0F <= 9 }) {
            return value.map { String(format: "%02X", $0) }.joined()
        }
        return String(data: value, encoding: .utf8)
    }
}
