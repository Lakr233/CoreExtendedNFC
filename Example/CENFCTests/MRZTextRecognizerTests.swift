@testable import CENFC
import CoreImage.CIFilterBuiltins
import Testing
import UIKit
import Vision

/// Reading a machine-readable zone from pictures of a made-up passport.
///
/// One at a time: Vision blocks its thread, and side by side the tests take every
/// thread it needs itself.
@Suite(.serialized)
struct MRZTextRecognizerTests {
    private static let expected = MRZTextParser.fields(in: makePassport())

    @Test(arguments: [
        Picture(),
        Picture(tilt: 4),
        Picture(contrast: 0.5),
        Picture(blur: 1),
    ])
    func `A readable picture gives the fields`(picture: Picture) throws {
        let expected = try #require(Self.expected)
        let fields = try read(picture)
        #expect(fields == expected)
    }

    /// Nothing is right here too; a wrong field never is.
    @Test(arguments: [
        // iOS 27 reads this one, iOS 26.5 does not.
        Picture(tilt: -4),
        Picture(blur: 3),
        Picture(blur: 8),
        Picture(tilt: 20),
        Picture(contrast: 0.1),
        Picture(glare: 0.5),
        Picture(glare: 1),
        Picture(characterWidth: 7),
    ])
    func `A picture that is hard to read never gives wrong fields`(picture: Picture) throws {
        if let fields = try read(picture) {
            #expect(fields == Self.expected)
        }
    }

    @Test
    func `Pictures without a whole zone give nothing`() throws {
        #expect(try read(Picture(lines: [])) == nil)
        #expect(try read(Picture(lines: [makePassport()[0]])) == nil)
        #expect(try read(Picture(lines: [makePassport()[1]])) == nil)
    }

    @Test
    func `One reading is not enough, and two that differ are not either`() throws {
        var reader = MRZFrameReader()
        let first = try Picture().handler(), other = try Picture(lines: makePassport(number: "123456789")).handler()
        #expect(reader.read(first) == nil)
        #expect(reader.read(other) == nil)
        #expect(reader.read(first) == nil)
        #expect(reader.read(first) == Self.expected)
    }

    @Test
    func `Only the part of a frame the preview shows is read`() {
        // A portrait preview of a landscape frame cuts off both sides.
        let region = MRZTextRecognizer.visibleRegion(of: CGSize(width: 200, height: 100), in: CGSize(width: 50, height: 100))
        #expect(region == CGRect(x: 0.375, y: 0, width: 0.25, height: 1))
        // Before layout there is no preview to go by.
        #expect(MRZTextRecognizer.visibleRegion(of: CGSize(width: 200, height: 100), in: .zero) == MRZTextRecognizer.wholeImage)
    }

    // MARK: - Helpers

    /// What the scanner makes of a camera held still.
    private func read(_ picture: Picture) throws -> MRZFields? {
        let handler = try picture.handler()
        var reader = MRZFrameReader()
        for _ in 1 ... 4 {
            if let fields = reader.read(handler) { return fields }
        }
        return nil
    }

    struct Picture {
        var lines = makePassport()
        var characterWidth: CGFloat = 24
        var blur: Float = 0
        /// In degrees.
        var tilt: CGFloat = 0
        var contrast: Float = 1
        /// How much of a round highlight across both lines is white.
        var glare: CGFloat = 0

        func handler() throws -> VNImageRequestHandler {
            let font = UIFont.monospacedSystemFont(ofSize: characterWidth / 0.6, weight: .medium)
            let size = CGSize(width: characterWidth * 54, height: characterWidth * 26)
            let format = UIGraphicsImageRendererFormat()
            format.scale = 1
            let page = UIGraphicsImageRenderer(size: size, format: format).image { context in
                UIColor(red: 0.86, green: 0.91, blue: 0.88, alpha: 1).setFill()
                context.fill(CGRect(origin: .zero, size: size))
                context.cgContext.translateBy(x: size.width / 2, y: size.height / 2)
                context.cgContext.rotate(by: tilt * .pi / 180)
                (lines.joined(separator: "\n") as NSString).draw(
                    at: CGPoint(x: -22 * characterWidth, y: -2 * characterWidth),
                    withAttributes: [.font: font, .foregroundColor: UIColor(white: 0.1, alpha: 1)]
                )
                UIColor(white: 1, alpha: glare).setFill()
                context.cgContext.fillEllipse(in: CGRect(origin: .zero, size: size).insetBy(dx: size.width * 0.42, dy: 0))
            }
            let image = try CIImage(cgImage: #require(page.cgImage))
            let filtered = image
                .applyingFilter("CIColorControls", parameters: ["inputContrast": contrast])
                .clampedToExtent()
                .applyingGaussianBlur(sigma: Double(blur))
                .cropped(to: image.extent)
            return try VNImageRequestHandler(cgImage: #require(CIContext().createCGImage(filtered, from: image.extent)))
        }
    }
}
