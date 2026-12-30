import AVFoundation
import CoreExtendedNFC
import Vision

/// The rear camera, read frame by frame for a machine-readable zone.
///
/// Frames are read in memory on the device and dropped; nothing is stored or logged.
/// Everything runs on one serial queue, so frames that arrive while one is being read
/// are skipped.
nonisolated final class PassportCamera: NSObject, @unchecked Sendable {
    static var rearCamera: AVCaptureDevice? {
        .default(.builtInWideAngleCamera, for: .video, position: .back)
            ?? AVCaptureDevice.DiscoverySession(
                deviceTypes: [.builtInTripleCamera, .builtInDualWideCamera, .builtInDualCamera, .builtInUltraWideCamera],
                mediaType: .video,
                position: .back
            ).devices.first
    }

    let session = AVCaptureSession()
    let device: AVCaptureDevice
    let output = AVCaptureVideoDataOutput()
    /// The size of the preview. Only what it shows of a frame is read.
    let previewSize = LockedValue(CGSize.zero)

    private let queue = DispatchQueue(label: "wiki.qaq.nfc.app.passport-camera", qos: .userInitiated)
    private var reader = MRZFrameReader()

    /// Called with the fields once they are certain. Set it before ``start()``.
    var onRead: (@MainActor (MRZFields) -> Void)?

    /// Sets up the camera, or returns `nil` when it cannot be used. Needs camera access.
    init?(device: AVCaptureDevice) {
        guard let input = try? AVCaptureDeviceInput(device: device),
              session.canAddInput(input),
              session.canAddOutput(output)
        else { return nil }
        self.device = device
        super.init()

        session.beginConfiguration()
        session.addInput(input)
        session.addOutput(output)
        // The lines are 44 characters wide: in 4K they stay readable from further away.
        if session.canSetSessionPreset(.hd4K3840x2160) {
            session.sessionPreset = .hd4K3840x2160
        }
        session.commitConfiguration()
        output.setSampleBufferDelegate(self, queue: queue)
        zoomToFocusDistance()
    }

    func start() {
        queue.async { [self] in session.startRunning() }
    }

    func stop() {
        queue.async { [self] in session.stopRunning() }
    }

    /// Zooms in so that a passport page fills the short side of the frame from the
    /// closest distance the camera can focus on. Otherwise people move in until the page
    /// fills the screen, and on many iPhones that is too close.
    private func zoomToFocusDistance() {
        guard (try? device.lockForConfiguration()) != nil else { return }
        defer { device.unlockForConfiguration() }
        if device.isAutoFocusRangeRestrictionSupported {
            device.autoFocusRangeRestriction = .near
        }
        let format = device.activeFormat
        let size = format.formatDescription.dimensions
        let focusDistance = Double(device.minimumFocusDistance) // mm, -1 when unknown
        let longSide = 2 * focusDistance * tan(Double(format.videoFieldOfView) / 2 * .pi / 180)
        let shortSide = longSide * Double(size.height) / Double(size.width)
        let pageWidth = 125.0 // mm
        device.videoZoomFactor = min(max(1, shortSide / pageWidth), format.videoMaxZoomFactor)
    }
}

nonisolated extension PassportCamera: AVCaptureVideoDataOutputSampleBufferDelegate {
    func captureOutput(_: AVCaptureOutput, didOutput sampleBuffer: CMSampleBuffer, from _: AVCaptureConnection) {
        guard let frame = CMSampleBufferGetImageBuffer(sampleBuffer) else { return }
        let size = CGSize(width: CVPixelBufferGetWidth(frame), height: CVPixelBufferGetHeight(frame))
        let region = MRZTextRecognizer.visibleRegion(of: size, in: previewSize.withLock { $0 })
        guard let fields = reader.read(VNImageRequestHandler(cvPixelBuffer: frame), region: region) else { return }
        Task { @MainActor [onRead] in onRead?(fields) }
    }
}
