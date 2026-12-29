import AVFoundation
import SnapKit
import Then
import UIKit

/// Shows what the camera sees until the machine-readable zone of a passport is read.
class PassportCameraViewController: UIViewController, PrivacySensitiveScreen {
    /// Called once, with `nil` when the camera failed. The caller closes the page.
    var onFinish: ((MRZFields?) -> Void)?

    /// How long the first hint stays when nothing is read.
    private static let hintDuration: Duration = .seconds(6)

    private let camera: PassportCamera
    private let previewView = PreviewView()
    /// An `AVCaptureDevice.RotationCoordinator`, which iOS 16 does not have.
    private var rotationCoordinator: NSObject?
    private var rotationObservation: NSKeyValueObservation?
    private var hintTask: Task<Void, Never>?

    private let hintLabel = UILabel().then {
        $0.font = .preferredFont(forTextStyle: .body)
        $0.adjustsFontForContentSizeCategory = true
        // The picture above needs room too.
        $0.maximumContentSizeCategory = .accessibilityLarge
        $0.textAlignment = .center
        $0.numberOfLines = 0
    }

    init(camera: PassportCamera) {
        self.camera = camera
        super.init(nibName: nil, bundle: nil)
        title = String(localized: "Fill In with Camera")
        overrideUserInterfaceStyle = .dark
    }

    @available(*, unavailable)
    required init?(coder _: NSCoder) {
        fatalError()
    }

    override func viewDidLoad() {
        super.viewDidLoad()
        view.backgroundColor = .black
        navigationItem.largeTitleDisplayMode = .never

        // The title and the hint sit on the camera picture, so both get a background.
        let titleBar = UIVisualEffectView(effect: UIBlurEffect(style: .systemMaterial))
        let hintBar = UIVisualEffectView(effect: UIBlurEffect(style: .systemMaterial))
        previewView.previewLayer.videoGravity = .resizeAspectFill
        previewView.previewLayer.session = camera.session
        view.addSubview(previewView)
        view.addSubview(titleBar)
        view.addSubview(hintBar)
        hintBar.contentView.addSubview(hintLabel)
        previewView.snp.makeConstraints { make in
            make.top.bottom.equalToSuperview()
            // Beside a list, the view reaches under it.
            make.leading.trailing.equalTo(view.safeAreaLayoutGuide)
        }
        titleBar.snp.makeConstraints { make in
            make.top.leading.trailing.equalToSuperview()
            make.bottom.equalTo(view.safeAreaLayoutGuide.snp.top)
        }
        hintBar.snp.makeConstraints { $0.leading.trailing.bottom.equalToSuperview() }
        hintLabel.snp.makeConstraints { make in
            make.top.equalToSuperview().offset(16)
            make.leading.trailing.bottom.equalTo(view.safeAreaLayoutGuide).inset(16)
        }

        camera.onRead = { [weak self] in self?.finish($0) }
        observeRotation()
        let center = NotificationCenter.default
        center.addObserver(self, selector: #selector(stop), name: UIApplication.didEnterBackgroundNotification, object: nil)
        center.addObserver(self, selector: #selector(startIfVisible), name: UIApplication.willEnterForegroundNotification, object: nil)
        center.addObserver(self, selector: #selector(cameraFailed), name: AVCaptureSession.runtimeErrorNotification, object: camera.session)
    }

    override func viewWillAppear(_ animated: Bool) {
        super.viewWillAppear(animated)
        setBarsForCamera(true)
        start()
    }

    /// Also called when a swipe back begins; a cancelled one calls `viewWillAppear` again.
    override func viewWillDisappear(_ animated: Bool) {
        super.viewWillDisappear(animated)
        setBarsForCamera(false)
    }

    override func viewDidDisappear(_ animated: Bool) {
        super.viewDidDisappear(animated)
        stop()
    }

    override func viewDidLayoutSubviews() {
        super.viewDidLayoutSubviews()
        camera.previewSize.withLock { $0 = previewView.bounds.size }
        if #unavailable(iOS 17), let orientation = view.window?.windowScene?.interfaceOrientation {
            for connection in videoConnections where connection.isVideoOrientationSupported {
                connection.videoOrientation = AVCaptureVideoOrientation(rawValue: orientation.rawValue) ?? .portrait
            }
        }
    }

    /// Makes the navigation bar dark like the page and hides the tab bar, or puts both
    /// back. `hidesBottomBarWhenPushed` does nothing here, inside a split view.
    private func setBarsForCamera(_ isShown: Bool) {
        navigationController?.navigationBar.overrideUserInterfaceStyle = isShown ? .dark : .unspecified
        if #available(iOS 18, *) {
            tabBarController?.setTabBarHidden(isShown, animated: true)
        } else {
            tabBarController?.tabBar.isHidden = isShown
        }
    }

    // MARK: - Camera

    private func start() {
        camera.start()
        hintLabel.text = String(localized: "Point the camera at the two lines at the bottom of the photo page.")
        hintTask?.cancel()
        hintTask = Task { [weak self] in
            try? await Task.sleep(for: Self.hintDuration)
            guard !Task.isCancelled, let self else { return }
            hintLabel.text = String(localized: "Not readable yet. Lay the passport flat and avoid glare.")
            UIAccessibility.post(notification: .announcement, argument: hintLabel.text)
        }
    }

    @objc private func stop() {
        camera.stop()
        hintTask?.cancel()
    }

    @objc private func startIfVisible() {
        if viewIfLoaded?.window != nil {
            start()
        }
    }

    /// Posted on a background queue.
    @objc private nonisolated func cameraFailed() {
        Task { @MainActor in finish(nil) }
    }

    private func finish(_ fields: MRZFields?) {
        guard let onFinish else { return }
        self.onFinish = nil
        stop()
        onFinish(fields)
    }

    // MARK: - Rotation

    /// The preview and the frames to read, which are turned the same way.
    private var videoConnections: [AVCaptureConnection] {
        [previewView.previewLayer.connection, camera.output.connection(with: .video)].compactMap(\.self)
    }

    private func observeRotation() {
        guard #available(iOS 17, *) else { return }
        let coordinator = AVCaptureDevice.RotationCoordinator(device: camera.device, previewLayer: previewView.previewLayer)
        rotationCoordinator = coordinator
        rotationObservation = coordinator.observe(\.videoRotationAngleForHorizonLevelPreview, options: [.initial, .new]) { [weak self] coordinator, _ in
            let angle = coordinator.videoRotationAngleForHorizonLevelPreview
            Task { @MainActor in
                for connection in self?.videoConnections ?? [] where connection.isVideoRotationAngleSupported(angle) {
                    connection.videoRotationAngle = angle
                }
            }
        }
    }

    private final class PreviewView: UIView {
        override class var layerClass: AnyClass {
            AVCaptureVideoPreviewLayer.self
        }

        var previewLayer: AVCaptureVideoPreviewLayer {
            layer as! AVCaptureVideoPreviewLayer
        }
    }
}
