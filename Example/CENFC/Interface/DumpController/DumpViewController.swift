import Combine
import ConfigurableKit
import CoreExtendedNFC
import SPIndicator
import UIKit
import UniformTypeIdentifiers

class DumpViewController: ObjectListViewController<DumpStore>,
    ObjectListViewControllerDelegate,
    UIDocumentPickerDelegate
{
    // MARK: - Bar Buttons

    /// The sort options, in the dump menu and in the Import from File menu.
    private lazy var sortSection: UIMenu = {
        let sortMenu = UIMenu(
            title: String(localized: "Sort By"),
            image: UIImage(systemName: "arrow.up.arrow.down"),
            children: [
                UIAction(
                    title: String(localized: "Date (Newest First)"),
                    image: UIImage(systemName: "calendar")
                ) { _ in DumpStore.shared.sort { $0.date > $1.date } },
                UIAction(
                    title: String(localized: "Date (Oldest First)"),
                    image: UIImage(systemName: "calendar.badge.clock")
                ) { _ in DumpStore.shared.sort { $0.date < $1.date } },
                UIAction(
                    title: String(localized: "Card Type"),
                    image: UIImage(systemName: "textformat")
                ) { _ in
                    DumpStore.shared.sort { $0.dump.cardInfo.type.description.localizedCaseInsensitiveCompare($1.dump.cardInfo.type.description) == .orderedAscending }
                },
                UIAction(
                    title: String(localized: "UID"),
                    image: UIImage(systemName: "number")
                ) { _ in DumpStore.shared.sort { $0.dump.cardInfo.uid.hexDump < $1.dump.cardInfo.uid.hexDump } },
            ]
        )

        return UIMenu(options: .displayInline, children: [sortMenu])
    }()

    /// The list's primary button: Dump where NFC can be read, Import from File elsewhere.
    private var primaryBarButton: UIBarButtonItem {
        AppCapabilities.canReadNFC ? dumpBarButton : importBarButton
    }

    private lazy var importBarButton = UIBarButtonItem.importFromFile(
        menu: UIMenu(children: [sortSection])
    ) { [weak self] in
        self?.presentImportPicker()
    }

    private lazy var dumpBarButton: UIBarButtonItem = {
        let protocolActions: [UIMenuElement] = [
            UIAction(
                title: String(localized: "All Protocols"),
                image: UIImage(systemName: "antenna.radiowaves.left.and.right")
            ) { [weak self] _ in self?.performDump(targets: [.all]) },
        ]

        let specificProtocols = UIMenu(options: .displayInline, children: [
            UIAction(
                title: String(localized: "ISO 14443"),
                image: UIImage(systemName: "wave.3.right")
            ) { [weak self] _ in self?.performDump(targets: [.iso14443]) },
            UIAction(
                title: String(localized: "ISO 18092"),
                image: UIImage(systemName: "dot.radiowaves.right")
            ) { [weak self] _ in self?.performDump(targets: [.iso18092]) },
            UIAction(
                title: String(localized: "ISO 15693"),
                image: UIImage(systemName: "barcode")
            ) { [weak self] _ in self?.performDump(targets: [.iso15693]) },
        ])

        let importAction = UIMenu(options: .displayInline, children: [
            UIAction(
                title: String(localized: "Import from File"),
                image: UIImage(systemName: "square.and.arrow.down")
            ) { [weak self] _ in self?.presentImportPicker() },
        ])

        let scanMenu = UIMenu(children: protocolActions + [specificProtocols, importAction, sortSection])

        return UIBarButtonItem(
            image: UIImage(systemName: "plus.viewfinder"),
            primaryAction: UIAction { [weak self] _ in
                self?.performDump(targets: [.all])
            },
            menu: scanMenu
        ).accessibilityLabeled(String(localized: "Dump Card"))
    }()

    private lazy var doneBarButton = UIBarButtonItem(
        image: UIImage(systemName: "checkmark.circle"),
        style: .plain,
        target: self,
        action: #selector(exitEditingMode)
    ).accessibilityLabeled(String(localized: "Done"))

    private lazy var deleteBarButton: UIBarButtonItem = {
        let button = UIBarButtonItem(
            image: UIImage(systemName: "trash"),
            style: .plain,
            target: self,
            action: #selector(deleteSelectedRecords)
        ).accessibilityLabeled(String(localized: "Delete"))
        button.tintColor = .systemRed
        return button
    }()

    private lazy var exportSelectedBarButton = UIBarButtonItem(
        image: UIImage(systemName: "square.and.arrow.up"),
        style: .plain,
        target: self,
        action: #selector(exportSelected)
    ).accessibilityLabeled(String(localized: "Export"))

    private lazy var emptyState = EmptyStateView.recordList { [weak self] in
        self?.presentImportPicker()
    }
    private let nfcTask = SingleTaskRunner()
    private var cancellables = Set<AnyCancellable>()

    // MARK: - Init

    init() {
        super.init(dataSource: .shared)
        delegate = self
    }

    // MARK: - Lifecycle

    override func viewDidLoad() {
        super.viewDidLoad()
        setupDismissKeyboardOnTap()
        emptyState.install(on: tableView)
        closeDetailOfDeletedRecords()
    }

    /// Every delete path (edit mode, context menu, swipe) goes through the store,
    /// so watching it closes the detail column when its record is deleted.
    private func closeDetailOfDeletedRecords() {
        DumpStore.shared.dataDidChange
            .receive(on: DispatchQueue.main)
            .sink { [weak self] _ in
                self?.closeRecordDetail { DumpStore.shared.record(for: $0) != nil }
            }
            .store(in: &cancellables)
    }

    override func viewWillAppear(_ animated: Bool) {
        super.viewWillAppear(animated)
        navigationController?.setToolbarHidden(true, animated: animated)
    }

    override func viewDidLayoutSubviews() {
        super.viewDidLayoutSubviews()
        emptyState.isHidden = !DumpStore.shared.records.isEmpty
        emptyState.update(in: tableView)
    }

    override func scrollViewDidScroll(_ scrollView: UIScrollView) {
        emptyState.update(in: scrollView)
    }

    // MARK: - Editing

    override func setEditing(_ editing: Bool, animated: Bool) {
        super.setEditing(editing, animated: animated)
        navigationController?.setToolbarHidden(true, animated: false)
        updateEditingNavBar()
    }

    @objc private func exitEditingMode() {
        setEditing(false, animated: true)
    }

    private func updateEditingNavBar() {
        if tableView.isEditing {
            let hasSelection = (tableView.indexPathsForSelectedRows?.count ?? 0) > 0
            // Delete stays with the trailing items: the leading side is for Back / Close.
            navigationItem.setRightBarButtonItems(
                hasSelection ? [doneBarButton, exportSelectedBarButton, deleteBarButton] : [doneBarButton],
                animated: true
            )
        } else {
            navigationItem.setRightBarButtonItems([primaryBarButton], animated: true)
        }
    }

    private func selectedRecords() -> [DumpRecord] {
        guard let indexPaths = tableView.indexPathsForSelectedRows else { return [] }
        return indexPaths.compactMap { indexPath in
            guard let id = diffableItemIdentifier(for: indexPath) else { return nil }
            return DumpStore.shared.record(for: id)
        }
    }

    @objc private func deleteSelectedRecords() {
        let records = selectedRecords()
        guard !records.isEmpty else { return }

        let alert = UIAlertController(
            title: String(localized: "Delete \(records.count) Record(s)?"),
            message: String(localized: "This action cannot be undone."),
            preferredStyle: .actionSheet
        )
        alert.addAction(UIAlertAction(title: String(localized: "Delete"), style: .destructive) { [weak self] _ in
            DumpStore.shared.removeItems(Set(records.map(\.id)))
            self?.setEditing(false, animated: true)
        })
        alert.addAction(UIAlertAction(title: String(localized: "Cancel"), style: .cancel))
        alert.popoverPresentationController?.barButtonItem = deleteBarButton
        present(alert, animated: true)
    }

    @objc private func exportSelected() {
        let records = selectedRecords()
        guard !records.isEmpty else { return }

        do {
            let fileURLs = try records.map { try CardDocument.exportToFile($0) }
            presentExportSheet(for: fileURLs, barButtonItem: exportSelectedBarButton)
        } catch {
            presentErrorAlert(for: error)
        }
    }

    // MARK: - Row Selection

    override func tableView(_ tableView: UITableView, didSelectRowAt indexPath: IndexPath) {
        if tableView.isEditing {
            updateEditingNavBar()
            return
        }
        tableView.deselectRow(at: indexPath, animated: true)
        guard let recordID = diffableItemIdentifier(for: indexPath),
              let record = DumpStore.shared.record(for: recordID)
        else { return }
        showRecordDetail(DumpDetailViewController(record: record))
    }

    override func tableView(_ tableView: UITableView, didDeselectRowAt _: IndexPath) {
        if tableView.isEditing {
            updateEditingNavBar()
        }
    }

    // MARK: - Context Menu

    override func tableView(
        _: UITableView,
        contextMenuConfigurationForRowAt indexPath: IndexPath,
        point _: CGPoint
    ) -> UIContextMenuConfiguration? {
        guard !tableView.isEditing else { return nil }
        guard let recordID = diffableItemIdentifier(for: indexPath),
              let record = DumpStore.shared.record(for: recordID)
        else { return nil }
        return UIContextMenuConfiguration(identifier: nil, previewProvider: nil) { [weak self] _ in
            UIMenu(children: [
                UIAction(
                    title: String(localized: "Copy UID"),
                    image: UIImage(systemName: "doc.on.doc")
                ) { _ in
                    UIPasteboard.general.string = record.dump.cardInfo.uid.hexDump
                    SPIndicator.present(
                        title: String(localized: "Copied"),
                        preset: .done,
                        haptic: .success
                    )
                },
                UIAction(
                    title: String(localized: "Export"),
                    image: UIImage(systemName: "square.and.arrow.up")
                ) { _ in
                    self?.exportRecord(record, sourceView: self?.tableView.cellForRow(at: indexPath))
                },
                UIAction(
                    title: String(localized: "Delete"),
                    image: UIImage(systemName: "trash"),
                    attributes: [.destructive]
                ) { _ in
                    DumpStore.shared.removeItems([recordID])
                },
            ])
        }
    }

    // MARK: - Drag (local reorder only)

    override func tableView(
        _: UITableView,
        itemsForBeginning _: UIDragSession,
        at indexPath: IndexPath
    ) -> [UIDragItem] {
        guard view.window != nil, tableView.window != nil else { return [] }
        guard let recordID = diffableItemIdentifier(for: indexPath) else { return [] }
        let provider = NSItemProvider(object: recordID.uuidString as NSString)
        let item = UIDragItem(itemProvider: provider)
        item.localObject = recordID
        return [item]
    }

    override func tableView(
        _: UITableView,
        dropSessionDidUpdate session: UIDropSession,
        withDestinationIndexPath _: IndexPath?
    ) -> UITableViewDropProposal {
        guard view.window != nil, tableView.window != nil else {
            return UITableViewDropProposal(operation: .cancel)
        }
        guard session.localDragSession != nil else {
            return UITableViewDropProposal(operation: .cancel)
        }
        return UITableViewDropProposal(operation: .move, intent: .insertAtDestinationIndexPath)
    }

    override func tableView(
        _: UITableView,
        performDropWith _: UITableViewDropCoordinator
    ) {
        // local reorder handled by diffable data source
    }

    // MARK: - ObjectListViewControllerDelegate

    func objectListViewControllerDidLoad(_: UIViewController) {
        navigationItem.searchController?.searchBar.placeholder = String(localized: "Search by card type or UID")
    }

    func objectListViewController(
        _: UIViewController,
        configureTrailingBarButtonItems items: inout [UIBarButtonItem]
    ) {
        items.removeAll()
        items.append(primaryBarButton)
    }

    func objectListViewController(
        _: UIViewController,
        configureToolbarItems items: inout [UIBarButtonItem]
    ) {
        items.removeAll()
    }

    func objectListViewController(
        _: UIViewController,
        contextMenuActionsForItemWith _: UUID
    ) -> [UIMenuElement] {
        []
    }

    // MARK: - Dump

    private func performDump(targets: [NFCSessionManager.PollingTarget]) {
        nfcTask.run { [weak self] in
            await self?.dump(targets: targets)
        }
    }

    private func dump(targets: [NFCSessionManager.PollingTarget]) async {
        let manager = NFCSessionManager()
        do {
            let (coarseInfo, transport) = try await manager.scan(for: targets)
            let refinedInfo = try await CoreExtendedNFC.refineCardInfo(coarseInfo, transport: transport)

            guard refinedInfo.type.isOperableOnIOS else {
                let message = String(localized: "This card type cannot be dumped on iOS. Only identification is possible.")
                manager.invalidate(errorMessage: "\(refinedInfo.type.description) — \(String(localized: "cannot be dumped on iOS"))")
                presentInfoAlert(title: refinedInfo.type.description, message: message)
                return
            }

            manager.setAlertMessage(String(localized: "Reading…"))
            let dump = try await CoreExtendedNFC.dumpCard(info: refinedInfo, transport: transport)

            let record = DumpRecord(from: dump)
            guard record.hasMemoryData else {
                let message = String(localized: "No memory data could be read from this card.")
                manager.invalidate(errorMessage: message)
                presentInfoAlert(title: refinedInfo.type.description, message: message)
                return
            }

            manager.setAlertMessage(String(localized: "Done"))
            manager.invalidate()
            handleNewDump(record)
        } catch {
            manager.invalidate(after: error)
            if !presentNFCErrorAlertIfNeeded(for: error, session: manager) {
                presentErrorAlert(for: error)
            }
        }
    }

    private func handleNewDump(_ record: DumpRecord) {
        let stored = DumpStore.shared.add(record)
        showRecordDetail(DumpDetailViewController(record: stored))
    }

    // MARK: - Export

    private func exportRecord(_ record: DumpRecord, sourceView: UIView?) {
        do {
            let fileURL = try CardDocument.exportToFile(record)
            presentExportSheet(for: [fileURL], sourceView: sourceView)
        } catch {
            presentErrorAlert(for: error)
        }
    }

    // MARK: - Import

    private func presentImportPicker() {
        let picker = UIDocumentPickerViewController(forOpeningContentTypes: [.cenfc, .propertyList])
        picker.delegate = self
        picker.allowsMultipleSelection = true
        present(picker, animated: true)
    }

    private func importFile(at url: URL) {
        Task {
            do {
                let envelope = try await ImportFileReader.readInBackground(url) { data in
                    try CardDocument.importEnvelope(from: data)
                }
                importEnvelope(envelope)
            } catch {
                presentErrorAlert(for: error)
            }
        }
    }

    private func importEnvelope(_ envelope: CardDocumentEnvelope) {
        if let dumpRecord = envelope.dumpRecord, dumpRecord.hasMemoryData {
            DumpStore.shared.add(dumpRecord)
        } else {
            // Queued: the save prompt below appears after this alert is dismissed.
            presentInfoAlert(
                title: String(localized: "No Dump Data"),
                message: String(localized: "This file does not contain memory dump data. It only has card identification info.")
            )
        }
        promptSaveScan(envelope.scanRecord)
    }

    private func promptSaveScan(_ scanRecord: ScanRecord) {
        let alert = UIAlertController(
            title: String(localized: "Save to Scanner?"),
            message: String(localized: "Save the \(scanRecord.cardInfo.type.description) card information to Scanner?"),
            preferredStyle: .alert
        )
        alert.addAction(UIAlertAction(title: String(localized: "Save"), style: .default) { [weak self] _ in
            self?.importScanRecord(scanRecord)
        })
        alert.addAction(UIAlertAction(title: String(localized: "Skip"), style: .cancel))
        presentQueued(alert)
    }

    // MARK: - UIDocumentPickerDelegate

    func documentPicker(_: UIDocumentPickerViewController, didPickDocumentsAt urls: [URL]) {
        for url in urls {
            importFile(at: url)
        }
    }
}
