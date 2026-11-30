import Combine
import ConfigurableKit
import CoreExtendedNFC
import SPIndicator
import UIKit
import UniformTypeIdentifiers

class NDEFViewController: ObjectListViewController<NDEFStore>,
    ObjectListViewControllerDelegate,
    UIDocumentPickerDelegate
{
    // MARK: - Bar Buttons

    private lazy var addBarButton: UIBarButtonItem = {
        // Reading from and formatting a tag need NFC; without it only the import stays.
        var tagActions: [UIMenuElement] = []
        if AppCapabilities.canReadNFC {
            tagActions.append(UIAction(
                title: String(localized: "Scan from Card"),
                image: UIImage(systemName: "sensor.tag.radiowaves.forward")
            ) { [weak self] _ in self?.scanNDEFFromCard() })
        }
        tagActions.append(UIAction(
            title: String(localized: "Import from File"),
            image: UIImage(systemName: "square.and.arrow.down")
        ) { [weak self] _ in self?.presentImportPicker() })

        var formatSection: [UIMenuElement] = []
        if AppCapabilities.canReadNFC {
            formatSection.append(UIMenu(title: "", options: .displayInline, children: [
                UIAction(
                    title: String(localized: "Format Tag"),
                    image: UIImage(systemName: "tag.slash"),
                    attributes: .destructive
                ) { [weak self] _ in self?.formatTag() },
            ]))
        }

        let createSection = UIMenu(title: "", options: .displayInline, children: [
            UIAction(
                title: String(localized: "Text"),
                image: UIImage(systemName: "doc.plaintext")
            ) { [weak self] _ in self?.createRecord(type: .text) },
            UIAction(
                title: String(localized: "URI"),
                image: UIImage(systemName: "link")
            ) { [weak self] _ in self?.createRecord(type: .uri) },
            UIAction(
                title: String(localized: "Smart Poster"),
                image: UIImage(systemName: "rectangle.and.text.magnifyingglass")
            ) { [weak self] _ in self?.createRecord(type: .smartPoster) },
            UIAction(
                title: String(localized: "MIME"),
                image: UIImage(systemName: "doc.richtext")
            ) { [weak self] _ in self?.createRecord(type: .mime) },
            UIAction(
                title: String(localized: "External"),
                image: UIImage(systemName: "puzzlepiece.extension")
            ) { [weak self] _ in self?.createRecord(type: .external) },
        ])
        let tagSection = UIMenu(title: "", options: .displayInline, children: tagActions)

        let sortSection = UIMenu(title: "", options: .displayInline, children: [
            UIMenu(
                title: String(localized: "Sort By"),
                image: UIImage(systemName: "arrow.up.arrow.down"),
                children: [
                    UIAction(
                        title: String(localized: "Date (Newest First)"),
                        image: UIImage(systemName: "calendar")
                    ) { _ in NDEFStore.shared.sort { $0.date > $1.date } },
                    UIAction(
                        title: String(localized: "Date (Oldest First)"),
                        image: UIImage(systemName: "calendar.badge.clock")
                    ) { _ in NDEFStore.shared.sort { $0.date < $1.date } },
                    UIAction(
                        title: String(localized: "Name"),
                        image: UIImage(systemName: "textformat")
                    ) { _ in
                        NDEFStore.shared.sort { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending }
                    },
                    UIAction(
                        title: String(localized: "Type"),
                        image: UIImage(systemName: "tag")
                    ) { _ in
                        NDEFStore.shared.sort { $0.displayType.localizedCaseInsensitiveCompare($1.displayType) == .orderedAscending }
                    },
                ]
            ),
        ])
        let sections: [UIMenuElement] = [createSection, tagSection] + formatSection + [sortSection]
        let addMenu = UIMenu(children: sections)
        return UIBarButtonItem(image: UIImage(systemName: "plus"), menu: addMenu).accessibilityLabeled(String(localized: "Add Record"))
    }()

    private lazy var editingBarButton = UIBarButtonItem(
        image: UIImage(systemName: "list.bullet.circle"),
        style: .plain,
        target: self,
        action: #selector(enterEditingMode)
    ).accessibilityLabeled(String(localized: "Select"))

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

    private func makeActionsBarButton() -> UIBarButtonItem {
        let count = tableView.indexPathsForSelectedRows?.count ?? 0
        // Writing needs NFC; without it only the export stays.
        var writeActions: [UIMenuElement] = []
        if AppCapabilities.canReadNFC {
            writeActions.append(UIAction(
                title: String(localized: "Write \(count) Record(s)"),
                image: UIImage(systemName: "square.and.arrow.down.on.square")
            ) { [weak self] _ in self?.writeSelectedToCard() })
        }
        let menu = UIMenu(children: writeActions + [
            UIAction(
                title: String(localized: "Export \(count) Record(s)"),
                image: UIImage(systemName: "square.and.arrow.up")
            ) { [weak self] _ in self?.exportSelected() },
        ])
        let button = UIBarButtonItem(image: UIImage(systemName: "ellipsis.circle"), menu: menu).accessibilityLabeled(String(localized: "More"))
        actionsBarButton = button
        return button
    }

    /// The edit-mode "More" button last shown; the export sheet points at it.
    private weak var actionsBarButton: UIBarButtonItem?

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
        NDEFStore.shared.dataDidChange
            .receive(on: DispatchQueue.main)
            .sink { [weak self] _ in
                self?.closeRecordDetail { NDEFStore.shared.record(for: $0) != nil }
            }
            .store(in: &cancellables)
    }

    override func viewWillAppear(_ animated: Bool) {
        super.viewWillAppear(animated)
        navigationController?.setToolbarHidden(true, animated: animated)
    }

    override func viewDidLayoutSubviews() {
        super.viewDidLayoutSubviews()
        emptyState.isHidden = !NDEFStore.shared.records.isEmpty
        emptyState.update(in: tableView)
    }

    override func scrollViewDidScroll(_ scrollView: UIScrollView) {
        emptyState.update(in: scrollView)
    }

    override func viewWillDisappear(_ animated: Bool) {
        super.viewWillDisappear(animated)
        navigationController?.setToolbarHidden(true, animated: animated)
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

    @objc private func enterEditingMode() {
        setEditing(true, animated: true)
    }

    private func updateEditingNavBar() {
        if tableView.isEditing {
            let hasSelection = (tableView.indexPathsForSelectedRows?.count ?? 0) > 0
            // Delete stays with the trailing items: the leading side is for Back / Close.
            navigationItem.setRightBarButtonItems(
                hasSelection ? [doneBarButton, makeActionsBarButton(), deleteBarButton] : [doneBarButton],
                animated: true
            )
        } else {
            navigationItem.setRightBarButtonItems([editingBarButton, addBarButton], animated: true)
        }
    }

    private func selectedRecords() -> [NDEFDataRecord] {
        guard let indexPaths = tableView.indexPathsForSelectedRows else { return [] }
        return indexPaths.compactMap { indexPath in
            guard let id = diffableItemIdentifier(for: indexPath) else { return nil }
            return NDEFStore.shared.record(for: id)
        }
    }

    // MARK: - Row Selection

    override func tableView(_ tableView: UITableView, didSelectRowAt indexPath: IndexPath) {
        if tableView.isEditing {
            updateEditingNavBar()
            return
        }
        tableView.deselectRow(at: indexPath, animated: true)
        // An editor open in the detail column saves first, so reopening the same
        // record shows its latest edits.
        if let split = splitViewController, !split.isCollapsed {
            split.closeRecordDetailScreens()
        }
        guard let recordID = diffableItemIdentifier(for: indexPath),
              let record = NDEFStore.shared.record(for: recordID)
        else { return }
        pushEditor(for: record)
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
              let record = NDEFStore.shared.record(for: recordID)
        else { return nil }
        return UIContextMenuConfiguration(identifier: nil, previewProvider: nil) { [weak self] _ in
            // Writing needs NFC; without it the menu starts at Export.
            var writeActions: [UIMenuElement] = []
            if AppCapabilities.canReadNFC {
                writeActions.append(UIAction(
                    title: String(localized: "Write to Card"),
                    image: UIImage(systemName: "square.and.arrow.down.on.square")
                ) { _ in
                    guard let message = record.parsedMessage else { return }
                    self?.writeMessage(message, summary: record.name)
                })
            }
            return UIMenu(children: writeActions + [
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
                    NDEFStore.shared.removeItems([recordID])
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
        navigationItem.searchController?.searchBar.placeholder = String(localized: "Search by name or content")
    }

    func objectListViewController(
        _: UIViewController,
        configureTrailingBarButtonItems items: inout [UIBarButtonItem]
    ) {
        items.removeAll()
        items.append(editingBarButton)
        items.append(addBarButton)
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

    // MARK: - Create

    enum NDEFCreateType {
        case text, uri, smartPoster, mime, external
    }

    /// Opens an empty editor. The record is added to the store when the editor
    /// first saves, so backing out of an untouched editor leaves no empty record.
    private func createRecord(type: NDEFCreateType) {
        let editor = Self.makeCreateEditor(for: type)
        editor.onSave = Self.saveEditedRecord
        showRecordDetail(editor)
    }

    /// An empty editor for a record of `type` that is not stored yet.
    static func makeCreateEditor(for type: NDEFCreateType) -> NDEFEditorViewController {
        switch type {
        case .text: NDEFTextEditorViewController()
        case .uri: NDEFURIEditorViewController()
        case .smartPoster: NDEFSmartPosterEditorViewController()
        case .mime: NDEFMIMEEditorViewController()
        case .external: NDEFExternalEditorViewController()
        }
    }

    /// Stores a record handed over by an editor: updates it when it is already
    /// stored, or adds it when this is the first save of a new record.
    static func saveEditedRecord(_ record: NDEFDataRecord) {
        if NDEFStore.shared.record(for: record.id) != nil {
            NDEFStore.shared.update(record)
        } else {
            NDEFStore.shared.add(record)
        }
    }

    // MARK: - Scan NDEF from Card

    private func scanNDEFFromCard() {
        nfcTask.run { [weak self] in
            await self?.readNDEFFromCard()
        }
    }

    private func readNDEFFromCard() async {
        let manager = NFCSessionManager()
        do {
            let (coarseInfo, transport) = try await manager.scan(for: [.all])
            let info = try await CoreExtendedNFC.refineCardInfo(coarseInfo, transport: transport)
            manager.setAlertMessage(String(localized: "Reading NDEF…"))

            let message = try await CoreExtendedNFC.readNDEF(info: info, transport: transport)
            manager.setAlertMessage(String(localized: "Read \(message.records.count) record(s)."))
            manager.invalidate()

            var imported = 0
            var duplicated = 0
            for ndefRecord in message.records {
                let singleMessage = NDEFMessage(records: [ndefRecord])
                let name = autoName(for: ndefRecord)
                let record = NDEFDataRecord(name: name, messageData: singleMessage.data)
                if NDEFStore.shared.addIfNew(record) {
                    imported += 1
                } else {
                    duplicated += 1
                }
            }
            showImportSummary(imported: imported, duplicated: duplicated)
        } catch {
            manager.invalidate(after: error)
            if !presentNFCErrorAlertIfNeeded(for: error, session: manager) {
                presentErrorAlert(for: error)
            }
        }
    }

    // MARK: - Format Tag

    private func formatTag() {
        runNDEFTagOperation(.format, runner: nfcTask)
    }

    private func autoName(for record: NDEFRecord) -> String {
        switch record.parsedPayload {
        case let .text(_, text):
            String(text.prefix(40))
        case let .uri(uri):
            String(uri.prefix(60))
        case let .smartPoster(uri, title):
            title ?? uri ?? String(localized: "Smart Poster")
        case let .mime(type, _):
            type
        case let .external(type, _):
            type
        case .empty:
            String(localized: "Empty Record")
        case .unknown:
            String(localized: "Unknown Record")
        }
    }

    // MARK: - Write to Card

    private func writeSelectedToCard() {
        let records = selectedRecords()
        guard !records.isEmpty else { return }

        let allNDEFRecords = records.compactMap(\.parsedMessage).flatMap(\.records)
        guard !allNDEFRecords.isEmpty else { return }
        let combined = NDEFMessage(records: allNDEFRecords)
        writeMessage(combined, summary: String(localized: "\(allNDEFRecords.count) record(s)"))
    }

    private func writeMessage(_ message: NDEFMessage, summary: String) {
        runNDEFTagOperation(.write(message, summary: summary), runner: nfcTask)
    }

    // MARK: - Export

    private func exportSelected() {
        let records = selectedRecords()
        guard !records.isEmpty else { return }

        do {
            let fileURLs = try records.map { try NDEFDocument.exportToFile($0) }
            presentExportSheet(for: fileURLs, barButtonItem: actionsBarButton)
        } catch {
            presentErrorAlert(for: error)
        }
    }

    private func exportRecord(_ record: NDEFDataRecord, sourceView: UIView?) {
        do {
            let fileURL = try NDEFDocument.exportToFile(record)
            presentExportSheet(for: [fileURL], sourceView: sourceView)
        } catch {
            presentErrorAlert(for: error)
        }
    }

    // MARK: - Delete

    @objc private func deleteSelectedRecords() {
        let records = selectedRecords()
        guard !records.isEmpty else { return }

        let alert = UIAlertController(
            title: String(localized: "Delete \(records.count) Record(s)?"),
            message: String(localized: "This action cannot be undone."),
            preferredStyle: .actionSheet
        )
        alert.addAction(UIAlertAction(title: String(localized: "Delete"), style: .destructive) { [weak self] _ in
            NDEFStore.shared.removeItems(Set(records.map(\.id)))
            self?.setEditing(false, animated: true)
        })
        alert.addAction(UIAlertAction(title: String(localized: "Cancel"), style: .cancel))
        alert.popoverPresentationController?.barButtonItem = deleteBarButton
        present(alert, animated: true)
    }

    // MARK: - Import

    private func presentImportPicker() {
        let picker = UIDocumentPickerViewController(forOpeningContentTypes: [.cndef, .propertyList])
        picker.delegate = self
        picker.allowsMultipleSelection = true
        present(picker, animated: true)
    }

    func importFile(at url: URL) {
        importFiles(at: [url])
    }

    func importFiles(at urls: [URL]) {
        Task {
            await importFilesInBackground(urls)
        }
    }

    private func importFilesInBackground(_ urls: [URL]) async {
        var imported = 0
        var duplicated = 0
        var failures: [String] = []
        for url in urls {
            do {
                let record = try await ImportFileReader.readInBackground(url) { data in
                    try NDEFDocument.importRecord(from: data)
                }
                if NDEFStore.shared.addIfNew(record) {
                    imported += 1
                } else {
                    duplicated += 1
                }
            } catch {
                failures.append("\(url.lastPathComponent): \(NFCErrorMessage.message(for: error))")
            }
        }
        showImportSummary(imported: imported, duplicated: duplicated)
        if !failures.isEmpty {
            // One alert for all failed files; presenting one per file would drop all but the first.
            presentInfoAlert(
                title: String(localized: "Import Failed"),
                message: failures.joined(separator: "\n")
            )
        }
    }

    private func showImportSummary(imported: Int, duplicated: Int) {
        if imported > 0, duplicated > 0 {
            SPIndicator.present(
                title: String(localized: "Imported \(imported) Record(s)"),
                message: String(localized: "\(duplicated) duplicate(s) skipped"),
                preset: .done,
                haptic: .success
            )
        } else if imported > 0 {
            SPIndicator.present(
                title: String(localized: "Imported \(imported) Record(s)"),
                preset: .done,
                haptic: .success
            )
        } else if duplicated > 0 {
            SPIndicator.present(
                title: String(localized: "All Records Already Exist"),
                message: String(localized: "\(duplicated) duplicate(s) skipped"),
                preset: .done,
                haptic: .success
            )
        }
    }

    // MARK: - Push Editor

    private func pushEditor(for record: NDEFDataRecord) {
        let editor: NDEFEditorViewController = switch record.parsedRecord?.parsedPayload {
        case .text?: NDEFTextEditorViewController()
        case .uri?: NDEFURIEditorViewController()
        case .smartPoster?: NDEFSmartPosterEditorViewController()
        case .mime?: NDEFMIMEEditorViewController()
        case .external?: NDEFExternalEditorViewController()
        default: NDEFTextEditorViewController()
        }
        editor.existingRecord = record
        editor.onSave = Self.saveEditedRecord
        showRecordDetail(editor)
    }

    // MARK: - UIDocumentPickerDelegate

    func documentPicker(_: UIDocumentPickerViewController, didPickDocumentsAt urls: [URL]) {
        importFiles(at: urls)
    }
}
