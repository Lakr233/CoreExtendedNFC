import ConfigurableKit
import CoreExtendedNFC
import SnapKit
import SPIndicator
import Then
import UIKit
import UniformTypeIdentifiers

class PassportViewController: UIViewController, PrivacySensitiveScreen {
    nonisolated enum Section { case main }

    private let tableView = UITableView(frame: .zero, style: .plain)
    private lazy var emptyState = EmptyStateView.recordList { [weak self] in
        self?.presentImportPicker()
    }
    private var dataSource: ReorderableTableViewDiffableDataSource<Section, UUID>!

    private var currentSearchText: String {
        navigationItem.searchController?.searchBar.text ?? ""
    }

    /// The query the visible snapshot was built with. Reordering is only allowed
    /// while the table shows every record, because the store reorders the full list.
    private var appliedSearchText = ""

    private var isShowingAllRecords: Bool {
        appliedSearchText.isEmpty && currentSearchText.isEmpty
    }

    /// The sort options, in the read menu and in the Import from File menu.
    private lazy var sortSection: UIMenu = {
        let sortMenu = UIMenu(
            title: String(localized: "Sort By"),
            image: UIImage(systemName: "arrow.up.arrow.down"),
            children: [
                UIAction(
                    title: String(localized: "Date (Newest First)"),
                    image: UIImage(systemName: "calendar")
                ) { [weak self] _ in
                    PassportStore.shared.sort { $0.date > $1.date }
                    self?.reloadSnapshot()
                },
                UIAction(
                    title: String(localized: "Date (Oldest First)"),
                    image: UIImage(systemName: "calendar.badge.clock")
                ) { [weak self] _ in
                    PassportStore.shared.sort { $0.date < $1.date }
                    self?.reloadSnapshot()
                },
                UIAction(
                    title: String(localized: "Name"),
                    image: UIImage(systemName: "textformat")
                ) { [weak self] _ in
                    PassportStore.shared.sort {
                        $0.displayName.localizedCaseInsensitiveCompare($1.displayName) == .orderedAscending
                    }
                    self?.reloadSnapshot()
                },
                UIAction(
                    title: String(localized: "Document Number"),
                    image: UIImage(systemName: "number")
                ) { [weak self] _ in
                    PassportStore.shared.sort { ($0.passport.mrz?.documentNumber ?? "") < ($1.passport.mrz?.documentNumber ?? "") }
                    self?.reloadSnapshot()
                },
                UIAction(
                    title: String(localized: "Nationality"),
                    image: UIImage(systemName: "flag")
                ) { [weak self] _ in
                    PassportStore.shared.sort {
                        ($0.passport.mrz?.nationality ?? "").localizedCaseInsensitiveCompare($1.passport.mrz?.nationality ?? "") == .orderedAscending
                    }
                    self?.reloadSnapshot()
                },
            ]
        )

        return UIMenu(options: .displayInline, children: [sortMenu])
    }()

    /// The list's primary button: Read Passport where NFC can be read, Import
    /// from File elsewhere (the MRZ screen is then out of reach).
    private var primaryBarButton: UIBarButtonItem {
        AppCapabilities.canReadNFC ? scanBarButton : importBarButton
    }

    private lazy var importBarButton = UIBarButtonItem.importFromFile(
        menu: UIMenu(children: [sortSection])
    ) { [weak self] in
        self?.presentImportPicker()
    }

    private lazy var scanBarButton: UIBarButtonItem = {
        let importAction = UIMenu(options: .displayInline, children: [
            UIAction(
                title: String(localized: "Import from File"),
                image: UIImage(systemName: "square.and.arrow.down")
            ) { [weak self] _ in self?.presentImportPicker() },
        ])

        let scanMenu = UIMenu(children: [importAction, sortSection])

        return UIBarButtonItem(
            image: UIImage(systemName: "plus.viewfinder"),
            primaryAction: UIAction { [weak self] _ in
                self?.pushMRZInput()
            },
            menu: scanMenu
        ).accessibilityLabeled(String(localized: "Read Passport"))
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
            action: #selector(deleteSelected)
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

    // MARK: - Lifecycle

    override func viewDidLoad() {
        super.viewDidLoad()
        setupDismissKeyboardOnTap()
        view.backgroundColor = .systemBackground

        setupTableView()
        setupDataSource()
        setupNavBar()
        setupSearch()
        emptyState.install(on: tableView)
        reloadSnapshot(animatingDifferences: false)
    }

    override func viewWillAppear(_ animated: Bool) {
        super.viewWillAppear(animated)
        reloadSnapshot()
    }

    override func viewDidLayoutSubviews() {
        super.viewDidLayoutSubviews()
        emptyState.update(in: tableView)
    }

    // MARK: - Setup

    private func setupTableView() {
        tableView.do {
            $0.separatorStyle = .singleLine
            $0.separatorInset = .zero
            $0.backgroundColor = .clear
            $0.delegate = self
            $0.dragDelegate = self
            $0.dropDelegate = self
            $0.dragInteractionEnabled = true
            $0.allowsMultipleSelectionDuringEditing = true
            $0.register(PassportRecordCell.self, forCellReuseIdentifier: PassportRecordCell.reuseIdentifier)
        }
        view.addSubview(tableView)
        tableView.snp.makeConstraints { $0.edges.equalToSuperview() }
    }

    private func setupDataSource() {
        dataSource = .init(tableView: tableView) { tableView, indexPath, recordID in
            let cell = tableView.dequeueReusableCell(
                withIdentifier: PassportRecordCell.reuseIdentifier,
                for: indexPath
            ) as! PassportRecordCell
            if let record = PassportStore.shared.record(for: recordID) {
                cell.update(with: record)
            }
            return cell
        }
        dataSource.canReorderItem = { [weak self] _ in
            self?.isShowingAllRecords == true
        }
        dataSource.onReorderedItems = { [weak self] orderedIDs in
            AppLogStore.shared.info(
                "moveRow reconciled orderedIDs=\(orderedIDs.count)",
                source: "PassportReorder"
            )
            PassportStore.shared.reorder(by: orderedIDs)
            // If the store rejected the order, put the table back in sync with it.
            if PassportStore.shared.records.map(\.id) != orderedIDs {
                self?.reloadSnapshot()
            }
        }
        dataSource.defaultRowAnimation = .fade
    }

    private func setupNavBar() {
        navigationItem.rightBarButtonItem = primaryBarButton
    }

    private func setupSearch() {
        let search = UISearchController(searchResultsController: nil).then {
            $0.delegate = self
            $0.searchBar.placeholder = String(localized: "Search by name or document number")
            $0.searchBar.autocapitalizationType = .none
            $0.searchBar.autocorrectionType = .no
            $0.searchBar.delegate = self
            $0.obscuresBackgroundDuringPresentation = false
            $0.hidesNavigationBarDuringPresentation = false
        }
        navigationItem.searchController = search
        navigationItem.preferredSearchBarPlacement = .stacked
        navigationItem.hidesSearchBarWhenScrolling = false
    }

    // MARK: - Editing state (two-finger pan enters editing)

    override func setEditing(_ editing: Bool, animated: Bool) {
        super.setEditing(editing, animated: animated)
        tableView.setEditing(editing, animated: animated)
        // The editing controls narrow the self-sizing rows.
        tableView.remeasureRows(animated: animated)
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

    private func selectedRecords() -> [PassportRecord] {
        guard let indexPaths = tableView.indexPathsForSelectedRows else { return [] }
        return indexPaths.compactMap { indexPath in
            guard let id = dataSource.itemIdentifier(for: indexPath) else { return nil }
            return PassportStore.shared.record(for: id)
        }
    }

    @objc private func deleteSelected() {
        let records = selectedRecords()
        guard !records.isEmpty else { return }

        let alert = Self.makeDeleteConfirmation(count: records.count) { [weak self] in
            for record in records {
                PassportStore.shared.remove(id: record.id)
            }
            self?.reloadSnapshot()
            self?.setEditing(false, animated: true)
        }
        alert.popoverPresentationController?.barButtonItem = deleteBarButton
        present(alert, animated: true)
    }

    /// Asks before deleting passport records: they hold personal data that
    /// cannot be recovered without reading the chip again.
    ///
    /// An action sheet by default; use `.alert` when there is nothing to anchor
    /// the sheet to, so it never floats over the middle of a wide window.
    static func makeDeleteConfirmation(
        count: Int,
        preferredStyle: UIAlertController.Style = .actionSheet,
        onDelete: @escaping () -> Void,
        onCancel: @escaping () -> Void = {}
    ) -> UIAlertController {
        let alert = UIAlertController(
            title: String(localized: "Delete \(count) Records?"),
            message: String(localized: "This action cannot be undone."),
            preferredStyle: preferredStyle
        )
        alert.addAction(UIAlertAction(title: String(localized: "Delete"), style: .destructive) { _ in
            onDelete()
        })
        alert.addAction(UIAlertAction(title: String(localized: "Cancel"), style: .cancel) { _ in
            onCancel()
        })
        return alert
    }

    /// Confirms, then deletes the record with `id` (swipe and context menu).
    fileprivate func confirmDelete(
        _ id: UUID,
        sourceView: UIView?,
        completion: @escaping (Bool) -> Void = { _ in }
    ) {
        // Without a row to point at, ask with an alert instead of a sheet anchored
        // to the middle of the view (the fold of a wide window).
        let alert = Self.makeDeleteConfirmation(
            count: 1,
            preferredStyle: sourceView == nil ? .alert : .actionSheet,
            onDelete: { [weak self] in
                PassportStore.shared.remove(id: id)
                self?.reloadSnapshot()
                completion(true)
            },
            onCancel: {
                completion(false)
            }
        )
        if let sourceView, let popover = alert.popoverPresentationController {
            popover.sourceView = sourceView
            popover.sourceRect = sourceView.bounds
        }
        presentQueued(alert)
    }

    @objc private func exportSelected() {
        let records = selectedRecords()
        guard !records.isEmpty else { return }

        do {
            let fileURLs = try records.map { try PassportDocument.exportToFile($0) }
            presentExportSheet(for: fileURLs, barButtonItem: exportSelectedBarButton)
        } catch {
            presentErrorAlert(for: error)
        }
    }

    // MARK: - Data Source

    func reloadSnapshot(animatingDifferences: Bool = true) {
        guard isViewLoaded else {
            AppLogStore.shared.debug(
                "reloadSnapshot deferred animated=\(animatingDifferences) viewLoaded=\(isViewLoaded)",
                source: "PassportReorder"
            )
            return
        }
        let query = currentSearchText
        let filtered = PassportStore.shared.records.filter { record in
            query.isEmpty
                || record.displayName.localizedCaseInsensitiveContains(query)
                || (record.passport.mrz?.documentNumber ?? "").localizedCaseInsensitiveContains(query)
        }
        AppLogStore.shared.debug(
            "reloadSnapshot searching=\(!query.isEmpty) total=\(PassportStore.shared.records.count) filtered=\(filtered.count) window=\(view.window != nil)",
            source: "PassportReorder"
        )
        var snapshot = NSDiffableDataSourceSnapshot<Section, UUID>()
        snapshot.appendSections([.main])
        snapshot.appendItems(filtered.map(\.id))
        // Records keep their ID when overwritten by an import, so refresh the cells too.
        snapshot.reconfigureItems(filtered.map(\.id))
        appliedSearchText = query
        dataSource.apply(snapshot, animatingDifferences: animatingDifferences)
        emptyState.isHidden = !PassportStore.shared.records.isEmpty
        // Every change to the store reloads the list, deletes included.
        closeRecordDetail { PassportStore.shared.record(for: $0) != nil }
    }

    // MARK: - Navigation

    private func pushMRZInput() {
        let inputVC = PassportMRZInputViewController()
        inputVC.onPassportRead = { [weak self] record in
            let stored = PassportStore.shared.addRead(record)
            self?.reloadSnapshot()
            return stored
        }
        inputVC.onFinish = { [weak inputVC] stored in
            // Only replace the MRZ screen when it is still on top; the user may have
            // navigated elsewhere while the chip was being read. It is on the list's
            // stack, or alone in the detail column of a split view.
            guard let inputVC,
                  let navigationController = inputVC.navigationController,
                  navigationController.topViewController === inputVC
            else { return }
            var stack = navigationController.viewControllers
            stack.removeLast()
            stack.append(PassportDetailViewController(record: stored))
            navigationController.setViewControllers(stack, animated: true)
        }
        showRecordDetail(inputVC)
    }

    // MARK: - Import

    private func presentImportPicker() {
        let picker = UIDocumentPickerViewController(forOpeningContentTypes: [.cenfcPassport, .propertyList])
        picker.delegate = self
        picker.allowsMultipleSelection = true
        present(picker, animated: true)
    }

    // MARK: - Export

    private func exportRecord(_ record: PassportRecord, sourceView: UIView?) {
        do {
            let fileURL = try PassportDocument.exportToFile(record)
            presentExportSheet(for: [fileURL], sourceView: sourceView)
        } catch {
            presentErrorAlert(for: error)
        }
    }
}

// MARK: - UITableViewDelegate

extension PassportViewController: UITableViewDelegate {
    func scrollViewDidScroll(_ scrollView: UIScrollView) {
        emptyState.update(in: scrollView)
    }

    func tableView(_ tableView: UITableView, didSelectRowAt indexPath: IndexPath) {
        if tableView.isEditing {
            updateEditingNavBar()
            return
        }
        tableView.deselectRow(at: indexPath, animated: true)
        guard let recordID = dataSource.itemIdentifier(for: indexPath),
              let record = PassportStore.shared.record(for: recordID)
        else { return }
        showRecordDetail(PassportDetailViewController(record: record))
    }

    func tableView(_ tableView: UITableView, didDeselectRowAt _: IndexPath) {
        if tableView.isEditing {
            updateEditingNavBar()
        }
    }

    func tableView(
        _: UITableView,
        trailingSwipeActionsConfigurationForRowAt indexPath: IndexPath
    ) -> UISwipeActionsConfiguration? {
        guard !tableView.isEditing else { return nil }
        guard let recordID = dataSource.itemIdentifier(for: indexPath) else { return nil }
        let delete = UIContextualAction(style: .destructive, title: String(localized: "Delete")) { [weak self] _, sourceView, completion in
            guard let self else { return completion(false) }
            confirmDelete(recordID, sourceView: sourceView, completion: completion)
        }
        delete.image = UIImage(systemName: "trash")
        return UISwipeActionsConfiguration(actions: [delete])
    }

    func tableView(
        _: UITableView,
        contextMenuConfigurationForRowAt indexPath: IndexPath,
        point _: CGPoint
    ) -> UIContextMenuConfiguration? {
        guard !tableView.isEditing else { return nil }
        guard let recordID = dataSource.itemIdentifier(for: indexPath),
              let record = PassportStore.shared.record(for: recordID)
        else { return nil }
        return UIContextMenuConfiguration(identifier: nil, previewProvider: nil) { [weak self] _ in
            UIMenu(children: [
                UIAction(
                    title: String(localized: "Copy Document Number"),
                    image: UIImage(systemName: "doc.on.doc")
                ) { _ in
                    SensitivePasteboard.copy(record.passport.mrz?.documentNumber ?? "")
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
                ) { [weak self] _ in
                    self?.confirmDelete(recordID, sourceView: self?.tableView.cellForRow(at: indexPath))
                },
            ])
        }
    }

    // Two-finger pan gesture automatically enters editing mode on UITableView
    // when allowsMultipleSelectionDuringEditing = true (iOS 13+).

    func tableView(_: UITableView, shouldBeginMultipleSelectionInteractionAt _: IndexPath) -> Bool {
        true
    }

    func tableView(_: UITableView, didBeginMultipleSelectionInteractionAt _: IndexPath) {
        setEditing(true, animated: true)
    }

    func tableViewDidEndMultipleSelectionInteraction(_: UITableView) {
        // Keep editing mode active until user explicitly exits
    }
}

// MARK: - UITableViewDragDelegate

extension PassportViewController: UITableViewDragDelegate {
    func tableView(
        _: UITableView,
        itemsForBeginning _: UIDragSession,
        at indexPath: IndexPath
    ) -> [UIDragItem] {
        guard view.window != nil, tableView.window != nil else {
            AppLogStore.shared.warning("drag begin blocked because table/view is not in a window", source: "PassportReorder")
            return []
        }
        guard isShowingAllRecords else {
            AppLogStore.shared.warning(
                "drag begin blocked by active search",
                source: "PassportReorder"
            )
            return []
        }
        guard let recordID = dataSource.itemIdentifier(for: indexPath) else { return [] }
        AppLogStore.shared.debug(
            "drag begin row=\(indexPath.row) id=\(recordID.uuidString)",
            source: "PassportReorder"
        )
        let provider = NSItemProvider(object: recordID.uuidString as NSString)
        let item = UIDragItem(itemProvider: provider)
        item.localObject = recordID
        return [item]
    }
}

// MARK: - UITableViewDropDelegate

extension PassportViewController: UITableViewDropDelegate {
    func tableView(
        _: UITableView,
        canHandle session: UIDropSession
    ) -> Bool {
        session.localDragSession != nil
    }

    func tableView(
        _: UITableView,
        dropSessionDidUpdate session: UIDropSession,
        withDestinationIndexPath _: IndexPath?
    ) -> UITableViewDropProposal {
        guard view.window != nil, tableView.window != nil else {
            AppLogStore.shared.warning("drop update cancelled because table/view is not in a window", source: "PassportReorder")
            return UITableViewDropProposal(operation: .cancel)
        }
        guard session.localDragSession != nil else {
            return UITableViewDropProposal(operation: .cancel)
        }
        guard isShowingAllRecords else {
            AppLogStore.shared.warning(
                "drop update forbidden due to active search",
                source: "PassportReorder"
            )
            return UITableViewDropProposal(operation: .forbidden)
        }
        AppLogStore.shared.debug("drop update local move", source: "PassportReorder")
        return UITableViewDropProposal(operation: .move, intent: .insertAtDestinationIndexPath)
    }

    func tableView(
        _: UITableView,
        performDropWith _: UITableViewDropCoordinator
    ) {
        AppLogStore.shared.debug("performDrop local noop; datasource handles reorder", source: "PassportReorder")
    }
}

private extension UITableView {
    /// Asks the visible self-sizing rows for their heights again, for a change
    /// that alters their width without changing their content (edit mode adds
    /// the selection and reorder controls, so descriptions wrap differently).
    func remeasureRows(animated: Bool) {
        guard window != nil else { return }
        if animated {
            performBatchUpdates(nil)
        } else {
            UIView.performWithoutAnimation { performBatchUpdates(nil) }
        }
    }
}
