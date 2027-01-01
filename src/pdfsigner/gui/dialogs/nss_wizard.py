"""First-run NSS database setup wizard for PDFSigner.

Runs ``NSSSetup.create_database()`` in a background thread and shows
welcome, progress, success and error pages without freezing the UI.
"""

from __future__ import annotations

from pathlib import Path

from loguru import logger
from PySide6.QtCore import QObject, Qt, QThread, Signal, Slot
from PySide6.QtGui import QCloseEvent
from PySide6.QtWidgets import (
    QDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QProgressBar,
    QPushButton,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)

from pdfsigner.core.platform import resolve_nss_db_path
from pdfsigner.core.setup import NSSChecker, NSSSetup, SetupResult
from pdfsigner.gui import icons
from pdfsigner.gui.components import IconLabel
from pdfsigner.gui.widgets.ui_kit import brand_pixmap
from pdfsigner.i18n import _


class _NSSSetupWorker(QObject):
    """Worker object executing NSS database creation off the GUI thread."""

    finished = Signal(object)  # SetupResult

    def __init__(self, setup: NSSSetup) -> None:
        super().__init__()
        self._setup = setup

    @Slot()
    def run(self) -> None:
        try:
            result = self._setup.create_database()
        except Exception as exc:  # noqa: BLE001 - worker boundary
            logger.error(f"NSS setup raised an exception: {exc}")
            result = SetupResult(success=False, message=str(exc), error_type="unknown")
        self.finished.emit(result)


class NSSSetupWizard(QDialog):
    """Modal wizard that creates the NSS security database."""

    setup_completed = Signal()

    def __init__(self, parent: QWidget | None = None, nss_path: Path | None = None) -> None:
        super().__init__(parent)
        self.setWindowTitle(_("PDFSigner Setup"))
        self.setModal(True)
        self.resize(540, 500)

        resolved_nss_path = resolve_nss_db_path(nss_path)
        self.checker = NSSChecker(resolved_nss_path)
        self.setup = NSSSetup(resolved_nss_path)
        # Internal aliases kept for readability and compatibility.
        self._checker = self.checker
        self._setup = self.setup

        self._setup_running = False
        self._thread: QThread | None = None
        self._worker: _NSSSetupWorker | None = None
        self.checklist_icons: list[IconLabel] = []

        self._build_ui()
        logger.info("NSS Setup Wizard initialized")

    # ------------------------------------------------------------------
    # UI construction
    # ------------------------------------------------------------------
    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)

        self.stack = QStackedWidget(self)
        root.addWidget(self.stack)

        self._build_welcome_page()
        self._build_progress_page()
        self._build_success_page()
        self._build_error_page()

        self._switch_page(self.welcome_page)

    def _build_identity_row(self, page: QWidget, caption: str) -> QHBoxLayout:
        """Build the shared brand mark + step caption row for a wizard page."""
        row = QHBoxLayout()
        row.setContentsMargins(0, 0, 0, 0)
        row.setSpacing(10)

        brand = QLabel(page)
        brand.setObjectName("brandTile")
        brand.setFixedSize(40, 40)
        brand.setAlignment(Qt.AlignmentFlag.AlignCenter)
        pixmap = brand_pixmap(28)
        if not pixmap.isNull():
            brand.setPixmap(pixmap)
        brand.setAccessibleName(_("PDFSigner"))
        row.addWidget(brand)

        pill = QLabel(caption, page)
        pill.setObjectName("infoPill")
        row.addWidget(pill, 0, Qt.AlignmentFlag.AlignVCenter)
        row.addStretch(1)
        return row

    def _build_status_icon(
        self,
        page: QWidget,
        icon_name: str,
        tone: str,
    ) -> IconLabel:
        """Build a rounded status mark using a themed SVG icon."""
        icon_label = IconLabel(icon_name, tone, 26, page)
        icon_label.setObjectName("validationSummaryIcon")
        icon_label.setFixedSize(48, 48)
        return icon_label

    def _build_checklist_row(self, parent: QWidget, text: str) -> QWidget:
        """Build a checklist row with a success check icon and readable text."""
        row = QWidget(parent)
        row_layout = QHBoxLayout(row)
        row_layout.setContentsMargins(0, 0, 0, 0)
        row_layout.setSpacing(8)

        check = IconLabel("check", "success", 16, row)
        self.checklist_icons.append(check)
        row_layout.addWidget(check, 0, Qt.AlignmentFlag.AlignVCenter)

        label = QLabel(text, row)
        label.setObjectName("wizardBody")
        label.setWordWrap(True)
        row_layout.addWidget(label, 1)
        return row

    def _switch_page(self, page: QWidget) -> None:
        """Show ``page`` and make its primary button the dialog default."""
        self.stack.setCurrentWidget(page)
        defaults: dict[QWidget, QPushButton] = {
            self.welcome_page: self.setup_button,
            self.success_page: self.start_button,
            self.error_page: self.retry_button,
        }
        default_button = defaults.get(page)
        for button in (self.setup_button, self.start_button, self.retry_button):
            button.setDefault(button is default_button)

    def _build_welcome_page(self) -> None:
        page = QFrame(self)
        page.setObjectName("wizardWelcomePage")
        layout = QVBoxLayout(page)
        layout.setContentsMargins(28, 24, 28, 20)
        layout.setSpacing(12)

        layout.addLayout(self._build_identity_row(page, _("One-time setup")))

        title_row = QHBoxLayout()
        title_row.setContentsMargins(0, 0, 0, 0)
        title_row.setSpacing(10)
        self.welcome_icon = IconLabel("shield", "accent", 26, page)
        title_row.addWidget(self.welcome_icon, 0, Qt.AlignmentFlag.AlignVCenter)

        self.welcome_title = QLabel(_("Initial setup required"), page)
        self.welcome_title.setObjectName("dialogTitle")
        self.welcome_title.setAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        self.welcome_title.setWordWrap(True)
        title_row.addWidget(self.welcome_title, 1)
        layout.addLayout(title_row)

        description = QLabel(
            _(
                "PDFSigner needs to create a security database (NSS) to communicate "
                "with your PKCS#11 USB token.\n\n"
                "This is a one-time setup that takes a few seconds. "
                "Your token will be detected automatically when connected."
            ),
            page,
        )
        description.setObjectName("wizardBody")
        description.setAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignTop)
        description.setWordWrap(True)
        layout.addWidget(description)

        checklist = QFrame(page)
        checklist.setObjectName("insetCard")
        checklist_layout = QVBoxLayout(checklist)
        checklist_layout.setContentsMargins(14, 12, 14, 12)
        checklist_layout.setSpacing(8)
        for item in (
            _("No certificate required"),
            _("Token auto-detected"),
            _("Data stays local"),
        ):
            checklist_layout.addWidget(self._build_checklist_row(checklist, item))
        layout.addWidget(checklist)

        layout.addStretch(1)

        buttons = QHBoxLayout()
        buttons.setContentsMargins(0, 0, 0, 0)
        buttons.setSpacing(8)
        buttons.addStretch(1)
        self.cancel_button = QPushButton(_("Cancel"), page)
        self.cancel_button.setObjectName("ghostButton")
        self.cancel_button.setAutoDefault(False)
        self.cancel_button.setDefault(False)
        self.cancel_button.setAccessibleName(_("Cancel"))
        icons.apply_icon(self.cancel_button, "x", tone="ink", size=16)
        self.cancel_button.clicked.connect(self.reject)
        buttons.addWidget(self.cancel_button)

        self.setup_button = QPushButton(_("Set Up"), page)
        self.setup_button.setObjectName("primaryButton")
        self.setup_button.setAccessibleName(_("Set Up NSS Database"))
        icons.apply_icon(self.setup_button, "shield", tone="on_accent", size=18)
        self.setup_button.setDefault(True)
        self.setup_button.clicked.connect(self._start_setup)
        buttons.addWidget(self.setup_button)
        layout.addLayout(buttons)

        self.welcome_page = page
        self.stack.addWidget(page)

    def _build_progress_page(self) -> None:
        page = QFrame(self)
        page.setObjectName("wizardProgressPage")
        layout = QVBoxLayout(page)
        layout.setContentsMargins(28, 24, 28, 20)
        layout.setSpacing(12)

        layout.addLayout(self._build_identity_row(page, _("Setting up")))
        layout.addStretch(1)

        self.progress_title = QLabel(_("Creating security database…"), page)
        self.progress_title.setObjectName("dialogTitle")
        self.progress_title.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.progress_title.setWordWrap(True)
        layout.addWidget(self.progress_title)

        description = QLabel(_("Please wait while we configure NSS."), page)
        description.setObjectName("wizardBody")
        description.setAlignment(Qt.AlignmentFlag.AlignCenter)
        description.setWordWrap(True)
        layout.addWidget(description)

        self.progress_bar = QProgressBar(page)
        self.progress_bar.setRange(0, 0)
        self.progress_bar.setTextVisible(False)
        self.progress_bar.setFixedWidth(320)
        layout.addWidget(self.progress_bar, 0, Qt.AlignmentFlag.AlignHCenter)

        caption = QLabel(_("This usually takes a few seconds."), page)
        caption.setObjectName("progressCaption")
        caption.setAlignment(Qt.AlignmentFlag.AlignCenter)
        layout.addWidget(caption)

        layout.addStretch(2)

        self.progress_page = page
        self.stack.addWidget(page)

    def _build_success_page(self) -> None:
        page = QFrame(self)
        page.setObjectName("wizardSuccessPage")
        layout = QVBoxLayout(page)
        layout.setContentsMargins(28, 24, 28, 20)
        layout.setSpacing(12)

        layout.addLayout(self._build_identity_row(page, _("Complete")))
        layout.addStretch(1)

        self.success_icon = self._build_status_icon(page, "certificate", "success")
        layout.addWidget(self.success_icon, 0, Qt.AlignmentFlag.AlignHCenter)

        self.success_title = QLabel(_("Setup complete"), page)
        self.success_title.setObjectName("dialogTitle")
        self.success_title.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.success_title.setWordWrap(True)
        layout.addWidget(self.success_title)

        description = QLabel(
            _(
                "Security database created successfully!\n\n"
                "Connect your USB token and PDFSigner will detect it automatically."
            ),
            page,
        )
        description.setObjectName("wizardBody")
        description.setAlignment(Qt.AlignmentFlag.AlignCenter)
        description.setWordWrap(True)
        layout.addWidget(description)

        layout.addStretch(2)

        buttons = QHBoxLayout()
        buttons.setContentsMargins(0, 0, 0, 0)
        buttons.addStretch(1)
        self.start_button = QPushButton(_("Start PDFSigner"), page)
        self.start_button.setObjectName("primaryButton")
        self.start_button.setAccessibleName(_("Start PDFSigner"))
        icons.apply_icon(self.start_button, "arrow-right", tone="on_accent", size=18)
        self.start_button.setDefault(True)
        self.start_button.clicked.connect(self._on_start_clicked)
        buttons.addWidget(self.start_button)
        layout.addLayout(buttons)

        self.success_page = page
        self.stack.addWidget(page)

    def _build_error_page(self) -> None:
        page = QFrame(self)
        page.setObjectName("wizardErrorPage")
        layout = QVBoxLayout(page)
        layout.setContentsMargins(28, 24, 28, 20)
        layout.setSpacing(12)

        layout.addLayout(self._build_identity_row(page, _("Needs attention")))
        layout.addStretch(1)

        self.error_icon = self._build_status_icon(page, "alert-triangle", "error")
        layout.addWidget(self.error_icon, 0, Qt.AlignmentFlag.AlignHCenter)

        self.error_title = QLabel(_("Setup failed"), page)
        self.error_title.setObjectName("dialogTitle")
        self.error_title.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.error_title.setWordWrap(True)
        layout.addWidget(self.error_title)

        details_card = QFrame(page)
        details_card.setObjectName("insetCard")
        details_layout = QVBoxLayout(details_card)
        details_layout.setContentsMargins(14, 12, 14, 12)
        details_layout.setSpacing(6)

        self.error_label = QLabel(details_card)
        self.error_label.setObjectName("errorText")
        self.error_label.setAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignTop)
        self.error_label.setWordWrap(True)
        self.error_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        details_layout.addWidget(self.error_label)

        self.error_detail_label = QLabel(details_card)
        self.error_detail_label.setObjectName("muted")
        self.error_detail_label.setAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignTop)
        self.error_detail_label.setWordWrap(True)
        self.error_detail_label.setTextInteractionFlags(
            Qt.TextInteractionFlag.TextSelectableByMouse
        )
        details_layout.addWidget(self.error_detail_label)
        layout.addWidget(details_card)

        layout.addStretch(2)

        buttons = QHBoxLayout()
        buttons.setContentsMargins(0, 0, 0, 0)
        buttons.setSpacing(8)
        buttons.addStretch(1)
        self.quit_button = QPushButton(_("Quit"), page)
        self.quit_button.setObjectName("ghostButton")
        self.quit_button.setAutoDefault(False)
        self.quit_button.setDefault(False)
        self.quit_button.setAccessibleName(_("Quit"))
        icons.apply_icon(self.quit_button, "x", tone="ink", size=16)
        self.quit_button.clicked.connect(self.reject)
        buttons.addWidget(self.quit_button)

        self.retry_button = QPushButton(_("Retry"), page)
        self.retry_button.setObjectName("primaryButton")
        self.retry_button.setAccessibleName(_("Retry setup"))
        icons.apply_icon(self.retry_button, "refresh", tone="on_accent", size=18)
        self.retry_button.setDefault(True)
        self.retry_button.clicked.connect(self._start_setup)
        buttons.addWidget(self.retry_button)
        layout.addLayout(buttons)

        self.error_page = page
        self.stack.addWidget(page)

    # ------------------------------------------------------------------
    # Actions
    # ------------------------------------------------------------------
    @Slot()
    def _start_setup(self) -> None:
        """Start NSS database creation in a background thread."""
        if self._setup_running:
            return
        self._setup_running = True
        self.error_label.clear()
        self.error_detail_label.clear()
        self._switch_page(self.progress_page)
        logger.info("Starting NSS database creation")

        thread = QThread()
        worker = _NSSSetupWorker(self.setup)
        worker.moveToThread(thread)
        thread.started.connect(worker.run)
        worker.finished.connect(thread.quit)
        worker.finished.connect(worker.deleteLater)
        worker.finished.connect(self._on_setup_complete)
        self._thread = thread
        self._worker = worker
        thread.start()

    @Slot(object)
    def _on_setup_complete(self, result: SetupResult) -> None:
        """Handle the setup result on the GUI thread."""
        self._stop_worker_thread()
        self._setup_running = False

        if result.success:
            logger.info("NSS setup succeeded")
            self._switch_page(self.success_page)
        else:
            logger.error(f"NSS setup failed: {result.message}")
            self._show_error(result)

    def _show_error(self, result: SetupResult) -> None:
        """Populate and display the error page for ``result``."""
        self.error_label.setText(result.message)

        if result.error_type == "not_found":
            detail = _("NSS tools are not installed on your system.")
            instructions = self.checker.get_install_instructions()
            if instructions:
                detail = f"{detail}\n\n{instructions}"
        elif result.error_type == "permission":
            detail = _("Could not create the security database due to permissions.")
        elif result.error_type == "timeout":
            detail = _("The setup process timed out. Please try again.")
        else:
            detail = _("An unexpected error occurred during setup.")

        self.error_detail_label.setText(detail)
        self._switch_page(self.error_page)

    @Slot()
    def _on_start_clicked(self) -> None:
        logger.info("NSS setup complete, starting PDFSigner")
        self.setup_completed.emit()
        self.accept()

    def _stop_worker_thread(self) -> None:
        """Stop and release the setup worker thread if it is still alive."""
        thread = self._thread
        self._thread = None
        self._worker = None
        if thread is not None:
            if thread.isRunning():
                thread.quit()
                if not thread.wait(5000):
                    logger.warning("NSS setup thread did not stop in time")
            thread.deleteLater()

    # ------------------------------------------------------------------
    # Dialog lifecycle
    # ------------------------------------------------------------------
    def reject(self) -> None:
        """Close the wizard unless the background setup is running."""
        if self._setup_running:
            logger.debug("Ignoring close request while NSS setup is running")
            return
        self._stop_worker_thread()
        super().reject()

    def accept(self) -> None:
        """Accept the dialog unless the background setup is running."""
        if self._setup_running:
            return
        self._stop_worker_thread()
        super().accept()

    def closeEvent(self, event: QCloseEvent) -> None:  # noqa: N802 - Qt override
        """Ignore close requests while setup is in progress."""
        if self._setup_running:
            logger.debug("Ignoring close event while NSS setup is running")
            event.ignore()
            return
        self.reject()
        event.accept()
