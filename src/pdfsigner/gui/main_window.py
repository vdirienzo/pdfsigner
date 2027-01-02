"""Main window for the PySide6 PDFSigner desktop application."""

from __future__ import annotations

import functools
import inspect
from collections.abc import Callable, Mapping
from dataclasses import replace
from pathlib import Path
from typing import Any

from loguru import logger
from PySide6.QtCore import QSize, Qt, QThread, QTimer, QUrl
from PySide6.QtGui import (
    QAction,
    QCloseEvent,
    QDesktopServices,
    QDragEnterEvent,
    QDropEvent,
    QKeySequence,
    QResizeEvent,
)
from PySide6.QtWidgets import (
    QDialog,
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QMainWindow,
    QMenu,
    QMessageBox,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QToolButton,
    QVBoxLayout,
    QWidget,
)

from pdfsigner import __version__
from pdfsigner.config.settings import Settings, get_settings
from pdfsigner.core.certificate.pkcs12_certificate import pkcs12_file_fingerprint
from pdfsigner.core.reports.verification_receipt import build_verification_receipt
from pdfsigner.core.signer.appearance_defaults import appearance_from_settings
from pdfsigner.core.signer.signing_plan import SigningDefaults, SigningPlan
from pdfsigner.core.token.pin_cache import clear_global_cache, get_pin_cache
from pdfsigner.core.validator.pades_expectation import predict_pades_level
from pdfsigner.core.validator.pdf_validator import (
    LTVInfo,
    PAdESLevel,
    SignatureInfo,
    SignatureStatus,
    ValidationResult,
)
from pdfsigner.exceptions import CertificateLoadError
from pdfsigner.gui import icons
from pdfsigner.gui.dialogs.about_dialog import AboutDialog
from pdfsigner.gui.dialogs.conflict_dialog import ConflictChoice, ConflictDialog
from pdfsigner.gui.dialogs.help_dialog import HelpDialog
from pdfsigner.gui.dialogs.nss_wizard import NSSSetupWizard
from pdfsigner.gui.dialogs.password_dialog import PasswordDialog
from pdfsigner.gui.dialogs.pin_dialog import ask_pin
from pdfsigner.gui.dialogs.settings_dialog import SettingsDialog
from pdfsigner.gui.dialogs.shortcuts_dialog import ShortcutsDialog
from pdfsigner.gui.dialogs.signature_options_dialog import SignatureOptionsDialog
from pdfsigner.gui.dialogs.validation_dialog import (
    ValidationDialog,
    signature_status_label,
)
from pdfsigner.gui.models import (
    CertificateChoice,
    PdfInspection,
    PdfPasswordMap,
    ProgressInfo,
    SignFileResult,
    SignOutcome,
    SignRequest,
    normalize_pdf_path,
)
from pdfsigner.gui.recent_files import get_recent_files_store
from pdfsigner.gui.recent_pkcs12 import (
    RecentPkcs12Profile,
    get_recent_pkcs12_store,
    validate_pkcs12_profile,
)
from pdfsigner.gui.services import Pkcs12Session, find_output_conflicts
from pdfsigner.gui.signature_options import (
    SignatureOptionsResult,
    format_pades_expectation,
    pades_expectation_headline,
    plan_defaults_from_settings,
    plan_output_conflicts,
)
from pdfsigner.gui.widgets.cert_selector import CertificateSelectorWidget
from pdfsigner.gui.widgets.file_list import FileListWidget
from pdfsigner.gui.widgets.job_panel import JobPanel
from pdfsigner.gui.widgets.ui_kit import Toast, apply_shadow, brand_pixmap
from pdfsigner.gui.workers import (
    ListCertificatesWorker,
    PdfInspectWorker,
    SigningPlanWorker,
    SignWorker,
    ValidateWorker,
    start_worker,
)
from pdfsigner.i18n import _


class MainWindow(QMainWindow):
    """PDFSigner main window: document queue, certificate and inline job rail."""

    def __init__(self, initial_files: list[str] | None = None) -> None:
        super().__init__()
        self.settings = get_settings()
        self._threads: set[QThread] = set()

        self._sign_worker: SignWorker | None = None
        self._signing_active = False
        self._active_sign_files: list[Path] = []
        self._sign_pin: str | None = None
        self._session_pin: str | None = None

        self._cert_loading = False
        self._cert_load_pin_for_cache: str | None = None
        self._cert_load_silent = False
        self._cert_load_p12_path: Path | None = None
        self._p12_import_path: Path | None = None
        self._p12_import_previous: CertificateChoice | None = None
        self._p12_load_password: str | None = None
        self._last_selected_key: tuple[str, Path | None, bytes] | None = None
        self._p12_session = Pkcs12Session(
            password_cache_enabled=bool(
                getattr(self.settings, "p12_password_cache_enabled", False)
            ),
            password_cache_timeout_seconds=float(
                getattr(self.settings, "p12_password_cache_timeout_seconds", 300) or 300
            ),
        )
        self._p12_cache_timer = QTimer(self)
        self._p12_cache_timer.setSingleShot(True)
        self._p12_cache_timer.timeout.connect(self._on_p12_cache_timeout)
        self._pending_sign: tuple[SignatureOptionsResult, str | None] | None = None
        self._pending_p12_sign: tuple[SignatureOptionsResult, CertificateChoice, bool] | None = None
        self._sign_source = "token"

        self._pdf_passwords: dict[Path, str] = PdfPasswordMap()
        self._preflight_active = False
        self._preflight_worker: PdfInspectWorker | None = None
        self._preflight_results: dict[Path, PdfInspection] = {}
        self._preflight_queue: list[Path] = []
        self._preflight_attempted: set[Path] = set()
        self._preflight_owner_files: set[Path] = set()
        self._preflight_failed: dict[Path, str] = {}
        self._active_preflight_failed: dict[Path, str] = {}
        self._preflight_mode = "initial"
        self._pending_options: SignatureOptionsResult | None = None
        self._pdf_inspections: dict[Path, PdfInspection] = {}
        self._plan_loading = False
        self._plan_worker: SigningPlanWorker | None = None
        self._plan_defaults: SigningDefaults | None = None
        self._plan_owner_prompted: set[Path] = set()
        self._plan_generation = 0

        self._validation_active = False
        self._validation_user_initiated = False
        self._validation_cache: dict[Path, ValidationResult] = {}
        self._validation_total = 0
        self._validation_done = 0
        self._validation_results_map: dict[Path, ValidationResult] = {}
        self._validation_results_order: list[Path] = []
        self._validation_retry_pending: list[Path] = []
        self._validation_retry_current: Path | None = None
        self._validation_retry_result: ValidationResult | None = None
        self._validation_dialog: ValidationDialog | None = None
        self._validation_dialog_path: Path | None = None
        self._last_verified_output: Path | None = None
        self._last_receipt_verification: object | None = None
        self._last_receipt_warnings: list[str] = []
        self._last_receipt_password: str | None = None
        self._file_details_target: Path | None = None
        self._scan_queue: list[Path] = []
        self._scan_running = False

        self._nss_wizard: NSSSetupWizard | None = None
        self._last_dir = str(Path.home())

        self.setWindowTitle(_("PDFSigner"))
        self.setMinimumSize(840, 560)
        self.resize(1160, 760)
        self.setAcceptDrops(True)

        self._build_actions()
        self._build_ui()
        self._build_menus()
        self._connect_signals()
        self._update_action_states()
        self._refresh_recent_p12_profiles()
        self._update_dry_run_indicator()

        if self.settings.dry_run:
            self.statusBar().showMessage(
                _("Simulation mode (dry-run) — loading simulated certificates…")
            )
            QTimer.singleShot(0, self._load_dry_run_certificates)
        else:
            self.cert_selector.set_empty_state(
                _("No certificate loaded. Press Refresh (F5) to read your token.")
            )
            self.statusBar().showMessage(_("Ready"))

        if initial_files:
            self.add_files(initial_files)

        if self.file_list.get_file_count() > 0:
            self.sign_button.setFocus()
        else:
            self.add_button.setFocus()

    # ------------------------------------------------------------------ UI

    def _build_actions(self) -> None:
        self.open_action = QAction(_("Open PDFs…"), self)
        self.open_action.setShortcut(QKeySequence("Ctrl+O"))
        self.open_action.setStatusTip(_("Add PDF files to the list"))
        self.open_action.triggered.connect(self.show_file_chooser)
        icons.apply_icon(self.open_action, "folder-open", tone="ink", size=18)

        self.refresh_action = QAction(_("Refresh Certificates"), self)
        self.refresh_action.setShortcut(QKeySequence("F5"))
        self.refresh_action.setStatusTip(_("Read certificates from the token in the background"))
        self.refresh_action.triggered.connect(self.refresh_certificates)
        icons.apply_icon(self.refresh_action, "refresh", tone="ink", size=18)

        self.settings_action = QAction(_("Preferences…"), self)
        self.settings_action.setShortcut(QKeySequence("Ctrl+,"))
        self.settings_action.triggered.connect(self.show_settings)
        icons.apply_icon(self.settings_action, "settings", tone="ink", size=18)

        self.clear_action = QAction(_("Clear File List"), self)
        self.clear_action.setShortcut(QKeySequence("Ctrl+L"))
        self.clear_action.triggered.connect(self.clear_files)
        icons.apply_icon(self.clear_action, "trash", tone="ink", size=18)

        self.sign_action = QAction(_("Sign PDFs…"), self)
        self.sign_action.setShortcut(QKeySequence("Ctrl+S"))
        self.sign_action.triggered.connect(self.sign_files)
        icons.apply_icon(self.sign_action, "pen", tone="ink", size=18)

        self.validate_action = QAction(_("Validate Signatures"), self)
        self.validate_action.setShortcut(QKeySequence("Ctrl+Shift+V"))
        self.validate_action.triggered.connect(self.validate_files)
        icons.apply_icon(self.validate_action, "shield-check", tone="ink", size=18)

        self.save_receipt_action = QAction(_("Save verification receipt…"), self)
        self.save_receipt_action.setStatusTip(
            _("Save a separate verification receipt PDF for the last verified signed file")
        )
        self.save_receipt_action.triggered.connect(self.save_verification_receipt)
        icons.apply_icon(self.save_receipt_action, "download", tone="ink", size=18)
        self.save_receipt_action.setEnabled(False)

        self.help_action = QAction(_("Help"), self)
        self.help_action.setShortcut(QKeySequence("F1"))
        self.help_action.triggered.connect(self.show_help)
        icons.apply_icon(self.help_action, "help", tone="ink", size=18)

        self.shortcuts_action = QAction(_("Keyboard Shortcuts"), self)
        self.shortcuts_action.setShortcut(QKeySequence("Ctrl+?"))
        self.shortcuts_action.triggered.connect(self.show_shortcuts)
        icons.apply_icon(self.shortcuts_action, "info", tone="ink", size=18)

        self.about_action = QAction(_("About PDFSigner"), self)
        self.about_action.triggered.connect(self.show_about)
        icons.apply_icon(self.about_action, "info", tone="ink", size=18)

        self.nss_setup_action = QAction(_("Set Up NSS Database…"), self)
        self.nss_setup_action.triggered.connect(lambda: self.show_nss_wizard(auto=False))
        icons.apply_icon(self.nss_setup_action, "shield", tone="ink", size=18)

        self.quit_action = QAction(_("Quit"), self)
        self.quit_action.setShortcut(QKeySequence("Ctrl+Q"))
        self.quit_action.triggered.connect(self.close)

        # Ensure shortcuts work even when the menu bar is hidden.
        for action in (
            self.open_action,
            self.refresh_action,
            self.settings_action,
            self.clear_action,
            self.sign_action,
            self.validate_action,
            self.save_receipt_action,
            self.help_action,
            self.shortcuts_action,
            self.quit_action,
        ):
            self.addAction(action)

    def _make_header_button(
        self,
        parent: QWidget,
        icon_name: str,
        accessible_name: str,
        description: str,
        tooltip: str,
        trigger: Callable[..., Any],
    ) -> QToolButton:
        button = QToolButton(parent)
        button.setObjectName("iconButton")
        button.setToolButtonStyle(Qt.ToolButtonStyle.ToolButtonIconOnly)
        button.setFixedSize(34, 34)
        icons.apply_icon(button, icon_name, tone="muted", size=18)
        button.setIconSize(QSize(18, 18))
        button.setAccessibleName(accessible_name)
        button.setAccessibleDescription(description)
        button.setToolTip(tooltip)
        button.clicked.connect(trigger)
        return button

    def _build_ui(self) -> None:
        central = QWidget(self)
        central.setObjectName("centralRoot")
        root = QVBoxLayout(central)
        root.setContentsMargins(18, 14, 18, 12)
        root.setSpacing(12)

        # Header row: brand mark, wordmark + subtitle, dry-run badge, quick actions.
        header = QFrame(central)
        header.setObjectName("pageHeader")
        header_layout = QHBoxLayout(header)
        header_layout.setContentsMargins(0, 0, 0, 0)
        header_layout.setSpacing(12)

        self.brand_tile = QLabel(header)
        self.brand_tile.setObjectName("brandTile")
        self.brand_tile.setFixedSize(42, 42)
        self.brand_tile.setAlignment(Qt.AlignmentFlag.AlignCenter)
        pixmap = brand_pixmap(32)
        if not pixmap.isNull():
            self.brand_tile.setPixmap(pixmap)
        self.brand_tile.setAccessibleName(_("PDFSigner"))
        header_layout.addWidget(self.brand_tile, 0, Qt.AlignmentFlag.AlignVCenter)

        title_box = QVBoxLayout()
        title_box.setSpacing(0)
        title_row = QHBoxLayout()
        title_row.setContentsMargins(0, 0, 0, 0)
        title_row.setSpacing(8)
        self.title_label = QLabel(_("PDFSigner"), header)
        self.title_label.setObjectName("wordmark")
        title_row.addWidget(self.title_label)
        self.version_label = QLabel(f"v{__version__}", header)
        self.version_label.setObjectName("versionBadge")
        self.version_label.setAccessibleName(f"PDFSigner {__version__}")
        self.version_label.setToolTip(_("Version {version}").format(version=__version__))
        title_row.addWidget(self.version_label, 0, Qt.AlignmentFlag.AlignVCenter)
        title_row.addStretch(1)
        title_box.addLayout(title_row)
        self.subtitle_label = QLabel(
            _("Sign PDF documents with your cryptographic USB token"), header
        )
        self.subtitle_label.setObjectName("muted")
        title_box.addWidget(self.subtitle_label)
        header_layout.addLayout(title_box)
        header_layout.addStretch(1)

        self.dry_run_badge = QLabel(_("Simulation mode (dry-run)"), header)
        self.dry_run_badge.setObjectName("dryRunBadge")
        self.dry_run_badge.setToolTip(
            _("PDFSIGNER_DRY_RUN=true: no token is used and signatures are simulated")
        )
        header_layout.addWidget(self.dry_run_badge, 0, Qt.AlignmentFlag.AlignVCenter)

        self.refresh_header_button = self._make_header_button(
            header,
            "refresh",
            _("Refresh certificates"),
            _("Read certificates from the connected token (F5)"),
            _("Refresh certificates (F5)"),
            self.refresh_action.trigger,
        )
        self.settings_header_button = self._make_header_button(
            header,
            "settings",
            _("Preferences"),
            _("Open application preferences (Ctrl+,)"),
            _("Preferences (Ctrl+,)"),
            self.settings_action.trigger,
        )
        self.help_header_button = self._make_header_button(
            header,
            "help",
            _("Help"),
            _("Open the PDFSigner help (F1)"),
            _("Help (F1)"),
            self.help_action.trigger,
        )
        for button in (
            self.refresh_header_button,
            self.settings_header_button,
            self.help_header_button,
        ):
            header_layout.addWidget(button, 0, Qt.AlignmentFlag.AlignVCenter)
        root.addWidget(header)

        body = QHBoxLayout()
        body.setSpacing(14)

        # Left pane: documents queue.
        self.file_panel = QFrame(central)
        self.file_panel.setObjectName("filePanel")
        self.file_panel.setSizePolicy(
            QSizePolicy.Policy.Expanding,
            QSizePolicy.Policy.Expanding,
        )
        self.file_panel.setAccessibleName(_("Documents"))
        self.file_panel.setAccessibleDescription(
            _("Drop or add PDF files to sign and validate them.")
        )
        file_panel_layout = QVBoxLayout(self.file_panel)
        file_panel_layout.setContentsMargins(0, 0, 0, 0)
        file_panel_layout.setSpacing(0)

        panel_header = QFrame(self.file_panel)
        panel_header.setObjectName("panelHeader")
        panel_header_layout = QHBoxLayout(panel_header)
        panel_header_layout.setContentsMargins(16, 11, 16, 11)
        panel_header_layout.setSpacing(8)
        documents_label = QLabel(_("Documents"), panel_header)
        documents_label.setObjectName("sectionTitle")
        panel_header_layout.addWidget(documents_label)
        self.info_label = QLabel(_("Drag PDF files here"), panel_header)
        self.info_label.setObjectName("caption")
        panel_header_layout.addWidget(self.info_label)
        panel_header_layout.addStretch(1)

        self.add_button = QPushButton(_("Add PDFs…"), panel_header)
        icons.apply_icon(self.add_button, "add", tone="ink", size=16)
        self.add_button.setToolTip(_("Add PDF files to the list (Ctrl+O)"))
        self.add_button.setAccessibleName(_("Add PDF files"))
        self.add_button.setAccessibleDescription(_("Open a chooser to add PDF files"))
        self.add_button.clicked.connect(self.show_file_chooser)
        panel_header_layout.addWidget(self.add_button)

        self.clear_button = QPushButton(_("Clear"), panel_header)
        self.clear_button.setObjectName("ghostButton")
        icons.apply_icon(self.clear_button, "trash", tone="muted", size=16)
        self.clear_button.setToolTip(_("Remove all files from the list (Ctrl+L)"))
        self.clear_button.setAccessibleName(_("Clear file list"))
        self.clear_button.setAccessibleDescription(_("Remove every PDF from the list"))
        self.clear_button.clicked.connect(self.clear_files)
        panel_header_layout.addWidget(self.clear_button)
        file_panel_layout.addWidget(panel_header)

        file_body = QWidget(self.file_panel)
        file_body_layout = QVBoxLayout(file_body)
        file_body_layout.setContentsMargins(16, 10, 16, 16)
        file_body_layout.setSpacing(8)
        self.file_list = FileListWidget(file_body)
        self.file_list.setSizePolicy(
            QSizePolicy.Policy.Expanding,
            QSizePolicy.Policy.Expanding,
        )
        file_body_layout.addWidget(self.file_list, 1)
        file_panel_layout.addWidget(file_body, 1)
        apply_shadow(self.file_panel)
        body.addWidget(self.file_panel, 1)

        # Right rail: certificate, inline job panel, status and primary actions.
        self.rail_panel = QFrame(central)
        self.rail_panel.setObjectName("railPanel")
        self.rail_panel.setFixedWidth(320)
        self.rail_panel.setSizePolicy(
            QSizePolicy.Policy.Fixed,
            QSizePolicy.Policy.Expanding,
        )
        self.rail_panel.setAccessibleName(_("Signing rail"))
        self.rail_panel.setAccessibleDescription(
            _("Certificate selection, job progress and primary signing actions.")
        )
        rail_outer = QVBoxLayout(self.rail_panel)
        rail_outer.setContentsMargins(0, 0, 0, 0)
        rail_outer.setSpacing(0)

        rail_scroll = QScrollArea(self.rail_panel)
        rail_scroll.setObjectName("railScroll")
        rail_scroll.setWidgetResizable(True)
        rail_scroll.setFrameShape(QFrame.Shape.NoFrame)
        rail_scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        rail_content = QWidget()
        rail_content.setObjectName("railContent")
        rail_layout = QVBoxLayout(rail_content)
        rail_layout.setContentsMargins(14, 14, 14, 10)
        rail_layout.setSpacing(10)

        rail_header_layout = QVBoxLayout()
        rail_header_layout.setContentsMargins(0, 0, 0, 0)
        rail_header_layout.setSpacing(2)
        signing_title = QLabel(_("Signing"), rail_content)
        signing_title.setObjectName("sectionTitle")
        rail_header_layout.addWidget(signing_title)
        signing_caption = QLabel(_("Token certificate & batch action"), rail_content)
        signing_caption.setObjectName("muted")
        rail_header_layout.addWidget(signing_caption)
        rail_layout.addLayout(rail_header_layout)

        self.cert_selector = CertificateSelectorWidget(rail_content)
        rail_layout.addWidget(self.cert_selector)

        self.job_panel = JobPanel(rail_content)
        rail_layout.addWidget(self.job_panel)
        self.progress_bar = self.job_panel.progress_bar

        rail_layout.addStretch(1)

        rail_scroll.setWidget(rail_content)
        rail_outer.addWidget(rail_scroll, 1)

        rail_separator = QFrame(self.rail_panel)
        rail_separator.setObjectName("separator")
        rail_separator.setFrameShape(QFrame.Shape.NoFrame)
        rail_outer.addWidget(rail_separator)

        rail_footer = QWidget(self.rail_panel)
        rail_footer.setObjectName("railFooter")
        footer_layout = QVBoxLayout(rail_footer)
        footer_layout.setContentsMargins(14, 8, 14, 14)
        footer_layout.setSpacing(8)

        self.status_label = QLabel(_("Ready"), rail_footer)
        self.status_label.setObjectName("caption")
        self.status_label.setWordWrap(True)
        self.status_label.setAccessibleName(_("Current status"))
        self.status_label.setAccessibleDescription(
            _("Current status of the signing or validation operation")
        )
        footer_layout.addWidget(self.status_label)

        self.validate_button = QPushButton(_("Validate Signatures"), rail_footer)
        icons.apply_icon(self.validate_button, "shield-check", tone="ink", size=18)
        self.validate_button.setToolTip(_("Validate existing signatures (Ctrl+Shift+V)"))
        self.validate_button.setAccessibleName(_("Validate signatures"))
        self.validate_button.setAccessibleDescription(
            _("Validate the signatures of all listed PDF files")
        )
        self.validate_button.setMinimumHeight(38)
        self.validate_button.setSizePolicy(
            QSizePolicy.Policy.Expanding,
            QSizePolicy.Policy.Fixed,
        )
        self.validate_button.clicked.connect(self.validate_files)
        footer_layout.addWidget(self.validate_button)

        self.sign_button = QPushButton(_("Sign PDFs"), rail_footer)
        self.sign_button.setObjectName("primaryButton")
        icons.apply_icon(self.sign_button, "pen", tone="on_accent", size=18)
        self.sign_button.setToolTip(_("Choose options and sign all listed PDFs (Ctrl+S)"))
        self.sign_button.setAccessibleName(_("Sign PDF files"))
        self.sign_button.setAccessibleDescription(
            _("Choose signature options and sign all listed PDF files")
        )
        self.sign_button.setProperty("role", "sign")
        self.sign_button.setDefault(True)
        self.sign_button.setMinimumHeight(44)
        self.sign_button.setSizePolicy(
            QSizePolicy.Policy.Expanding,
            QSizePolicy.Policy.Fixed,
        )
        self.sign_button.clicked.connect(self.sign_files)
        footer_layout.addWidget(self.sign_button)

        rail_outer.addWidget(rail_footer, 0)
        apply_shadow(self.rail_panel)
        body.addWidget(self.rail_panel, 0)

        root.addLayout(body, 1)
        self.setCentralWidget(central)

        self.toast = Toast(central)
        self.toast.setAccessibleName(_("Notification"))
        self.toast.setAccessibleDescription(_("Transient confirmation and error messages"))

        # Status bar carries transient messages plus a quiet local-processing note.
        self.statusBar().setSizeGripEnabled(True)
        status_trust = QLabel(_("Processed locally"), self)
        status_trust.setObjectName("trustNote")
        status_trust.setToolTip(_("PDF files are processed on this computer and never uploaded."))
        self.statusBar().addPermanentWidget(status_trust)

    def _build_menus(self) -> None:
        menu_bar = self.menuBar()

        file_menu = menu_bar.addMenu(_("&File"))
        file_menu.addAction(self.open_action)
        self.recent_menu = QMenu(_("Recent files"), self)
        self.recent_menu.aboutToShow.connect(self._refresh_recent_menu)
        file_menu.addMenu(self.recent_menu)
        file_menu.addSeparator()
        file_menu.addAction(self.nss_setup_action)
        file_menu.addAction(self.settings_action)
        file_menu.addSeparator()
        file_menu.addAction(self.quit_action)

        edit_menu = menu_bar.addMenu(_("&Edit"))
        edit_menu.addAction(self.clear_action)

        sign_menu = menu_bar.addMenu(_("&Signatures"))
        sign_menu.addAction(self.sign_action)
        sign_menu.addAction(self.validate_action)
        sign_menu.addAction(self.save_receipt_action)
        sign_menu.addSeparator()
        sign_menu.addAction(self.refresh_action)

        help_menu = menu_bar.addMenu(_("&Help"))
        help_menu.addAction(self.help_action)
        help_menu.addAction(self.shortcuts_action)
        help_menu.addSeparator()
        help_menu.addAction(self.about_action)

    def _connect_signals(self) -> None:
        self.file_list.files_changed.connect(self._on_files_changed)
        self.file_list.files_dropped.connect(self.add_files)
        self.file_list.info_requested.connect(self._on_file_info_requested)
        self.cert_selector.refresh_requested.connect(self.refresh_certificates)
        self.cert_selector.import_requested.connect(self._import_p12_certificate)
        self.cert_selector.recent_requested.connect(self._on_recent_p12_requested)
        self.cert_selector.recent_remove_requested.connect(self._on_recent_p12_remove_requested)
        self.cert_selector.selection_changed.connect(self._on_certificate_selection_changed)
        self.job_panel.cancel_requested.connect(self._on_cancel_signing)
        self.job_panel.open_folder_requested.connect(self._open_folder)
        self.job_panel.save_receipt_requested.connect(self.save_verification_receipt)
        self.job_panel.dismissed.connect(self._on_job_dismissed)

    def show_toast(self, message: str, tone: str = "info") -> None:
        """Show a transient in-app confirmation without stealing focus."""
        self.toast.setAccessibleDescription(message)
        self.toast.show_message(message, tone=tone)

    def resizeEvent(self, event: QResizeEvent) -> None:  # noqa: N802 - Qt override
        super().resizeEvent(event)
        toast = getattr(self, "toast", None)
        if toast is not None:
            toast.reposition()

    # ---------------------------------------------------------- file list

    def add_files(self, paths: list[str] | list[Path]) -> None:
        """Add existing PDF files and top-level PDFs from directories."""
        if self._signing_active:
            self.statusBar().showMessage(_("Cannot add files while signing is in progress"), 3000)
            return
        added: list[Path] = []
        for raw in paths:
            path = Path(raw).expanduser()
            if path.is_dir():
                try:
                    candidates = sorted(path.iterdir())
                except OSError:
                    continue
                for child in candidates:
                    if child.is_file() and child.suffix.lower() == ".pdf":
                        if self.file_list.add_file(child):
                            added.append(child)
            elif path.is_file() and path.suffix.lower() == ".pdf":
                if self.file_list.add_file(path):
                    added.append(path)

        if added:
            for path in added:
                try:
                    get_recent_files_store().add_file(path)
                except Exception as exc:  # pragma: no cover - non critical
                    logger.debug(f"Could not update recent files: {exc}")
            self._enqueue_signature_scan(added)
            message = _("{} file(s) added").format(len(added))
            self.statusBar().showMessage(message, 3000)
            self.show_toast(message, tone="success")
        elif paths:
            self.statusBar().showMessage(_("No new PDF files were added"), 3000)

    def clear_files(self) -> None:
        if self._signing_active:
            return
        if self._pending_sign is not None or self._session_pin is not None:
            self._clear_pending_sign()
        self._clear_pdf_password_state()
        self._preflight_active = False
        self._preflight_worker = None
        self._plan_loading = False
        self._plan_worker = None
        self._plan_generation += 1
        self.file_list.clear()
        self._validation_cache.clear()
        self._scan_queue.clear()
        self._clear_receipt_context()
        message = _("File list cleared")
        self.statusBar().showMessage(message, 2500)
        self.show_toast(message, tone="info")

    def _on_files_changed(self) -> None:
        count = self.file_list.get_file_count()
        if count == 0:
            self.info_label.setText(_("Drag PDF files here"))
        else:
            self.info_label.setText(_("{} file(s) selected").format(count))
        current = set(self.file_list.get_files())
        current_canonical = {normalize_pdf_path(path) for path in current}
        for key in list(self._pdf_passwords):
            if key not in current_canonical:
                self._pdf_passwords.pop(key, None)
        self._validation_cache = {
            path: result for path, result in self._validation_cache.items() if path in current
        }
        if self._last_verified_output is not None and (
            normalize_pdf_path(self._last_verified_output) not in current_canonical
            or not self._last_verified_output.is_file()
        ):
            self._clear_receipt_context()
        self._update_signing_summary()
        self._update_action_states()

    def _update_signing_summary(self, *_args: object) -> None:
        """Refresh the idle job-panel hint when no job is active."""
        if self.job_panel.status != "idle":
            return
        count = self.file_list.get_file_count()
        dry_run = bool(self.settings.dry_run)
        certificate = self.cert_selector.selected_certificate()
        if count == 0:
            text = _("Add PDF files to get started.")
        elif dry_run:
            text = _("Simulation mode · {} file(s) ready.").format(count)
        elif certificate is None:
            text = _("{} file(s) ready · load a certificate to sign.").format(count)
        else:
            text = _("Ready to sign {} file(s) with {}.").format(count, certificate.display_name)
        detail_text = ""
        if count > 0:
            chain_complete = getattr(certificate, "cert_chain_complete", None)
            if not isinstance(chain_complete, bool):
                chain_complete = None
            expectation = predict_pades_level(
                self.settings,
                cert_chain_complete=chain_complete,
            )
            detail_text = format_pades_expectation(expectation, include_reasons=True)
            text = f"{text}\n{pades_expectation_headline(expectation)}"
        self.job_panel.show_idle(text, tooltip=detail_text or None)

    def _update_action_states(self) -> None:
        count = self.file_list.get_file_count()
        busy = self._signing_active or self._preflight_active
        has_files = count > 0
        self.open_action.setEnabled(not busy)
        self.clear_action.setEnabled(has_files and not busy)
        self.sign_action.setEnabled(has_files and not busy)
        self.validate_action.setEnabled(has_files and not self._validation_active and not busy)
        self.refresh_action.setEnabled(not self._cert_loading and not busy)
        self.nss_setup_action.setEnabled(not busy)
        self.add_button.setEnabled(not busy)
        self.clear_button.setEnabled(has_files and not busy)
        self.sign_button.setEnabled(has_files and not busy)
        self.validate_button.setEnabled(has_files and not self._validation_active and not busy)
        self.save_receipt_action.setEnabled(self._last_verified_output is not None and not busy)
        self.refresh_header_button.setEnabled(not self._cert_loading and not busy)

    def show_file_chooser(self) -> None:
        files, _selected_filter = QFileDialog.getOpenFileNames(
            self,
            _("Select PDFs"),
            self._last_dir,
            _("PDF Files (*.pdf);;All Files (*)"),
        )
        if files:
            self._last_dir = str(Path(files[0]).parent)
            self.add_files(files)

    def _refresh_recent_menu(self) -> None:
        self.recent_menu.clear()
        try:
            entries = get_recent_files_store().get_recent()
        except Exception as exc:  # pragma: no cover
            logger.debug(f"Could not read recent files: {exc}")
            entries = []

        if not entries:
            empty = self.recent_menu.addAction(_("No recent files"))
            empty.setEnabled(False)
            return

        for entry in entries:
            label = entry.display_name
            if not entry.exists:
                label = _("{} (missing)").format(label)
            action = self.recent_menu.addAction(label)
            action.setToolTip(str(entry.path))
            action.setEnabled(entry.exists)
            action.triggered.connect(functools.partial(self._open_recent_file, entry.path))
        self.recent_menu.addSeparator()
        clear_action = self.recent_menu.addAction(_("Clear Recent Files"))
        clear_action.triggered.connect(self._clear_recent_files)

    def _open_recent_file(self, path: Path) -> None:
        if path.exists():
            self.add_files([path])
        else:
            self.statusBar().showMessage(_("File no longer exists"), 3000)

    def _clear_recent_files(self) -> None:
        get_recent_files_store().clear()
        message = _("Recent files cleared")
        self.statusBar().showMessage(message, 2500)
        self.show_toast(message, tone="info")

    # ------------------------------------------------------ certificates

    def refresh_certificates(self) -> None:
        """Read certificates from the token in a background worker."""
        if self._cert_loading or self._signing_active:
            return
        if self.settings.dry_run:
            self._clear_p12_import_state()
            self._p12_session.clear()
            self._start_certificate_load(dry_run=True, pin=None)
            return
        pin = ask_pin(
            self,
            message=_("Enter the token PIN to read the available certificates:"),
        )
        if pin is None:
            return
        self._clear_p12_import_state()
        self._p12_session.clear()
        self._start_certificate_load(dry_run=False, pin=pin, cache_pin=True)

    def _load_dry_run_certificates(self) -> None:
        if not self._cert_loading and self.settings.dry_run:
            self._start_certificate_load(dry_run=True, pin=None, silent=True)

    def _clear_p12_import_state(self) -> None:
        self._p12_import_path = None
        self._p12_import_previous = None
        self._cert_load_p12_path = None
        self._p12_load_password = None
        if hasattr(self, "cert_selector"):
            self.cert_selector.reset_recent_selection()

    def _on_certificate_selection_changed(self, certificate: object) -> None:
        """Clear PKCS#12 passwords when selection or credential source changes."""
        cert = certificate if isinstance(certificate, CertificateChoice) else None
        key = cert.selection_key if cert is not None else None
        if key != self._last_selected_key:
            self._p12_session.clear_passwords()
            self._p12_cache_timer.stop()
            if cert is None or cert.source != "pkcs12":
                self._p12_session.clear()
            self._last_selected_key = key
        self._update_signing_summary()

    def _on_p12_cache_timeout(self) -> None:
        self._p12_session.clear_passwords()
        self._update_signing_summary()

    def _schedule_p12_cache_timer(self) -> None:
        if self._p12_session.password_cache_enabled:
            timeout = int(self._p12_session.password_cache_timeout_seconds * 1000)
            if timeout > 0:
                self._p12_cache_timer.start(timeout)
                return
        self._p12_cache_timer.stop()

    def _refresh_recent_p12_profiles(self) -> None:
        """Refresh the recent PKCS#12 picker without selecting anything."""
        if not hasattr(self, "cert_selector"):
            return
        if not bool(getattr(self.settings, "remember_pkcs12_profiles", False)):
            self.cert_selector.set_recent_profiles([])
            return
        try:
            profiles = list(get_recent_pkcs12_store().profiles())
        except Exception as exc:  # pragma: no cover - defensive UI refresh
            logger.debug(f"Could not read recent PKCS#12 profiles: {exc}")
            profiles = []
        self.cert_selector.set_recent_profiles(profiles)

    def _record_recent_p12_profile(self, certificate: CertificateChoice) -> None:
        if not bool(getattr(self.settings, "remember_pkcs12_profiles", False)):
            return
        path = certificate.p12_path
        if path is None:
            return
        try:
            fingerprint = pkcs12_file_fingerprint(Path(path))
            get_recent_pkcs12_store().add_profile(
                Path(path),
                label=certificate.display_name or certificate.label,
                fingerprint=fingerprint.sha256,
                serial=certificate.serial_number,
                mtime=fingerprint.mtime_ns,
            )
        except Exception as exc:  # pragma: no cover - non-critical metadata
            logger.debug(f"Could not remember recent PKCS#12 profile: {exc}")
        self._refresh_recent_p12_profiles()

    def _remove_recent_p12_path(self, path: Path | None) -> None:
        if path is None:
            return
        try:
            store = get_recent_pkcs12_store()
            if store.remove(Path(path)):
                self.statusBar().showMessage(_("Recent PKCS#12 profile removed"), 2500)
        except Exception as exc:  # pragma: no cover - defensive cleanup
            logger.debug(f"Could not remove recent PKCS#12 profile: {exc}")
        self._refresh_recent_p12_profiles()

    def _on_recent_p12_requested(self, profile: object) -> None:
        """Unlock a remembered PKCS#12 bundle with a fresh password prompt."""
        if self._cert_loading or self._signing_active:
            self.cert_selector.reset_recent_selection()
            return
        if self.settings.dry_run:
            self.cert_selector.reset_recent_selection()
            message = _("PKCS#12 import is unavailable in simulation mode.")
            self.statusBar().showMessage(message, 4000)
            self.show_toast(message, tone="warning")
            return
        if not isinstance(profile, RecentPkcs12Profile):
            path_value = getattr(profile, "path", None)
            if path_value is None:
                self.cert_selector.reset_recent_selection()
                return
            profile_path = Path(path_value)
            expected_fingerprint = str(getattr(profile, "fingerprint", "") or "")
            if not profile_path.is_file():
                status = "missing"
            elif expected_fingerprint:
                try:
                    current = pkcs12_file_fingerprint(profile_path)
                    status = "ok" if current.sha256 == expected_fingerprint else "changed"
                except CertificateLoadError:
                    status = "missing"
            else:
                status = "ok"
        else:
            status = validate_pkcs12_profile(profile)
        if status != "ok":
            path = getattr(profile, "path", None)
            if path is not None:
                self._remove_recent_p12_path(Path(path))
            else:
                self._refresh_recent_p12_profiles()
            self.cert_selector.reset_recent_selection()
            message = _("Recent PKCS#12 file is missing or changed")
            self.statusBar().showMessage(message, 4000)
            self.show_toast(message, tone="warning")
            return
        path = Path(getattr(profile, "path"))
        self._p12_import_path = path
        self._p12_import_previous = self.cert_selector.selected_certificate()
        self._prompt_p12_password(path)

    def _on_recent_p12_remove_requested(self, profile: object) -> None:
        """Remove one remembered PKCS#12 entry without touching the file."""
        path = getattr(profile, "path", None)
        if path is None:
            return
        self._remove_recent_p12_path(Path(path))
        self.cert_selector.reset_recent_selection()

    def _import_p12_certificate(self) -> None:
        """Choose a PKCS#12 file and load its certificate after password entry."""
        if self._cert_loading or self._signing_active:
            return
        if self.settings.dry_run:
            message = _("PKCS#12 import is unavailable in simulation mode.")
            self.statusBar().showMessage(message, 4000)
            self.show_toast(message, tone="warning")
            return
        filename, _selected_filter = QFileDialog.getOpenFileName(
            self,
            _("Import PKCS#12 Certificate"),
            self._last_dir,
            _("PKCS#12 certificates (*.p12 *.pfx)"),
        )
        if not filename:
            return
        path = Path(filename)
        self._p12_import_path = path
        self._p12_import_previous = self.cert_selector.selected_certificate()
        self._prompt_p12_password(path)

    def _prompt_p12_password(self, path: Path, *, error: str | None = None) -> None:
        password = PasswordDialog.ask_password(
            self,
            title=_("Import PKCS#12 Certificate"),
            message=_("Enter the password for {}:").format(path.name),
            placeholder=_("PKCS#12 password"),
            error=error,
        )
        if password is None:
            self._cancel_p12_import()
            return
        self._start_certificate_load(
            dry_run=False,
            pin=None,
            p12_path=path,
            p12_password=password,
        )

    def _cancel_p12_import(self) -> None:
        previous = self._p12_import_previous
        cancelled_path = self._p12_import_path or self._cert_load_p12_path
        if cancelled_path is not None:
            self._p12_session.forget_password(cancelled_path)
        self._cert_loading = False
        self._cert_load_silent = False
        self._cert_load_pin_for_cache = None
        self._clear_p12_import_state()
        self.cert_selector.set_loading(False)
        if previous is not None:
            self.cert_selector.select_by_key(previous.selection_key)
        self._update_signing_summary()
        self._update_action_states()
        self.statusBar().showMessage(_("PKCS#12 import cancelled"), 3000)

    def _on_certificate_password_rejected(self, message: str) -> None:
        path = self._p12_import_path or self._cert_load_p12_path
        if path is not None:
            self._p12_session.forget_password(path)
        self._p12_load_password = None
        self._cert_loading = False
        self._cert_load_silent = False
        self._cert_load_pin_for_cache = None
        self._cert_load_p12_path = None
        self.cert_selector.set_loading(False)
        self._update_signing_summary()
        self._update_action_states()
        if path is None:
            self._on_certificates_failed(message)
            return
        self._prompt_p12_password(path, error=message)
        self._update_action_states()

    def _start_certificate_load(
        self,
        *,
        dry_run: bool,
        pin: str | None,
        cache_pin: bool = False,
        silent: bool = False,
        p12_path: Path | None = None,
        p12_password: str | None = None,
    ) -> None:
        if self._cert_loading:
            self._clear_pending_sign()
            return
        self._cert_loading = True
        self._cert_load_silent = silent
        self._cert_load_pin_for_cache = pin if cache_pin else None
        self._cert_load_p12_path = Path(p12_path) if p12_path is not None else None
        self._p12_load_password = (
            str(p12_password) if p12_path is not None and p12_password is not None else None
        )
        if p12_path is None:
            self._p12_session.clear()
            self._p12_cache_timer.stop()
        if p12_path is not None:
            loading_message = _("Reading PKCS#12 certificate…")
            self.cert_selector.set_loading(True, message=loading_message)
            self.statusBar().showMessage(loading_message)
        else:
            self.cert_selector.set_loading(True)
            self.statusBar().showMessage(_("Reading certificates from token…"))
        self._update_action_states()

        worker = ListCertificatesWorker(
            dry_run=dry_run,
            pin=pin,
            nss_db_path=self.settings.nss_db_path,
            p12_path=p12_path,
            p12_password=p12_password,
        )
        worker.finished.connect(self._on_certificates_loaded)
        worker.failed.connect(self._on_certificates_failed)
        worker.password_rejected.connect(self._on_certificate_password_rejected)
        start_worker(worker, self, self._threads)

    def _on_certificates_loaded(self, certificates: object) -> None:
        certs = list(certificates) if isinstance(certificates, (list, tuple)) else []
        loaded_p12_path = self._cert_load_p12_path
        loaded_p12_password = self._p12_load_password
        self._cert_load_p12_path = None
        self._p12_load_password = None
        self._p12_import_path = None
        self._p12_import_previous = None
        self._cert_loading = False
        self._cert_load_silent = False
        self.cert_selector.set_loading(False)
        self.cert_selector.set_certificates(certs)
        if loaded_p12_path is not None:
            loaded_cert = next((cert for cert in certs if cert.source == "pkcs12"), None)
            if loaded_cert is not None and loaded_p12_password is not None:
                self._p12_session.remember_import(loaded_cert, loaded_p12_password)
                self._schedule_p12_cache_timer()
                self._record_recent_p12_profile(loaded_cert)
            elif loaded_cert is None:
                self._p12_session.forget_password(loaded_p12_path)
            loaded_p12_password = None
        if self._cert_load_pin_for_cache and self.settings.pin_cache_enabled:
            get_pin_cache(self.settings.pin_cache_timeout_seconds).store(
                self._cert_load_pin_for_cache
            )
        self._cert_load_pin_for_cache = None
        self._update_signing_summary()
        self._update_action_states()

        if certs:
            message = _("{} certificate(s) loaded").format(len(certs))
            self.statusBar().showMessage(message, 3000)
            self.show_toast(message, tone="success")
        else:
            message = _("No certificates found")
            self.statusBar().showMessage(message, 4000)
            self.show_toast(message, tone="warning")

        pending = self._pending_sign
        self._pending_sign = None
        if pending is None:
            return
        options, pending_pin = pending
        cert = self._select_pending_certificate(certs)
        if cert is None:
            self._clear_pending_sign()
            self.statusBar().showMessage(_("Signing cancelled"), 3000)
            self.show_toast(_("Signing cancelled"), tone="warning")
            return
        self.cert_selector.select_by_key(cert.selection_key)
        pin = pending_pin
        if pin is None:
            pin = self._request_signing_pin()
        if pin is None:
            self._clear_pending_sign()
            self.statusBar().showMessage(_("Signing cancelled"), 3000)
            self.show_toast(_("Signing cancelled"), tone="warning")
            return
        self._start_signing(options, cert, pin)

    def _select_pending_certificate(
        self, certificates: list[CertificateChoice]
    ) -> CertificateChoice | None:
        selected = self.cert_selector.selected_certificate()
        if selected is not None:
            return selected
        return certificates[0] if certificates else None

    def _on_certificates_failed(self, message: str) -> None:
        p12_path = self._cert_load_p12_path
        if p12_path is not None:
            self._p12_session.forget_password(p12_path)
            self._p12_session.remove_path(p12_path)
        self._p12_load_password = None
        self._cert_load_p12_path = None
        self._p12_import_path = None
        self._p12_import_previous = None
        self._cert_loading = False
        silent = self._cert_load_silent
        self._cert_load_silent = False
        self._cert_load_pin_for_cache = None
        self._clear_pending_sign()
        self.cert_selector.set_loading(False)
        self.cert_selector.set_empty_state(message, is_error=True)
        if p12_path is None:
            clear_global_cache()
        self._update_signing_summary()
        self._update_action_states()
        self.statusBar().showMessage(_("Could not load certificates"), 4000)
        self.show_toast(_("Could not load certificates"), tone="error")
        if p12_path is not None:
            self._remove_recent_p12_path(p12_path)
        if not silent:
            title = _("Certificate error") if p12_path is not None else _("Token error")
            self._show_error(title, message)

    def _clear_pdf_password_state(self) -> None:
        """Forget every in-memory PDF password and preflight failure."""
        self._pdf_passwords.clear()
        self._preflight_results.clear()
        self._preflight_queue.clear()
        self._preflight_attempted.clear()
        self._preflight_owner_files.clear()
        self._preflight_failed.clear()
        self._active_preflight_failed.clear()
        self._preflight_mode = "initial"
        self._pending_options = None
        self._pdf_inspections.clear()
        self._plan_owner_prompted.clear()
        self._plan_defaults = None

    def _clear_pending_sign(self, *, clear_p12_session: bool = True) -> None:
        self._pending_sign = None
        self._pending_p12_sign = None
        self._session_pin = None
        if clear_p12_session:
            self._p12_session.clear_passwords()
            self._p12_cache_timer.stop()
        self._clear_pdf_password_state()

    def _request_signing_pin(self) -> str | None:
        if self.settings.pin_cache_enabled:
            cached = get_pin_cache(self.settings.pin_cache_timeout_seconds).get()
            if cached:
                return cached
        if self._session_pin:
            return self._session_pin
        return ask_pin(
            self,
            message=_("Enter the token PIN to sign:"),
            dry_run=self.settings.dry_run,
        )

    # -------------------------------------------------------------- sign

    def sign_files(self) -> None:
        if self._signing_active or self._preflight_active or self._plan_loading:
            return
        if self._cert_loading:
            self.statusBar().showMessage(_("Certificates are still loading…"), 3000)
            return
        files = self.file_list.get_files()
        if not files:
            self.statusBar().showMessage(_("No PDF files to sign"), 3000)
            return
        self._preflight_active = True
        self._preflight_mode = "initial"
        self._pending_options = None
        self._pdf_inspections = {}
        self._preflight_results = {}
        self._preflight_queue = []
        self._preflight_attempted = set()
        self._preflight_owner_files = set()
        self._preflight_failed = {}
        self._active_preflight_failed = {}
        self._update_action_states()
        self.statusBar().showMessage(_("Checking PDF files…"))
        # Preflight with existing-field permissions; selecting a new field
        # later triggers an owner-password check only when needed.
        self._start_pdf_inspection(list(files), create_new_field=False)

    def _start_pdf_inspection(
        self,
        files: list[Path],
        *,
        create_new_field: bool = False,
    ) -> None:
        worker = PdfInspectWorker(
            files,
            dict(self._pdf_passwords),
            create_new_field=create_new_field,
        )
        self._preflight_worker = worker
        worker.finished.connect(self._on_pdf_inspection_finished)
        worker.failed.connect(self._on_pdf_inspection_failed)
        start_worker(worker, self, self._threads)

    def _prompt_pdf_password(
        self,
        path: Path,
        *,
        error: str | None = None,
        owner: bool = False,
        had_password: bool = True,
        wrong_owner: bool = False,
    ) -> str | None:
        if owner:
            title = _("Owner Password Required")
            if not had_password:
                message = _(
                    "{} opens without a password but does not allow signing. "
                    "Enter the owner password:"
                ).format(path.name)
            elif wrong_owner:
                message = _("Enter the owner password for {}:").format(path.name)
            else:
                message = _(
                    "The password for {} does not allow signing. Enter the owner password:"
                ).format(path.name)
            placeholder = _("Owner password")
        else:
            title = _("PDF Password Required")
            message = _("Enter the password for {}:").format(path.name)
            placeholder = _("PDF password")
        return PasswordDialog.ask_password(
            self,
            title=title,
            message=message,
            placeholder=placeholder,
            error=error,
        )

    def _on_pdf_inspection_finished(self, inspections: object) -> None:
        if not self._preflight_active:
            return
        self._preflight_worker = None
        raw_inspections = inspections if isinstance(inspections, (list, tuple)) else []
        valid = [item for item in raw_inspections if isinstance(item, PdfInspection)]
        for inspection in valid:
            canonical = normalize_pdf_path(inspection.path)
            self._preflight_results[canonical] = inspection
            self._pdf_inspections[canonical] = inspection
        if not self._preflight_queue and not self.settings.dry_run:
            for inspection in valid:
                if inspection.needs_password_prompt:
                    self._preflight_queue.append(normalize_pdf_path(inspection.path))
        self._advance_pdf_preflight()

    def _on_pdf_inspection_failed(self, message: str) -> None:
        if not self._preflight_active:
            return
        self._preflight_active = False
        self._preflight_worker = None
        self._clear_pdf_password_state()
        self._update_action_states()
        self.statusBar().showMessage(_("Could not inspect PDF files"), 4000)
        self.show_toast(_("Could not inspect PDF files"), tone="error")
        logger.warning(f"PDF preflight failed: {message}")

    def _advance_pdf_preflight(self) -> None:
        if not self._preflight_active:
            return
        while self._preflight_queue:
            canonical = self._preflight_queue[0]
            inspection = self._preflight_results.get(canonical)
            if inspection is None:
                self._preflight_queue.pop(0)
                continue
            if not inspection.needs_password_prompt:
                self._preflight_queue.pop(0)
                continue
            owner_context = (
                inspection.state == "owner_required" or canonical in self._preflight_owner_files
            )
            if inspection.state == "owner_required":
                self._preflight_owner_files.add(canonical)
            error: str | None = None
            if canonical in self._preflight_attempted:
                if inspection.state == "owner_required":
                    error = _("This password does not allow signing. Enter the owner password.")
                elif inspection.state == "password_incorrect":
                    error = _("Incorrect password. Try again.")
            password = self._prompt_pdf_password(
                inspection.path,
                error=error,
                owner=owner_context,
                had_password=canonical in self._preflight_attempted,
                wrong_owner=(
                    owner_context
                    and inspection.state == "password_incorrect"
                    and canonical in self._preflight_owner_files
                ),
            )
            if password is None:
                self._preflight_failed[canonical] = _("Password required")
                self._preflight_queue.pop(0)
                continue
            self._pdf_passwords[canonical] = password
            self._preflight_attempted.add(canonical)
            # Re-inspect off the GUI thread with the newly entered password,
            # preserving the permission mode that triggered this preflight.
            self._start_pdf_inspection(
                [inspection.path],
                create_new_field=self._preflight_mode == "new_field_permissions",
            )
            return
        self._finish_pdf_preflight()

    def _finish_pdf_preflight(self) -> None:
        mode = self._preflight_mode
        pending_options = self._pending_options
        self._preflight_active = False
        self._preflight_worker = None
        self._preflight_mode = "initial"
        self._pending_options = None
        self._preflight_results.clear()
        self._preflight_queue.clear()
        self._preflight_attempted.clear()
        self._preflight_owner_files.clear()
        self._update_action_states()
        if self._signing_active:
            return
        if mode == "new_field_permissions" and pending_options is not None:
            self._continue_after_options(pending_options)
        else:
            self._open_signature_options()

    def _files_requiring_new_field_owner(self) -> list[Path]:
        needing: list[Path] = []
        for path in self.file_list.get_files():
            canonical = normalize_pdf_path(path)
            if canonical in self._preflight_failed:
                continue
            inspection = self._pdf_inspections.get(canonical)
            if (
                inspection is not None
                and inspection.encrypted
                and inspection.state == "ok"
                and not inspection.can_create_new_field
            ):
                needing.append(path)
        return needing

    def _open_signature_options(self) -> None:
        files = self.file_list.get_files()
        if not files:
            self._clear_pending_sign()
            self._update_action_states()
            return
        appearance = appearance_from_settings(self.settings)
        initial_template = (
            str(getattr(appearance, "template", "") or "") if appearance.visible else ""
        )
        defaults = plan_defaults_from_settings(
            self.settings,
            appearance=appearance,
            template=initial_template,
            metadata={
                "reason": getattr(self.settings, "default_signature_reason", "") or "",
                "location": getattr(self.settings, "default_signature_location", "") or "",
                "contact_info": getattr(self.settings, "default_signature_contact", "") or "",
            },
        )
        self._plan_defaults = defaults
        self._plan_owner_prompted.clear()
        self._start_signing_plan_worker(files, defaults)

    def _start_signing_plan_worker(
        self,
        files: list[Path],
        defaults: SigningDefaults,
    ) -> None:
        self._plan_loading = True
        self._plan_generation += 1
        generation = self._plan_generation
        worker = SigningPlanWorker(
            files,
            dict(self._pdf_passwords),
            defaults,
            generation=generation,
        )
        self._plan_worker = worker
        worker.finished_generation.connect(self._on_signing_plan_worker_finished)
        worker.failed_generation.connect(self._on_signing_plan_worker_failed)
        self._update_action_states()
        start_worker(worker, self, self._threads)

    def _on_signing_plan_worker_finished(self, plan: object, generation: int) -> None:
        self._on_signing_plan_ready(plan, generation)

    def _on_signing_plan_worker_failed(self, message: str, generation: int) -> None:
        self._on_signing_plan_failed(message, generation)

    def _on_signing_plan_ready(self, plan: object, generation: int | None = None) -> None:
        if generation is not None and generation != self._plan_generation:
            return
        self._plan_loading = False
        self._plan_worker = None
        if not isinstance(plan, SigningPlan):
            self._on_signing_plan_failed(_("Could not build the signing plan"))
            return
        files = self.file_list.get_files()
        if not files or self._signing_active:
            self._clear_pending_sign()
            self._update_action_states()
            return
        if not self.settings.dry_run and self._plan_defaults is not None:
            for entry in plan.entries:
                if entry.status != "blocked":
                    continue
                if not any(
                    code in ("permission_create", "permission_fill")
                    for code in getattr(entry, "blocker_codes", ())
                ):
                    continue
                canonical = normalize_pdf_path(entry.input_path)
                if canonical in self._plan_owner_prompted:
                    continue
                owner_password = self._prompt_pdf_password(
                    entry.input_path,
                    owner=True,
                    had_password=canonical in self._pdf_passwords,
                )
                if owner_password is not None:
                    self._pdf_passwords[canonical] = owner_password
                    self._plan_owner_prompted.add(canonical)
                    self._start_signing_plan_worker(files, self._plan_defaults)
                    return
        self._show_signature_options_dialog(plan)

    def _on_signing_plan_failed(self, message: str, generation: int | None = None) -> None:
        if generation is not None and generation != self._plan_generation:
            return
        self._plan_loading = False
        self._plan_worker = None
        self._clear_pending_sign()
        self._update_action_states()
        if self.settings.dry_run:
            self.statusBar().showMessage(_("Could not prepare signing options"), 4000)
            self.show_toast(_("Could not prepare signing options"), tone="error")
            logger.warning(f"Signing plan failed: {message}")
            return
        self.statusBar().showMessage(_("Could not prepare signing options"), 4000)
        self.show_toast(_("Could not prepare signing options"), tone="error")
        self._show_error(_("Signing error"), message)

    def _show_signature_options_dialog(self, plan: SigningPlan | None = None) -> None:
        files = self.file_list.get_files()
        if not files:
            self._clear_pending_sign()
            self._update_action_states()
            return

        dialog = SignatureOptionsDialog(
            self,
            preview_files=files,
            default_appearance=appearance_from_settings(self.settings),
            settings=self.settings,
            pdf_passwords=dict(self._pdf_passwords),
            certificate=self.cert_selector.selected_certificate(),
            plan=plan,
        )
        if dialog.exec() != QDialog.DialogCode.Accepted:
            self._clear_pending_sign()
            self._update_action_states()
            return
        options = dialog.get_result()
        if options is None:
            self._clear_pending_sign()
            self._update_action_states()
            return

        if options.plan is None and options.field_name is None and not self.settings.dry_run:
            needing_owner = self._files_requiring_new_field_owner()
            if needing_owner:
                self._pending_options = options
                self._preflight_mode = "new_field_permissions"
                self._preflight_active = True
                self._preflight_results = {}
                self._preflight_queue = []
                self._preflight_attempted = set()
                self._preflight_owner_files = set()
                self._update_action_states()
                self.statusBar().showMessage(_("Checking PDF permissions…"))
                self._start_pdf_inspection(needing_owner, create_new_field=True)
                return

        self._continue_after_options(options)

    def _continue_after_options(self, options: SignatureOptionsResult) -> None:
        selected_cert = self.cert_selector.selected_certificate()
        if selected_cert is None:
            if self.settings.dry_run:
                self._pending_sign = (options, None)
                self._start_certificate_load(dry_run=True, pin=None)
                return
            pin = ask_pin(
                self,
                message=_("Enter the token PIN to read the available certificates:"),
            )
            if pin is None:
                self._clear_pending_sign()
                return
            self._session_pin = pin
            self._pending_sign = (options, pin)
            self._start_certificate_load(dry_run=False, pin=pin, cache_pin=True)
            return

        if selected_cert.source == "pkcs12":
            password = self._p12_session.take_password(selected_cert)
            if password is None:
                password = self._ask_p12_signing_password(selected_cert)
            if password is None:
                self._clear_pending_sign()
                self.statusBar().showMessage(_("Signing cancelled"), 3000)
                self.show_toast(_("Signing cancelled"), tone="warning")
                return
            self._start_signing(options, selected_cert, "", p12_password=password)
            return

        pin = self._request_signing_pin()
        if pin is None:
            self._clear_pending_sign()
            return
        self._start_signing(options, selected_cert, pin)

    def _ask_p12_signing_password(
        self,
        cert: CertificateChoice,
        *,
        error: str | None = None,
    ) -> str | None:
        name = cert.p12_path.name if cert.p12_path is not None else cert.display_name
        return PasswordDialog.ask_password(
            self,
            title=_("PKCS#12 Password"),
            message=_("Enter the password for {}:").format(name),
            placeholder=_("PKCS#12 password"),
            error=error,
        )

    def _on_sign_password_rejected(self, message: str) -> None:
        self._signing_active = False
        self._sign_worker = None
        self._sign_pin = None
        self._sign_source = "token"
        self._update_action_states()
        context = self._pending_p12_sign
        if context is None:
            self._on_sign_failed(message)
            return
        options, cert, overwrite = context
        self._p12_session.forget_password(cert)
        self._p12_cache_timer.stop()
        self.job_panel.reset()
        self._update_signing_summary()
        password = self._ask_p12_signing_password(cert, error=message)
        if password is None:
            self._pending_p12_sign = None
            self._clear_pending_sign()
            cancelled = _("Signing cancelled")
            self.status_label.setText(cancelled)
            self.statusBar().showMessage(cancelled, 3000)
            self.show_toast(cancelled, tone="warning")
            return
        self._start_signing(
            options,
            cert,
            "",
            p12_password=password,
            resolved_overwrite=overwrite,
        )

    def _start_signing(
        self,
        options: SignatureOptionsResult,
        cert: CertificateChoice,
        pin: str,
        *,
        p12_password: str = "",
        resolved_overwrite: bool | None = None,
    ) -> None:
        all_files = self.file_list.get_files()
        if not all_files:
            self._clear_pending_sign()
            return
        plan = options.plan
        preflight_failed: dict[Path, str] = {}
        if plan is not None:
            plan_files = [Path(entry.input_path) for entry in plan.entries]
            if not plan_files:
                self._active_sign_files = list(all_files)
                self._active_preflight_failed = {}
                self._on_sign_finished(
                    SignOutcome(
                        total=len(all_files),
                        successful=0,
                        failed=0,
                        results=[],
                        dry_run=bool(self.settings.dry_run),
                        skipped=0,
                    )
                )
                return
            signable_files = plan_files
        else:
            signable_files = []
            for path in all_files:
                canonical = normalize_pdf_path(path)
                if canonical in self._preflight_failed:
                    preflight_failed[path] = self._preflight_failed[canonical]
                else:
                    signable_files.append(path)
            if not signable_files:
                self._active_sign_files = list(all_files)
                self._active_preflight_failed = dict(preflight_failed)
                self._on_sign_finished(
                    SignOutcome(
                        total=len(all_files),
                        successful=0,
                        failed=0,
                        results=[],
                        dry_run=bool(self.settings.dry_run),
                    )
                )
                return
        is_p12 = cert.source == "pkcs12"
        if resolved_overwrite is not None:
            overwrite = bool(resolved_overwrite)
        else:
            overwrite = bool(getattr(self.settings, "output_overwrite", False))
            if not overwrite:
                suffix = getattr(self.settings, "output_suffix", "_signed")
                if not isinstance(suffix, str) or not suffix:
                    suffix = "_signed"
                if plan is not None:
                    conflicts = plan_output_conflicts(plan)
                else:
                    conflicts = find_output_conflicts(signable_files, suffix=suffix)
                if conflicts:
                    # The signer takes a single batch-wide overwrite flag, so the
                    # dialog informs the user that its choice covers every conflict.
                    choice, _apply_to_all = ConflictDialog.ask(self, conflicts)
                    if choice is ConflictChoice.CANCEL:
                        self._clear_pending_sign()
                        self.statusBar().showMessage(_("Signing cancelled"), 3000)
                        self.show_toast(_("Signing cancelled"), tone="warning")
                        return
                    overwrite = choice is ConflictChoice.REPLACE
        if plan is not None:
            plan = replace(
                plan,
                defaults=replace(
                    plan.defaults,
                    overwrite=overwrite,
                    cert_id=cert.pkcs11_id or plan.defaults.cert_id,
                ),
            )
        metadata = options.metadata
        request = SignRequest(
            files=signable_files,
            pin="" if is_p12 else pin,
            dry_run=bool(self.settings.dry_run),
            appearance=options.appearance,
            template=options.template,
            reason=metadata.get("reason") or None,
            location=metadata.get("location") or None,
            contact_info=metadata.get("contact_info") or None,
            cert_id=cert.pkcs11_id,
            nss_db_path=self.settings.nss_db_path,
            overwrite=overwrite,
            certificate_source=cert.source,
            p12_path=cert.p12_path if is_p12 else None,
            p12_password=p12_password if is_p12 else "",
            field_name=options.field_name,
            replace_field_appearance=bool(
                getattr(options.appearance, "replace_field_appearance", False)
            ),
            pdf_passwords=dict(self._pdf_passwords),
            plan=plan,
        )
        self._signing_active = True
        self._active_sign_files = list(all_files)
        self._active_preflight_failed = dict(preflight_failed)
        self._sign_pin = None if is_p12 else pin
        self._sign_source = "pkcs12" if is_p12 else "token"
        self._pending_p12_sign = (options, cert, overwrite) if is_p12 else None
        if is_p12:
            self._p12_session.remember_import(cert, p12_password)
            self._schedule_p12_cache_timer()
        self._session_pin = None
        self._update_action_states()
        self.job_panel.start(_("Signing {} file(s)").format(len(all_files)), len(all_files))
        self.status_label.setText(_("Signing {} file(s)…").format(len(all_files)))
        self.statusBar().showMessage(_("Signing {} file(s)…").format(len(all_files)))

        worker = SignWorker(request)
        self._sign_worker = worker
        worker.progress.connect(self._on_sign_progress)
        worker.finished.connect(self._on_sign_finished)
        worker.failed.connect(self._on_sign_failed)
        worker.password_rejected.connect(self._on_sign_password_rejected)
        start_worker(worker, self, self._threads)

    def _on_sign_progress(self, progress: object) -> None:
        if not isinstance(progress, ProgressInfo):
            return
        percent = max(0, min(100, int(progress.percentage)))
        if progress.current_file:
            text = _("Signing: {}").format(progress.current_file)
        elif progress.total:
            text = _("{} of {}").format(progress.done, progress.total)
        else:
            text = ""
        self.job_panel.set_progress(percent, text)
        if progress.current_path is not None:
            matched = self._match_file_path(progress.current_path)
            if matched is not None:
                self.file_list.update_file_status(matched, "processing", _("Signing…"))
        if progress.current_file:
            self.statusBar().showMessage(_("Signing: {}").format(progress.current_file))

    def _on_cancel_signing(self) -> None:
        self._session_pin = None
        self._p12_session.clear_passwords()
        self._p12_cache_timer.stop()
        self._pdf_passwords.clear()
        self._preflight_failed.clear()
        self._clear_receipt_context()
        if self._sign_worker is not None:
            self._sign_worker.cancel()
            self.job_panel.set_progress(
                self.job_panel.progress_bar.value(),
                _("Cancelling signing…"),
            )
            self.job_panel.cancel_button.setEnabled(False)
            self.statusBar().showMessage(_("Cancelling signing…"))

    @staticmethod
    def _sign_result_is_untrusted(result: SignFileResult) -> bool:
        """True when integrity is intact but the signer certificate is untrusted."""
        if result.verified is not True:
            return False
        if result.trusted is False:
            return True
        message = (result.verification_message or "").lower()
        return "untrusted" in message

    @classmethod
    def _sign_result_is_verified_valid(cls, result: SignFileResult) -> bool:
        """True only when integrity AND certificate trust verified successfully."""
        return result.verified is True and not cls._sign_result_is_untrusted(result)

    @staticmethod
    def _sign_result_trusted(result: SignFileResult) -> bool:
        if result.trusted is not None:
            return bool(result.trusted)
        return not MainWindow._sign_result_is_untrusted(result)

    def _find_file_by_resolved_path(self, path: Path) -> Path | None:
        """Find an existing file-list row with the same resolved path."""
        candidate = Path(path)
        try:
            target = candidate.resolve()
        except OSError:
            target = candidate
        for existing in self.file_list.get_files():
            try:
                if existing.resolve() == target:
                    return existing
            except OSError:
                if existing == candidate:
                    return existing
        return None

    def _ensure_output_file_row(self, path: Path) -> Path:
        """Add a signed output to the list, deduplicating by resolved path."""
        output = Path(path)
        existing = self._find_file_by_resolved_path(output)
        if existing is not None:
            return existing
        self.file_list.add_file(output)
        existing = self._find_file_by_resolved_path(output)
        return existing if existing is not None else output

    def _validation_result_from_sign_result(
        self,
        output_path: Path,
        result: SignFileResult,
    ) -> ValidationResult:
        """Build a cacheable ValidationResult from post-sign verification data."""
        message = result.verification_message or ""
        if result.verified is None:
            return ValidationResult(
                file_path=output_path,
                is_signed=False,
                signature_count=0,
                all_valid=False,
                all_trusted=False,
                signatures=[],
                error=message or _("Verification skipped"),
            )
        trusted = self._sign_result_trusted(result)
        integrity_valid = result.verified is True
        fully_valid = integrity_valid and trusted
        if fully_valid:
            status = SignatureStatus.VALID
        elif integrity_valid:
            status = SignatureStatus.INTACT_UNTRUSTED
        else:
            status = SignatureStatus.INVALID
        level = PAdESLevel.UNKNOWN
        if result.pades_level:
            try:
                level = PAdESLevel(result.pades_level)
            except ValueError:
                level = PAdESLevel.UNKNOWN
        ltv_info = LTVInfo(
            pades_level=level,
            reasons=[message] if message else [],
        )
        signature = SignatureInfo(
            signer_name="",
            signer_email=None,
            signing_time=result.signed_at,
            is_timestamp_valid=False,
            certificate_issuer="",
            certificate_serial="",
            certificate_valid_from=None,
            certificate_valid_to=None,
            status=status,
            status_message=message,
            field_name=_("Signature"),
            covers_whole_document=True,
            is_modification_allowed=False,
            page_number=None,
            ltv_info=ltv_info,
            trusted=trusted,
            integrity_ok=integrity_valid,
        )
        return ValidationResult(
            file_path=output_path,
            is_signed=True,
            signature_count=1,
            all_valid=fully_valid,
            all_trusted=fully_valid,
            signatures=[signature],
            error=None,
        )

    @staticmethod
    def _append_unique_warning(warnings: list[str], message: str | None) -> None:
        text = str(message).strip() if message else ""
        if text and text not in warnings:
            warnings.append(text)

    def _clear_receipt_context(self) -> None:
        """Forget the last verified output usable for a verification receipt."""
        self._last_verified_output = None
        self._last_receipt_verification = None
        self._last_receipt_warnings = []
        self._last_receipt_password = None
        job_panel = getattr(self, "job_panel", None)
        if job_panel is not None:
            job_panel.set_receipt_available(False)
        action = getattr(self, "save_receipt_action", None)
        if action is not None:
            action.setEnabled(False)

    def _receipt_source_from_sign_result(self, result: SignFileResult) -> object:
        """Build a receipt-compatible view when the raw verification is absent."""
        level = PAdESLevel.UNKNOWN
        if result.pades_level:
            try:
                level = PAdESLevel(result.pades_level)
            except ValueError:
                level = PAdESLevel.UNKNOWN
        valid = result.verified is True
        trusted = self._sign_result_trusted(result) if valid else False
        if valid and trusted:
            status = SignatureStatus.VALID
        elif valid:
            status = SignatureStatus.INTACT_UNTRUSTED
        elif result.verified is False:
            status = SignatureStatus.INVALID
        else:
            status = SignatureStatus.UNKNOWN
        reasons: tuple[str, ...] = ()
        if result.verification_message:
            reasons = (result.verification_message,)
        return {
            "checked": result.verified is not None,
            "signature_field": result.field_name or None,
            "valid": valid,
            "trusted": trusted,
            "pades_level": level,
            "status": status,
            "reasons": reasons,
            "warnings": tuple(result.warnings),
            "error": result.error,
        }

    def save_verification_receipt(self) -> Path | None:
        """Ask for a path and save a separate receipt for the last verified output."""
        output_path = self._last_verified_output
        if output_path is None or not output_path.is_file():
            message = _("No verified signed output is available for a receipt")
            self.statusBar().showMessage(message, 3000)
            self.show_toast(message, tone="warning")
            return None
        default_path = output_path.with_name(f"{output_path.stem}_receipt.pdf")
        filename, _selected_filter = QFileDialog.getSaveFileName(
            self,
            _("Save verification receipt"),
            str(default_path),
            _("PDF files (*.pdf)"),
        )
        if not filename:
            self.statusBar().showMessage(_("Verification receipt not saved"), 3000)
            return None
        verification = self._last_receipt_verification
        if verification is None:
            message = _("No verified signed output is available for a receipt")
            self.statusBar().showMessage(message, 3000)
            self.show_toast(message, tone="warning")
            return None
        password = self._last_receipt_password
        try:
            receipt_path = build_verification_receipt(
                verification,
                output_path,
                Path(filename),
                password=password,
                warnings=list(self._last_receipt_warnings),
            )
        except Exception as exc:
            detail = str(exc).strip() or type(exc).__name__
            if password:
                detail = detail.replace(password, "[REDACTED]")
            message = _("Could not save verification receipt: {}").format(detail)
            logger.warning(f"Could not save verification receipt: {type(exc).__name__}")
            self.statusBar().showMessage(message, 6000)
            self.show_toast(message, tone="warning")
            QMessageBox.warning(self, _("Verification receipt"), message)
            return None
        finally:
            password = None
        message = _("Verification receipt saved: {}").format(receipt_path)
        self.statusBar().showMessage(message, 5000)
        self.show_toast(message, tone="success")
        return receipt_path

    def _on_sign_finished(self, outcome: object) -> None:
        if not isinstance(outcome, SignOutcome):
            return
        files = list(self._active_sign_files)
        preflight_failed = dict(self._active_preflight_failed)
        if preflight_failed:
            merged_results = list(outcome.results)
            for path, error in preflight_failed.items():
                merged_results.append(
                    SignFileResult(
                        success=False,
                        input_path=path,
                        output_path=None,
                        error=error,
                    )
                )
            outcome = SignOutcome(
                total=len(files) if files else outcome.total,
                successful=outcome.successful,
                failed=outcome.failed + len(preflight_failed),
                results=merged_results,
                dry_run=outcome.dry_run,
                cancelled=outcome.cancelled,
                skipped=outcome.skipped,
                skipped_files=list(outcome.skipped_files),
            )
        source = self._sign_source
        p12_context = self._pending_p12_sign
        self._signing_active = False
        self._sign_worker = None
        self._update_action_states()

        result_paths: set[Path] = set()
        output_paths: list[Path] = []
        warnings = list(outcome.warnings)
        cancelled_batch = bool(outcome.cancelled)
        successful_results: list[SignFileResult] = []
        last_verified_output: Path | None = None
        last_receipt_verification: object | None = None
        last_receipt_warnings: list[str] = []
        last_receipt_password: str | None = None
        for result in outcome.results:
            matched = self._match_file_path(result.input_path)
            if matched is not None:
                result_paths.add(matched)
            if not result.success:
                if matched is not None:
                    self.file_list.update_file_status(
                        matched, "error", result.error or _("Signing failed")
                    )
                continue

            successful_results.append(result)
            if matched is not None:
                output_name = result.output_path.name if result.output_path else ""
                input_message = _("Signed → {}").format(output_name) if output_name else _("Signed")
                self.file_list.update_file_status(matched, "signed", input_message)
            if result.output_path:
                output_path = Path(result.output_path)
                output_paths.append(output_path)
                if result.verified is True and not cancelled_batch:
                    last_verified_output = output_path
                    last_receipt_verification = (
                        result.verification
                        if result.verification is not None
                        else self._receipt_source_from_sign_result(result)
                    )
                    last_receipt_warnings = [
                        str(warning).strip() for warning in result.warnings if str(warning).strip()
                    ]
                    last_receipt_password = self._pdf_passwords.get(
                        normalize_pdf_path(result.input_path)
                    )
                output_row = self._ensure_output_file_row(output_path)
                untrusted = self._sign_result_is_untrusted(result)
                if result.verified is True and not untrusted:
                    level_text = (
                        _("Verified · {}").format(result.pades_level)
                        if result.pades_level
                        else _("Verified")
                    )
                    output_status = "signed"
                    output_message = result.verification_message or level_text
                elif untrusted:
                    output_status = "warning"
                    output_message = result.verification_message or _(
                        "Signature intact, certificate untrusted"
                    )
                    self._append_unique_warning(
                        warnings, _("Signature intact, certificate untrusted")
                    )
                elif result.verified is False:
                    output_status = "error"
                    output_message = result.verification_message or _("Verification failed")
                    self._append_unique_warning(warnings, output_message)
                else:
                    output_status = "warning"
                    output_message = result.verification_message or _("Verification not checked")
                    self._append_unique_warning(warnings, output_message)
                self.file_list.update_file_status(output_row, output_status, output_message)
                self._validation_cache[output_row] = self._validation_result_from_sign_result(
                    output_row, result
                )
                try:
                    get_recent_files_store().add_file(result.output_path)
                except Exception as exc:  # pragma: no cover
                    logger.debug(f"Could not update recent files: {exc}")
        for skipped_path, skipped_reason in outcome.skipped_files:
            matched = self._match_file_path(skipped_path)
            if matched is not None:
                self.file_list.update_file_status(
                    matched,
                    "warning",
                    _("Skipped: {reason}").format(reason=skipped_reason),
                )
            self._append_unique_warning(
                warnings,
                _("Skipped {name}: {reason}").format(
                    name=Path(skipped_path).name,
                    reason=skipped_reason,
                ),
            )
        if outcome.cancelled:
            for path in files:
                if path not in result_paths:
                    self.file_list.update_file_status(path, "cancelled", _("Cancelled"))

        folder = output_paths[0].parent if output_paths else None
        if outcome.cancelled:
            message = _("Signing cancelled")
            toast_tone = "warning"
            self.job_panel.finish(
                "warning",
                message,
                folder=folder,
                status="cancelled",
                warnings=warnings,
            )
        elif outcome.failed:
            message = _("Signed {} of {} file(s); {} failed").format(
                outcome.successful, outcome.total, outcome.failed
            )
            toast_tone = "error"
            tone = "error" if outcome.successful == 0 else "warning"
            self.job_panel.finish(
                tone,
                message,
                folder=folder,
                status="failed",
                warnings=warnings,
            )
        elif outcome.skipped:
            message = _("Signed {} of {} file(s); {} skipped").format(
                outcome.successful,
                outcome.total,
                outcome.skipped,
            )
            toast_tone = "warning"
            self.job_panel.finish(
                "warning",
                message,
                folder=folder,
                status="warning",
                warnings=warnings,
            )
        elif successful_results and all(
            self._sign_result_is_verified_valid(item) for item in successful_results
        ):
            message = _("Signed {} file(s) successfully; all verified").format(outcome.successful)
            toast_tone = "success"
            self.job_panel.finish(
                "success",
                message,
                folder=folder,
                status="done",
                warnings=warnings,
            )
        else:
            any_failed_verification = any(item.verified is False for item in successful_results)
            any_untrusted = any(self._sign_result_is_untrusted(item) for item in successful_results)
            any_not_checked = any(item.verified is None for item in successful_results) or not (
                successful_results
            )
            if any_failed_verification:
                message = _("Signed {} file(s); verification failed").format(outcome.successful)
                toast_tone = "error"
                final_tone = "error"
                status = "failed"
            elif any_untrusted:
                message = _("Signed {} file(s); {}").format(
                    outcome.successful,
                    _("Signature intact, certificate untrusted"),
                )
                toast_tone = "warning"
                final_tone = "warning"
                status = "warning"
            elif any_not_checked:
                message = _("Signed {} file(s); verification skipped").format(outcome.successful)
                toast_tone = "warning"
                final_tone = "warning"
                status = "warning"
            else:
                message = _("Signed {} file(s); verification incomplete").format(outcome.successful)
                toast_tone = "warning"
                final_tone = "warning"
                status = "warning"
            self.job_panel.finish(
                final_tone,
                message,
                folder=folder,
                status=status,
                warnings=warnings,
            )

        self.status_label.setText(message)
        self.statusBar().showMessage(message, 6000)
        self.show_toast(message, tone=toast_tone)

        if (
            source == "token"
            and self.settings.pin_cache_enabled
            and outcome.successful > 0
            and self._sign_pin
        ):
            get_pin_cache(self.settings.pin_cache_timeout_seconds).store(self._sign_pin)
        if outcome.failed or outcome.cancelled:
            if outcome.failed and source == "token":
                clear_global_cache()
        if source == "pkcs12" and p12_context is not None:
            _options, p12_cert, _overwrite = p12_context
            self._p12_session.mark_batch_completed(
                p12_cert,
                success=bool(outcome.successful > 0 and not outcome.cancelled),
            )
        self._sign_pin = None
        self._sign_source = "token"
        self._clear_pending_sign(clear_p12_session=source != "pkcs12")
        self._last_verified_output = last_verified_output
        self._last_receipt_verification = last_receipt_verification
        self._last_receipt_warnings = last_receipt_warnings
        self._last_receipt_password = last_receipt_password
        self.job_panel.set_receipt_available(last_verified_output is not None)
        self._update_action_states()

    def _on_sign_failed(self, message: str) -> None:
        files = list(self._active_sign_files)
        source = self._sign_source
        self._signing_active = False
        self._sign_worker = None
        self._sign_pin = None
        self._sign_source = "token"
        self._pending_p12_sign = None
        self._clear_pending_sign()
        self._clear_receipt_context()
        if source == "token":
            clear_global_cache()
        self._update_action_states()
        status_text = _("Signing failed")
        self.status_label.setText(status_text)
        self.statusBar().showMessage(status_text, 5000)
        self.show_toast(status_text, tone="error")
        self.job_panel.finish("error", message, status="failed")

        for path in files:
            self.file_list.update_file_status(path, "error", message)
        if source == "pkcs12" or "pkcs#12" in message.lower():
            title = _("Certificate error")
        elif any(
            keyword in message.lower() for keyword in ("token", "pin", "pkcs", "certificate", "nss")
        ):
            title = _("Token error")
        else:
            title = _("Signing error")
        self._show_error(title, message)

    # -------------------------------------------------------- validation

    def validate_files(self) -> None:
        if self._validation_active:
            return
        files = self.file_list.get_files()
        if not files:
            self.statusBar().showMessage(_("No PDF files to validate"), 3000)
            return
        self._validation_active = True
        self._validation_user_initiated = True
        self._validation_total = len(files)
        self._validation_done = 0
        self._reset_validation_retry_state()
        self._update_action_states()
        self.job_panel.start(
            _("Validating {} file(s)").format(len(files)),
            len(files),
            cancellable=False,
        )
        self.status_label.setText(_("Validating {} file(s)…").format(len(files)))
        self.statusBar().showMessage(_("Validating {} file(s)…").format(len(files)))

        worker = ValidateWorker(files, passwords=dict(self._pdf_passwords))
        worker.file_validated.connect(self._on_validation_file_result)
        worker.finished.connect(self._on_validation_finished)
        worker.failed.connect(self._on_validation_failed)
        start_worker(worker, self, self._threads)

    def _on_validation_file_result(self, result: object) -> None:
        if isinstance(result, ValidationResult):
            self._apply_validation_result(result)
            if self._validation_active and self._validation_total > 0:
                self._validation_done += 1
                percent = int(
                    round(
                        100.0
                        * min(self._validation_done, self._validation_total)
                        / self._validation_total
                    )
                )
                self.job_panel.set_progress(
                    percent,
                    _("Validating: {}").format(result.file_path.name),
                )

    @staticmethod
    def _validation_result_is_trusted(result: ValidationResult) -> bool:
        if result.signatures:
            return bool(result.all_trusted)
        return bool(result.all_trusted or result.all_valid)

    @staticmethod
    def _signature_status_summary(result: ValidationResult) -> str:
        counts: dict[SignatureStatus, int] = {}
        for sig in result.signatures:
            counts[sig.status] = counts.get(sig.status, 0) + 1
        return ", ".join(
            f"{count} {signature_status_label(status)}" for status, count in counts.items()
        )

    def _apply_validation_result(self, result: ValidationResult) -> None:
        self._validation_cache[result.file_path] = result
        if result.error:
            error_code = getattr(result, "error_code", None)
            if error_code == "password_required":
                self.file_list.update_file_status(
                    result.file_path,
                    "warning",
                    _("Encrypted PDF — password required"),
                )
                return
            if error_code == "password_incorrect":
                self.file_list.update_file_status(
                    result.file_path,
                    "warning",
                    _("Encrypted PDF — incorrect password"),
                )
                return
            if error_code == "unsupported_encryption":
                self.file_list.update_file_status(
                    result.file_path, "error", _("Unsupported encryption")
                )
                return
            self.file_list.update_file_status(
                result.file_path, "error", _("Error: {}").format(result.error)
            )
            return
        if result.is_signed and result.signature_count > 0:
            level_text = ""
            if result.signatures:
                ltv_info = result.signatures[0].ltv_info
                if ltv_info and ltv_info.pades_level != PAdESLevel.UNKNOWN:
                    level_text = f" · {ltv_info.pades_level.value}"
            if self._validation_result_is_trusted(result):
                message = _("{} signature(s){}").format(result.signature_count, level_text)
                self.file_list.update_file_status(result.file_path, "signed", message)
            else:
                statuses = self._signature_status_summary(result) or _("untrusted")
                message = _("{} signature(s) · {}").format(result.signature_count, statuses)
                fatal = any(
                    sig.status
                    in (
                        SignatureStatus.REVOKED,
                        SignatureStatus.EXPIRED,
                        SignatureStatus.INVALID,
                    )
                    for sig in result.signatures
                )
                self.file_list.update_file_status(
                    result.file_path, "error" if fatal else "warning", message
                )
        else:
            self.file_list.update_file_status(result.file_path, "pending", _("No signatures"))

    @staticmethod
    def _is_password_validation_error(result: ValidationResult) -> bool:
        return getattr(result, "error_code", None) in (
            "password_required",
            "password_incorrect",
        )

    def _reset_validation_retry_state(self) -> None:
        self._validation_results_map.clear()
        self._validation_results_order.clear()
        self._validation_retry_pending.clear()
        self._validation_retry_current = None
        self._validation_retry_result = None

    def _prompt_validation_password(
        self,
        path: Path,
        *,
        error: str | None = None,
    ) -> str | None:
        return PasswordDialog.ask_password(
            self,
            title=_("PDF Password Required"),
            message=_("Enter the password for {} to validate its signatures:").format(path.name),
            placeholder=_("PDF password"),
            error=error,
        )

    def _on_validation_finished(self, results: object) -> None:
        validated = (
            [r for r in results if isinstance(r, ValidationResult)]
            if isinstance(results, (list, tuple))
            else []
        )
        if self._validation_user_initiated and any(
            self._is_password_validation_error(result) for result in validated
        ):
            self._begin_validation_password_retries(validated)
            return
        self._finalize_validation(validated)

    def _begin_validation_password_retries(self, validated: list[ValidationResult]) -> None:
        self._reset_validation_retry_state()
        self._validation_results_map = {result.file_path: result for result in validated}
        self._validation_results_order = [result.file_path for result in validated]
        self._validation_retry_pending = [
            result.file_path for result in validated if self._is_password_validation_error(result)
        ]
        self._advance_validation_password_retries()

    def _advance_validation_password_retries(self) -> None:
        while self._validation_retry_pending:
            path = self._validation_retry_pending[0]
            result = self._validation_results_map.get(path)
            if result is None or not self._is_password_validation_error(result):
                self._validation_retry_pending.pop(0)
                continue
            error = (
                _("Incorrect password. Try again.")
                if result.error_code == "password_incorrect"
                else None
            )
            if result.error_code == "password_incorrect":
                self._pdf_passwords.pop(normalize_pdf_path(path), None)
            password = self._prompt_validation_password(path, error=error)
            self._validation_retry_pending.pop(0)
            if password is None:
                continue
            self._pdf_passwords[normalize_pdf_path(path)] = password
            self._validation_retry_current = path
            self._validation_retry_result = None
            worker = ValidateWorker([path], passwords=dict(self._pdf_passwords))
            worker.file_validated.connect(self._on_validation_retry_result)
            worker.finished.connect(self._on_validation_retry_finished)
            worker.failed.connect(self._on_validation_retry_failed)
            start_worker(worker, self, self._threads)
            return
        self._finish_validation_password_retries()

    def _on_validation_retry_result(self, result: object) -> None:
        if isinstance(result, ValidationResult):
            self._validation_retry_result = result
            self._apply_validation_result(result)

    def _on_validation_retry_finished(self, results: object) -> None:
        current = self._validation_retry_current
        retry_result = self._validation_retry_result
        if retry_result is None and isinstance(results, (list, tuple)):
            retry_result = next(
                (item for item in results if isinstance(item, ValidationResult)),
                None,
            )
        self._validation_retry_current = None
        self._validation_retry_result = None
        if current is not None:
            if retry_result is None:
                retry_result = ValidationResult(
                    file_path=current,
                    is_signed=False,
                    signature_count=0,
                    all_valid=False,
                    signatures=[],
                    error=_("Validation failed"),
                    error_code="validation_error",
                )
            self._validation_results_map[current] = retry_result
            self._apply_validation_result(retry_result)
            if self._is_password_validation_error(retry_result):
                self._validation_retry_pending.insert(0, current)
        self._advance_validation_password_retries()

    def _on_validation_retry_failed(self, message: str) -> None:
        current = self._validation_retry_current
        self._validation_retry_current = None
        self._validation_retry_result = None
        if current is not None:
            result = ValidationResult(
                file_path=current,
                is_signed=False,
                signature_count=0,
                all_valid=False,
                signatures=[],
                error=message,
                error_code="validation_error",
            )
            self._validation_results_map[current] = result
            self._apply_validation_result(result)
        self._advance_validation_password_retries()

    def _finish_validation_password_retries(self) -> None:
        ordered = [
            self._validation_results_map[path]
            for path in self._validation_results_order
            if path in self._validation_results_map
        ]
        self._reset_validation_retry_state()
        self._finalize_validation(ordered)

    def _finalize_validation(self, validated: list[ValidationResult]) -> None:
        self._validation_active = False
        self._validation_user_initiated = False
        self._update_action_states()
        errors = [result for result in validated if result.error]
        signed_results = [
            result
            for result in validated
            if not result.error and result.is_signed and result.signature_count > 0
        ]
        total_signatures = sum(result.signature_count for result in signed_results)
        if errors and len(errors) == len(validated):
            password_errors = [
                result for result in errors if self._is_password_validation_error(result)
            ]
            if len(password_errors) == len(errors):
                message = _("Validation complete: {} file(s) need a password").format(len(errors))
                toast_tone = "warning"
                status = "warning"
            else:
                message = _("Validation failed: could not read {} file(s)").format(len(errors))
                toast_tone = "error"
                status = "failed"
        elif errors:
            if total_signatures > 0:
                message = _("Validation complete: {} error(s), {} signature(s)").format(
                    len(errors), total_signatures
                )
            else:
                message = _("Validation complete: {} error(s), no signatures found").format(
                    len(errors)
                )
            toast_tone = "warning"
            status = "warning"
        elif total_signatures == 0:
            message = _("Validation complete: no signatures found")
            toast_tone = "info"
            status = "done"
        elif all(self._validation_result_is_trusted(result) for result in signed_results):
            message = _("Validation complete: {} valid signature(s)").format(total_signatures)
            toast_tone = "success"
            status = "done"
        else:
            untrusted_results = [
                result
                for result in signed_results
                if not self._validation_result_is_trusted(result)
            ]
            untrusted_signatures = sum(
                max(
                    1,
                    sum(1 for sig in result.signatures if sig.status != SignatureStatus.VALID),
                )
                for result in untrusted_results
            )
            has_fatal = any(
                sig.status
                in (
                    SignatureStatus.REVOKED,
                    SignatureStatus.EXPIRED,
                    SignatureStatus.INVALID,
                )
                for result in untrusted_results
                for sig in result.signatures
            )
            if has_fatal:
                message = _(
                    "Validation complete: {} signature(s), {} not trusted or invalid"
                ).format(total_signatures, untrusted_signatures)
            else:
                message = _("Validation complete: {} untrusted signature(s)").format(
                    untrusted_signatures
                )
            toast_tone = "warning"
            status = "warning"
        self.job_panel.finish(toast_tone, message, status=status)
        self.status_label.setText(message)
        self.statusBar().showMessage(message, 6000)
        self.show_toast(message, tone=toast_tone)

    def _on_validation_failed(self, message: str) -> None:
        self._validation_active = False
        self._validation_user_initiated = False
        self._reset_validation_retry_state()
        self._update_action_states()
        message_text = _("Validation failed")
        self.job_panel.finish("error", message, status="failed")
        self.status_label.setText(message_text)
        self.statusBar().showMessage(message_text, 4000)
        self.show_toast(message_text, tone="error")
        self._show_error(_("Validation error"), message)

    def _on_file_info_requested(self, path: object) -> None:
        if not isinstance(path, (str, Path)):
            return
        target = self._match_file_path(Path(path)) or Path(path)
        cached = self._validation_cache.get(target)
        if cached is not None and not self._is_password_validation_error(cached):
            self._show_validation_dialog(cached)
            return
        if not target.is_file():
            return
        self._start_file_details_validation(target)

    def _start_file_details_validation(self, target: Path) -> None:
        self._file_details_target = target
        worker = ValidateWorker([target], passwords=dict(self._pdf_passwords))
        worker.finished.connect(self._on_file_details_worker_finished)
        worker.failed.connect(self._on_validation_failed)
        start_worker(worker, self, self._threads)

    def _on_file_details_worker_finished(self, results: object) -> None:
        path = self._file_details_target
        self._file_details_target = None
        if path is not None:
            self._on_file_details_finished(path, results)

    def _on_file_details_finished(self, path: Path, results: object) -> None:
        result = None
        if isinstance(results, (list, tuple)):
            result = next(
                (item for item in results if isinstance(item, ValidationResult)),
                None,
            )
        if result is None:
            result = self._validation_cache.get(path)
        if result is None:
            return
        if self._is_password_validation_error(result):
            error = (
                _("Incorrect password. Try again.")
                if result.error_code == "password_incorrect"
                else None
            )
            if result.error_code == "password_incorrect":
                self._pdf_passwords.pop(normalize_pdf_path(path), None)
            password = self._prompt_validation_password(path, error=error)
            if password is not None:
                self._pdf_passwords[normalize_pdf_path(path)] = password
                self._start_file_details_validation(path)
                return
        self._apply_validation_result(result)
        self._show_validation_dialog(result)

    def _show_validation_results_from_worker(self, path: Path, results: object) -> None:
        self._on_file_details_finished(path, results)

    def _create_validation_dialog(
        self, result: ValidationResult, password: str | None
    ) -> ValidationDialog:
        """Create the dialog passing cached PDF password during construction."""
        parameters: Mapping[str, inspect.Parameter]
        try:
            parameters = inspect.signature(ValidationDialog).parameters
        except (TypeError, ValueError):
            parameters = {}
        accepts_password = "password" in parameters or any(
            parameter.kind == inspect.Parameter.VAR_KEYWORD for parameter in parameters.values()
        )
        if accepts_password:
            return ValidationDialog(self, result=result, password=password)
        dialog = ValidationDialog(self, result=result)
        setter = getattr(dialog, "set_validation_password", None)
        if callable(setter):
            setter(password)
        return dialog

    def _show_validation_dialog(self, result: ValidationResult) -> None:
        password = self._pdf_passwords.get(normalize_pdf_path(result.file_path))
        dialog = self._create_validation_dialog(result, password)
        trust_signal = getattr(dialog, "trust_updated", None)
        if trust_signal is not None and hasattr(trust_signal, "connect"):
            trust_signal.connect(lambda _cert, path=result.file_path: self._on_trust_updated(path))
        self._validation_dialog = dialog
        self._validation_dialog_path = result.file_path
        try:
            dialog.exec()
        finally:
            if self._validation_dialog is dialog:
                self._validation_dialog = None
                self._validation_dialog_path = None

    def _on_trust_updated(self, path: Path) -> None:
        """Revalidate a PDF after the user trusted its issuer certificate."""
        target = Path(path)
        self._validation_cache.pop(target, None)
        worker = ValidateWorker([target], passwords=dict(self._pdf_passwords))
        worker.finished.connect(self._on_trust_revalidation_finished)
        worker.failed.connect(self._on_validation_failed)
        start_worker(worker, self, self._threads)

    @staticmethod
    def _is_valid_and_trusted_result(result: ValidationResult) -> bool:
        if result.error or not result.is_signed or not result.signatures:
            return False
        return bool(
            result.all_valid
            and result.all_trusted
            and all(
                signature.status == SignatureStatus.VALID and signature.trusted
                for signature in result.signatures
            )
        )

    def _refresh_open_validation_dialog(self, result: ValidationResult) -> None:
        dialog = self._validation_dialog
        open_path = self._validation_dialog_path
        if dialog is None or open_path is None:
            return
        if normalize_pdf_path(open_path) != normalize_pdf_path(result.file_path):
            return
        updater = getattr(dialog, "update_result", None)
        if callable(updater):
            updater(result)

    def _on_trust_revalidation_finished(self, results: object) -> None:
        validated = (
            [item for item in results if isinstance(item, ValidationResult)]
            if isinstance(results, (list, tuple))
            else []
        )
        for result in validated:
            self._apply_validation_result(result)
            self._refresh_open_validation_dialog(result)
        if not validated:
            return
        result = validated[-1]
        if self._is_valid_and_trusted_result(result):
            message = _("Certificate trusted — validation refreshed")
            self.status_label.setText(message)
            self.statusBar().showMessage(message, 4000)
            self.show_toast(message, tone="success")
            return
        if result.error:
            message = _("Certificate trusted — validation failed: {}").format(result.error)
            self.status_label.setText(message)
            self.statusBar().showMessage(message, 4000)
            self.show_toast(message, tone="error")
            return
        message = _("Certificate trusted — signature is still not valid and trusted")
        self.status_label.setText(message)
        self.statusBar().showMessage(message, 4000)
        self.show_toast(message, tone="warning")

    # ---------------------------------------------------- background scan

    def _enqueue_signature_scan(self, paths: list[Path]) -> None:
        for path in paths:
            if path not in self._scan_queue:
                self._scan_queue.append(path)
        self._start_next_scan()

    def _start_next_scan(self) -> None:
        if self._scan_running or not self._scan_queue:
            return
        batch = list(self._scan_queue)
        self._scan_queue.clear()
        self._scan_running = True
        worker = ValidateWorker(batch, passwords=dict(self._pdf_passwords))
        worker.file_validated.connect(self._on_scan_result)
        worker.finished.connect(self._on_scan_finished)
        worker.failed.connect(self._on_scan_failed)
        start_worker(worker, self, self._threads)

    def _on_scan_result(self, result: object) -> None:
        if isinstance(result, ValidationResult) and result.file_path in set(
            self.file_list.get_files()
        ):
            # Do not overwrite a row currently in a signing flow.
            status = self.file_list.get_status(result.file_path)
            if status == "pending":
                self._apply_validation_result(result)

    def _on_scan_finished(self, _results: object) -> None:
        self._scan_running = False
        self._start_next_scan()

    def _on_scan_failed(self, _message: str) -> None:
        self._scan_running = False
        self._start_next_scan()

    # ------------------------------------------------------------- job helpers

    def _open_folder(self, folder: object) -> None:
        if isinstance(folder, QUrl):
            url = folder
        elif isinstance(folder, (str, Path)):
            url = QUrl.fromLocalFile(str(folder))
        else:
            return
        if url.isValid():
            QDesktopServices.openUrl(url)

    def _on_job_dismissed(self) -> None:
        self.job_panel.reset()
        self._update_signing_summary()

    # ---------------------------------------------------------- settings

    def show_settings(self) -> None:
        dialog = SettingsDialog(self)
        dialog.settings_saved.connect(self._on_settings_saved)
        dialog.exec()

    def _on_settings_saved(self, settings: object) -> None:
        previous_nss = getattr(self.settings, "nss_db_path", None)
        previous_remember_p12 = bool(getattr(self.settings, "remember_pkcs12_profiles", False))
        new_settings: Settings = settings if isinstance(settings, Settings) else get_settings()
        self.settings = new_settings
        self._p12_session.configure_password_cache(
            bool(getattr(self.settings, "p12_password_cache_enabled", False)),
            float(getattr(self.settings, "p12_password_cache_timeout_seconds", 300) or 300),
        )
        if previous_remember_p12 and not bool(
            getattr(self.settings, "remember_pkcs12_profiles", False)
        ):
            try:
                get_recent_pkcs12_store().clear()
            except Exception as exc:  # pragma: no cover - defensive cleanup
                logger.debug(f"Could not clear recent PKCS#12 profiles: {exc}")
        self._refresh_recent_p12_profiles()
        self._schedule_p12_cache_timer()
        if bool(getattr(self.settings, "dry_run", False)):
            self._p12_session.clear()
            self._p12_cache_timer.stop()
        if previous_nss is not None and previous_nss != self.settings.nss_db_path:
            self._clear_p12_import_state()
            self.cert_selector.set_empty_state(
                _("NSS database changed. Press Refresh (F5) to load certificates.")
            )
        self._update_dry_run_indicator()
        self.cert_selector.setToolTip(_("NSS database: {}").format(self.settings.nss_db_path))
        message = _("Settings saved")
        self.statusBar().showMessage(message, 3000)
        self.show_toast(message, tone="success")

    def _update_dry_run_indicator(self) -> None:
        enabled = bool(self.settings.dry_run)
        self.dry_run_badge.setVisible(enabled)
        self.cert_selector.set_import_enabled(not enabled)
        self.cert_selector.set_recent_enabled(not enabled)
        self._update_signing_summary()

    # ------------------------------------------------------- help/about

    def show_about(self) -> None:
        AboutDialog(self).exec()

    def show_help(self) -> None:
        HelpDialog(self).exec()

    def show_shortcuts(self) -> None:
        ShortcutsDialog(self).exec()

    def show_nss_wizard(self, *, auto: bool = False) -> None:
        wizard = NSSSetupWizard(self, nss_path=getattr(self.settings, "nss_db_path", None))
        self._nss_wizard = wizard
        wizard.setup_completed.connect(self._on_nss_setup_completed)
        if auto:
            wizard.open()
        else:
            wizard.exec()

    def _on_nss_setup_completed(self) -> None:
        self.statusBar().showMessage(
            _("NSS database configured. Press Refresh (F5) to load certificates."), 6000
        )

    # ------------------------------------------------------------ helpers

    def _match_file_path(self, path: Path) -> Path | None:
        current = self.file_list.get_files()
        if path in current:
            return path
        try:
            resolved = path.resolve()
        except OSError:
            resolved = path
        for candidate in current:
            try:
                if candidate.resolve() == resolved:
                    return candidate
            except OSError:
                if candidate == path:
                    return candidate
        if len(current) == 1:
            return current[0] if current[0].name == path.name else None
        matches = [candidate for candidate in current if candidate.name == path.name]
        if len(matches) == 1:
            return matches[0]
        return None

    def _show_error(self, title: str, message: str) -> None:
        QMessageBox.critical(self, title, message)

    def dragEnterEvent(self, event: QDragEnterEvent) -> None:  # noqa: N802
        if event.mimeData().hasUrls():
            event.acceptProposedAction()
        else:
            super().dragEnterEvent(event)

    def dropEvent(self, event: QDropEvent) -> None:  # noqa: N802
        if event.mimeData().hasUrls():
            paths = [
                url.toLocalFile()
                for url in event.mimeData().urls()
                if url.isLocalFile() and url.toLocalFile()
            ]
            if paths:
                self.add_files(paths)
                event.acceptProposedAction()
                return
        super().dropEvent(event)

    def closeEvent(self, event: QCloseEvent) -> None:  # noqa: N802
        running = [thread for thread in list(self._threads) if thread.isRunning()]
        if self._signing_active:
            answer = QMessageBox.question(
                self,
                _("Signing in progress"),
                _("PDF signing is still in progress. Cancel the operation and quit?"),
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No,
            )
            if answer != QMessageBox.StandardButton.Yes:
                event.ignore()
                return
            if self._sign_worker is not None:
                self._sign_worker.cancel()
            for thread in running:
                # QThread.quit() is thread-safe and avoids blocking on a
                # queued quit() while this closeEvent waits synchronously.
                thread.quit()
                thread.wait(4000)
            remaining = [thread for thread in list(self._threads) if thread.isRunning()]
            if remaining:
                self.statusBar().showMessage(
                    _("Waiting for the current operation to finish before closing…")
                )
                event.ignore()
                return
        else:
            for thread in running:
                thread.quit()
                thread.wait(2000)
            if [thread for thread in list(self._threads) if thread.isRunning()]:
                self.statusBar().showMessage(
                    _("An operation is still running. Please wait before closing."), 4000
                )
                event.ignore()
                return
        self._preflight_active = False
        self._preflight_worker = None
        self._p12_cache_timer.stop()
        self._p12_session.clear()
        self._p12_load_password = None
        self._clear_pending_sign()
        self._clear_pdf_password_state()
        self._clear_receipt_context()
        super().closeEvent(event)
