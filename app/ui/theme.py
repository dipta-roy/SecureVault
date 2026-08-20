"""
Global light theme for SecureVault Password Manager — modern, clean light mode.
Apply via: QApplication.instance().setStyleSheet(LIGHT_STYLESHEET)
"""

# ── Palette (Light Mode) ──────────────────────────────────────────────────────
BG_BASE      = "#F8FAFC"   # window background (light slate/off-white)
BG_SURFACE   = "#FFFFFF"   # cards, panels, menus, table surface
BG_ELEVATED  = "#F1F5F9"   # inputs, elevated elements, table alternating rows
BG_HOVER     = "#E2E8F0"   # hover state for buttons & rows

ACCENT       = "#6366F1"   # primary indigo
ACCENT_HOVER = "#4F46E5"   # deep indigo hover
ACCENT_LIGHT = "#818CF8"   # soft indigo highlight
ACCENT_2     = "#2563EB"   # vibrant blue secondary

SUCCESS      = "#059669"   # emerald green
WARNING      = "#D97706"   # warm amber
DANGER       = "#DC2626"   # crimson red

TEXT_PRIMARY   = "#0F172A" # crisp dark slate for titles/primary text
TEXT_SECONDARY = "#475569" # medium slate for body/labels
TEXT_MUTED     = "#94A3B8" # light slate for hints/subtitles

BORDER       = "#E2E8F0"   # subtle light border
BORDER_FOCUS = "#6366F1"   # accent focus ring
RADIUS       = "8px"

# ── Full stylesheet ───────────────────────────────────────────────────────────
LIGHT_STYLESHEET = f"""
/* ═══════════════════════════════════════════════
   BASE
═══════════════════════════════════════════════ */
QMainWindow, QDialog, QWidget {{
    background-color: {BG_BASE};
    color: {TEXT_PRIMARY};
    font-family: "Segoe UI", "Inter", "Arial", sans-serif;
    font-size: 13px;
}}

/* ═══════════════════════════════════════════════
   MENU BAR
═══════════════════════════════════════════════ */
QMenuBar {{
    background-color: {BG_SURFACE};
    color: {TEXT_PRIMARY};
    border-bottom: 1px solid {BORDER};
    padding: 2px 4px;
}}
QMenuBar::item {{
    padding: 4px 12px;
    border-radius: 4px;
}}
QMenuBar::item:selected {{
    background-color: {BG_ELEVATED};
}}
QMenu {{
    background-color: {BG_SURFACE};
    color: {TEXT_PRIMARY};
    border: 1px solid {BORDER};
    border-radius: {RADIUS};
    padding: 4px;
}}
QMenu::item {{
    padding: 7px 20px;
    border-radius: 4px;
}}
QMenu::item:selected {{
    background-color: {ACCENT};
    color: white;
}}
QMenu::separator {{
    height: 1px;
    background-color: {BORDER};
    margin: 4px 8px;
}}

/* ═══════════════════════════════════════════════
   INPUTS
═══════════════════════════════════════════════ */
QLineEdit, QTextEdit, QPlainTextEdit, QComboBox, QSpinBox {{
    background-color: {BG_SURFACE};
    color: {TEXT_PRIMARY};
    border: 1px solid {BORDER};
    border-radius: {RADIUS};
    padding: 7px 10px;
    selection-background-color: {ACCENT};
}}
QLineEdit:focus, QTextEdit:focus, QComboBox:focus, QSpinBox:focus {{
    border: 1px solid {BORDER_FOCUS};
}}
QLineEdit:hover, QComboBox:hover {{
    border: 1px solid #CBD5E1;
}}
QComboBox::drop-down {{
    border: none;
    padding-right: 8px;
}}
QComboBox QAbstractItemView {{
    background-color: {BG_SURFACE};
    color: {TEXT_PRIMARY};
    border: 1px solid {BORDER};
    border-radius: {RADIUS};
    selection-background-color: {ACCENT};
    outline: 0;
}}
QSpinBox::up-button, QSpinBox::down-button {{
    background-color: {BG_HOVER};
    border: none;
    width: 16px;
}}

/* ═══════════════════════════════════════════════
   BUTTONS — Base
═══════════════════════════════════════════════ */
QPushButton {{
    background-color: {BG_SURFACE};
    color: {TEXT_PRIMARY};
    border: 1px solid {BORDER};
    border-radius: {RADIUS};
    padding: 7px 16px;
    font-weight: 500;
}}
QPushButton:hover {{
    background-color: {BG_ELEVATED};
    border-color: #CBD5E1;
}}
QPushButton:pressed {{
    background-color: {BG_HOVER};
}}
QPushButton:disabled {{
    color: {TEXT_MUTED};
    border-color: {BORDER};
}}

/* ── Primary action button (class set programmatically) ── */
QPushButton[class="primary"] {{
    background-color: {ACCENT};
    color: white;
    border: none;
    font-weight: 600;
}}
QPushButton[class="primary"]:hover {{
    background-color: {ACCENT_HOVER};
}}
QPushButton[class="primary"]:pressed {{
    background-color: #3730A3;
}}

/* ── Danger button ── */
QPushButton[class="danger"] {{
    background-color: transparent;
    color: {DANGER};
    border: 1px solid {DANGER};
}}
QPushButton[class="danger"]:hover {{
    background-color: {DANGER};
    color: white;
}}

/* ── Ghost / flat button ── */
QPushButton[class="ghost"] {{
    background-color: transparent;
    border-color: transparent;
    color: {TEXT_SECONDARY};
}}
QPushButton[class="ghost"]:hover {{
    color: {TEXT_PRIMARY};
    background-color: {BG_ELEVATED};
}}

/* ── Icon-only small button ── */
QPushButton[class="icon-btn"] {{
    background-color: transparent;
    border: none;
    padding: 4px 6px;
    color: {TEXT_SECONDARY};
    font-size: 14px;
    border-radius: 6px;
}}
QPushButton[class="icon-btn"]:hover {{
    background-color: {BG_HOVER};
    color: {TEXT_PRIMARY};
}}

/* ── Pill / toggle category button (active via checked state) ── */
QPushButton[class="pill"] {{
    background-color: {BG_SURFACE};
    color: {TEXT_SECONDARY};
    border: 1px solid {BORDER};
    border-radius: 20px;
    padding: 5px 14px;
    font-size: 12px;
    font-weight: 500;
}}
QPushButton[class="pill"]:hover {{
    border-color: {ACCENT_LIGHT};
    color: {TEXT_PRIMARY};
}}
QPushButton[class="pill"]:checked {{
    background-color: {ACCENT};
    color: white;
    border-color: {ACCENT};
    font-weight: 600;
}}

/* ═══════════════════════════════════════════════
   TABLE
═══════════════════════════════════════════════ */
QTableWidget {{
    background-color: {BG_SURFACE};
    alternate-background-color: {BG_ELEVATED};
    color: {TEXT_PRIMARY};
    gridline-color: {BORDER};
    border: 1px solid {BORDER};
    border-radius: {RADIUS};
    selection-background-color: {ACCENT};
    selection-color: white;
    outline: 0;
}}
QTableWidget::item {{
    padding: 6px 8px;
    border: none;
}}
QTableWidget::item:hover {{
    background-color: {BG_ELEVATED};
}}
QTableWidget::item:selected {{
    background-color: {ACCENT};
    color: white;
}}
QHeaderView::section {{
    background-color: {BG_ELEVATED};
    color: {TEXT_SECONDARY};
    border: none;
    border-bottom: 2px solid {ACCENT};
    border-right: 1px solid {BORDER};
    padding: 8px;
    font-weight: 600;
    font-size: 11px;
    text-transform: uppercase;
    letter-spacing: 0.5px;
}}
QHeaderView::section:last {{
    border-right: none;
}}
QTableCornerButton::section {{
    background-color: {BG_ELEVATED};
    border: none;
}}

/* ═══════════════════════════════════════════════
   SCROLL BARS
═══════════════════════════════════════════════ */
QScrollBar:vertical {{
    background: {BG_BASE};
    width: 8px;
    border: none;
}}
QScrollBar::handle:vertical {{
    background: #CBD5E1;
    border-radius: 4px;
    min-height: 30px;
}}
QScrollBar::handle:vertical:hover {{
    background: #94A3B8;
}}
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {{
    height: 0;
}}
QScrollBar:horizontal {{
    background: {BG_BASE};
    height: 8px;
    border: none;
}}
QScrollBar::handle:horizontal {{
    background: #CBD5E1;
    border-radius: 4px;
    min-width: 30px;
}}
QScrollBar::handle:horizontal:hover {{
    background: #94A3B8;
}}
QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal {{
    width: 0;
}}

/* ═══════════════════════════════════════════════
   GROUP BOX
═══════════════════════════════════════════════ */
QGroupBox {{
    background-color: {BG_SURFACE};
    border: 1px solid {BORDER};
    border-radius: {RADIUS};
    margin-top: 12px;
    padding-top: 8px;
    font-weight: 600;
    color: {TEXT_SECONDARY};
}}
QGroupBox::title {{
    subcontrol-origin: margin;
    subcontrol-position: top left;
    padding: 0 8px;
    color: {TEXT_SECONDARY};
    font-size: 11px;
    letter-spacing: 0.5px;
}}

/* ═══════════════════════════════════════════════
   LABELS
═══════════════════════════════════════════════ */
QLabel {{
    color: {TEXT_PRIMARY};
    background: transparent;
}}

/* ═══════════════════════════════════════════════
   PROGRESS BAR
═══════════════════════════════════════════════ */
QProgressBar {{
    background-color: {BG_ELEVATED};
    border: none;
    border-radius: 4px;
    height: 6px;
    text-align: center;
    color: transparent;
}}
QProgressBar::chunk {{
    background-color: {ACCENT};
    border-radius: 4px;
}}

/* ═══════════════════════════════════════════════
   STATUS BAR
═══════════════════════════════════════════════ */
QStatusBar {{
    background-color: {BG_SURFACE};
    color: {TEXT_SECONDARY};
    border-top: 1px solid {BORDER};
    font-size: 11px;
    padding: 2px 8px;
}}
QStatusBar::item {{
    border: none;
}}

/* ═══════════════════════════════════════════════
   CHECKBOXES
═══════════════════════════════════════════════ */
QCheckBox {{
    color: {TEXT_PRIMARY};
    spacing: 8px;
}}
QCheckBox::indicator, QTableWidget::indicator, QAbstractItemView::indicator {{
    width: 16px;
    height: 16px;
    border: 2px solid #94A3B8;
    border-radius: 4px;
    background-color: {BG_SURFACE};
}}
QCheckBox::indicator:hover, QTableWidget::indicator:hover, QAbstractItemView::indicator:hover {{
    border: 2px solid {ACCENT};
    background-color: {BG_ELEVATED};
}}
QCheckBox::indicator:checked, QTableWidget::indicator:checked, QAbstractItemView::indicator:checked {{
    background-color: {ACCENT};
    border: 2px solid {ACCENT};
}}

/* ═══════════════════════════════════════════════
   SLIDERS
═══════════════════════════════════════════════ */
QSlider::groove:horizontal {{
    background: {BG_ELEVATED};
    height: 4px;
    border-radius: 2px;
}}
QSlider::handle:horizontal {{
    background: {ACCENT};
    width: 14px;
    height: 14px;
    border-radius: 7px;
    margin: -5px 0;
}}
QSlider::sub-page:horizontal {{
    background: {ACCENT};
    border-radius: 2px;
}}

/* ═══════════════════════════════════════════════
   TOOLTIPS
═══════════════════════════════════════════════ */
QToolTip {{
    background-color: {TEXT_PRIMARY};
    color: {BG_SURFACE};
    border: 1px solid {TEXT_PRIMARY};
    border-radius: 6px;
    padding: 5px 10px;
    font-size: 12px;
}}

/* ═══════════════════════════════════════════════
   DIALOG BUTTON BOX
═══════════════════════════════════════════════ */
QDialogButtonBox QPushButton {{
    min-width: 80px;
}}

/* ═══════════════════════════════════════════════
   MESSAGE BOX
═══════════════════════════════════════════════ */
QMessageBox {{
    background-color: {BG_SURFACE};
}}
QMessageBox QLabel {{
    color: {TEXT_PRIMARY};
}}
"""

# Aliases for backward compatibility
DARK_STYLESHEET = LIGHT_STYLESHEET

# Expose palette constants for use in Python code
COLORS = {
    "bg_base": BG_BASE,
    "bg_surface": BG_SURFACE,
    "bg_elevated": BG_ELEVATED,
    "bg_hover": BG_HOVER,
    "accent": ACCENT,
    "accent_hover": ACCENT_HOVER,
    "accent_light": ACCENT_LIGHT,
    "accent_2": ACCENT_2,
    "success": SUCCESS,
    "warning": WARNING,
    "danger": DANGER,
    "text_primary": TEXT_PRIMARY,
    "text_secondary": TEXT_SECONDARY,
    "text_muted": TEXT_MUTED,
    "border": BORDER,
    "border_focus": BORDER_FOCUS,
}

# Category accent colors (for badges and card strips)
CATEGORY_COLORS = {
    "General":       "#6366F1",
    "Work":          "#2563EB",
    "Personal":      "#059669",
    "Finance":       "#D97706",
    "Social":        "#DB2777",
    "Entertainment": "#DC2626",
    "Other":         "#475569",
}
