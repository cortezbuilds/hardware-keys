"""Local vector artwork. No device input is interpolated into the graphics."""

from PySide6.QtCore import Qt
from PySide6.QtGui import QColor, QIcon, QPainter, QPixmap
from PySide6.QtSvg import QSvgRenderer
from PySide6.QtWidgets import QWidget

MINT = "#70e5bb"
MUTED = "#a3b1bf"
AMBER = "#ffca7b"
INK = "#0b1518"

PATHS = {
    "key": "M15 3a6 6 0 1 1-2 11.65L10 18H7v3H3v-4l6.35-6.35A6 6 0 0 1 15 3Z M16 8h.1",
    "refresh": "M20 5v5h-5 M4 19v-5h5 M4.5 9a8 8 0 0 1 14.8-1L20 10 M4 14l.7 2a8 8 0 0 0 14.8-1",
    "shield": "M12 2l8 3v6q0 7-8 11-8-4-8-11V5Z M8.5 11.5l2.5 2.5 5-5",
    "sign": "M4 16L16 4q1.5-1.5 3 0l1 1q1.5 1.5 0 3L8 20l-5 1Z M14 6l4 4 M13 20h8",
    "decrypt": "M5 10h14v11H5Z M8 10V7a4 4 0 0 1 8 0 M12 14v3",
    "authenticate": "M3 11a9 9 0 0 1 18 0v3 M7 18q1-3 1-7a4 4 0 0 1 8 0q0 6 2 8 "
                    "M12 11q0 6-2 10 M4 14l-.5 1 M14 18l.9 3",
    "pass": "M21 12a9 9 0 1 1-18 0 9 9 0 0 1 18 0 M8 12l3 3 5-6",
    "fail": "M21 12a9 9 0 1 1-18 0 9 9 0 0 1 18 0 M12 7v6 M12 16.5v.1",
    "skipped": "M21 12a9 9 0 1 1-18 0 9 9 0 0 1 18 0 M8 12h8",
    "clock": "M21 12a9 9 0 1 1-18 0 9 9 0 0 1 18 0 M12 7v5l3 2",
}


def icon(name, color=MINT):
    svg = (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24">'
           f'<path fill="none" stroke="{color}" stroke-width="1.8" stroke-linecap="round" '
           f'stroke-linejoin="round" d="{PATHS[name]}"/></svg>')
    pixmap = QPixmap(72, 72)
    pixmap.fill(Qt.transparent)
    with QPainter(pixmap) as painter:
        QSvgRenderer(svg.encode()).render(painter)
    return QIcon(pixmap)


def board_svg():
    # Keep repeated plated pads and components aligned with the board plane.
    pads = "".join(f'<circle cx="{x}" cy="{y}" r="3.3" fill="#eac586"/>'
                   f'<circle cx="{x}" cy="{y}" r="1.75" fill="#102b30"/>'
                   for y in (6, 82) for x in range(10, 222, 10))
    ports = "".join(f'<g transform="translate(-10 {y})">'
                    '<rect y="4" width="32" height="23" rx="3" fill="#709097"/>'
                    '<rect width="32" height="22" rx="3" fill="url(#metal)"/>'
                    '<rect x="-2" width="7" height="22" rx="3" fill="#435b64" stroke="#eef8f9"/>'
                    '<rect y="3" width="3" height="16" rx="1.5" fill="#0d1b25"/>'
                    '<path stroke="#849ba2" stroke-width="2" d="M17 4v4m0 6v4"/></g>'
                    for y in (16, 51))
    parts = "".join(f'<rect x="{x}" y="{y}" width="6" height="3" fill="#b4c6be"/>'
                    f'<rect x="{x+1}" y="{y}" width="4" height="3" fill="#172f37"/>'
                    for y in (16, 23, 64, 71) for x in (53, 64, 75, 96, 106))
    return f"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 340 164">
    <defs>
      <linearGradient id="metal" x1="0" y1="0" x2="1" y2="1">
        <stop stop-color="#f0fcf8"/><stop offset="0.57" stop-color="#b3c9ce"/>
        <stop offset="1" stop-color="#79969e"/>
      </linearGradient>
      <linearGradient id="pcb" x1="0" y1="0" x2="1" y2="0">
        <stop stop-color="#19645c"/><stop offset="1" stop-color="#278b73"/>
      </linearGradient>
    </defs>
    <g transform="matrix(1.02 -0.28 0.63 0.8 24 76)">
      <rect x="-4" y="12" width="238" height="90" rx="8" fill="#07181b" opacity=".6"/>
      <rect x="-3" y="6" width="234" height="88" rx="6" fill="#092d30" stroke="#468677"/>
      <rect width="232" height="88" rx="6" fill="url(#pcb)" stroke="#77cfaf"/>
      <path d="M15 21h34l13 13h28l18-18h64 M15 58h22l14-14h44l15 15h40
        M31 72h45l17-17h39 M55 11l20 20h21l18-18h58 M28 33h14l26 26h21l14 14h35"
        fill="none" stroke="#58ad8d" stroke-width="1.4"/>
      {pads}{parts}{ports}
      <rect x="118" y="12" width="108" height="64" rx="3" fill="#0c3434"/>
      <path fill="none" stroke="#e5c27b" stroke-width="2.4"
        d="M196 64h7V22h6v42h6V22h6v48h-23"/>
      <rect x="120" y="16" width="76" height="56" rx="4" fill="#5b7d83"/>
      <rect x="122" y="12" width="76" height="56" rx="4" fill="url(#metal)" stroke="#d4eeee"/>
      <path d="M132 20h10m-10 4h6 M132 59h39m4 0h8" stroke="#819fa2" stroke-width="2"/>
      <text x="132" y="44" font-family="DejaVu Sans" font-size="11" font-weight="bold"
            fill="#3c545d">ESP32-S3</text>
      <rect x="60" y="34" width="22" height="20" rx="2" fill="#0e222c" stroke="#658481"/>
      <circle cx="65" cy="39" r="1.8" fill="#789894"/>
      <rect x="90" y="34" width="18" height="21" rx="2" fill="#1b3640"/>
      <rect x="93" y="36" width="13" height="15" rx="2" fill="#5c797a"/>
      <circle cx="100" cy="44" r="5" fill="#101e2b"/>
      <circle cx="40" cy="43" r="8" fill="#6efac5" opacity=".35"/>
      <circle cx="40" cy="43" r="3.5" fill="#b1ffda"/>
    </g></svg>""".encode()


class Board(QWidget):
    def __init__(self):
        super().__init__()
        self.setFixedSize(308, 148)
        self.drawing = QSvgRenderer(board_svg())

    def paintEvent(self, event):
        with QPainter(self) as painter:
            painter.setRenderHint(QPainter.Antialiasing)
            painter.setPen(Qt.NoPen)
            painter.setBrush(QColor("#34615c"))
            for y in range(12, self.height(), 16):
                for x in range(4, self.width(), 16):
                    painter.drawEllipse(x, y, 2, 2)
            if not self.isEnabled():
                painter.setOpacity(0.38)
            self.drawing.render(painter)
