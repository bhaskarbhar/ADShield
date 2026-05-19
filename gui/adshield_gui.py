import sys

from PyQt5.QtWidgets import (
    QApplication,
    QWidget,
    QLabel,
    QPushButton,
    QVBoxLayout
)
from PyQt5.QtGui import QPixmap, QFont
from PyQt5.QtCore import Qt


class LandingPage(QWidget):

    def __init__(self):
        super().__init__()

        self.setWindowTitle("ADShield - Active Directory Security Scanner")
        self.setGeometry(400, 200, 900, 600)
        self.setMinimumSize(800, 500)

        self.setStyleSheet("""
            QWidget {
                background-color: #000000;
                color: #ffffff;
                font-family: "Segoe UI", -apple-system, BlinkMacSystemFont, Roboto, Arial, sans-serif;
            }

            QPushButton {
                background-color: #2563eb;
                color: #ffffff;
                border-radius: 8px;
                padding: 14px 28px;
                font-size: 16px;
                font-weight: bold;
                border: 1px solid #3b82f6;
            }

            QPushButton:hover {
                background-color: #3b82f6;
                border: 1px solid #60a5fa;
            }

            QPushButton:pressed {
                background-color: #1d4ed8;
                border: 1px solid #2563eb;
            }

            QLabel#titleLabel {
                font-size: 42px;
                font-weight: 800;
                color: #ffffff;
                letter-spacing: 1px;
            }

            QLabel#subtitleLabel {
                font-size: 18px;
                color: #94a3b8;
                letter-spacing: 0.5px;
            }
        """)

        main_layout = QVBoxLayout()
        main_layout.setSpacing(15)
        main_layout.setContentsMargins(40, 40, 40, 40)
        main_layout.setAlignment(Qt.AlignCenter)

        # Logo
        logo = QLabel()
        pixmap = QPixmap("assets/adshield_logo.png")
        if not pixmap.isNull():
            logo.setPixmap(pixmap.scaled(280, 280, Qt.KeepAspectRatio, Qt.SmoothTransformation))
        else:
            logo.setText("[Logo Missing]")
            logo.setStyleSheet("color: red; font-size: 20px;")
        logo.setAlignment(Qt.AlignCenter)

        # Title
        title = QLabel("ADShield")
        title.setObjectName("titleLabel")
        title.setAlignment(Qt.AlignCenter)

        # Subtitle
        subtitle = QLabel("Active Directory Security Scanner")
        subtitle.setObjectName("subtitleLabel")
        subtitle.setAlignment(Qt.AlignCenter)

        # Button
        dashboard_btn = QPushButton("Enter Dashboard")
        dashboard_btn.setCursor(Qt.PointingHandCursor)
        dashboard_btn.setFixedWidth(240)
        dashboard_btn.clicked.connect(self.open_dashboard)

        main_layout.addStretch(1)
        main_layout.addWidget(logo)
        main_layout.addSpacing(10)
        main_layout.addWidget(title)
        main_layout.addWidget(subtitle)
        main_layout.addSpacing(40)
        main_layout.addWidget(dashboard_btn, alignment=Qt.AlignCenter)
        main_layout.addStretch(1)

        self.setLayout(main_layout)

    def open_dashboard(self):
        print("Dashboard will open here later")


if __name__ == "__main__":

    app = QApplication(sys.argv)

    window = LandingPage()
    window.show()

    sys.exit(app.exec_())