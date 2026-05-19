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
        self.setAttribute(Qt.WA_StyledBackground, True)
        self.setObjectName("landingPage")

        self.setStyleSheet("""
            #landingPage {
                background-color: qlineargradient(x1: 0, y1: 0, x2: 0, y2: 1, 
                                                  stop: 0 #0f172a, stop: 1 #020617);
            }

            QLabel {
                background-color: transparent;
                color: #ffffff;
                font-family: "Segoe UI", Arial, sans-serif;
            }

            QPushButton {
                background-color: #3b82f6;
                color: #ffffff;
                border-radius: 10px;
                padding: 16px 50px;
                font-size: 20px;
                font-weight: bold;
                border: none;
            }

            QPushButton:hover {
                background-color: #60a5fa;
            }

            QPushButton:pressed {
                background-color: #2563eb;
            }

            QLabel#subtitleLabel {
                font-size: 24px;
                color: #94a3b8;
                letter-spacing: 2px;
                font-weight: 500;
            }
        """)

        main_layout = QVBoxLayout()
        main_layout.setSpacing(25)
        main_layout.setContentsMargins(40, 40, 40, 40)
        main_layout.setAlignment(Qt.AlignCenter)

        # Logo
        logo = QLabel()
        pixmap = QPixmap("assets/adshield_logo.png")
        if not pixmap.isNull():
            logo.setPixmap(pixmap.scaled(350, 350, Qt.KeepAspectRatio, Qt.SmoothTransformation))
        else:
            logo.setText("[Logo Missing]")
            logo.setStyleSheet("color: red; font-size: 20px;")
        logo.setAlignment(Qt.AlignCenter)

        # Subtitle
        subtitle = QLabel("Active Directory Security Scanner")
        subtitle.setObjectName("subtitleLabel")
        subtitle.setAlignment(Qt.AlignCenter)

        # Button
        dashboard_btn = QPushButton("Enter Dashboard")
        dashboard_btn.setCursor(Qt.PointingHandCursor)
        dashboard_btn.setFixedWidth(300)
        dashboard_btn.clicked.connect(lambda: self.open_dashboard())

        main_layout.addStretch(1)
        main_layout.addWidget(logo)
        main_layout.addSpacing(10)
        main_layout.addWidget(subtitle)
        main_layout.addSpacing(50)
        main_layout.addWidget(dashboard_btn, alignment=Qt.AlignCenter)
        main_layout.addStretch(1)

        self.setLayout(main_layout)

    def open_dashboard(self):
        print("Dashboard will open here later")
