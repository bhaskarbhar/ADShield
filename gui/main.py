import sys
from PyQt5.QtWidgets import QApplication, QStackedWidget
from PyQt5.QtGui import QFont
from landing_page import LandingPage
from dashboard import DashboardPage


class AppController(QStackedWidget):

    def __init__(self):
        super().__init__()

        self.landing = LandingPage()
        self.dashboard = DashboardPage()

        self.addWidget(self.landing)
        self.addWidget(self.dashboard)

        self.setCurrentWidget(self.landing)

        # Connect button
        self.landing.open_dashboard = self.go_to_dashboard

    def go_to_dashboard(self):
        self.setCurrentWidget(self.dashboard)


if __name__ == "__main__":

    app = QApplication(sys.argv)

    window = AppController()
    window.setWindowTitle("ADShield")
    window.resize(1000, 650)
    window.showMaximized()

    sys.exit(app.exec_())
