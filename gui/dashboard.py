from PyQt5.QtWidgets import (
    QWidget, QLabel, QVBoxLayout, QHBoxLayout, QPushButton, QFrame,
    QFileDialog, QMessageBox, QApplication, QTableWidget, QTableWidgetItem, QHeaderView, QLineEdit, QProgressBar,
    QDialog, QFormLayout, QDialogButtonBox, QStackedWidget, QGridLayout, QComboBox, QScrollArea
)
import os
import sys
import json
import time
import base64
import subprocess
import re
from datetime import datetime
from PyQt5.QtGui import QFont, QPainter, QPen, QColor, QBrush, QPolygonF
from PyQt5.QtWebEngineWidgets import QWebEngineView
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from PyQt5.QtCore import Qt, QThread, pyqtSignal, QRectF, QPointF, QUrl
from core import pipeline, html_report_generator, report_normalizer_gui as report_normalizer, triage_engine

class AttackPathGraphWeb(QWebEngineView):
    def __init__(self, attack_paths, parent=None):
        super().__init__(parent)
        self.setMinimumHeight(400)
        
        elements = []
        nodes_added = set()
        
        def add_node(nid, label, ntype, risk, desc):
            if nid not in nodes_added:
                elements.append({
                    "data": {"id": nid, "label": label, "type": ntype, "risk": risk, "desc": desc}
                })
                nodes_added.add(nid)
            else:
                if ntype == "target":
                    for el in elements:
                        if el["data"]["id"] == nid and el["data"]["type"] != "source":
                            el["data"]["type"] = "target"
                            el["data"]["risk"] = risk
                            el["data"]["desc"] = desc
                            
        def add_edge(src, dst, label):
            eid = f"{src}->{dst}"
            if not any(el.get("data", {}).get("id") == eid for el in elements):
                elements.append({
                    "data": {"id": eid, "source": src, "target": dst, "label": label}
                })

        for p in attack_paths:
            source = p.get("sam_account_name", "UNKNOWN")
            evidence = p.get("evidence", [])
            
            add_node(source, source, "source", "Compromised", "Initial entry point account.")
            
            prev_node = source
            has_privesc = False
            
            for i, eid in enumerate(evidence):
                if eid == "KR-01":
                    label = "Kerberoastable"
                    ntype = "technique"
                    edge_label = "Has SPN"
                    desc = "Service Principal Name exposed to offline cracking."
                    risk = "High"
                elif eid == "PP-02":
                    label = "Weak Password"
                    ntype = "technique"
                    edge_label = "Known Weakness"
                    desc = "Password fails complexity requirements."
                    risk = "High"
                elif eid == "PP-05":
                    label = "Non-Expiring Password"
                    ntype = "technique"
                    edge_label = "Password Never Expires"
                    desc = "Account password does not expire."
                    risk = "Medium"
                elif eid == "PA-01":
                    label = "Privileged Account"
                    ntype = "privesc"
                    edge_label = "Elevated Rights"
                    desc = "Account possesses high privileges."
                    risk = "Critical"
                    has_privesc = True
                elif eid == "PA-04":
                    label = "Privileged Service"
                    ntype = "privesc"
                    edge_label = "Runs As Privileged"
                    desc = "Service account with high privileges."
                    risk = "Critical"
                    has_privesc = True
                elif eid in ["SU-01", "SC-01"]:
                    label = "Inactive Account"
                    ntype = "technique"
                    edge_label = "Inactive + Privileged" if has_privesc else "Dormant"
                    desc = "Account is inactive but still enabled."
                    risk = "Medium"
                elif eid in ["SA-01", "SA-02", "SA-04"]:
                    label = "Exposed Service"
                    ntype = "technique"
                    edge_label = "Direct Access"
                    desc = "Service is exposed or has known credential weakness."
                    risk = "High"
                else:
                    from core.triage_engine import ID_TAG_MAP
                    label = ID_TAG_MAP.get(eid, eid)
                    ntype = "technique"
                    edge_label = "Leads To"
                    desc = "Exploitable condition."
                    risk = "Medium"
                    
                node_id = f"{label}_{eid}"
                add_node(node_id, label, ntype, risk, desc)
                add_edge(prev_node, node_id, edge_label)
                prev_node = node_id
                
            if p.get("severity", "INFO") == "CRITICAL" or has_privesc:
                target_id = "domain_admin"
                add_node(target_id, "Domain Admin", "target", "Critical", "Full domain compromise / Tier-0 Access.")
                
                final_edge_label = "Member of Domain Admins" if has_privesc else "Domain Compromise"
                add_edge(prev_node, target_id, final_edge_label)

        base_dir = os.path.dirname(os.path.abspath(__file__))
        cyto_path = os.path.join(base_dir, "assets", "cytoscape.min.js").replace('\\', '/')
        dagre_js = os.path.join(base_dir, "assets", "dagre.min.js").replace('\\', '/')
        cyto_dagre = os.path.join(base_dir, "assets", "cytoscape-dagre.min.js").replace('\\', '/')
        
        html = f"""
        <!DOCTYPE html>
        <html>
        <head>
            <script src="file:///{cyto_path}"></script>
            <script src="file:///{dagre_js}"></script>
            <script src="file:///{cyto_dagre}"></script>
            <style>
                body {{ background-color: #0B1121; margin: 0; padding: 0; overflow: hidden; font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif; }}
                #cy {{ width: 100vw; height: 100vh; display: block; }}
                #tooltip {{
                    position: absolute;
                    display: none;
                    background: rgba(15, 23, 42, 0.95);
                    border: 1px solid #3b82f6;
                    border-radius: 8px;
                    color: #e2e8f0;
                    padding: 12px;
                    pointer-events: none;
                    z-index: 10;
                    font-size: 13px;
                    box-shadow: 0 10px 15px -3px rgba(0, 0, 0, 0.5), 0 4px 6px -2px rgba(0, 0, 0, 0.3);
                    min-width: 200px;
                }}
                .tooltip-title {{ font-size: 15px; font-weight: bold; color: white; margin-bottom: 5px; border-bottom: 1px solid #334155; padding-bottom: 5px; }}
                .tooltip-row {{ margin-top: 4px; }}
                .badge {{ padding: 2px 6px; border-radius: 4px; font-size: 11px; font-weight: bold; color: #0B1121; display: inline-block; }}
            </style>
        </head>
        <body>
            <div id="cy"></div>
            <div id="tooltip"></div>
            <script>
                document.addEventListener('DOMContentLoaded', function() {{
                    var elements = {json.dumps(elements)};
                    
                    var cy = cytoscape({{
                        container: document.getElementById('cy'),
                        elements: elements,
                        style: [
                            {{
                                selector: 'node',
                                style: {{
                                    'label': 'data(label)',
                                    'color': '#f8fafc',
                                    'text-valign': 'bottom',
                                    'text-halign': 'center',
                                    'text-margin-y': '8px',
                                    'font-size': '13px',
                                    'font-weight': 'bold',
                                    'text-outline-width': 2,
                                    'text-outline-color': '#0f172a',
                                    'width': 35,
                                    'height': 35,
                                    'background-color': function(ele) {{
                                        var type = ele.data('type');
                                        if (type === 'source') return '#22c55e'; 
                                        if (type === 'target') return '#ef4444'; 
                                        if (type === 'privesc') return '#f97316'; 
                                        return '#eab308'; 
                                    }},
                                    'border-width': 2,
                                    'border-color': '#ffffff'
                                }}
                            }},
                            {{
                                selector: 'edge',
                                style: {{
                                    'label': 'data(label)',
                                    'color': '#94a3b8',
                                    'font-size': '11px',
                                    'text-background-opacity': 1,
                                    'text-background-color': '#0B1121',
                                    'text-background-padding': '2px',
                                    'text-rotation': 'autorotate',
                                    'text-margin-y': -10,
                                    'width': 2,
                                    'line-color': '#475569',
                                    'target-arrow-color': '#475569',
                                    'target-arrow-shape': 'triangle',
                                    'curve-style': 'bezier',
                                    'arrow-scale': 1.2
                                }}
                            }},
                            {{
                                selector: '.highlighted',
                                style: {{
                                    'background-color': '#3b82f6',
                                    'line-color': '#3b82f6',
                                    'target-arrow-color': '#3b82f6',
                                    'color': '#60a5fa',
                                    'transition-property': 'background-color, line-color, target-arrow-color, color',
                                    'transition-duration': '0.3s',
                                    'width': 4,
                                    'text-shadow-blur': 10,
                                    'text-shadow-color': '#3b82f6',
                                    'text-shadow-opacity': 1
                                }}
                            }},
                            {{
                                selector: '.highlighted-node',
                                style: {{
                                    'border-color': '#60a5fa',
                                    'border-width': 4,
                                    'box-shadow': '0 0 15px #3b82f6'
                                }}
                            }},
                            {{
                                selector: '.dimmed',
                                style: {{
                                    'opacity': 0.1,
                                    'transition-property': 'opacity',
                                    'transition-duration': '0.3s'
                                }}
                            }}
                        ],
                        layout: {{
                            name: 'dagre',
                            rankDir: 'LR',
                            nodeSep: 60,
                            edgeSep: 40,
                            rankSep: 120,
                            animate: true
                        }}
                    }});

                    var tooltip = document.getElementById('tooltip');
                    
                    function getColor(type) {{
                        if (type === 'source') return '#22c55e';
                        if (type === 'target') return '#ef4444';
                        if (type === 'privesc') return '#f97316';
                        return '#eab308';
                    }}

                    cy.on('mouseover', 'node', function(event) {{
                        var node = event.target;
                        var d = node.data();
                        var bg = getColor(d.type);
                        
                        var html = "<div class='tooltip-title'>" + d.label + "</div>";
                        html += "<div class='tooltip-row'><b>Type:</b> <span class='badge' style='background-color:" + bg + "'>" + d.type.toUpperCase() + "</span></div>";
                        html += "<div class='tooltip-row'><b>Risk:</b> " + d.risk + "</div>";
                        html += "<div class='tooltip-row' style='margin-top: 8px; color: #cbd5e1; font-style: italic; max-width: 250px;'>" + d.desc + "</div>";
                        
                        tooltip.innerHTML = html;
                        tooltip.style.display = 'block';
                    }});
                    
                    cy.on('mousemove', 'node', function(event) {{
                        tooltip.style.left = event.originalEvent.clientX + 15 + 'px';
                        tooltip.style.top = event.originalEvent.clientY + 15 + 'px';
                    }});
                    
                    cy.on('mouseout', 'node', function(event) {{
                        tooltip.style.display = 'none';
                    }});

                    cy.on('tap', 'node', function(e) {{
                        var sel = e.target;
                        cy.elements().removeClass('highlighted highlighted-node dimmed');
                        
                        var predecessors = sel.predecessors();
                        var successors = sel.successors();
                        
                        var pathEdges = predecessors.edges().union(successors.edges());
                        var pathNodes = predecessors.nodes().union(successors.nodes()).union(sel);
                        
                        cy.elements().not(pathEdges).not(pathNodes).addClass('dimmed');
                        pathEdges.addClass('highlighted');
                        pathNodes.addClass('highlighted-node');
                    }});

                    cy.on('tap', function(e) {{
                        if (e.target === cy) {{
                            cy.elements().removeClass('highlighted highlighted-node dimmed');
                        }}
                    }});
                }});
            </script>
        </body>
        </html>
        """
        
        self.setHtml(html, QUrl(f"file:///{base_dir}/"))

class PipelineWorker(QThread):
    progress_signal = pyqtSignal(str, int)
    finished_signal = pyqtSignal(dict)
    error_signal = pyqtSignal(str)

    def __init__(self, folder_path):
        super().__init__()
        self.folder_path = folder_path
        self.is_automated = False

    def run(self):
        try:
            # We call the pipeline and pass a lambda that emits the signal
            report = pipeline.run_pipeline(self.folder_path, lambda msg, pct: self.progress_signal.emit(msg, pct), is_automated=self.is_automated)
            time.sleep(0.5) # tiny wait at 100% just to see the bar complete
            self.finished_signal.emit(report)
        except Exception as e:
            self.error_signal.emit(str(e))

class AutoScanWorker(QThread):
    progress_signal = pyqtSignal(str, int)
    finished_signal = pyqtSignal(dict)
    error_signal = pyqtSignal(str)

    def __init__(self, server_ip, username, password):
        super().__init__()
        self.server_ip = server_ip
        self.username = username
        self.password = password
        self.is_automated = True

    def run(self):
        full_output = []
        try:
            # Phase 1: Setup Workspace & Collect remotely
            base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
            timestamp = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
            local_out_dir = os.path.join(base_dir, f"output_{timestamp}")
            os.makedirs(local_out_dir, exist_ok=True)
            
            script_path = os.path.join(base_dir, "adshield_collector.ps1")
            self.progress_signal.emit(f"Connecting to {self.server_ip} via WinRM...", 5)
            
            ps_script = f"""
$ErrorActionPreference = 'Stop'
try {{
    $securePassword = ConvertTo-SecureString '{self.password}' -AsPlainText -Force
    $cred = New-Object System.Management.Automation.PSCredential ('{self.username}', $securePassword)

    Write-Output "Running Collector In-Memory via WinRM on {self.server_ip}..."
    Invoke-Command -ComputerName '{self.server_ip}' -Credential $cred -FilePath '{script_path}' -ArgumentList @('{self.server_ip}', '{self.username}', '{self.password}')

    Write-Output "Retrieving artifacts via WinRM tunnel..."
    $remoteFiles = Invoke-Command -ComputerName '{self.server_ip}' -Credential $cred -ScriptBlock {{ 
        Get-ChildItem "C:\\ADShield\\output" -File | ForEach-Object {{
            [PSCustomObject]@{{
                Name = $_.Name
                Base64Content = [Convert]::ToBase64String([System.IO.File]::ReadAllBytes($_.FullName))
            }}
        }}
    }}

    foreach ($rf in $remoteFiles) {{
        $localPath = Join-Path "{local_out_dir}" $rf.Name
        [System.IO.File]::WriteAllBytes($localPath, [Convert]::FromBase64String($rf.Base64Content))
        Write-Output "  -> Pulled $($rf.Name)"
    }}

    Write-Output "Cleaning up artifacts on Domain Controller..."
    Invoke-Command -ComputerName '{self.server_ip}' -Credential $cred -ScriptBlock {{ 
        if (Test-Path 'C:\\ADShield') {{ Remove-Item -Path 'C:\\ADShield' -Recurse -Force }}
    }}

    Write-Output "Retrieval Complete! Parsing JSON data..."
}} catch {{
    # Extract just the message for cleaner UI
    $msg = $_.Exception.Message
    if (!$msg) {{ $msg = $_.ToString() }}
    Write-Output "Remote Error: $msg"
    exit 1
}}
"""
            
            encoded_bytes = ps_script.encode('utf-16-le')
            encoded_str = base64.b64encode(encoded_bytes).decode('utf-8')
            
            cmd = ["powershell", "-ExecutionPolicy", "Bypass", "-NoProfile", "-EncodedCommand", encoded_str]
            
            # CREATE_NO_WINDOW flag to hide console on Windows
            CREATE_NO_WINDOW = 0x08000000
            process = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, creationflags=CREATE_NO_WINDOW)
            
            pct = 10
            for line in process.stdout:
                line = line.strip()
                if not line: continue
                
                # Check for our marked remote error
                if "Remote Error:" in line:
                    full_output.append(line)
                    break
                    
                full_output.append(line)
                
                # Clean up CLIXML PowerShell streams for the UI
                display_line = line
                # Strongly filter out broken WinRM tags from progress view
                if "PSHOSTFORWARDED" in display_line or "<Obj" in display_line or "Obj>" in display_line or display_line.startswith("<"):
                    match = re.search(r'<ToString>\s*(.*?)\s*</ToString>', display_line)
                    if match:
                        display_line = match.group(1).replace("&gt;", ">").replace("&amp;", "&").replace("&lt;", "<")
                    else:
                        continue # Skip unparseable XML noise
                
                # Exclude any other remaining junk
                if "{" in display_line and "}" in display_line and "Write-Host" in display_line:
                    continue
                
                # Gently increment progress bar on each new log line
                if pct < 85: pct += 2
                self.progress_signal.emit(display_line, min(pct, 85))
                
            process.wait()
            
            if process.returncode != 0:
                # Find the line starting with Remote Error:
                remote_err = next((l for l in full_output if "Remote Error:" in l), "Unknown error / WinRM connection lost.")
                raise Exception(f"Scanning Failed.\\n\\n{remote_err}")
            
            # Clear sensitive info from memory
            self.password = None
            
            self.progress_signal.emit("Analyzing Collected Data...", 90)
            report = pipeline.run_pipeline(local_out_dir, lambda msg, p: self.progress_signal.emit(msg, 90 + int(p*0.1)), is_automated=self.is_automated)
            
            self.progress_signal.emit("Complete!", 100)
            time.sleep(0.5)
            self.finished_signal.emit(report)

        except Exception as e:
            self.error_signal.emit(str(e))

class CredentialsDialog(QDialog):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Target AD Credentials")
        self.setMinimumWidth(400)
        
        self.setStyleSheet("""
            QDialog {
                background-color: #0f172a;
                color: #ffffff;
            }
            QLabel { color: #ffffff; font-weight: bold; font-family: "Segoe UI"; }
            QLineEdit {
                background-color: #1e293b;
                color: #ffffff;
                border: 1px solid #334155;
                border-radius: 6px;
                padding: 8px;
                font-family: "Segoe UI";
            }
            QLineEdit:focus { border: 1px solid #3b82f6; }
            QPushButton {
                background-color: #2563eb;
                color: white;
                border-radius: 6px;
                padding: 8px 16px;
                font-weight: bold;
                font-family: "Segoe UI";
                border: none;
            }
            QPushButton:hover { background-color: #3b82f6; }
        """)

        layout = QVBoxLayout()
        form = QFormLayout()
        
        self.ip_input = QLineEdit()
        self.ip_input.setPlaceholderText("e.g. 192.168.1.100 or dc01.local")
        
        self.user_input = QLineEdit()
        self.user_input.setPlaceholderText("DOMAIN\\\\Administrator")
        
        self.pass_input = QLineEdit()
        self.pass_input.setEchoMode(QLineEdit.Password)
        
        form.addRow("Domain Controller IP:", self.ip_input)
        form.addRow("Username:", self.user_input)
        form.addRow("Password:", self.pass_input)
        
        layout.addLayout(form)
        
        buttons = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel)
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        
        # Override button styles slightly
        buttons.button(QDialogButtonBox.Cancel).setStyleSheet("background-color: #475569;")
        
        layout.addSpacing(10)
        layout.addWidget(buttons)
        self.setLayout(layout)

    def get_credentials(self):
        return self.ip_input.text().strip(), self.user_input.text().strip(), self.pass_input.text()


class ClickableCard(QFrame):
    clicked = pyqtSignal()
    def mousePressEvent(self, event):
        self.clicked.emit()


class ObjectExplorerDialog(QDialog):
    def __init__(self, obj_type, data_list, parent=None):
        super().__init__(parent)
        self.setWindowTitle(f"Object Explorer - {obj_type.capitalize()} ({len(data_list)})")
        self.setMinimumSize(850, 500)
        self.setStyleSheet("""
            QDialog { background-color: #0c1120; color: #ffffff; font-family: "Segoe UI"; }
            QLabel { color: #ffffff; font-weight: bold; }
        """)
        
        layout = QVBoxLayout(self)
        title = QLabel(f"{obj_type.capitalize()} ({len(data_list)})")
        title.setFont(QFont("Arial", 14, QFont.Bold))
        title.setStyleSheet("color: #94a3b8;")
        layout.addWidget(title)
        
        table = QTableWidget()
        table.setColumnCount(3)
        table.setHorizontalHeaderLabels(["NAME", "STATUS/TAGS", "DESCRIPTION"])
        table.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeToContents)
        
        table.setShowGrid(False)
        table.setAlternatingRowColors(True)
        table.verticalHeader().setVisible(False)
        table.verticalHeader().setDefaultSectionSize(40)
        table.setSelectionBehavior(QTableWidget.SelectRows)
        table.setEditTriggers(QTableWidget.NoEditTriggers)
        
        table.setStyleSheet("""
            QTableWidget {
                background-color: transparent;
                alternate-background-color: #12182b;
                color: #e2e8f0;
                border: none;
                selection-background-color: #1e293b;
                selection-color: white;
                font-size: 13px;
                outline: 0;
            }
            QHeaderView::section {
                background-color: transparent;
                color: #64748b;
                padding: 10px;
                font-weight: bold;
                border: none;
                border-bottom: 2px solid #1e293b;
                font-size: 12px;
                text-align: left;
            }
            QTableWidget::item {
                padding: 10px 5px;
                border-bottom: 1px solid #1e293b;
            }
            QScrollBar:vertical {
                background: #0c1120;
                width: 12px;
                margin: 0px;
            }
            QScrollBar::handle:vertical {
                background: #334155;
                min-height: 20px;
                border-radius: 6px;
                margin: 2px;
            }
        """)
        
        table.setRowCount(len(data_list))
        for i, obj in enumerate(data_list):
            # Handle different key names across AD object JSONs
            name = (obj.get("GroupName") or 
                    obj.get("SamAccountName") or 
                    obj.get("Name") or 
                    "Unknown")
            name = str(name).upper()
            
            desc = str(obj.get("Description", "") or "")
            if desc == "None": desc = ""
            
            tags = []
            if obj.get("Enabled") is False:
                tags.append("DISABLED")
            if "administrators" in str(obj.get("MemberOf", "")).lower() or (obj_type == "groups" and "admin" in name.lower()):
                tags.append("ADMIN")
            
            table.setItem(i, 0, QTableWidgetItem(name))
            
            tag_widget = QWidget()
            tl = QHBoxLayout(tag_widget)
            tl.setContentsMargins(5,0,0,0)
            tl.setAlignment(Qt.AlignLeft | Qt.AlignVCenter)
            for t in tags:
                lbl = QLabel(t)
                lbl.setFont(QFont("Arial", 8, QFont.Bold))
                if t == "DISABLED":
                    lbl.setStyleSheet("background-color: #334155; color: #94a3b8; border-radius: 4px; padding: 3px 6px; margin-right: 4px;")
                elif t == "ADMIN":
                    lbl.setStyleSheet("background-color: #7f1d1d; color: #fca5a5; border-radius: 4px; padding: 3px 6px; margin-right: 4px;")
                tl.addWidget(lbl)
            table.setCellWidget(i, 1, tag_widget)
            
            table.setItem(i, 2, QTableWidgetItem(desc))
            
        layout.addWidget(table)


class DashboardPage(QWidget):

    def __init__(self):
        super().__init__()

        self.setWindowTitle("ADShield Dashboard")
        self.setMinimumSize(1000, 600)
        self.setAttribute(Qt.WA_StyledBackground, True)
        self.current_report = None

        self.setStyleSheet("""
            QWidget {
                background-color: #000000;
                color: #ffffff;
                font-family: "Segoe UI";
            }

            #sidebarFrame {
                background-color: #0B1121;
                border-right: 1px solid #1e293b;
            }

            #contentContainer {
                background-color: #000000;
            }

            QLabel {
                background-color: transparent;
                padding: 0px;
                border: none;
            }

            .QFrame {
                background-color: #0f172a;
                border-radius: 10px;
                padding: 15px;
            }

            QPushButton {
                background-color: #2563eb;
                border-radius: 8px;
                padding: 10px;
                font-size: 16px;
                font-weight: bold;
                border: none;
            }

            QPushButton:hover {
                background-color: #3b82f6;
            }
        """)

        main_layout = QHBoxLayout()
        main_layout.setContentsMargins(0, 0, 0, 0)
        main_layout.setSpacing(0)

        # Sidebar Frame
        sidebar_frame = QFrame()
        sidebar_frame.setObjectName("sidebarFrame")
        sidebar_frame.setFixedWidth(300)

        sidebar = QVBoxLayout(sidebar_frame)
        sidebar.setContentsMargins(20, 40, 20, 40)
        sidebar.setSpacing(15)

        title = QLabel("ADShield")
        title.setFont(QFont("Arial", 28, QFont.Bold))
        title.setStyleSheet("color: #ffffff; border: none; background-color: transparent;")

        btn_dashboard = QPushButton("Dashboard")
        btn_dashboard.clicked.connect(self.show_action_cards)
        
        btn_scan = QPushButton("Run Scan")
        btn_scan.clicked.connect(self.run_scan)

        # Make buttons taller
        for btn in [btn_dashboard, btn_scan]:
            btn.setMinimumHeight(45)

        sidebar.addWidget(title)
        sidebar.addSpacing(40)
        sidebar.addWidget(btn_dashboard)
        sidebar.addWidget(btn_scan)

        self.btn_triage = QPushButton("Triage Centre")
        self.btn_triage.setMinimumHeight(45)
        self.btn_triage.clicked.connect(self.show_triage_centre)
        sidebar.addWidget(self.btn_triage)

        sidebar.addStretch()

        # Main Content Container
        content_container = QFrame()
        content_container.setObjectName("contentContainer")
        self.content = QVBoxLayout(content_container)
        self.content.setContentsMargins(60, 60, 60, 60)

        main_layout.addWidget(sidebar_frame)
        main_layout.addWidget(content_container, 1)

        self.setLayout(main_layout)

        self.show_action_cards()

    def clear_content(self):
        # Remove all items from self.content layout
        while self.content.count():
            item = self.content.takeAt(0)
            if item.widget():
                item.widget().deleteLater()
            elif item.layout():
                self.clear_layout(item.layout())

    def clear_layout(self, layout):
        while layout.count():
            item = layout.takeAt(0)
            if item.widget():
                item.widget().deleteLater()
            elif item.layout():
                self.clear_layout(item.layout())

    def show_action_cards(self):

        self.clear_content()

        container = QVBoxLayout()
        container.setSpacing(30)
        container.setAlignment(Qt.AlignCenter)

        # -------- Card Style --------
        card_style = """
            #actionCard {
                background-color: #0f172a;
                border-radius: 12px;
                padding: 30px;
            }
            #actionCard:hover {
                border: 2px solid #2563eb;
            }
        """

        # -------- Card 1 --------
        card1 = QFrame()
        card1.setObjectName("actionCard")
        card1.setFixedSize(700, 180)
        card1.setStyleSheet(card_style)

        layout1 = QVBoxLayout()

        title1 = QLabel("Generate from Manual Output")
        title1.setFont(QFont("Arial", 22, QFont.Bold))

        desc1 = QLabel("Use collected JSON files to generate a full ADShield report")
        desc1.setFont(QFont("Arial", 12))
        desc1.setStyleSheet("color: #94a3b8")

        layout1.addWidget(title1)
        layout1.addWidget(desc1)

        card1.setLayout(layout1)
        card1.mousePressEvent = lambda event: self.generate_report()

        # -------- Card 2 --------
        card2 = QFrame()
        card2.setObjectName("actionCard")
        card2.setFixedSize(700, 180)
        card2.setStyleSheet(card_style)

        layout2 = QVBoxLayout()

        title2 = QLabel("Run Scan")
        title2.setFont(QFont("Arial", 22, QFont.Bold))

        desc2 = QLabel("Automatically collect and analyze Active Directory data")
        desc2.setFont(QFont("Arial", 12))
        desc2.setStyleSheet("color: #94a3b8")

        layout2.addWidget(title2)
        layout2.addWidget(desc2)

        card2.setLayout(layout2)
        card2.mousePressEvent = lambda event: self.run_scan()

        # -------- Add to layout --------
        container.addWidget(card1)
        container.addWidget(card2)

        self.content.addLayout(container)

    def generate_report(self):
        folder_path = QFileDialog.getExistingDirectory(self, "Select Output Folder")
        if not folder_path:
            return
            
        self.show_loading_screen()

        self.worker = PipelineWorker(folder_path)
        self.worker.progress_signal.connect(self.update_loading_progress)
        self.worker.finished_signal.connect(self.on_pipeline_success)
        self.worker.error_signal.connect(self.on_pipeline_error)
        self.worker.start()

    def show_loading_screen(self):
        self.clear_content()

        loading_container = QVBoxLayout()
        loading_container.setSpacing(20)
        loading_container.setAlignment(Qt.AlignCenter)

        self.loading_label = QLabel("Initializing Analysis...")
        self.loading_label.setFont(QFont("Arial", 18, QFont.Bold))
        self.loading_label.setAlignment(Qt.AlignCenter)

        self.progress_bar = QProgressBar()
        self.progress_bar.setRange(0, 100)
        self.progress_bar.setValue(0)
        self.progress_bar.setTextVisible(True)
        self.progress_bar.setFixedSize(500, 30)
        self.progress_bar.setStyleSheet("""
            QProgressBar {
                border: 2px solid #334155;
                border-radius: 10px;
                text-align: center;
                background-color: #0f172a;
                font-weight: bold;
                color: white;
            }
            QProgressBar::chunk {
                background-color: #3b82f6;
                border-radius: 8px;
            }
        """)

        loading_container.addWidget(self.loading_label, alignment=Qt.AlignCenter)
        loading_container.addWidget(self.progress_bar, alignment=Qt.AlignCenter)

        self.content.addLayout(loading_container)

    def update_loading_progress(self, msg, pct):
        self.loading_label.setText(msg)
        self.progress_bar.setValue(pct)

    def on_pipeline_success(self, report):
        self.current_report = report
        self.show_dashboard(report)

    def on_pipeline_error(self, error_msg):
        QMessageBox.critical(self, "Pipeline Error", error_msg)
        self.show_action_cards()

    def show_dashboard(self, report):
        # We now use the unified rich dashboard for both manual and automated paths
        self.show_automated_dashboard(report)

    def show_manual_dashboard(self, report):
        self.clear_content()

        overall_risk = report.get("overall_risk", {})
        score = overall_risk.get("score", 0)
        severity = overall_risk.get("severity", "INFO")
        
        summary = report.get("summary", {})

        self.score_label = QLabel(f"Security Score: {score} ({severity})")
        self.score_label.setFont(QFont("Arial", 22, QFont.Bold))

        cards = QHBoxLayout()
        cards.addWidget(self.card("Critical", str(summary.get("critical", 0)), "red"))
        cards.addWidget(self.card("High", str(summary.get("high", 0)), "orange"))
        cards.addWidget(self.card("Medium", str(summary.get("medium", 0)), "#b58900"))

        self.content.addWidget(self.score_label)
        self.content.addSpacing(20)
        self.content.addLayout(cards)
        self.content.addSpacing(20)

        # For manual dashboard, we don't render the automated inventory conditionally anymore, 
        # so I am removing the conditional inventory block here to strictly separate them.
        
        # Findings Header
        findings_header = QHBoxLayout()
        
        table_label = QLabel("Detailed Findings")
        table_label.setFont(QFont("Arial", 16, QFont.Bold))
        
        self.search_box = QLineEdit()
        self.search_box.setPlaceholderText("Search by Control ID, Target, or Keyword...")
        self.search_box.setMinimumHeight(40)
        self.search_box.setStyleSheet("""
            QLineEdit {
                background-color: #1e293b;
                color: #ffffff;
                border: 1px solid #334155;
                border-radius: 6px;
                padding: 10px 15px;
                font-size: 14px;
            }
            QLineEdit:focus {
                border: 1px solid #3b82f6;
            }
        """)
        self.search_box.textChanged.connect(self.filter_table)
        
        export_btn = QPushButton("Export to HTML")
        export_btn.setMinimumHeight(40)
        export_btn.setStyleSheet("""
            QPushButton {
                background-color: #10b981;
                color: white;
                border-radius: 6px;
                padding: 10px 20px;
                font-weight: bold;
                font-size: 14px;
            }
            QPushButton:hover {
                background-color: #059669;
            }
        """)
        export_btn.clicked.connect(self.export_html)
        
        findings_header.addWidget(table_label)
        findings_header.addStretch()
        findings_header.addWidget(self.search_box, 1)
        findings_header.addSpacing(10)
        findings_header.addWidget(export_btn)

        self.content.addLayout(findings_header)
        self.content.addSpacing(10)

        self.findings_table = QTableWidget()
        self.findings_table.setColumnCount(6)
        self.findings_table.setHorizontalHeaderLabels(["Control ID", "MITRE", "Control", "Severity", "Target", "Evidence"])
        self.findings_table.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        self.findings_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeToContents)
        self.findings_table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeToContents)
        self.findings_table.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeToContents)
        
        # Modern UI enhancements
        self.findings_table.setShowGrid(False)
        self.findings_table.setAlternatingRowColors(True)
        self.findings_table.verticalHeader().setVisible(False)
        self.findings_table.setSelectionBehavior(QTableWidget.SelectRows)
        self.findings_table.setEditTriggers(QTableWidget.NoEditTriggers)

        self.findings_table.setStyleSheet("""
            QTableWidget {
                background-color: #0f172a;
                alternate-background-color: #1e293b;
                color: #e2e8f0;
                border-radius: 8px;
                border: 1px solid #334155;
                selection-background-color: #2563eb;
                selection-color: white;
                font-size: 13px;
                outline: 0;
            }
            QHeaderView::section {
                background-color: #0B1121;
                color: #94a3b8;
                padding: 10px;
                font-weight: bold;
                border: none;
                border-bottom: 2px solid #334155;
                font-size: 14px;
            }
            QTableWidget::item {
                padding: 8px 5px;
                border-bottom: 1px solid #1e293b;
            }
            /* Custom Scrollbar */
            QScrollBar:vertical {
                background: #0B1121;
                width: 12px;
                margin: 0px;
            }
            QScrollBar::handle:vertical {
                background: #334155;
                min-height: 20px;
                border-radius: 6px;
                margin: 2px;
            }
            QScrollBar::handle:vertical:hover {
                background: #475569;
            }
            QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {
                height: 0px;
            }
        """)

        all_findings = []
        for analyzer_report in report.get("analyzers", []):
            findings = analyzer_report.get("findings", [])
            all_findings.extend(findings)

        self.findings_table.setRowCount(len(all_findings))

        for row, f in enumerate(all_findings):
            target = str(f.get("sam_account_name", ""))
            
            self.findings_table.setItem(row, 0, QTableWidgetItem(str(f.get("control_id", ""))))
            self.findings_table.setItem(row, 1, QTableWidgetItem(str(f.get("mitre_id", "N/A"))))
            self.findings_table.setItem(row, 2, QTableWidgetItem(str(f.get("control", ""))))
            
            sev_item = QTableWidgetItem(str(f.get("severity", "")))
            sev_color = Qt.white
            sev = str(f.get("severity", "")).upper()
            if sev == "CRITICAL": sev_color = Qt.red
            elif sev == "HIGH": sev_color = Qt.darkYellow
            elif sev == "MEDIUM": sev_color = Qt.yellow
            elif sev == "LOW": sev_color = Qt.green
            
            sev_item.setForeground(sev_color)
            self.findings_table.setItem(row, 3, sev_item)
            
            self.findings_table.setItem(row, 4, QTableWidgetItem(target))
            
            evidence = f.get("evidence", "")
            if isinstance(evidence, list):
                evidence = ", ".join(str(e) for e in evidence)
            else:
                evidence = str(evidence)
            self.findings_table.setItem(row, 5, QTableWidgetItem(evidence))

        self.content.addWidget(self.findings_table)

    def show_automated_dashboard(self, report):
        self.clear_content()
        inventory = report.get("inventory", {})
        
        # Calculate stats
        all_findings = []
        pa_targets = set()
        for analyzer_report in report.get("analyzers", []):
            for f in analyzer_report.get("findings", []):
                all_findings.append(f)
                if f.get("control_id", "").startswith("PA-"):
                    pa_targets.add(str(f.get("sam_account_name", "")).upper())
                    
        users_count = inventory.get("users_count", 0)
        comps_count = inventory.get("computers_count", 0)
        groups_count = len(inventory.get("domain_groups", []))
        priv_count = len(pa_targets)
        find_count = len(all_findings)
        
        # 1. Top Metrics Row
        metrics_layout = QHBoxLayout()
        def mini_card(icon_text, title, count, list_data=None, list_type=None):
            f = ClickableCard()
            f.setObjectName("actionCard")
            f.setFixedHeight(100)
            f.setStyleSheet("background-color: #0c1120; border: 1px solid #1e293b; border-radius: 6px;")
            
            if list_data is not None and list_type is not None:
                f.setCursor(Qt.PointingHandCursor)
                f.clicked.connect(lambda: ObjectExplorerDialog(list_type, list_data, self).exec_())
                
            l = QVBoxLayout(f)
            l.setContentsMargins(15, 10, 15, 10)
            l.setSpacing(2)
            
            cl = QLabel(str(count))
            cl.setFont(QFont("Arial", 24, QFont.Bold))
            cl.setStyleSheet("color: #f97316; border: none; background: transparent;")
            
            tl = QLabel(title.upper())
            tl.setFont(QFont("Arial", 14, QFont.Bold))
            tl.setStyleSheet("color: #64748b; border: none; background: transparent;")
            
            l.addWidget(cl)
            l.addWidget(tl)
            l.addStretch()
            return f
            
        metrics_layout.addWidget(mini_card("", "Users", users_count, inventory.get("users", []), "users"))
        metrics_layout.addWidget(mini_card("", "Groups", groups_count, inventory.get("domain_groups", []), "groups"))
        metrics_layout.addWidget(mini_card("", "Computers", comps_count, inventory.get("computers", []), "computers"))
        metrics_layout.addWidget(mini_card("", "Privileged", priv_count))
        metrics_layout.addWidget(mini_card("", "Findings", find_count))
        
        self.content.addLayout(metrics_layout)
        self.content.addSpacing(15)
        
        # 1.5 Finding Summary Cards (Critical, High, Medium)
        summary = report.get("summary", {})
        summary_cards = QHBoxLayout()
        summary_cards.addWidget(self.card("Critical", str(summary.get("critical", 0)), "red"))
        summary_cards.addWidget(self.card("High", str(summary.get("high", 0)), "orange"))
        summary_cards.addWidget(self.card("Medium", str(summary.get("medium", 0)), "#b58900"))
        
        self.content.addLayout(summary_cards)
        self.content.addSpacing(15)
        
        # 2. Middle Row (Risk Score & High Value Targets)
        mid_layout = QHBoxLayout()
        
        # Risk Score Frame
        risk_frame = QFrame()
        risk_frame.setStyleSheet("background-color: #0c1120; border: 1px solid #1e293b; border-radius: 6px;")
        risk_layout = QVBoxLayout(risk_frame)
        risk_layout.setAlignment(Qt.AlignCenter)
        
        score = report.get("overall_risk", {}).get("score", 0)
        sev = report.get("overall_risk", {}).get("severity", "INFO")
        
        score_lbl = QLabel(str(score))
        score_lbl.setFont(QFont("Arial", 48, QFont.Bold))
        score_color = "#10b981" if score < 31 else "#f59e0b" if score < 66 else "#ef4444"
        score_lbl.setStyleSheet(f"color: {score_color}; border: none;")
        
        sev_lbl = QLabel(sev.upper())
        sev_lbl.setFont(QFont("Arial", 14, QFont.Bold))
        sev_lbl.setStyleSheet(f"color: {score_color}; border: none;")
        
        risk_title = QLabel("RISK_SCORE")
        risk_title.setFont(QFont("Arial", 12, QFont.Bold))
        risk_title.setStyleSheet("color: #64748b; border: none;")
        
        risk_layout.addWidget(risk_title, alignment=Qt.AlignCenter)
        risk_layout.addWidget(score_lbl, alignment=Qt.AlignCenter)
        risk_layout.addWidget(sev_lbl, alignment=Qt.AlignCenter)
        
        mid_layout.addWidget(risk_frame, 1)
        
        # High Value Targets Frame
        hvt_frame = QFrame()
        hvt_frame.setStyleSheet("background-color: #0c1120; border: 1px solid #1e293b; border-radius: 6px;")
        hvt_layout = QVBoxLayout(hvt_frame)
        hvt_title = QLabel("DOMAIN_ADMINS // HIGH_VALUE_TARGETS")
        hvt_title.setFont(QFont("Arial", 11, QFont.Bold))
        hvt_title.setStyleSheet("color: #64748b; border: none; padding-bottom: 5px; border-bottom: 1px solid #1e293b;")
        hvt_layout.addWidget(hvt_title)
        
        if not pa_targets:
            no_pa = QLabel("No Highly Privileged Targets Found")
            no_pa.setStyleSheet("color: #94a3b8; border: none;")
            hvt_layout.addWidget(no_pa)
        else:
            for pt in list(pa_targets)[:5]:
                row = QHBoxLayout()
                dt = QLabel("O  " + pt)
                dt.setStyleSheet("color: #ef4444; border: none; font-weight: bold; font-family: Consolas;")
                st = QLabel("ACTIVE")
                st.setStyleSheet("color: #64748b; border: none; font-size: 11px;")
                row.addWidget(dt)
                row.addStretch()
                row.addWidget(st)
                hvt_layout.addLayout(row)
        hvt_layout.addStretch()
        
        mid_layout.addWidget(hvt_frame, 2)
        
        self.content.addLayout(mid_layout)
        self.content.addSpacing(15)
        
        # 3. Bottom Row: Findings Table (Classic Layout)
        findings_header = QHBoxLayout()
        
        table_label = QLabel("Detailed Findings")
        table_label.setFont(QFont("Arial", 16, QFont.Bold))
        
        self.search_box = QLineEdit()
        self.search_box.setPlaceholderText("Search by Control ID, Target, or Keyword...")
        self.search_box.setMinimumHeight(40)
        self.search_box.setStyleSheet("""
            QLineEdit {
                background-color: #1e293b;
                color: #ffffff;
                border: 1px solid #334155;
                border-radius: 6px;
                padding: 10px 15px;
                font-size: 14px;
            }
            QLineEdit:focus {
                border: 1px solid #3b82f6;
            }
        """)
        self.search_box.textChanged.connect(self.filter_table)
        
        export_btn = QPushButton("Export to HTML")
        export_btn.setMinimumHeight(40)
        export_btn.setStyleSheet("""
            QPushButton {
                background-color: #10b981;
                color: white;
                border-radius: 6px;
                padding: 10px 20px;
                font-weight: bold;
                font-size: 14px;
            }
            QPushButton:hover {
                background-color: #059669;
            }
        """)
        export_btn.clicked.connect(self.export_html)
        
        findings_header.addWidget(table_label)
        findings_header.addStretch()
        findings_header.addWidget(self.search_box, 1)
        findings_header.addSpacing(10)
        findings_header.addWidget(export_btn)

        self.content.addLayout(findings_header)
        self.content.addSpacing(10)

        self.findings_table = QTableWidget()
        self.findings_table.setColumnCount(6)
        self.findings_table.setHorizontalHeaderLabels(["Control ID", "MITRE", "Control", "Severity", "Target", "Evidence"])
        self.findings_table.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        self.findings_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeToContents)
        self.findings_table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeToContents)
        self.findings_table.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeToContents)
        
        # Modern UI enhancements
        self.findings_table.setShowGrid(False)
        self.findings_table.setAlternatingRowColors(True)
        self.findings_table.verticalHeader().setVisible(False)
        self.findings_table.setSelectionBehavior(QTableWidget.SelectRows)
        self.findings_table.setEditTriggers(QTableWidget.NoEditTriggers)

        self.findings_table.setStyleSheet("""
            QTableWidget {
                background-color: #0f172a;
                alternate-background-color: #1e293b;
                color: #e2e8f0;
                border-radius: 8px;
                border: 1px solid #334155;
                selection-background-color: #2563eb;
                selection-color: white;
                font-size: 13px;
                outline: 0;
            }
            QHeaderView::section {
                background-color: #0B1121;
                color: #94a3b8;
                padding: 10px;
                font-weight: bold;
                border: none;
                border-bottom: 2px solid #334155;
                font-size: 14px;
            }
            QTableWidget::item {
                padding: 8px 5px;
                border-bottom: 1px solid #1e293b;
            }
            /* Custom Scrollbar */
            QScrollBar:vertical {
                background: #0B1121;
                width: 12px;
                margin: 0px;
            }
            QScrollBar::handle:vertical {
                background: #334155;
                min-height: 20px;
                border-radius: 6px;
                margin: 2px;
            }
            QScrollBar::handle:vertical:hover {
                background: #475569;
            }
            QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {
                height: 0px;
            }
        """)

        self.findings_table.setRowCount(len(all_findings))

        for row, f in enumerate(all_findings):
            target = str(f.get("sam_account_name", ""))
            
            self.findings_table.setItem(row, 0, QTableWidgetItem(str(f.get("control_id", ""))))
            self.findings_table.setItem(row, 1, QTableWidgetItem(str(f.get("mitre_id", "N/A"))))
            self.findings_table.setItem(row, 2, QTableWidgetItem(str(f.get("control", ""))))
            
            sev_item = QTableWidgetItem(str(f.get("severity", "")))
            sev_color = Qt.white
            sev = str(f.get("severity", "")).upper()
            if sev == "CRITICAL": sev_color = Qt.red
            elif sev == "HIGH": sev_color = Qt.darkYellow
            elif sev == "MEDIUM": sev_color = Qt.yellow
            elif sev == "LOW": sev_color = Qt.green
            
            sev_item.setForeground(sev_color)
            self.findings_table.setItem(row, 3, sev_item)
            
            self.findings_table.setItem(row, 4, QTableWidgetItem(target))
            
            evidence = f.get("evidence", "")
            if isinstance(evidence, list):
                evidence = ", ".join(str(e) for e in evidence)
            else:
                evidence = str(evidence)
            self.findings_table.setItem(row, 5, QTableWidgetItem(evidence))

        self.content.addWidget(self.findings_table)
        
    def filter_table(self, text):
        query = text.lower()
        for row in range(self.findings_table.rowCount()):
            match = False
            for col in range(self.findings_table.columnCount()):
                item = self.findings_table.item(row, col)
                if item and query in item.text().lower():
                    match = True
                    break
            self.findings_table.setRowHidden(row, not match)

    def export_html(self):
        try:
            base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
            json_path = os.path.join(base_dir, "reports", "adshield_final_report.json")
            
            if not os.path.exists(json_path):
                QMessageBox.warning(self, "Export Failed", "No generated report found. Please run 'Generate from Manual Output' first.")
                return

            with open(json_path, "r", encoding="utf-8") as f:
                report_data = json.load(f)

            html = html_report_generator.build_html(report_data)
            
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            default_filename = f"adshield_report_{timestamp}.html"
            save_path, _ = QFileDialog.getSaveFileName(self, "Save HTML Report", os.path.join(base_dir, "reports", default_filename), "HTML Files (*.html)")
            
            if save_path:
                with open(save_path, "w", encoding="utf-8") as out:
                    out.write(html)
                QMessageBox.information(self, "Export Successful", f"HTML Report saved successfully to:\n{save_path}")
        except Exception as e:
            QMessageBox.critical(self, "Error", f"Failed to export HTML:\n{str(e)}")

    def card(self, title, value, color):
        frame = QFrame()
        frame.setObjectName("scoreCard")
        layout = QVBoxLayout()

        t = QLabel(title)
        v = QLabel(value)

        t.setFont(QFont("Arial", 14))
        v.setFont(QFont("Arial", 22, QFont.Bold))
        v.setStyleSheet(f"color: {color}")

        layout.addWidget(t)
        layout.addWidget(v)

        frame.setLayout(layout)
        return frame

    def show_triage_centre(self):
        self.clear_content()
        
        if not self.current_report:
            title = QLabel("Triage Centre")
            title.setFont(QFont("Arial", 24, QFont.Bold))
            self.content.addWidget(title)
            no_data = QLabel("No active scan data found. Please run a scan or load a manual output first.")
            no_data.setStyleSheet("color: #94a3b8; margin-top: 20px;")
            no_data.setFont(QFont("Arial", 14))
            self.content.addWidget(no_data)
            self.content.addStretch()
            return

        self.triage_data = triage_engine.build_triage(self.current_report)
        
        self.stacked_widget = QStackedWidget()
        
        # Build views
        self.stacked_widget.addWidget(self.build_triage_home())            # 0
        self.stacked_widget.addWidget(self.build_immediate_actions_view()) # 1
        self.stacked_widget.addWidget(self.build_attack_paths_view())      # 2
        self.stacked_widget.addWidget(self.build_high_risk_accounts_view())# 3
        self.stacked_widget.addWidget(self.build_policy_fixes_view())      # 4
        self.stacked_widget.addWidget(self.build_cleanup_tasks_view())     # 5
        
        self.content.addWidget(self.stacked_widget)

    def _nav_back_button(self):
        btn = QPushButton("Back to Triage Home")
        btn.setStyleSheet("""
            QPushButton {
                background-color: transparent;
                color: #94a3b8;
                border: 1px solid #334155;
                border-radius: 6px;
                padding: 8px 15px;
                font-weight: bold;
                text-align: left;
            }
            QPushButton:hover {
                background-color: #1e293b;
                color: #ffffff;
            }
        """)
        btn.setCursor(Qt.PointingHandCursor)
        btn.clicked.connect(lambda: self.stacked_widget.setCurrentIndex(0))
        btn.setFixedWidth(250)
        return btn

    def build_triage_home(self):
        container = QWidget()
        layout = QVBoxLayout(container)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(20)
        
        # --- Top: Risk Summary Panel ---
        summary_frame = QFrame()
        summary_frame.setStyleSheet("background-color: #0c1120; border: 1px solid #1e293b; border-radius: 12px;")
        summary_layout = QHBoxLayout(summary_frame)
        summary_layout.setContentsMargins(20, 20, 20, 20)
        
        # Score Section
        overall_risk = self.current_report.get("overall_risk", {})
        score = overall_risk.get("score", 0)
        severity = overall_risk.get("severity", "INFO").upper()
        
        score_layout = QVBoxLayout()
        lbl_score = QLabel(str(score))
        lbl_score.setFont(QFont("Arial", 48, QFont.Bold))
        color = "#ef4444" if severity == "CRITICAL" else "#f59e0b" if severity == "HIGH" else "#eab308"
        lbl_score.setStyleSheet(f"color: {color}; border: none;")
        
        lbl_sev = QLabel(f"RISK LEVEL: {severity}")
        lbl_sev.setFont(QFont("Arial", 12, QFont.Bold))
        lbl_sev.setStyleSheet(f"color: {color}; border: none;")
        
        score_layout.addWidget(lbl_score, alignment=Qt.AlignCenter)
        score_layout.addWidget(lbl_sev, alignment=Qt.AlignCenter)
        summary_layout.addLayout(score_layout)
        
        # Divider
        div = QFrame()
        div.setFrameShape(QFrame.VLine)
        div.setStyleSheet("color: #1e293b;")
        summary_layout.addWidget(div)
        
        # Threat Section
        threat_layout = QVBoxLayout()
        top_threat = "System Secure"
        reco = "Continue regular monitoring."
        if self.triage_data["attack_paths"]:
            p = self.triage_data["attack_paths"][0]
            top_threat = f"Attack Path: {p.get('sam_account_name')} Compromise"
            reco = p.get("recommendation", "Review immediately.")
        elif self.triage_data["immediate_actions"]:
            p = self.triage_data["immediate_actions"][0]
            top_threat = f"Critical Issue: {p.get('control')}"
            reco = p.get("recommendation", "Review immediately.")
            
        lbl_top = QLabel("TOP THREAT")
        lbl_top.setStyleSheet("color: #64748b; font-size: 11px; font-weight: bold; border: none;")
        lbl_threat = QLabel(top_threat)
        lbl_threat.setFont(QFont("Arial", 16, QFont.Bold))
        lbl_threat.setStyleSheet("color: #ffffff; border: none;")
        lbl_threat.setWordWrap(True)
        
        lbl_reco_title = QLabel("IMMEDIATE ACTION")
        lbl_reco_title.setStyleSheet("color: #64748b; font-size: 11px; font-weight: bold; border: none; margin-top: 10px;")
        lbl_reco = QLabel(f"➔ {reco}")
        lbl_reco.setStyleSheet("color: #34d399; font-size: 14px; border: none;")
        lbl_reco.setWordWrap(True)
        
        threat_layout.addWidget(lbl_top)
        threat_layout.addWidget(lbl_threat)
        threat_layout.addWidget(lbl_reco_title)
        threat_layout.addWidget(lbl_reco)
        summary_layout.addLayout(threat_layout, stretch=1)
        
        layout.addWidget(summary_frame)
        
        # --- Bottom: Action Grid ---
        grid = QGridLayout()
        grid.setSpacing(15)
        
        def create_nav_card(title, count, severity_color, index, span=1):
            btn = QPushButton()
            btn.setCursor(Qt.PointingHandCursor)
            btn.setMinimumHeight(150)
            # Custom styled button acting as a card
            btn.setStyleSheet(f"""
                QPushButton {{
                    background-color: #0f172a;
                    border: 1px solid #1e293b;
                    border-radius: 12px;
                    text-align: center;
                    padding: 20px;
                }}
                QPushButton:hover {{
                    border: 1px solid {severity_color};
                    background-color: #1e293b;
                }}
            """)
            btn.clicked.connect(lambda: self.stacked_widget.setCurrentIndex(index))
            
            card_layout = QVBoxLayout(btn)
            card_layout.setContentsMargins(0, 0, 0, 0)
            card_layout.setAlignment(Qt.AlignCenter)
            
            lbl_title = QLabel(title)
            lbl_title.setFont(QFont("Arial", 20, QFont.Bold))
            lbl_title.setStyleSheet("color: #ffffff; border: none; background: transparent;")
            lbl_title.setAlignment(Qt.AlignCenter)
            
            lbl_count = QLabel(f"{count} Issues Found")
            lbl_count.setStyleSheet(f"color: {severity_color}; font-weight: bold; font-size: 16px; border: none; background: transparent; margin-top: 5px;")
            lbl_count.setAlignment(Qt.AlignCenter)
            
            card_layout.addWidget(lbl_title)
            card_layout.addWidget(lbl_count)
            card_layout.addStretch()
            
            return btn
            
        # Immediate Actions (Top Center, spans 2 cols)
        imm_count = len(self.triage_data["immediate_actions"])
        btn_imm = create_nav_card("Immediate Actions", imm_count, "#ef4444", 1)
        grid.addWidget(btn_imm, 0, 0, 1, 2)
        
        # Attack Paths
        ap_count = len(self.triage_data["attack_paths"])
        grid.addWidget(create_nav_card("Attack Paths (Domain Risk)", ap_count, "#ef4444", 2), 1, 0)
        
        # High Risk Accounts
        hr_count = len(self.triage_data["high_risk_accounts"])
        grid.addWidget(create_nav_card("High-Risk Accounts", hr_count, "#f59e0b", 3), 1, 1)
        
        # Policy Fixes
        pf_count = len(self.triage_data["policy_fixes"])
        grid.addWidget(create_nav_card("Policy Fixes", pf_count, "#eab308", 4), 2, 0)
        
        # Cleanup Tasks
        cl_count = len(self.triage_data["cleanup_tasks"])
        grid.addWidget(create_nav_card("Cleanup Tasks", cl_count, "#10b981", 5), 2, 1)
        
        layout.addLayout(grid)
        layout.addStretch()
        return container

    def build_immediate_actions_view(self):
        container = QWidget()
        layout = QVBoxLayout(container)
        layout.addWidget(self._nav_back_button())
        
        title = QLabel("Immediate Actions")
        title.setFont(QFont("Arial", 20, QFont.Bold))
        layout.addWidget(title)
        
        table = QTableWidget()
        table.setColumnCount(6)
        table.setHorizontalHeaderLabels(["Priority", "Issue", "Target", "Severity", "Action", "Status"])
        table.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeToContents)
        table.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeToContents)
        table.verticalHeader().setSectionResizeMode(QHeaderView.ResizeToContents)
        table.setWordWrap(True)
        
        table.setStyleSheet("""
            QTableWidget {
                background-color: #0f172a; alternate-background-color: #1e293b; color: #e2e8f0;
                border-radius: 8px; border: 1px solid #334155; selection-background-color: transparent;
            }
            QHeaderView::section {
                background-color: #0B1121; color: #94a3b8; padding: 10px; font-weight: bold; border: none; border-bottom: 2px solid #334155;
            }
            QTableWidget::item { padding: 8px 5px; border-bottom: 1px solid #1e293b; }
        """)
        table.setAlternatingRowColors(True)
        table.verticalHeader().setVisible(False)
        table.setEditTriggers(QTableWidget.NoEditTriggers)
        table.setSelectionMode(QTableWidget.NoSelection)
        
        items = self.triage_data["immediate_actions"]
        table.setRowCount(len(items))
        
        for row, f in enumerate(items):
            table.setItem(row, 0, QTableWidgetItem(f"P{row+1}"))
            issue_text = f.get("control", "")
            issue_item = QTableWidgetItem(issue_text)
            issue_item.setToolTip(issue_text)
            table.setItem(row, 1, issue_item)
            
            target = f.get("sam_account_name", "") or "Domain Wide"
            table.setItem(row, 2, QTableWidgetItem(target))
            
            sev = f.get("severity", "INFO").upper()
            sev_item = QTableWidgetItem(sev)
            color = Qt.red if sev == "CRITICAL" else Qt.darkYellow if sev == "HIGH" else Qt.white
            sev_item.setForeground(color)
            table.setItem(row, 3, sev_item)
            
            action_text = f.get("recommendation", "")
            action_item = QTableWidgetItem(action_text)
            action_item.setToolTip(action_text)
            table.setItem(row, 4, action_item)
            
            # Status Dropdown
            combo = QComboBox()
            combo.addItems(["Pending", "In Progress", "Resolved"])
            combo.setCurrentText(f.get("status", "Pending"))
            combo.setStyleSheet("QComboBox { background-color: #1e293b; color: white; border-radius: 4px; padding: 2px; }")
            
            # Connect lambda to update DB. Using default arg to capture f
            combo.currentTextChanged.connect(lambda text, finding=f: self.update_finding_status(finding, text))
            table.setCellWidget(row, 5, combo)
            
        layout.addWidget(table)
        return container
        
    def update_finding_status(self, finding, new_status):
        from core import triage_db
        target = finding.get("sam_account_name") or finding.get("control", "Unknown")
        cid = finding.get("control_id", "Unknown")
        triage_db.update_status(cid, target, new_status)
        finding["status"] = new_status # update local state

    def build_attack_paths_view(self):
        container = QWidget()
        layout = QVBoxLayout(container)
        layout.addWidget(self._nav_back_button())
        
        title = QLabel("Attack Paths (Domain Risk)")
        title.setFont(QFont("Arial", 20, QFont.Bold))
        layout.addWidget(title)
        
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setStyleSheet("background-color: transparent; border: none;")
        scroll_content = QWidget()
        slayout = QVBoxLayout(scroll_content)
        slayout.setContentsMargins(0, 0, 0, 0)
        
        paths = self.triage_data["attack_paths"]
        if not paths:
            no_paths = QLabel("No attack paths detected.")
            no_paths.setStyleSheet("color: #94a3b8; font-size: 16px;")
            slayout.addWidget(no_paths)
            slayout.addStretch()
            scroll.setWidget(scroll_content)
            layout.addWidget(scroll)
        else:
            graph_view = AttackPathGraphWeb(paths)
            
            # Add some instructions or legend below the graph
            legend = QLabel("🟢 Entry Point  |  🟡 Exploitable Technique  |  🟠 Privilege Escalation  |  🔴 Domain Compromise\nScroll to zoom. Drag to pan. Click node to highlight path.")
            legend.setStyleSheet("color: #94a3b8; font-size: 14px; margin-top: 10px; text-align: center;")
            legend.setAlignment(Qt.AlignCenter)
            
            layout.addWidget(graph_view, stretch=1)
            layout.addWidget(legend)
            
        return container

    def build_high_risk_accounts_view(self):
        container = QWidget()
        layout = QVBoxLayout(container)
        layout.addWidget(self._nav_back_button())
        
        title = QLabel("High-Risk Accounts")
        title.setFont(QFont("Arial", 20, QFont.Bold))
        layout.addWidget(title)
        
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setStyleSheet("background-color: transparent; border: none;")
        scroll_content = QWidget()
        slayout = QVBoxLayout(scroll_content)
        slayout.setContentsMargins(0, 0, 0, 0)
        
        accounts = self.triage_data["high_risk_accounts"]
        if not accounts:
            slayout.addWidget(QLabel("No high-risk accounts detected."))
        else:
            for acc in accounts:
                card = QFrame()
                card.setStyleSheet("background-color: #0f172a; border: 1px solid #1e293b; border-radius: 8px; margin-bottom: 10px;")
                clayout = QVBoxLayout(card)
                clayout.setContentsMargins(20, 15, 20, 15)
                
                row = QHBoxLayout()
                name = QLabel(acc["account"].upper())
                name.setFont(QFont("Consolas", 14, QFont.Bold))
                name.setStyleSheet("color: #ffffff; border: none;")
                
                sev = QLabel(acc["max_sev"])
                color = "#ef4444" if acc["max_sev"] == "CRITICAL" else "#f59e0b"
                sev.setStyleSheet(f"color: {color}; font-weight: bold; background-color: #020617; padding: 4px 8px; border-radius: 4px; border: none;")
                
                row.addWidget(name)
                row.addStretch()
                row.addWidget(sev)
                clayout.addLayout(row)
                
                issues_lbl = QLabel(f"Issues ({acc['issue_count']}): " + ", ".join(acc["bullets"]))
                issues_lbl.setStyleSheet("color: #94a3b8; font-size: 16px; border: none; margin-top: 10px;")
                issues_lbl.setWordWrap(True)
                clayout.addWidget(issues_lbl)
                
                clayout.addSpacing(10)
                for action in acc["actions"]:
                    act_lbl = QLabel(f"➔ {action}")
                    act_lbl.setStyleSheet("color: #3b82f6; font-size: 16px; border: none;")
                    act_lbl.setWordWrap(True)
                    clayout.addWidget(act_lbl)
                    
                slayout.addWidget(card)
                
        slayout.addStretch()
        scroll.setWidget(scroll_content)
        layout.addWidget(scroll)
        return container

    def build_policy_fixes_view(self):
        container = QWidget()
        layout = QVBoxLayout(container)
        layout.addWidget(self._nav_back_button())
        
        title = QLabel("Policy Fixes")
        title.setFont(QFont("Arial", 20, QFont.Bold))
        layout.addWidget(title)
        
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setStyleSheet("background-color: transparent; border: none;")
        scroll_content = QWidget()
        slayout = QVBoxLayout(scroll_content)
        slayout.setContentsMargins(0, 0, 0, 0)
        
        policies = self.triage_data["policy_fixes"]
        if not policies:
            slayout.addWidget(QLabel("No critical policy failures detected."))
        else:
            for p in policies:
                card = QFrame()
                card.setStyleSheet("background-color: #1e293b; border-radius: 6px; margin-bottom: 5px;")
                clayout = QVBoxLayout(card)
                clayout.setContentsMargins(15, 15, 15, 15)
                
                row = QHBoxLayout()
                ctitle = QLabel(p.get('control'))
                ctitle.setFont(QFont("Arial", 16, QFont.Bold))
                ctitle.setStyleSheet("color: #ffffff; border: none;")
                
                sev = p.get('severity', 'INFO')
                sev_lbl = QLabel(sev)
                color = "#ef4444" if sev == "CRITICAL" else "#f59e0b" if sev == "HIGH" else "#eab308"
                sev_lbl.setStyleSheet(f"color: {color}; font-weight: bold; font-size: 12px; background-color: #0f172a; padding: 4px 8px; border-radius: 4px; border: none;")
                
                row.addWidget(ctitle)
                row.addStretch()
                row.addWidget(sev_lbl)
                clayout.addLayout(row)
                
                imp_lbl = QLabel(f"Impact: {p.get('impact', 'System weakness')}")
                imp_lbl.setStyleSheet("color: #94a3b8; font-size: 16px; border: none; margin-top: 5px;")
                imp_lbl.setWordWrap(True)
                clayout.addWidget(imp_lbl)
                
                act_lbl = QLabel(f"Action: {p.get('recommendation', 'Remediate immediately')}")
                act_lbl.setStyleSheet("color: #10b981; font-size: 16px; border: none; margin-top: 5px;")
                act_lbl.setWordWrap(True)
                clayout.addWidget(act_lbl)
                
                slayout.addWidget(card)
                
        slayout.addStretch()
        scroll.setWidget(scroll_content)
        layout.addWidget(scroll)
        return container

    def build_cleanup_tasks_view(self):
        container = QWidget()
        layout = QVBoxLayout(container)
        layout.addWidget(self._nav_back_button())
        
        title = QLabel("Cleanup Tasks")
        title.setFont(QFont("Arial", 20, QFont.Bold))
        layout.addWidget(title)
        
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setStyleSheet("background-color: transparent; border: none;")
        scroll_content = QWidget()
        slayout = QVBoxLayout(scroll_content)
        slayout.setContentsMargins(0, 0, 0, 0)
        
        tasks = self.triage_data["cleanup_tasks"]
        if not tasks:
            slayout.addWidget(QLabel("No cleanup tasks detected."))
        else:
            card = QFrame()
            card.setStyleSheet("background-color: #0f172a; border: 1px solid #1e293b; border-radius: 6px;")
            clayout = QVBoxLayout(card)
            clayout.setContentsMargins(15, 10, 15, 10)
            
            for t in tasks:
                lbl = QLabel(f"• {t.get('sam_account_name', 'System')}: {t.get('control')}")
                lbl.setStyleSheet("color: #94a3b8; font-size: 16px; border: none;")
                clayout.addWidget(lbl)
                
            slayout.addWidget(card)
                
        slayout.addStretch()
        scroll.setWidget(scroll_content)
        layout.addWidget(scroll)
        return container

    def run_scan(self):
        dialog = CredentialsDialog(self)
        if dialog.exec_():
            ip, user, password = dialog.get_credentials()
            
            if not ip or not user or not password:
                QMessageBox.warning(self, "Validation Error", "All credential fields are required.")
                return
                
            self.show_loading_screen()
            self.worker = AutoScanWorker(ip, user, password)
            self.worker.progress_signal.connect(self.update_loading_progress)
            self.worker.finished_signal.connect(self.on_pipeline_success)
            self.worker.error_signal.connect(self.on_pipeline_error)
            self.worker.start()
