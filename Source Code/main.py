# main.py
import sys
import os
import json
import subprocess
import re
import bcrypt
from datetime import datetime

from PyQt6.QtWidgets import (QApplication, QMainWindow, QWidget, QVBoxLayout, QLabel, QLineEdit, QMenu,
                             QPushButton, QMessageBox, QTableWidget, QTableWidgetItem,
                             QHeaderView, QDialog, QHBoxLayout, QFileDialog,
                             QInputDialog)
from PyQt6.QtCore import Qt
from openpyxl import Workbook
from openpyxl.styles import Font, Alignment

# Защита данных
from cryptography import x509
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
import asn1crypto.cms as cms
import asn1crypto.pem as pem
import asn1crypto.x509 as asn1_x509

import os

APP_DATA_DIR = os.path.join(os.getenv('APPDATA'), 'SKZI_Manager')
os.makedirs(APP_DATA_DIR, exist_ok=True)
ENCRYPTED_DATA_FILE = os.path.join(APP_DATA_DIR, "skzi_data.json.enc")


# ======================
# Шифрование JSON
# ======================
def derive_key(password: str, salt: bytes) -> bytes:
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=100000,
        backend=default_backend()
    )
    return kdf.derive(password.encode())


def decrypt_json(encrypted_path: str, password: str):
    if not os.path.exists(encrypted_path):
        return None
    with open(encrypted_path, 'rb') as f:
        salt = f.read(16)
        iv = f.read(16)
        ciphertext = f.read()
    key = derive_key(password, salt)
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    decryptor = cipher.decryptor()
    padded_data = decryptor.update(ciphertext) + decryptor.finalize()
    pad_len = padded_data[-1]
    plaintext = padded_data[:-pad_len]
    try:
        return json.loads(plaintext.decode('utf-8'))
    except Exception:
        return None


def encrypt_json(data: dict, password: str, output_path: str):
    plaintext = json.dumps(data, ensure_ascii=False, indent=2).encode('utf-8')
    pad_len = 16 - len(plaintext) % 16
    padded_data = plaintext + bytes([pad_len] * pad_len)
    salt = os.urandom(16)
    iv = os.urandom(16)
    key = derive_key(password, salt)
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    encryptor = cipher.encryptor()
    ciphertext = encryptor.update(padded_data) + encryptor.finalize()
    with open(output_path, 'wb') as f:
        f.write(salt + iv + ciphertext)


# ======================
# Утилиты для сертификатов
# ======================
def name_to_pretty_dict(name):
    out = {}
    for rdn in name.rdns:
        for attr in rdn:
            oid = attr.oid
            key = oid._name if hasattr(oid, "_name") else oid.dotted_string
            out.setdefault(key, []).append(attr.value)
    return {k: "; ".join(v) for k, v in out.items()}


def cert_to_record(cert: x509.Certificate, source_path: str = ""):
    subj = name_to_pretty_dict(cert.subject)
    issuer = name_to_pretty_dict(cert.issuer)
    cn = subj.get("commonName") or subj.get("CN") or ""
    org = subj.get("organizationName") or subj.get("O") or ""
    not_before = cert.not_valid_before.strftime("%Y-%m-%d %H:%M:%S")
    not_after = cert.not_valid_after.strftime("%Y-%m-%d %H:%M:%S")
    sig_oid = cert.signature_algorithm_oid.dotted_string
    is_gost = "1.2.643" in sig_oid
    thumbprint = cert.fingerprint(hashes.SHA1()).hex().upper()
    return {
        "cn": cn,
        "org": org,
        "issuer": str(issuer),
        "thumbprint": thumbprint,
        "not_before": not_before,
        "not_after": not_after,
        "sig_oid": sig_oid,
        "is_gost": is_gost,
        "path": source_path,
        "status": "В работе",
        "created_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    }


def try_load_x509(data: bytes):
    try:
        if pem.detect(data):
            _, _, der = pem.unarmor(data)
            return x509.load_der_x509_certificate(der, backend=default_backend())
    except:
        pass
    try:
        return x509.load_pem_x509_certificate(data, backend=default_backend())
    except:
        pass
    try:
        return x509.load_der_x509_certificate(data, backend=default_backend())
    except:
        return None


def try_load_pkcs12(data: bytes, password: bytes = None):
    try:
        key, cert, add = pkcs12.load_key_and_certificates(data, password=password, backend=default_backend())
        return cert, add or []
    except:
        return None, []


def parse_pkcs7(data: bytes):
    try:
        if pem.detect(data):
            _, _, der = pem.unarmor(data)
        else:
            der = data
        ci = cms.ContentInfo.load(der)
        if ci['content_type'].native == 'signed_data':
            sd = ci['content']
            certs = sd['certificates']
            if certs:
                result = []
                for c in certs:
                    if isinstance(c, asn1_x509.Certificate):
                        der_cert = c.dump()
                        cert = x509.load_der_x509_certificate(der_cert, backend=default_backend())
                        result.append(cert)
                return result
    except:
        pass
    return []


def inspect_path(path: str, pfx_password: str = None):
    try:
        with open(path, "rb") as f:
            data = f.read()
    except Exception as e:
        return [{"error": str(e), "path": path}]

    if path.lower().endswith((".pfx", ".p12")):
        cert, add = try_load_pkcs12(data, password=(pfx_password.encode() if pfx_password else None))
        results = []
        if cert:
            results.append(cert_to_record(cert, path))
        for c in add:
            results.append(cert_to_record(c, path))
        return results

    cert = try_load_x509(data)
    if cert:
        return [cert_to_record(cert, path)]

    certs = parse_pkcs7(data)
    if certs:
        return [cert_to_record(c, path) for c in certs]

    return [{"error": "unknown_format", "path": path}]


def scan_cryptopro_certificates():
    try:
        result = subprocess.run(
            ["certmgr", "-list", "-store", "uMy"],
            capture_output=True,
            text=True,
            encoding='cp1251',
            timeout=15
        )
        if result.returncode != 0:
            return None

        output = result.stdout
        certs = []
        blocks = output.split("========================================")
        for block in blocks:
            if "SHA1 Hash:" in block and "Not valid after:" in block:
                thumbprint_match = re.search(r"SHA1 Hash:\s*([A-F0-9]{40})", block)
                subject_match = re.search(r"Subject:\s*(.+)", block)
                issuer_match = re.search(r"Issuer:\s*(.+)", block)
                not_after_match = re.search(r"Not valid after:\s*(.+)", block)

                if thumbprint_match:
                    thumbprint = thumbprint_match.group(1).strip()
                    subject = subject_match.group(1).strip() if subject_match else ""
                    issuer = issuer_match.group(1).strip() if issuer_match else ""
                    not_after_str = not_after_match.group(1).strip() if not_after_match else ""

                    try:
                        not_after = datetime.strptime(not_after_str, "%d.%m.%Y %H:%M:%S")
                        not_after_fmt = not_after.strftime("%Y-%m-%d %H:%M:%S")
                    except:
                        not_after_fmt = ""

                    cn_match = re.search(r"CN=([^,]+)", subject)
                    owner = cn_match.group(1) if cn_match else subject

                    certs.append({
                        "cn": owner,
                        "org": "",
                        "issuer": issuer,
                        "thumbprint": thumbprint,
                        "not_before": "",
                        "not_after": not_after_fmt,
                        "sig_oid": "",
                        "is_gost": True,
                        "path": "[КриптоПро]",
                        "status": "В работе",
                        "created_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                    })
        return certs
    except FileNotFoundError:
        return None
    except Exception:
        return []


# ======================
# Авторизация
# ======================
class AuthDialog(QDialog):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("🔐 Авторизация администратора СКЗИ")
        self.setFixedSize(400, 130)
        self.password = None
        self.data = None

        layout = QVBoxLayout()
        layout.addWidget(QLabel("Введите пароль администратора СКЗИ:"))
        self.pass_input = QLineEdit()
        self.pass_input.setEchoMode(QLineEdit.EchoMode.Password)
        layout.addWidget(self.pass_input)

        btn_layout = QHBoxLayout()
        login_btn = QPushButton("Войти")
        login_btn.clicked.connect(self.try_login)
        btn_layout.addWidget(login_btn)

        first_run_btn = QPushButton("Первый запуск")
        first_run_btn.clicked.connect(self.first_run_setup)
        btn_layout.addWidget(first_run_btn)

        layout.addLayout(btn_layout)
        self.setLayout(layout)

    def try_login(self):
        pwd = self.pass_input.text()
        if not pwd:
            QMessageBox.warning(self, "Внимание", "Введите пароль")
            return

        data = decrypt_json(ENCRYPTED_DATA_FILE, pwd)
        if data is None:
            QMessageBox.critical(self, "Ошибка", "Неверный пароль или повреждённый файл данных.")
            return

        self.password = pwd
        self.data = data
        self.accept()

    def first_run_setup(self):
        pwd = self.pass_input.text()
        if len(pwd) < 6:
            QMessageBox.warning(self, "Ошибка", "Пароль должен быть не менее 6 символов")
            return

        initial_data = {
            "admin_password_hash": bcrypt.hashpw(pwd.encode('utf-8'), bcrypt.gensalt()).decode('utf-8'),
            "records": []
        }

        try:
            encrypt_json(initial_data, pwd, ENCRYPTED_DATA_FILE)
            self.password = pwd
            self.data = initial_data
            QMessageBox.information(self, "Успех", "База данных создана и зашифрована.")
            self.accept()
        except Exception as e:
            QMessageBox.critical(self, "Ошибка", f"Не удалось создать файл данных:\n{e}")


# ======================
# Основное окно
# ======================
class SKZIApp(QMainWindow):
    def __init__(self, password, initial_data):
        super().__init__()
        self.password = password
        self.data = initial_data
        self.setWindowTitle("Учёт ЭЦП (автоматический сбор)")
        self.resize(1000, 600)

        central = QWidget()
        self.setCentralWidget(central)
        main_layout = QVBoxLayout(central)

        # Кнопки
        btn_layout = QHBoxLayout()
        scan_btn = QPushButton("Сканировать ЭЦП (КриптоПро)")
        scan_btn.clicked.connect(self.scan_cryptopro)
        btn_layout.addWidget(scan_btn)

        load_files_btn = QPushButton("Загрузить файлы ЭЦП...")
        load_files_btn.clicked.connect(self.load_files)
        btn_layout.addWidget(load_files_btn)

        export_btn = QPushButton("Экспорт в Excel")
        export_btn.clicked.connect(self.export_to_excel)
        btn_layout.addWidget(export_btn)

        refresh_btn = QPushButton("Обновить")
        refresh_btn.clicked.connect(self.load_data)
        btn_layout.addWidget(refresh_btn)

        main_layout.addLayout(btn_layout)

        # Таблица
        self.table = QTableWidget(0, 8)
        self.table.setHorizontalHeaderLabels([
            "Владелец", "Организация", "Отпечаток", "Действует до", "ГОСТ?", "Источник", "Статус", "Добавлено"
        ])
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self.table.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.table.customContextMenuRequested.connect(self.show_context_menu)
        main_layout.addWidget(self.table)

        self.load_data()
        self.check_expiry_alerts()  # Проверка при запуске

    def save_data(self):
        encrypt_json(self.data, self.password, ENCRYPTED_DATA_FILE)

    def load_data(self):
        self.table.setRowCount(0)
        records = self.data.get("records", [])
        for idx, rec in enumerate(records):
            row = self.table.rowCount()
            self.table.insertRow(row)

            items = [
                rec.get("cn", ""),
                rec.get("org", ""),
                rec.get("thumbprint", ""),
                rec.get("not_after", ""),
                "Да" if rec.get("is_gost") else "Нет",
                rec.get("path", ""),
                rec.get("status", ""),
                rec.get("created_at", "")
            ]

            for col, text in enumerate(items):
                item = QTableWidgetItem(text)
                item.setFlags(item.flags() & ~Qt.ItemFlag.ItemIsEditable)
                self.table.setItem(row, col, item)

            # Подсветка
            not_after_str = rec.get("not_after", "")
            try:
                not_after = datetime.strptime(not_after_str, "%Y-%m-%d %H:%M:%S")
                now = datetime.now()
                if not_after < now:
                    # Просрочено
                    for col in range(8):
                        self.table.item(row, col).setBackground(Qt.GlobalColor.red)
                elif (not_after - now).days <= 30:
                    # Истекает через ≤30 дней
                    for col in range(8):
                        self.table.item(row, col).setBackground(Qt.GlobalColor.yellow)
            except:
                pass  # если дата в неверном формате

    def check_expiry_alerts(self):
        """Показывает уведомление при запуске"""
        expired = []
        expiring_soon = []
        now = datetime.now()

        for rec in self.data.get("records", []):
            not_after_str = rec.get("not_after", "")
            if not not_after_str:
                continue
            try:
                not_after = datetime.strptime(not_after_str, "%Y-%m-%d %H:%M:%S")
                if not_after < now:
                    expired.append(f"• {rec['cn']} ({rec['thumbprint'][:8]})")
                elif (not_after - now).days <= 30:
                    expiring_soon.append(f"• {rec['cn']} до {not_after.strftime('%d.%m.%Y')}")
            except:
                continue

        messages = []
        if expired:
            messages.append("🔴 Просроченные ЭЦП:\n" + "\n".join(expired))
        if expiring_soon:
            messages.append("🟡 Срок действия истекает в течение 30 дней:\n" + "\n".join(expiring_soon))

        if messages:
            QMessageBox.warning(self, "Внимание: проблемы с ЭЦП", "\n\n".join(messages))

    def show_context_menu(self, position):
        menu = QMenu()
        delete_action = menu.addAction("Удалить ЭЦП")
        action = menu.exec(self.table.mapToGlobal(position))
        if action == delete_action:
            self.delete_selected_record()

    def delete_selected_record(self):
        current_row = self.table.currentRow()
        if current_row < 0:
            QMessageBox.warning(self, "Ошибка", "Выберите строку для удаления")
            return

        thumbprint = self.table.item(current_row, 2).text()  # Отпечаток
        reply = QMessageBox.question(
            self, "Подтверждение",
            f"Удалить ЭЦП с отпечатком:\n{thumbprint}?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No
        )
        if reply == QMessageBox.StandardButton.Yes:
            # Удаляем из данных
            self.data["records"] = [
                rec for rec in self.data["records"]
                if rec.get("thumbprint") != thumbprint
            ]
            self.save_data()
            self.load_data()
            QMessageBox.information(self, "Успех", "ЭЦП удалена")

    def add_record_if_new(self, record):
        thumbprint = record.get("thumbprint")
        if not thumbprint:
            return False

        for existing in self.data["records"]:
            if existing.get("thumbprint") == thumbprint:
                return False

        self.data["records"].append(record)
        self.save_data()
        self.load_data()
        return True

    def export_to_excel(self):
        records = self.data.get("records", [])
        if not records:
            QMessageBox.warning(self, "Экспорт", "Нет данных для экспорта")
            return

        path, _ = QFileDialog.getSaveFileName(
            self, "Сохранить отчёт", "ecp_export.xlsx", "Excel Files (*.xlsx)"
        )
        if not path:
            return

        wb = Workbook()
        ws = wb.active
        ws.title = "Учёт ЭЦП"

        headers = [
            "Владелец", "Организация", "Издатель", "Отпечаток",
            "Действует с", "Действует до", "OID", "ГОСТ", "Источник", "Статус", "Добавлено"
        ]
        ws.append(headers)

        for cell in ws[1]:
            cell.font = Font(bold=True)
            cell.alignment = Alignment(horizontal="center")

        for rec in records:
            ws.append([
                rec.get("cn", ""),
                rec.get("org", ""),
                rec.get("issuer", ""),
                rec.get("thumbprint", ""),
                rec.get("not_before", ""),
                rec.get("not_after", ""),
                rec.get("sig_oid", ""),
                "Да" if rec.get("is_gost") else "Нет",
                rec.get("path", ""),
                rec.get("status", ""),
                rec.get("created_at", "")
            ])

        for column in ws.columns:
            max_length = 0
            column_letter = column[0].column_letter
            for cell in column:
                try:
                    if len(str(cell.value)) > max_length:
                        max_length = len(str(cell.value))
                except:
                    pass
            adjusted_width = min(max_length + 2, 50)
            ws.column_dimensions[column_letter].width = adjusted_width

        wb.save(path)
        QMessageBox.information(self, "Успех", f"Данные экспортированы в:\n{path}")

    def scan_cryptopro(self):
        certs = scan_cryptopro_certificates()
        if certs is None:
            QMessageBox.warning(self, "Ошибка", "КриптоПро CSP не найден.")
            return
        if not certs:
            QMessageBox.information(self, "Сканирование", "ЭЦП не найдены.")
            return

        added = 0
        for cert in certs:
            if self.add_record_if_new(cert):
                added += 1

        if added > 0:
            QMessageBox.information(self, "Успех", f"Добавлено новых ЭЦП: {added}")
            self.check_expiry_alerts()  # Проверяем после добавления
        else:
            QMessageBox.information(self, "Информация", "Все найденные ЭЦП уже учтены.")

    def load_files(self):
        files, _ = QFileDialog.getOpenFileNames(
            self, "Выбрать файлы ЭЦП",
            "", "Certs and signatures (*.cer *.crt *.pem *.der *.pfx *.p12 *.p7s *.p7b)"
        )
        if not files:
            return

        added = 0
        for path in files:
            pwd = None
            if path.lower().endswith((".pfx", ".p12")):
                pwd, ok = QInputDialog.getText(self, "Пароль PFX", f"Пароль для {os.path.basename(path)}:")
                if not ok:
                    continue
                pwd = pwd.strip() or None

            records = inspect_path(path, pfx_password=pwd)
            for rec in records:
                if "error" in rec:
                    continue
                rec["path"] = path
                if self.add_record_if_new(rec):
                    added += 1

        if added > 0:
            QMessageBox.information(self, "Успех", f"Добавлено новых ЭЦП: {added}")
            self.check_expiry_alerts()
        else:
            QMessageBox.information(self, "Информация", "Все загруженные ЭЦП уже учтены.")

if __name__ == "__main__":
    app = QApplication(sys.argv)
    auth = AuthDialog()
    if auth.exec():
        window = SKZIApp(auth.password, auth.data)
        window.show()
        sys.exit(app.exec())