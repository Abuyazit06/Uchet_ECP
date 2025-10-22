import os
import sys
import shutil
from pathlib import Path

try:
    import PyInstaller.__main__
except ImportError:
    print("Установите PyInstaller: pip install pyinstaller")
    sys.exit(1)

MAIN_SCRIPT = "main.py"  # ← ваш файл
if not os.path.exists(MAIN_SCRIPT):
    print(f"Файл {MAIN_SCRIPT} не найден!")
    sys.exit(1)

# Очистка
for d in ["build", "dist"]:
    if os.path.exists(d):
        shutil.rmtree(d)

args = [
    '--name=Учёт СКЗИ',
    '--icon=app.ico',
    '--windowed',
    '--onefile',
    '--hidden-import=asn1crypto.x509',
    '--hidden-import=asn1crypto.cms',
    '--hidden-import=cryptography.hazmat.bindings._rust',
    '--clean',
    '--noconfirm',
    MAIN_SCRIPT
]

PyInstaller.__main__.run(args)
print("✅ Сборка завершена в папке dist/")