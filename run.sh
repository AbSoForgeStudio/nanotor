#!/usr/bin/env bash
# NanoTor Lab - easy start script (Django)
set -e

if [ ! -d "venv" ]; then
    echo "[*] Creating virtual environment..."
    python3 -m venv venv
fi

source venv/bin/activate

echo "[*] Installing dependencies..."
pip install -r requirements.txt

echo "[*] Running migrations..."
python manage.py migrate

echo "[*] Seeding default admin (admin/admin)..."
python manage.py init_admin

echo "[*] Starting NanoTor Lab..."
echo "[*] Open http://127.0.0.1:8000 in your browser"
echo "[*] Admin panel: http://127.0.0.1:8000/admin/"
python manage.py runserver 127.0.0.1:8000
