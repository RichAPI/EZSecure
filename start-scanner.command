#!/bin/bash
# EZSecure Wi-Fi scanner launcher (Mac / Linux). Double-click this file to start.
cd "$(dirname "$0")" || exit 1

if ! command -v python3 >/dev/null 2>&1; then
  echo "Python 3 is needed. Install it from https://www.python.org/downloads/ and try again."
  read -n 1 -s -r -p "Press any key to close..."; exit 1
fi

if [ ! -d .venv ]; then
  echo "First-time setup (takes about a minute)..."
  python3 -m venv .venv || { echo "Could not set up Python."; read -n 1 -s -r -p "Press any key to close..."; exit 1; }
fi

source .venv/bin/activate
pip install -q -r requirements-scanner.txt || { echo "Could not install the scanner's packages. Check your internet connection."; read -n 1 -s -r -p "Press any key to close..."; exit 1; }

python local_scanner.py
echo
read -n 1 -s -r -p "Scanner stopped. Press any key to close..."
