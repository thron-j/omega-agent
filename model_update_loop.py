#!/usr/bin/env python3
# model_update_loop.py – Fully automated model updater for Omega Agent

import os
import hashlib
import time
import urllib.request
import shutil
import threading
from datetime import datetime

MODEL_DIR = os.path.join(os.path.dirname(__file__), "ai_models")
ACTIVE_MODEL = os.path.join(MODEL_DIR, "diamond_model.onnx")
TEMP_MODEL = os.path.join(MODEL_DIR, "diamond_model_latest.onnx")
UPDATE_URL = "https://yourserver.com/models/diamond_model.onnx"  # <-- CHANGE THIS
CHECK_INTERVAL = 3600  # seconds (1 hour)

LOG_PATH = os.path.join(MODEL_DIR, "model_update.log")

def log(msg):
    timestamp = datetime.utcnow().strftime("[%Y-%m-%d %H:%M:%S UTC]")
    with open(LOG_PATH, "a") as f:
        f.write(f"{timestamp} {msg}\n")
    print(f"{timestamp} {msg}")

def sha256sum(filepath):
    h = hashlib.sha256()
    with open(filepath, "rb") as f:
        for chunk in iter(lambda: f.read(4096), b""):
            h.update(chunk)
    return h.hexdigest()

def download_model(temp_path):
    try:
        urllib.request.urlretrieve(UPDATE_URL, temp_path)
        log("Downloaded new model to temp path.")
        return True
    except Exception as e:
        log(f"Download failed: {e}")
        return False

def update_model():
    if not download_model(TEMP_MODEL):
        return

    if not os.path.exists(ACTIVE_MODEL):
        log("No active model found. Copying downloaded model as initial.")
        shutil.copy(TEMP_MODEL, ACTIVE_MODEL)
        os.remove(TEMP_MODEL)
        return

    current_hash = sha256sum(ACTIVE_MODEL)
    new_hash = sha256sum(TEMP_MODEL)

    if current_hash == new_hash:
        log("Model is already up to date.")
        os.remove(TEMP_MODEL)
    else:
        backup_path = f"{ACTIVE_MODEL}.bak"
        shutil.copy(ACTIVE_MODEL, backup_path)
        shutil.copy(TEMP_MODEL, ACTIVE_MODEL)
        os.remove(TEMP_MODEL)
        log(f"Model updated. Backup saved at {backup_path}")

def updater_loop():
    os.makedirs(MODEL_DIR, exist_ok=True)
    log("Model update loop started.")
    while True:
        update_model()
        time.sleep(CHECK_INTERVAL)

# 👇 AUTO-RUN ON AGENT STARTUP
if __name__ == "__main__":
    t = threading.Thread(target=updater_loop, daemon=True)
    t.start()
    
    # Keep main thread alive forever
    while True:
        time.sleep(3600)
