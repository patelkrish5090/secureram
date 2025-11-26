import os
import time
import json
import sqlite3
import hashlib
import random
import sys
from PIL import Image 

# CONFIGURATION: Default to Secure RAM, but allow override
SECURE_PATH = sys.argv[1] if len(sys.argv) > 1 else "/mnt/secure_zone"
TEST_DIR = os.path.join(SECURE_PATH, "benchmark_data")

def setup():
    if not os.path.exists(TEST_DIR):
        os.makedirs(TEST_DIR)
    print(f"[*] Running benchmarks on: {SECURE_PATH}")

def measure_time(func):
    def wrapper(*args, **kwargs):
        start = time.time()
        result = func(*args, **kwargs)
        end = time.time()
        print(f"    -> Time taken: {end - start:.4f} seconds")
        return end - start
    return wrapper

# --- APP 1: Secure Logger ---
@measure_time
def app_logger(lines=5000):
    print(f"[1] Running Secure Logger ({lines} entries)...")
    path = os.path.join(TEST_DIR, "sensor.log")
    with open(path, "w") as f:
        for i in range(lines):
            f.write(f"TIMESTAMP={time.time()} | SENSOR_ID=CTX_{i} | VALUE={random.random()}\n")

# --- APP 2: Password Vault ---
@measure_time
def app_vault():
    print("[2] Running Password Vault Manager...")
    data = {"passwords": []}
    for i in range(500):
        data["passwords"].append({
            "site": f"bank_{i}.com",
            "user": f"user_{i}",
            "pass": hashlib.sha256(str(i).encode()).hexdigest()
        })
    path = os.path.join(TEST_DIR, "vault.json")
    with open(path, "w") as f:
        json.dump(data, f)
    with open(path, "r") as f:
        json.load(f)

# --- APP 3: Image Processor ---
@measure_time
def app_image_proc():
    print("[3] Running Secure Image Processor...")
    img = Image.new('RGB', (512, 512), color = 'red')
    path = os.path.join(TEST_DIR, "secure_img.png")
    img.save(path)
    Image.open(path).verify()

# --- APP 4: SQLite Database ---
@measure_time
def app_database():
    print("[4] Running SQLite Transaction Bench...")
    db_path = os.path.join(TEST_DIR, "secure.db")
    if os.path.exists(db_path): os.remove(db_path)
    conn = sqlite3.connect(db_path)
    c = conn.cursor()
    c.execute('''CREATE TABLE secrets (id INT, code TEXT)''')
    data = [(i, f"SECRET_{i}") for i in range(2000)]
    c.executemany('INSERT INTO secrets VALUES (?,?)', data)
    conn.commit()
    conn.close()

# --- APP 5: Large File Integrity ---
@measure_time
def app_integrity(size_mb=10):
    print(f"[5] Running Integrity Check ({size_mb}MB)...")
    path = os.path.join(TEST_DIR, "bigfile.bin")
    data = os.urandom(size_mb * 1024 * 1024)
    original_hash = hashlib.md5(data).hexdigest()
    with open(path, "wb") as f:
        f.write(data)
    with open(path, "rb") as f:
        read_hash = hashlib.md5(f.read()).hexdigest()
    if original_hash != read_hash:
        print("    [!] FAIL: CORRUPTION DETECTED")

if __name__ == "__main__":
    try:
        setup()
        t1 = app_logger()
        t2 = app_vault()
        t3 = app_image_proc()
        t4 = app_database()
        t5 = app_integrity()
        print(f"\nTotal Time: {t1+t2+t3+t4+t5:.4f}s")
    except Exception as e:
        print(f"\n[!] ERROR: {e}")