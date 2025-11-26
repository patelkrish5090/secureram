import multiprocessing
import os
import time
import json
import sqlite3
import hashlib
import random
import sys
from PIL import Image 

# CONFIGURATION
SECURE_PATH = "/mnt/secure_zone"
TEST_DIR = os.path.join(SECURE_PATH, "benchmark_data")

def setup():
    if not os.path.exists(TEST_DIR):
        os.makedirs(TEST_DIR)

# --- THE 5 WORKLOADS (Same as before, removed timing decorators for cleanliness) ---

def app_logger():
    pid = os.getpid()
    print(f"[Logger {pid}] STARTING - Writing 10,000 lines...")
    path = os.path.join(TEST_DIR, "sensor.log")
    with open(path, "w") as f:
        for i in range(10000):
            f.write(f"TIMESTAMP={time.time()} | SENSOR_ID=CTX_{i} | CRITICAL_DATA_VALUE={random.random()}\n")
    print(f"[Logger {pid}] DONE")

def app_vault():
    pid = os.getpid()
    print(f"[Vault  {pid}] STARTING - Encrypting Passwords...")
    data = {"passwords": []}
    for i in range(1000):
        data["passwords"].append({
            "site": f"bank_{i}.com",
            "pass": hashlib.sha256(str(i).encode()).hexdigest()
        })
    path = os.path.join(TEST_DIR, "vault.json")
    with open(path, "w") as f:
        json.dump(data, f)
    # Read back to verify
    with open(path, "r") as f:
        json.load(f)
    print(f"[Vault  {pid}] DONE")

def app_image_proc():
    pid = os.getpid()
    print(f"[Image  {pid}] STARTING - Generating Noise Bitmap...")
    img = Image.new('RGB', (1024, 1024), color = 'red') # Larger image for stress
    path = os.path.join(TEST_DIR, "secure_img.png")
    img.save(path)
    print(f"[Image  {pid}] DONE")

def app_database():
    pid = os.getpid()
    print(f"[SQLite {pid}] STARTING - 5000 Transactions...")
    db_path = os.path.join(TEST_DIR, "secure.db")
    if os.path.exists(db_path): os.remove(db_path)
    conn = sqlite3.connect(db_path)
    c = conn.cursor()
    c.execute('''CREATE TABLE secrets (id INT, code TEXT)''')
    data = [(i, f"SECRET_{i}") for i in range(5000)]
    c.executemany('INSERT INTO secrets VALUES (?,?)', data)
    conn.commit()
    conn.close()
    print(f"[SQLite {pid}] DONE")

def app_integrity():
    pid = os.getpid()
    print(f"[Integrity {pid}] STARTING - 20MB File Write/Read...")
    path = os.path.join(TEST_DIR, "bigfile.bin")
    data = os.urandom(20 * 1024 * 1024) # 20 MB
    with open(path, "wb") as f:
        f.write(data)
    with open(path, "rb") as f:
        f.read()
    print(f"[Integrity {pid}] DONE")

if __name__ == "__main__":
    setup()
    print(f"--- LAUNCHING PARALLEL STRESS TEST ON {SECURE_PATH} ---")
    
    # Create processes
    p1 = multiprocessing.Process(target=app_logger)
    p2 = multiprocessing.Process(target=app_vault)
    p3 = multiprocessing.Process(target=app_image_proc)
    p4 = multiprocessing.Process(target=app_database)
    p5 = multiprocessing.Process(target=app_integrity)

    start_time = time.time()

    # Start them all at once
    p1.start()
    p2.start()
    p3.start()
    p4.start()
    p5.start()

    # Wait for all to finish
    p1.join()
    p2.join()
    p3.join()
    p4.join()
    p5.join()

    end_time = time.time()
    print(f"\n--- ALL TASKS COMPLETED IN {end_time - start_time:.4f} SECONDS ---")