"""
SEG2102 Database Management Systems - Final Assessment
Topic: Database Encryption Techniques (NoSQL Benchmark Component)
Lead Author: Darryl

This script benchmarks MongoDB (NoSQL Document Store) using:
  1. Unencrypted baseline collection
  2. Application/Client-Side Field-Level Encryption (AES-256-GCM via PyCryptodome/cryptography)
  3. SHA-256 HMAC hashing for searchable encrypted fields (blind index)

Prerequisites:
  pip install pymongo cryptography faker
  Ensure MongoDB is running locally on mongodb://localhost:27017/
"""

import os
import time
import base64
import hashlib
import hmac
import statistics
from faker import Faker
from pymongo import MongoClient, ASCENDING
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# Configuration
MONGO_URI = os.getenv("MONGO_URI", "mongodb://localhost:27017/")
DB_NAME = "seg2102_encryption_db"
NUM_RECORDS = 10000
NUM_QUERIES = 100

fake = Faker()
Faker.seed(42)

# Generate a 256-bit AES key and HMAC key (in production, store in a KMS / Vault)
AES_KEY = AESGCM.generate_key(bit_length=256)
aesgcm = AESGCM(AES_KEY)
HMAC_KEY = os.urandom(32)


def encrypt_field(plaintext: str) -> str:
    """Encrypts a UTF-8 string using AES-256-GCM and returns Base64(nonce + ciphertext)."""
    nonce = os.urandom(12)
    ciphertext = aesgcm.encrypt(nonce, plaintext.encode("utf-8"), None)
    return base64.b64encode(nonce + ciphertext).decode("ascii")


def decrypt_field(token: str) -> str:
    """Decrypts a Base64(nonce + ciphertext) token produced by encrypt_field."""
    raw = base64.b64decode(token.encode("ascii"))
    nonce, ciphertext = raw[:12], raw[12:]
    return aesgcm.decrypt(nonce, ciphertext, None).decode("utf-8")


def blind_index(value: str) -> str:
    """Creates a deterministic HMAC-SHA256 blind index for exact-match lookups."""
    return hmac.new(HMAC_KEY, value.encode("utf-8"), hashlib.sha256).hexdigest()


def run_benchmark():
    client = MongoClient(MONGO_URI)
    db = client[DB_NAME]

    plain_col = db["customers_plain"]
    enc_col = db["customers_encrypted"]

    plain_col.drop()
    enc_col.drop()

    print(f"Generating {NUM_RECORDS} synthetic customer documents...")
    plain_docs = []
    enc_docs = []
    sample_emails = []

    for i in range(NUM_RECORDS):
        email = f"user{i}@example.com"
        name = fake.name()
        credit_card = fake.credit_card_number()
        balance = round(fake.pyfloat(left_digits=4, right_digits=2, positive=True), 2)

        if i < NUM_QUERIES:
            sample_emails.append(email)

        plain_docs.append({
            "customer_id": i,
            "name": name,
            "email": email,
            "credit_card": credit_card,
            "balance": balance,
        })

        enc_docs.append({
            "customer_id": i,
            "name": name,
            "email_hash": blind_index(email),          # Blind index for equality search
            "email_enc": encrypt_field(email),         # AES-256-GCM encrypted
            "credit_card_enc": encrypt_field(credit_card),
            "balance": balance,
        })

    # --- 1. INSERT BENCHMARK ---
    t0 = time.perf_counter()
    plain_col.insert_many(plain_docs)
    plain_insert_ms = (time.perf_counter() - t0) * 1000

    t0 = time.perf_counter()
    enc_col.insert_many(enc_docs)
    enc_insert_ms = (time.perf_counter() - t0) * 1000

    # Create indexes for fair equality lookups
    plain_col.create_index([("email", ASCENDING)])
    enc_col.create_index([("email_hash", ASCENDING)])

    # --- 2. READ + DECRYPT LATENCY BENCHMARK ---
    plain_latencies = []
    for email in sample_emails:
        t0 = time.perf_counter()
        doc = plain_col.find_one({"email": email})
        _ = doc["credit_card"]
        plain_latencies.append((time.perf_counter() - t0) * 1000)

    enc_latencies = []
    for email in sample_emails:
        t0 = time.perf_counter()
        doc = enc_col.find_one({"email_hash": blind_index(email)})
        _ = decrypt_field(doc["credit_card_enc"])
        enc_latencies.append((time.perf_counter() - t0) * 1000)

    # --- 3. STORAGE SIZE (MB) ---
    plain_stats = db.command("collStats", "customers_plain")
    enc_stats = db.command("collStats", "customers_encrypted")
    plain_size_mb = plain_stats["storageSize"] / (1024 * 1024)
    enc_size_mb = enc_stats["storageSize"] / (1024 * 1024)

    # --- 4. PRINT SUMMARY ---
    print("\n=== MONGODB (NoSQL) ENCRYPTION BENCHMARK RESULTS ===")
    print(f"Records: {NUM_RECORDS} | Timed Lookups: {NUM_QUERIES}")
    print("-" * 56)
    print(f"Plain Insert Time      : {plain_insert_ms:.2f} ms")
    print(f"Encrypted Insert Time  : {enc_insert_ms:.2f} ms")
    print(f"Avg Plain Read Latency : {statistics.mean(plain_latencies):.4f} ms")
    print(f"Avg Enc Read+Decrypt   : {statistics.mean(enc_latencies):.4f} ms")
    print(f"Plain Storage Size     : {plain_size_mb:.3f} MB")
    print(f"Encrypted Storage Size : {enc_size_mb:.3f} MB")
    overhead_pct = ((enc_size_mb - plain_size_mb) / plain_size_mb) * 100 if plain_size_mb > 0 else 0
    print(f"Storage Overhead (%)   : {overhead_pct:.2f}%")
    print("-" * 56)

    client.close()


if __name__ == "__main__":
    run_benchmark()
