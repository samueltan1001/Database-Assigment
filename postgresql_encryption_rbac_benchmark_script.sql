-- STEP 1: Enable pgcrypto extension
CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- STEP 2: Clean up previous runs (safe to re-run)
DROP VIEW IF EXISTS v_customers_masked;
DROP TABLE IF EXISTS customers_plain;
DROP TABLE IF EXISTS customers_encrypted;

-- STEP 3: Create Unencrypted Baseline Table
CREATE TABLE customers_plain (
    customer_id  SERIAL PRIMARY KEY,
    region       VARCHAR(20) NOT NULL,
    account_tier VARCHAR(20) NOT NULL,
    full_name    VARCHAR(100) NOT NULL,
    email        VARCHAR(120) NOT NULL,
    national_id  VARCHAR(30) NOT NULL,
    created_at   TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- STEP 4: Create Encrypted Table (AES-256 via pgcrypto BYTEA columns)
CREATE TABLE customers_encrypted (
    customer_id     SERIAL PRIMARY KEY,
    region          VARCHAR(20) NOT NULL,
    account_tier    VARCHAR(20) NOT NULL,
    full_name_enc   BYTEA NOT NULL,
    email_enc       BYTEA NOT NULL,
    national_id_enc BYTEA NOT NULL,
    created_at      TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- STEP 5: Create B-Tree Indexes on Non-Sensitive Filter Column (region)
CREATE INDEX idx_plain_region ON customers_plain(region);
CREATE INDEX idx_enc_region   ON customers_encrypted(region);

-- STEP 6: Insert 10,000 Records into Unencrypted Table (Highlight & F5 alone)
INSERT INTO customers_plain (region, account_tier, full_name, email, national_id)
SELECT
    (ARRAY['North','South','East','West'])[1 + (g % 4)],
    (ARRAY['Standard','Gold','Platinum'])[1 + (g % 3)],
    'Customer ' || g,
    'user' || g || '@example.com',
    'MY-' || LPAD(g::TEXT, 8, '0')
FROM generate_series(1, 10000) AS g;

-- STEP 7: Insert 10,000 Records into Encrypted Table (Highlight & F5 alone)
INSERT INTO customers_encrypted (region, account_tier, full_name_enc, email_enc, national_id_enc)
SELECT
    (ARRAY['North','South','East','West'])[1 + (g % 4)],
    (ARRAY['Standard','Gold','Platinum'])[1 + (g % 3)],
    pgp_sym_encrypt('Customer ' || g,              'SEG2102_Demo_AES256_Key!', 'cipher-algo=aes256'),
    pgp_sym_encrypt('user' || g || '@example.com', 'SEG2102_Demo_AES256_Key!', 'cipher-algo=aes256'),
    pgp_sym_encrypt('MY-' || LPAD(g::TEXT, 8, '0'),'SEG2102_Demo_AES256_Key!', 'cipher-algo=aes256')
FROM generate_series(1, 10000) AS g;

-- STEP 8: Measure Read Latency — Unencrypted (Highlight & F5 alone)
EXPLAIN ANALYZE
SELECT customer_id, region, account_tier, full_name, email, national_id
FROM customers_plain
WHERE region = 'North';

-- STEP 9: Measure Read + Decrypt Latency — Encrypted (Highlight & F5 alone)
EXPLAIN ANALYZE
SELECT
    customer_id,
    region,
    account_tier,
    pgp_sym_decrypt(full_name_enc,   'SEG2102_Demo_AES256_Key!') AS full_name,
    pgp_sym_decrypt(email_enc,       'SEG2102_Demo_AES256_Key!') AS email,
    pgp_sym_decrypt(national_id_enc, 'SEG2102_Demo_AES256_Key!') AS national_id
FROM customers_encrypted
WHERE region = 'North';

-- STEP 10: Measure Table + Index Storage Size (Highlight & F5 alone)
SELECT
    table_name,
    pg_size_pretty(pg_total_relation_size(table_name)) AS total_size,
    pg_total_relation_size(table_name)                 AS bytes
FROM (VALUES ('customers_plain'), ('customers_encrypted')) AS t(table_name);

-- STEP 11: RBAC Setup & Masked View (0 Data Leaks for Low-Privilege Role)
CREATE OR REPLACE VIEW v_customers_masked AS
SELECT
    customer_id,
    region,
    account_tier,
    '[ENCRYPTED]' AS full_name,
    '[ENCRYPTED]' AS email,
    '[ENCRYPTED]' AS national_id,
    created_at
FROM customers_encrypted;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'analyst_readonly') THEN
        CREATE ROLE analyst_readonly NOLOGIN;
    END IF;
END
$$;

REVOKE ALL ON customers_encrypted FROM analyst_readonly;
GRANT SELECT ON v_customers_masked TO analyst_readonly;

-- STEP 12: Verify Masked View Output (safe for low-privilege analyst role)
SELECT * FROM v_customers_masked LIMIT 5;

-- STEP 13: PostgreSQL storage numbers
SELECT
    table_name,
    pg_size_pretty(pg_total_relation_size(table_name)) AS total_size,
    pg_total_relation_size(table_name)                 AS bytes
FROM (VALUES ('customers_plain'), ('customers_encrypted')) AS t(table_name);

-- STEP 14: Unencrypted read
EXPLAIN ANALYZE
SELECT customer_id, region, account_tier, full_name, email, national_id
FROM customers_plain
WHERE region = 'North';

-- STEP 15: Encrypted read + decrypt
EXPLAIN ANALYZE
SELECT
    customer_id,
    region,
    account_tier,
    pgp_sym_decrypt(full_name_enc,   'SEG2102_Demo_AES256_Key!') AS full_name,
    pgp_sym_decrypt(email_enc,       'SEG2102_Demo_AES256_Key!') AS email,
    pgp_sym_decrypt(national_id_enc, 'SEG2102_Demo_AES256_Key!') AS national_id
FROM customers_encrypted
WHERE region = 'North';