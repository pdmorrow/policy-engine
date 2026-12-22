-- CSR-based enrollment issuance.
--
-- The agent's PKCS#10 CSR is held here between RequestEnrollment and operator
-- approval (or token auto-approval), which signs it. The private key never
-- leaves the agent, so `node_certs` now holds only the issued certificate.
CREATE TABLE IF NOT EXISTS enrollment_csrs (
    node_id TEXT PRIMARY KEY REFERENCES nodes(id),
    csr_pem TEXT NOT NULL
);

-- Earlier versions generated the node's mTLS key on the controller and stored
-- it in `node_certs` as `key_pem + cert_pem`. Strip the private key from any
-- such row, keeping only the certificate.
UPDATE node_certs
SET cert_pem = substr(cert_pem, instr(cert_pem, '-----BEGIN CERTIFICATE-----'))
WHERE instr(cert_pem, 'PRIVATE KEY') > 0
  AND instr(cert_pem, '-----BEGIN CERTIFICATE-----') > 0;
