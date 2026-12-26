-- Support stable platform-wide and filtered certificate inventory pages.
CREATE INDEX IF NOT EXISTS issued_certificates_inventory_order_idx
    ON issued_certificates (created_at DESC, id DESC);

CREATE INDEX IF NOT EXISTS issued_certificates_inventory_domain_idx
    ON issued_certificates (trust_domain_id, created_at DESC, id DESC);
