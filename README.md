# SeedMask — SQL, CSV & JSONL Deterministic PII Anonymizer

Deterministic, format-preserving Apify Actor for anonymizing **PostgreSQL `COPY ... FROM stdin`**, **SQL `INSERT INTO`**, **RFC 4180 CSV**, and **JSONL/JSON** fixtures with **HMAC-SHA256 referential-integrity pseudonyms**.

## Key Capabilities
- **Cross-Table Foreign-Key Safe**: Share a `sessionSalt` so identical emails, phones, and cards map to identical synthetic values across related tables.
- **Checksum-Valid Synthetic Replacements**: Generates ISO/IEC 7812 Luhn-valid sandbox cards (`400000...`), RFC 2606 `@example.test` emails, and RFC 5737 documentation IPv4 addresses.
- **Zero-Plaintext Audit Certificate**: Emits SHA-256 input/output digests and redacted column summaries without storing reversible plaintext.

## Pay-Per-Event Pricing
- `dataset-anonymized`: Charged once per anonymized SQL/CSV/JSONL dataset.
- `pii-audit-report-generated`: Charged once per Markdown compliance audit certificate.

## License
MIT
