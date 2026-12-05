# ebics-kit

EBICS 3.0 (schema H005) for Rust: the customer side of the bank channel that carries SEPA
payment files to a bank and account statements back. Sans-I/O: the caller owns the HTTPS
connection, the keys' storage and the clock.

This first release holds one function, the check for an EBICS order ID:

```rust
use ebics_kit::is_order_id;

assert!(is_order_id("A0X7"));
assert!(!is_order_id("a0x7"));
```

Key initialisation (INI, HIA, HPB), uploads and downloads with business transaction
formats (BTF) and the customer protocol follow in 0.1.

Dual-licensed under MIT or Apache-2.0.
