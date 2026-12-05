```rust
match bank.upload(&btf::de::SCT, &pain001) {
    Ok(order_id) => sent(order_id),
    // The bank may hold it: check HAC, never resend blindly.
    Err(e) if e.outcome_unknown() => review(e),
    Err(e) => refused(e), // nothing was ordered
}
```
