```rust
match bank.upload(&btf::de::SCT, &pain001) {
    Ok(order_id) => sent(order_id),
    // The bank may hold it: hac(range)?.find(&file) tells.
    Err(e) if e.outcome_unknown() => review(e),
    Err(e) => refused(e), // nothing was ordered
}
```
