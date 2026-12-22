```rust
let keyring = Keyring::open("acme.ebics", passphrase)?;
let mut bank = Client::new(keyring.session()?)?;

while let Some(statement) = bank.download(&btf::de::CAMT_053)? {
    for file in statement.files()? {   // unpacks a ZIP
        store(&file.data)?;            // persist first …
    }
    statement.acknowledge()?;          // … then tell the bank
}
```
