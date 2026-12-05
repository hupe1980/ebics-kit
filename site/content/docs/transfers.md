+++
title = "Uploads and downloads"
description = "Business transaction formats, receipts, date ranges, the customer protocol and permissions."
weight = 30
+++

## Business transaction formats (BTF)

EBICS 3.0 names every file by a BTF: service, scope, option, container and message.
Presets cover the common ones:

| Preset | Direction | Message |
|---|---|---|
| `btf::de::SCT`, `SCT_INST` | upload | pain.001 credit transfer, instant |
| `btf::de::SDD_CORE`, `SDD_B2B` | upload | pain.008 direct debit |
| `btf::de::CAMT_052`, `CAMT_053`, `CAMT_054` | download | intraday, end of day, notifications (ZIP) |
| `btf::de::PAIN_002_SCT`, `PAIN_002_SDD`, `PAIN_002_SCT_INST` | download | status reports |
| `btf::ch::SCT`, `CAMT_052`, `CAMT_053`, `CAMT_054` | both | the Swiss variants |

Anything else is `Btf::new(service).scope(..).option(..).container(..).with_message(..)`.
`client.haa()` lists what the bank offers for download.

## Downloads

```rust
while let Some(statement) = bank.download(&btf::de::CAMT_053)? {
    store(&statement.data)?;
    statement.acknowledge()?; // or statement.reject()?
}
```

The bank keeps data until a receipt acknowledges it. ebics-kit never sends one by
itself: dropping the `Downloaded` value sends nothing, and the bank offers the same data
again next time. Store first, then acknowledge.

`download_range(&btf, DateRange)` fetches what falls into a range, also data delivered
before. `090005` (no data) is `Ok(None)`, not an error.

## Uploads

```rust
match bank.upload(&btf::de::SCT, &pain001) {
    Ok(order_id) => sent(order_id),
    Err(e) if e.outcome_unknown() => review(e),
    Err(e) => refused(e),
}
```

An upload ends in one of three ways:

- `Ok(order_id)`: the bank holds the order. It has not executed it yet; HAC reports what
  happens next.
- An error with `outcome_unknown() == false`: the bank refused it. Nothing was ordered.
- An error with `outcome_unknown() == true`: the connection broke after the first
  segment was sent. The bank may hold the order. Check HAC before sending the file again;
  ebics-kit never retries an upload.

## The customer protocol and permissions

| Call | Order | Returns |
|---|---|---|
| `hac(range)` | HAC | pain.002 customer protocol, like a download |
| `htd()`, `hkd()` | HTD, HKD | `Rights`: accounts and permissions |
| `haa()` | HAA | the BTFs available for download |
| `hpd()` | HPD | `BankParams`: URLs, protocol versions, options |
| `hev()` | HEV | the EBICS versions the server speaks |

After `refresh_rights()` the client checks every upload and download against HTD and
fails with `ErrorKind::NotOffered` before sending anything the bank would refuse.

## Size

Order data is sent in segments of one million base64 characters. `Limits` caps the
response size (4 MiB), the segment count (1024) and the inflated size (256 MiB); raise
them with `Session::with_limits` for larger files.
