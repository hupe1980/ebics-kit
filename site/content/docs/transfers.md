+++
title = "Uploads and downloads"
description = "Send SEPA files and fetch statements over EBICS 3.0: BTFs, receipts, ZIP containers, and how to find out whether the bank has an order."
weight = 30

[extra]
seo_title = "EBICS uploads, downloads and order status (BTU, BTD, HAC)"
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
    for file in statement.files()? {
        store(&file.data)?;
    }
    statement.acknowledge()?; // or statement.reject()?
}
```

The bank keeps data until a receipt acknowledges it. ebics-kit never sends one by
itself: dropping the `Downloaded` value sends nothing, and the bank offers the same data
again next time. Store first, then acknowledge.

`files()` unpacks a ZIP container, or returns the download itself if it is none; banks
send both under the same BTF. All entries are checked before one is returned, within
`Limits`. If the archive is damaged, `data` still holds it: store that. An entry's name is
the archive's choice, so do not use it as a path. `ebics_kit::unpack` does the same for a
stored file.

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

- `Ok(order_id)`: the bank holds the order. It has not executed it yet; the
  customer protocol reports what happens next.
- An error with `outcome_unknown() == false`: the bank refused it. Nothing was ordered.
- An error with `outcome_unknown() == true`: the last segment was sent and no answer
  settled the order. The bank may hold it. ebics-kit never retries an upload.

The customer protocol (HAC) settles the third case, also after a crash that lost the order
ID, because banks report the SHA-256 of each file:

```rust
match bank.hac(DateRange::last_days(3))?.find(&pain001) {
    Some(order) if order.status().is_held() => sent(order.id()),
    Some(_) => send_again(),   // rejected or cancelled
    None => ask_later(),       // not listed: still unknown
}
```

| `Status` | Held | The bank |
|---|---|---|
| `Pending` | yes | has the order and is not done checking it |
| `AwaitingSignatures` | yes | waits for more signatures |
| `Accepted` | yes | passed it on to processing |
| `Duplicate` | yes | refused this attempt because it already has the content |
| `Rejected` | no | will not carry it out: `order.reason()` |
| `Cancelled` | no | will not carry it out: a user cancelled it |

Do not judge an order by its end mark alone: banks close a cancelled order with the
positive one. `Accepted` is not executed; the bank's pain.002 for the file says that.
A bank that reports no digests is asked by order ID (`Error::order_id`, `Protocol::order`).
Banks keep the protocol for a limited time, the Bundesbank for ten business days.

## The customer protocol and permissions

| Call | Order | Returns |
|---|---|---|
| `hac(range)` | HAC | `hac::Protocol`: orders and every step the bank took |
| `download_hac(range)` | HAC | the same as a file (pain.002), like a download |
| `htd()`, `hkd()` | HTD, HKD | `Rights`: accounts and permissions |
| `haa()` | HAA | the BTFs available for download |
| `hpd()` | HPD | `BankParams`: URLs, protocol versions, options |
| `hev()` | HEV | the EBICS versions the server speaks |

After `refresh_rights()` the client checks every upload and download against HTD and
fails with `ErrorKind::NotOffered` before sending anything the bank would refuse.

## Size

Order data is sent in segments of one million base64 characters. `Limits` caps the
response size (4 MiB), the segment count (1024) the inflated size (256 MiB), and what a
ZIP container may hold (1000 files, 256 MiB); raise them with `Session::with_limits` for larger files.
