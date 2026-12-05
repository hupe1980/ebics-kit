```console
$ ebics setup --url https://ebics.bank.example/ebicsweb --host BANKHOST --partner P1 --user U1
$ ebics accept                               # after the bank activated you
$ ebics download camt.053 --dir statements   # each file on disk before the receipt
$ ebics upload sct pain001.xml
The bank holds order A0F3.
```
