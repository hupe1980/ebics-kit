+++
title = "ebics-kit"
template = "index.html"

[[extra.faq]]
q = "What is EBICS?"
a = "EBICS (Electronic Banking Internet Communication Standard) is the protocol companies in Germany, Austria, Switzerland and France use to send SEPA payment files to their bank and fetch account statements back. Every request is signed and every file encrypted."

[[extra.faq]]
q = "Which banks does ebics-kit work with?"
a = "Any bank that offers EBICS 3.0 (schema H005). ebics-kit is tested end to end against an in-process bank and checked against xmllint, xmlsec1 and OpenSSL; it has not yet talked to a production bank."

[[extra.faq]]
q = "Does ebics-kit create pain.001 or parse camt.053?"
a = "No. It moves the files: signed, encrypted, verified and acknowledged. Building payment files and reading statements is left to an ISO 20022 library of your choice."

[[extra.faq]]
q = "What if the connection breaks during a payment upload?"
a = "ebics-kit never sends it again by itself. It reports whether the bank may hold the order. If so, the customer protocol (HAC) settles it: ebics-kit finds the order by its ID or by the SHA-256 of the file and says whether it was accepted, waits for signatures, or was rejected."

[[extra.faq]]
q = "Can I use it from async code?"
a = "Yes. The core is sans-I/O: it builds request bytes and reads response bytes, so any HTTP client on any executor can drive it. The blocking Client is one such driver."

[[extra.faq]]
q = "Do I need to write Rust?"
a = "No. The ebics command onboards, downloads statements, uploads payment files and changes keys from the shell or a cron job, with JSON output and stable exit codes."
+++
