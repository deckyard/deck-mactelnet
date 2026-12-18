<!-- SPDX-License-Identifier: LGPL-3.0-only -->
<!-- SPDX-FileCopyrightText: Copyright (C) 2026 mplx <mplx@jennifer-lang.dev> -->

# Login

The router picks the login method by the salt it sends:

| Salt | Method | RouterOS |
|---|---|---|
| 49 bytes | EC-SRP over Curve25519 (`crypto.mtwei*`) | 6.43 and later, all of v7 |
| 16 bytes | MD5: `0x00` + MD5(`0x00` + password + salt) | before 6.43 |

Neither sends the password itself, but an MD5 proof is enough to test
password guesses against offline, for anyone who captures it on the segment
or a host that answers in the router's place and offers the 16-byte salt. So
`connect` speaks EC-SRP only, and refuses a router offering MD5 with an
`Error` of kind `"mactelnet"` before the proof is sent.

To reach a router older than 6.43, opt in on a wire you trust, and upgrade the
router once you are in:

```jennifer
def o as mactelnet.Options init mactelnet.options("eth0", "e4:8d:8c:11:22:33", "admin", "");
$o.allowLegacyMd5 = true;
def s as mactelnet.Session init mactelnet.connectWith($o);
```
