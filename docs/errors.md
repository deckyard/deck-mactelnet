<!-- SPDX-License-Identifier: LGPL-3.0-only -->
<!-- SPDX-FileCopyrightText: Copyright (C) 2026 mplx <mplx@jennifer-lang.dev> -->

# Errors

A failed login throws an `Error` of kind `"mactelnet"` with the router's own
text; so do a refused MD5 login, an unknown local interface and a malformed
MAC address. A router
that does not answer within about three seconds of retransmits (a wrong MAC,
a mac-server that is off, another segment) is kind `"timeout"`. A socket
failure comes from `net` unchanged.

```jennifer
try {
    def s as mactelnet.Session init mactelnet.connect("eth0", "e4:8d:8c:11:22:33", "admin", "");
    mactelnet.close($s);
} catch (e) {
    if ($e.kind == "timeout") {
        io.printf("no answer: is the router on this segment?\n");
    } else {
        throw $e;
    }
}
```
