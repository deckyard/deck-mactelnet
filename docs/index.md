<!-- SPDX-License-Identifier: LGPL-3.0-only -->
<!-- SPDX-FileCopyrightText: Copyright (C) 2026 mplx <mplx@jennifer-lang.dev> -->

# @deckyard/mactelnet

A MikroTik™ MAC-Telnet™ client: a console to a RouterOS™ device by its MAC
address, with no IP configured on either side, as Winbox™'s "Neighbors" console
does. It is how a fresh or just-reset router gets its first address, before
you move on to the RouterOS API over IP (`@deckyard/mikrotik`). The full API
is on the [cheatsheet](cheatsheet.md).

## Conventions

Snippets assume this import:

```jennifer
import "@deckyard/mactelnet/" as mactelnet;
```

The trailing slash resolves to the entry module.

## Guides

| Page | What it covers |
|---|---|
| [A session](session.md) | sending command lines to the router's console, and the local interface |
| [Login](login.md) | the login methods the router picks by its salt |
| [Errors](errors.md) | failed logins and the error kinds |

## Runtime

Needs `net` and Linux (broadcast UDP, the MAC from sysfs), so it runs on the
default `jennifer` binary only.

MAC-Telnet is cleartext: the password proof is hashed, but every command and
its output can be read by any host on the segment. Use it to bootstrap a
router on a wire you trust, then switch to api-ssl over IP.

## Trademarks

MikroTik™ and RouterOS™ are trademarks of SIA "Mikrotīkls". Linux™ is a
trademark of Linus Torvalds. Other product and company names may be
trademarks of their respective owners. They are used only to identify the
products this deck works with. This deck is an independent project, not
affiliated with, sponsored or endorsed by SIA Mikrotikls or Linus Torvalds.
