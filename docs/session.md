# A session

```jennifer
# "eth0" faces the router; its MAC is read from /sys/class/net/eth0/address
def s as mactelnet.Session init mactelnet.connect("eth0", "e4:8d:8c:11:22:33", "admin", "");
def banner as string init mactelnet.recv($s, 1000);

mactelnet.send($s, "/ip address add address=192.168.88.10/24 interface=ether1\r\n");
def out as string init mactelnet.recv($s, 1500);

mactelnet.close($s);
```

The console is the router's text CLI, not the API: send a command line ending
in `\r\n`, as you would type it, and read the echo and output with `recv`.
`recv` returns what has arrived, possibly `""`, and passes the CLI's ANSI
escapes through. It waits at most `timeoutMs`, even while output keeps coming;
call it again for the rest. `closed` tells whether the session is over, ended
by the router or by `close`. From then on `send` throws kind `"closed"`, and
`recv` returns what is left and then throws it too.

Output the router sends while you are not calling `recv` (during `send`, say)
is kept for the next `recv`, up to 1 Mi characters. A packet past that is not
acknowledged, so the router sends it again after a `recv` has made room. A
`send` that meets a full buffer throws kind `"limit"`: its text was sent, so
call `recv` rather than sending it again.

Output that is not UTF-8 (a comment typed in a legacy code page) is dropped,
packet by packet, and the next `recv` throws kind `"mactelnet"` once; call it
again for the rest.

A blank password is valid; a factory-default router has `admin` with none.

## The local interface

MAC-Telnet is link-local: the host and the router must share a Layer-2
segment. Packets go to the broadcast address on UDP port 20561 with both MACs
inside, so they reach a router that has no address yet.

`iface` stamps the packets with that interface's MAC, and the socket is bound
to the interface (`SO_BINDTODEVICE`) so the broadcast leaves through it. The
bind needs no privilege on Linux™ 5.7 and later; older kernels need
`CAP_NET_RAW`, and without it the socket stays unbound. With one network link
up that does not matter; with several, an unprivileged run on an old kernel
can send out the wrong one and time out.

RouterOS answers MAC-Telnet on every interface by default. A router with
`/tool mac-server` narrowed does not answer, and `connect` times out.
