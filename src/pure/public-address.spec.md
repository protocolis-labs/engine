# public-address

`isPublicAddress(address)` takes one numeric IP address as a string and returns `true` only for a public internet
address. It has no DNS, I/O, clock, or retained state. The JSON vectors in `tests/vectors/public-address.vectors.json`
are the cross-language contract (JavaScript now; Rust later). `isPublicIpv4` and `isPublicIpv6` are the same rule for
one family.

Not public: IPv4 0/8, 10/8, 100.64/10 (CGNAT), 127/8, 169.254/16 (link-local, cloud metadata), 172.16/12, 192.0.0/24,
192.0.2/24, 192.168/16, 198.18/15, 198.51.100/24, 203.0.113/24 and 224/4 and above (multicast, reserved, broadcast);
IPv6 outside 2000::/3 (loopback, link-local, unique local, multicast) and 2001:db8::/32; an IPv4-mapped IPv6 address
follows its IPv4 rule. A zone suffix (`%en0`) is ignored. A hostname, an empty string, or anything that is not a canonical
dotted quad or an IPv6 literal is not public.

Callers resolve names themselves and decide what a non-public answer means: public acquisition refuses the destination;
the egress proxy with `APC_PROXY_PUBLIC_ONLY=1` refuses the proxy (`proxy_address_not_public`) and dials the address it
checked.
