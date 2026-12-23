- TUN now reports the inner WireGuard or MASQUE path MTU for oversized
  IPv4 UDP packets with DF set and whole IPv6 UDP packets. The flow stays
  open. Fragmentation remains available for IPv4 without DF, reassembled
  datagrams and SOCKS UDP.
