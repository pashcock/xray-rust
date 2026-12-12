- TUN reassembles IPv4 and IPv6 UDP fragments before routing and splits
  large replies at the host MTU. Reassembly has time and memory limits.
  An enabled TUN admission policy continues to reject fragmented input.
