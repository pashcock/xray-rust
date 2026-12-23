- Under UDP reassembly pressure, TUN, WireGuard and MASQUE evict the
  incomplete datagram that has gone longest without a new fragment.
  Duplicate fragments do not refresh it. The original memory and time
  limits still apply.
