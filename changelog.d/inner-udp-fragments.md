- WireGuard and MASQUE can carry UDP datagrams larger than one inner IP
  packet. Their shared stack fragments sends at the tunnel MTU and
  reassembles replies for the connected peer.
