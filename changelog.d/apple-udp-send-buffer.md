- On Apple platforms, Freedom retries a large plain UDP datagram once after
  raising an undersized socket send buffer. Ordinary sends keep the system
  default.
