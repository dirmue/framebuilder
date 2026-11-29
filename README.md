# framebuilder
Build your own ethernet frames and more...
## Installation
```
pip3 install git+https://github.com/dirmue/framebuilder
```

## Requirements
- Linux (raw `AF_PACKET` sockets and netlink via `pyroute2`)
- root privileges (or `CAP_NET_RAW` and `CAP_NET_ADMIN`)
- `iptables` for `TCPHandler`, which blocks the kernel's TCP stack for the
  connection so that it does not answer with RST segments

## Tests
Unit tests do not need root privileges or network access:
```
python3 -m unittest discover -s tests
```
