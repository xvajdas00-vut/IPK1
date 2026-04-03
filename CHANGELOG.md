# Changelog

## Implemented Functionality
* **CLI Argument Parsing:** Successfully parses all required flags (`-i`, `-t`, `-u`, `-w`, `-h`, `--help`).
* **Interface Discovery:** Automatically lists all active network interfaces if the `-i` flag is provided without a specific value.
* **Advanced Port Parsing:** Supports single ports (e.g., `22`), contiguous ranges (e.g., `1-1024`), and comma-separated lists (e.g., `22,80,443`).
* **DNS Resolution:** Translates domain names to both IPv4 and IPv6 addresses using `getaddrinfo()`.
* **TCP SYN Scan:** Functional IPv4 and IPv6 scanning using custom-crafted raw sockets and `libpcap` for response capture.
  * **Open:** Accurately detects `SYN-ACK` responses.
  * **Closed:** Accurately detects `RST` responses.
  * **Filtered:** Correctly identifies filtered ports after the initial timeout and one mandatory retry packet.
* **UDP Scan:** Functional IPv4 and IPv6 scanning using datagram sockets and `libpcap` for ICMP/ICMPv6 error detection.
  * **Closed:** Detects ICMP Destination Unreachable / Port Unreachable (Type 3, Code 3) responses.
  * **Filtered:** Detects other ICMP Destination Unreachable codes (e.g. admin prohibited).
  * **Open:** Defaults to open if no response is received within the timeout limit.
* **Signal Handling:** Ensures graceful termination and proper resource cleanup (freeing memory, closing pcap handles) upon receiving `SIGINT` or `SIGTERM` (`Ctrl + C`).

## Known Limitations
* **Single Interface Constraint:** Only one network interface can be specified per scan run (strictly following the assignment guidelines).
* **Port Range Syntax:** Mixed combinations of port ranges and comma-separated lists (e.g., `-t 22,25-30,35`) are not supported (as per the assignment limitations).
* **WSL2 UDP:** UDP scanning doesn't work correctly on WSL2 because ICMP error responses don't get delivered properly through the Hyper-V network stack.
