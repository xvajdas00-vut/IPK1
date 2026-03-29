# Changelog
 
### Implemented
- Command-line argument parsing (`-i`, `-t`, `-u`, `-w`, `-h`, `--help`)
- Listing active network interfaces when `-i` is used without a value
- Port range parsing supporting single ports (`22`), ranges (`1-1024`), and comma-separated lists (`22,80,443`)
- DNS resolving of hostnames and IP addresses (IPv4 and IPv6) via `getaddrinfo()`
- TCP SYN scanning (half-open scan) using raw sockets and libpcap
  - SYN-ACK response → port marked as `open`
  - RST response → port marked as `closed`
  - No response after timeout and one retry → port marked as `filtered`
- UDP scanning using ICMP port unreachable detection via libpcap
  - ICMP type 3 code 3 response → port marked as `closed`
  - No response after timeout → port marked as `open`
- Graceful termination on SIGINT and SIGTERM signals
 
### Known Limitations
- IPv6 TCP SYN scanning is not implemented; IPv6 addresses are skipped with a warning
- IPv6 UDP scanning is not implemented; IPv6 addresses are skipped with a warning
- Only one network interface can be specified per scan (as per assignment)
- Port range combinations such as `-t 22,25-30,35` are not supported (as per assignment)