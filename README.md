# IPK_project_1

First project of IPK course, Omega variant - L4 scanner

## How to build

```
make
```

## Usage

```
./ipk-L4-scan -i <interface> [-t <ports>] [-u <ports>] [-w <timeout>] <host>
```

- `-i` - network interface (e.g. eth0)
- `-t` - TCP ports to scan (e.g. 80, 22,80, 1-1024)
- `-u` - UDP ports to scan
- `-w` - timeout in milliseconds (default 1000)
- `<host>` - IPv4/IPv6 address or domain name

## Example

```
sudo ./ipk-L4-scan -i eth0 -t 80,443 -u 53 scanme.nmap.org
```

## Notes

- needs to be run as root (raw sockets + pcap)
- UDP scanning doesn't work properly on WSL2 (ICMP responses don't arrive), use a native Linux or QEMU VM

## Inspiration

- https://stackoverflow.com/questions/9642732/parsing-command-line-arguments-in-c
- https://www.geeksforgeeks.org/computer-networks/calculation-of-tcp-checksum/
- https://www.tcpdump.org/pcap.html
- https://gemini.google.com/app
- VUT FIT discord
