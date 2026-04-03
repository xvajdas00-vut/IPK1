/**
 * @file scanner.c
 * @brief Implementation of port scanning.
 * @author xvajdas00 - Samuel Vajda
 */

#define _DEFAULT_SOURCE
#define _POSIX_C_SOURCE 200809L

#include "scanner.h"

#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/icmp6.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/ip6.h>
#include <netinet/ip_icmp.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <pcap.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/types.h>
#include <unistd.h>

// pseudo-header needed for IPv4 TCP checksum calculation
struct pseudoHeader {
    uint32_t sourceAddress;
    uint32_t destAddress;
    uint8_t placeholder;
    uint8_t protocol;
    uint16_t tcpLength;
};

// pseudo-header needed for IPv6 TCP checksum calculation
struct pseudoHeader6 {
    struct in6_addr src;
    struct in6_addr dst;
    uint32_t plen;
    uint8_t zero[3];
    uint8_t nxt;
};

/**
 * @brief Calculates the Internet checksum (RFC 1071).
 * @param ptr pointer to data
 * @param nbytes length of data in bytes
 * @return calculated checksum
 */
static unsigned short calculateChecksum(unsigned short* ptr, int nbytes)
{
    long sum = 0;
    unsigned short oddbyte;

    while (nbytes > 1) {
        sum += *ptr++;
        nbytes -= 2;
    }
    if (nbytes == 1) {
        oddbyte = 0;
        *((u_char*)&oddbyte) = *(u_char*)ptr;
        sum += oddbyte;
    }

    sum = (sum >> 16) + (sum & 0xffff);
    sum = sum + (sum >> 16);

    return (short)~sum;
}

/**
 * @brief Returns the link-layer header length for a given pcap handle.
 * Different interfaces have different header sizes:
 * Ethernet = 14 bytes, loopback = 4 bytes, Linux cooked = 16 bytes.
 * @param handle pcap handle
 * @return header length in bytes
 */
static int getLinkHdrLen(pcap_t* handle)
{
    int dlt = pcap_datalink(handle);
    if (dlt == DLT_EN10MB)
        return 14;
    if (dlt == DLT_LINUX_SLL)
        return 16;
    if (dlt == DLT_LOOP || dlt == DLT_NULL)
        return 4;
    if (dlt == DLT_RAW)
        return 0;
    return 0;
}

/**
 * @brief Returns elapsed time in milliseconds since start.
 * @param start start time
 * @return elapsed milliseconds
 */
static long elapsedMs(struct timeval start)
{
    struct timeval now;
    gettimeofday(&now, NULL);
    return (now.tv_sec - start.tv_sec) * 1000 + (now.tv_usec - start.tv_usec) / 1000;
}

/**
 * @brief Gets the local IP address used to reach a given destination.
 * Uses a dummy UDP connect() to let the kernel pick the right source IP.
 * @param ai destination address
 * @param localAddr output - local address
 */
static void getLocalAddr(const struct addrinfo* ai,
    struct sockaddr_storage* localAddr)
{
    int dummySock = socket(ai->ai_family, SOCK_DGRAM, 0);
    connect(dummySock, ai->ai_addr, ai->ai_addrlen);
    socklen_t addrLen = sizeof(*localAddr);
    getsockname(dummySock, (struct sockaddr*)localAddr, &addrLen);
    close(dummySock);
}

/**
 * @brief Converts addrinfo address to a human-readable IP string.
 * @param ai source address
 * @param buf output buffer
 * @param len size of buf
 */
static void addrToString(const struct addrinfo* ai, char* buf, size_t len)
{
    if (ai->ai_family == AF_INET)
        inet_ntop(AF_INET, &((struct sockaddr_in*)ai->ai_addr)->sin_addr, buf,
            (socklen_t)len);
    else
        inet_ntop(AF_INET6, &((struct sockaddr_in6*)ai->ai_addr)->sin6_addr, buf,
            (socklen_t)len);
}

/**
 * @brief Converts sockaddr_storage address to a human-readable IP string.
 * @param ss source address
 * @param buf output buffer
 * @param len size of buf
 */
static void storageToString(const struct sockaddr_storage* ss, char* buf,
    size_t len)
{
    if (ss->ss_family == AF_INET)
        inet_ntop(AF_INET, &((struct sockaddr_in*)ss)->sin_addr, buf,
            (socklen_t)len);
    else
        inet_ntop(AF_INET6, &((struct sockaddr_in6*)ss)->sin6_addr, buf,
            (socklen_t)len);
}

void scanTCP(const char* interface, const struct addrinfo* ai, const int* ports,
    size_t portCount, int timeoutMs)
{
    char errbuf[PCAP_ERRBUF_SIZE];
    // pcap timeout set to 10ms so our own timer controls the loop
    pcap_t* handle = pcap_open_live(interface, BUFSIZ, 1, 10, errbuf);
    if (handle == NULL) {
        fprintf(stderr, "Couldn't open device %s: %s\n", interface, errbuf);
        return;
    }

    int linkHdrLen = getLinkHdrLen(handle);

    struct sockaddr_storage localAddr;
    getLocalAddr(ai, &localAddr);

    char ipStr[INET6_ADDRSTRLEN];
    char localIpStr[INET6_ADDRSTRLEN];
    addrToString(ai, ipStr, sizeof(ipStr));
    storageToString(&localAddr, localIpStr, sizeof(localIpStr));

    int rawSock = socket(ai->ai_family, SOCK_RAW, IPPROTO_TCP);
    if (rawSock < 0) {
        perror("Raw socket creation failed (are you root?)");
        pcap_close(handle);
        return;
    }

    // capture only TCP packets coming back to our local IP
    char filter[128];
    const char* proto = (ai->ai_family == AF_INET) ? "tcp" : "ip6 and tcp";
    snprintf(filter, sizeof(filter), "%s and dst host %s", proto, localIpStr);
    struct bpf_program fp;
    if (pcap_compile(handle, &fp, filter, 0, PCAP_NETMASK_UNKNOWN) == 0) {
        pcap_setfilter(handle, &fp);
        pcap_freecode(&fp);
    }

    char packet[4096];

    for (size_t i = 0; i < portCount; i++) {
        if (gQuit)
            break;
        memset(packet, 0, sizeof(packet));

        struct tcphdr* tcph = (struct tcphdr*)packet;
        tcph->source = htons(12345);
        tcph->dest = htons(ports[i]);
        tcph->seq = 0;
        tcph->ack_seq = 0;
        tcph->doff = 5;
        tcph->syn = 1;
        tcph->window = htons(5840);
        tcph->check = 0;

        // calculate checksum using the appropriate pseudo-header
        if (ai->ai_family == AF_INET) {
            struct pseudoHeader psh;
            psh.sourceAddress = ((struct sockaddr_in*)&localAddr)->sin_addr.s_addr;
            psh.destAddress = ((struct sockaddr_in*)ai->ai_addr)->sin_addr.s_addr;
            psh.placeholder = 0;
            psh.protocol = IPPROTO_TCP;
            psh.tcpLength = htons(sizeof(struct tcphdr));

            int psize = sizeof(struct pseudoHeader) + sizeof(struct tcphdr);
            char pseudogram[psize];
            memcpy(pseudogram, &psh, sizeof(struct pseudoHeader));
            memcpy(pseudogram + sizeof(struct pseudoHeader), tcph,
                sizeof(struct tcphdr));
            tcph->check = calculateChecksum((unsigned short*)pseudogram, psize);
        } else {
            struct pseudoHeader6 psh6;
            psh6.src = ((struct sockaddr_in6*)&localAddr)->sin6_addr;
            psh6.dst = ((struct sockaddr_in6*)ai->ai_addr)->sin6_addr;
            psh6.plen = htonl(sizeof(struct tcphdr));
            psh6.zero[0] = psh6.zero[1] = psh6.zero[2] = 0;
            psh6.nxt = IPPROTO_TCP;

            int psize = sizeof(struct pseudoHeader6) + sizeof(struct tcphdr);
            char pseudogram[psize];
            memcpy(pseudogram, &psh6, sizeof(struct pseudoHeader6));
            memcpy(pseudogram + sizeof(struct pseudoHeader6), tcph,
                sizeof(struct tcphdr));
            tcph->check = calculateChecksum((unsigned short*)pseudogram, psize);
        }

        // send SYN, retry once if no response (as per assignment)
        int retries = 1;
        int portDone = 0;

        while (retries >= 0 && !portDone && !gQuit) {
            if (sendto(rawSock, packet, sizeof(struct tcphdr), 0, ai->ai_addr,
                    ai->ai_addrlen)
                < 0) {
                perror("Failed to send SYN packet");
                break;
            }

            struct timeval start;
            gettimeofday(&start, NULL);

            while (elapsedMs(start) < timeoutMs && !gQuit) {
                struct pcap_pkthdr* header;
                const u_char* pktData;
                int res = pcap_next_ex(handle, &header, &pktData);
                if (res <= 0) {
                    usleep(1000);
                    continue;
                }

                uint16_t srcPort = 0, dstPort = 0;
                int isSynAck = 0, isRst = 0;

                if (ai->ai_family == AF_INET) {
                    const struct iphdr* ipResp = (const struct iphdr*)(pktData + linkHdrLen);
                    if (ipResp->protocol != IPPROTO_TCP)
                        continue;
                    const struct tcphdr* tcpResp = (const struct tcphdr*)((const u_char*)ipResp + ipResp->ihl * 4);
                    srcPort = ntohs(tcpResp->source);
                    dstPort = ntohs(tcpResp->dest);
                    isSynAck = (tcpResp->syn && tcpResp->ack);
                    isRst = tcpResp->rst;
                } else {
                    const struct ip6_hdr* ip6Resp = (const struct ip6_hdr*)(pktData + linkHdrLen);
                    if (ip6Resp->ip6_nxt != IPPROTO_TCP)
                        continue;
                    const struct tcphdr* tcpResp = (const struct tcphdr*)((const u_char*)ip6Resp + sizeof(struct ip6_hdr));
                    srcPort = ntohs(tcpResp->source);
                    dstPort = ntohs(tcpResp->dest);
                    isSynAck = (tcpResp->syn && tcpResp->ack);
                    isRst = tcpResp->rst;
                }

                // verify this response matches our SYN
                if (dstPort != 12345 || srcPort != (uint16_t)ports[i])
                    continue;

                if (isSynAck) {
                    printf("%s %d tcp open\n", ipStr, ports[i]);
                    portDone = 1;
                    break;
                } else if (isRst) {
                    printf("%s %d tcp closed\n", ipStr, ports[i]);
                    portDone = 1;
                    break;
                }
            }
            retries--;
        }

        if (!portDone && !gQuit)
            printf("%s %d tcp filtered\n", ipStr, ports[i]);
    }

    close(rawSock);
    pcap_close(handle);
}

void scanUDP(const char* interface, const struct addrinfo* ai, const int* ports,
    size_t portCount, int timeoutMs)
{
    char errbuf[PCAP_ERRBUF_SIZE];
    pcap_t* handle = pcap_open_live(interface, BUFSIZ, 1, 1, errbuf);
    if (handle == NULL) {
        fprintf(stderr, "Couldn't open device %s: %s\n", interface, errbuf);
        return;
    }

    int linkHdrLen = getLinkHdrLen(handle);

    struct sockaddr_storage localAddr;
    getLocalAddr(ai, &localAddr);

    char ipStr[INET6_ADDRSTRLEN];
    char localIpStr[INET6_ADDRSTRLEN];
    addrToString(ai, ipStr, sizeof(ipStr));
    storageToString(&localAddr, localIpStr, sizeof(localIpStr));

    // capture only ICMP/ICMPv6 packets coming back to our local IP
    char filter[128];
    const char* proto = (ai->ai_family == AF_INET) ? "icmp" : "icmp6";
    snprintf(filter, sizeof(filter), "%s and dst host %s", proto, localIpStr);
    struct bpf_program fp;
    if (pcap_compile(handle, &fp, filter, 0, PCAP_NETMASK_UNKNOWN) == 0) {
        pcap_setfilter(handle, &fp);
        pcap_freecode(&fp);
    }

    int udpSock = socket(ai->ai_family, SOCK_DGRAM, 0);
    if (udpSock < 0) {
        perror("UDP socket creation failed");
        pcap_close(handle);
        return;
    }

    for (size_t i = 0; i < portCount; i++) {
        if (gQuit)
            break;

        // set destination address and port
        struct sockaddr_storage dstAddr = { 0 };
        if (ai->ai_family == AF_INET) {
            struct sockaddr_in* d = (struct sockaddr_in*)&dstAddr;
            d->sin_family = AF_INET;
            d->sin_addr = ((struct sockaddr_in*)ai->ai_addr)->sin_addr;
            d->sin_port = htons((uint16_t)ports[i]);
        } else {
            struct sockaddr_in6* d = (struct sockaddr_in6*)&dstAddr;
            d->sin6_family = AF_INET6;
            d->sin6_addr = ((struct sockaddr_in6*)ai->ai_addr)->sin6_addr;
            d->sin6_port = htons((uint16_t)ports[i]);
        }

        struct timeval start;
        gettimeofday(&start, NULL);
        int portDone = 0;

        // send empty UDP probe AFTER we're ready to capture
        sendto(udpSock, "", 0, 0, (struct sockaddr*)&dstAddr, ai->ai_addrlen);

        while (elapsedMs(start) < timeoutMs && !gQuit) {
            struct pcap_pkthdr* header;
            const u_char* pktData;
            int res = pcap_next_ex(handle, &header, &pktData);
            if (res <= 0) {
                continue;
            }

            uint16_t innerDstPort = 0;
            int isPortUnreachable = 0;

            if (ai->ai_family == AF_INET) {
                const struct iphdr* ipResp = (const struct iphdr*)(pktData + linkHdrLen);
                if (ipResp->protocol != IPPROTO_ICMP)
                    continue;
                const struct icmphdr* icmpResp = (const struct icmphdr*)((const u_char*)ipResp + ipResp->ihl * 4);

                // ICMP type 3 code 3 = port unreachable - closed
                // ICMP type 3 other codes = filtered (admin prohibited, etc.)
                if (icmpResp->type == ICMP_DEST_UNREACH && icmpResp->code == ICMP_PORT_UNREACH) {
                    const struct iphdr* innerIp = (const struct iphdr*)((const u_char*)icmpResp + 8);
                    const struct udphdr* innerUdp = (const struct udphdr*)((const u_char*)innerIp + innerIp->ihl * 4);
                    innerDstPort = ntohs(innerUdp->dest);
                    isPortUnreachable = 1;
                } else if (icmpResp->type == ICMP_DEST_UNREACH) {
                    const struct iphdr* innerIp = (const struct iphdr*)((const u_char*)icmpResp + 8);
                    const struct udphdr* innerUdp = (const struct udphdr*)((const u_char*)innerIp + innerIp->ihl * 4);
                    if (ntohs(innerUdp->dest) == (uint16_t)ports[i]) {
                        printf("%s %d udp filtered\n", ipStr, ports[i]);
                        portDone = 1;
                        break;
                    }
                }
            } else {
                const struct ip6_hdr* ip6Resp = (const struct ip6_hdr*)(pktData + linkHdrLen);
                if (ip6Resp->ip6_nxt != IPPROTO_ICMPV6)
                    continue;
                const struct icmp6_hdr* icmp6Resp = (const struct icmp6_hdr*)((const u_char*)ip6Resp + sizeof(struct ip6_hdr));

                // ICMPv6 type 1 code 4 = port unreachable - closed
                // ICMPv6 type 1 other codes = filtered (admin prohibited, etc.)
                if (icmp6Resp->icmp6_type == ICMP6_DST_UNREACH && icmp6Resp->icmp6_code == ICMP6_DST_UNREACH_NOPORT) {
                    const struct ip6_hdr* innerIp6 = (const struct ip6_hdr*)((const u_char*)icmp6Resp + sizeof(struct icmp6_hdr));
                    const struct udphdr* innerUdp = (const struct udphdr*)((const u_char*)innerIp6 + sizeof(struct ip6_hdr));
                    innerDstPort = ntohs(innerUdp->dest);
                    isPortUnreachable = 1;
                } else if (icmp6Resp->icmp6_type == ICMP6_DST_UNREACH) {
                    const struct ip6_hdr* innerIp6 = (const struct ip6_hdr*)((const u_char*)icmp6Resp + sizeof(struct icmp6_hdr));
                    const struct udphdr* innerUdp = (const struct udphdr*)((const u_char*)innerIp6 + sizeof(struct ip6_hdr));
                    if (ntohs(innerUdp->dest) == (uint16_t)ports[i]) {
                        printf("%s %d udp filtered\n", ipStr, ports[i]);
                        portDone = 1;
                        break;
                    }
                }
            }

            if (isPortUnreachable && innerDstPort == (uint16_t)ports[i]) {
                printf("%s %d udp closed\n", ipStr, ports[i]);
                portDone = 1;
                break;
            }
        }

        // no ICMP response = port is open
        if (!portDone && !gQuit)
            printf("%s %d udp open\n", ipStr, ports[i]);
    }

    close(udpSock);
    pcap_close(handle);
}