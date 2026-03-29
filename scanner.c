/**
 * @file scanner.c
 * @brief Implementation of port scanning.
 * @author xvajdas00 - Samuel Vajda
 */

#define _DEFAULT_SOURCE
#define _POSIX_C_SOURCE 200809L

#include "scanner.h"

#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <netdb.h>
#include <arpa/inet.h>
#include <sys/types.h>
#include <sys/select.h>
#include <sys/time.h>
#include <pcap.h>
#include <netinet/tcp.h>
#include <netinet/ip.h>
#include <netinet/ip_icmp.h>
#include <netinet/udp.h>

// pseudo-header needed for TCP checksum calculation
struct pseudoHeader {
    uint32_t sourceAddress;
    uint32_t destAddress;
    uint8_t  placeholder;
    uint8_t  protocol;
    uint16_t tcpLength;
};

/**
 * @brief Calculates the Internet checksum (RFC 1071).
 * @param ptr     pointer to data
 * @param nbytes  length of data in bytes
 * @return calculated checksum
 */
static unsigned short calculateChecksum(unsigned short *ptr, int nbytes)
{
    long sum = 0;
    unsigned short oddbyte;

    while (nbytes > 1) {
        sum += *ptr++;
        nbytes -= 2;
    }
    if (nbytes == 1) {
        oddbyte = 0;
        *((u_char *)&oddbyte) = *(u_char *)ptr;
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
 * @param handle  pcap handle
 * @return header length in bytes
 */
static int getLinkHdrLen(pcap_t *handle)
{
    int dlt = pcap_datalink(handle);
    if (dlt == DLT_LOOP || dlt == DLT_NULL) return 4;
    if (dlt == DLT_LINUX_SLL)               return 16;
    return 14; // DLT_EN10MB (ethernet)
}

/**
 * @brief Returns elapsed time in milliseconds since start.
 * @param start  start time
 * @return elapsed milliseconds
 */
static long elapsedMs(struct timeval start)
{
    struct timeval now;
    gettimeofday(&now, NULL);
    return (now.tv_sec - start.tv_sec) * 1000 +
           (now.tv_usec - start.tv_usec) / 1000;
}

/**
 * @brief Gets the local IP address used to reach a given destination.
 * Uses a dummy UDP connect() to let the kernel pick the right source IP.
 * @param ai destination address
 * @param localAddr output - local address
 */
static void getLocalAddr(const struct addrinfo *ai, struct sockaddr_in *localAddr)
{
    int dummySock = socket(AF_INET, SOCK_DGRAM, 0);
    connect(dummySock, ai->ai_addr, ai->ai_addrlen);
    socklen_t addrLen = sizeof(*localAddr);
    getsockname(dummySock, (struct sockaddr *)localAddr, &addrLen);
    close(dummySock);
}

void scanTCP(const char *interface, const struct addrinfo *ai,
             const int *ports, size_t portCount, int timeoutMs)
{
    if (ai->ai_family != AF_INET) {
        fprintf(stderr, "IPv6 TCP SYN scan is not yet fully implemented.\n");
        return;
    }

    char errbuf[PCAP_ERRBUF_SIZE];
    // pcap timeout set to 10ms so our own timer controls the loop
    pcap_t *handle = pcap_open_live(interface, BUFSIZ, 1, 10, errbuf);
    if (handle == NULL) {
        fprintf(stderr, "Couldn't open device %s: %s\n", interface, errbuf);
        return;
    }

    int linkHdrLen = getLinkHdrLen(handle);

    struct sockaddr_in localAddr;
    getLocalAddr(ai, &localAddr);

    struct sockaddr_in *destAddr = (struct sockaddr_in *)ai->ai_addr;
    char ipStr[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &destAddr->sin_addr, ipStr, sizeof(ipStr));

    int rawSock = socket(AF_INET, SOCK_RAW, IPPROTO_TCP);
    if (rawSock < 0) {
        perror("Raw socket creation failed (are you root?)");
        pcap_close(handle);
        return;
    }

    // capture only TCP packets coming back to our local IP
    char filter[128];
    snprintf(filter, sizeof(filter), "tcp and dst host %s",
             inet_ntoa(localAddr.sin_addr));
    struct bpf_program fp;
    if (pcap_compile(handle, &fp, filter, 0, PCAP_NETMASK_UNKNOWN) == 0) {
        pcap_setfilter(handle, &fp);
        pcap_freecode(&fp);
    }

    char packet[4096];

    for (size_t i = 0; i < portCount; i++) {
        memset(packet, 0, sizeof(packet));

        struct tcphdr *tcph = (struct tcphdr *)packet;
        tcph->source  = htons(12345);
        tcph->dest    = htons(ports[i]);
        tcph->seq     = 0;
        tcph->ack_seq = 0;
        tcph->doff    = 5;
        tcph->syn     = 1;
        tcph->window  = htons(5840);
        tcph->check   = 0;

        struct pseudoHeader psh;
        psh.sourceAddress = localAddr.sin_addr.s_addr;
        psh.destAddress   = destAddr->sin_addr.s_addr;
        psh.placeholder   = 0;
        psh.protocol      = IPPROTO_TCP;
        psh.tcpLength     = htons(sizeof(struct tcphdr));

        int psize = sizeof(struct pseudoHeader) + sizeof(struct tcphdr);
        char pseudogram[psize];
        memcpy(pseudogram, &psh, sizeof(struct pseudoHeader));
        memcpy(pseudogram + sizeof(struct pseudoHeader), tcph, sizeof(struct tcphdr));
        tcph->check = calculateChecksum((unsigned short *)pseudogram, psize);

        // send SYN, retry once if no response (as per assignment)
        int retries = 1;
        int portDone = 0;

        while (retries >= 0 && !portDone) {
            if (sendto(rawSock, packet, sizeof(struct tcphdr), 0,
                       ai->ai_addr, ai->ai_addrlen) < 0) {
                perror("Failed to send SYN packet");
                break;
            }

            struct timeval start;
            gettimeofday(&start, NULL);

            while (elapsedMs(start) < timeoutMs && !gQuit) {
                struct pcap_pkthdr *header;
                const u_char *pktData;
                int res = pcap_next_ex(handle, &header, &pktData);
                if (res <= 0)
                    continue;

                const struct iphdr  *ipResp  = (const struct iphdr  *)(pktData + linkHdrLen);
                const struct tcphdr *tcpResp = (const struct tcphdr *)((const u_char *)ipResp + ipResp->ihl * 4);

                if (ipResp->protocol != IPPROTO_TCP)
                    continue;

                // verify this response matches our SYN
                if (ntohs(tcpResp->dest) != 12345 ||
                    ntohs(tcpResp->source) != (uint16_t)ports[i])
                    continue;

                if (tcpResp->syn && tcpResp->ack) {
                    printf("%s %d tcp open\n", ipStr, ports[i]);
                    portDone = 1;
                    break;
                } else if (tcpResp->rst) {
                    printf("%s %d tcp closed\n", ipStr, ports[i]);
                    portDone = 1;
                    break;
                }
            }
            retries--;
        }

        if (!portDone)
            printf("%s %d tcp filtered\n", ipStr, ports[i]);
    }

    close(rawSock);
    pcap_close(handle);
}

void scanUDP(const char *interface, const struct addrinfo *ai,
             const int *ports, size_t portCount, int timeoutMs)
{
    if (ai->ai_family != AF_INET) {
        fprintf(stderr, "IPv6 UDP scan is not yet fully implemented.\n");
        return;
    }

    char errbuf[PCAP_ERRBUF_SIZE];
    pcap_t *handle = pcap_open_live(interface, BUFSIZ, 1, 10, errbuf);
    if (handle == NULL) {
        fprintf(stderr, "Couldn't open device %s: %s\n", interface, errbuf);
        return;
    }

    int linkHdrLen = getLinkHdrLen(handle);

    struct sockaddr_in localAddr;
    getLocalAddr(ai, &localAddr);

    struct sockaddr_in *destAddr = (struct sockaddr_in *)ai->ai_addr;
    char ipStr[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &destAddr->sin_addr, ipStr, sizeof(ipStr));

    // capture only ICMP packets coming back to our local IP
    char filter[128];
    snprintf(filter, sizeof(filter), "icmp and dst host %s",
             inet_ntoa(localAddr.sin_addr));
    struct bpf_program fp;
    if (pcap_compile(handle, &fp, filter, 0, PCAP_NETMASK_UNKNOWN) == 0) {
        pcap_setfilter(handle, &fp);
        pcap_freecode(&fp);
    }

    int udpSock = socket(AF_INET, SOCK_DGRAM, 0);
    if (udpSock < 0) {
        perror("UDP socket creation failed");
        pcap_close(handle);
        return;
    }

    struct sockaddr_in dstAddr = {0};
    dstAddr.sin_family = AF_INET;
    dstAddr.sin_addr   = destAddr->sin_addr;

    for (size_t i = 0; i < portCount; i++) {
        dstAddr.sin_port = htons((uint16_t)ports[i]);

        if (sendto(udpSock, "", 0, 0,
                   (struct sockaddr *)&dstAddr, sizeof(dstAddr)) < 0) {
            perror("Failed to send UDP probe");
            continue;
        }

        struct timeval start;
        gettimeofday(&start, NULL);
        int portDone = 0;

        while (elapsedMs(start) < timeoutMs && !gQuit) {
            struct pcap_pkthdr *header;
            const u_char *pktData;
            int res = pcap_next_ex(handle, &header, &pktData);
            if (res <= 0)
                continue;

            const struct iphdr   *ipResp   = (const struct iphdr   *)(pktData + linkHdrLen);
            const struct icmphdr *icmpResp = (const struct icmphdr *)((const u_char *)ipResp + ipResp->ihl * 4);

            if (ipResp->protocol != IPPROTO_ICMP)
                continue;

            // ICMP type 3 code 3 = port unreachable → closed
            if (icmpResp->type != ICMP_DEST_UNREACH ||
                icmpResp->code != ICMP_PORT_UNREACH)
                continue;

            // verify the ICMP error refers to our probe (check inner UDP header)
            const struct iphdr  *innerIp  = (const struct iphdr  *)((const u_char *)icmpResp + 8);
            const struct udphdr *innerUdp = (const struct udphdr *)((const u_char *)innerIp + innerIp->ihl * 4);

            if (ntohs(innerUdp->dest) == (uint16_t)ports[i]) {
                printf("%s %d udp closed\n", ipStr, ports[i]);
                portDone = 1;
                break;
            }
        }

        // no ICMP response = port is open (as per assignment)
        if (!portDone)
            printf("%s %d udp open\n", ipStr, ports[i]);
    }

    close(udpSock);
    pcap_close(handle);
}