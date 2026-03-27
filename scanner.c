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
#include <unistd.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <netdb.h>
#include <arpa/inet.h>
#include <sys/types.h>
#include <pcap.h>
#include <netinet/tcp.h>
#include <netinet/ip.h>

// pseudo-header needed for TCP checksum calculation
struct pseudoHeader {
    uint32_t sourceAddress;
    uint32_t destAddress;
    uint8_t  placeholder;
    uint8_t  protocol;
    uint16_t tcpLength;
};

// standard function for TCP checksum calculation
unsigned short calculateChecksum(unsigned short *ptr, int nbytes) 
{
    long sum;
    unsigned short oddbyte;
    short answer;

    sum = 0;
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
    answer = (short)~sum;
    
    return answer;
}

void scanTCP(const char *interface, const struct addrinfo *ai,
             const int *ports, size_t portCount, int timeoutMs)
{
    // only supports IPv4 for this specific raw socket implementation for now
    if (ai->ai_family != AF_INET) {
        fprintf(stderr, "IPv6 TCP SYN scan is not yet fully implemented.\n");
        return;
    }

    char errbuf[PCAP_ERRBUF_SIZE];
    pcap_t *handle = pcap_open_live(interface, BUFSIZ, 1, timeoutMs, errbuf);
    if (handle == NULL) {
        fprintf(stderr, "Couldn't open device %s: %s\n", interface, errbuf);
        return;
    }

    // trick to get our local IP address (dummy UDP socket)
    int dummySock = socket(AF_INET, SOCK_DGRAM, 0);
    connect(dummySock, ai->ai_addr, ai->ai_addrlen);
    struct sockaddr_in localAddr;
    socklen_t addrLen = sizeof(localAddr);
    getsockname(dummySock, (struct sockaddr *)&localAddr, &addrLen);
    close(dummySock);

    struct sockaddr_in *destAddr = (struct sockaddr_in *)ai->ai_addr;

    // create the RAW socket for sending TCP packets
    int rawSock = socket(AF_INET, SOCK_RAW, IPPROTO_TCP);
    if (rawSock < 0) {
        perror("Raw socket creation failed (are you root?)");
        pcap_close(handle);
        return;
    }

    // buffer for our custom TCP packet
    char packet[4096];

    for (size_t i = 0; i < portCount; i++) {
        memset(packet, 0, sizeof(packet));

        // pointer to the TCP header inside our packet buffer
        struct tcphdr *tcph = (struct tcphdr *)packet;

        // fill in the TCP header
        tcph->source = htons(12345); // random source port
        tcph->dest = htons(ports[i]);
        tcph->seq = 0;
        tcph->ack_seq = 0;
        tcph->doff = 5; // TCP header size
        tcph->fin = 0;
        tcph->syn = 1;
        tcph->rst = 0;
        tcph->psh = 0;
        tcph->ack = 0;
        tcph->urg = 0;
        tcph->window = htons(5840); // maximum allowed window size
        tcph->check = 0; // set to 0 before calculating checksum
        tcph->urg_ptr = 0;

        // setup the pseudo-header
        struct pseudoHeader psh;
        psh.sourceAddress = localAddr.sin_addr.s_addr;
        psh.destAddress = destAddr->sin_addr.s_addr;
        psh.placeholder = 0;
        psh.protocol = IPPROTO_TCP;
        psh.tcpLength = htons(sizeof(struct tcphdr));

        // calculate checksum (combine pseudo-header and TCP header)
        int psize = sizeof(struct pseudoHeader) + sizeof(struct tcphdr);
        char pseudogram[psize];
        memcpy(pseudogram, (char *)&psh, sizeof(struct pseudoHeader));
        memcpy(pseudogram + sizeof(struct pseudoHeader), tcph, sizeof(struct tcphdr));

        tcph->check = calculateChecksum((unsigned short *)pseudogram, psize);

        // SEND IT!
        if (sendto(rawSock, packet, sizeof(struct tcphdr), 0, ai->ai_addr, ai->ai_addrlen) < 0) {
            perror("Failed to send SYN packet");
        } else {
            printf("SYN packet sent to port %d\n", ports[i]);
        }

        // TODO: Read the response using libpcap (SYN-ACK or RST)
    }

    close(rawSock);
    pcap_close(handle);
}

void scanUDP(const char *interface, const struct addrinfo *ai,
             const int *ports, size_t portCount, int timeoutMs)
{
    (void)interface;
    (void)ai;
    (void)ports;
    (void)portCount;
    (void)timeoutMs;
    
    // Zatiaľ prázdne
}