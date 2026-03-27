/**
 * @file scanner.c
 * @brief Implementation of port scanning.
 * @author xvajdas00 - Samuel Vajda
 */

#define _DEFAULT_SOURCE
#define _POSIX_C_SOURCE 200809L

#include "scanner.h"

#include <stdio.h>
#include <unistd.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <netdb.h>
#include <arpa/inet.h>
#include <sys/types.h>
#include <pcap.h>

void scanTCP(const char *iface, const struct addrinfo *ai,
             const int *ports, size_t portCount, int timeoutMs)
{
    // Len aby nám kompilátor nenadával, že sme zatiaľ nepoužili tieto premenné
    (void)ai;
    (void)ports;

    char errbuf[PCAP_ERRBUF_SIZE];
    pcap_t *handle;

    // Otvoríme interface pre odpočúvanie
    handle = pcap_open_live(iface, BUFSIZ, 1, timeoutMs, errbuf);
    if (handle == NULL) {
        fprintf(stderr, "Couldn't open device %s: %s\n", iface, errbuf);
        return;
    }

    printf("Pcap successfully opened interface: %s for %zu TCP ports\n", iface, portCount);

    // TODO: RAW socket, odoslanie SYN, čítanie odpovedí

    // Zatvorenie pcap
    pcap_close(handle);
}

void scanUDP(const char *iface, const struct addrinfo *ai,
             const int *ports, size_t portCount, int timeoutMs)
{
    (void)iface;
    (void)ai;
    (void)ports;
    (void)portCount;
    (void)timeoutMs;
    
    // Zatiaľ prázdne
}