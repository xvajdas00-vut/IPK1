/**
 * @file main.c
 * @brief IPK Project 1 - L4 network scanner (TCP/UDP)
 * @author xvajdas00 - Samuel Vajda
 */

#include "args.h"
#include "ports.h"
#include "resolver.h"
#include "scanner.h"

#include <stdio.h>
#include <stdlib.h>

int main(int argc, char *argv[])
{
    ScanConfig cfg = parseArgs(argc, argv);
    validateConfig(&cfg);

    // parse port strings into arrays
    size_t tcpCount = 0, udpCount = 0;
    int *tcpPorts = parsePorts(cfg.tcpPorts, &tcpCount);
    int *udpPorts = parsePorts(cfg.udpPorts, &udpCount);

    // resolve HOST to one or more IP addresses
    struct addrinfo *addrList = resolveHost(cfg.host);
    if (addrList == NULL) {
        free(tcpPorts);
        free(udpPorts);
        return EXIT_FAILURE;
    }
 
    // run TCP connect scan on the first resolved IP
    if (tcpCount > 0 && addrList != NULL) {
        printf("\nStarting TCP scan...\n");
        for (size_t i = 0; i < tcpCount; i++) {
            scanTcpPort(addrList, tcpPorts[i]);
        }
    }

    // TODO: UDP scanning
 
    freeaddrinfo(addrList);
    free(tcpPorts);
    free(udpPorts);
    
    return EXIT_SUCCESS;
}