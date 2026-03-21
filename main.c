/**
 * @file main.c
 * @brief IPK Project 1 - L4 network scanner (TCP/UDP)
 * @author xvajdas00 - Samuel Vajda
 */

#include "args.h"
#include "ports.h"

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

    // debug print - will be removed in later commits
    printf("Interface : %s\n", cfg.interface);
    printf("Host      : %s\n", cfg.host);
    printf("TCP ports : %s\n", cfg.tcpPorts ? cfg.tcpPorts : "(none)");
    printf("UDP ports : %s\n", cfg.udpPorts ? cfg.udpPorts : "(none)");
    printf("Timeout   : %d ms\n", cfg.timeoutMs);

    // TODO: resolve HOST to IP addresses (getaddrinfo)
    // TODO: TCP SYN scanning
    // TODO: UDP scanning

    return EXIT_SUCCESS;
}