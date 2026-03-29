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
#include <signal.h>

// set to 1 by signal handler to request graceful exit
volatile sig_atomic_t gQuit = 0;

/**
 * @brief Signal handler for SIGINT and SIGTERM.
 * @param sig signal number (unused)
 */
static void handleSignal(int sig)
{
    (void)sig;
    gQuit = 1;
}

/* ------------------------------------------------------------------ */

int main(int argc, char *argv[])
{
    signal(SIGINT,  handleSignal);
    signal(SIGTERM, handleSignal);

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

    // scan each resolved address
    for (struct addrinfo *ai = addrList; ai != NULL && !gQuit; ai = ai->ai_next) {
        if (tcpCount > 0)
            scanTCP(cfg.interface, ai, tcpPorts, tcpCount, cfg.timeoutMs);
        if (udpCount > 0)
            scanUDP(cfg.interface, ai, udpPorts, udpCount, cfg.timeoutMs);
    }

    freeaddrinfo(addrList);
    free(tcpPorts);
    free(udpPorts);

    return EXIT_SUCCESS;
}