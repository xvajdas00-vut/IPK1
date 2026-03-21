/**
 * @file args.c
 * @brief Implementation of argument parsing and interface listing.
 * @author xvajdas00 - Samuel Vajda
 */

#include "args.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ifaddrs.h>
#include <getopt.h>
#include <net/if.h>

/* ------------------------------------------------------------------ */

/**
 * @brief Prints usage information to stdout.
 * @param progName argv[0]
 */
static void printUsage(const char *progName)
{
    printf("Usage:\n");
    printf("  %s -i INTERFACE [-t PORTS] [-u PORTS] [-w TIMEOUT] HOST\n", progName);
    printf("  %s -i\n", progName);
    printf("  %s -h | --help\n", progName);
    printf("\n");
    printf("Options:\n");
    printf("  -i INTERFACE  Interface to send packets through\n");
    printf("  -i            List all active interfaces and exit\n");
    printf("  -t PORTS      TCP ports to scan  (e.g. 22  /  1-1024  /  22,80,443)\n");
    printf("  -u PORTS      UDP ports to scan  (same format as -t)\n");
    printf("  -w TIMEOUT    Response timeout in ms (default: 1000)\n");
    printf("  -h, --help    Show this help\n");
    printf("\n");
    printf("Examples:\n");
    printf("  %s -i eth0 -t 22,80 -u 53 192.168.1.1\n", progName);
    printf("  %s -i eth0 -t 1-1024 scanme.nmap.org\n", progName);
}

/**
 * @brief Prints names of active network interfaces to stdout.
 *
 * Uses getifaddrs() which may return the same interface multiple times
 * (once per address family), so we deduplicate manually.
 */
static void listInterfaces(void)
{
    struct ifaddrs *ifList = NULL;

    if (getifaddrs(&ifList) != 0) {
        perror("getifaddrs");
        exit(EXIT_FAILURE);
    }

    // track already-printed names to avoid duplicates
    char printed[64][IF_NAMESIZE];
    int  printedCount = 0;

    for (struct ifaddrs *cur = ifList; cur != NULL; cur = cur->ifa_next) {
        if (cur->ifa_name == NULL)
            continue;

        int alreadySeen = 0;
        for (int i = 0; i < printedCount; i++) {
            if (strcmp(printed[i], cur->ifa_name) == 0) {
                alreadySeen = 1;
                break;
            }
        }

        if (!alreadySeen && printedCount < 64) {
            printf("%s\n", cur->ifa_name);
            strncpy(printed[printedCount], cur->ifa_name, IF_NAMESIZE - 1);
            printed[printedCount][IF_NAMESIZE - 1] = '\0';
            printedCount++;
        }
    }

    freeifaddrs(ifList);
}


ScanConfig parseArgs(int argc, char *argv[])
{
    ScanConfig cfg = {
        .interface  = NULL,
        .host       = NULL,
        .tcpPorts   = NULL,
        .udpPorts   = NULL,
        .timeoutMs  = 1000
    };

    // handle --help manually
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--help") == 0) {
            printUsage(argv[0]);
            exit(EXIT_SUCCESS);
        }
    }

    // "-i" without anything else means list interfaces
    if (argc == 2 && strcmp(argv[1], "-i") == 0) {
        listInterfaces();
        exit(EXIT_SUCCESS);
    }

    int opt;
    while ((opt = getopt(argc, argv, "hi:t:u:w:")) != -1) {
        switch (opt) {
            case 'h':
                printUsage(argv[0]);
                exit(EXIT_SUCCESS);

            case 'i':
                cfg.interface = optarg;
                break;

            case 't':
                cfg.tcpPorts = optarg;
                break;

            case 'u':
                cfg.udpPorts = optarg;
                break;

            case 'w': {
                // atoi returns 0 on failure, treat that as invalid
                int val = atoi(optarg);
                if (val <= 0) {
                    fprintf(stderr, "Error: -w expects a positive integer, got '%s'\n", optarg);
                    exit(EXIT_FAILURE);
                }
                cfg.timeoutMs = val;
                break;
            }

            default:
                fprintf(stderr, "Unknown option. Use -h for help.\n");
                exit(EXIT_FAILURE);
        }
    }

    // the leftover non-option argument is the HOST
    if (optind < argc)
        cfg.host = argv[optind];

    return cfg;
}

void validateConfig(const ScanConfig *cfg)
{
    if (cfg->interface == NULL) {
        fprintf(stderr, "Error: -i INTERFACE is required.\n");
        exit(EXIT_FAILURE);
    }
    if (cfg->host == NULL) {
        fprintf(stderr, "Error: HOST is required.\n");
        exit(EXIT_FAILURE);
    }
    if (cfg->tcpPorts == NULL && cfg->udpPorts == NULL) {
        fprintf(stderr, "Error: specify at least -t or -u ports to scan.\n");
        exit(EXIT_FAILURE);
    }
}