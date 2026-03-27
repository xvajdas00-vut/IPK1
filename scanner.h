/**
 * @file scanner.h
 * @brief TCP/UDP port scanning logic.
 * @author xvajdas00 - Samuel Vajda
 */

#ifndef SCANNER_H
#define SCANNER_H

#include <netdb.h>

/**
 * @brief Attempts a TCP connect scan on a specific port.
 * @param targetIp pointer to the resolved address info
 * @param port port to scan
 */
void scanTcpPort(struct addrinfo *targetIp, int port);

#endif