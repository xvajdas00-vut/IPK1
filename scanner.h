/**
 * @file scanner.h
 * @brief TCP/UDP port scanning logic.
 * @author xvajdas00 - Samuel Vajda
 */

#ifndef SCANNER_H
#define SCANNER_H

#define _DEFAULT_SOURCE
#define _POSIX_C_SOURCE 200809L

#include <netdb.h>
#include <stddef.h>
#include <signal.h>

extern volatile sig_atomic_t gQuit;

/**
 * @brief Performs a TCP SYN scan on a list of ports for a single address.
 * @param interface network interface to usr
 * @param ai resolved target address
 * @param ports array of port numbers to scan
 * @param portCount number of ports in the array
 * @param timeoutMs response timeout in milliseconds
 */
void scanTCP(const char *interface, const struct addrinfo *ai,
             const int *ports, size_t portCount, int timeoutMs);
 
/**
 * @brief Performs a UDP scan on a list of ports for a single address.
 * @param interface network interface to use
 * @param ai resolved target address
 * @param ports array of port numbers to scan
 * @param portCount number of ports in the array
 * @param timeoutMs response timeout in milliseconds
 */
void scanUDP(const char *interface, const struct addrinfo *ai,
             const int *ports, size_t portCount, int timeoutMs);

#endif