/**
 * @file resolver.h
 * @brief DNS resolving for ipk-L4-scan.
 * @author xvajdas00 - Samuel Vajda
 */

#ifndef RESOLVER_H
#define RESOLVER_H

// needed for getaddrinfo, freeaddrinfo and gai_strerror
#define _POSIX_C_SOURCE 200809L

#include <netdb.h>

/**
 * @brief Resolves a hostname or IP string to a list of addresses.
 *
 * @param host  hostname or IP address string
 * @return addrinfo linked list, caller must freeaddrinfo(). NULL on error.
 */
struct addrinfo *resolveHost(const char *host);

#endif