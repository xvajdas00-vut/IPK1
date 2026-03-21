/**
 * @file resolver.c
 * @brief Implementation of DNS resolving.
 * @author xvajdas00 - Samuel Vajda
 */

#include "resolver.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>


struct addrinfo *resolveHost(const char *host)
{
    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family   = AF_UNSPEC;   // accept both IPv4 and IPv6
    hints.ai_socktype = SOCK_RAW;

    struct addrinfo *results = NULL;
    int err = getaddrinfo(host, NULL, &hints, &results);
    if (err != 0) {
        fprintf(stderr, "Error: cannot resolve '%s': %s\n", host, gai_strerror(err));
        return NULL;
    }

    return results;
}