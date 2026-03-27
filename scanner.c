/**
 * @file scanner.c
 * @brief Implementation of port scanning.
 * @author xvajdas00 - Samuel Vajda
 */

#define _POSIX_C_SOURCE 200809L

#include "scanner.h"

#include <stdio.h>
#include <unistd.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <netdb.h>
#include <arpa/inet.h>

void scanTcpPort(struct addrinfo *targetIp, int port)
{
    // create stream socket for TCP
    int sock = socket(targetIp->ai_family, SOCK_STREAM, 0);
    if (sock < 0) {
        return; 
    }

    // inject the target port into the resolved address structure
    if (targetIp->ai_family == AF_INET) {
        ((struct sockaddr_in *)targetIp->ai_addr)->sin_port = htons(port);
    } else {
        ((struct sockaddr_in6 *)targetIp->ai_addr)->sin6_port = htons(port);
    }

    // attempt to establish a connection
    int result = connect(sock, targetIp->ai_addr, targetIp->ai_addrlen);

    if (result == 0) {
        printf("TCP Port %d is OPEN\n", port);
    } else {
        printf("TCP Port %d is CLOSED\n", port);
    }

    // clean up the socket
    close(sock);
}