/**
 * @file tests.c
 * @brief Unit tests for ipk-L4-scan.
 * @author xvajdas00 - Samuel Vajda
 *
 * Run with: make test
 */

#include "ports.h"
#include "resolver.h"

#include <stdio.h>
#include <stdlib.h>
#include <assert.h>

/* ------------------------------------------------------------------ */
/*  parsePorts tests                                                    */
/* ------------------------------------------------------------------ */

static void testParseSinglePort(void)
{
    size_t count = 0;
    int *ports = parsePorts("22", &count);

    assert(count == 1);
    assert(ports != NULL);
    assert(ports[0] == 22);

    free(ports);
    printf("[PASS] parsePorts: single port\n");
}

static void testParseCommaSeparated(void)
{
    size_t count = 0;
    int *ports = parsePorts("22,80,443", &count);

    assert(count == 3);
    assert(ports != NULL);
    assert(ports[0] == 22);
    assert(ports[1] == 80);
    assert(ports[2] == 443);

    free(ports);
    printf("[PASS] parsePorts: comma separated\n");
}

static void testParseRange(void)
{
    size_t count = 0;
    int *ports = parsePorts("1-5", &count);

    assert(count == 5);
    assert(ports != NULL);
    assert(ports[0] == 1);
    assert(ports[2] == 3);
    assert(ports[4] == 5);

    free(ports);
    printf("[PASS] parsePorts: range\n");
}

static void testParseNullInput(void)
{
    size_t count = 0;
    int *ports = parsePorts(NULL, &count);

    assert(ports == NULL);
    assert(count == 0);

    printf("[PASS] parsePorts: NULL input\n");
}

static void testParseInvalidPort(void)
{
    size_t count = 0;
    int *ports = parsePorts("99999", &count);

    assert(ports == NULL);

    printf("[PASS] parsePorts: invalid port number\n");
}

static void testParseReversedRange(void)
{
    size_t count = 0;
    int *ports = parsePorts("100-50", &count);

    assert(ports == NULL);

    printf("[PASS] parsePorts: reversed range\n");
}

static void testParseZeroPort(void)
{
    size_t count = 0;
    int *ports = parsePorts("0", &count); // Port 0 is generally invalid for scanning

    assert(ports == NULL);

    printf("[PASS] parsePorts: zero port\n");
}

static void testParseNonNumeric(void)
{
    size_t count = 0;
    int *ports = parsePorts("80,http,443", &count); // Includes string instead of number

    assert(ports == NULL);

    printf("[PASS] parsePorts: non-numeric string\n");
}

static void testParseEmptyString(void)
{
    size_t count = 0;
    int *ports = parsePorts("", &count);

    assert(ports == NULL);
    assert(count == 0);

    printf("[PASS] parsePorts: empty string\n");
}


/* ------------------------------------------------------------------ */
/* resolveHost tests                                                   */
/* ------------------------------------------------------------------ */

static void testResolveLocalhost(void)
{
    struct addrinfo *result = resolveHost("localhost");

    assert(result != NULL);
    assert(result->ai_addr != NULL);

    freeaddrinfo(result);
    printf("[PASS] resolveHost: localhost\n");
}

static void testResolveIPv4String(void)
{
    struct addrinfo *result = resolveHost("127.0.0.1");

    assert(result != NULL);

    freeaddrinfo(result);
    printf("[PASS] resolveHost: IPv4 address string\n");
}

static void testResolveInvalidHost(void)
{
    struct addrinfo *result = resolveHost("this.definitely.does.not.exist.invalid");

    assert(result == NULL);

    printf("[PASS] resolveHost: invalid hostname\n");
}

static void testResolveIPv6String(void)
{
    struct addrinfo *result = resolveHost("::1");

    assert(result != NULL);

    freeaddrinfo(result);
    printf("[PASS] resolveHost: IPv6 address string\n");
}

static void testResolveValidDomain(void)
{
    struct addrinfo *result = resolveHost("example.com"); 

    assert(result != NULL);

    freeaddrinfo(result);
    printf("[PASS] resolveHost: valid external domain\n");
}

/* ------------------------------------------------------------------ */

int main(void)
{
    printf("=== ipk-L4-scan tests ===\n\n");

    testParseSinglePort();
    testParseCommaSeparated();
    testParseRange();
    testParseNullInput();
    testParseInvalidPort();
    testParseReversedRange();
    
    testParseZeroPort();
    testParseNonNumeric();
    testParseEmptyString();

    testResolveLocalhost();
    testResolveIPv4String();
    testResolveInvalidHost();

    testResolveIPv6String();
    testResolveValidDomain();

    printf("\nAll tests passed successfully.\n");
    return EXIT_SUCCESS;
}