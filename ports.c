/**
 * @file ports.c
 * @brief Implementation of port range parsing.
 * @author xvajdas00 - Samuel Vajda
 */

#include "ports.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_PORT 65535
#define MIN_PORT 1

/* ------------------------------------------------------------------ */

/**
 * @brief Parses a single token (either "22" or "1-1024") and appends
 *        the resulting ports into the array.
 *
 * @param token    the token string to parse
 * @param ports    pointer to the current array (may be reallocated)
 * @param count    current number of elements in the array
 * @return updated array pointer, NULL on error
 */
static int *parseToken(char *token, int *ports, size_t *count)
{
    char *dash = strchr(token, '-');

    if (dash != NULL) {
        // range like "1-1024"
        *dash = '\0';
        int from = atoi(token);
        int to   = atoi(dash + 1);

        if (from < MIN_PORT || to > MAX_PORT || from > to) {
            fprintf(stderr, "Error: invalid port range '%s-%s'\n", token, dash + 1);
            free(ports);
            return NULL;
        }

        for (int p = from; p <= to; p++) {
            int *tmp = realloc(ports, (*count + 1) * sizeof(int));
            if (tmp == NULL) {
                fprintf(stderr, "Error: out of memory\n");
                free(ports);
                return NULL;
            }
            ports = tmp;
            ports[(*count)++] = p;
        }
    } else {
        // single port like "22"
        int p = atoi(token);
        if (p < MIN_PORT || p > MAX_PORT) {
            fprintf(stderr, "Error: invalid port number '%s'\n", token);
            free(ports);
            return NULL;
        }

        int *tmp = realloc(ports, (*count + 1) * sizeof(int));
        if (tmp == NULL) {
            fprintf(stderr, "Error: out of memory\n");
            free(ports);
            return NULL;
        }
        ports = tmp;
        ports[(*count)++] = p;
    }

    return ports;
}

/* ------------------------------------------------------------------ */

int *parsePorts(const char *portStr, size_t *count)
{
    *count = 0;

    if (portStr == NULL)
        return NULL;

    // work on a copy so strtok doesn't modify argv
    size_t len  = strlen(portStr);
    char  *copy = malloc(len + 1);
    if (copy == NULL) { perror("malloc"); return NULL; }
    strcpy(copy, portStr);
    if (copy == NULL) {
        perror("strdup");
        return NULL;
    }

    int  *ports = NULL;
    char *token = strtok(copy, ",");

    while (token != NULL) {
        ports = parseToken(token, ports, count);
        if (ports == NULL) {
            free(copy);
            return NULL;
        }
        token = strtok(NULL, ",");
    }

    free(copy);
    return ports;
}