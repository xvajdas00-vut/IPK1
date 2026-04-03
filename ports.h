/**
 * @file ports.h
 * @brief Port range parsing for ipk-L4-scan.
 * @author xvajdas00 - Samuel Vajda
 */

#ifndef PORTS_H
#define PORTS_H

#include <stddef.h>

/**
 * @brief Parses a port string into a dynamically allocated array of ints.
 * @param portStr  raw port string from argv
 * @param count    output - number of ports in the returned array
 * @return heap-allocated int array, caller must free(). NULL on error.
 */
int* parsePorts(const char* portStr, size_t* count);

#endif