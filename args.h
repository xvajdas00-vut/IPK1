/**
 * @file args.h
 * @brief Command-line argument parsing for ipk-L4-scan.
 * @author xvajdas00 - Samuel Vajda
 */

#ifndef ARGS_H
#define ARGS_H

/**
 * @brief Holds all user-supplied arguments after parsing.
 */
typedef struct {
    char *interface;
    char *host;
    char *tcpPorts;
    char *udpPorts;
    int   timeoutMs;
} ScanConfig;

/**
 * @brief Parses command-line arguments into a ScanConfig struct.
 * @param argc argument count
 * @param argv argument vector
 * @return populated ScanConfig (exits on error)
 */
ScanConfig parseArgs(int argc, char *argv[]);

/**
 * @brief Validates that required fields in ScanConfig are set.
 * @param cfg pointer to populated ScanConfig
 */
void validateConfig(const ScanConfig *cfg);

#endif