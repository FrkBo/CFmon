/*
 * cfmon - monitor the netfilter connection tracking table for
 *         connections involving cloudfront.net and append the
 *         observed IP addresses to /etc/luci-uploads/dynipset1.txt
 *
 * The daemon stays in the foreground; systemd and procd supervise it.
 *
 * Build:  cc -O2 -Wall -o cfmon cfmon.c
 */

#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <netdb.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>
#include <unistd.h>

#define HOSTNAME        "cloudfront.net"
#define CONNTRACK_FILE  "/proc/net/nf_conntrack"
#define OUT_FILE        "/etc/luci-uploads/dynipset1.txt"
#define CHECK_INTERVAL  60              /* seconds between checks   */
#define MAX_IPS         512

static volatile sig_atomic_t running = 1;

static void on_signal(int sig)
{
    (void)sig;
    running = 0;
}

/* Resolve HOSTNAME; fill ips[] with the addresses. Returns count. */
static int resolve_cloudfront(char ips[][INET6_ADDRSTRLEN])
{
    struct addrinfo hints, *res, *ai;
    int count = 0;

    memset(&hints, 0, sizeof(hints));
    hints.ai_family   = AF_UNSPEC;      /* IPv4 and IPv6            */
    hints.ai_socktype = SOCK_STREAM;

    if (getaddrinfo(HOSTNAME, NULL, &hints, &res) != 0) {
        syslog(LOG_ERR, "getaddrinfo(%s) failed: %s", HOSTNAME, strerror(errno));
        return 0;
    }

    for (ai = res; ai && count < MAX_IPS; ai = ai->ai_next) {
        void *addr;

        if (ai->ai_family == AF_INET)
            addr = &((struct sockaddr_in *)ai->ai_addr)->sin_addr;
        else if (ai->ai_family == AF_INET6)
            addr = &((struct sockaddr_in6 *)ai->ai_addr)->sin6_addr;
        else
            continue;

        if (inet_ntop(ai->ai_family, addr, ips[count], INET6_ADDRSTRLEN))
            count++;
    }

    freeaddrinfo(res);
    return count;
}

static int ip_in_list(const char *ip, char list[][INET6_ADDRSTRLEN], int n)
{
    int i;
    for (i = 0; i < n; i++)
        if (strcmp(ip, list[i]) == 0)
            return 1;
    return 0;
}

/* Scan the conntrack table; collect CloudFront IPs into found[]. */
static int scan_conntrack(char cf[][INET6_ADDRSTRLEN], int n_cf,
                          char found[][INET6_ADDRSTRLEN], int *n_found)
{
    FILE *f = fopen(CONNTRACK_FILE, "r");
    char line[1024];

    if (!f) {
        syslog(LOG_ERR, "cannot open %s: %s", CONNTRACK_FILE, strerror(errno));
        return -1;
    }

    while (fgets(line, sizeof(line), f)) {
        char tmp[1024], *saveptr, *tok;

        strncpy(tmp, line, sizeof(tmp) - 1);
        tmp[sizeof(tmp) - 1] = '\0';

        for (tok = strtok_r(tmp, " \t\n", &saveptr); tok;
             tok = strtok_r(NULL, " \t\n", &saveptr)) {
            char *eq = strchr(tok, '=');
            if (!eq)
                continue;
            *eq = '\0';

            /* both directions of the tuple: src= and dst= */
            if ((strcmp(tok, "src") == 0 || strcmp(tok, "dst") == 0) &&
                ip_in_list(eq + 1, cf, n_cf) &&
                !ip_in_list(eq + 1, found, *n_found) &&
                *n_found < MAX_IPS) {
                strncpy(found[*n_found], eq + 1, INET6_ADDRSTRLEN - 1);
                (*n_found)++;
            }
        }
    }

    fclose(f);
    return 0;
}

/* Append a single IP to the output file. */
static void append_ip(const char *ip)
{
    FILE *f = fopen(OUT_FILE, "a");
    if (!f) {
        syslog(LOG_ERR, "cannot open %s: %s", OUT_FILE, strerror(errno));
        return;
    }
    fprintf(f, "%s\n", ip);
    fclose(f);
    syslog(LOG_INFO, "appended %s to %s", ip, OUT_FILE);
}

int main(void)
{
    /* static so the daemon doesn't stack-allocate ~200 KB */
    static char cf[MAX_IPS][INET6_ADDRSTRLEN];       /* resolved CloudFront IPs */
    static char found[MAX_IPS][INET6_ADDRSTRLEN];    /* seen this cycle         */
    static char written[MAX_IPS][INET6_ADDRSTRLEN];  /* already in output file  */
    int n_written = 0;
    int s;

    openlog("cfmon", LOG_PID, LOG_DAEMON);

    /* Stay in the foreground; systemd (Type=simple) and procd
     * supervise the process and handle restarts. */
    signal(SIGTERM, on_signal);
    signal(SIGINT,  on_signal);
    signal(SIGHUP,  SIG_IGN);

    while (running) {
        int n_cf = resolve_cloudfront(cf);
        int n_found = 0, i;

        if (n_cf > 0 && scan_conntrack(cf, n_cf, found, &n_found) == 0) {
            for (i = 0; i < n_found; i++) {
                if (n_written >= MAX_IPS)
                    break;
                if (!ip_in_list(found[i], written, n_written)) {
                    append_ip(found[i]);
                    strncpy(written[n_written++], found[i], INET6_ADDRSTRLEN - 1);
                }
            }
        }

        /* sleep in 1 s steps so signals stop the loop promptly */
        for (s = 0; s < CHECK_INTERVAL && running; s++)
            sleep(1);
    }

    closelog();
    return 0;
}
