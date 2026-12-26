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
#define FAIL_LOG_EVERY  30              /* log every Nth consecutive
                                         * DNS failure (~N minutes)  */

static volatile sig_atomic_t running = 1;

/* Consecutive DNS failure cycles, used to rate-limit syslog output. */
static int dns_failures = 0;

static void on_signal(int sig)
{
    (void)sig;
    /* syslog() is not async-signal-safe, but a single short call here
     * is acceptable in practice for a monitoring daemon. */
    syslog(LOG_INFO, "received signal %d, shutting down", sig);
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

    if (getaddrinfo(HOSTNAME, NULL, &hints, &res) != 0)
        return 0;   /* logged (rate-limited) by the caller */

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

    openlog("cfmon", LOG_PID | LOG_NDELAY, LOG_DAEMON);
    syslog(LOG_INFO, "cfmon starting (pid %d)", (int)getpid());
    syslog(LOG_INFO, "monitoring %s via %s, output: %s, interval: %ds",
           HOSTNAME, CONNTRACK_FILE, OUT_FILE, CHECK_INTERVAL);

    /* Stay in the foreground; systemd (Type=simple) and procd
     * supervise the process and handle restarts. */
    signal(SIGTERM, on_signal);
    signal(SIGINT,  on_signal);
    signal(SIGHUP,  SIG_IGN);

    while (running) {
        int n_cf = resolve_cloudfront(cf);
        int n_found = 0, i;

        if (n_cf == 0) {
            dns_failures++;
            /* rate limit: log the first failure, then every
             * FAIL_LOG_EVERY-th consecutive one */
            if (dns_failures == 1 || dns_failures % FAIL_LOG_EVERY == 0)
                syslog(LOG_WARNING,
                       "DNS resolution for %s failed, cycle skipped "
                       "(consecutive failure #%d, errno %d)",
                       HOSTNAME, dns_failures, errno);
        } else {
            if (dns_failures > 0) {
                syslog(LOG_INFO,
                       "DNS resolution for %s recovered after %d failed cycle(s)",
                       HOSTNAME, dns_failures);
                dns_failures = 0;
            }

            if (scan_conntrack(cf, n_cf, found, &n_found) == 0) {
                syslog(LOG_DEBUG,
                       "%s resolved to %d address(es), %d match(es) in conntrack",
                       HOSTNAME, n_cf, n_found);

                for (i = 0; i < n_found; i++) {
                    if (n_written >= MAX_IPS) {
                        syslog(LOG_WARNING,
                               "MAX_IPS (%d) reached, stopping tracking",
                               MAX_IPS);
                        break;
                    }
                    if (!ip_in_list(found[i], written, n_written)) {
                        append_ip(found[i]);
                        strncpy(written[n_written++], found[i],
                                INET6_ADDRSTRLEN - 1);
                    }
                }
            }
        }

        /* sleep in 1 s steps so signals stop the loop promptly */
        for (s = 0; s < CHECK_INTERVAL && running; s++)
            sleep(1);
    }

    syslog(LOG_INFO, "cfmon stopping (tracked %d unique IP(s))", n_written);
    closelog();
    return 0;
}
