/*
 * cfmon - monitor the netfilter connection tracking table for
 *         connections involving the domains listed in an input file
 *         and append the observed IP addresses to per-family output
 *         files in /etc/luci-uploads.
 *
 * Matching: every unique src/dst IP in the conntrack table is
 * reverse-resolved (PTR); an IP matches when its PTR record ends in
 * any domain listed in INPUT_FILE (one domain per line, '#' comments
 * allowed). The domain list is re-read every cycle, so edits take
 * effect without a restart; cached PTR records are re-evaluated
 * against the new list. Results are cached, so each IP is looked up
 * at most once.
 *
 * The daemon stays in the foreground; systemd and procd supervise it.
 *
 * Build:  cc -O2 -Wall -o cfmon cfmon.c
 */

#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <getopt.h>
#include <netdb.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>
#include <unistd.h>

#define CONNTRACK_FILE  "/proc/net/nf_conntrack"
#define OUT_FILE_V4     "/etc/luci-uploads/dynipset1_ipv4.txt"
#define OUT_FILE_V6     "/etc/luci-uploads/dynipset1_ipv6.txt"
#define INPUT_FILE      "/etc/luci-uploads/dynipset1_input.txt"
#define CHECK_INTERVAL  60              /* seconds between checks   */
#define MAX_IPS         512             /* conntrack IPs per cycle  */
#define MAX_CACHE       4096            /* cached reverse lookups   */
#define MAX_DOMAINS     128             /* domains in the input file */
#define FAIL_LOG_EVERY  30              /* log every Nth consecutive
                                         * reverse-lookup failure   */

static volatile sig_atomic_t running = 1;

/* Verbose mode (-v): raise per-cycle LOG_DEBUG lines to LOG_INFO and
 * log the domain list whenever it changes. */
static int verbose = 0;

/* Log level for per-cycle detail lines. */
#define CYCLE_LOG(level) (verbose ? LOG_INFO : (level))

/* Consecutive reverse-lookup failures, used to rate-limit syslog. */
static int dns_failures = 0;

/* Reverse-lookup cache: one entry per IP ever seen. */
struct cache_entry {
    char ip[INET6_ADDRSTRLEN];
    char ptr[NI_MAXHOST]; /* PTR record, empty if lookup failed */
};

static struct cache_entry cache[MAX_CACHE];
static int n_cache = 0;

/* Domain list read from INPUT_FILE; reloaded every cycle. */
static char domains[MAX_DOMAINS][NI_MAXHOST];
static int n_domains = 0;

static void on_signal(int sig)
{
    (void)sig;
    /* syslog() is not async-signal-safe, but a single short call here
     * is acceptable in practice for a monitoring daemon. */
    syslog(LOG_INFO, "received signal %d, shutting down", sig);
    running = 0;
}

static int ip_in_list(const char *ip, char list[][INET6_ADDRSTRLEN], int n)
{
    int i;
    for (i = 0; i < n; i++)
        if (strcmp(ip, list[i]) == 0)
            return 1;
    return 0;
}

/* Does hostname end in any domain from the input file? */
static int is_listed_host(const char *host)
{
    int i;

    for (i = 0; i < n_domains; i++) {
        size_t dlen = strlen(domains[i]);
        size_t hlen = strlen(host);

        /* match the domain itself or any subdomain of it */
        if (hlen >= dlen &&
            strcmp(host + hlen - dlen, domains[i]) == 0 &&
            (hlen == dlen || host[hlen - dlen - 1] == '.'))
            return 1;
    }
    return 0;
}

/* (Re)read the domain input file. Blank lines and '#' comments are
 * skipped. Returns the number of domains loaded. */
static int load_domains(void)
{
    FILE *f = fopen(INPUT_FILE, "r");
    char line[NI_MAXHOST];
    int n = 0;

    if (!f) {
        syslog(LOG_ERR, "cannot open domain list %s: %s",
               INPUT_FILE, strerror(errno));
        return 0;
    }

    while (n < MAX_DOMAINS && fgets(line, sizeof(line), f)) {
        char *nl = strchr(line, '\n');
        char *hash;
        char *p = line;

        if (nl)
            *nl = '\0';
        hash = strchr(line, '#');
        if (hash)
            *hash = '\0';

        /* trim leading whitespace */
        while (*p == ' ' || *p == '\t')
            p++;

        if (p[0] == '\0')
            continue;

        strncpy(domains[n], p, NI_MAXHOST - 1);
        domains[n][NI_MAXHOST - 1] = '\0';
        n++;
    }
    fclose(f);

    if (n == 0) {
        syslog(LOG_WARNING, "domain list %s contains no domains", INPUT_FILE);
    } else {
        syslog(LOG_INFO, "loaded %d domain(s) from %s", n, INPUT_FILE);
        if (n == MAX_DOMAINS)
            syslog(LOG_WARNING,
                   "domain list truncated at MAX_DOMAINS (%d)", MAX_DOMAINS);
    }
    return n;
}

/* Look up the cache entry for ip; resolve and cache the PTR on first
 * sight. Matching is evaluated against the CURRENT domain list every
 * call, so edits to the input file take effect for cached IPs too.
 * Returns 1 if matched, 0 otherwise. */
static int check_ip(const char *ip)
{
    struct cache_entry *e;
    int i;

    for (i = 0; i < n_cache; i++)
        if (strcmp(cache[i].ip, ip) == 0) {
            /* re-evaluate the cached PTR against the current list */
            return cache[i].ptr[0] && is_listed_host(cache[i].ptr);
        }

    if (n_cache >= MAX_CACHE) {
        syslog(LOG_WARNING, "reverse-lookup cache full (%d), ignoring %s",
               MAX_CACHE, ip);
        return 0;
    }

    e = &cache[n_cache];
    strncpy(e->ip, ip, sizeof(e->ip) - 1);
    e->ip[sizeof(e->ip) - 1] = '\0';
    e->ptr[0] = '\0';

    {
        struct sockaddr_storage ss;
        socklen_t slen = 0;

        if (strchr(ip, ':')) {
            struct sockaddr_in6 *sa = (struct sockaddr_in6 *)&ss;
            sa->sin6_family = AF_INET6;
            inet_pton(AF_INET6, ip, &sa->sin6_addr);
            slen = sizeof(*sa);
        } else {
            struct sockaddr_in *sa = (struct sockaddr_in *)&ss;
            sa->sin_family = AF_INET;
            inet_pton(AF_INET, ip, &sa->sin_addr);
            slen = sizeof(*sa);
        }

        if (slen &&
            getnameinfo((struct sockaddr *)&ss, slen,
                        e->ptr, sizeof(e->ptr), NULL, 0, NI_NAMEREQD) == 0) {
            dns_failures = 0;
            if (is_listed_host(e->ptr))
                syslog(LOG_INFO, "%s reverse-resolves to %s",
                       e->ip, e->ptr);
        } else {
            dns_failures++;
            /* rate limit: log the first failure, then every
             * FAIL_LOG_EVERY-th consecutive one */
            if (dns_failures == 1 || dns_failures % FAIL_LOG_EVERY == 0)
                syslog(LOG_WARNING,
                       "reverse lookup failed for %s "
                       "(consecutive failure #%d, errno %d)",
                       ip, dns_failures, errno);
        }
    }

    n_cache++;
    return e->ptr[0] && is_listed_host(e->ptr);
}

/* Scan the conntrack table; collect unique src/dst IPs from TCP and
 * UDP entries (both IPv4 and IPv6) into ips[]. */
static int scan_conntrack(char ips[][INET6_ADDRSTRLEN], int *n_ips)
{
    FILE *f = fopen(CONNTRACK_FILE, "r");
    char line[1024];

    if (!f) {
        syslog(LOG_ERR, "cannot open %s: %s", CONNTRACK_FILE, strerror(errno));
        return -1;
    }

    while (fgets(line, sizeof(line), f)) {
        char tmp[1024], *saveptr, *tok;
        int proto = -1;      /* IP protocol number, positional field */
        char addrs[4][INET6_ADDRSTRLEN]; /* src/dst address values   */
        int n_addrs = 0;
        int field = 0;       /* positional field index               */

        strncpy(tmp, line, sizeof(tmp) - 1);
        tmp[sizeof(tmp) - 1] = '\0';

        for (tok = strtok_r(tmp, " \t\n", &saveptr); tok;
             tok = strtok_r(NULL, " \t\n", &saveptr), field++) {
            char *eq = strchr(tok, '=');

            /* The L4 protocol is a positional column, not a key=value
             * pair. Line format:
             *   <l3proto> <l3num> <l4proto-name> <l4proto-num>
             *     <timeout> <state> src=... dst=... [src6=... ...]
             * e.g. "ipv4 2 tcp 6 431999 ESTABLISHED src=... dst=..."
             * So fields 2 and 3 (0-based) are the protocol name and
             * number. We accept the numeric field when it is 6/17. */
            if (!eq && (field == 3)) {
                int p = atoi(tok);
                if (p == 6 || p == 17)
                    proto = p;
                continue;
            }

            if (!eq)
                continue;
            *eq = '\0';

            /* Collect tuple addresses. IPv4 and IPv6 entries both use
             * the src=/dst= keys (IPv6 lines look like
             * "ipv6 43 tcp 6 ... src=2001:db8::1 dst=..."); the
             * src6=/dst6= keys only appear in NAT reply tuples. The
             * family is determined later from the address content. */
            if ((strcmp(tok, "src") == 0 || strcmp(tok, "dst") == 0 ||
                 strcmp(tok, "src6") == 0 || strcmp(tok, "dst6") == 0) &&
                n_addrs < 4) {
                strncpy(addrs[n_addrs++], eq + 1, INET6_ADDRSTRLEN - 1);
                addrs[n_addrs - 1][INET6_ADDRSTRLEN - 1] = '\0';
            }
        }

        /* only collect IPs from TCP/UDP entries; skip ICMP, GRE, etc. */
        if (proto != 6 && proto != 17)
            continue;

        {
            int a;
            for (a = 0; a < n_addrs; a++) {
                /* determine the family from the address itself:
                 * a colon means IPv6, otherwise validate as IPv4 */
                int ok;

                if (strchr(addrs[a], ':'))
                    ok = inet_pton(AF_INET6, addrs[a],
                                   &(struct in6_addr){0}) == 1;
                else
                    ok = inet_pton(AF_INET, addrs[a],
                                   &(struct in_addr){0}) == 1;

                if (ok && !ip_in_list(addrs[a], ips, *n_ips) &&
                    *n_ips < MAX_IPS) {
                    strncpy(ips[*n_ips], addrs[a], INET6_ADDRSTRLEN - 1);
                    ips[*n_ips][INET6_ADDRSTRLEN - 1] = '\0';
                    (*n_ips)++;
                }
            }
        }
    }

    fclose(f);
    return 0;
}

/* Append a single IP to its family's output file. */
static void append_ip(const char *ip, const char *ptr)
{
    const char *path = strchr(ip, ':') ? OUT_FILE_V6 : OUT_FILE_V4;
    FILE *f = fopen(path, "a");

    if (!f) {
        syslog(LOG_ERR, "cannot open %s: %s", path, strerror(errno));
        return;
    }
    fprintf(f, "%s\n", ip);
    fclose(f);
    syslog(LOG_INFO, "appended %s (%s) to %s", ip, ptr, path);
}

/* nftables set update: instead of restarting the firewall (which
 * interrupts connections), flush the sets and re-add all elements
 * from the output file in ONE atomic nft transaction: a single
 * "nft -f -" call whose script contains all statements. nft applies
 * a script from stdin as one transaction, so the sets are never
 * observed empty by packet processing.
 *
 * nft sets cannot mix address families, so two sets are maintained.
 * The sets must already exist in the target table (on OpenWrt they
 * belong in fw4's table, e.g. via /etc/nftables.d/):
 *   table inet fw4 {
 *       set cf_v4 { type ipv4_addr; flags interval, timeout; timeout 24h }
 *       set cf_v6 { type ipv6_addr; flags interval, timeout; timeout 24h }
 *   }
 */
#define NFT_TABLE       "inet fw4"
#define NFT_SET_V4      "cf_v4"
#define NFT_SET_V6      "cf_v6"

/* Read one of the per-family output files into ips[]; returns the
 * number of IPs read, or -1 on error. */
static int read_ip_file(const char *path, char ips[][INET6_ADDRSTRLEN],
                        int max)
{
    FILE *f = fopen(path, "r");
    char line[256];
    int n = 0;

    if (!f)
        return 0; /* file may not exist yet (e.g. no IPv6 traffic) */

    while (n < max && fgets(line, sizeof(line), f)) {
        char *nl = strchr(line, '\n');

        if (nl)
            *nl = '\0';
        if (line[0] == '\0')
            continue;
        strncpy(ips[n++], line, INET6_ADDRSTRLEN - 1);
        ips[n - 1][INET6_ADDRSTRLEN - 1] = '\0';
    }
    fclose(f);
    return n;
}

/* Run the atomic nft transaction from a script on stdin; returns
 * 0 on success. */
static int update_nft_sets(void)
{
    /* one array per family, read from the per-family output files */
    static char v4[MAX_IPS][INET6_ADDRSTRLEN];
    static char v6[MAX_IPS][INET6_ADDRSTRLEN];
    int n_v4, n_v6, i;
    char script[32768];
    size_t off = 0;
    FILE *p;
    int rc;

    n_v4 = read_ip_file(OUT_FILE_V4, v4, MAX_IPS);
    n_v6 = read_ip_file(OUT_FILE_V6, v6, MAX_IPS);

    /* build one script: flush both sets, then add all elements.
     * nft -f applies the whole script as a single transaction.
     * Elements are comma-separated with NO trailing comma after the
     * last one (nft rejects "a, b, }" with a syntax error).
     * Note the flush syntax: "flush set <table> <set>" — there is no
     * "flush table <table> set <set>" form in nft. */
    off = (size_t)snprintf(script, sizeof(script),
        "flush set %s %s\n"
        "flush set %s %s\n",
        NFT_TABLE, NFT_SET_V4, NFT_TABLE, NFT_SET_V6);

    if (n_v4 > 0 && off < sizeof(script) - 128) {
        off += (size_t)snprintf(script + off, sizeof(script) - off,
            "add element %s %s { %s", NFT_TABLE, NFT_SET_V4, v4[0]);
        for (i = 1; i < n_v4 && off < sizeof(script) - 64; i++)
            off += (size_t)snprintf(script + off, sizeof(script) - off,
                                    ", %s", v4[i]);
        off += (size_t)snprintf(script + off, sizeof(script) - off, "}\n");
    }

    if (n_v6 > 0 && off < sizeof(script) - 128) {
        off += (size_t)snprintf(script + off, sizeof(script) - off,
            "add element %s %s { %s", NFT_TABLE, NFT_SET_V6, v6[0]);
        for (i = 1; i < n_v6 && off < sizeof(script) - 64; i++)
            off += (size_t)snprintf(script + off, sizeof(script) - off,
                                    ", %s", v6[i]);
        off += (size_t)snprintf(script + off, sizeof(script) - off, "}\n");
    }

    syslog(LOG_INFO, "updating nft sets %s/%s and %s/%s atomically "
           "(%d IPv4, %d IPv6)",
           NFT_TABLE, NFT_SET_V4, NFT_TABLE, NFT_SET_V6, n_v4, n_v6);

    /* feed the script to "nft -f -" via a pipe */
    p = popen("nft -f -", "w");
    if (!p) {
        syslog(LOG_ERR, "failed to run nft: %s", strerror(errno));
        return -1;
    }

    fputs(script, p);
    rc = pclose(p);

    if (rc == -1) {
        syslog(LOG_ERR, "nft failed: %s", strerror(errno));
        return -1;
    }
    if (WIFEXITED(rc) && WEXITSTATUS(rc) != 0) {
        syslog(LOG_ERR, "nft transaction failed with status %d; "
               "sets left unchanged", WEXITSTATUS(rc));
        return -1;
    }
    return 0;
}

int main(int argc, char *argv[])
{
    /* static so the daemon doesn't stack-allocate ~350 KB */
    static char ips[MAX_IPS][INET6_ADDRSTRLEN];      /* unique conntrack IPs */
    static char written[MAX_IPS][INET6_ADDRSTRLEN];  /* already in output file */
    int n_written = 0;
    int s;
    int c;
    int last_n_domains = -1;

    while ((c = getopt(argc, argv, "fvh")) != -1) {
        switch (c) {
        case 'f':
            /* the daemon always runs in the foreground (systemd and
             * procd supervise it); accepted for explicitness */
            break;
        case 'v':
            verbose = 1;
            break;
        case 'h':
            printf("usage: %s [-f] [-v]\n"
                   "  -f  stay in the foreground (default)\n"
                   "  -v  verbose: log per-cycle details and domain "
                   "list changes to syslog\n"
                   "  -h  this help\n", argv[0]);
            return 0;
        default:
            fprintf(stderr, "try '%s -h'\n", argv[0]);
            return 2;
        }
    }

    openlog("cfmon", LOG_PID | LOG_NDELAY, LOG_DAEMON);
    syslog(LOG_INFO, "cfmon starting (pid %d)%s", (int)getpid(),
           verbose ? " [verbose]" : "");
    syslog(LOG_INFO, "monitoring domains from %s via reverse DNS, "
           "interval: %ds, output: %s / %s",
           INPUT_FILE, CHECK_INTERVAL, OUT_FILE_V4, OUT_FILE_V6);

    /* Stay in the foreground; systemd (Type=simple) and procd
     * supervise the process and handle restarts. */
    signal(SIGTERM, on_signal);
    signal(SIGINT,  on_signal);
    signal(SIGHUP,  SIG_IGN);

    while (running) {
        int n_ips = 0, i;

        /* re-read the domain list every cycle so edits take effect */
        n_domains = load_domains();
        if (verbose && n_domains != last_n_domains) {
            syslog(LOG_INFO, "domain list changed: %d -> %d domain(s)",
                   last_n_domains, n_domains);
            last_n_domains = n_domains;
        }
        if (n_domains == 0) {
            /* nothing to match against; sleep and retry next cycle */
            for (s = 0; s < CHECK_INTERVAL && running; s++)
                sleep(1);
            continue;
        }

        if (scan_conntrack(ips, &n_ips) == 0) {
            int n_matched = 0;
            int n_appended = 0;

            syslog(CYCLE_LOG(LOG_DEBUG), "%d unique IP(s) in conntrack, %d cached",
                   n_ips, n_cache);

            for (i = 0; i < n_ips; i++) {
                if (!check_ip(ips[i]))
                    continue;
                n_matched++;

                if (n_written >= MAX_IPS) {
                    syslog(LOG_WARNING, "MAX_IPS (%d) reached, stopping tracking",
                           MAX_IPS);
                    break;
                }
                if (!ip_in_list(ips[i], written, n_written)) {
                    /* find the cache entry to report its PTR record */
                    int c;
                    for (c = 0; c < n_cache; c++)
                        if (strcmp(cache[c].ip, ips[i]) == 0)
                            break;
                    append_ip(ips[i], c < n_cache ? cache[c].ptr : "?");
                    n_appended++;
                    strncpy(written[n_written++], ips[i],
                            INET6_ADDRSTRLEN - 1);
                }
            }

            /* one set update per cycle, only if the file changed */
            if (n_appended > 0)
                update_nft_sets();

            syslog(CYCLE_LOG(LOG_DEBUG), "%d listed-domain IP(s) seen this cycle",
                   n_matched);
        }

        /* sleep in 1 s steps so signals stop the loop promptly */
        for (s = 0; s < CHECK_INTERVAL && running; s++)
            sleep(1);
    }

    syslog(LOG_INFO, "cfmon stopping (tracked %d unique IP(s), cache %d)",
           n_written, n_cache);
    closelog();
    return 0;
}
