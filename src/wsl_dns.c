#include "free_proxy.h"

#include <arpa/inet.h>
#include <arpa/nameser.h>
#include <curl/curl.h>
#include <grp.h>
#include <poll.h>
#include <signal.h>
#include <time.h>
#include <resolv.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/utsname.h>
#include <unistd.h>

#define RESOLVER "/etc/resolv.conf"
#define WSL_RESOLVER "/mnt/wsl/resolv.conf"
#define MANAGED_LINE "# Managed by free_proxy wsl-dns\n"
#define LOCAL_DNS "127.77.81.1"
#define DOH_URL "https://dns.google/dns-query"
struct https_target {
    const char *host;
    const char *url;
    long status;
};

static const struct https_target HTTPS_TARGETS[] = {
    {"www.google.com", "https://www.google.com/generate_204", 204},
    {"chatgpt.com", "https://chatgpt.com/codex/install.sh", 200},
};

#define HTTPS_TARGET_COUNT (sizeof(HTTPS_TARGETS) / sizeof(HTTPS_TARGETS[0]))

static bool has_wsl_resolver(void) {
    char target[sizeof(WSL_RESOLVER)];
    ssize_t length = readlink(RESOLVER, target, sizeof(target));

    return length == sizeof(WSL_RESOLVER) - 1 &&
           memcmp(target, WSL_RESOLVER, (size_t)length) == 0;
}

static bool has_managed_resolver(void) {
    struct stat info;
    char line[sizeof(MANAGED_LINE)];
    FILE *file;
    bool matches;

    if (lstat(RESOLVER, &info) != 0 || !S_ISREG(info.st_mode)) {
        return false;
    }
    file = fopen(RESOLVER, "r");
    if (file == NULL) {
        return false;
    }
    matches = fgets(line, sizeof(line), file) != NULL && strcmp(line, MANAGED_LINE) == 0;
    fclose(file);
    return matches;
}

static size_t discard_body(char *data, size_t size, size_t count, void *context) {
    (void)data;
    (void)context;
    return size * count;
}

static bool probe(const struct https_target *target, const char *proxy, const char *address) {
    CURL *curl = curl_easy_init();
    struct curl_slist *resolve = NULL;
    char entry[128];
    long status = 0;
    bool success = false;

    if (curl == NULL) {
        return false;
    }
    if (address != NULL) {
        snprintf(entry, sizeof(entry), "%s:443:%s", target->host, address);
        resolve = curl_slist_append(NULL, entry);
        if (resolve == NULL) {
            curl_easy_cleanup(curl);
            return false;
        }
    }
    if (curl_easy_setopt(curl, CURLOPT_URL, target->url) == CURLE_OK &&
        curl_easy_setopt(curl, CURLOPT_PROXY, proxy == NULL ? "" : proxy) == CURLE_OK &&
        curl_easy_setopt(curl, CURLOPT_NOPROXY, proxy == NULL ? "*" : "") == CURLE_OK &&
        curl_easy_setopt(curl, CURLOPT_RESOLVE, resolve) == CURLE_OK &&
        curl_easy_setopt(curl, CURLOPT_IPRESOLVE, CURL_IPRESOLVE_V4) == CURLE_OK &&
        curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L) == CURLE_OK &&
        curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT, 4L) == CURLE_OK &&
        curl_easy_setopt(curl, CURLOPT_TIMEOUT, 8L) == CURLE_OK &&
        curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, discard_body) == CURLE_OK &&
        curl_easy_perform(curl) == CURLE_OK &&
        curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &status) == CURLE_OK) {
        success = status == target->status;
    }
    curl_easy_cleanup(curl);
    curl_slist_free_all(resolve);
    return success;
}

static bool probe_dns(const struct https_target *target, struct in_addr address) {
    struct __res_state resolver = {0};
    unsigned char answer[4096];
    ns_msg message;
    int length;

    if (res_ninit(&resolver) != 0) {
        return false;
    }
    resolver.nscount = 1;
    resolver.nsaddr_list[0] = (struct sockaddr_in){
        .sin_family = AF_INET, .sin_port = htons(53), .sin_addr = address
    };
    resolver.retrans = 5;
    resolver.retry = 1;
    length = res_nquery(&resolver, target->host, ns_c_in, ns_t_a, answer, sizeof(answer));
    res_nclose(&resolver);
    if (length < 0 || (size_t)length > sizeof(answer) ||
        ns_initparse(answer, length, &message) != 0) {
        return false;
    }
    for (int index = 0; index < ns_msg_count(message, ns_s_an) && index < 8; ++index) {
        ns_rr record;
        char candidate[INET_ADDRSTRLEN];

        if (ns_parserr(&message, ns_s_an, index, &record) == 0 &&
            ns_rr_type(record) == ns_t_a && ns_rr_class(record) == ns_c_in &&
            ns_rr_rdlen(record) == sizeof(struct in_addr) &&
            inet_ntop(AF_INET, ns_rr_rdata(record), candidate, sizeof(candidate)) != NULL &&
            probe(target, NULL, candidate)) {
            return true;
        }
    }
    return false;
}

struct dns_response {
    unsigned char data[65535];
    size_t length;
};

static size_t receive_dns(char *data, size_t size, size_t count, void *context) {
    struct dns_response *response = context;
    size_t length = size * count;

    if (length > sizeof(response->data) - response->length) {
        return 0;
    }
    memcpy(response->data + response->length, data, length);
    response->length += length;
    return length;
}

static int query_doh(const char *proxy, const unsigned char *query, size_t length,
                     struct dns_response *response) {
    CURL *curl = curl_easy_init();
    struct curl_slist *headers = curl_slist_append(NULL, "Content-Type: application/dns-message");
    long status = 0;
    int result = -1;

    response->length = 0;
    if (curl != NULL && headers != NULL &&
        curl_easy_setopt(curl, CURLOPT_URL, DOH_URL) == CURLE_OK &&
        curl_easy_setopt(curl, CURLOPT_PROXY, proxy) == CURLE_OK &&
        curl_easy_setopt(curl, CURLOPT_NOPROXY, "") == CURLE_OK &&
        curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L) == CURLE_OK &&
        curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT_MS, 2500L) == CURLE_OK &&
        curl_easy_setopt(curl, CURLOPT_TIMEOUT_MS, 3500L) == CURLE_OK &&
        curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers) == CURLE_OK &&
        curl_easy_setopt(curl, CURLOPT_POSTFIELDS, query) == CURLE_OK &&
        curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE, (long)length) == CURLE_OK &&
        curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, receive_dns) == CURLE_OK &&
        curl_easy_setopt(curl, CURLOPT_WRITEDATA, response) == CURLE_OK &&
        curl_easy_perform(curl) == CURLE_OK &&
        curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &status) == CURLE_OK &&
        status == 200 && response->length >= NS_HFIXEDSZ &&
        (response->data[2] & 0x80) != 0 && memcmp(query, response->data, 2) == 0) {
        result = (int)response->length;
    }
    curl_slist_free_all(headers);
    curl_easy_cleanup(curl);
    return result;
}

static bool has_suffix(const char *name, const char *suffix) {
    size_t length = strlen(name);
    size_t suffix_length = strlen(suffix);

    return suffix_length > 0 && length >= suffix_length &&
           strcasecmp(name + length - suffix_length, suffix) == 0 &&
           (length == suffix_length || name[length - suffix_length - 1] == '.');
}

static bool is_local_query(const ns_rr *question, const struct __res_state *original) {
    const char *name = ns_rr_name(*question);

    if (ns_rr_type(*question) == ns_t_ptr || strchr(name, '.') == NULL ||
        has_suffix(name, "lan") || has_suffix(name, "local") || has_suffix(name, "home.arpa")) {
        return true;
    }
    for (size_t index = 0; index < MAXDNSRCH && original->dnsrch[index] != NULL; ++index) {
        if (has_suffix(name, original->dnsrch[index])) {
            return true;
        }
    }
    return false;
}

static size_t question_end(const unsigned char *query, size_t length) {
    int name_length = dn_skipname(query + NS_HFIXEDSZ, query + length);
    size_t end;

    if (name_length < 0) {
        return 0;
    }
    end = NS_HFIXEDSZ + (size_t)name_length + NS_QFIXEDSZ;
    return end <= length ? end : 0;
}

static int short_response(const unsigned char *query, size_t length, unsigned char flags,
                          unsigned char rcode, struct dns_response *response) {
    size_t end = question_end(query, length);

    if (end == 0) {
        return -1;
    }
    memcpy(response->data, query, end);
    response->data[2] |= flags;
    response->data[3] = rcode;
    memset(response->data + 6, 0, 6);
    return (int)end;
}

static int forward_dns(const char *proxy, struct __res_state *original,
                       unsigned char *query, size_t length, struct dns_response *response) {
    ns_msg message;
    ns_rr question;
    int result;

    if (ns_initparse(query, (int)length, &message) != 0 ||
        ns_msg_getflag(message, ns_f_qr) || ns_msg_count(message, ns_s_qd) != 1 ||
        ns_parserr(&message, ns_s_qd, 0, &question) != 0) {
        return -1;
    }
    if (is_local_query(&question, original)) {
        result = res_nsend(original, query, (int)length, response->data, sizeof(response->data));
    } else {
        result = query_doh(proxy, query, length, response);
    }
    if (result >= NS_HFIXEDSZ && (size_t)result <= sizeof(response->data)) {
        return result;
    }
    return short_response(query, length, 0x80, 0x82, response);
}

static int open_local_dns(int type) {
    struct sockaddr_in local = {.sin_family = AF_INET, .sin_port = htons(53)};
    int socket_fd = socket(AF_INET, type | SOCK_CLOEXEC, 0);

    (void)inet_pton(AF_INET, LOCAL_DNS, &local.sin_addr);
    if (socket_fd >= 0 && bind(socket_fd, (struct sockaddr *)&local, sizeof(local)) != 0) {
        close(socket_fd);
        return -1;
    }
    return socket_fd;
}

static void reply_tcp(int listener, const char *proxy, struct __res_state *original) {
    struct timeval timeout = {.tv_sec = 2};
    unsigned char query[4096];
    struct dns_response response;
    uint16_t length;
    int result;
    int client = accept(listener, NULL, NULL);

    if (client < 0) {
        return;
    }
    if (setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) == 0 &&
        setsockopt(client, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)) == 0 &&
        recv(client, &length, sizeof(length), MSG_WAITALL) == sizeof(length)) {
        length = ntohs(length);
        if (length >= NS_HFIXEDSZ && length <= sizeof(query) &&
            recv(client, query, length, MSG_WAITALL) == length) {
            result = forward_dns(proxy, original, query, length, &response);
            if (result > 0) {
                length = htons((uint16_t)result);
                if (send(client, &length, sizeof(length), MSG_NOSIGNAL) == sizeof(length)) {
                    size_t sent = 0;

                    while (sent < (size_t)result) {
                        ssize_t count = send(client, response.data + sent,
                                             (size_t)result - sent, MSG_NOSIGNAL);
                        if (count <= 0) {
                            break;
                        }
                        sent += (size_t)count;
                    }
                }
            }
        }
    }
    close(client);
}

static void reply_udp(int listener, const char *proxy, struct __res_state *original) {
    struct sockaddr_in client;
    socklen_t client_length = sizeof(client);
    unsigned char query[4096];
    struct dns_response response;
    ssize_t length = recvfrom(listener, query, sizeof(query), 0,
                              (struct sockaddr *)&client, &client_length);
    int result;

    if (length < NS_HFIXEDSZ) {
        return;
    }
    result = forward_dns(proxy, original, query, (size_t)length, &response);
    if (result > 512) {
        result = short_response(query, (size_t)length, 0x82, 0x80, &response);
    }
    if (result > 0) {
        (void)sendto(listener, response.data, (size_t)result, 0,
                     (struct sockaddr *)&client, client_length);
    }
}

static void serve_dns(int udp, int tcp, const char *proxy, struct __res_state *original) {
    struct pollfd listeners[] = {{.fd = udp, .events = POLLIN}, {.fd = tcp, .events = POLLIN}};
    time_t startup_deadline = time(NULL) + 90;
    bool was_managed = false;

    while (true) {
        if (has_managed_resolver()) {
            was_managed = true;
        } else if (was_managed || time(NULL) >= startup_deadline) {
            return;
        }
        if (poll(listeners, 2, 1000) < 0) {
            return;
        }
        if (listeners[0].revents & POLLIN) {
            reply_udp(udp, proxy, original);
        }
        if (listeners[1].revents & POLLIN) {
            reply_tcp(tcp, proxy, original);
        }
    }
}

static pid_t start_dns(const char *proxy, int lock_fd) {
    struct __res_state original = {0};
    int udp = -1;
    int tcp = -1;
    pid_t pid = -1;

    if (res_ninit(&original) != 0) {
        return -1;
    }
    original.retrans = 1;
    original.retry = 1;
    udp = open_local_dns(SOCK_DGRAM);
    tcp = open_local_dns(SOCK_STREAM);
    if (udp >= 0 && tcp >= 0 && listen(tcp, 16) == 0) {
        pid = fork();
        if (pid == 0) {
            (void)close(lock_fd);
            if (setsid() >= 0 && freopen("/dev/null", "r", stdin) != NULL &&
                freopen("/dev/null", "w", stdout) != NULL &&
                freopen("/dev/null", "w", stderr) != NULL &&
                setgroups(0, NULL) == 0 && setgid(65534) == 0 && setuid(65534) == 0) {
                serve_dns(udp, tcp, proxy, &original);
            }
            _exit(0);
        }
    }
    if (udp >= 0) {
        close(udp);
    }
    if (tcp >= 0) {
        close(tcp);
    }
    res_nclose(&original);
    return pid;
}

static int write_resolver(const char *path, const char *server) {
    FILE *original = fopen(WSL_RESOLVER, "r");
    FILE *replacement;
    char *line = NULL;
    size_t capacity = 0;
    bool success;

    if (original == NULL) {
        return -1;
    }
    replacement = fopen(path, "wx");
    if (replacement == NULL) {
        fclose(original);
        return -1;
    }
    success = fprintf(replacement, MANAGED_LINE "nameserver %s\n", server) >= 0;
    while (success && getline(&line, &capacity, original) >= 0) {
        char *setting = line + strspn(line, " \t");
        size_t key_length = strcspn(setting, " \t");

        if ((key_length == 10 && strncmp(setting, "nameserver", key_length) == 0) ||
            (key_length == 6 && (strncmp(setting, "search", key_length) == 0 ||
                                 strncmp(setting, "domain", key_length) == 0)) ||
            (key_length == 7 && strncmp(setting, "options", key_length) == 0)) {
            success = fputs(line, replacement) != EOF;
        }
    }
    success = success && feof(original) && !ferror(original) &&
              fchmod(fileno(replacement), 0644) == 0;
    free(line);
    fclose(original);
    return fclose(replacement) == 0 && success ? 0 : -1;
}

static bool verify_https(const char *proxy) {
    bool success = true;

    for (size_t index = 0; index < HTTPS_TARGET_COUNT; ++index) {
        if (!probe(&HTTPS_TARGETS[index], proxy, NULL)) {
            fprintf(stderr, "%s HTTPS probe failed for %s.\n",
                    proxy == NULL ? "Transparent" : "SOCKS5", HTTPS_TARGETS[index].host);
            success = false;
        }
    }
    return success;
}

static int update_resolver(const char *server) {
    char directory[] = "/etc/.free_proxy-dns.XXXXXX";
    char original[sizeof(directory) + sizeof("/original")];
    char replacement[sizeof(directory) + sizeof("/replacement")];
    int result = -1;

    if (access(WSL_RESOLVER, R_OK) != 0 || mkdtemp(directory) == NULL) {
        perror("prepare WSL resolver update");
        return -1;
    }
    snprintf(original, sizeof(original), "%s/original", directory);
    snprintf(replacement, sizeof(replacement), "%s/replacement", directory);
    if (symlink(WSL_RESOLVER, original) != 0) {
        perror("prepare WSL resolver link");
    } else if (server == NULL) {
        if (has_managed_resolver() && rename(original, RESOLVER) == 0) {
            puts("Restored the WSL-generated resolver.");
            result = 0;
        } else {
            fputs("Could not restore the managed resolver.\n", stderr);
        }
    } else if (write_resolver(replacement, server) != 0 ||
               !has_wsl_resolver() || rename(replacement, RESOLVER) != 0) {
        fputs("Could not replace the WSL-generated resolver.\n", stderr);
    } else if (verify_https(NULL)) {
        printf("WSL DNS now uses %s. Restore with: sudo free_proxy wsl-dns restore\n", server);
        result = 0;
    } else if (rename(original, RESOLVER) == 0) {
        fputs("System HTTPS verification failed. Restored the original resolver.\n", stderr);
    } else {
        fprintf(stderr, "System HTTPS verification failed. Restore the resolver from %s.\n",
                original);
        return -1;
    }
    (void)unlink(original);
    (void)unlink(replacement);
    (void)rmdir(directory);
    return result;
}

static int repair_dns(int lock_fd) {
    struct fp_config config;
    char server[INET_ADDRSTRLEN];
    char proxy[sizeof("socks5h://") + INET_ADDRSTRLEN + sizeof(":65535")];
    struct in_addr local;
    pid_t dns_pid;
    int result;

    if (fp_web_probe_init() != 0) {
        fputs("Could not initialize HTTPS verification.\n", stderr);
        return -1;
    }
    if (verify_https(NULL)) {
        puts("System DNS and HTTPS already work.");
        return 0;
    }
    if (!has_wsl_resolver()) {
        fputs("Current resolver is not the WSL-generated link. Existing configuration preserved.\n",
              stderr);
        return -1;
    }
    if (fp_config_load(&config) != 0 ||
        inet_ntop(AF_INET, &config.proxy_addr, server, sizeof(server)) == NULL) {
        fputs("Configure the existing SOCKS5 proxy first.\n", stderr);
        return -1;
    }
    snprintf(proxy, sizeof(proxy), "socks5h://%s:%u", server, config.proxy_port);
    if (!fp_daemon_matches_config(&config) || !fp_firewall_is_enabled(&config) ||
        !verify_https(proxy)) {
        fputs("The configured proxy must be active and pass the SOCKS5 HTTPS probe.\n", stderr);
        return -1;
    }
    dns_pid = start_dns(proxy, lock_fd);
    if (dns_pid < 0) {
        fprintf(stderr, "Could not start the local DNS listener at %s:53. Existing resolver preserved.\n",
                LOCAL_DNS);
        return -1;
    }
    (void)inet_pton(AF_INET, LOCAL_DNS, &local);
    result = 0;
    for (size_t index = 0; index < HTTPS_TARGET_COUNT; ++index) {
        if (!probe_dns(&HTTPS_TARGETS[index], local)) {
            fprintf(stderr, "Could not verify DNS-over-HTTPS and transparent access for %s.\n",
                    HTTPS_TARGETS[index].host);
            result = -1;
        }
    }
    if (result == 0) {
        result = update_resolver(LOCAL_DNS);
    } else {
        fputs("Existing resolver preserved.\n", stderr);
    }
    if (result != 0 && !has_managed_resolver()) {
        (void)kill(dns_pid, SIGTERM);
    }
    return result;
}

bool fp_is_wsl2(void) {
    struct utsname kernel;

    return uname(&kernel) == 0 && strcasestr(kernel.release, "microsoft") != NULL &&
           strcasestr(kernel.release, "wsl") != NULL;
}

int fp_wsl_dns(bool restore) {
    int lock_fd;
    int result;

    if (!fp_is_wsl2()) {
        fputs("WSL 2 kernel not detected.\n", stderr);
        return -1;
    }
    lock_fd = fp_lock_acquire();
    if (lock_fd < 0) {
        perror("lock free_proxy");
        return -1;
    }
    if (restore) {
        result = has_wsl_resolver() ? 0 : update_resolver(NULL);
    } else {
        result = repair_dns(lock_fd);
    }
    fp_lock_release(lock_fd);
    return result;
}
