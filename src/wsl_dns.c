#include "free_proxy.h"

#include <arpa/inet.h>
#include <arpa/nameser.h>
#include <curl/curl.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <poll.h>
#include <signal.h>
#include <time.h>
#include <resolv.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <unistd.h>

#define RESOLVER "/etc/resolv.conf"
#define WSL_RESOLVER "/mnt/wsl/resolv.conf"
#define MANAGED_LINE "# Managed by free_proxy wsl-dns\n"
#define LOCAL_DNS "127.77.81.1"
#define DOH_URL "https://dns.google/dns-query"

bool fp_wsl_dns_has_generated_link(void) {
    char target[sizeof(WSL_RESOLVER)];
    ssize_t length = readlink(RESOLVER, target, sizeof(target));

    return length == sizeof(WSL_RESOLVER) - 1 &&
           memcmp(target, WSL_RESOLVER, (size_t)length) == 0;
}

bool fp_wsl_dns_is_managed(void) {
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

static int query_doh(CURL *curl, const char *proxy, const unsigned char *query, size_t length,
                     struct dns_response *response) {
    struct curl_slist *headers = curl_slist_append(NULL, "Content-Type: application/dns-message");
    long status = 0;
    int result = -1;

    response->length = 0;
    curl_easy_reset(curl);
    if (headers != NULL &&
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
    curl_easy_reset(curl);
    curl_slist_free_all(headers);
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

struct dns_upstream {
    const char *proxy;
    CURL *doh;
    struct __res_state original;
    time_t retry_doh_at;
};

static int forward_dns(struct dns_upstream *upstream, unsigned char *query,
                       size_t length, struct dns_response *response) {
    ns_msg message;
    ns_rr question;
    int result = -1;
    time_t now = time(NULL);

    if (ns_initparse(query, (int)length, &message) != 0 ||
        ns_msg_getflag(message, ns_f_qr) || ns_msg_count(message, ns_s_qd) != 1 ||
        ns_parserr(&message, ns_s_qd, 0, &question) != 0) {
        return -1;
    }
    if (!is_local_query(&question, &upstream->original) && now >= upstream->retry_doh_at) {
        result = query_doh(upstream->doh, upstream->proxy, query, length, response);
        if (result < 0 || (response->data[3] & 0x0f) == ns_r_servfail ||
            (response->data[3] & 0x0f) == ns_r_refused) {
            upstream->retry_doh_at = time(NULL) + 10;
            result = -1;
        }
    }
    if (result < 0) {
        result = res_nsend(&upstream->original, query, (int)length,
                           response->data, sizeof(response->data));
    }
    if (result >= NS_HFIXEDSZ && (size_t)result <= sizeof(response->data)) {
        return result;
    }
    return short_response(query, length, 0x80, 0x82, response);
}

static int open_local_dns(int type) {
    struct sockaddr_in local = {.sin_family = AF_INET, .sin_port = htons(53)};
    int socket_fd = socket(AF_INET, type | SOCK_CLOEXEC, 0);

    int reuse = 1;

    (void)inet_pton(AF_INET, LOCAL_DNS, &local.sin_addr);
    if (socket_fd < 0) {
        return -1;
    }
    if ((type == SOCK_STREAM &&
         setsockopt(socket_fd, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse)) != 0) ||
        bind(socket_fd, (struct sockaddr *)&local, sizeof(local)) != 0) {
        int error = errno;

        close(socket_fd);
        errno = error;
        return -1;
    }
    return socket_fd;
}

static void reply_tcp(int listener, struct dns_upstream *upstream) {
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
            result = forward_dns(upstream, query, length, &response);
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

static void reply_udp(int listener, struct dns_upstream *upstream) {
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
    result = forward_dns(upstream, query, (size_t)length, &response);
    if (result > 512) {
        result = short_response(query, (size_t)length, 0x82, 0x80, &response);
    }
    if (result > 0) {
        (void)sendto(listener, response.data, (size_t)result, 0,
                     (struct sockaddr *)&client, client_length);
    }
}

static void serve_dns(int udp, int tcp, struct dns_upstream *upstream) {
    struct pollfd listeners[] = {{.fd = udp, .events = POLLIN}, {.fd = tcp, .events = POLLIN}};

    for (;;) {
        int ready = poll(listeners, 2, -1);

        if (ready < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        if (listeners[0].revents & POLLIN) {
            reply_udp(udp, upstream);
        }
        if (listeners[1].revents & POLLIN) {
            reply_tcp(tcp, upstream);
        }
    }
}

static void run_dns_child(int udp, int tcp, int ready_fd, pid_t parent, const char *proxy) {
    struct dns_upstream upstream = {.proxy = proxy};

    /* Capture the WSL resolver before the parent replaces resolv.conf. */
    (void)signal(SIGTERM, SIG_DFL);
    (void)signal(SIGINT, SIG_DFL);
    (void)signal(SIGCHLD, SIG_DFL);
    if (res_ninit(&upstream.original) != 0 ||
        setgroups(0, NULL) != 0 || setgid(65534) != 0 || setuid(65534) != 0 ||
        prctl(PR_SET_PDEATHSIG, SIGTERM) != 0 || getppid() != parent ||
        fp_web_probe_init() != 0) {
        _exit(1);
    }
    upstream.original.retrans = 1;
    upstream.original.retry = 1;
    upstream.doh = curl_easy_init();
    if (upstream.doh == NULL || write(ready_fd, "R", 1) != 1) {
        _exit(1);
    }
    close(ready_fd);
    serve_dns(udp, tcp, &upstream);
    curl_easy_cleanup(upstream.doh);
    res_nclose(&upstream.original);
    _exit(0);
}

static pid_t start_dns(const char *proxy, int proxy_listener, int proxy_ready_fd) {
    int ready[2];
    pid_t parent = getpid();
    pid_t child = -1;
    int udp = open_local_dns(SOCK_DGRAM);
    int tcp = -1;

    if (udp < 0) {
        return -1;
    }
    tcp = open_local_dns(SOCK_STREAM);
    if (tcp >= 0 && listen(tcp, 16) == 0 && pipe2(ready, O_CLOEXEC) == 0) {
        child = fork();
        if (child == 0) {
            close(ready[0]);
            close(proxy_listener);
            if (proxy_ready_fd >= 0) {
                close(proxy_ready_fd);
            }
            run_dns_child(udp, tcp, ready[1], parent, proxy);
        }
        close(ready[1]);
        if (child > 0) {
            struct pollfd descriptor = {.fd = ready[0], .events = POLLIN};
            char signal_byte;

            if (poll(&descriptor, 1, 1000) <= 0 ||
                read(ready[0], &signal_byte, 1) != 1 || signal_byte != 'R') {
                (void)kill(child, SIGKILL);
                while (waitpid(child, NULL, 0) < 0 && errno == EINTR) {
                }
                child = -1;
                errno = EIO;
            }
        }
        close(ready[0]);
    }
    close(udp);
    if (tcp >= 0) {
        close(tcp);
    }
    return child;
}

int fp_wsl_dns_write_resolver(FILE *original, FILE *replacement, const char *server) {
    char *line = NULL;
    size_t capacity = 0;
    bool success;

    if (original == NULL || replacement == NULL || server == NULL || server[0] == '\0') {
        return -1;
    }
    success = fprintf(replacement, MANAGED_LINE "nameserver %s\n", server) >= 0;
    while (success && getline(&line, &capacity, original) >= 0) {
        char *setting = line + strspn(line, " \t");
        size_t key_length = strcspn(setting, " \t\r\n");

        /* Do not keep upstream nameservers; async resolvers (e.g. hickory-dns) would race them. */
        if ((key_length == 6 && (strncmp(setting, "search", key_length) == 0 ||
                                 strncmp(setting, "domain", key_length) == 0)) ||
            (key_length == 7 && strncmp(setting, "options", key_length) == 0)) {
            success = fputs(line, replacement) != EOF;
        }
    }
    success = success && feof(original) && !ferror(original);
    free(line);
    return success && fflush(replacement) == 0 ? 0 : -1;
}

static int write_resolver(const char *path, const char *server) {
    FILE *original = fopen(WSL_RESOLVER, "r");
    FILE *replacement;
    int result;

    if (original == NULL) {
        return -1;
    }
    replacement = fopen(path, "wx");
    if (replacement == NULL) {
        fclose(original);
        return -1;
    }
    result = fp_wsl_dns_write_resolver(original, replacement, server);
    if (result == 0 && fchmod(fileno(replacement), 0644) != 0) {
        result = -1;
    }
    fclose(original);
    return fclose(replacement) == 0 && result == 0 ? 0 : -1;
}

static int update_resolver(bool enable) {
    char directory[] = "/etc/.free_proxy-dns.XXXXXX";
    char replacement[sizeof(directory) + sizeof("/replacement")];
    int result = -1;

    if (access(WSL_RESOLVER, R_OK) != 0 || mkdtemp(directory) == NULL) {
        return -1;
    }
    snprintf(replacement, sizeof(replacement), "%s/replacement", directory);
    if (enable) {
        if (write_resolver(replacement, LOCAL_DNS) == 0 && fp_wsl_dns_has_generated_link()) {
            result = rename(replacement, RESOLVER);
        }
    } else if (symlink(WSL_RESOLVER, replacement) == 0 && fp_wsl_dns_is_managed()) {
        result = rename(replacement, RESOLVER);
    }
    (void)unlink(replacement);
    (void)rmdir(directory);
    return result;
}

bool fp_is_wsl2(void) {
    struct utsname kernel;

    return uname(&kernel) == 0 && strcasestr(kernel.release, "microsoft") != NULL &&
           strcasestr(kernel.release, "wsl") != NULL;
}

int fp_wsl_dns_restore(void) {
    return fp_wsl_dns_is_managed() ? update_resolver(false) : 0;
}

pid_t fp_wsl_dns_start(const struct fp_config *config, int listener, int ready_fd) {
    char address[INET_ADDRSTRLEN];
    char proxy[sizeof("socks5h://") + INET_ADDRSTRLEN + sizeof(":65535")];
    pid_t child;

    if (fp_wsl_dns_restore() != 0) {
        return -1;
    }
    /* Leave other resolver managers and user-supplied DNS alone. */
    if (!fp_wsl_dns_has_generated_link()) {
        return 0;
    }
    if (inet_ntop(AF_INET, &config->proxy_addr, address, sizeof(address)) == NULL) {
        return -1;
    }
    snprintf(proxy, sizeof(proxy), "socks5h://%s:%u", address, config->proxy_port);
    child = start_dns(proxy, listener, ready_fd);
    if (child < 0) {
        return -1;
    }
    if (update_resolver(true) != 0) {
        (void)kill(child, SIGTERM);
        while (waitpid(child, NULL, 0) < 0 && errno == EINTR) {
        }
        return -1;
    }
    return child;
}
