#include "free_proxy.h"

#include <arpa/inet.h>
#include <arpa/nameser.h>
#include <curl/curl.h>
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
#define PROBE_HOST "www.google.com"
#define PROBE_URL "https://" PROBE_HOST "/generate_204"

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

static bool probe(const char *proxy, const char *address) {
    CURL *curl = curl_easy_init();
    struct curl_slist *resolve = NULL;
    char entry[sizeof(PROBE_HOST ":443:") + INET_ADDRSTRLEN];
    long status = 0;
    bool success = false;

    if (curl == NULL) {
        return false;
    }
    if (address != NULL) {
        snprintf(entry, sizeof(entry), "%s:443:%s", PROBE_HOST, address);
        resolve = curl_slist_append(NULL, entry);
        if (resolve == NULL) {
            curl_easy_cleanup(curl);
            return false;
        }
    }
    if (curl_easy_setopt(curl, CURLOPT_URL, PROBE_URL) == CURLE_OK &&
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
        success = status == 204;
    }
    curl_easy_cleanup(curl);
    curl_slist_free_all(resolve);
    return success;
}

static bool probe_dns(struct in_addr address) {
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
    resolver.retrans = 2;
    resolver.retry = 1;
    length = res_nquery(&resolver, PROBE_HOST, ns_c_in, ns_t_a, answer, sizeof(answer));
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
            probe(NULL, candidate)) {
            return true;
        }
    }
    return false;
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
    } else if (probe(NULL, NULL)) {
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

static int repair_dns(void) {
    struct fp_config config;
    char server[INET_ADDRSTRLEN];
    char proxy[sizeof("socks5h://") + INET_ADDRSTRLEN + sizeof(":65535")];

    if (fp_web_probe_init() != 0) {
        fputs("Could not initialize HTTPS verification.\n", stderr);
        return -1;
    }
    if (probe(NULL, NULL)) {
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
        !probe(proxy, NULL)) {
        fputs("The configured proxy must be active and pass the SOCKS5 HTTPS probe.\n", stderr);
        return -1;
    }
    if (!probe_dns(config.proxy_addr)) {
        fprintf(stderr, "DNS at %s:53 did not provide a working address. Existing resolver preserved.\n",
                server);
        return -1;
    }
    return update_resolver(server);
}

int fp_wsl_dns(bool restore) {
    struct utsname kernel;
    int lock_fd;
    int result;

    if (uname(&kernel) != 0 || strcasestr(kernel.release, "microsoft") == NULL ||
        strcasestr(kernel.release, "wsl") == NULL) {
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
        result = repair_dns();
    }
    fp_lock_release(lock_fd);
    return result;
}
