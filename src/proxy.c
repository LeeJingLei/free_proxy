#include "free_proxy.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <linux/netfilter_ipv4.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

static volatile sig_atomic_t keep_running = 1;
static volatile sig_atomic_t active_clients = 0;
static volatile sig_atomic_t dns_child = 0;

static void stop_proxy(int signal_number) {
    (void)signal_number;
    keep_running = 0;
}

static void reap_clients(int signal_number) {
    int saved_errno = errno;
    pid_t child;

    (void)signal_number;
    while ((child = waitpid(-1, NULL, WNOHANG)) > 0) {
        if (child == dns_child) {
            dns_child = 0;
            continue;
        }
        fp_stats_clear_pid(child);
        if (active_clients > 0) {
            --active_clients;
        }
    }
    errno = saved_errno;
}

static int set_socket_timeouts(int file_descriptor, int timeout_ms) {
    struct timeval timeout = {
        .tv_sec = timeout_ms / 1000,
        .tv_usec = (timeout_ms % 1000) * 1000,
    };

    return setsockopt(file_descriptor, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) == 0 &&
                   setsockopt(file_descriptor, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)) == 0
               ? 0
               : -1;
}

static int connect_with_timeout(int file_descriptor, const struct sockaddr *address,
                                socklen_t address_length, int timeout_ms) {
    int original_flags = fcntl(file_descriptor, F_GETFL);
    struct pollfd descriptor = {.fd = file_descriptor, .events = POLLOUT};
    int socket_error = 0;
    socklen_t socket_error_length = sizeof(socket_error);
    int result;

    if (original_flags < 0 || fcntl(file_descriptor, F_SETFL, original_flags | O_NONBLOCK) != 0) {
        return -1;
    }
    result = connect(file_descriptor, address, address_length);
    if (result != 0 && errno == EINPROGRESS) {
        result = poll(&descriptor, 1, timeout_ms);
        if (result > 0 &&
            getsockopt(file_descriptor, SOL_SOCKET, SO_ERROR, &socket_error,
                       &socket_error_length) == 0 &&
            socket_error == 0) {
            result = 0;
        } else {
            result = -1;
        }
    }
    if (fcntl(file_descriptor, F_SETFL, original_flags) != 0) {
        return -1;
    }
    return result;
}

static int write_all(int file_descriptor, const void *buffer, size_t length) {
    const unsigned char *cursor = buffer;

    while (length > 0) {
        ssize_t written = send(file_descriptor, cursor, length, MSG_NOSIGNAL);
        if (written < 0 && errno == EINTR) {
            continue;
        }
        if (written <= 0) {
            return -1;
        }
        cursor += written;
        length -= (size_t)written;
    }
    return 0;
}

static int read_all(int file_descriptor, void *buffer, size_t length) {
    unsigned char *cursor = buffer;

    while (length > 0) {
        ssize_t received = recv(file_descriptor, cursor, length, 0);
        if (received < 0 && errno == EINTR) {
            continue;
        }
        if (received <= 0) {
            return -1;
        }
        cursor += received;
        length -= (size_t)received;
    }
    return 0;
}

static int open_socks(const struct fp_config *config, int connect_timeout_ms, int io_timeout_ms) {
    int socket_fd;
    unsigned char greeting[] = {0x05, 0x01, 0x00};
    unsigned char response[2];
    struct sockaddr_in proxy = {
        .sin_family = AF_INET,
        .sin_addr = config->proxy_addr,
        .sin_port = htons(config->proxy_port),
    };

    socket_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (socket_fd < 0 ||
        connect_with_timeout(socket_fd, (struct sockaddr *)&proxy, sizeof(proxy),
                             connect_timeout_ms) != 0 ||
        set_socket_timeouts(socket_fd, io_timeout_ms) != 0 ||
        write_all(socket_fd, greeting, sizeof(greeting)) != 0 ||
        read_all(socket_fd, response, sizeof(response)) != 0 || response[0] != 0x05 ||
        response[1] != 0x00) {
        if (socket_fd >= 0) {
            close(socket_fd);
        }
        return -1;
    }
    return socket_fd;
}

static int connect_socks(const struct fp_config *config, const struct sockaddr_in *destination,
                         int connect_timeout_ms, int io_timeout_ms) {
    int socket_fd = open_socks(config, connect_timeout_ms, io_timeout_ms);
    unsigned char response[2];
    unsigned char request[10] = {0x05, 0x01, 0x00, 0x01};

    if (socket_fd < 0) {
        return -1;
    }
    memcpy(request + 4, &destination->sin_addr, 4);
    memcpy(request + 8, &destination->sin_port, 2);
    if (write_all(socket_fd, request, sizeof(request)) != 0 ||
        read_all(socket_fd, response, sizeof(response)) != 0 || response[0] != 0x05 ||
        response[1] != 0x00) {
        close(socket_fd);
        return -1;
    }
    if (fp_socks5_drain_bind(socket_fd) != 0) {
        close(socket_fd);
        return -1;
    }
    return socket_fd;
}

static void relay(int client_fd, int upstream_fd, int stats_slot) {
    int endpoints[2] = {client_fd, upstream_fd};
    struct pollfd descriptors[2] = {
        {.fd = client_fd, .events = POLLIN},
        {.fd = upstream_fd, .events = POLLIN},
    };
    unsigned char buffer[16384];

    while (keep_running) {
        int poll_result = poll(descriptors, 2, FP_IDLE_TIMEOUT_MS);

        if (poll_result <= 0) {
            if (poll_result < 0 && errno == EINTR) {
                continue;
            }
            return;
        }
        for (size_t index = 0; index < 2; ++index) {
            int source = endpoints[index];
            int target = endpoints[1 - index];
            ssize_t received;

            if (descriptors[index].fd < 0 ||
                (descriptors[index].revents & (POLLIN | POLLHUP | POLLERR | POLLNVAL)) == 0) {
                continue;
            }
            received = recv(source, buffer, sizeof(buffer), 0);
            if (received < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) {
                continue;
            }
            if (received <= 0) {
                shutdown(target, SHUT_WR);
                descriptors[index].fd = -1;
                descriptors[index].events = 0;
                continue;
            }
            if (write_all(target, buffer, (size_t)received) != 0) {
                return;
            }
            if (source == client_fd) {
                fp_stats_add(stats_slot, (uint64_t)received, 0);
            } else {
                fp_stats_add(stats_slot, 0, (uint64_t)received);
            }
        }
        if (descriptors[0].fd < 0 && descriptors[1].fd < 0) {
            return;
        }
    }
}

static int drop_client_privileges(void) {
    if (geteuid() != 0) {
        return 0;
    }
    return setgroups(0, NULL) == 0 && setgid(65534) == 0 && setuid(65534) == 0 ? 0 : -1;
}

static void handle_client(int client_fd, const struct fp_config *config) {
    struct sockaddr_in destination;
    socklen_t destination_length = sizeof(destination);
    int upstream_fd;
    int stats_slot = -1;

    if (set_socket_timeouts(client_fd, FP_IO_TIMEOUT_MS) != 0 ||
        getsockopt(client_fd, SOL_IP, SO_ORIGINAL_DST, &destination, &destination_length) != 0) {
        close(client_fd);
        return;
    }
    stats_slot = fp_stats_claim(&destination);
    if (drop_client_privileges() != 0) {
        fp_stats_release(stats_slot);
        close(client_fd);
        return;
    }
    upstream_fd = connect_socks(config, &destination, FP_CONNECT_TIMEOUT_MS, FP_IO_TIMEOUT_MS);
    if (upstream_fd >= 0) {
        relay(client_fd, upstream_fd, stats_slot);
        close(upstream_fd);
    }
    fp_stats_release(stats_slot);
    close(client_fd);
}

static void signal_ready(int ready_fd, char value) {
    if (ready_fd >= 0) {
        if (write(ready_fd, &value, 1) < 0) {
            /* Parent will treat a missing readiness signal as startup failure. */
        }
        (void)close(ready_fd);
    }
}

static pid_t start_wsl_dns(const struct fp_config *config, int listener, int ready_fd,
                           const sigset_t *child_signal_mask) {
    sigset_t previous_mask;
    pid_t child;

    if (sigprocmask(SIG_BLOCK, child_signal_mask, &previous_mask) != 0) {
        return -1;
    }
    child = fp_wsl_dns_start(config, listener, ready_fd);
    if (child > 0) {
        dns_child = child;
    }
    (void)sigprocmask(SIG_SETMASK, &previous_mask, NULL);
    return child;
}

static int stop_wsl_dns(const sigset_t *child_signal_mask) {
    sigset_t previous_mask;
    int result = fp_wsl_dns_restore();

    if (sigprocmask(SIG_BLOCK, child_signal_mask, &previous_mask) == 0) {
        if (dns_child > 0) {
            (void)kill((pid_t)dns_child, SIGTERM);
            while (waitpid((pid_t)dns_child, NULL, 0) < 0 && errno == EINTR) {
            }
            dns_child = 0;
        }
        (void)sigprocmask(SIG_SETMASK, &previous_mask, NULL);
    }
    return result;
}

int fp_proxy_run(const struct fp_config *config, int ready_fd) {
    int listener;
    int option = 1;
    struct sockaddr_in listen_address = {
        .sin_family = AF_INET,
        .sin_addr.s_addr = htonl(INADDR_LOOPBACK),
        .sin_port = htons(FP_LISTEN_PORT),
    };

    struct sigaction child_action = {.sa_handler = reap_clients};
    sigset_t child_signal_mask;
    bool wsl = fp_is_wsl2();
    bool dns_failure_reported = false;
    time_t next_dns_check = 0;
    int result = 0;

    keep_running = 1;
    active_clients = 0;
    dns_child = 0;
    signal(SIGTERM, stop_proxy);
    signal(SIGINT, stop_proxy);
    sigemptyset(&child_signal_mask);
    sigaddset(&child_signal_mask, SIGCHLD);
    listener = socket(AF_INET, SOCK_STREAM, 0);
    if (listener < 0 || setsockopt(listener, SOL_SOCKET, SO_REUSEADDR, &option, sizeof(option)) != 0 ||
        bind(listener, (struct sockaddr *)&listen_address, sizeof(listen_address)) != 0 ||
        listen(listener, 128) != 0) {
        if (listener >= 0) {
            close(listener);
        }
        signal_ready(ready_fd, 'E');
        return -1;
    }
    if (fp_stats_create() != 0 || fp_write_pid(config) != 0 || fp_firewall_enable(config) != 0) {
        close(listener);
        fp_remove_pid();
        fp_stats_close();
        (void)fp_firewall_disable();
        signal_ready(ready_fd, 'E');
        return -1;
    }
    sigemptyset(&child_action.sa_mask);
    child_action.sa_flags = SA_RESTART | SA_NOCLDSTOP;
    (void)sigaction(SIGCHLD, &child_action, NULL);
    do {
        struct pollfd listener_poll = {.fd = listener, .events = POLLIN};
        int poll_result;
        int client_fd;
        pid_t child;
        sigset_t previous_signal_mask;

        if (keep_running && wsl && time(NULL) >= next_dns_check) {
            /* WSL can regenerate its resolver link after systemd starts the proxy. */
            if (dns_child > 0 && fp_wsl_dns_has_generated_link()) {
                (void)stop_wsl_dns(&child_signal_mask);
            }
            if (dns_child == 0) {
                pid_t child_pid = start_wsl_dns(config, listener, ready_fd, &child_signal_mask);

                if (child_pid < 0 && !dns_failure_reported) {
                    fputs("Could not activate WSL DNS; keeping the system resolver. Will retry.\n",
                          stderr);
                }
                dns_failure_reported = child_pid < 0;
            }
            next_dns_check = time(NULL) + 5;
        }
        signal_ready(ready_fd, 'R');
        ready_fd = -1;
        if (!keep_running) {
            break;
        }
        poll_result = poll(&listener_poll, 1, 500);
        if (poll_result == 0) {
            continue;
        }
        if (poll_result < 0) {
            if (errno == EINTR) {
                continue;
            }
            result = -1;
            break;
        }
        client_fd = accept(listener, NULL, NULL);
        if (client_fd < 0) {
            if (errno == EINTR) {
                continue;
            }
            result = -1;
            break;
        }
        if (active_clients >= FP_MAX_CLIENTS) {
            close(client_fd);
            continue;
        }
        if (sigprocmask(SIG_BLOCK, &child_signal_mask, &previous_signal_mask) != 0) {
            close(client_fd);
            continue;
        }
        child = fork();
        if (child == 0) {
            pid_t parent_pid = getppid();
            close(listener);
            (void)signal(SIGTERM, SIG_DFL);
            (void)signal(SIGINT, SIG_DFL);
            (void)sigprocmask(SIG_SETMASK, &previous_signal_mask, NULL);
            if (prctl(PR_SET_PDEATHSIG, SIGTERM) != 0 || getppid() != parent_pid) {
                close(client_fd);
                _exit(1);
            }
            /* Claim stats while still root-capable for mapping; then drop privileges. */
            handle_client(client_fd, config);
            _exit(0);
        }
        if (child > 0) {
            ++active_clients;
        }
        (void)sigprocmask(SIG_SETMASK, &previous_signal_mask, NULL);
        close(client_fd);
    } while (keep_running);
    if (wsl && stop_wsl_dns(&child_signal_mask) != 0) {
        fputs("Could not restore the original WSL DNS resolver.\n", stderr);
        result = -1;
    }
    close(listener);
    fp_remove_pid();
    fp_stats_close();
    return result;
}
