/*
 *
 * DATUM Gateway
 * Decentralized Alternative Templates for Universal Mining
 *
 * This file is part of CONVOY's Bitcoin mining decentralization
 * project, DATUM.
 *
 * https://convoy.xyz
 *
 * ---
 *
 * Copyright (c) 2026 Kilombino and individual contributors
 *
 * Permission is hereby granted, free of charge, to any person obtaining
 * a copy of this software and associated documentation files (the
 * "Software"), to deal in the Software without restriction, including
 * without limitation the rights to use, copy, modify, merge, publish,
 * distribute, sublicense, and/or sell copies of the Software, and to
 * permit persons to whom the Software is furnished to do so, subject to
 * the following conditions:
 *
 * The above copyright notice and this permission notice shall be
 * included in all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS
 * OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
 * MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT.
 * IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY
 * CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT,
 * TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE
 * SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
 *
 */

#include <arpa/inet.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>

#include <jansson.h>

#include "datum_conf.h"
#include "datum_jsonrpc.h"
#include "datum_sockets.h"
#include "datum_utils.h"

static void datum_sockets_test_addr(const char * const s, uint8_t out[16]) {
	struct in_addr a4;
	if (inet_pton(AF_INET, s, &a4) == 1) {
		memset(out, 0, 10);
		out[10] = out[11] = 0xff;
		memcpy(&out[12], &a4, 4);
	} else {
		const int rv = inet_pton(AF_INET6, s, out);
		datum_test(rv == 1);
	}
}

static bool datum_sockets_test_cidr_matches(const char * const cidr_s, const char * const addr_s) {
	struct datum_ip_cidr cidr;
	uint8_t addr[16];
	if (!datum_test(datum_ip_cidr_parse(cidr_s, &cidr))) return false;
	datum_sockets_test_addr(addr_s, addr);
	return datum_ip_cidr_match(&cidr, addr);
}

static void datum_sockets_tests_cidr_parse(void) {
	struct datum_ip_cidr cidr;
	
	datum_test(datum_ip_cidr_parse("10.0.0.1", &cidr) && cidr.prefix_len == 128);
	datum_test(datum_ip_cidr_parse("10.0.0.0/8", &cidr) && cidr.prefix_len == 104);
	datum_test(cidr.addr[10] == 0xff && cidr.addr[11] == 0xff && cidr.addr[12] == 10);
	datum_test(datum_ip_cidr_parse("0.0.0.0/0", &cidr) && cidr.prefix_len == 96);
	datum_test(datum_ip_cidr_parse("2001:db8::/32", &cidr) && cidr.prefix_len == 32);
	datum_test(datum_ip_cidr_parse("2001:db8::1", &cidr) && cidr.prefix_len == 128);
	datum_test(datum_ip_cidr_parse("::/0", &cidr) && cidr.prefix_len == 0);
	datum_test(datum_ip_cidr_parse("::ffff:1.2.3.0/120", &cidr) && cidr.prefix_len == 120);
	
	datum_test(!datum_ip_cidr_parse("", &cidr));
	datum_test(!datum_ip_cidr_parse("/8", &cidr));
	datum_test(!datum_ip_cidr_parse("10.0.0.0/", &cidr));
	datum_test(!datum_ip_cidr_parse("10.0.0.0/33", &cidr));
	datum_test(!datum_ip_cidr_parse("10.0.0.0/-1", &cidr));
	datum_test(!datum_ip_cidr_parse("10.0.0.0/8x", &cidr));
	datum_test(!datum_ip_cidr_parse("10.0.0.0/ 8", &cidr));
	datum_test(!datum_ip_cidr_parse("10.0.0.0/8/8", &cidr));
	datum_test(!datum_ip_cidr_parse("10.0.0.256", &cidr));
	datum_test(!datum_ip_cidr_parse(" 10.0.0.1", &cidr));
	datum_test(!datum_ip_cidr_parse("2001:db8::/129", &cidr));
	datum_test(!datum_ip_cidr_parse("2001:db8::/99999999999999999999999999", &cidr));
	datum_test(!datum_ip_cidr_parse("pool.example.com", &cidr));
}

static void datum_sockets_tests_cidr_match(void) {
	datum_test(datum_sockets_test_cidr_matches("10.0.0.0/8", "10.255.1.2"));
	datum_test(!datum_sockets_test_cidr_matches("10.0.0.0/8", "11.0.0.0"));
	datum_test(datum_sockets_test_cidr_matches("192.168.1.0/25", "192.168.1.127"));
	datum_test(!datum_sockets_test_cidr_matches("192.168.1.0/25", "192.168.1.128"));
	datum_test(datum_sockets_test_cidr_matches("203.0.113.7", "203.0.113.7"));
	datum_test(!datum_sockets_test_cidr_matches("203.0.113.7", "203.0.113.8"));
	datum_test(datum_sockets_test_cidr_matches("0.0.0.0/0", "198.51.100.1"));
	datum_test(!datum_sockets_test_cidr_matches("0.0.0.0/0", "2001:db8::1"));
	datum_test(datum_sockets_test_cidr_matches("2001:db8::/32", "2001:db8:ffff::1"));
	datum_test(!datum_sockets_test_cidr_matches("2001:db8::/32", "2001:db9::1"));
	datum_test(datum_sockets_test_cidr_matches("2001:db8:0:1::/63", "2001:db8:0:0::5"));
	datum_test(!datum_sockets_test_cidr_matches("2001:db8:0:1::/63", "2001:db8:0:2::5"));
	datum_test(datum_sockets_test_cidr_matches("::/0", "2001:db8::1"));
	datum_test(datum_sockets_test_cidr_matches("::/0", "10.0.0.1"));
	// IPv4-mapped IPv6 (dual-stack socket) is the same as plain IPv4
	datum_test(datum_sockets_test_cidr_matches("10.0.0.0/8", "::ffff:10.1.2.3"));
}

static void datum_sockets_tests_ip_key(void) {
	uint8_t addr[16], key_a[16], key_b[16];
	
	struct sockaddr_in sin = { .sin_family = AF_INET };
	inet_pton(AF_INET, "198.51.100.9", &sin.sin_addr);
	datum_test(datum_ip_from_sockaddr((struct sockaddr *)&sin, addr));
	datum_sockets_test_addr("198.51.100.9", key_a);
	datum_test(!memcmp(addr, key_a, 16));
	
	struct sockaddr_in6 sin6 = { .sin6_family = AF_INET6 };
	inet_pton(AF_INET6, "::ffff:198.51.100.9", &sin6.sin6_addr);
	datum_test(datum_ip_from_sockaddr((struct sockaddr *)&sin6, addr));
	datum_test(!memcmp(addr, key_a, 16));
	
	struct sockaddr sa_unix = { .sa_family = AF_UNIX };
	datum_test(!datum_ip_from_sockaddr(&sa_unix, addr));
	
	// IPv4: one key per address
	datum_sockets_test_addr("198.51.100.9", addr);
	datum_ip_limit_key(addr, key_a);
	datum_sockets_test_addr("198.51.100.10", addr);
	datum_ip_limit_key(addr, key_b);
	datum_test(memcmp(key_a, key_b, 16));
	
	// IPv6: one key per /64
	datum_sockets_test_addr("2001:db8:1:2:aaaa::1", addr);
	datum_ip_limit_key(addr, key_a);
	datum_sockets_test_addr("2001:db8:1:2:bbbb:cccc:dddd:2", addr);
	datum_ip_limit_key(addr, key_b);
	datum_test(!memcmp(key_a, key_b, 16));
	datum_sockets_test_addr("2001:db8:1:3::1", addr);
	datum_ip_limit_key(addr, key_b);
	datum_test(memcmp(key_a, key_b, 16));
}

static int datum_sockets_test_acquire(struct datum_ip_limiter * const lim, const char * const addr_s, uint8_t key[16], unsigned int * const count) {
	uint8_t addr[16];
	datum_sockets_test_addr(addr_s, addr);
	return datum_ip_limiter_acquire(lim, addr, key, count);
}

static void datum_sockets_tests_limiter(void) {
	struct datum_ip_limiter lim;
	uint8_t key[16], key2[16];
	unsigned int count;
	
	// Disabled
	datum_test(datum_ip_limiter_init(&lim, 0, 16, NULL, 0));
	for (int i = 0; i < 100; ++i) {
		datum_test(datum_sockets_test_acquire(&lim, "198.51.100.1", key, &count) == 0);
	}
	datum_ip_limiter_release(&lim, key); // harmless no-op
	
	struct datum_ip_cidr exempt[2];
	datum_test(datum_ip_cidr_parse("10.0.0.0/8", &exempt[0]));
	datum_test(datum_ip_cidr_parse("2001:db8:ffff::/48", &exempt[1]));
	datum_test(datum_ip_limiter_init(&lim, 3, 64, exempt, 2));
	
	// Increments up to the limit, then rejects
	for (unsigned int i = 1; i <= 3; ++i) {
		datum_test(datum_sockets_test_acquire(&lim, "198.51.100.1", key, &count) == 1 && count == i);
	}
	datum_test(datum_sockets_test_acquire(&lim, "198.51.100.1", key2, &count) == -1 && count == 3);
	datum_test(!memcmp(key, key2, 16));
	
	// Other addresses are counted separately
	datum_test(datum_sockets_test_acquire(&lim, "198.51.100.2", key2, &count) == 1 && count == 1);
	
	// Decrements make room again
	datum_ip_limiter_release(&lim, key);
	datum_test(datum_sockets_test_acquire(&lim, "198.51.100.1", key, &count) == 1 && count == 3);
	datum_test(datum_sockets_test_acquire(&lim, "198.51.100.1", key, &count) == -1);
	for (int i = 0; i < 3; ++i) datum_ip_limiter_release(&lim, key);
	datum_test(datum_sockets_test_acquire(&lim, "198.51.100.1", key, &count) == 1 && count == 1);
	datum_ip_limiter_release(&lim, key);
	datum_ip_limiter_release(&lim, key2);
	
	// Exempt ranges are never counted or limited
	for (int i = 0; i < 100; ++i) {
		datum_test(datum_sockets_test_acquire(&lim, "10.20.30.40", key, &count) == 0);
		datum_test(datum_sockets_test_acquire(&lim, "::ffff:10.20.30.41", key, &count) == 0);
		datum_test(datum_sockets_test_acquire(&lim, "2001:db8:ffff:1::1", key, &count) == 0);
	}
	datum_test(datum_sockets_test_acquire(&lim, "11.0.0.1", key, &count) == 1);
	datum_ip_limiter_release(&lim, key);
	
	// IPv6 addresses in one /64 share a count
	datum_test(datum_sockets_test_acquire(&lim, "2001:db8:1:2::1", key, &count) == 1);
	datum_test(datum_sockets_test_acquire(&lim, "2001:db8:1:2::2", key, &count) == 1);
	datum_test(datum_sockets_test_acquire(&lim, "2001:db8:1:2:ffff::3", key, &count) == 1 && count == 3);
	datum_test(datum_sockets_test_acquire(&lim, "2001:db8:1:2::4", key2, &count) == -1);
	datum_test(datum_sockets_test_acquire(&lim, "2001:db8:1:3::1", key2, &count) == 1 && count == 1);
	for (int i = 0; i < 3; ++i) datum_ip_limiter_release(&lim, key);
	datum_ip_limiter_release(&lim, key2);
	
	for (size_t i = 0; i <= lim.slots_mask; ++i) {
		datum_test(lim.slots[i].count == 0);
	}
	free(lim.slots);
	free(lim.exempt);
	pthread_mutex_destroy(&lim.lock);
}

static void datum_sockets_tests_limiter_table(void) {
	// Fill the table to its sizing limit, then free in a scattered order;
	// every remaining key must stay findable across the probe-run shifts
	enum { N = 200 };
	struct datum_ip_limiter lim;
	uint8_t keys[N][16];
	unsigned int count;
	bool held[N] = { false };
	
	datum_test(datum_ip_limiter_init(&lim, 2, N, NULL, 0));
	for (int i = 0; i < N; ++i) {
		uint8_t addr[16];
		char s[INET_ADDRSTRLEN];
		snprintf(s, sizeof(s), "198.%d.%d.%d", 18 + (i % 2), (i * 7) % 256, i % 256);
		datum_sockets_test_addr(s, addr);
		datum_test(datum_ip_limiter_acquire(&lim, addr, keys[i], &count) == 1 && count == 1);
		held[i] = true;
	}
	for (int step = 0; step < N; ++step) {
		const int victim = (step * 37) % N;
		datum_ip_limiter_release(&lim, keys[victim]);
		held[victim] = false;
		if (step % 20) continue;
		for (int i = 0; i < N; ++i) {
			uint8_t addr[16], key[16];
			memcpy(addr, keys[i], 16);
			const int rv = datum_ip_limiter_acquire(&lim, addr, key, &count);
			if (!datum_test(rv == 1 && count == (held[i] ? 2u : 1u))) break;
			datum_ip_limiter_release(&lim, key);
		}
	}
	for (size_t i = 0; i <= lim.slots_mask; ++i) {
		datum_test(lim.slots[i].count == 0);
	}
	free(lim.slots);
	pthread_mutex_destroy(&lim.lock);
}

struct datum_sockets_test_thread_arg {
	struct datum_ip_limiter *lim;
	int thread_n;
	atomic_int *over_limit;
};

static void *datum_sockets_test_limiter_thread(void * const arg_p) {
	struct datum_sockets_test_thread_arg * const arg = arg_p;
	for (int i = 0; i < 20000; ++i) {
		uint8_t addr[16], key[16];
		unsigned int count = 0;
		char s[INET_ADDRSTRLEN];
		snprintf(s, sizeof(s), "198.51.100.%d", (i + arg->thread_n) % 4);
		datum_sockets_test_addr(s, addr);
		const int rv = datum_ip_limiter_acquire(arg->lim, addr, key, &count);
		if (count > (unsigned int)arg->lim->limit) atomic_fetch_add(arg->over_limit, 1);
		if (rv == 1) datum_ip_limiter_release(arg->lim, key);
	}
	return NULL;
}

static void datum_sockets_tests_limiter_threads(void) {
	// Acquire on one thread, release on others, as the listener and pool threads do
	enum { THREADS = 8 };
	struct datum_ip_limiter lim;
	pthread_t threads[THREADS];
	struct datum_sockets_test_thread_arg args[THREADS];
	atomic_int over_limit = 0;
	
	datum_test(datum_ip_limiter_init(&lim, 3, 64, NULL, 0));
	for (int i = 0; i < THREADS; ++i) {
		args[i] = (struct datum_sockets_test_thread_arg){ .lim = &lim, .thread_n = i, .over_limit = &over_limit };
		datum_test(pthread_create(&threads[i], NULL, datum_sockets_test_limiter_thread, &args[i]) == 0);
	}
	for (int i = 0; i < THREADS; ++i) {
		pthread_join(threads[i], NULL);
	}
	datum_test(atomic_load(&over_limit) == 0);
	for (size_t i = 0; i <= lim.slots_mask; ++i) {
		datum_test(lim.slots[i].count == 0);
	}
	free(lim.slots);
	pthread_mutex_destroy(&lim.lock);
}

static void datum_sockets_tests_conf(void) {
	const T_DATUM_CONFIG_ITEM *opt;
	
	opt = datum_config_get_option_info2("stratum", "listen_backlog");
	datum_test(opt && opt->default_int == 1024);
	opt = datum_config_get_option_info2("stratum", "max_clients_per_ip");
	datum_test(opt && opt->default_int == 0);
	opt = datum_config_get_option_info2("stratum", "max_clients_per_ip_exempt");
	if (!datum_test(opt && opt->var_type == DATUM_CONF_STRING_ARRAY)) return;
	
	static global_config_t cfg;
	T_DATUM_CONFIG_ITEM opt_local = *opt;
	opt_local.ptr = cfg.stratum_v1_max_clients_per_ip_exempt[0];
	
	json_error_t err;
	json_t *j = JSON_LOADS("[\"10.0.0.0/8\", \"2001:db8::/32\", \"203.0.113.7\"]", &err);
	datum_test(datum_config_parse_value(&opt_local, j) == 1);
	json_decref(j);
	datum_test(!strcmp(cfg.stratum_v1_max_clients_per_ip_exempt[0], "10.0.0.0/8"));
	datum_test(!strcmp(cfg.stratum_v1_max_clients_per_ip_exempt[2], "203.0.113.7"));
	datum_test(cfg.stratum_v1_max_clients_per_ip_exempt[3][0] == '\0');
	
	j = JSON_LOADS("[\"\"]", &err);
	datum_test(datum_config_parse_value(&opt_local, j) == -4);
	json_decref(j);
	j = JSON_LOADS("[1]", &err);
	datum_test(datum_config_parse_value(&opt_local, j) == -1);
	json_decref(j);
	j = json_array();
	for (int i = 0; i < DATUM_CONFIG_MAX_ARRAY_ENTRIES; ++i) json_array_append_new(j, json_string("10.0.0.1"));
	datum_test(datum_config_parse_value(&opt_local, j) == -3);
	json_decref(j);
	
	// Bounds
	memset(&cfg, 0, sizeof(cfg));
	cfg.stratum_v1_listen_backlog = 1024;
	datum_test(datum_config_check_stratum_conn_limits(&cfg));
	cfg.stratum_v1_listen_backlog = 1;
	datum_test(datum_config_check_stratum_conn_limits(&cfg));
	cfg.stratum_v1_listen_backlog = 65535;
	datum_test(datum_config_check_stratum_conn_limits(&cfg));
	cfg.stratum_v1_listen_backlog = 0;
	datum_test(!datum_config_check_stratum_conn_limits(&cfg));
	cfg.stratum_v1_listen_backlog = 65536;
	datum_test(!datum_config_check_stratum_conn_limits(&cfg));
	cfg.stratum_v1_listen_backlog = 1024;
	cfg.stratum_v1_max_clients_per_ip = 8;
	datum_test(datum_config_check_stratum_conn_limits(&cfg));
	cfg.stratum_v1_max_clients_per_ip = -1;
	datum_test(!datum_config_check_stratum_conn_limits(&cfg));
	cfg.stratum_v1_max_clients_per_ip = 8;
	strcpy(cfg.stratum_v1_max_clients_per_ip_exempt[0], "192.168.0.0/16");
	strcpy(cfg.stratum_v1_max_clients_per_ip_exempt[1], "2001:db8::/32");
	datum_test(datum_config_check_stratum_conn_limits(&cfg));
	strcpy(cfg.stratum_v1_max_clients_per_ip_exempt[1], "192.168.0.0/33");
	datum_test(!datum_config_check_stratum_conn_limits(&cfg));
	strcpy(cfg.stratum_v1_max_clients_per_ip_exempt[1], "miner.local");
	datum_test(!datum_config_check_stratum_conn_limits(&cfg));
}

void datum_sockets_tests(void) {
	datum_sockets_tests_cidr_parse();
	datum_sockets_tests_cidr_match();
	datum_sockets_tests_ip_key();
	datum_sockets_tests_limiter();
	datum_sockets_tests_limiter_table();
	datum_sockets_tests_limiter_threads();
	datum_sockets_tests_conf();
}
