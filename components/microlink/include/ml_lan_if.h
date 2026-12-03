/*
 * ml_lan_if: which network interfaces MicroLink offers to peers as local
 * endpoints (EndpointLocal in the map request, and in DISCO CallMeMaybe), and
 * which of their addresses it picks.
 *
 * An interface counts by its esp_netif key: the WiFi station ("WIFI_STA..."),
 * Ethernet ("ETH...") and a USB network to a host ("USB...", such as CDC NCM
 * or ECM to the computer the device is plugged into). A peer on that host
 * can then reach the device straight over the cable instead of through DERP.
 * The softAP and the cellular PPP link (which also has the PPP flag) are not
 * offered.
 *
 * At most ML_LAN_IPV4_MAX addresses are offered, and every kind that is up
 * gets one: a board on WiFi, two Ethernet ports and a USB host offers the
 * USB address before a second Ethernet one.
 *
 * Header only, with no ESP-IDF dependencies, so it is unit tested on the
 * host (test/host/test_lan_if.c).
 */
#pragma once

#include <stdbool.h>
#include <stdint.h>
#include <string.h>

enum { ML_LAN_KIND_WIFI, ML_LAN_KIND_ETH, ML_LAN_KIND_USB, ML_LAN_KINDS };

#define ML_LAN_IPV4_MAX 3

_Static_assert(ML_LAN_IPV4_MAX >= ML_LAN_KINDS, "one local endpoint per interface kind");

/* The kind of the interface with this esp_netif key, or -1 if it is not
 * offered. */
static inline int ml_lan_kind(const char *key)
{
    if (!key) return -1;
    if (strncmp(key, "WIFI_STA", 8) == 0) return ML_LAN_KIND_WIFI;
    if (strncmp(key, "ETH", 3) == 0) return ML_LAN_KIND_ETH;
    if (strncmp(key, "USB", 3) == 0) return ML_LAN_KIND_USB;
    return -1;
}

static inline bool ml_lan_ifkey(const char *key)
{
    return ml_lan_kind(key) >= 0;
}

/* The bit of an interface kind in ml_lan_addr_t.kinds. */
#define ML_LAN_BIT(kind) (1u << (kind))
#define ML_LAN_ALL_KINDS (ML_LAN_BIT(ML_LAN_KINDS) - 1u)

/* An address on interfaces that are up: the kinds of every interface it is
 * on (ML_LAN_BIT of each) and the IPv4 address, host order. */
typedef struct {
    unsigned kinds;
    uint32_t ip;
} ml_lan_addr_t;

/* The addresses ml_lan_pick() may choose from, in the order they are found,
 * each kept once. It keeps only what a pick of up to ML_LAN_IPV4_MAX can
 * use: the default, the first of each kind and ML_LAN_IPV4_MAX others, so a
 * board with many interfaces never loses one of those to a full buffer. */
#define ML_LAN_CAND_MAX (1 + ML_LAN_KINDS + ML_LAN_IPV4_MAX)

typedef struct {
    ml_lan_addr_t cand[ML_LAN_CAND_MAX];
    int n;
    int first;      /* index of the default interface's address, or -1 */
    int others;
    unsigned kinds_seen;
} ml_lan_set_t;

static inline void ml_lan_set_init(ml_lan_set_t *s)
{
    memset(s, 0, sizeof(*s));
    s->first = -1;
}

/* Add an interface that is up; is_default for the default one. An address
 * already kept is not kept again: it gains this interface's kind, and can
 * become the default. */
static inline void ml_lan_set_add(ml_lan_set_t *s, int kind, uint32_t ip, bool is_default)
{
    if (kind < 0 || kind >= ML_LAN_KINDS || ip == 0) return;
    unsigned bit = ML_LAN_BIT(kind);
    if (s->first >= 0) is_default = false;
    for (int i = 0; i < s->n; i++) {
        if (s->cand[i].ip == ip) {
            s->cand[i].kinds |= bit;
            s->kinds_seen |= bit;
            if (is_default) s->first = i;
            return;
        }
    }
    if (s->n >= ML_LAN_CAND_MAX) return;
    if (!is_default && (s->kinds_seen & bit)) {
        if (s->others >= ML_LAN_IPV4_MAX) return;
        s->others++;
    }
    s->kinds_seen |= bit;
    if (is_default) s->first = s->n;
    s->cand[s->n].kinds = bit;
    s->cand[s->n].ip = ip;
    s->n++;
}

/* Pick at most max addresses from the n in cand, in the order they were
 * found: cand[first] (the default interface's, or -1 for none) first, then
 * each address on a kind not yet offered, then the rest in order. Every pick
 * of the second pass adds a kind, so with max >= ML_LAN_KINDS every kind in
 * cand is offered. An address is offered once; a zero address or one of no
 * known kind never. Returns how many were written to out. */
static inline int ml_lan_pick(const ml_lan_addr_t *cand, int n, int first,
                              uint32_t *out, int max)
{
    unsigned offered = 0;
    int k = 0;
    for (int pass = 0; pass < 3; pass++) {
        for (int i = 0; i < n && k < max; i++) {
            unsigned kinds = cand[i].kinds & ML_LAN_ALL_KINDS;
            uint32_t ip = cand[i].ip;
            if (kinds == 0 || ip == 0) continue;
            if (pass == 0 && i != first) continue;
            if (pass == 1 && (kinds & ~offered) == 0) continue;
            bool dup = false;
            for (int j = 0; j < k; j++) {
                if (out[j] == ip) dup = true;
            }
            if (dup) continue;
            out[k++] = ip;
            offered |= kinds;
        }
    }
    return k;
}
