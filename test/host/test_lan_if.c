/* Host tests for ml_lan_if.h: which interfaces are offered as local
 * endpoints, and which of their addresses are picked. */
#include <stdio.h>
#include "ml_lan_if.h"

static int failures = 0;
#define CHECK(c) do { if (!(c)) { fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); failures++; } } while (0)

int main(void) {
    /* ESP-IDF's default keys for the WiFi station and Ethernet, and a
     * numbered Ethernet port as in its bridge example. */
    CHECK(ml_lan_ifkey("WIFI_STA_DEF"));
    CHECK(ml_lan_ifkey("ETH_DEF"));
    CHECK(ml_lan_ifkey("ETH_1"));

    /* A USB network to the host the device is plugged into: a peer on that
     * host reaches the device over the cable. */
    CHECK(ml_lan_ifkey("USB_NCM"));
    CHECK(ml_lan_ifkey("USB_ECM"));

    /* The softAP, the cellular link, a missing key and look-alikes are not. */
    CHECK(!ml_lan_ifkey("WIFI_AP_DEF"));
    CHECK(!ml_lan_ifkey("PPP_DEF"));
    CHECK(!ml_lan_ifkey(NULL));
    CHECK(!ml_lan_ifkey(""));
    CHECK(!ml_lan_ifkey("US"));
    CHECK(!ml_lan_ifkey("usb_ncm"));
    CHECK(!ml_lan_ifkey("WIFI"));

    /* A board on WiFi, Ethernet and a USB host at once offers all three
     * addresses: the cap covers one of each kind the filter accepts. */
    static const char *const one_of_each[] = { "WIFI_STA_DEF", "ETH_DEF", "USB_NCM" };
    int kinds = 0;
    for (size_t i = 0; i < sizeof(one_of_each) / sizeof(one_of_each[0]); i++) {
        if (ml_lan_ifkey(one_of_each[i])) kinds++;
    }
    CHECK(kinds == 3);
    CHECK(ML_LAN_IPV4_MAX >= kinds);

    CHECK(ml_lan_kind("WIFI_STA_DEF") == ML_LAN_KIND_WIFI);
    CHECK(ml_lan_kind("ETH_1") == ML_LAN_KIND_ETH);
    CHECK(ml_lan_kind("USB_NCM") == ML_LAN_KIND_USB);
    CHECK(ml_lan_kind("WIFI_AP_DEF") == -1);

    uint32_t out[ML_LAN_IPV4_MAX];
    const uint32_t wifi = 0xC0000201, eth1 = 0xC0000202, eth2 = 0xC6336401, usb = 0xC6336402;

    /* WiFi is the default, and two Ethernet ports come before USB: USB still
     * gets a slot, ahead of the second Ethernet address. */
    {
        const ml_lan_addr_t c[] = { { ML_LAN_BIT(ML_LAN_KIND_WIFI), wifi }, { ML_LAN_BIT(ML_LAN_KIND_ETH), eth1 },
                                    { ML_LAN_BIT(ML_LAN_KIND_ETH), eth2 }, { ML_LAN_BIT(ML_LAN_KIND_USB), usb } };
        int n = ml_lan_pick(c, 4, 0, out, ML_LAN_IPV4_MAX);
        CHECK(n == 3);
        CHECK(out[0] == wifi && out[1] == eth1 && out[2] == usb);
    }

    /* The default interface goes first wherever it was found. */
    {
        const ml_lan_addr_t c[] = { { ML_LAN_BIT(ML_LAN_KIND_ETH), eth1 }, { ML_LAN_BIT(ML_LAN_KIND_USB), usb },
                                    { ML_LAN_BIT(ML_LAN_KIND_WIFI), wifi } };
        int n = ml_lan_pick(c, 3, 2, out, ML_LAN_IPV4_MAX);
        CHECK(n == 3);
        CHECK(out[0] == wifi && out[1] == eth1 && out[2] == usb);
    }

    /* Without a default, in order; a spare slot takes a second address of a
     * kind already offered. */
    {
        const ml_lan_addr_t c[] = { { ML_LAN_BIT(ML_LAN_KIND_ETH), eth1 }, { ML_LAN_BIT(ML_LAN_KIND_ETH), eth2 } };
        int n = ml_lan_pick(c, 2, -1, out, ML_LAN_IPV4_MAX);
        CHECK(n == 2);
        CHECK(out[0] == eth1 && out[1] == eth2);
    }

    /* An address shared by two interfaces is offered once; a zero address
     * and an unknown kind never. */
    {
        const ml_lan_addr_t c[] = { { ML_LAN_BIT(ML_LAN_KIND_ETH), eth1 }, { ML_LAN_BIT(ML_LAN_KIND_USB), eth1 },
                                    { ML_LAN_BIT(ML_LAN_KIND_WIFI), 0 }, { 0, wifi },
                                    { ML_LAN_BIT(ML_LAN_KINDS), eth2 } };
        int n = ml_lan_pick(c, 5, -1, out, ML_LAN_IPV4_MAX);
        CHECK(n == 1);
        CHECK(out[0] == eth1);
    }

    /* The cap holds, and the default fills a single slot. */
    {
        const ml_lan_addr_t c[] = { { ML_LAN_BIT(ML_LAN_KIND_ETH), eth1 }, { ML_LAN_BIT(ML_LAN_KIND_WIFI), wifi } };
        CHECK(ml_lan_pick(c, 2, 1, out, 1) == 1 && out[0] == wifi);
        CHECK(ml_lan_pick(c, 2, 1, out, 0) == 0);
        CHECK(ml_lan_pick(c, 0, -1, out, ML_LAN_IPV4_MAX) == 0);
    }

    /* Collected as ml_lan_ipv4s() does: many Ethernet ports found before the
     * default WiFi and a USB link still leave room for both. */
    {
        ml_lan_set_t s;
        ml_lan_set_init(&s);
        for (uint32_t i = 1; i <= 12; i++) ml_lan_set_add(&s, ML_LAN_KIND_ETH, 0xC0000200 + i, false);
        ml_lan_set_add(&s, ML_LAN_KIND_WIFI, wifi + 0x100, true);
        ml_lan_set_add(&s, ML_LAN_KIND_USB, usb, false);
        CHECK(s.n <= ML_LAN_CAND_MAX);
        int n = ml_lan_pick(s.cand, s.n, s.first, out, ML_LAN_IPV4_MAX);
        CHECK(n == 3);
        CHECK(out[0] == wifi + 0x100 && out[1] == 0xC0000201 && out[2] == usb);
    }

    /* An address shared by several interfaces is kept once, so repeats do
     * not crowd out a distinct address found after them; a repeat of an
     * address already kept can still mark it as the default. */
    {
        ml_lan_set_t s;
        ml_lan_set_init(&s);
        ml_lan_set_add(&s, ML_LAN_KIND_WIFI, wifi, true);
        for (int i = 0; i < 4; i++) ml_lan_set_add(&s, ML_LAN_KIND_ETH, eth1, false);
        ml_lan_set_add(&s, ML_LAN_KIND_ETH, eth2, false);
        int n = ml_lan_pick(s.cand, s.n, s.first, out, ML_LAN_IPV4_MAX);
        CHECK(n == 3);
        CHECK(out[0] == wifi && out[1] == eth1 && out[2] == eth2);

        ml_lan_set_init(&s);
        ml_lan_set_add(&s, ML_LAN_KIND_ETH, eth1, false);
        ml_lan_set_add(&s, ML_LAN_KIND_USB, usb, false);
        ml_lan_set_add(&s, ML_LAN_KIND_ETH, usb, true);
        CHECK(s.n == 2 && s.first == 1);
    }

    /* An address on a USB and the default Ethernet interface covers both
     * kinds, so the spare slot goes to the next address in order (a second
     * USB link) rather than to a second Ethernet port taken for a kind not
     * yet offered. */
    {
        const uint32_t usb2 = 0xCB007101;
        ml_lan_set_t s;
        ml_lan_set_init(&s);
        ml_lan_set_add(&s, ML_LAN_KIND_USB, usb, false);
        ml_lan_set_add(&s, ML_LAN_KIND_ETH, usb, true);
        ml_lan_set_add(&s, ML_LAN_KIND_WIFI, wifi, false);
        ml_lan_set_add(&s, ML_LAN_KIND_USB, usb2, false);
        ml_lan_set_add(&s, ML_LAN_KIND_ETH, eth2, false);
        CHECK(s.cand[0].kinds == (ML_LAN_BIT(ML_LAN_KIND_USB) | ML_LAN_BIT(ML_LAN_KIND_ETH)));
        int n = ml_lan_pick(s.cand, s.n, s.first, out, ML_LAN_IPV4_MAX);
        CHECK(n == 3);
        CHECK(out[0] == usb && out[1] == wifi && out[2] == usb2);
    }

    /* Every kind is offered when the slots allow it, even if an address
     * found first covers a kind already offered and one found later covers
     * two. */
    {
        const ml_lan_addr_t c[] = {
            { ML_LAN_BIT(ML_LAN_KIND_ETH), eth1 },
            { ML_LAN_BIT(ML_LAN_KIND_ETH), eth2 },
            { ML_LAN_BIT(ML_LAN_KIND_WIFI) | ML_LAN_BIT(ML_LAN_KIND_USB), wifi },
        };
        int n = ml_lan_pick(c, 3, 0, out, ML_LAN_IPV4_MAX);
        CHECK(n == 3);
        CHECK(out[0] == eth1 && out[1] == wifi && out[2] == eth2);
        CHECK(ml_lan_pick(c, 3, 0, out, 2) == 2 && out[1] == wifi);
    }

    /* An address that adds a kind is taken for it even when its other kind
     * is already offered. */
    {
        const ml_lan_addr_t c[] = {
            { ML_LAN_BIT(ML_LAN_KIND_WIFI), wifi },
            { ML_LAN_BIT(ML_LAN_KIND_ETH), eth1 },
            { ML_LAN_BIT(ML_LAN_KIND_ETH), eth2 },
            { ML_LAN_BIT(ML_LAN_KIND_WIFI) | ML_LAN_BIT(ML_LAN_KIND_USB), usb },
        };
        int n = ml_lan_pick(c, 4, 0, out, ML_LAN_IPV4_MAX);
        CHECK(n == 3);
        CHECK(out[0] == wifi && out[1] == eth1 && out[2] == usb);
    }

    /* A default address on two kinds offers both: a second address of
     * either waits for a spare slot, after the kind not yet offered. */
    {
        const ml_lan_addr_t c[] = {
            { ML_LAN_BIT(ML_LAN_KIND_ETH) | ML_LAN_BIT(ML_LAN_KIND_USB), eth1 },
            { ML_LAN_BIT(ML_LAN_KIND_ETH), eth2 },
            { ML_LAN_BIT(ML_LAN_KIND_USB), usb },
            { ML_LAN_BIT(ML_LAN_KIND_WIFI), wifi },
        };
        int n = ml_lan_pick(c, 4, 0, out, ML_LAN_IPV4_MAX);
        CHECK(n == 3);
        CHECK(out[0] == eth1 && out[1] == wifi && out[2] == eth2);
    }

    /* Only one default; zero addresses and unknown kinds are not kept. */
    {
        ml_lan_set_t s;
        ml_lan_set_init(&s);
        ml_lan_set_add(&s, ML_LAN_KIND_ETH, eth1, true);
        ml_lan_set_add(&s, ML_LAN_KIND_WIFI, wifi, true);
        ml_lan_set_add(&s, ML_LAN_KIND_USB, 0, false);
        ml_lan_set_add(&s, -1, eth2, false);
        CHECK(s.n == 2 && s.first == 0);
    }

    if (failures) {
        fprintf(stderr, "%d failure(s)\n", failures);
        return 1;
    }
    printf("lan_if: all passed\n");
    return 0;
}
