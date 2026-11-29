/*
 * test_p256.c - host known-answer tests for the P-256 wrapper
 * (src/firmware/crypto/p256.c, implemented over Sweet B).
 *
 * Vector discipline: every value below was computed with python3
 * `cryptography` (OpenSSL backend) and/or transcribed from the RFC text,
 * before being baked in (see the header of p256.c for the threat-model
 * notes):
 *   - RFC 5903 8.1 (NIST P-256 ECDH KAT) - the known-answer test that
 *     RFC 6090 8.1 directs for ECDH validation;
 *   - three deterministic cross-check pairs (k = SHA-256 seed reduced
 *     into [1, n-1]);
 *   - one raw 32-byte scalar >= n (no caller-side reduction).
 * Group-law consistency on top: [n]G == O, [(n-k)G] is the inverse of
 * [k]G, [k1]([k2]G) == [(k1*k2)G], off-curve rejection.
 *
 * The DRBG (used by Sweet B for Z-blinding) is seeded with a fixed
 * entropy/nonce so the run is deterministic; the KATs do not depend on it.
 */

#include <stdio.h>
#include <string.h>

#include "p256.h"

static int s_failures = 0;

static void check(int ok, const char *what)
{
    printf("%s  %s\n", ok ? "PASS" : "FAIL", what);
    if (!ok) {
        s_failures++;
    }
}

static void from_hex(const char *hex, uint8_t *out, size_t len)
{
    for (size_t i = 0; i < len; i++) {
        unsigned v;
        (void)sscanf(hex + 2 * i, "%2x", &v);
        out[i] = (uint8_t)v;
    }
}

static int hex_eq(const uint8_t *buf, size_t len, const char *hex)
{
    uint8_t ref[64];
    if (len > sizeof(ref)) {
        return 0;
    }
    from_hex(hex, ref, len);
    return 0 == memcmp(buf, ref, len);
}

static int pt_eq(const p256_point_t *a, const p256_point_t *b)
{
    return 0 == memcmp(a, b, sizeof(*a));
}

/* 32-byte big-endian integer helpers for the mod-n group-law checks. */

static void be32_sub(const uint8_t *a, const uint8_t *b, uint8_t *out)
{
    int64_t borrow = 0;
    for (int i = 31; i >= 0; i--) {
        int64_t cur = (int64_t)a[i] - (int64_t)b[i] - borrow;
        out[i] = (uint8_t)cur;
        borrow = (cur < 0) ? 1 : 0;
    }
}

/* P-256 domain parameters (FIPS 186-5 / RFC 5903 3.1). */
static const char *k_gx = "6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296";
static const char *k_gy = "4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5";
static const char *k_p = "FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF";
static const char *k_n = "FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551";

/* RFC 5903 8.1 (transcribed from the RFC text; reproduced with python
 * cryptography before baking in). */
static const char *k_rfc_i = "C88F01F510D9AC3F70A292DAA2316DE544E9AAB8AFE84049C62A9C57862D1433";
static const char *k_rfc_r = "C6EF9C5D78AE012A011164ACB397CE2088685D8F06BF9BE0B283AB46476BEE53";
static const char *k_rfc_gix = "DAD0B65394221CF9B051E1FECA5787D098DFE637FC90B9EF945D0C3772581180";
static const char *k_rfc_giy = "5271A0461CDB8252D61F1C456FA3E59AB1F45B33ACCF5F58389E0577B8990BB3";
static const char *k_rfc_grx = "D12DFB5289C8D4F81208B70270398C342296970A0BCCB74C736FC7554494BF63";
static const char *k_rfc_gry = "56FBF3CA366CC23E8157854C13C58D6AAC23F046ADA30F8353E74F33039872AB";
static const char *k_rfc_girx = "D6840F6B42F6EDAFD13116E0E12565202FEF8E9ECE7DCE03812464D04B9442DE";
static const char *k_rfc_giry = "522BDE0AF0D8585B8DEF9C183B5AE38F50235206A8674ECB5D98EDB20EB153A2";

/* Deterministic cross-check pairs (k = SHA-256 seed mod (n-1) + 1,
 * computed with python cryptography). */
typedef struct {
    const char *k1, *p1x, *p1y;
    const char *k2, *p2x, *p2y;
    const char *z;
} pair_t;

static const pair_t k_pairs[3] = {
    {
        .k1 = "c142ea76192b67736067946a09e3c41a77f2798a56a309a9ddb31fbb35736a1f",
        .p1x = "d3210769e41776fb47121ca5bc196494c221076a94dcab7db0c6f28c2f6223ef",
        .p1y = "7f9b879c06843f1c38799f091c85b69a606154317acfb0514cc879e7328007ae",
        .k2 = "cdeab42ab5dd7d09e1db6915575710068e57ee300ad2fc25a006766f51881643",
        .p2x = "e5c9ce8baa143c093cda66b0d165686119d40a9aa505726bc53d99ac78eb5eaa",
        .p2y = "d2325d414aa4a7be20a283825dc439a924fc1e1f8cff3f545d024a3a5c3eccf2",
        .z = "141b75d68259467ec10da9feca30aaf77eb456c640b8500e98059a9cc6cd8fba",
    },
    {
        .k1 = "7c34ae660678f30151df232bb36f78ff3588a2a2f0f9c39b41af82fe87c0551a",
        .p1x = "38c2ecf6eb064e0bf6520a888a7551164ce1e83f62444803100f49844f52826e",
        .p1y = "5b24ebabbb7cdedcaf7ad83f820d1812811696dc8138d93e0acef8aa06583a1d",
        .k2 = "e0d9735904b5eba0aed05204af143eaef53f97abf4e622edeef2f62956b51fd1",
        .p2x = "d8f9d13c7063be8aadea8fceda5a6b7f931f8ed912ff3ec4101c44aeef131622",
        .p2y = "7621773b12bf9ab411d89eed46732e3f54b147bb65afa5681b098570f827c492",
        .z = "3e482a8f61bde1294116bf0cefb442bde00bfdd49e7a9920d62c94b4f3bca1c6",
    },
    {
        .k1 = "5ec9d38b0e74dc48dbe6fa3c13b88f010b1d630c6c070b1bb3d9494ffba07e61",
        .p1x = "a3f4da202d33251e8a65a71374cd7e9322eab7554ecb64d092febfe918cddfe9",
        .p1y = "5fd08045473d123d0b4060837cad61bf35f92728ba2e67a5b2147764e7828101",
        .k2 = "ced33fc8e57474b673462bd545bbc82f6a0a06409a844416c026c9b7d0023485",
        .p2x = "0a436bb514fc73bc70563d64bb49e18374d3db5a67fc79aab4608023c90ce6cb",
        .p2y = "2fbf640c165928623bb9592b48e01c6e2e700188b692454961022b20f163322a",
        .z = "4a7fa4e814e290698858a0475a9b8be7e62c82f173f2c8ba851f110bb30d9088",
    },
};

/* Raw 32-byte scalar >= n (no caller-side reduction; [raw]G == [raw mod n]G). */
static const char *k_raw = "9301de9caabb225bae9ab19039419e154a8caaa0387d98ba7e08393bf3fe7f59";
static const char *k_raw_x = "1f7e0227e771d49e0ae8d265a5efe41d9daad47ebd30c529728ce81fbce95c24";
static const char *k_raw_y = "e847cac511fc8fe10f7dc46c816b7da9397d8b10f3f49e048372ce956a91f06e";

int main(void)
{
    uint8_t s[32], z[32], n[32], p[32], nk[32];
    p256_point_t g, a, b, out;

    /* Deterministic DRBG seed (Sweet B Z-blinding); KATs don't depend on it. */
    static const uint8_t k_entropy[32] = {
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
        0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
        0x10, 0x21, 0x32, 0x43, 0x54, 0x65, 0x76, 0x87,
        0x98, 0xa9, 0xba, 0xcb, 0xdc, 0xed, 0xfe, 0x0f,
    };
    static const uint8_t k_nonce[16] = {
        0xde, 0xad, 0xbe, 0xef, 0xca, 0xfe, 0xba, 0xbe,
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
    };
    check(0 == p256_init(k_entropy, k_nonce), "p256_init (deterministic seed)");

    from_hex(k_gx, g.x, 32);
    from_hex(k_gy, g.y, 32);
    from_hex(k_p, p, 32);
    from_hex(k_n, n, 32);

    /* --- domain parameters -------------------------------------------- */
    check(0 == p256_point_validate(&g), "G is on the curve");
    memset(&a, 0, sizeof(a));
    check(-1 == p256_point_validate(&a), "(0,0) rejected (not on curve)");

    {
        uint8_t nlib[32];
        const uint32_t *nlimbs = p256_order_limbs();
        for (int i = 0; i < 8; i++) {
            nlib[28 - 4 * i] = (uint8_t)(nlimbs[i] >> 24);
            nlib[29 - 4 * i] = (uint8_t)(nlimbs[i] >> 16);
            nlib[30 - 4 * i] = (uint8_t)(nlimbs[i] >> 8);
            nlib[31 - 4 * i] = (uint8_t)nlimbs[i];
        }
        check(0 == memcmp(nlib, n, 32), "p256_order_limbs() == n (independent hex)");
    }

    /* --- identity + doubling ------------------------------------------- */
    from_hex("0000000000000000000000000000000000000000000000000000000000000001", s, 32);
    check(0 == p256_base_mult(s, &out) && pt_eq(&out, &g), "[1]G == G");
    from_hex("0000000000000000000000000000000000000000000000000000000000000002", s, 32);
    check(0 == p256_base_mult(s, &out) && 0 == p256_point_validate(&out),
          "[2]G is on the curve (doubling)");

    /* --- RFC 5903 8.1 KAT ----------------------------------------------- */
    from_hex(k_rfc_i, s, 32);
    check(0 == p256_base_mult(s, &out) && hex_eq(out.x, 32, k_rfc_gix) &&
              hex_eq(out.y, 32, k_rfc_giy),
          "RFC 5903: [i]G == g^i");
    from_hex(k_rfc_r, s, 32);
    check(0 == p256_base_mult(s, &out) && hex_eq(out.x, 32, k_rfc_grx) &&
              hex_eq(out.y, 32, k_rfc_gry),
          "RFC 5903: [r]G == g^r");

    from_hex(k_rfc_grx, a.x, 32);
    from_hex(k_rfc_gry, a.y, 32);
    from_hex(k_rfc_i, s, 32);
    check(0 == p256_ecdh_x(s, &a, z) && hex_eq(z, 32, k_rfc_girx),
          "RFC 5903: x([i](g^r)) == shared secret");
    from_hex(k_rfc_gix, a.x, 32);
    from_hex(k_rfc_giy, a.y, 32);
    from_hex(k_rfc_r, s, 32);
    check(0 == p256_ecdh_x(s, &a, z) && hex_eq(z, 32, k_rfc_girx),
          "RFC 5903: x([r](g^i)) == shared secret (reverse)");
    from_hex(k_rfc_grx, a.x, 32);
    from_hex(k_rfc_gry, a.y, 32);
    from_hex(k_rfc_i, s, 32);
    check(0 == p256_scalar_mult(s, &a, &out) && hex_eq(out.x, 32, k_rfc_girx) &&
              hex_eq(out.y, 32, k_rfc_giry),
          "RFC 5903: [i](g^r) == (girx, giry) full common value");

    /* --- deterministic cross-check pairs -------------------------------- */
    for (int i = 0; i < 3; i++) {
        char label[80];
        from_hex(k_pairs[i].k1, s, 32);
        snprintf(label, sizeof(label), "pair %d: [k1]G == P1", i + 1);
        check(0 == p256_base_mult(s, &out) && hex_eq(out.x, 32, k_pairs[i].p1x) &&
                  hex_eq(out.y, 32, k_pairs[i].p1y),
              label);
        from_hex(k_pairs[i].k2, s, 32);
        snprintf(label, sizeof(label), "pair %d: [k2]G == P2", i + 1);
        check(0 == p256_base_mult(s, &out) && hex_eq(out.x, 32, k_pairs[i].p2x) &&
                  hex_eq(out.y, 32, k_pairs[i].p2y),
              label);
        from_hex(k_pairs[i].p2x, a.x, 32);
        from_hex(k_pairs[i].p2y, a.y, 32);
        from_hex(k_pairs[i].k1, s, 32);
        snprintf(label, sizeof(label), "pair %d: x([k1]P2) == z", i + 1);
        check(0 == p256_ecdh_x(s, &a, z) && hex_eq(z, 32, k_pairs[i].z), label);
    }

    /* --- raw scalar >= n ------------------------------------------------- */
    from_hex(k_raw, s, 32);
    check(0 == p256_base_mult(s, &out) && hex_eq(out.x, 32, k_raw_x) &&
              hex_eq(out.y, 32, k_raw_y),
          "[raw]G with raw >= n (no caller-side reduction)");

    /* --- group law --------------------------------------------------------- */
    from_hex(k_n, s, 32);
    check(-1 == p256_base_mult(s, &out), "[n]G == point at infinity");

    {
        const pair_t *pr = &k_pairs[0];
        uint8_t neg_y[32];
        from_hex(pr->k1, s, 32);
        be32_sub(n, s, nk);
        check(0 == p256_base_mult(s, &a) && 0 == p256_base_mult(nk, &b),
              "[k]G and [(n-k)G] computed");
        be32_sub(p, a.y, neg_y);
        check(0 == memcmp(a.x, b.x, 32),
              "[(n-k)G] has the same x as [k]G");
        check(0 == memcmp(neg_y, b.y, 32),
              "[(n-k)G] is the inverse of [k]G (y' == p - y)");
    }

    {
        /* Homomorphism: [k1]([k2]G) == [(k1*k2)G] with small scalars so
         * k1*k2 < n (no 512-bit reduction needed). Exercises point
         * multiplication on a non-base point. */
        uint8_t k1[32] = {0}, k2[32] = {0}, prod[32] = {0};
        k1[31] = 3;
        k2[31] = 5;
        prod[31] = 15;
        check(0 == p256_base_mult(k2, &a) &&
                  0 == p256_scalar_mult(k1, &a, &b) &&
                  0 == p256_base_mult(prod, &out) && pt_eq(&b, &out),
              "[3]([5]G) == [15]G (homomorphism)");
    }

    /* --- off-curve rejection --------------------------------------------- */
    {
        p256_point_t bad = g;
        from_hex("0000000000000000000000000000000000000000000000000000000000000001", s, 32);
        bad.y[31] ^= 1u;
        check(-1 == p256_point_validate(&bad),
              "off-curve point rejected by p256_point_validate");
        check(-1 == p256_scalar_mult(s, &bad, &out),
              "off-curve point rejected by p256_scalar_mult");
        check(-1 == p256_ecdh_x(s, &bad, z),
              "off-curve point rejected by p256_ecdh_x");
    }

    if (s_failures) {
        printf("\n%d FAILURE(S)\n", s_failures);
    } else {
        printf("\nALL PASS\n");
    }
    return s_failures ? 1 : 0;
}
