/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/* Ported from verified liuqin single-cell 67W MiPPS fast-charging driver (SM8475 liuqin-t-oss). */
#include "ShengChargeAuth.h"
#include <string.h>

/* ---- Freestanding SHA-256 & HMAC-SHA256 (FIPS 180-4 / RFC 2104) ---- */
static const uint32_t kSha256K[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};

typedef struct {
    uint32_t h[8];
    uint64_t bits;
    uint8_t buf[64];
    uint32_t used;
} Sha256Ctx;

static uint32_t rotr32(uint32_t x, unsigned n) {return (x >> n) | (x << (32u - n));}

static void sha256_block(Sha256Ctx *ctx, const uint8_t block[64]) {
    uint32_t w[64];
    for (unsigned i = 0; i < 16u; ++i) {
        w[i] = ((uint32_t)block[4u * i] << 24) | ((uint32_t)block[4u * i + 1u] << 16) |
               ((uint32_t)block[4u * i + 2u] << 8) | (uint32_t)block[4u * i + 3u];
    }
    for (unsigned i = 16u; i < 64u; ++i) {
        const uint32_t s0 = rotr32(w[i - 15u], 7u) ^ rotr32(w[i - 15u], 18u) ^ (w[i - 15u] >> 3);
        const uint32_t s1 = rotr32(w[i - 2u], 17u) ^ rotr32(w[i - 2u], 19u) ^ (w[i - 2u] >> 10);
        w[i] = w[i - 16u] + s0 + w[i - 7u] + s1;
    }
    uint32_t a = ctx->h[0], b = ctx->h[1], c = ctx->h[2], d = ctx->h[3];
    uint32_t e = ctx->h[4], f = ctx->h[5], g = ctx->h[6], h = ctx->h[7];
    for (unsigned i = 0; i < 64u; ++i) {
        const uint32_t s1 = rotr32(e, 6u) ^ rotr32(e, 11u) ^ rotr32(e, 25u);
        const uint32_t ch = (e & f) ^ (~e & g);
        const uint32_t t1 = h + s1 + ch + kSha256K[i] + w[i];
        const uint32_t s0 = rotr32(a, 2u) ^ rotr32(a, 13u) ^ rotr32(a, 22u);
        const uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        const uint32_t t2 = s0 + maj;
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    ctx->h[0] += a; ctx->h[1] += b; ctx->h[2] += c; ctx->h[3] += d;
    ctx->h[4] += e; ctx->h[5] += f; ctx->h[6] += g; ctx->h[7] += h;
}

static void sha256_init(Sha256Ctx *ctx) {
    ctx->h[0] = 0x6a09e667u; ctx->h[1] = 0xbb67ae85u; ctx->h[2] = 0x3c6ef372u; ctx->h[3] = 0xa54ff53au;
    ctx->h[4] = 0x510e527fu; ctx->h[5] = 0x9b05688cu; ctx->h[6] = 0x1f83d9abu; ctx->h[7] = 0x5be0cd19u;
    ctx->bits = 0;
    ctx->used = 0;
}

static void sha256_update(Sha256Ctx *ctx, const uint8_t *data, uint32_t len) {
    ctx->bits += (uint64_t)len * 8u;
    while (len > 0u) {
        const uint32_t take = (64u - ctx->used) < len ? (64u - ctx->used) : len;
        memcpy(ctx->buf + ctx->used, data, take);
        ctx->used += take;
        data += take;
        len -= take;
        if (ctx->used == 64u) {
            sha256_block(ctx, ctx->buf);
            ctx->used = 0u;
        }
    }
}

static void sha256_final(Sha256Ctx *ctx, uint8_t out[32]) {
    ctx->buf[ctx->used++] = 0x80u;
    if (ctx->used > 56u) {
        memset(ctx->buf + ctx->used, 0, 64u - ctx->used);
        sha256_block(ctx, ctx->buf);
        ctx->used = 0u;
    }
    memset(ctx->buf + ctx->used, 0, 56u - ctx->used);
    for (unsigned i = 0; i < 8u; ++i)
        ctx->buf[56u + i] = (uint8_t)(ctx->bits >> (56u - 8u * i));
    sha256_block(ctx, ctx->buf);
    for (unsigned i = 0; i < 8u; ++i) {
        out[4u * i] = (uint8_t)(ctx->h[i] >> 24);
        out[4u * i + 1u] = (uint8_t)(ctx->h[i] >> 16);
        out[4u * i + 2u] = (uint8_t)(ctx->h[i] >> 8);
        out[4u * i + 3u] = (uint8_t)ctx->h[i];
    }
    memset(ctx, 0, sizeof *ctx);
}

void sheng_charge_hmac_sha256(const uint8_t *key, uint32_t key_len,
                              const uint8_t *msg, uint32_t msg_len, uint8_t out[32]) {
    uint8_t kblock[64], ipad[64], opad[64], inner[32];
    memset(kblock, 0, sizeof kblock);
    if (key_len > 64u) {
        Sha256Ctx kh;
        sha256_init(&kh);
        sha256_update(&kh, key, key_len);
        sha256_final(&kh, kblock);
    } else if (key_len > 0u) {
        memcpy(kblock, key, key_len);
    }
    for (unsigned i = 0; i < 64u; ++i) {
        ipad[i] = kblock[i] ^ 0x36u;
        opad[i] = kblock[i] ^ 0x5cu;
    }
    Sha256Ctx ctx;
    sha256_init(&ctx);
    sha256_update(&ctx, ipad, 64u);
    if (msg_len > 0u) sha256_update(&ctx, msg, msg_len);
    sha256_final(&ctx, inner);

    sha256_init(&ctx);
    sha256_update(&ctx, opad, 64u);
    sha256_update(&ctx, inner, 32u);
    sha256_final(&ctx, out);

    memset(kblock, 0, sizeof kblock);
    memset(ipad, 0, sizeof ipad);
    memset(opad, 0, sizeof opad);
    memset(inner, 0, sizeof inner);
}

/* ---- Xiaomi PMIC GLINK MiPPS Fast-Charge Authentication ---- */
/* Property IDs verified against official liuqin-t-oss qti_battery_charger.c (SM8475). */
enum {Owner = 32778, Get = 0x50, Set = 0x51, VerifyDigest = 1, Authentic = 3, SlaveAuthentic = 0x8b,
      VdmCmdBase = 0x07, VdmDigestProp = 0x0c, VdmVerifiedProp = 0x0d,
      VdmCompProp = 0x0e, VdmReverseProp = 0x0f,
      AdapterIdProp = 0x11, AdapterSvidProp = 0x12, PdVerified = 0x13,
      Pdo2Prop = 0x14, VdmState = 0x15, FastchgMode = 0x26};
enum {
    FgRetryMs = 200,
    FgSettleMs = 1400,
    FgPostSettleMs = 500,
    Fg1LateRetryDelayMs = 15000,
    HostRoleTimeoutMs = 3000,
    HostRoleSettleMs = 200,
    Pdo2SvidRetryMs = 500,
    Pdo2ReprobeBaseMs = 15000,
    Pdo2MaxReprobes = 3,
    VdmPollIntervalMs = 20,
    VdmStateTimeoutMs = 2000,
    VdmReadDigestDelayMs = 500,
    AdapterIdRetryMs = 100,
    AdapterIdMaxTries = 15,
    MippsMaxAttempts = 3,
    MippsRetryMs = 1000
};
static const uint8_t diagnostic_properties[ChargeDiagnosticCount] = {
    0x12, 0x14, 0x11, 0x2b, 0x2c, 0x26, 0x2a, 0x10, 0x16, 0x17, 0x18, 0x19, 0x1b, 0x1e,
    0x2f, 0x08, 0x09, 0x0a, 0x8f, 0x96, 0x2d, 0x2e, 0x02
};
/* Public protocol constants from xiaomi-mipps-auth / SharkyWoA qcom_battmgr_mipps.c. */
static const char *const gauge_keys[] = {
    "45f0f5a023b09a7437d9b85a6ea2033539321d5437b9543f3f2292e0c966d675",
    "02b3a85ea4c1a6db6fbd1fd5767c1a42314f37ba7c9460c9ed79a12bb2b5d99c"
};
static const char *const session_seeds[] = {
    "d6e9770506c7f5f4df7a40008c7467b8", "09604eb9ad37e17bd6b2a4f2a3515984",
    "f6295ce3bde8678c9ffeab616098aba0", "ae0c8ee9b05ba233799badcb9fa22b41",
    "56b7470c9d6f22ca003e40326fa77eb5", "6019b457cd77fd5fedffdc3d0ed06106",
    "09e47c32760fb2facfc5843df0716465", "a601934c1403bfd955ebd77f509ba17f",
    "3e02b44e19dc24f438e62f026ade4aa7", "343d6b41b900beb4c8bf0e8fa7df8c13"
};
static const char *const adapter_keys[] = {
    "5c4d4179da1501ed11747492e26083d96b8fbc73c82e7bdf5d3255c2a036a1dc",
    "4554ea907fc3250d2078bd6277d6cf0cb823e62258d087378af29c466b101026",
    "83d30625cb0f7ce6d49649ff4cfcf9cebe62469b57e31ba62d01de2810ff621a",
    "a1447305166b4a786df5ddd707a8360a7328ced7038487607fa21128a15d1864",
    "e4fb00afd15186af1a44502005d3d1b0b1e9d1a636a51c26349422e7dbadc273",
    "46b8cae9a46a3254ee551282cf07b7bb6b2ef12bf615463c239bb63b984e42a9",
    "eaf45b6ff3ccce769e82bd0b007b69c406a66b98f427a2bbe455d1ffcb1ecdcc",
    "e787db568b7d704d29cc50a2bb1e971f6f1fd7fe9604deb4d4a1a7a72c63ff42",
    "b5f704a75d0db54a0b5e731779949b321105adc9d5c0858c50efc9bf92892cf4",
    "df47cc3249833bdefeb4a04a257489fc7500d827b2b66b2689bded7ffe49465e"
};
static uint32_t get32(const uint8_t *p) {return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;}
static void put32(uint8_t *p, uint32_t v) {p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);}
static unsigned nibble(char c) {return c <= '9' ? (unsigned)(c - '0') : (unsigned)(c - 'a' + 10);}
static void unhex(uint8_t *out, const char *hex, unsigned count) {
    for (unsigned i = 0; i < count; ++i) out[i] = (uint8_t)(nibble(hex[2*i]) << 4 | nibble(hex[2*i+1]));
}
static int equal(const uint8_t *a, const uint8_t *b, unsigned count) {
    uint8_t difference = 0;
    for (unsigned i = 0; i < count; ++i) difference |= a[i] ^ b[i];
    return difference == 0;
}
static uint32_t request(ShengChargeAuth *a, uint8_t *out, uint32_t opcode, uint32_t property, unsigned bytes) {
    memset(out, 0, SHENG_CHARGE_REQUEST_BYTES);
    put32(out, Owner); put32(out + 4, 1); put32(out + 8, opcode);
    put32(out + (bytes == 24 ? 16 : 12), property);
    a->pending = 1; a->opcode = opcode; a->property = property; a->pending_bytes = bytes;
    if (opcode == Get) a->reads++; else a->writes++;
    return bytes;
}
static uint32_t scalar(ShengChargeAuth *a, uint8_t *out, uint32_t opcode, uint32_t property, uint32_t value) {
    request(a, out, opcode, property, 24); put32(out + 20, value); return 24;
}
/* VDM words are little endian integers whose hex spelling is the wire octets. */
static void vdm_words(uint8_t *out, const uint8_t *bytes) {
    for (unsigned i = 0; i < 16; i += 4)
        for (unsigned j = 0; j < 4; ++j) out[i+j] = bytes[i+3-j];
}
static void diagnostics(ShengChargeAuth *a, int result) {
    a->state = ChargeDiagnostics; a->result = result; a->diagnostic_cursor = 0; a->diagnostic_due = 0;
    memset(a->challenge, 0, sizeof a->challenge);
    memset(a->expected, 0, sizeof a->expected);
}
static void retry_mipps_or_diag(ShengChargeAuth *a, int result, uint64_t now) {
    a->mipps_attempts++;
    if (a->mipps_attempts < MippsMaxAttempts) {
        a->retries++;
        a->tries = 0;
        a->id_tries = 0;
        a->result = 0;
        a->diagnostic_valid &= ~(1u << ChargePdo2);
        a->state = ChargeAdapterCheck;
        a->due_ms = now + MippsRetryMs;
        memset(a->challenge, 0, sizeof a->challenge);
        memset(a->expected, 0, sizeof a->expected);
        return;
    }
    diagnostics(a, result);
}
/* liuqin (M81_8600mah) uses dual parallel BQ27Z561 fuel gauges (BattMngrTech_Dual_BQG_R1):
 * authenticate BOTH master (FG0, 0x03) and slave (FG1, 0x8b) so ADSP lifts its 2000 mA
 * unauthenticated-battery FCC cap before 67W MiPPS charge-pump entry. */
static void gauge_done(ShengChargeAuth *a, uint64_t now) {
    a->tries = 0;
    if (!a->slave) {
        a->slave = 1;
        a->state = ChargeGaugeCheck;
        a->due_ms = now + FgPostSettleMs;
        return;
    }
    a->slave = 0;
    if (((a->fg1_failed && !(a->gauge_verified & 1u)) ||
         (a->fg2_failed && !(a->gauge_verified & 2u))) &&
        !a->fg1_late_done && !a->fg1_late_due_ms) {
        a->fg1_late_due_ms = now + Fg1LateRetryDelayMs;
    }
    if (!a->pd_online) {
        /* Non-PD attachment (PC USB / DCP / QC): both fuel gauges are authenticated;
         * stop cleanly here without touching UCSI or VDM. */
        a->state = ChargeDone;
        a->result = 0;
        a->due_ms = now + 30000;
        return;
    }
    a->state = ChargeCheckPdVerified;
    a->due_ms = now + FgPostSettleMs;
}
static void failure(ShengChargeAuth *a, int result, uint64_t now) {
    a->errors++; a->last_result = result;
    if (a->state >= ChargeGaugeCheck && a->state <= ChargeGaugeMark) {
        if (a->tries < 10) {
            a->retries++; a->state = ChargeGaugeChallenge; a->due_ms = now + FgRetryMs; return;
        }
        /* Record FG failure and continue to slave FG / MiPPS; schedule one late FG retry. */
        if (!a->slave) a->fg1_failed = 1;
        else a->fg2_failed = 1;
        gauge_done(a, now);
        return;
    }
    if (a->state == ChargeCheckPdVerified || a->state == ChargeCheckFastchg) {
        a->tries = 0; a->state = ChargeAdapterCheck; a->due_ms = now; return;
    }
    if (a->state == ChargeReverse || (a->state == ChargeVdmState && a->vdm_command == 8)) {
        a->state = ChargeCompensation; a->due_ms = now; return;
    }
    if (a->state == ChargeVdmWrite || a->state == ChargeVdmState ||
        a->state == ChargeVdmDigest || a->state == ChargeAdapterId) {
        retry_mipps_or_diag(a, result, now);
        return;
    }
    diagnostics(a, result);
}
static void vdm_next(ShengChargeAuth *a, uint64_t now) {
    if (a->vdm_command == 8) {a->state = ChargeCompensation; a->due_ms = now;}
    else if (a->vdm_command < 5) {
        a->vdm_command++;
        a->state = ChargeVdmWrite;
        a->due_ms = now + (a->vdm_command == 5 ? VdmReadDigestDelayMs : 5);
    } else {
        /* SharkyWoA: wait 500 ms after VDM5 confirms before reading VDM5 digest (0x0c). */
        a->state = ChargeVdmDigest;
        a->due_ms = now + VdmReadDigestDelayMs;
    }
}
void sheng_charge_auth_init(ShengChargeAuth *a, const ShengChargeCrypto *crypto) {
    memset(a, 0, sizeof *a);
    if (crypto) {a->crypto = *crypto; a->enabled = crypto->random && crypto->hmac;}
}
void sheng_charge_auth_reconnect(ShengChargeAuth *a, uint64_t now) {
    const ShengChargeCrypto crypto = a->crypto;
    const uint32_t generation = a->generation, pending = a->pending, opcode = a->opcode,
                   property = a->property, bytes = a->pending_bytes;
    sheng_charge_auth_init(a, &crypto);
    a->generation = generation; a->due_ms = now;
    if (pending) {
        a->pending = a->cancelled = 1;
        a->opcode = opcode; a->property = property; a->pending_bytes = bytes;
    }
}
void sheng_charge_auth_observe(ShengChargeAuth *a, int online, int usb_type, uint64_t now) {
    const int pd = usb_type == 6 || usb_type == 7 || usb_type == 8;
    if (!online) {
        if (a->online) sheng_charge_auth_reconnect(a, now);
        return;
    }
    if (!a->enabled) return;
    if (!a->online) {
        /* Authenticate both fuel gauges immediately on any external attach (including PC USB)
         * so ADSP lifts the 2000 mA unauthenticated-battery cap right after boot; only run
         * UCSI/VDM MiPPS adapter auth when pd == 1. */
        a->online = 1; a->pd_online = pd ? 1u : 0u; a->slave = 0;
        a->generation++; a->state = ChargeGaugeCheck; a->due_ms = now;
        return;
    }
    if (pd && !a->pd_online) {
        a->pd_online = 1u;
        if (a->state == ChargeDone || a->state == ChargeFailed) {
            a->tries = 0; a->result = 0;
            if ((a->gauge_verified & 3u) != 3u) {
                a->slave = (a->gauge_verified & 1u) ? 1u : 0u;
                a->state = ChargeGaugeCheck;
            } else {
                a->state = ChargeCheckPdVerified;
            }
            a->due_ms = now;
        }
        return;
    }
    if (!pd && a->pd_online) {
        sheng_charge_auth_reconnect(a, now);
        return;
    }
    if ((a->fg1_failed || a->fg2_failed) && (a->gauge_verified & 3u) != 3u &&
        !a->fg1_late_done && a->fg1_late_due_ms > now) {
        /* SharkyWoA: allow immediate late FG retry upon charger attach. */
        a->fg1_late_due_ms = now;
    } else if (pd && (a->state == ChargeDone || a->state == ChargeFailed)) {
        a->diagnostic_due = 1;
    }
}
uint32_t sheng_charge_auth_next(ShengChargeAuth *a, uint64_t now, uint8_t out[SHENG_CHARGE_REQUEST_BYTES]) {
    if (!a->online || !a->enabled || a->pending) return 0;
    if ((a->state == ChargeDone || a->state == ChargeFailed) &&
        a->pd_online && !a->adapter_verified && a->pdo2_reprobe_due_ms != 0 && now >= a->pdo2_reprobe_due_ms) {
        a->pdo2_reprobe_due_ms = 0;
        a->pdo2_reprobes++;
        a->tries = 0;
        a->diagnostic_valid &= ~(1u << ChargePdo2);
        a->result = 0;
        a->state = ChargeAdapterCheck;
        a->due_ms = now;
    } else if ((a->state == ChargeDone || a->state == ChargeFailed) &&
               (a->fg1_failed || a->fg2_failed) && (a->gauge_verified & 3u) != 3u &&
               !a->fg1_late_done && a->fg1_late_due_ms != 0 && now >= a->fg1_late_due_ms) {
        a->fg1_late_done = 1;
        a->slave = (a->gauge_verified & 1u) ? 1u : 0u;
        a->fg1_failed = 0;
        a->fg2_failed = 0;
        a->tries = 0;
        a->state = ChargeGaugeCheck;
        a->due_ms = now;
    }
    if (now < a->due_ms) return 0;
    if (a->pd_online && (a->state == ChargeDone || a->state == ChargeFailed) && a->diagnostic_due) diagnostics(a, a->result);
    switch (a->state) {
    case ChargeGaugeCheck:
        return scalar(a, out, Get, a->slave ? SlaveAuthentic : Authentic, 0);
    case ChargeGaugeChallenge:
        a->crypto.random(a->challenge, 32); a->tries++;
        request(a, out, Set, VerifyDigest, 52); memcpy(out + 16, a->challenge, 32); out[48] = a->slave; return 52;
    case ChargeGaugeDigest:
        request(a, out, Get, VerifyDigest, 52); out[48] = a->slave; return 52;
    case ChargeGaugeMark:
        return scalar(a, out, Set, a->slave ? SlaveAuthentic : Authentic, 1);
    case ChargeCheckPdVerified:
        return scalar(a, out, Get, PdVerified, 0);
    case ChargeCheckFastchg:
        return scalar(a, out, Get, FastchgMode, 0);
    case ChargeAdapterCheck:
        return scalar(a, out, Get, a->diagnostic_valid & (1u << ChargePdo2) ? AdapterSvidProp : Pdo2Prop, 0);
    case ChargeHostRole:
        if (a->host_ready > 0) {
            a->tries = 0; a->state = ChargeAdapterCheck; a->due_ms = now + HostRoleSettleMs;
            return 0;
        }
        /* Active DP Alt-Mode guard (-16): abort cleanly without disrupting display output. */
        if (a->host_ready == -16) {
            diagnostics(a, -16);
            return sheng_charge_auth_next(a, now, out);
        }
        /* SharkyWoA: on SET_UOR error or 3000 ms timeout, fall back to probing SVID (0x12). */
        if (a->host_ready < 0 || now >= a->deadline_ms) {
            a->tries = 0; a->state = ChargeAdapterCheck; a->due_ms = now;
            return sheng_charge_auth_next(a, now, out);
        }
        a->due_ms = now + 50; return 0;
    case ChargeVdmWrite:
        if (a->vdm_command <= 3) return scalar(a, out, Set, VdmCmdBase + a->vdm_command, 0);
        request(a, out, Set, VdmCmdBase + a->vdm_command, 32);
        if (a->vdm_command == 4) {
            uint8_t seed[16]; unhex(seed, session_seeds[a->seed_index], 16); vdm_words(out + 16, seed);
        } else {
            a->crypto.random(a->challenge, 16); vdm_words(out + 16, a->challenge);
        }
        return 32;
    case ChargeVdmState:
        return scalar(a, out, Get, VdmState, 0);
    case ChargeVdmDigest:
        return request(a, out, Get, VdmDigestProp, 32);
    case ChargeAdapterId:
        return scalar(a, out, Get, AdapterIdProp, 0);
    case ChargeVerified:
        return scalar(a, out, Set, VdmVerifiedProp, a->adapter_verified);
    case ChargeReverse:
        request(a, out, Set, VdmReverseProp, 32); vdm_words(out + 16, a->expected + 16); return 32;
    case ChargeCompensation:
        return scalar(a, out, Set, VdmCompProp, a->adapter_verified);
    case ChargePdMark:
        return scalar(a, out, Set, PdVerified, a->adapter_verified);
    case ChargeDiagnostics:
        if (a->diagnostic_cursor < ChargeDiagnosticCount)
            return scalar(a, out, Get, diagnostic_properties[a->diagnostic_cursor], 0);
        a->state = a->result ? ChargeFailed : ChargeDone;
        a->due_ms = now + 30000;
        return 0;
    default:
        return 0;
    }
}
int sheng_charge_auth_receive(ShengChargeAuth *a, const uint8_t *data, uint32_t bytes, uint64_t now) {
    if (!a->pending || bytes < 16 || get32(data) != Owner || get32(data+4) != 1 ||
        get32(data+8) != a->opcode || get32(data+12) != a->property) return 0;
    if (a->cancelled) {a->pending = a->cancelled = 0; return 1;}
    const int scalar_reply = bytes == 24;
    const int32_t result = scalar_reply ? (int32_t)get32(data+20) : 0;
    if ((!scalar_reply && bytes < 16 + (a->pending_bytes == 52 ? 32u : 16u)) ||
        (a->opcode == Get && a->pending_bytes > 24 && scalar_reply && !result)) {
        a->pending = 0; failure(a, -61, now); return 1;
    }
    a->pending = 0; a->last_result = result; a->due_ms = now;
    if (result) {
        if (a->state == ChargeDiagnostics) {
            a->diagnostic_valid &= ~(1u << a->diagnostic_cursor); a->diagnostic_cursor++; a->errors++;
        } else if (a->state == ChargeVdmState && a->vdm_command != 8 && now < a->deadline_ms) {
            a->errors++; a->due_ms = now + VdmPollIntervalMs;
        } else failure(a, result, now);
        return 1;
    }
    const uint32_t value = get32(data + 16);
    if ((a->state == ChargeDone || a->state == ChargeFailed) &&
        !a->adapter_verified && a->pdo2_reprobe_due_ms != 0 && now >= a->pdo2_reprobe_due_ms) {
        a->pdo2_reprobe_due_ms = 0;
        a->pdo2_reprobes++;
        a->tries = 0;
        a->diagnostic_valid &= ~(1u << ChargePdo2);
        a->result = 0;
        a->state = ChargeAdapterCheck;
        a->due_ms = now;
    }
    switch (a->state) {
    case ChargeGaugeCheck:
        if (value == 1) {a->gauge_verified |= 1u << a->slave; gauge_done(a, now);}
        else a->state = ChargeGaugeChallenge;
        break;
    case ChargeGaugeChallenge:
        a->state = ChargeGaugeDigest; a->due_ms = now + FgSettleMs;
        break;
    case ChargeGaugeDigest: {
        uint8_t key[32], digest[32]; int matched = 0;
        for (unsigned i = 0; i < sizeof gauge_keys / sizeof *gauge_keys; ++i) {
            unhex(key, gauge_keys[i], 32); a->crypto.hmac(key, 32, a->challenge, 32, digest);
            matched |= equal(digest, data + 16, 32);
        }
        memset(key, 0, sizeof key); memset(digest, 0, sizeof digest);
        if (matched) a->state = ChargeGaugeMark; else failure(a, -74, now);
        break;
    }
    case ChargeGaugeMark:
        a->gauge_verified |= 1u << a->slave;
        gauge_done(a, now);
        break;
    case ChargeCheckPdVerified:
        if (value == 1) {
            a->state = ChargeCheckFastchg;
        } else {
            a->tries = 0; a->state = ChargeAdapterCheck;
        }
        break;
    case ChargeCheckFastchg:
        if (value == 1) {
            a->adapter_verified = 1;
            diagnostics(a, 0);
        } else if (a->mipps_attempts >= MippsMaxAttempts) {
            a->adapter_verified = 1;
            diagnostics(a, 0);
        } else {
            a->mipps_attempts++;
            a->tries = 0; a->state = ChargeAdapterCheck;
        }
        break;
    case ChargeAdapterCheck:
        if (a->property == Pdo2Prop) {
            if (!value && a->tries < 5) {
                a->tries++; a->retries++; a->due_ms = now + Pdo2SvidRetryMs;
                break;
            }
            a->diagnostic[ChargePdo2] = (int32_t)value; a->diagnostic_valid |= 1u << ChargePdo2;
            a->tries = 0;
            if (!value) {
                if (!a->adapter_verified && a->pdo2_reprobes < Pdo2MaxReprobes)
                    a->pdo2_reprobe_due_ms = now + ((uint64_t)Pdo2ReprobeBaseMs << a->pdo2_reprobes);
                else
                    a->pdo2_reprobe_due_ms = 0;
                diagnostics(a, 0);
            } else {
                a->pdo2_reprobes = 0;
                a->pdo2_reprobe_due_ms = 0;
                a->state = ChargeHostRole; a->host_ready = 0; a->deadline_ms = now + HostRoleTimeoutMs;
            }
        } else {
            if (!value && a->tries < 5) {
                a->tries++; a->retries++; a->due_ms = now + Pdo2SvidRetryMs;
                break;
            }
            a->diagnostic[ChargeAdapterSvid] = (int32_t)value; a->diagnostic_valid |= 1u << ChargeAdapterSvid;
            a->tries = 0;
            if (value != 0x2717) diagnostics(a, 0);
            else {
                uint8_t seed; a->crypto.random(&seed, 1); a->seed_index = seed % 10;
                a->vdm_command = 1; a->state = ChargeVdmWrite;
            }
        }
        break;
    case ChargeVdmWrite:
        a->state = ChargeVdmState; a->deadline_ms = now + VdmStateTimeoutMs;
        a->due_ms = now;
        break;
    case ChargeVdmState:
        if (value == a->vdm_command) vdm_next(a, now);
        else if (now >= a->deadline_ms) failure(a, -60, now);
        else a->due_ms = now + VdmPollIntervalMs;
        break;
    case ChargeVdmDigest:
        vdm_words(a->expected, data + 16); a->id_tries = 0; a->state = ChargeAdapterId;
        break;
    case ChargeAdapterId: {
        if (!value) {
            a->id_tries++;
            if (a->id_tries < AdapterIdMaxTries) {
                a->retries++; a->due_ms = now + AdapterIdRetryMs;
                break;
            }
            failure(a, -61, now);
            break;
        }
        uint8_t key[32], message[20], digest[32];
        a->diagnostic[ChargeAdapterIdValue] = (int32_t)value; a->diagnostic_valid |= 1u << ChargeAdapterIdValue;
        memcpy(message, a->challenge, 16);
        for (unsigned i = 0; i < 4; ++i) message[16+i] = (uint8_t)(value >> (24-8*i));
        unhex(key, adapter_keys[a->seed_index], 32); a->crypto.hmac(key, 32, message, 20, digest);
        a->adapter_verified = (uint32_t)equal(a->expected, digest, 16);
        memcpy(a->expected, digest, 32);
        memset(key, 0, sizeof key); memset(message, 0, sizeof message); memset(digest, 0, sizeof digest);
        if (!a->adapter_verified) {a->result = -74; a->errors++;}
        /* Verified liuqin 67W MiPPS stock Android sequence (android:7,6): send
         * REMOVE_COMPENSATION (0x0e, cmd 7) before VERIFIED (0x0d, cmd 6), skipping
         * REVERSE (0x0f, cmd 8) which times out / stalls original 67W charge pump entry. */
        a->state = ChargeCompensation;
        break;
    }
    case ChargeCompensation:
        a->state = ChargeVerified; a->due_ms = now + 100;
        break;
    case ChargeVerified:
        a->state = ChargePdMark; a->due_ms = now + 100;
        break;
    case ChargeReverse:
        a->vdm_command = 8; a->state = ChargeVdmState; a->deadline_ms = now + VdmStateTimeoutMs; a->due_ms = now;
        break;
    case ChargePdMark:
        if (!a->adapter_verified && a->mipps_attempts + 1 < MippsMaxAttempts) {
            retry_mipps_or_diag(a, a->result ? a->result : -74, now);
            break;
        }
        diagnostics(a, a->result);
        break;
    case ChargeDiagnostics:
        a->diagnostic[a->diagnostic_cursor] = (int32_t)value;
        a->diagnostic_valid |= 1u << a->diagnostic_cursor; a->diagnostic_cursor++;
        break;
    default:
        break;
    }
    return 1;
}
void sheng_charge_auth_timeout(ShengChargeAuth *a, uint64_t now) {
    if (!a->pending) return;
    a->pending = 0; a->timeouts++;
    if (a->cancelled) {a->cancelled = 0; return;}
    if (a->state == ChargeDiagnostics) {a->diagnostic_valid &= ~(1u << a->diagnostic_cursor); a->diagnostic_cursor++; return;}
    failure(a, -60, now);
}
uint32_t sheng_charge_auth_wait_ms(const ShengChargeAuth *a, uint64_t now) {
    if (!a->enabled || !a->online || a->pending || a->state == ChargeIdle) return 0;
    if (a->state == ChargeDone || a->state == ChargeFailed) {
        uint64_t next = 0;
        if ((a->fg1_failed || a->fg2_failed) && (a->gauge_verified & 3u) != 3u &&
            !a->fg1_late_done && a->fg1_late_due_ms != 0)
            next = (a->fg1_late_due_ms < a->due_ms) ? a->fg1_late_due_ms : a->due_ms;
        if (a->pd_online && !a->adapter_verified && a->pdo2_reprobe_due_ms != 0 && (!next || a->pdo2_reprobe_due_ms < next))
            next = a->pdo2_reprobe_due_ms;
        if (next) return next > now ? (uint32_t)(next - now) : 1;
        return 0;
    }
    return a->due_ms > now ? (uint32_t)(a->due_ms - now) : 1;
}
