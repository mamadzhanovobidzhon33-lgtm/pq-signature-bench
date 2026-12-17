/*
 * Measure signature verification (and signing) time with liboqs and libsecp256k1.
 *
 * liboqs: ML-DSA-44/65/87, Falcon-512 (padded and unpadded), SLH-DSA-128s/128f
 * (SHA2 and SHAKE variants).
 * libsecp256k1 (built with -DHAVE_SECP256K1): ECDSA and BIP-340 Schnorr, the
 * schemes Bitcoin uses today. Their verify time includes parsing the public key
 * and signature, as a node does for every input; liboqs takes raw bytes.
 *
 * Numbers depend on the machine and are for relative comparison only.
 *
 * Build: ./build_oqs.sh        Usage: ./liboqs_speed [--ms 200] [--no-sign]
 */
#define _POSIX_C_SOURCE 200809L
#include <oqs/oqs.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define MIN_SAMPLES 5
#define MAX_SAMPLES 100000
#ifndef BUILD_INFO
#define BUILD_INFO "unknown"
#endif
#define MSG_LEN 32 /* stands in for a transaction digest, as in speed.py */

static const char *ALGS[] = {
    OQS_SIG_alg_ml_dsa_44,
    OQS_SIG_alg_ml_dsa_65,
    OQS_SIG_alg_ml_dsa_87,
    OQS_SIG_alg_falcon_512,
    OQS_SIG_alg_falcon_padded_512,
    OQS_SIG_alg_slh_dsa_pure_sha2_128s,
    OQS_SIG_alg_slh_dsa_pure_sha2_128f,
    OQS_SIG_alg_slh_dsa_pure_shake_128s,
    OQS_SIG_alg_slh_dsa_pure_shake_128f,
};

static double now_us(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1e6 + ts.tv_nsec / 1e3;
}

static int cmp_double(const void *a, const void *b) {
    double x = *(const double *)a, y = *(const double *)b;
    return (x > y) - (x < y);
}

typedef struct {
    const OQS_SIG *sig;
    const uint8_t *msg, *signature, *pk;
    uint8_t *sk;
    uint8_t *out;
    size_t sig_len;
} ctx_t;

static int do_verify(ctx_t *c) {
    return OQS_SIG_verify(c->sig, c->msg, MSG_LEN, c->signature, c->sig_len, c->pk) == OQS_SUCCESS;
}

static int do_sign(ctx_t *c) {
    size_t len = 0;
    return OQS_SIG_sign(c->sig, c->out, &len, c->msg, MSG_LEN, c->sk) == OQS_SUCCESS;
}

#ifdef HAVE_SECP256K1
#include <secp256k1.h>
#include <secp256k1_extrakeys.h>
#include <secp256k1_schnorrsig.h>

static secp256k1_context *sp_ctx;
static secp256k1_keypair sp_keypair;

static int ecdsa_verify(ctx_t *c) {
    secp256k1_pubkey pk;
    secp256k1_ecdsa_signature s;
    return secp256k1_ec_pubkey_parse(sp_ctx, &pk, c->pk, 33) &&
           secp256k1_ecdsa_signature_parse_compact(sp_ctx, &s, c->signature) &&
           secp256k1_ecdsa_verify(sp_ctx, &s, c->msg, &pk);
}

static int ecdsa_sign(ctx_t *c) {
    secp256k1_ecdsa_signature s;
    return secp256k1_ecdsa_sign(sp_ctx, &s, c->msg, c->sk, NULL, NULL) &&
           secp256k1_ecdsa_signature_serialize_compact(sp_ctx, c->out, &s);
}

static int schnorr_verify(ctx_t *c) {
    secp256k1_xonly_pubkey pk;
    return secp256k1_xonly_pubkey_parse(sp_ctx, &pk, c->pk) &&
           secp256k1_schnorrsig_verify(sp_ctx, c->signature, c->msg, MSG_LEN, &pk);
}

static int schnorr_sign(ctx_t *c) {
    return secp256k1_schnorrsig_sign32(sp_ctx, c->out, c->msg, &sp_keypair, NULL);
}
#endif

typedef struct { double median, p95; } stat_t;

static void print_row(const char *name, size_t pk_len, size_t sig_len, stat_t verify, stat_t sign, int with_sign) {
    printf("| %s | %zu | %zu | %.1f | %.1f |", name, pk_len, sig_len, verify.median, verify.p95);
    if (with_sign) printf(" %.0f | %.0f |", sign.median, sign.p95);
    printf("\n");
    fflush(stdout);
}

/* Median and p95 of individually timed calls, collected for about budget_ms. */
static stat_t bench(int (*fn)(ctx_t *), ctx_t *c, double budget_ms, int *ok) {
    static double t[MAX_SAMPLES];
    for (int i = 0; i < 3; i++) *ok &= fn(c); /* warm-up */
    size_t n = 0;
    double start = now_us(), end = start;
    while (n < MAX_SAMPLES && (n < MIN_SAMPLES || end - start < budget_ms * 1000.0)) {
        double t0 = now_us();
        *ok &= fn(c);
        end = now_us();
        t[n++] = end - t0;
    }
    qsort(t, n, sizeof t[0], cmp_double);
    stat_t s = {t[n / 2], t[(n * 95 + 99) / 100 - 1]};
    return s;
}

static void print_cpu(void) {
    char line[256];
    FILE *f = fopen("/proc/cpuinfo", "r");
    while (f && fgets(line, sizeof line, f)) {
        if (!strncmp(line, "model name", 10) && strchr(line, ':')) {
            printf("CPU:%s", strchr(line, ':') + 1);
            break;
        }
    }
    if (f) fclose(f);
}

int main(int argc, char **argv) {
    double budget_ms = 200.0;
    int with_sign = 1;
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--ms") && i + 1 < argc) budget_ms = atof(argv[++i]);
        else if (!strcmp(argv[i], "--no-sign")) with_sign = 0;
        else {
            fprintf(stderr, "Usage: %s [--ms 200] [--no-sign]\n", argv[0]);
            return 2;
        }
    }
    if (budget_ms <= 0) budget_ms = 200.0;

    OQS_init();
    print_cpu();
    printf("liboqs %s; %s\n", OQS_version(), BUILD_INFO);
    printf("~%.0f ms of samples per operation, at least %d calls\n\n", budget_ms, MIN_SAMPLES);
    printf("| Scheme | Public key, B | Signature, B | Verify median, us | Verify p95, us |%s\n",
           with_sign ? " Sign median, us | Sign p95, us |" : "");
    printf("|---|---:|---:|---:|---:|%s\n", with_sign ? "---:|---:|" : "");

    int failed = 0;
    uint8_t msg[MSG_LEN];
    OQS_randombytes(msg, sizeof msg);

#ifdef HAVE_SECP256K1
    {
        sp_ctx = secp256k1_context_create(SECP256K1_CONTEXT_NONE);
        uint8_t sk[32], pk33[33], xonly[32], out[64], ecdsa_sig[64], schnorr_sig[64];
        do OQS_randombytes(sk, sizeof sk); while (!secp256k1_ec_seckey_verify(sp_ctx, sk));

        secp256k1_pubkey pub;
        secp256k1_ecdsa_signature es;
        secp256k1_xonly_pubkey xpk;
        size_t pk_len = sizeof pk33;
        int ok = secp256k1_ec_pubkey_create(sp_ctx, &pub, sk) &&
                 secp256k1_ec_pubkey_serialize(sp_ctx, pk33, &pk_len, &pub, SECP256K1_EC_COMPRESSED) &&
                 secp256k1_ecdsa_sign(sp_ctx, &es, msg, sk, NULL, NULL) &&
                 secp256k1_ecdsa_signature_serialize_compact(sp_ctx, ecdsa_sig, &es) &&
                 secp256k1_keypair_create(sp_ctx, &sp_keypair, sk) &&
                 secp256k1_keypair_xonly_pub(sp_ctx, &xpk, NULL, &sp_keypair) &&
                 secp256k1_xonly_pubkey_serialize(sp_ctx, xonly, &xpk) &&
                 secp256k1_schnorrsig_sign32(sp_ctx, schnorr_sig, msg, &sp_keypair, NULL);

        ctx_t ce = {NULL, msg, ecdsa_sig, pk33, sk, out, 64};
        ctx_t cs = {NULL, msg, schnorr_sig, xonly, sk, out, 64};

        /* Same sanity check as for liboqs: good accepted, tampered signature and message rejected. */
        ok = ok && ecdsa_verify(&ce) && schnorr_verify(&cs);
        ecdsa_sig[10] ^= 1;
        schnorr_sig[10] ^= 1;
        ok = ok && !ecdsa_verify(&ce) && !schnorr_verify(&cs);
        ecdsa_sig[10] ^= 1;
        schnorr_sig[10] ^= 1;
        msg[0] ^= 1;
        ok = ok && !ecdsa_verify(&ce) && !schnorr_verify(&cs);
        msg[0] ^= 1;
        if (!ok) {
            fprintf(stderr, "libsecp256k1: setup or sanity check failed\n");
            return 1;
        }

        int run_ok = 1;
        stat_t none = {0, 0};
        stat_t v = bench(ecdsa_verify, &ce, budget_ms, &run_ok);
        print_row("ECDSA secp256k1 (libsecp256k1)", 33, 64, v,
                  with_sign ? bench(ecdsa_sign, &ce, budget_ms, &run_ok) : none, with_sign);
        v = bench(schnorr_verify, &cs, budget_ms, &run_ok);
        print_row("Schnorr BIP-340 (libsecp256k1)", 32, 64, v,
                  with_sign ? bench(schnorr_sign, &cs, budget_ms, &run_ok) : none, with_sign);
        if (!run_ok) {
            fprintf(stderr, "libsecp256k1: an operation failed during timing\n");
            failed = 1;
        }
        secp256k1_context_destroy(sp_ctx);
    }
#endif

    for (size_t a = 0; a < sizeof ALGS / sizeof ALGS[0]; a++) {
        OQS_SIG *sig = OQS_SIG_new(ALGS[a]);
        if (!sig) {
            fprintf(stderr, "%s: not enabled in this liboqs build\n", ALGS[a]);
            failed = 1;
            continue;
        }
        uint8_t *pk = malloc(sig->length_public_key);
        uint8_t *sk = malloc(sig->length_secret_key);
        uint8_t *sg = malloc(sig->length_signature);
        uint8_t *out = malloc(sig->length_signature);
        size_t sig_len = 0;
        if (!pk || !sk || !sg || !out ||
            OQS_SIG_keypair(sig, pk, sk) != OQS_SUCCESS ||
            OQS_SIG_sign(sig, sg, &sig_len, msg, MSG_LEN, sk) != OQS_SUCCESS) {
            fprintf(stderr, "%s: keygen/sign failed\n", ALGS[a]);
            return 1;
        }

        /* Correctness: a good signature verifies, a tampered one and a tampered message do not. */
        int ok = OQS_SIG_verify(sig, msg, MSG_LEN, sg, sig_len, pk) == OQS_SUCCESS;
        sg[sig_len / 2] ^= 1;
        ok &= OQS_SIG_verify(sig, msg, MSG_LEN, sg, sig_len, pk) != OQS_SUCCESS;
        sg[sig_len / 2] ^= 1;
        msg[0] ^= 1;
        ok &= OQS_SIG_verify(sig, msg, MSG_LEN, sg, sig_len, pk) != OQS_SUCCESS;
        msg[0] ^= 1;
        if (!ok) {
            fprintf(stderr, "%s: sanity check failed\n", ALGS[a]);
            failed = 1;
        }

        ctx_t c = {sig, msg, sg, pk, sk, out, sig_len};
        int run_ok = 1;
        stat_t v = bench(do_verify, &c, budget_ms, &run_ok);
        stat_t s = {0, 0};
        if (with_sign) s = bench(do_sign, &c, budget_ms, &run_ok);
        print_row(sig->method_name, sig->length_public_key, sig_len, v, s, with_sign);
        if (!run_ok) {
            fprintf(stderr, "%s: an operation failed during timing\n", ALGS[a]);
            failed = 1;
        }

        OQS_MEM_secure_free(sk, sig->length_secret_key);
        free(pk);
        free(sg);
        free(out);
        OQS_SIG_free(sig);
    }
    OQS_destroy();
    return failed;
}
