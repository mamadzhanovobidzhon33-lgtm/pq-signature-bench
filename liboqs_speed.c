/*
 * Measure signature verification (and signing) time with liboqs.
 *
 * Covers ML-DSA-44/65/87, Falcon-512 (padded and unpadded), SLH-DSA-128s/128f
 * (SHA2 and SHAKE variants). Not covered: ECDSA/Schnorr (liboqs has no classical
 * schemes) - use libsecp256k1 for that, see README.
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

#define RUNS 5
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

/* Median time per call in microseconds; each of RUNS runs lasts about budget_ms. */
static double bench(int (*fn)(ctx_t *), ctx_t *c, double budget_ms, int *ok) {
    for (int i = 0; i < 3; i++) *ok &= fn(c); /* warm-up */
    double t0 = now_us();
    *ok &= fn(c);
    double one = now_us() - t0;
    if (one < 1.0) one = 1.0;
    long n = (long)(budget_ms * 1000.0 / one);
    if (n < 1) n = 1;
    double runs[RUNS];
    for (int r = 0; r < RUNS; r++) {
        double t = now_us();
        for (long i = 0; i < n; i++) *ok &= fn(c);
        runs[r] = (now_us() - t) / (double)n;
    }
    qsort(runs, RUNS, sizeof runs[0], cmp_double);
    return runs[RUNS / 2];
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
    printf("liboqs %s, ~%.0f ms per run, median of %d runs\n\n", OQS_version(), budget_ms, RUNS);
    printf("| Scheme | Public key, B | Signature, B | Verify, us | Verify, ops/s |%s\n",
           with_sign ? " Sign, us |" : "");
    printf("|---|---:|---:|---:|---:|%s\n", with_sign ? "---:|" : "");

    int failed = 0;
    uint8_t msg[MSG_LEN];
    OQS_randombytes(msg, sizeof msg);

    for (size_t a = 0; a < sizeof ALGS / sizeof ALGS[0]; a++) {
        OQS_SIG *sig = OQS_SIG_new(ALGS[a]);
        if (!sig) {
            printf("| %s | not enabled in this liboqs build | | | |%s\n", ALGS[a], with_sign ? " |" : "");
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
        double v = bench(do_verify, &c, budget_ms, &run_ok);
        printf("| %s | %zu | %zu | %.1f | %.0f |", sig->method_name, sig->length_public_key, sig_len, v, 1e6 / v);
        if (with_sign) printf(" %.0f |", bench(do_sign, &c, budget_ms, &run_ok));
        printf("\n");
        fflush(stdout);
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
