/*
 * optiga.c — pico_optiga: synchronous wrapper over the Infineon
 * OPTIGA Trust M host library.
 *
 * The vendor API is asynchronous with a quirk: the util calls return
 * OPTIGA_LIB_SUCCESS to mean "accepted, in flight" (not "done") and
 * complete later in the registered callback. Every accepted call is
 * therefore followed by a pump loop that drives the stack's one-shot
 * chain (see pal/pal_os_event.c), bounded by a timeout. The instance
 * stays locked until the completion callback fires — calling the next
 * API too early fails with OPTIGA_UTIL_ERROR_INSTANCE_IN_USE (0x0305).
 *
 * Hardware (bench-verified):
 *   I2C0: SDA = GP20, SCL = GP21, 100 kHz (the vendor stack negotiates
 *         up to 400 kHz during the application open)
 *   RST:  GP22, active low (VDD is hardwired to 3.3 V — warm resets only)
 */

#include "pico_optiga/optiga.h"

#include <stdbool.h>
#include <string.h>

#include "pico/critical_section.h"
#include "pico/stdlib.h"
#include "pico/time.h"

#include "hardware/gpio.h"
#include "hardware/i2c.h"

#include "optiga_util.h"
#include "optiga_crypt.h"
/* ifx_i2c_config.h: the presentation-layer context (ifx_i2c_context_0,
 * a public vendor symbol) — referenced by the deinit session wipe below
 * (shielded builds only; the header resolves in both). */
#include "ifx_i2c_config.h"
#include "pal_os_datastore.h"
#include "pal_os_event.h"

#include "optiga_status.h"

/* ---------------------------------------------------------------------
 * Hardware configuration
 * ------------------------------------------------------------------- */

#define OPTIGA_I2C          (i2c0)
#define OPTIGA_I2C_SDA_PIN  20u
#define OPTIGA_I2C_SCL_PIN  21u
#define OPTIGA_I2C_HZ       100000u
#define OPTIGA_RST_PIN      22u
#define TRUSTM_I2C_ADDR     0x30u  /* factory default 7-bit address */

/* Warm reset (datasheet 5.1.4.2, Table 14): RST low 10 µs…2.5 ms (we
 * use 1 ms); first transmission only >= tSTARTUP (15-20 ms) after the
 * rising edge. */
#define OPTIGA_RST_PULSE_MS  1u
#define OPTIGA_RST_SETTLE_MS 25u

/* Raw registry access (datasheet Table 20/24): GUARD_TIME >= 50 µs
 * between consecutive accesses (we use 100 µs); the chip NAKs its
 * address while busy/idle, so retry on a tight cadence. */
#define OPTIGA_GUARD_TIME_US      100u
#define OPTIGA_REG_READ_RETRIES   5u
#define OPTIGA_REG_RETRY_DELAY_MS 50u

/* Timeout for one synchronous operation. The open (reset sequence +
 * IFX negotiation) completes in well under a second on the bench; 2 s
 * is a large margin for a dead or slow bus. */
#define OPTIGA_OP_TIMEOUT_MS 2000u

/* Data object IDs (SRM, "Common data objects with TAG's and AC's"). */
#define OID_GLOBAL_LIFECYCLE_STATE 0xE0C0u  /* 1 byte: LcsG */
#define OID_COPROCESSOR_UID        0xE0C2u  /* 27 bytes: unique ID + build info */
#define OID_PLATFORM_BINDING_SECRET 0xE140u /* 64 bytes: shielded-connection
                                               pre-shared secret */

/* IFX I2C registry (datasheet Table 20). */
#define REG_I2C_STATE 0x82u  /* 4 bytes, RO: state + response data length */

/* ---------------------------------------------------------------------
 * State (one chip, one instance — static, no per-call allocation)
 * ------------------------------------------------------------------- */

static optiga_util_t *g_util = NULL;
static optiga_crypt_t *g_crypt = NULL;
static volatile optiga_lib_status_t g_status = OPTIGA_LIB_SUCCESS;
static bool g_inited = false;
static bool g_app_open = false;
static bool g_op_inflight = false;
static pico_optiga_protection_mode_t g_protection_mode =
    PICO_OPTIGA_PROTECTION_DEFAULT;
static critical_section_t g_cs;
static bool g_cs_inited = false;

/* Completion callback shared by the util and crypt instances: both drive
 * the same optiga_cmd scheduler and one-shot event slot, and we run one
 * operation at a time (op_begin/op_end), so a single g_status is enough. */
static void op_callback(void *context, optiga_lib_status_t return_status) {
    (void)context;
    g_status = return_status;
}

/* ---------------------------------------------------------------------
 * Synchronous wait helpers
 * ------------------------------------------------------------------- */

/*
 * Pump the stack's one-shot chain until the completion callback has
 * fired, or the timeout expires. Returns PICO_OPTIGA_OK on completion,
 * PICO_OPTIGA_ETIMEOUT if the chip does not finish in time.
 *
 * The ~1 ms cadence matches the stack's own PL_POLLING_INVERVAL_US.
 * (pico-sdk 2.x has no time_reached(); a deadline is reached when
 * absolute_time_diff_us(deadline, now) >= 0, as in pal_os_event.c.)
 */
static int pump_until_complete(uint32_t timeout_ms) {
    absolute_time_t deadline = make_timeout_time_ms(timeout_ms);
    while (OPTIGA_LIB_BUSY == g_status) {
        if (absolute_time_diff_us(deadline, get_absolute_time()) >= 0) {
            return PICO_OPTIGA_ETIMEOUT;
        }
        pal_os_event_trigger_registered_callback();
        sleep_ms(1);
    }
    return PICO_OPTIGA_OK;
}

/*
 * Await the outcome of an asynchronous util call. `issued` is the
 * return value of the util API: OPTIGA_LIB_SUCCESS means "accepted, in
 * flight" (pump until the completion callback fires); anything else is
 * a synchronous error the callback will not supersede. Returns a
 * pico_optiga error code.
 */
static int await_result(optiga_lib_status_t issued) {
    if (OPTIGA_LIB_SUCCESS == issued) {
        int rc = pump_until_complete(OPTIGA_OP_TIMEOUT_MS);
        if (PICO_OPTIGA_OK != rc) {
            return rc;
        }
    }
    return pico_optiga_map_status(g_status);
}

/*
 * Apply the session protection mode to both instances. The vendor resets
 * an instance's protection level to the config default (FULL) after EVERY
 * service-layer call (optiga_util_reset_protection_level /
 * optiga_crypt_reset_protection_level),
 * so the level must be (re-)established per operation - and per vendor call
 * inside any wrapper that issues more than one (bench finding 2026-12-10:
 * get_info's second read ran at FULL and the PRL attempted a handshake with
 * no secret stored -> 0x0107). Both directions are set explicitly here: the
 * reset target is documented inconsistently (optiga_util.h says
 * NO_PROTECTION, the pico config header says the config default). DEFAULT
 * pins the FULL default; PLAIN is the pairing flow's per-operation
 * NO_PROTECTION. Functions that set the level per internal call (init,
 * handshake_test, shield_status, advance_lcso) override this for their
 * internal calls. In a plain build the SET macros compile away to nothing
 * (every call is plain there anyway).
 */
static void apply_protection_latch(void) {
    if (PICO_OPTIGA_PROTECTION_PLAIN == g_protection_mode) {
        OPTIGA_UTIL_SET_COMMS_PROTECTION_LEVEL(g_util,
                                               OPTIGA_COMMS_NO_PROTECTION);
        OPTIGA_CRYPT_SET_COMMS_PROTECTION_LEVEL(g_crypt,
                                                OPTIGA_COMMS_NO_PROTECTION);
    } else {
        OPTIGA_UTIL_SET_COMMS_PROTECTION_LEVEL(g_util,
                                               OPTIGA_COMMS_FULL_PROTECTION);
        OPTIGA_CRYPT_SET_COMMS_PROTECTION_LEVEL(g_crypt,
                                                OPTIGA_COMMS_FULL_PROTECTION);
    }
}

/*
 * Re-entrancy guard: mark an operation in flight. Not thread-safe by
 * design (single core, no OS); the critical section is cheap insurance
 * for a future FreeRTOS port — it makes the check-and-set atomic, and
 * a task entering while the pump runs gets PICO_OPTIGA_EBUSY. The pump
 * itself is *not* held under the section (it blocks for up to the
 * timeout).
 */
static int op_begin(void) {
    /* Fast path without the lock: the section is only initialized once
     * pico_optiga_init() has run. */
    if (!g_inited) {
        return PICO_OPTIGA_ENOTINIT;
    }
    critical_section_enter_blocking(&g_cs);
    if (!g_inited) {  /* re-check under the lock */
        critical_section_exit(&g_cs);
        return PICO_OPTIGA_ENOTINIT;
    }
    if (g_op_inflight) {
        critical_section_exit(&g_cs);
        return PICO_OPTIGA_EBUSY;
    }
    g_op_inflight = true;
    critical_section_exit(&g_cs);
    apply_protection_latch();
    return PICO_OPTIGA_OK;
}

static void op_end(void) {
    critical_section_enter_blocking(&g_cs);
    g_op_inflight = false;
    critical_section_exit(&g_cs);
}

uint16_t pico_optiga_last_status(void) {
    return (uint16_t)g_status;
}

int pico_optiga_set_protection_mode(pico_optiga_protection_mode_t mode) {
    if ((mode != PICO_OPTIGA_PROTECTION_DEFAULT) &&
        (mode != PICO_OPTIGA_PROTECTION_PLAIN)) {
        return PICO_OPTIGA_EINVAL;
    }
    g_protection_mode = mode;
    /* Applied per call by the operation guard (op_begin), so the change
     * takes effect on the next operation and is restored just as
     * deterministically. No effect on the internal per-call levels of
     * init / handshake_test / shield_status / advance_lcso. In a plain
     * (non-shielded) build this is a no-op that reports OK: every call
     * is already unprotected there. */
    return PICO_OPTIGA_OK;
}

/* ---------------------------------------------------------------------
 * Lifecycle
 * ------------------------------------------------------------------- */

int pico_optiga_init(void) {
    if (g_inited) {
        return PICO_OPTIGA_OK;
    }

    /* Assign the spin lock for the operation guard (pico-sdk 2.x).
     *
     * Claim-once: the lock comes from the SDK's exclusive-claim pool
     * (8 spin locks on RP2350) and pico_optiga_deinit() never releases
     * it — the guard is reserved for the lifetime of the device, so
     * op_begin()/op_end() stay usable across init/deinit cycles.
     * Re-initialising per command would otherwise exhaust the pool and
     * panic the next claimant ("No spinlocks are available"). */
    if (!g_cs_inited) {
        critical_section_init(&g_cs);
        g_cs_inited = true;
    }

    /* 1. RST pin: drive high *before* enabling the output driver — the
     *    RP2350 GPIO OUT register defaults to 0, so a plain
     *    gpio_set_dir(OUT) would emit a low spike on RST at boot. */
    gpio_init(OPTIGA_RST_PIN);
    gpio_put(OPTIGA_RST_PIN, 1);
    gpio_set_dir(OPTIGA_RST_PIN, GPIO_OUT);

    /* 2. Warm reset with the bus idle (SDA/SCL as pulled-up inputs):
     *    clears any busy state left by a previous run. The vendor open
     *    below performs its own reset sequence; this one guarantees a
     *    clean start for the I2C bring-up and for pico_optiga_probe(). */
    gpio_pull_up(OPTIGA_I2C_SDA_PIN);
    gpio_pull_up(OPTIGA_I2C_SCL_PIN);
    sleep_ms(1);
    gpio_put(OPTIGA_RST_PIN, 0);
    sleep_ms(OPTIGA_RST_PULSE_MS);
    gpio_put(OPTIGA_RST_PIN, 1);
    sleep_ms(OPTIGA_RST_SETTLE_MS);

    /* 3. I2C0 on GP20/GP21 @ 100 kHz (weak internal pull-ups as a
     *    safety net; the module carries external pull-ups). */
    i2c_init(OPTIGA_I2C, OPTIGA_I2C_HZ);
    gpio_set_function(OPTIGA_I2C_SDA_PIN, GPIO_FUNC_I2C);
    gpio_set_function(OPTIGA_I2C_SCL_PIN, GPIO_FUNC_I2C);
    gpio_pull_up(OPTIGA_I2C_SDA_PIN);
    gpio_pull_up(OPTIGA_I2C_SCL_PIN);

    /* 4. The util and crypt instances (each heap-allocated once by the
     *    vendor; static for the lifetime of the process). Both share the
     *    one optiga_cmd scheduler and PAL event slot, so creating the
     *    crypt instance here has no bus side effect. */
    g_util = optiga_util_create(0, op_callback, NULL);
    if (NULL == g_util) {
        return PICO_OPTIGA_EIO;
    }
    g_crypt = optiga_crypt_create(0, op_callback, NULL);
    if (NULL == g_crypt) {
        (void)optiga_util_destroy(g_util);
        g_util = NULL;
        return PICO_OPTIGA_EIO;
    }

    g_inited = true;

#ifdef OPTIGA_COMMS_SHIELDED_CONNECTION
    /* 5. Shielded connection.
     *
     * Make the default protection level explicit on both instances.
     * Redundant with the config default (the instances inherit it at
     * creation), but this is where per-instance policy would live.
     *
     * Unpaired-state check, first half: no local secret => the chip
     * is unpaired by definition. Report it WITHOUT touching the bus (the
     * caller keeps FIDO2/vault disabled; the pairing flow is the
     * remedy). */
    OPTIGA_UTIL_SET_COMMS_PROTECTION_LEVEL(g_util, OPTIGA_COMMS_FULL_PROTECTION);
    OPTIGA_CRYPT_SET_COMMS_PROTECTION_LEVEL(g_crypt, OPTIGA_COMMS_FULL_PROTECTION);

    uint8_t secret[OPTIGA_SHARED_SECRET_MAX_LENGTH];
    uint16_t secret_len = sizeof(secret);
    if (PAL_STATUS_SUCCESS !=
        pal_os_datastore_read(OPTIGA_PLATFORM_BINDING_SHARED_SECRET_ID,
                              secret, &secret_len)) {
        return PICO_OPTIGA_EUNPAIRED;
    }

    /* Unpaired-state check, second half: determine the chip's pairing
     * state with a PLAIN open + metadata read. The IFX open/close are not access-conditioned,
     * and 0xE140 is readable while the chip is unpaired; once the LcsO
     * is operational the factory Read AC (tag D0, LcsO-based) denies the
     * plain read — which itself proves pairing. A plain open also works
     * on a paired chip, so this sequence is safe in every chip state.
     * (The protection level is set explicitly for clarity.) */
    OPTIGA_UTIL_SET_COMMS_PROTECTION_LEVEL(g_util, OPTIGA_COMMS_NO_PROTECTION);
    g_status = OPTIGA_LIB_BUSY;
    int rc = await_result(optiga_util_open_application(g_util, 0));
    g_app_open = (PICO_OPTIGA_OK == rc);
    if (PICO_OPTIGA_OK != rc) {
        return rc;
    }

    /* The open above reset the level to the config default (FULL) on
     * return - re-establish PLAIN for the metadata read so the
     * unpaired-state check is genuinely bus-plain (bench finding 2026-12-10: the vendor
     * resets after every service-layer call). */
    OPTIGA_UTIL_SET_COMMS_PROTECTION_LEVEL(g_util, OPTIGA_COMMS_NO_PROTECTION);
    uint8_t metadata[44];
    uint16_t metadata_len = sizeof(metadata);
    g_status = OPTIGA_LIB_BUSY;
    int mrc = await_result(
        optiga_util_read_metadata(g_util, OID_PLATFORM_BINDING_SECRET,
                                  metadata, &metadata_len));
    if (PICO_OPTIGA_OK == mrc && (metadata_len >= 5u) &&
        (metadata[4] < 0x07u)) {
        /* LcsO below operational: the chip holds no valid pairing. */
        g_status = OPTIGA_LIB_BUSY;
        (void)await_result(optiga_util_close_application(g_util, 0));
        g_app_open = false;
        return PICO_OPTIGA_EUNPAIRED;
    }
    /* mrc != OK: the plain read was denied (the chip is paired) or failed
     * for a bus reason — the handshake below is the judge. */

    /* Establish the shielded connection: the next PROTECTED transceive
     * runs the PRL handshake inline (HELLO -> TLS-PRF key setup ->
     * FINISHED) before its APDU. The UID read is the vehicle (it is also
     * the input for chip authentication, when that lands). A secret
     * mismatch surfaces as 0x0107 -> PICO_OPTIGA_EHANDSHAKE. */
    OPTIGA_UTIL_SET_COMMS_PROTECTION_LEVEL(g_util, OPTIGA_COMMS_FULL_PROTECTION);
    uint8_t uid[27];
    uint16_t uid_len = sizeof(uid);
    g_status = OPTIGA_LIB_BUSY;
    rc = await_result(optiga_util_read_data(g_util, OID_COPROCESSOR_UID, 0,
                                            uid, &uid_len));
    return rc;
#else
    /* 5. Open the application: vendor reset sequence (2 ms RST + 12 ms
     *    startup) + IFX I2C negotiation. On failure the instance stays
     *    created — probe() and deinit() remain usable. */
    g_status = OPTIGA_LIB_BUSY;
    int rc = await_result(optiga_util_open_application(g_util, 0));
    g_app_open = (PICO_OPTIGA_OK == rc);
    return rc;
#endif
}

int pico_optiga_deinit(void) {
    if (!g_inited) {
        return PICO_OPTIGA_OK;
    }

    /* Serialized like every public call: take the op-guard slot, so the
     * teardown cannot race an in-flight transceive from another task.
     * EBUSY while an op is in flight — the caller retries (the same
     * contract every guarded call documents). op_begin also re-applies
     * the protection latch, so the close below runs under the session's
     * mode rather than whatever residual level the vendor left. */
    int rc = op_begin();
    if (PICO_OPTIGA_OK != rc) {
        return rc;
    }

    if (NULL != g_util) {
        /* Best-effort close; only attempted when the open completed,
         * so a timed-out open is not stacked with a close command. */
        if (g_app_open) {
            g_status = OPTIGA_LIB_BUSY;
            (void)await_result(optiga_util_close_application(g_util, 0));
        }
        (void)optiga_util_destroy(g_util);
        g_util = NULL;
    }
    if (NULL != g_crypt) {
        (void)optiga_crypt_destroy(g_crypt);
        g_crypt = NULL;
    }

#ifdef OPTIGA_COMMS_SHIELDED_CONNECTION
    /* Session-state wipe. The presentation-layer context is a vendor
     * STATIC (ifx_i2c_context_0), and neither the instance destroy nor
     * close-application clears it: without this, the session key would
     * sit in .bss until the next handshake overwrote it, and "deinit
     * leaves no session key material in RAM" would be false. The field
     * lists mirror the vendor's own canonical clears
     * (CLEAR_SESSION_CONTEXT / CLEAR_SAVED_SESSION_CONTEXT in
     * ifx_i2c_presentation_layer.c), so the context lands in exactly
     * the state the stack itself leaves after clearing a session. Runs
     * after close-application — the last transceive that uses the
     * session — and before the state flips, under the op-guard slot,
     * so nothing can transceive in between. PRL_STATE_IDLE (0x01) is
     * private to that vendor file; mirrored here. */
    {
        ifx_i2c_prl_t *prl = &ifx_i2c_context_0.prl;
        memset(prl->session_key, 0, sizeof(prl->session_key));
        prl->master_sequence_number = 0;
        prl->slave_sequence_number = 0;
        prl->save_slave_sequence_number = 0;
        prl->decryption_failure_counter = 0;
        prl->data_retransmit_counter = 0;
        prl->trans_repeat_status = 0;
        prl->state = 0x01; /* PRL_STATE_IDLE */

        ifx_i2c_prl_manage_context_t *saved = &prl->prl_saved_ctx;
        memset(saved->session_key, 0, sizeof(saved->session_key));
        saved->master_sequence_number = 0;
        saved->negotiation_state = 0;
        saved->save_slave_sequence_number = 0;
        saved->decryption_failure_counter = 0;
        saved->data_retransmit_counter = 0;
        saved->stored_context_flag = 0;
    }
#endif

    g_app_open = false;
    g_inited = false;
    op_end();
    /* g_cs is deliberately left claimed: its spin lock is a once-only
     * reservation for the lifetime of the device (see the claim-once
     * guard in pico_optiga_init). */
    i2c_deinit(OPTIGA_I2C);
    return PICO_OPTIGA_OK;
}

int pico_optiga_handshake_test(void) {
#ifdef OPTIGA_COMMS_SHIELDED_CONNECTION
    int rc = op_begin();
    if (PICO_OPTIGA_OK != rc) {
        return rc;
    }

    /* The shared secret must be stored (0x11) — there is nothing to
     * handshake with otherwise. */
    uint8_t secret[OPTIGA_SHARED_SECRET_MAX_LENGTH];
    uint16_t secret_len = sizeof(secret);
    if (PAL_STATUS_SUCCESS !=
        pal_os_datastore_read(OPTIGA_PLATFORM_BINDING_SHARED_SECRET_ID,
                              secret, &secret_len)) {
        op_end();
        return PICO_OPTIGA_EUNPAIRED;
    }

    /* Open the application plainly if needed (the open itself does not
     * handshake; the protection level resets to the FULL default after). */
    if (!g_app_open) {
        OPTIGA_UTIL_SET_COMMS_PROTECTION_LEVEL(g_util, OPTIGA_COMMS_NO_PROTECTION);
        g_status = OPTIGA_LIB_BUSY;
        rc = await_result(optiga_util_open_application(g_util, 0));
        g_app_open = (PICO_OPTIGA_OK == rc);
        if (PICO_OPTIGA_OK != rc) {
            op_end();
            return rc;
        }
    }

    /* One PROTECTED read: the presentation layer runs the handshake inline
     * (HELLO -> TLS-PRF -> FINISHED) before the APDU. A secret mismatch
     * surfaces as 0x0107 -> PICO_OPTIGA_EHANDSHAKE. No chip write. */
    OPTIGA_UTIL_SET_COMMS_PROTECTION_LEVEL(g_util, OPTIGA_COMMS_FULL_PROTECTION);
    uint8_t uid[27];
    uint16_t uid_len = sizeof(uid);
    g_status = OPTIGA_LIB_BUSY;
    rc = await_result(optiga_util_read_data(g_util, OID_COPROCESSOR_UID, 0,
                                            uid, &uid_len));
    op_end();
    return rc;
#else
    return PICO_OPTIGA_EINVAL;  /* no shielded connection in this build */
#endif
}

/* ---------------------------------------------------------------------
 * Diagnostics
 * ------------------------------------------------------------------- */

/*
 * Read an IFX I2C registry register: write the register address, then
 * read the data (datasheet Appendix A.2.1.1). Retries on NAK /
 * all-0xFF (chip not ready, transient bus state). Returns 0 on success.
 */
static int reg_read(uint8_t reg, uint8_t *buf, size_t len) {
    for (uint32_t attempt = 1; attempt <= OPTIGA_REG_READ_RETRIES; attempt++) {
        sleep_us(OPTIGA_GUARD_TIME_US);
        /* Pico SDK: the blocking calls return the number of bytes
         * transferred on success; negative = address NAK / timeout. */
        if (i2c_write_blocking(OPTIGA_I2C, TRUSTM_I2C_ADDR, &reg, 1, false) < 0) {
            sleep_ms(OPTIGA_REG_RETRY_DELAY_MS);
            continue;
        }
        sleep_us(OPTIGA_GUARD_TIME_US);
        if (i2c_read_blocking(OPTIGA_I2C, TRUSTM_I2C_ADDR, buf, len, false) < 0) {
            sleep_ms(OPTIGA_REG_RETRY_DELAY_MS);
            continue;
        }
        /* All-0xFF means the bus floated (NAK) — treat as a failed read. */
        int all_ff = 1;
        for (size_t i = 0; i < len; i++) {
            if (buf[i] != 0xFFu) {
                all_ff = 0;
                break;
            }
        }
        if (!all_ff) {
            return 0;
        }
        sleep_ms(OPTIGA_REG_RETRY_DELAY_MS);
    }
    return -1;
}

int pico_optiga_probe(void) {
    if (!g_inited) {
        return PICO_OPTIGA_ENOTINIT;
    }
    uint8_t state[4] = {0};
    if (0 != reg_read(REG_I2C_STATE, state, sizeof(state))) {
        return PICO_OPTIGA_ENODEV;
    }
    return PICO_OPTIGA_OK;
}

/* ---------------------------------------------------------------------
 * Identity
 * ------------------------------------------------------------------- */

static uint16_t read_le16(const uint8_t *p) {
    return (uint16_t)(p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t read_le32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

/* Fill the decoded UID fields (SRM "Coprocessor UID OPTIGA Trust M
 * Family" table; multi-byte integers are little-endian). */
static void decode_uid(pico_optiga_info_t *info) {
    const uint8_t *u = info->uid;
    info->cim_id = u[0];
    info->platform_id = u[1];
    info->model_id = u[2];
    info->rom_code = read_le16(&u[3]);
    memcpy(info->chip_type, &u[5], sizeof(info->chip_type));
    memcpy(info->batch_number, &u[11], sizeof(info->batch_number));
    info->wafer_pos_x = read_le16(&u[17]);
    info->wafer_pos_y = read_le16(&u[19]);
    info->fw_identifier = read_le32(&u[21]);
    memcpy(info->esw_build, &u[25], sizeof(info->esw_build));
}

/* ---------------------------------------------------------------------
 * Data objects
 * ------------------------------------------------------------------- */

/* Core read; the caller holds the operation guard (op_begin/op_end). */
static int read_data_obj_impl(uint16_t oid, uint8_t *buf, size_t len,
                              size_t *out_len) {
    uint16_t length = (uint16_t)len;
    g_status = OPTIGA_LIB_BUSY;
    int rc = await_result(optiga_util_read_data(g_util, oid, 0, buf, &length));
    *out_len = (PICO_OPTIGA_OK == rc) ? (size_t)length : 0u;
    return rc;
}

int pico_optiga_shield_status(pico_optiga_shield_status_t *out) {
#ifdef OPTIGA_COMMS_SHIELDED_CONNECTION
    if (NULL == out) {
        return PICO_OPTIGA_EINVAL;
    }
    int rc = op_begin();
    if (PICO_OPTIGA_OK != rc) {
        return rc;
    }

    out->secret_present = false;
    out->secret_len = 0u;
    out->open_ok = false;
    out->lcsG = 0xFFu;
    out->lcsO_known = false;
    out->lcsO = 0u;
    out->paired = false;
    out->metadata_len = 0u;
    for (unsigned i = 0u; i < sizeof(out->metadata); i++) {
        out->metadata[i] = 0u;
    }

    /* 1. Local secret presence (datastore 0x11 -> /shield_secret). */
    uint8_t secret[OPTIGA_SHARED_SECRET_MAX_LENGTH];
    uint16_t secret_len = sizeof(secret);
    if (PAL_STATUS_SUCCESS ==
        pal_os_datastore_read(OPTIGA_PLATFORM_BINDING_SHARED_SECRET_ID,
                              secret, &secret_len)) {
        out->secret_present = true;
        out->secret_len = secret_len;
    }

    /* 2. Plain open if needed (NO_PROTECTION - no handshake). */
    if (!g_app_open) {
        OPTIGA_UTIL_SET_COMMS_PROTECTION_LEVEL(g_util, OPTIGA_COMMS_NO_PROTECTION);
        g_status = OPTIGA_LIB_BUSY;
        rc = await_result(optiga_util_open_application(g_util, 0));
        g_app_open = (PICO_OPTIGA_OK == rc);
    }
    out->open_ok = g_app_open;
    if (!g_app_open) {
        op_end();
        return PICO_OPTIGA_OK;  /* report what we have; the open failed */
    }

    /* 3. LcsG (0xE0C0, 1 byte, Read AC = ALW - always readable). PLAIN. */
    OPTIGA_UTIL_SET_COMMS_PROTECTION_LEVEL(g_util, OPTIGA_COMMS_NO_PROTECTION);
    uint8_t lcsG = 0xFFu;
    size_t lcsG_len = 1u;
    rc = read_data_obj_impl(OID_GLOBAL_LIFECYCLE_STATE, &lcsG, 1u, &lcsG_len);
    if (PICO_OPTIGA_OK == rc) {
        out->lcsG = lcsG;
    }

    /* 4. 0xE140 metadata (44 B) - readable while unpaired. A denied
     *    plain read (the factory LcsO-based Read AC, tag D0) is itself
     *    proof of pairing. */
    OPTIGA_UTIL_SET_COMMS_PROTECTION_LEVEL(g_util, OPTIGA_COMMS_NO_PROTECTION);
    uint8_t metadata[44];
    uint16_t metadata_len = sizeof(metadata);
    g_status = OPTIGA_LIB_BUSY;
    rc = await_result(optiga_util_read_metadata(g_util, OID_PLATFORM_BINDING_SECRET,
                                                metadata, &metadata_len));
    if ((PICO_OPTIGA_OK == rc) && (metadata_len >= 5u)) {
        out->lcsO_known = true;
        out->lcsO = metadata[4];
        out->paired = (metadata[4] >= 0x07u);
        out->metadata_len = metadata_len;
        memcpy(out->metadata, metadata, metadata_len);
    } else {
        /* Denied (the chip is paired) or a bus fault: treat as paired -
         * the denial of the unpaired-only read is the pairing signal. */
        out->paired = true;
    }

    op_end();
    return PICO_OPTIGA_OK;
#else
    (void)out;
    return PICO_OPTIGA_EINVAL;  /* no shielded connection in this build */
#endif
}

int pico_optiga_read_data_obj(uint16_t oid, uint8_t *buf, size_t len,
                              size_t *out_len) {
    if ((NULL == buf) || (0 == len) || (NULL == out_len) ||
        (len > 0xFFFFu)) {
        return PICO_OPTIGA_EINVAL;
    }
    int rc = op_begin();
    if (PICO_OPTIGA_OK != rc) {
        return rc;
    }
    rc = read_data_obj_impl(oid, buf, len, out_len);
    op_end();
    return rc;
}

int pico_optiga_write_data_obj(uint16_t oid, pico_optiga_write_mode_t mode,
                               const uint8_t *buf, size_t len) {
    if ((NULL == buf) || (0 == len) || (len > 0xFFFFu) ||
        ((uint32_t)mode > (uint32_t)PICO_OPTIGA_ERASE_AND_WRITE)) {
        return PICO_OPTIGA_EINVAL;
    }
    uint8_t wtype = (PICO_OPTIGA_ERASE_AND_WRITE == mode)
                        ? OPTIGA_UTIL_ERASE_AND_WRITE
                        : OPTIGA_UTIL_WRITE_ONLY;
    int rc = op_begin();
    if (PICO_OPTIGA_OK != rc) {
        return rc;
    }
    g_status = OPTIGA_LIB_BUSY;
    rc = await_result(optiga_util_write_data(g_util, oid, wtype, 0, buf,
                                             (uint16_t)len));
    op_end();
    return rc;
}

/* Core metadata read; the caller holds the operation guard. */
static int read_metadata_impl(uint16_t oid, uint8_t *buf, size_t len,
                              size_t *out_len) {
    uint16_t length = (uint16_t)len;
    g_status = OPTIGA_LIB_BUSY;
    int rc = await_result(optiga_util_read_metadata(g_util, oid, buf, &length));
    *out_len = (PICO_OPTIGA_OK == rc) ? (size_t)length : 0u;
    return rc;
}

static int write_metadata_impl(uint16_t oid, const uint8_t *buf, size_t len) {
    g_status = OPTIGA_LIB_BUSY;
    return await_result(optiga_util_write_metadata(g_util, oid, buf,
                                                   (uint8_t)len));
}

int pico_optiga_read_metadata(uint16_t oid, uint8_t *buf, size_t len,
                              size_t *out_len) {
    if ((NULL == buf) || (0 == len) || (NULL == out_len) ||
        (len > 0xFFFFu)) {
        return PICO_OPTIGA_EINVAL;
    }
    int rc = op_begin();
    if (PICO_OPTIGA_OK != rc) {
        return rc;
    }
    rc = read_metadata_impl(oid, buf, len, out_len);
    op_end();
    return rc;
}

int pico_optiga_write_metadata(uint16_t oid, const uint8_t *buf, size_t len) {
    /* The vendor API takes a uint8_t length, so the metadata blob is capped at
     * 255 bytes. The write is a TLV delta: only the tags present in `buf` are
     * updated; the rest of the object's metadata is left untouched. */
    if ((NULL == buf) || (0u == len) || (len > 0xFFu)) {
        return PICO_OPTIGA_EINVAL;
    }
    int rc = op_begin();
    if (PICO_OPTIGA_OK != rc) {
        return rc;
    }
    rc = write_metadata_impl(oid, buf, len);
    op_end();
    return rc;
}

/* advance_lcso runs every internal vendor call PLAIN (the pairing lock
 * happens while the chip is unpaired, and the factory Write AC only
 * permits the plain path then). The level resets after each transceive,
 * so it is re-set before every call. No-op in a plain build (the macros
 * compile away; every call is plain there anyway). */
static void lcso_set_plain(void) {
#ifdef OPTIGA_COMMS_SHIELDED_CONNECTION
    OPTIGA_UTIL_SET_COMMS_PROTECTION_LEVEL(g_util,
                                           OPTIGA_COMMS_NO_PROTECTION);
#endif
}

int pico_optiga_advance_lcso(uint16_t oid, uint8_t new_state,
                             pico_optiga_lcso_form_t *form_used,
                             uint8_t *verify_observed) {
    /* Guards: Termination is the only brick-the-chip write and is rejected;
     * the advance must be strictly forward (no regression, no no-op). */
    if ((0x00u == new_state) || (0x0Fu == new_state)) {
        return PICO_OPTIGA_EINVAL;
    }
    if (form_used) {
        *form_used = PICO_OPTIGA_LCSO_FORM_DELTA;
    }
    if (verify_observed) {
        *verify_observed = 0xFFu;
    }

    int rc = op_begin();
    if (PICO_OPTIGA_OK != rc) {
        return rc;
    }

    /* 1. Current state: metadata byte 4 (PLAIN). */
    uint8_t md[64];
    size_t md_len = sizeof(md);
    lcso_set_plain();
    rc = read_metadata_impl(oid, md, sizeof(md), &md_len);
    if (PICO_OPTIGA_OK != rc) {
        op_end();
        return rc;
    }
    if (md_len < 5u) {
        op_end();
        return PICO_OPTIGA_EIO;  /* malformed metadata: do not write blind */
    }
    if ((uint8_t)new_state <= md[4]) {
        op_end();
        return PICO_OPTIGA_EINVAL;  /* regression or no-op: refused */
    }

    /* 2. Preferred form: the single-tag delta. The write_metadata blob
     *    format requires the 0x20 container header, so the wire form is
     *    20 03 C0 01 <state> (5 bytes). Atomic per APDU: a refused
     *    write changes nothing. */
    const uint8_t delta[5] = { 0x20u, 0x03u, 0xC0u, 0x01u, new_state };
    lcso_set_plain();
    rc = write_metadata_impl(oid, delta, sizeof(delta));
    if (PICO_OPTIGA_OK == rc) {
        if (form_used) {
            *form_used = PICO_OPTIGA_LCSO_FORM_DELTA;
        }
    } else {
        /* 3. Fallback: full read-modify-write. Re-read first: the delta
         *    attempt failed, but a timed-out write leaves the state
         *    unknown, so the fresh read is the truth. */
        uint8_t md2[64];
        size_t md2_len = sizeof(md2);
        lcso_set_plain();
        const int rrc = read_metadata_impl(oid, md2, sizeof(md2), &md2_len);
        if ((PICO_OPTIGA_OK != rrc) || (md2_len < 5u) || (md2_len > 0xFFu)) {
            op_end();
            return (PICO_OPTIGA_OK == rrc) ? PICO_OPTIGA_EIO : rrc;
        }
        md2[4] = new_state;
        lcso_set_plain();
        rc = write_metadata_impl(oid, md2, md2_len);
        if (PICO_OPTIGA_OK == rc) {
            if (form_used) {
                *form_used = PICO_OPTIGA_LCSO_FORM_FULL;
            }
        }
    }

    /* 4. Best-effort verification: re-read and report byte 4. The write
     *    result above is the authority (the flip is one-way); the
     *    verification read itself can be denied once the new ACs are in
     *    force, which does NOT change the return value. */
    if (PICO_OPTIGA_OK == rc) {
        uint8_t md3[64];
        size_t md3_len = sizeof(md3);
        lcso_set_plain();
        if ((PICO_OPTIGA_OK == read_metadata_impl(oid, md3, sizeof(md3),
                                                  &md3_len)) &&
            (md3_len >= 5u) && (NULL != verify_observed)) {
            *verify_observed = md3[4];
        }
    }

    op_end();
    return rc;
}

int pico_optiga_get_random(uint8_t *buf, size_t len) {
    /* The chip generates 8..256 bytes per call. */
    if ((NULL == buf) || (len < 8u) || (len > 256u)) {
        return PICO_OPTIGA_EINVAL;
    }
    int rc = op_begin();
    if (PICO_OPTIGA_OK != rc) {
        return rc;
    }
    g_status = OPTIGA_LIB_BUSY;
    rc = await_result(optiga_crypt_random(g_crypt, OPTIGA_RNG_TYPE_TRNG, buf,
                                          (uint16_t)len));
    op_end();
    return rc;
}

/* ---------------------------------------------------------------------
 * Crypto (ECC / ECDSA)
 * ------------------------------------------------------------------- */

/*
 * Keygen / sign / verify all run on g_crypt, which shares the same
 * optiga_cmd scheduler and one-shot event slot as g_util (see op_callback).
 * The private key is always kept on the chip (export_private_key = FALSE);
 * only the public key and signatures cross to the host.
 */
int pico_optiga_ecc_gen_keypair(uint16_t oid, uint8_t curve, uint8_t usage,
                                uint8_t *pub, size_t pub_cap,
                                size_t *out_pub_len) {
    if ((NULL == pub) || (0u == pub_cap) || (NULL == out_pub_len) ||
        (pub_cap > 0xFFFFu)) {
        return PICO_OPTIGA_EINVAL;
    }
    int rc = op_begin();
    if (PICO_OPTIGA_OK != rc) {
        return rc;
    }
    optiga_key_id_t key_id = (optiga_key_id_t)oid;
    /*
     * The chip's GEN_KEYPAIR response TLV carries a 4-byte header
     * (key-type byte + 16-bit key size + uncompressed-point prefix 0x04)
     * in front of the 64-byte P-256 X||Y, so the response is 68 bytes.
     * The cmd layer rejects the response if the reported length exceeds the
     * caller's buffer (0x0204 OPTIGA_CMD_ERROR_MEMORY_INSUFFICIENT), so we
     * stage the response in a larger internal buffer and copy it (header
     * intact) to the caller. Callers strip the 4-byte header
     * (FIDO_OPTIGA_PUB_HEADER) to recover the 64-byte point.
     */
    uint8_t tmp[72];
    uint16_t tmp_len = (uint16_t)sizeof(tmp);
    g_status = OPTIGA_LIB_BUSY;
    rc = await_result(optiga_crypt_ecc_generate_keypair(g_crypt,
                                                        (optiga_ecc_curve_t)curve,
                                                        usage, FALSE, &key_id,
                                                        tmp, &tmp_len));
    if (PICO_OPTIGA_OK == rc) {
        size_t out_len = (size_t)tmp_len;
        if (out_len > pub_cap) {
            rc = PICO_OPTIGA_EINVAL;
        } else {
            memcpy(pub, tmp, out_len);
            *out_pub_len = out_len;
        }
    }
    op_end();
    return rc;
}

int pico_optiga_ecdsa_sign(uint16_t oid, const uint8_t *digest,
                           size_t digest_len, uint8_t *sig, size_t sig_cap,
                           size_t *out_sig_len) {
    if ((NULL == digest) || (0u == digest_len) || (digest_len > 0xFFu) ||
        (NULL == sig) || (0u == sig_cap) || (NULL == out_sig_len) ||
        (sig_cap > 0xFFFFu)) {
        return PICO_OPTIGA_EINVAL;
    }
    int rc = op_begin();
    if (PICO_OPTIGA_OK != rc) {
        return rc;
    }
    optiga_key_id_t key_id = (optiga_key_id_t)oid;
    uint16_t sig_len = (uint16_t)sig_cap;
    g_status = OPTIGA_LIB_BUSY;
    rc = await_result(optiga_crypt_ecdsa_sign(g_crypt, digest,
                                              (uint8_t)digest_len, key_id,
                                              sig, &sig_len));
    if (PICO_OPTIGA_OK == rc) {
        *out_sig_len = (size_t)sig_len;
    }
    op_end();
    return rc;
}

int pico_optiga_ecdsa_verify(const uint8_t *digest, size_t digest_len,
                             const uint8_t *sig, size_t sig_len,
                             const uint8_t *pub, size_t pub_len,
                             uint8_t curve) {
    if ((NULL == digest) || (0u == digest_len) || (digest_len > 0xFFu) ||
        (NULL == sig) || (0u == sig_len) || (sig_len > 0xFFFFu) ||
        (NULL == pub) || (0u == pub_len) || (pub_len > 0xFFFFu)) {
        return PICO_OPTIGA_EINVAL;
    }
    int rc = op_begin();
    if (PICO_OPTIGA_OK != rc) {
        return rc;
    }
    public_key_from_host_t pk;
    pk.public_key = (uint8_t *)pub;  /* verify only reads the key */
    pk.length = (uint16_t)pub_len;
    pk.key_type = curve;
    g_status = OPTIGA_LIB_BUSY;
    rc = await_result(optiga_crypt_ecdsa_verify(g_crypt, digest,
                                                (uint8_t)digest_len, sig,
                                                (uint16_t)sig_len,
                                                OPTIGA_CRYPT_HOST_DATA, &pk));
    op_end();
    return rc;
}

/*
 * RSA sign (RSASSA-PKCS1-v1.5 with SHA-256 — the scheme this project
 * uses; the vendor enum value is fixed here so callers need no vendor
 * header). Runs on g_crypt like the rest; pure crypto — the private
 * key stays on the chip and no state changes.
 */
int pico_optiga_rsa_sign(uint16_t oid, const uint8_t *digest,
                         size_t digest_len, uint8_t *sig, size_t sig_cap,
                         size_t *out_sig_len) {
    if ((NULL == digest) || (0u == digest_len) || (digest_len > 0xFFu) ||
        (NULL == sig) || (0u == sig_cap) || (NULL == out_sig_len) ||
        (sig_cap > 0xFFFFu)) {
        return PICO_OPTIGA_EINVAL;
    }
    int rc = op_begin();
    if (PICO_OPTIGA_OK != rc) {
        return rc;
    }
    optiga_key_id_t key_id = (optiga_key_id_t)oid;
    uint16_t sig_len = (uint16_t)sig_cap;
    g_status = OPTIGA_LIB_BUSY;
    rc = await_result(optiga_crypt_rsa_sign(g_crypt,
                                            OPTIGA_RSASSA_PKCS1_V15_SHA256,
                                            digest, (uint8_t)digest_len,
                                            key_id, sig, &sig_len, 0));
    if (PICO_OPTIGA_OK == rc) {
        *out_sig_len = (size_t)sig_len;
    }
    op_end();
    return rc;
}

/* ---------------------------------------------------------------------
 * Crypto (KDF / agreement / hash / symmetric)
 *
 * All run on g_crypt (same scheduler + one-shot event slot as the rest).
 * Secrets/keys stay on the chip; only digests, derived keys, and shared
 * secrets cross to the host.
 * ------------------------------------------------------------------- */

int pico_optiga_sha256(const uint8_t *data, size_t len, uint8_t out[32]) {
    if ((NULL == data) || (0u == len) || (NULL == out)) {
        return PICO_OPTIGA_EINVAL;
    }
    int rc = op_begin();
    if (PICO_OPTIGA_OK != rc) {
        return rc;
    }
    hash_data_from_host_t hd;
    hd.buffer = data;
    hd.length = (uint32_t)len;
    g_status = OPTIGA_LIB_BUSY;
    rc = await_result(optiga_crypt_hash(g_crypt, OPTIGA_HASH_TYPE_SHA_256,
                                        OPTIGA_CRYPT_HOST_DATA, &hd, out));
    op_end();
    return rc;
}

int pico_optiga_ecdh(uint16_t oid, const uint8_t *pub, size_t pub_len,
                     uint8_t *out, size_t out_cap) {
    if ((NULL == pub) || (0u == pub_len) || (pub_len > 0xFFFFu) ||
        ((NULL != out) && (out_cap < 32u))) {
        return PICO_OPTIGA_EINVAL;
    }
    int rc = op_begin();
    if (PICO_OPTIGA_OK != rc) {
        return rc;
    }
    optiga_key_id_t key_id = (optiga_key_id_t)oid;
    public_key_from_host_t pk;
    pk.public_key = (uint8_t *)pub;  /* ECDH only reads the key */
    pk.length = (uint16_t)pub_len;
    pk.key_type = (uint8_t)OPTIGA_ECC_CURVE_NIST_P_256;
    g_status = OPTIGA_LIB_BUSY;
    rc = await_result(optiga_crypt_ecdh(g_crypt, key_id, &pk,
                                        (NULL != out) ? TRUE : FALSE, out));
    op_end();
    return rc;
}

int pico_optiga_hkdf(uint16_t secret, const uint8_t *salt, size_t salt_len,
                     const uint8_t *info, size_t info_len,
                     uint8_t *out, size_t out_len) {
    if ((NULL == out) || (0u == out_len) || (out_len > 32u) ||
        ((NULL != salt) && (salt_len > 0xFFFFu)) ||
        ((NULL != info) && (info_len > 0xFFFFu))) {
        return PICO_OPTIGA_EINVAL;
    }
    int rc = op_begin();
    if (PICO_OPTIGA_OK != rc) {
        return rc;
    }
    g_status = OPTIGA_LIB_BUSY;
    rc = await_result(optiga_crypt_hkdf(g_crypt, OPTIGA_HKDF_SHA_256, secret,
                                        salt, (uint16_t)salt_len,
                                        info, (uint16_t)info_len,
                                        (uint16_t)out_len, TRUE, out));
    op_end();
    return rc;
}

int pico_optiga_symmetric_generate_key(uint16_t oid, uint8_t key_type,
                                       uint8_t usage, int export_key,
                                       uint8_t *out, size_t out_len) {
    if ((export_key && ((NULL == out) || (0u == out_len))) ||
        (out_len > 0xFFFFu)) {
        return PICO_OPTIGA_EINVAL;
    }
    int rc = op_begin();
    if (PICO_OPTIGA_OK != rc) {
        return rc;
    }
    /* When export_key is FALSE the vendor API returns the generated key's OID
     * through this pointer; when TRUE it receives the exported key bytes. */
    optiga_key_id_t key_id = (optiga_key_id_t)oid;
    g_status = OPTIGA_LIB_BUSY;
    rc = await_result(optiga_crypt_symmetric_generate_key(
                          g_crypt, (optiga_symmetric_key_type_t)key_type, usage,
                          (export_key ? TRUE : FALSE),
                          export_key ? (void *)out : (void *)&key_id));
    op_end();
    return rc;
}

int pico_optiga_symmetric_encrypt(pico_optiga_sym_mode_t mode, uint16_t key_oid,
                                  const uint8_t *plain, size_t plain_len,
                                  const uint8_t *iv, size_t iv_len,
                                  const uint8_t *aad, size_t aad_len,
                                  uint8_t *out, size_t out_cap, size_t *out_len) {
    if ((NULL == plain) || (0u == plain_len) || (NULL == out) ||
        (0u == out_cap) || (NULL == out_len)) {
        return PICO_OPTIGA_EINVAL;
    }
    int rc = op_begin();
    if (PICO_OPTIGA_OK != rc) {
        return rc;
    }
    optiga_key_id_t key_id = (optiga_key_id_t)key_oid;
    uint32_t out_len_u32 = (uint32_t)out_cap;
    g_status = OPTIGA_LIB_BUSY;
    rc = await_result(optiga_crypt_symmetric_encrypt(
                          g_crypt, (optiga_symmetric_encryption_mode_t)mode,
                          key_id, plain, (uint32_t)plain_len,
                          iv, (uint16_t)iv_len, aad, (uint16_t)aad_len,
                          out, &out_len_u32));
    if (PICO_OPTIGA_OK == rc) {
        *out_len = (size_t)out_len_u32;
    }
    op_end();
    return rc;
}

int pico_optiga_symmetric_decrypt(pico_optiga_sym_mode_t mode, uint16_t key_oid,
                                  const uint8_t *cipher, size_t cipher_len,
                                  const uint8_t *iv, size_t iv_len,
                                  const uint8_t *aad, size_t aad_len,
                                  uint8_t *out, size_t out_cap, size_t *out_len) {
    if ((NULL == cipher) || (0u == cipher_len) || (NULL == out) ||
        (0u == out_cap) || (NULL == out_len)) {
        return PICO_OPTIGA_EINVAL;
    }
    int rc = op_begin();
    if (PICO_OPTIGA_OK != rc) {
        return rc;
    }
    optiga_key_id_t key_id = (optiga_key_id_t)key_oid;
    uint32_t out_len_u32 = (uint32_t)out_cap;
    g_status = OPTIGA_LIB_BUSY;
    rc = await_result(optiga_crypt_symmetric_decrypt(
                          g_crypt, (optiga_symmetric_encryption_mode_t)mode,
                          key_id, cipher, (uint32_t)cipher_len,
                          iv, (uint16_t)iv_len, aad, (uint16_t)aad_len,
                          out, &out_len_u32));
    if (PICO_OPTIGA_OK == rc) {
        *out_len = (size_t)out_len_u32;
    }
    op_end();
    return rc;
}

/* Up-counter (e.g. the FIDO2 sync counter). Runs on g_util; a monotonic NVM
 * increment — each call is a write, bounded by endurance. */
int pico_optiga_counter_incr(uint16_t oid, uint8_t amount) {
    if (0u == amount) {
        return PICO_OPTIGA_EINVAL;
    }
    int rc = op_begin();
    if (PICO_OPTIGA_OK != rc) {
        return rc;
    }
    g_status = OPTIGA_LIB_BUSY;
    rc = await_result(optiga_util_update_count(g_util, oid, amount));
    op_end();
    return rc;
}

int pico_optiga_get_info(pico_optiga_info_t *info) {
    if (NULL == info) {
        return PICO_OPTIGA_EINVAL;
    }
    int rc = op_begin();
    if (PICO_OPTIGA_OK != rc) {
        return rc;
    }

    memset(info, 0, sizeof(*info));
    size_t n = 0;
    /* Re-apply the latch before EACH vendor call: every service-layer
     * call resets the instance level to the config default (FULL) on
     * return, so without this the second read runs protected and the
     * PRL attempts a handshake (bench finding 2026-12-10: 0x0107 on
     * the UID read while no secret was stored yet - pair pre-check). */
    apply_protection_latch();
    rc = read_data_obj_impl(OID_GLOBAL_LIFECYCLE_STATE, &info->lifecycle,
                            1u, &n);
    if (PICO_OPTIGA_OK == rc) {
        apply_protection_latch();
        rc = read_data_obj_impl(OID_COPROCESSOR_UID, info->uid,
                                PICO_OPTIGA_UID_LEN, &n);
    }
    if (PICO_OPTIGA_OK == rc) {
        decode_uid(info);
    }

    op_end();
    return rc;
}

/* ---------------------------------------------------------------------
 * Error strings
 * ------------------------------------------------------------------- */

const char *pico_optiga_strerror(int err) {
    switch (err) {
    case PICO_OPTIGA_OK:
        return "success";
    case PICO_OPTIGA_EINVAL:
        return "invalid argument";
    case PICO_OPTIGA_ENOTINIT:
        return "not initialized (call pico_optiga_init first)";
    case PICO_OPTIGA_EBUSY:
        return "another operation is already in flight";
    case PICO_OPTIGA_ETIMEOUT:
        return "timeout waiting for the chip";
    case PICO_OPTIGA_ENODEV:
        return "no chip on the bus (check power and wiring)";
    case PICO_OPTIGA_EIO:
        return "I2C / protocol error";
    case PICO_OPTIGA_EDEVICE:
        return "OPTIGA device error (chip code in the SRM)";
    case PICO_OPTIGA_EHANDSHAKE:
        return "shielded handshake failed (0x0107): secret mismatch - the "
               "chip is paired to a different host";
    case PICO_OPTIGA_EUNPAIRED:
        return "shielded connection: chip is unpaired - run the pairing flow";
    default:
        return "unknown error";
    }
}
