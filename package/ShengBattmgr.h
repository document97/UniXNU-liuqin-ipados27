/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/* Ported from verified liuqin single-cell 67W MiPPS fast-charging driver (SM8475 liuqin-t-oss). */
/* The battery manager the audio DSP runs (PMIC GLINK, channel "PMIC_RTR_ADSP_APPS"): messages start with a 12-byte header (owner, type,
 * opcode); a property read is a request {battery 0, property, 0} answered by {property, value, result}; the DSP also sends notifications
 * when something changed. This is the message codec, the refresh cycle (one request in flight, the next one only when it is answered
 * or the owner's timer gives up on it) and the mapping to what iOS reads from a power source. No I/O, no waits: the owner sends the
 * bytes and feeds back what arrives. */
#ifndef SHENG_BATTMGR_H
#define SHENG_BATTMGR_H
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif

#define SHENG_BATTMGR_OWNER 32778u  /* the battery manager; 32779 is the USB-C port manager on the same channel */
#define SHENG_BATTMGR_TYPE_REQUEST 1u
#define SHENG_BATTMGR_TYPE_NOTIFY 2u
#define SHENG_BATTMGR_OP_REQUEST_NOTIFICATION 0x04u
#define SHENG_BATTMGR_OP_NOTIFICATION 0x07u
#define SHENG_BATTMGR_OP_BATTERY_GET 0x30u
#define SHENG_BATTMGR_OP_BATTERY_SET 0x31u
#define SHENG_BATTMGR_OP_USB_GET 0x32u
#define SHENG_BATTMGR_OP_USB_SET 0x33u
#define SHENG_BATTMGR_OP_BOARD_GET 0x50u  /* Xiaomi board properties: fuel gauge, charger state, fast-charge telemetry */
#define SHENG_BATTMGR_OP_BOARD_SET 0x51u  /* Xiaomi board property write */
#define SHENG_BATTMGR_PROP_THERMAL_LEVEL 10u      /* BATT_CHG_CTRL_LIM (SET: 0..15 index; GET on SM8475: uA) */
#define SHENG_BATTMGR_PROP_THERMAL_LEVEL_MAX 11u  /* BATT_CHG_CTRL_LIM_MAX */
#define SHENG_BATTMGR_PROP_CHARGE_CURRENT 12u     /* BATT_CONSTANT_CURRENT (uA) */
#define SHENG_BATTMGR_XM_PROP_FASTCHGMODE 0x26u   /* XM_PROP_FASTCHGMODE (38, liuqin-t-oss: 1 = 2:1 charge pump active) */
#define SHENG_BATTMGR_XM_PROP_TX_IOUT 0x37u       /* XM_PROP_TX_IOUT (55, liuqin-t-oss: pen wireless TX output current mA) */
#define SHENG_BATTMGR_XM_PROP_TX_VOUT 0x38u       /* XM_PROP_TX_VOUT (56, liuqin-t-oss: pen wireless TX output voltage mV) */
#define SHENG_BATTMGR_XM_PROP_PEN_SOC 0x39u       /* XM_PROP_PEN_SOC (57, liuqin-t-oss: pen real battery SOC 0..100%) */
#define SHENG_BATTMGR_XM_PROP_PEN_HALL3 0x3au     /* XM_PROP_PEN_HALL3 (58, liuqin-t-oss: magnetic dock hall sensor 3) */
#define SHENG_BATTMGR_XM_PROP_PEN_HALL4 0x3bu     /* XM_PROP_PEN_HALL4 (59, liuqin-t-oss: magnetic dock hall sensor 4) */
#define SHENG_BATTMGR_XM_PROP_THERMAL_REMOVE 0x53u /* XM_PROP_THERMAL_REMOVE (83, liuqin-t-oss: 80=WLS_END, 81=SHUTDOWN_DELAY, 82=FAKE_TEMP, 83=THERMAL_REMOVE) */
#define SHENG_BATTMGR_XM_PROP_FB_BLANK_STATE 0x57u /* XM_PROP_FB_BLANK_STATE (87, liuqin-t-oss: 86=THERMAL_TEMP, 87=FB_BLANK_STATE; 1=blank, 0=unblank) */
#define SHENG_BATTMGR_XM_PROP_FG1_RM 0x78u         /* XM_PROP_FG1_RM (120, liuqin-t-oss dual BQ27Z561 master remaining mAh) */
#define SHENG_BATTMGR_XM_PROP_FG1_FCC 0x79u        /* XM_PROP_FG1_FCC (121, liuqin-t-oss dual BQ27Z561 master full mAh) */
#define SHENG_BATTMGR_XM_PROP_SLAVE_AUTHENTIC 0x8bu /* XM_PROP_SLAVE_AUTHENTIC (139, liuqin-t-oss dual BQ27Z561 slave auth) */
#define SHENG_BATTMGR_XM_PROP_FG2_RM 0x98u         /* XM_PROP_FG2_RM (152, liuqin-t-oss dual BQ27Z561 slave remaining mAh) */
#define SHENG_BATTMGR_XM_PROP_FG2_FCC 0x99u        /* XM_PROP_FG2_FCC (153, liuqin-t-oss dual BQ27Z561 slave full mAh) */
#define SHENG_BATTMGR_KEYBOARD_PLUGIN 0xe4u
#define SHENG_BATTMGR_THERMAL_MAX_DEFAULT 15u
#define SHENG_BATTMGR_FCC_MIN_UA 300000u
#define SHENG_BATTMGR_FCC_DEFAULT_UA 13400000u    /* 13.4 A cap for liuqin single-cell 67W */
#define SHENG_BATTMGR_REQUEST_BYTES 24u
#define SHENG_BATTMGR_ENABLE_BYTES 28u

/* The fields one refresh reads, in order (up to 64: valid has a bit per field). */
enum {
    BmStatus, BmPresent, BmCapacity, BmVoltage, BmCurrent, BmTemperature, BmCharge, BmUsbOnline, BmUsbType, BmUsbVoltage,
    BmUsbCurrent, BmTimeToEmpty, BmTimeToFull, BmGauge1Remaining, BmGauge1Full, BmGauge2Remaining, BmGauge2Full, BmFull, BmDesign,
    BmCycles,
    /* Charger & Xiaomi board telemetry: port type, input current limit/max (uA), charge type,
     * thermal level/max, charge current, adapter real type, adapter max watts, PD verified,
     * pack 0 auth, slave auth (skipped on single-cell liuqin), input suspended. */
    BmUsbAdapter, BmUsbLimit, BmUsbMax, BmChargeType, BmThermalLevel, BmChargeCurrent, BmRealType, BmPowerMax, BmPdVerified,
    BmAuthentic, BmSlaveAuthentic, BmInputSuspend, BmThermalLevelMax, BmFastchgMode,
    BmPenTxIout, BmPenTxVout, BmPenSoc, BmPenHall3, BmPenHall4, BmFields
};

typedef struct {
    int32_t value[BmFields];
    uint64_t valid;               /* bit per field */
    uint64_t fresh, completed;    /* current cycle and last completed cycle */
    uint8_t cursor, in_flight, enabled, slow_due;
    uint32_t cycles_done, responses, notifications, errors, timeouts, ignored;
    uint32_t refresh_wanted;      /* a notification asked for a new cycle while one ran */
    int last_timeout;             /* the field the last timeout skipped, -1 none */
    /* USB input current limit on a computer's port (SDP/CDP); PD/PPS stays firmware-owned. */
    uint32_t sdp_limit_ua;
    int32_t limit_port;
    uint32_t limit_due, limit_in_flight, limit_tries, limit_sets;
    int32_t limit_result;
    /* Folio keyboard attachment state (pogo pin). */
    int8_t keyboard_wanted, keyboard_acked, keyboard_in_flight; /* -1 unknown/none, 0 detached, 1 attached */
    uint8_t keyboard_tries;
    uint32_t keyboard_sets;
    int32_t keyboard_result;
    /* Charging thermal throttle writes: BATT_CHG_CTRL_LIM (prop 10, ALWAYS 0..15 index on SET)
     * & BATT_CONSTANT_CURRENT (prop 12, uA). -1 means unset. */
    int32_t thermal_wanted, thermal_acked, thermal_in_flight;
    uint8_t thermal_tries;
    uint32_t thermal_sets;
    int32_t thermal_result;
    int8_t thermal_remove_wanted, thermal_remove_acked, thermal_remove_in_flight;
    uint8_t thermal_remove_tries;
    uint32_t thermal_remove_sets;
    int32_t thermal_remove_result;
    int8_t blank_wanted, blank_acked, blank_in_flight; /* -1 unknown, 0 unblanked, 1 blanked */
    uint8_t blank_tries;
    uint32_t blank_sets;
    int32_t blank_result;
    uint32_t fcc_wanted, fcc_acked, fcc_in_flight;
    uint8_t fcc_tries;
    uint32_t fcc_sets;
    int32_t fcc_result;
} ShengBattmgr;

typedef struct {
    int present, external, charging, fully_charged, critical;
    int source_known, status_known; /* current completed cycle, not retained values */
    int percent;                  /* 0..100 */
    int charge_known;             /* percent comes from a reading, not a default */
    int voltage_mv, current_ma;   /* current: positive while the battery takes charge */
    int temperature, temperature_valid;  /* hundredths of a degree C */
    int raw_mah, full_mah, design_mah, cycles;
    int time_to_empty_min, time_to_full_min;  /* -1 unknown */
    uint32_t adapter_family;      /* kIOPSFamilyCode value, 0 when no adapter */
    int adapter_mv, adapter_ma, adapter_watts;
} ShengBatterySnapshot;

enum {BmIgnored = 0, BmAnswer = 1, BmCycleDone = 2, BmNotified = 3, BmEnabled = 4};

void sheng_battmgr_init(ShengBattmgr *b);
/* Queue the latest cover state. Calls are serialized by the battery work loop. */
void sheng_battmgr_keyboard(ShengBattmgr *b, int attached);
uint32_t sheng_battmgr_enable_request(uint8_t out[SHENG_BATTMGR_ENABLE_BYTES]);
void sheng_battmgr_refresh(ShengBattmgr *b, int slow);
uint32_t sheng_battmgr_next(ShengBattmgr *b, uint8_t out[SHENG_BATTMGR_REQUEST_BYTES]);
void sheng_battmgr_timeout(ShengBattmgr *b);
int sheng_battmgr_receive(ShengBattmgr *b, const uint8_t *data, uint32_t length);
void sheng_battmgr_snapshot(const ShengBattmgr *b, ShengBatterySnapshot *s);
int sheng_battmgr_busy(const ShengBattmgr *b);
uint32_t sheng_battmgr_thermal_level_max(const ShengBattmgr *b);
void sheng_battmgr_set_thermal_level(ShengBattmgr *b, int level);
void sheng_battmgr_set_thermal_remove(ShengBattmgr *b, int enable);
void sheng_battmgr_set_panel_blank(ShengBattmgr *b, int blank);
void sheng_battmgr_set_fcc_ua(ShengBattmgr *b, uint32_t fcc_ua);
void sheng_battmgr_reset_thermal_ack(ShengBattmgr *b);

#ifdef __cplusplus
}
#endif
#endif
