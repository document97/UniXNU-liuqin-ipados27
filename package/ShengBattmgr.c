/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/* Ported from verified liuqin single-cell 67W MiPPS fast-charging driver (SM8475 liuqin-t-oss). */
#include "ShengBattmgr.h"

/* Xiaomi SM8475 liuqin ADSP battery property IDs (verified against liuqin-t-oss qti_battery_charger.c):
 * status 0, present 2, charge type 3, capacity 4 (hundredths of a percent), voltage 7 (uV),
 * current 9 (uA), thermal level 10, thermal level max 11, charge current 12 (uA),
 * temperature 13 (hundredths of a degree C), charge counter 15 (uAh), cycle count 16,
 * full design 17 (uAh), full 18 (uAh), time to full 20 (s), time to empty 21 (s).
 * USB: online 0, voltage 1 (uV), current 3 (uA), current max 4, input current limit 5,
 * type 6, adapter type 7.
 * Board (OP_BOARD_GET 0x50, liuqin-t-oss qti_battery_charger.c): authentic 0x03,
 * real_type 0x06, pd_verified 0x13, input_suspend 0x25, power_max 0x2c,
 * fg1 rm/fcc 0x78/0x79, slave_authentic 0x8b, fg2 rm/fcc 0x98/0x99.
 * liuqin (M81_8600mah) uses dual parallel BQ27Z561 fuel gauges (BattMngrTech_Dual_BQG_R1). */
static const struct {uint8_t opcode, property, slow;} kFields[BmFields] = {
    [BmStatus] = {SHENG_BATTMGR_OP_BATTERY_GET, 0, 0},
    [BmPresent] = {SHENG_BATTMGR_OP_BATTERY_GET, 2, 0},
    [BmCapacity] = {SHENG_BATTMGR_OP_BATTERY_GET, 4, 0},
    [BmVoltage] = {SHENG_BATTMGR_OP_BATTERY_GET, 7, 0},
    [BmCurrent] = {SHENG_BATTMGR_OP_BATTERY_GET, 9, 0},
    [BmTemperature] = {SHENG_BATTMGR_OP_BATTERY_GET, 13, 0},
    [BmCharge] = {SHENG_BATTMGR_OP_BATTERY_GET, 15, 0},
    [BmUsbOnline] = {SHENG_BATTMGR_OP_USB_GET, 0, 0},
    [BmUsbType] = {SHENG_BATTMGR_OP_USB_GET, 6, 0},
    [BmUsbVoltage] = {SHENG_BATTMGR_OP_USB_GET, 1, 0},
    [BmUsbCurrent] = {SHENG_BATTMGR_OP_USB_GET, 3, 0},
    [BmTimeToEmpty] = {SHENG_BATTMGR_OP_BATTERY_GET, 21, 0},
    [BmTimeToFull] = {SHENG_BATTMGR_OP_BATTERY_GET, 20, 0},
    [BmGauge1Remaining] = {SHENG_BATTMGR_OP_BOARD_GET, SHENG_BATTMGR_XM_PROP_FG1_RM, 0},
    [BmGauge1Full] = {SHENG_BATTMGR_OP_BOARD_GET, SHENG_BATTMGR_XM_PROP_FG1_FCC, 0},
    [BmGauge2Remaining] = {SHENG_BATTMGR_OP_BOARD_GET, SHENG_BATTMGR_XM_PROP_FG2_RM, 0},
    [BmGauge2Full] = {SHENG_BATTMGR_OP_BOARD_GET, SHENG_BATTMGR_XM_PROP_FG2_FCC, 0},
    [BmFull] = {SHENG_BATTMGR_OP_BATTERY_GET, 18, 1},
    [BmDesign] = {SHENG_BATTMGR_OP_BATTERY_GET, 17, 1},
    [BmCycles] = {SHENG_BATTMGR_OP_BATTERY_GET, 16, 1},
    [BmUsbAdapter] = {SHENG_BATTMGR_OP_USB_GET, 7, 0},
    [BmUsbLimit] = {SHENG_BATTMGR_OP_USB_GET, 5, 0},
    [BmUsbMax] = {SHENG_BATTMGR_OP_USB_GET, 4, 0},
    [BmChargeType] = {SHENG_BATTMGR_OP_BATTERY_GET, 3, 0},
    [BmThermalLevel] = {SHENG_BATTMGR_OP_BATTERY_GET, SHENG_BATTMGR_PROP_THERMAL_LEVEL, 0},
    [BmChargeCurrent] = {SHENG_BATTMGR_OP_BATTERY_GET, SHENG_BATTMGR_PROP_CHARGE_CURRENT, 0},
    [BmRealType] = {SHENG_BATTMGR_OP_BOARD_GET, 0x06, 0},
    [BmPowerMax] = {SHENG_BATTMGR_OP_BOARD_GET, 0x2c, 0},
    [BmPdVerified] = {SHENG_BATTMGR_OP_BOARD_GET, 0x13, 0},
    [BmAuthentic] = {SHENG_BATTMGR_OP_BOARD_GET, 0x03, 1},
    [BmSlaveAuthentic] = {SHENG_BATTMGR_OP_BOARD_GET, SHENG_BATTMGR_XM_PROP_SLAVE_AUTHENTIC, 1},
    [BmInputSuspend] = {SHENG_BATTMGR_OP_BOARD_GET, 0x25, 0},
    [BmThermalLevelMax] = {SHENG_BATTMGR_OP_BATTERY_GET, SHENG_BATTMGR_PROP_THERMAL_LEVEL_MAX, 1},
    [BmFastchgMode] = {SHENG_BATTMGR_OP_BOARD_GET, SHENG_BATTMGR_XM_PROP_FASTCHGMODE, 0},
    [BmPenTxIout] = {SHENG_BATTMGR_OP_BOARD_GET, SHENG_BATTMGR_XM_PROP_TX_IOUT, 0},
    [BmPenTxVout] = {SHENG_BATTMGR_OP_BOARD_GET, SHENG_BATTMGR_XM_PROP_TX_VOUT, 0},
    [BmPenSoc] = {SHENG_BATTMGR_OP_BOARD_GET, SHENG_BATTMGR_XM_PROP_PEN_SOC, 0},
    [BmPenHall3] = {SHENG_BATTMGR_OP_BOARD_GET, SHENG_BATTMGR_XM_PROP_PEN_HALL3, 0},
    [BmPenHall4] = {SHENG_BATTMGR_OP_BOARD_GET, SHENG_BATTMGR_XM_PROP_PEN_HALL4, 0},
};
#define NO_CYCLE 0xff

static void put32(uint8_t *p, uint32_t v) {p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);}
static uint32_t le32(const uint8_t *p) {return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;}
static void header(uint8_t *out, uint32_t opcode)
{
    put32(out, SHENG_BATTMGR_OWNER);
    put32(out + 4, SHENG_BATTMGR_TYPE_REQUEST);
    put32(out + 8, opcode);
}

void sheng_battmgr_init(ShengBattmgr *b)
{
    for (unsigned i = 0; i < sizeof *b; ++i) ((uint8_t *)b)[i] = 0;
    b->cursor = NO_CYCLE;
    b->last_timeout = -1;
    b->sdp_limit_ua = 0u;  /* Default 0: never stick an HLOS OP_USB_SET MIN-vote onto ADSP; opt-in via usb-sdp-ma */
    b->limit_port = -1;
    b->keyboard_wanted = b->keyboard_acked = b->keyboard_in_flight = -1;
    b->thermal_wanted = b->thermal_acked = b->thermal_in_flight = -1;
    b->thermal_remove_wanted = b->thermal_remove_acked = b->thermal_remove_in_flight = -1;
    b->blank_wanted = b->blank_acked = b->blank_in_flight = -1;
}

void sheng_battmgr_keyboard(ShengBattmgr *b, int attached)
{
    if (!b) return;
    const int8_t state = attached ? (int8_t)1 : (int8_t)0;
    if (b->keyboard_wanted == state && b->keyboard_acked == state) return;
    b->keyboard_wanted = state;
    b->keyboard_tries = 0;
}

int sheng_battmgr_busy(const ShengBattmgr *b)
{
    if (!b) return 0;
    return b->in_flight || b->limit_in_flight || b->keyboard_in_flight >= 0 ||
           b->thermal_in_flight >= 0 || b->thermal_remove_in_flight >= 0 ||
           b->blank_in_flight >= 0 || b->fcc_in_flight != 0u;
}

uint32_t sheng_battmgr_thermal_level_max(const ShengBattmgr *b)
{
    if (!b) return SHENG_BATTMGR_THERMAL_MAX_DEFAULT;
    /* On SM8475 liuqin (liuqin-t-oss qti_battery_charger.c), BATT_CHG_CTRL_LIM_MAX (prop 11)
     * returns microamps (e.g. 13000000 uA), whereas OP_BATTERY_SET on prop 10 ALWAYS takes
     * a 0-based thermal table index 0..15 (MAX_THERMAL_LEVEL = 16). */
    if (((b->valid >> BmThermalLevelMax) & 1u) != 0u &&
        b->value[BmThermalLevelMax] >= 1 && b->value[BmThermalLevelMax] <= 31) {
        const uint32_t reported = (uint32_t)b->value[BmThermalLevelMax];
        return reported < SHENG_BATTMGR_THERMAL_MAX_DEFAULT ? reported : SHENG_BATTMGR_THERMAL_MAX_DEFAULT;
    }
    return SHENG_BATTMGR_THERMAL_MAX_DEFAULT;
}

void sheng_battmgr_set_thermal_level(ShengBattmgr *b, int level)
{
    if (!b) return;
    if (level < 0) {
        b->thermal_wanted = -1;
        b->thermal_tries = 0;
        return;
    }
    const uint32_t max_lvl = sheng_battmgr_thermal_level_max(b);
    if ((uint32_t)level > max_lvl) level = (int)max_lvl;
    if (b->thermal_wanted == (int32_t)level && b->thermal_acked == (int32_t)level) return;
    b->thermal_wanted = (int32_t)level;
    b->thermal_tries = 0;
}

void sheng_battmgr_set_thermal_remove(ShengBattmgr *b, int enable)
{
    if (!b) return;
    const int8_t val = enable < 0 ? (int8_t)-1 : (enable ? (int8_t)1 : (int8_t)0);
    if (val < 0) {
        b->thermal_remove_wanted = -1;
        b->thermal_remove_tries = 0;
        return;
    }
    if (b->thermal_remove_wanted == val && b->thermal_remove_acked == val) return;
    b->thermal_remove_wanted = val;
    b->thermal_remove_tries = 0;
}

void sheng_battmgr_set_panel_blank(ShengBattmgr *b, int blank)
{
    if (!b) return;
    const int8_t val = blank < 0 ? (int8_t)-1 : (blank ? (int8_t)1 : (int8_t)0);
    if (val < 0) {
        b->blank_wanted = -1;
        b->blank_tries = 0;
        return;
    }
    if (b->blank_wanted == val && b->blank_acked == val) return;
    b->blank_wanted = val;
    b->blank_tries = 0;
}

void sheng_battmgr_set_fcc_ua(ShengBattmgr *b, uint32_t fcc_ua)
{
    if (!b) return;
    if (fcc_ua == 0u) {
        b->fcc_wanted = 0u;
        b->fcc_tries = 0;
        return;
    }
    if (fcc_ua < SHENG_BATTMGR_FCC_MIN_UA) fcc_ua = SHENG_BATTMGR_FCC_MIN_UA;
    if (fcc_ua > SHENG_BATTMGR_FCC_DEFAULT_UA) fcc_ua = SHENG_BATTMGR_FCC_DEFAULT_UA;
    if (b->fcc_wanted == fcc_ua && b->fcc_acked == fcc_ua) return;
    b->fcc_wanted = fcc_ua;
    b->fcc_tries = 0;
}

void sheng_battmgr_reset_thermal_ack(ShengBattmgr *b)
{
    if (!b) return;
    b->thermal_acked = -1;
    b->thermal_tries = 0;
    b->thermal_remove_acked = -1;
    b->thermal_remove_tries = 0;
    b->fcc_acked = 0u;
    b->fcc_tries = 0;
}

uint32_t sheng_battmgr_enable_request(uint8_t out[SHENG_BATTMGR_ENABLE_BYTES])
{
    header(out, SHENG_BATTMGR_OP_REQUEST_NOTIFICATION);
    put32(out + 4, SHENG_BATTMGR_TYPE_NOTIFY);
    put32(out + 12, 0);    /* battery 0 */
    put32(out + 16, 0);    /* power state */
    put32(out + 20, 1);    /* low capacity notification threshold, percent */
    put32(out + 24, 100);  /* high */
    return SHENG_BATTMGR_ENABLE_BYTES;
}

static void skip_to_wanted(ShengBattmgr *b)
{
    while (b->cursor < BmFields && kFields[b->cursor].slow && !b->slow_due) {
        b->cursor++;
    }
}

static void advance(ShengBattmgr *b)
{
    b->in_flight = 0;
    b->cursor++;
    skip_to_wanted(b);
}

void sheng_battmgr_refresh(ShengBattmgr *b, int slow)
{
    if (b->cursor != NO_CYCLE) {b->refresh_wanted = 1 + (slow != 0); return;}
    b->thermal_tries = 0;
    b->thermal_remove_tries = 0;
    b->blank_tries = 0;
    b->fcc_tries = 0;
    b->slow_due = slow || !(b->valid & (UINT64_C(1) << BmFull));
    b->cursor = 0;
    b->fresh = 0;
    b->in_flight = 0;
    skip_to_wanted(b);
}

uint32_t sheng_battmgr_next(ShengBattmgr *b, uint8_t out[SHENG_BATTMGR_REQUEST_BYTES])
{
    if (sheng_battmgr_busy(b)) return 0;
    if (b->keyboard_wanted >= 0 && b->keyboard_wanted != b->keyboard_acked && b->keyboard_tries < 3) {
        header(out, SHENG_BATTMGR_OP_BOARD_SET);
        put32(out + 12, 0);
        put32(out + 16, SHENG_BATTMGR_KEYBOARD_PLUGIN);
        put32(out + 20, b->keyboard_wanted ? 1u : 0u);
        b->keyboard_in_flight = b->keyboard_wanted;
        b->keyboard_acked = -1;
        b->keyboard_tries++;
        return SHENG_BATTMGR_REQUEST_BYTES;
    }
    if (b->thermal_wanted >= 0 && b->thermal_wanted != b->thermal_acked && b->thermal_tries < 3) {
        /* Hard-clamp prop 10 SET payload to 0..15 index so microamps can never crash ADSP. */
        uint32_t lvl = (uint32_t)b->thermal_wanted;
        if (lvl > SHENG_BATTMGR_THERMAL_MAX_DEFAULT) lvl = SHENG_BATTMGR_THERMAL_MAX_DEFAULT;
        header(out, SHENG_BATTMGR_OP_BATTERY_SET);
        put32(out + 12, 0);
        put32(out + 16, SHENG_BATTMGR_PROP_THERMAL_LEVEL);
        put32(out + 20, lvl);
        b->thermal_in_flight = (int32_t)lvl;
        b->thermal_acked = -1;
        b->thermal_tries++;
        return SHENG_BATTMGR_REQUEST_BYTES;
    }
    if (b->thermal_remove_wanted >= 0 && b->thermal_remove_wanted != b->thermal_remove_acked && b->thermal_remove_tries < 3) {
        const uint32_t val = b->thermal_remove_wanted ? 1u : 0u;
        header(out, SHENG_BATTMGR_OP_BOARD_SET);
        put32(out + 12, 0);
        put32(out + 16, SHENG_BATTMGR_XM_PROP_THERMAL_REMOVE);
        put32(out + 20, val);
        b->thermal_remove_in_flight = (int8_t)val;
        b->thermal_remove_acked = -1;
        b->thermal_remove_tries++;
        return SHENG_BATTMGR_REQUEST_BYTES;
    }
    if (b->blank_wanted >= 0 && b->blank_wanted != b->blank_acked && b->blank_tries < 3) {
        const uint32_t val = b->blank_wanted ? 1u : 0u;
        header(out, SHENG_BATTMGR_OP_BOARD_SET);
        put32(out + 12, 0);
        put32(out + 16, SHENG_BATTMGR_XM_PROP_FB_BLANK_STATE);
        put32(out + 20, val);
        b->blank_in_flight = (int8_t)val;
        b->blank_acked = -1;
        b->blank_tries++;
        return SHENG_BATTMGR_REQUEST_BYTES;
    }
    if (b->fcc_wanted != 0u && b->fcc_wanted != b->fcc_acked && b->fcc_tries < 3) {
        header(out, SHENG_BATTMGR_OP_BATTERY_SET);
        put32(out + 12, 0);
        put32(out + 16, SHENG_BATTMGR_PROP_CHARGE_CURRENT);
        put32(out + 20, b->fcc_wanted);
        b->fcc_in_flight = b->fcc_wanted;
        b->fcc_acked = 0u;
        b->fcc_tries++;
        return SHENG_BATTMGR_REQUEST_BYTES;
    }
    if (b->limit_due) {
        header(out, SHENG_BATTMGR_OP_USB_SET);
        put32(out + 12, 0);
        put32(out + 16, 5);  /* input current limit */
        put32(out + 20, b->limit_due);
        b->limit_in_flight = b->limit_due;
        b->limit_due = 0;
        b->limit_tries++;
        return SHENG_BATTMGR_REQUEST_BYTES;
    }
    if (b->cursor == NO_CYCLE || b->cursor >= BmFields) return 0;
    header(out, kFields[b->cursor].opcode);
    put32(out + 12, 0);
    put32(out + 16, kFields[b->cursor].property);
    put32(out + 20, 0);
    b->in_flight = 1;
    return SHENG_BATTMGR_REQUEST_BYTES;
}

/* Host-side USB input current limit: SDP (1) -> sdp_limit_ua, CDP (3) -> 1.5 A;
 * dedicated chargers, Type-C, and PD/PPS contracts remain firmware-owned. */
static uint32_t wanted_limit(const ShengBattmgr *b, int port)
{
    return port == 1 ? b->sdp_limit_ua : port == 3 ? 1500000u : 0u;
}

/* Never touch ICL on PD/PD_DRP/PD_PPS (6..8) ports; otherwise prefer RealType over UsbAdapter/UsbType. */
static void check_limit(ShengBattmgr *b)
{
    const int adap = (b->valid >> BmUsbAdapter) & 1u ? b->value[BmUsbAdapter] : 0;
    const int real_type = (b->valid >> BmRealType) & 1u ? b->value[BmRealType] : 0;
    if ((adap >= 6 && adap <= 8) || (real_type >= 6 && real_type <= 8)) return;
    const int port = real_type > 0 ? real_type : (adap > 0 ? adap : ((b->valid >> BmUsbType) & 1u ? b->value[BmUsbType] : 0));
    if (port != b->limit_port) {b->limit_port = port; b->limit_tries = 0;}
    const uint32_t want = wanted_limit(b, port);
    if (!want || b->limit_tries >= 3) return;
    if ((b->valid >> BmUsbLimit) & 1u && b->value[BmUsbLimit] >= (int32_t)want - 100000) return;
    b->limit_due = want;
}

static int finish(ShengBattmgr *b)
{
    if (b->cursor == NO_CYCLE || b->cursor < BmFields) return 0;
    b->cursor = NO_CYCLE;
    b->cycles_done++;
    b->completed = b->fresh;
    check_limit(b);
    if (b->refresh_wanted) {
        const int slow = b->refresh_wanted == 2;
        b->refresh_wanted = 0;
        sheng_battmgr_refresh(b, slow);
    }
    return 1;
}

void sheng_battmgr_timeout(ShengBattmgr *b)
{
    if (b->keyboard_in_flight >= 0) {b->keyboard_in_flight = -1; b->keyboard_result = -60; b->timeouts++; return;}
    if (b->thermal_in_flight >= 0) {b->thermal_in_flight = -1; b->thermal_result = -60; b->timeouts++; return;}
    if (b->thermal_remove_in_flight >= 0) {b->thermal_remove_in_flight = -1; b->thermal_remove_result = -60; b->timeouts++; return;}
    if (b->blank_in_flight >= 0) {b->blank_in_flight = -1; b->blank_result = -60; b->timeouts++; return;}
    if (b->fcc_in_flight != 0u) {b->fcc_in_flight = 0u; b->fcc_result = -60; b->timeouts++; return;}
    if (b->limit_in_flight) {b->limit_in_flight = 0; b->limit_result = -60; b->timeouts++; return;}
    if (b->cursor == NO_CYCLE || !b->in_flight) return;
    b->timeouts++;
    b->last_timeout = b->cursor;
    b->valid &= ~(UINT64_C(1) << b->cursor);
    advance(b);
    finish(b);
}

int sheng_battmgr_receive(ShengBattmgr *b, const uint8_t *data, uint32_t length)
{
    if (length < 12 || le32(data) != SHENG_BATTMGR_OWNER) {b->ignored++; return BmIgnored;}
    const uint32_t type = le32(data + 4), opcode = le32(data + 8);
    if (opcode == SHENG_BATTMGR_OP_NOTIFICATION) {
        if (type != SHENG_BATTMGR_TYPE_NOTIFY || length < 16) {b->ignored++; return BmIgnored;}
        b->notifications++;
        sheng_battmgr_refresh(b, 0);
        return BmNotified;
    }
    if (opcode == SHENG_BATTMGR_OP_REQUEST_NOTIFICATION &&
        (type == SHENG_BATTMGR_TYPE_REQUEST || type == SHENG_BATTMGR_TYPE_NOTIFY)) {
        b->enabled = 1; return BmEnabled;
    }
    if (type != SHENG_BATTMGR_TYPE_REQUEST) {b->ignored++; return BmIgnored;}
    if (opcode == SHENG_BATTMGR_OP_BATTERY_SET) {
        if (length < 24) {b->ignored++; return BmIgnored;}
        const uint32_t prop = le32(data + 12);
        const int32_t res = (int32_t)le32(data + 20);
        if (prop == SHENG_BATTMGR_PROP_THERMAL_LEVEL && b->thermal_in_flight >= 0) {
            b->thermal_result = res;
            if (!res) {b->thermal_acked = b->thermal_in_flight; b->thermal_sets++;}
            else b->errors++;
            b->thermal_in_flight = -1;
            return BmAnswer;
        }
        if (prop == SHENG_BATTMGR_PROP_CHARGE_CURRENT && b->fcc_in_flight != 0u) {
            b->fcc_result = res;
            if (!res) {b->fcc_acked = b->fcc_in_flight; b->fcc_sets++;}
            else b->errors++;
            b->fcc_in_flight = 0u;
            return BmAnswer;
        }
        b->ignored++;
        return BmIgnored;
    }
    if (opcode == SHENG_BATTMGR_OP_BOARD_SET) {
        if (length < 24) {b->ignored++; return BmIgnored;}
        const uint32_t prop = le32(data + 12);
        const int32_t res = (int32_t)le32(data + 20);
        if (prop == SHENG_BATTMGR_KEYBOARD_PLUGIN && b->keyboard_in_flight >= 0) {
            b->keyboard_result = res;
            if (!res) {b->keyboard_acked = b->keyboard_in_flight; b->keyboard_sets++;}
            else b->errors++;
            b->keyboard_in_flight = -1;
            return BmAnswer;
        }
        if (prop == SHENG_BATTMGR_XM_PROP_THERMAL_REMOVE && b->thermal_remove_in_flight >= 0) {
            b->thermal_remove_result = res;
            if (!res) {b->thermal_remove_acked = b->thermal_remove_in_flight; b->thermal_remove_sets++;}
            else b->errors++;
            b->thermal_remove_in_flight = -1;
            return BmAnswer;
        }
        if (prop == SHENG_BATTMGR_XM_PROP_FB_BLANK_STATE && b->blank_in_flight >= 0) {
            b->blank_result = res;
            if (!res) {b->blank_acked = b->blank_in_flight; b->blank_sets++;}
            else b->errors++;
            b->blank_in_flight = -1;
            return BmAnswer;
        }
        b->ignored++;
        return BmIgnored;
    }
    if (opcode == SHENG_BATTMGR_OP_USB_SET) {
        if (!b->limit_in_flight || length < 24) {b->ignored++; return BmIgnored;}
        b->limit_result = (int32_t)le32(data + 20);
        if (!b->limit_result) b->limit_sets++;
        b->limit_in_flight = 0;
        sheng_battmgr_refresh(b, 0);  /* read the limit back */
        return BmAnswer;
    }
    if (b->cursor == NO_CYCLE || b->cursor >= BmFields || !b->in_flight || length < 24) {b->ignored++; return BmIgnored;}
    const uint32_t property = le32(data + 12), value = le32(data + 16), result = le32(data + 20);
    if (opcode != kFields[b->cursor].opcode || property != kFields[b->cursor].property) {b->ignored++; return BmIgnored;}
    b->responses++;
    if (result) {
        b->errors++;
        b->valid &= ~(UINT64_C(1) << b->cursor);
    } else {
        const int32_t signed_value = (int32_t)value;
        if (b->cursor == BmTemperature && (signed_value < -4000 || signed_value > 9000)) {
            b->errors++;
            b->valid &= ~(UINT64_C(1) << b->cursor);
        } else {
            b->value[b->cursor] = signed_value;
            b->valid |= UINT64_C(1) << b->cursor;
            b->fresh |= UINT64_C(1) << b->cursor;
        }
    }
    advance(b);
    return finish(b) ? BmCycleDone : BmAnswer;
}

static uint32_t family(int type)
{
    switch (type) {
    case 1: return 0xe0004000u;
    case 2: return 0xe0004004u;
    case 3: return 0xe0004005u;
    case 5: return 0xe0004009u;
    case 6: case 7: case 8: return 0xe000400au;
    default: return 0xe0004007u;
    }
}

void sheng_battmgr_snapshot(const ShengBattmgr *b, ShengBatterySnapshot *s)
{
#define HAS(f) (((b->valid >> (f)) & 1u) != 0u)
#define FRESH(f) (((b->completed >> (f)) & 1u) != 0u)
#define V(f) (b->value[(f)])
    const int status = HAS(BmStatus) ? V(BmStatus) : 0;
    s->present = HAS(BmPresent) ? V(BmPresent) != 0 : HAS(BmCapacity);
    const int voltage_known = FRESH(BmUsbVoltage) && HAS(BmUsbVoltage) &&
        V(BmUsbVoltage) >= 0 && V(BmUsbVoltage) <= 30000000;
    const int online_known = FRESH(BmUsbOnline) && HAS(BmUsbOnline);
    const int vbus = voltage_known && V(BmUsbVoltage) >= 4000000;
    s->source_known = voltage_known || (online_known && V(BmUsbOnline) != 0);
    s->status_known = FRESH(BmStatus) && HAS(BmStatus);
    s->external = (online_known && V(BmUsbOnline) != 0) || vbus;
    const int gauges = HAS(BmGauge1Remaining) && HAS(BmGauge1Full) && HAS(BmGauge2Remaining) && HAS(BmGauge2Full);
    const int64_t remaining = gauges ? (int64_t)(uint32_t)V(BmGauge1Remaining) + (uint32_t)V(BmGauge2Remaining) : 0;
    const int64_t full = gauges ? (int64_t)(uint32_t)V(BmGauge1Full) + (uint32_t)V(BmGauge2Full) : 0;
    int percent = HAS(BmCapacity) ? (V(BmCapacity) + 50) / 100
                                  : (full > 0 ? (int)((remaining * 100 + full / 2) / full) : 0);
    s->percent = percent < 0 ? 0 : percent > 100 ? 100 : percent;
    s->charge_known = HAS(BmCapacity) || full > 0;
    s->charging = s->external && status == 1;
    s->fully_charged = s->external && status == 4;
    s->critical = s->present && !s->external && s->percent <= 2;
    s->voltage_mv = HAS(BmVoltage) ? V(BmVoltage) / 1000 : 0;
    s->current_ma = HAS(BmCurrent) ? -V(BmCurrent) / 1000 : 0;
    s->temperature_valid = HAS(BmTemperature) && V(BmTemperature) >= -4000 && V(BmTemperature) <= 9000;
    s->temperature = s->temperature_valid ? V(BmTemperature) : 0;
    s->raw_mah = HAS(BmCharge) ? V(BmCharge) / 1000 : 0;
    s->full_mah = HAS(BmFull) ? V(BmFull) / 1000 : 0;
    s->design_mah = HAS(BmDesign) ? V(BmDesign) / 1000 : 0;
    s->cycles = HAS(BmCycles) ? V(BmCycles) : 0;
    s->time_to_empty_min = HAS(BmTimeToEmpty) && V(BmTimeToEmpty) > 0 && V(BmTimeToEmpty) < 100 * 3600 ? V(BmTimeToEmpty) / 60 : -1;
    s->time_to_full_min = HAS(BmTimeToFull) && V(BmTimeToFull) > 0 && V(BmTimeToFull) < 100 * 3600 ? V(BmTimeToFull) / 60 : -1;
    if (s->external) {
        s->adapter_family = family(HAS(BmUsbAdapter) ? V(BmUsbAdapter) : 0);
        s->adapter_mv = HAS(BmUsbVoltage) ? V(BmUsbVoltage) / 1000 : 0;
        s->adapter_ma = HAS(BmUsbMax) ? V(BmUsbMax) / 1000 : 0;
        if (HAS(BmUsbLimit) && V(BmUsbLimit) >= 0 &&
            (!s->adapter_ma || V(BmUsbLimit) / 1000 < s->adapter_ma))
            s->adapter_ma = V(BmUsbLimit) / 1000;
        if (s->adapter_mv < 0) s->adapter_mv = 0;
        if (s->adapter_ma < 0) s->adapter_ma = -s->adapter_ma;
        s->adapter_watts = (int)(((int64_t)s->adapter_mv * s->adapter_ma + 500000) / 1000000);
        if (HAS(BmPowerMax) && V(BmPowerMax) > s->adapter_watts && V(BmPowerMax) <= 200)
            s->adapter_watts = V(BmPowerMax);
    } else {
        s->adapter_family = 0;
        s->adapter_mv = s->adapter_ma = s->adapter_watts = 0;
    }
#undef HAS
#undef FRESH
#undef V
}
