// SPDX-License-Identifier: BSD-2-Clause-Patent
// The battery as iOS reads it (boot argument battery=1, started by BatteryProbe.cpp; needs adsp=2): an IOPMPowerSource whose
// values come from the battery manager in the audio DSP over the PMIC GLINK channel (ShengBattmgr.c, ShengChargeAuth.c,
// ShengChargeThermal.h). powerd finds every IOPMPowerSource, reads CurrentCapacity/MaxCapacity, IsCharging, ExternalConnected,
// AppleRawExternalConnected, voltage, amperage and AdapterDetails and listens for the status change message updateStatus sends;
// the status bar, the lock screen's charging state and Settings > Battery follow from that.
//
// Adapted for liuqin (SM8475, single-cell 8600 mAh / 67W Xiaomi MiPPS fast charging):
// - Boot-arg switches: charge-auth=0 disables 67W MiPPS auth (default 1); charge-thermal-write=0 disables prop 10 index writes
//   (default 1); charge-thermal-remove=0 disables XM_PROP_THERMAL_REMOVE (default 1); charge-fcc-write=0 disables prop 12 uA writes
//   (default 1); charge-blank-force=1 forces XM_PROP_FB_BLANK_STATE=1; usb-sdp-ma overrides PC SDP ICL.
// - Everything runs on the service's work loop. The DSP thread's callbacks only copy a message into a small ring and signal an
//   IOInterruptEventSource (no provider: a software event), so the DSP thread never waits for this driver.
#include <IOKit/IOLib.h>
#include <IOKit/IOWorkLoop.h>
#include <IOKit/IOTimerEventSource.h>
#include <IOKit/IOInterruptEventSource.h>
#include <IOKit/IOPlatformExpert.h>
#include <IOKit/pwr_mgt/IOPM.h>
#include <IOKit/pwr_mgt/IOPMPowerSource.h>
#include <libkern/c++/OSBoolean.h>
#include <libkern/c++/OSDictionary.h>
#include <libkern/c++/OSNumber.h>
#include <libkern/c++/OSString.h>
#include <libkern/c++/OSSymbol.h>
#include <pexpert/pexpert.h>
#include <sys/random.h>
extern "C" {
#include "ShengAdsp.h"
#include "ShengBattmgr.h"
#include "ShengChargeAuth.h"
#include "ShengChargeThermal.h"
}

extern "C" void qcom_dwc3_vbus(int) __attribute__((weak_import));
// The USB-C owner (32779) shares this channel: QcomDwc3 asks what is on the cable over UCSI.
extern "C" uint32_t qcom_ucsi_start(uint8_t *) __attribute__((weak_import));
extern "C" uint32_t qcom_ucsi_receive(const uint8_t *, uint32_t, uint8_t *) __attribute__((weak_import));
extern "C" uint32_t qcom_ucsi_tick(uint8_t *) __attribute__((weak_import));
extern "C" bool qcom_ucsi_polling(void) __attribute__((weak_import));
extern "C" uint32_t qcom_ucsi_request_data_host(uint8_t *) __attribute__((weak_import));
extern "C" int qcom_ucsi_data_host(void) __attribute__((weak_import));
extern "C" bool qcom_ucsi_connection(uint32_t *, uint32_t *) __attribute__((weak_import));
extern "C" ShengAdspChannel *sheng_adsp_channel(const char *, uint32_t, uint32_t, int, const ShengAdspClient *, void *) __attribute__((weak_import));
extern "C" int sheng_adsp_send(ShengAdspChannel *, const void *, uint32_t) __attribute__((weak_import));
extern "C" void liuqin_pen_dock_update(uint32_t docked, uint32_t soc, int32_t tx_iout, int32_t tx_vout, int32_t hall3, int32_t hall4, uint32_t valid_mask) __attribute__((weak_import));
extern "C" volatile uint32_t native_legacy_panel_off __attribute__((weak_import));
extern "C" volatile int32_t native_backlight_stats[16] __attribute__((weak_import));
// Non-zero while external power is connected (or during the post-ADSP-wake grace window) so IOPMrootDomain::checkSystemSleepAllowed
// keeps XNU out of ArmCpuSleep (preserving ADSP GLINK, UCSI, 67W MiPPS auth, and thermal regulation while the screen is blanked).
extern "C" {volatile int32_t native_charger_online_hold = 0;}
// [0] stage (1 class up, 2 channel registered, 3 channel up, 4 published; negative: the step that failed), [1] percent, [2] mV,
// [3] mA, [4] temperature (raw), [5] flags (bit 0 present, 1 external, 2 charging, 3 full, 4 notifications enabled), [6] refresh
// cycles, [7] answers, [8] timeouts | errors << 16, [9] notifications, [10] USB type (raw), [11] full mAh, [12] design mAh,
// [13] cycles, [14] messages dropped (ring full) | ignored << 16, [15] send refusals
extern "C" {extern volatile int32_t native_battery_stats[16];}
// The raw readings behind the values: [0] capacity property (hundredths of a percent), [1] gauge 1 remaining, [2] gauge 1 full, [3] gauge 2
// remaining, [4] gauge 2 full, [5] temperature property, [6] current property (uA, discharge positive), [7] valid field bits, [8] the field
// the last timeout skipped (-1 none)
extern "C" {volatile int32_t native_battery_raw[10];}
// The charger as the firmware reports it (-1 no reading): [0] USB online, [1] USB type, [2] adapter type, [3] the board's adapter type,
// [4] input current limit mA, [5] the most the port offers mA, [6] USB mV, [7] USB mA, [8] battery status, [9] charge type, [10] thermal
// level, [11] charge current mA, [12] adapter watts, [13] bits: 0 cell 1 authenticated, 1 cell 2, 2 PD adapter authenticated, 3 input
// suspended (each with bit +8 set when read), [14] limit sets | tries << 8 | port type << 16, [15] last limit result
extern "C" {volatile int32_t native_charger_stats[16];}
extern "C" {volatile int32_t native_charger_auth_stats[40];}
static_assert(14u + ChargeDiagnosticCount <= sizeof(native_charger_auth_stats) / sizeof(native_charger_auth_stats[0]),
              "native_charger_auth_stats too small for ChargeDiagnosticCount");

namespace {
// The keyboard/backlight/sleep threads only write atomics. This service and its event source live for the platform lifetime.
volatile int gKeyboardAttached = -1;
volatile int gPanelBlankOverride = -1;
volatile uint64_t gAdspWakeHoldUntilMs = 0ULL;
volatile uint32_t gForceRefreshWanted = 0u;
IOInterruptEventSource *volatile gKeyboardInbox;
constexpr uint32_t kRequestMs = 2000, kRefreshMs = 60000, kRefreshChgMs = 10000, kSlowEvery = 10, kRing = 16, kMessage = 560;
constexpr uint64_t kAdspWakeGraceMs = 15000ULL;
uint64_t chargeNowMs() {uint64_t ns = 0; absolutetime_to_nanoseconds(mach_absolute_time(), &ns); return ns / 1000000ULL;}
bool currentPanelBlank() {
    const int ov = __atomic_load_n(&gPanelBlankOverride, __ATOMIC_ACQUIRE);
    if (ov >= 0) return ov != 0;
    if (&native_legacy_panel_off && __atomic_load_n(&native_legacy_panel_off, __ATOMIC_ACQUIRE) != 0u) return true;
    if (&native_backlight_stats && native_backlight_stats[0] >= 4 && native_backlight_stats[2] == 0) return true;
    return false;
}
void chargeRandom(void *bytes, uint32_t count) {
    uint8_t *p = static_cast<uint8_t *>(bytes);
    while (count) {
        const unsigned part = count > 4096u ? 4096u : count;
        read_random(p, part);
        p += part;
        count -= part;
    }
}
const ShengChargeCrypto kChargeCrypto = {chargeRandom, sheng_charge_hmac_sha256};
}

class ShengBattery : public IOPMPowerSource {
    OSDeclareDefaultStructors(ShengBattery)
    IOWorkLoop *loop = nullptr;
    IOTimerEventSource *request = nullptr, *refresh = nullptr;
    IOInterruptEventSource *inbox = nullptr;
    IOSimpleLock *ringLock = nullptr;
    struct {uint32_t length; uint8_t data[kMessage];} ring[kRing];
    uint32_t ringHead = 0, ringCount = 0;
    volatile uint32_t channelUp = 0, channelChanged = 0, channelLost = 0;
    bool wasUp = false, published = false;
    uint32_t refreshes = 0;
    ShengBattmgr bm;
    ShengChargeAuth auth;
    ShengChargeThermal thermal;
    bool chargeAuthEnabled = true, thermalWriteEnabled = true, thermalRemoveEnabled = true, fccWriteEnabled = true, forceBlankState = false;
    bool cableKnown = false, usbDisconnected = false, lastAdapterVerified = false, lastExternal = false, wallLatched = false;
    uint32_t cableGeneration = 0, lastGaugeVerified = 0;
    uint32_t onlineZeroStreak = 0, onlineGlitches = 0, authDiagRechecks = 0;
    uint64_t lastThermalMs = 0, lastChargeSig = ~0ULL, lastTelemetrySig = ~0ULL, authDiagRecheckDueMs = 0;
    int32_t peakChargeMa = 0, peakPowerMaxW = 0, peakFastchgMode = 0;
    int32_t peakCp1Ibus = 0, peakCp2Ibus = 0, peakCpVbus = 0, peakUsbMv = 0, peakUsbMa = 0;
    int32_t peakFccMa = 0, peakThermalLevel = 0, peakApdoMax = 0, peakQuickType = 0;
    uint32_t peakPdAuth = 0;
    int32_t lastWallAuthState = -1, lastWallAuthResult = 0, lastWallRealType = -1;
    int32_t lastWallSvid = -1, lastWallPdo2 = -1, lastWallFastchgMode = -1;
    int32_t lastWallFccMa = -1, lastWallThermalLevel = -1;
    int32_t lastWallUsbMv = -1, lastWallUsbMa = -1, lastWallUsbLimitMa = -1, lastWallUsbMaxMa = -1;
    int32_t lastWallAdapterId = -1, lastWallQuickType = -1, lastWallApdoMax = -1;
    int32_t lastWallCp1Ok = -1, lastWallCp2Ok = -1, lastWallCp1Ibus = -1, lastWallCp2Ibus = -1;
    int32_t lastWallCpVbus = -1, lastWallCpVbat = -1;
    int32_t lastWallCurrentState = -1, lastWallFg1Ma = 0, lastWallFg2Ma = 0;
    int32_t lastWallDieTemp = -1, lastWallSlaveDieTemp = -1, lastWallConnTemp = -1;
    IOTimerEventSource *authTimer = nullptr, *thermalTimer = nullptr;
    uint32_t sdpLimit = 0;
    ShengAdspChannel *channel = nullptr;
    IOTimerEventSource *ucsiTimer = nullptr;
    uint8_t ucsiOut[kMessage];
    // Diagnosis (boot argument ucsi-delay, seconds): the first UCSI command (PPM_RESET) waits this long after the channel came up, so the
    // charger rows before it show what the port was doing without the reset.
    uint32_t ucsiDelayMs = 0;
    bool ucsiPending = false;

    bool isPcUsbDataPort() const {
        uint32_t uGen = 0, uStatus = 0;
        if (qcom_ucsi_connection && qcom_ucsi_connection(&uGen, &uStatus)) {
            const bool connected = ((uStatus >> 19) & 1u) != 0u;
            const uint32_t opMode = (uStatus >> 16) & 7u;
            const bool powerSource = ((uStatus >> 20) & 1u) != 0u;
            const bool usbPartner = ((uStatus >> 21) & 1u) != 0u;
            if (connected && opMode == 3u && !powerSource && !usbPartner) return false;
        }
        const int rawUsb = ((bm.valid >> BmUsbAdapter) & 1u) ? bm.value[BmUsbAdapter]
                           : (((bm.valid >> BmUsbType) & 1u) ? bm.value[BmUsbType] : 0);
        const int realType = ((bm.valid >> BmRealType) & 1u) ? bm.value[BmRealType] : 0;
        return (rawUsb == 1 || rawUsb == 3) && realType < 6;
    }

    bool effectivePanelBlank() const {
        return forceBlankState || currentPanelBlank();
    }

    void scheduleAuthTimer(uint64_t now) {
        if (!authTimer || !chargeAuthEnabled) return;
        const uint32_t delay = sheng_charge_auth_wait_ms(&auth, now);
        if (delay) authTimer->setTimeoutMS(delay);
        else authTimer->cancelTimeout();
    }

    uint32_t refreshIntervalMs() const {
        return lastExternal ? kRefreshChgMs : kRefreshMs;
    }

    bool observeCable() {
        uint32_t generation = 0, status = 0;
        if (!chargeAuthEnabled || !qcom_ucsi_connection || !qcom_ucsi_connection(&generation, &status)) return false;
        const uint64_t now = chargeNowMs();
        if (!cableKnown || generation != cableGeneration) {
            cableKnown = true; cableGeneration = generation; usbDisconnected = false; lastAdapterVerified = false;
            wallLatched = false; lastGaugeVerified = 0; onlineZeroStreak = 0; authDiagRechecks = 0; authDiagRecheckDueMs = 0;
            constexpr uint64_t kCableValidMask =
                (UINT64_C(1) << BmUsbOnline) | (UINT64_C(1) << BmUsbType) | (UINT64_C(1) << BmUsbAdapter) |
                (UINT64_C(1) << BmRealType) | (UINT64_C(1) << BmUsbLimit) | (UINT64_C(1) << BmUsbMax) |
                (UINT64_C(1) << BmPowerMax) | (UINT64_C(1) << BmPdVerified) | (UINT64_C(1) << BmFastchgMode);
            bm.valid &= ~kCableValidMask;
            sheng_charge_auth_reconnect(&auth, now);
            authTimer->cancelTimeout();
            sheng_battmgr_reset_thermal_ack(&bm);
            sheng_battmgr_refresh(&bm, 1);
        }
        const int connected = ((status >> 19) & 1u) && !usbDisconnected;
        const int pd_sink = (((status >> 16) & 7u) == 3u && !((status >> 20) & 1u)) && !isPcUsbDataPort();
        /* Accept either UCSI PD sink OR firmware RealType PD/DRP/PPS for MiPPS auth (non-PC ports).
         * Once wallLatched or adapter_verified is set, keep pd=6 across transient PPS online glitches
         * so sheng_charge_auth_observe() never calls sheng_charge_auth_reconnect() mid-charge. */
        const int real_type = ((bm.valid >> BmRealType) & 1u) ? bm.value[BmRealType] : 0;
        const int xm_pd = ((bm.valid >> BmUsbOnline) & 1u) && bm.value[BmUsbOnline] != 0 &&
                          real_type >= 6 && real_type <= 8 && !isPcUsbDataPort();
        const int keep_pd = connected && (wallLatched || auth.adapter_verified != 0u);
        sheng_charge_auth_observe(&auth, connected, (pd_sink || xm_pd || keep_pd) ? 6 : 5, now);
        scheduleAuthTimer(now);
        return true;
    }

    void ucsiSend(uint32_t n) {
        if (n) sheng_adsp_send(channel, ucsiOut, n);
        if (qcom_ucsi_polling && qcom_ucsi_polling()) ucsiTimer->setTimeoutMS(20);
    }
    static void ucsiTick(OSObject *owner, IOTimerEventSource *) {
        ShengBattery *self = OSDynamicCast(ShengBattery, owner);
        if (self && self->wasUp && self->ucsiPending) {
            self->ucsiPending = false;
            if (qcom_ucsi_start) self->ucsiSend(qcom_ucsi_start(self->ucsiOut));
            return;
        }
        if (self && self->wasUp && qcom_ucsi_tick) self->ucsiSend(qcom_ucsi_tick(self->ucsiOut));
    }

    static void dspState(void *context, int up) {
        ShengBattery *self = static_cast<ShengBattery *>(context);
        if (!up) __atomic_store_n(&self->channelLost, 1u, __ATOMIC_RELEASE);
        __atomic_store_n(&self->channelUp, up ? 1u : 0u, __ATOMIC_RELEASE);
        __atomic_store_n(&self->channelChanged, 1u, __ATOMIC_RELEASE);
        self->inbox->interruptOccurred(nullptr, nullptr, 0);
    }
    static void dspReceive(void *context, const uint8_t *data, uint32_t length) {
        ShengBattery *self = static_cast<ShengBattery *>(context);
        IOSimpleLockLock(self->ringLock);
        if (self->ringCount < kRing && length <= kMessage) {
            auto &slot = self->ring[(self->ringHead + self->ringCount) % kRing];
            memcpy(slot.data, data, length);
            slot.length = length;
            self->ringCount++;
        } else {
            native_battery_stats[14] = native_battery_stats[14] + 1;
        }
        IOSimpleLockUnlock(self->ringLock);
        self->inbox->interruptOccurred(nullptr, nullptr, 0);
    }

    void pump() {
        if (!wasUp) return;
        if (auth.pending || sheng_battmgr_busy(&bm)) return;
        uint8_t out[SHENG_CHARGE_REQUEST_BYTES];
        uint32_t n = sheng_battmgr_next(&bm, out);
        if (!n && chargeAuthEnabled) {
            const uint64_t now = chargeNowMs();
            if (auth.state == ChargeHostRole) {
                if (isPcUsbDataPort()) {
                    // Never issue UCSI SET_UOR on a PC USB data port (keeps USB serial/data untouched).
                    auth.host_ready = -1;
                } else {
                    auth.host_ready = qcom_ucsi_data_host ? qcom_ucsi_data_host() : -95;
                    if (!auth.host_ready && qcom_ucsi_request_data_host) ucsiSend(qcom_ucsi_request_data_host(ucsiOut));
                }
            }
            n = sheng_charge_auth_next(&auth, now, out);
            if (!n) {
                scheduleAuthTimer(now);
                return;
            }
        }
        if (!n) return;
        if (sheng_adsp_send(channel, out, n)) native_battery_stats[15] = native_battery_stats[15] + 1;  // the timer skips the field
        request->setTimeoutMS(kRequestMs);
    }
    void number(const char *key, int64_t value) {
        const OSSymbol *symbol = OSSymbol::withCString(key);
        OSNumber *n = OSNumber::withNumber((unsigned long long)value, 32);
        if (symbol && n) setPSProperty(symbol, n);
        OSSafeReleaseNULL(n); OSSafeReleaseNULL(symbol);
    }
    void flag(const char *key, bool value) {
        const OSSymbol *symbol = OSSymbol::withCString(key);
        if (symbol) setPSProperty(symbol, value ? kOSBooleanTrue : kOSBooleanFalse);
        OSSafeReleaseNULL(symbol);
    }
    void string(const char *key, const char *value) {
        const OSSymbol *symbol = OSSymbol::withCString(key);
        OSString *str = OSString::withCString(value);
        if (symbol && str) setPSProperty(symbol, str);
        OSSafeReleaseNULL(str); OSSafeReleaseNULL(symbol);
    }
    void recordRaw() {
        static const int fields[8] = {BmCapacity, BmGauge1Remaining, BmGauge1Full, BmGauge2Remaining, BmGauge2Full, BmTemperature, BmCurrent, -1};
        for (unsigned i = 0; i < 7; ++i) native_battery_raw[i] = ((bm.valid >> fields[i]) & 1u) ? bm.value[fields[i]] : -999999;
        native_battery_raw[7] = (int32_t)bm.valid;
        native_battery_raw[8] = bm.last_timeout;
        static const int charger[13] = {BmUsbOnline, BmUsbType, BmUsbAdapter, BmRealType, BmUsbLimit, BmUsbMax, BmUsbVoltage, BmUsbCurrent,
                                        BmStatus, BmChargeType, BmThermalLevel, BmChargeCurrent, BmPowerMax};
        static const int milli[13] = {0, 0, 0, 0, 1, 1, 1, 1, 0, 0, 0, 1, 0};
        if (qcom_dwc3_vbus && ((bm.valid >> BmUsbOnline) & 1u)) {
            if (bm.value[BmUsbOnline] != 0) qcom_dwc3_vbus(1);
            else if (usbDisconnected) qcom_dwc3_vbus(0);
        }
        for (unsigned i = 0; i < 13; ++i)
            native_charger_stats[i] = ((bm.valid >> charger[i]) & 1u) ? (milli[i] ? bm.value[charger[i]] / 1000 : bm.value[charger[i]]) : -1;
        static const int bits[4] = {BmAuthentic, BmSlaveAuthentic, BmPdVerified, BmInputSuspend};
        int32_t flags = 0;
        for (unsigned i = 0; i < 4; ++i)
            if ((bm.valid >> bits[i]) & 1u) flags |= (bm.value[bits[i]] != 0) << i | 1 << (i + 8);
        native_charger_stats[13] = flags;
        native_charger_stats[14] = (int32_t)(bm.limit_sets | bm.limit_tries << 8 | (uint32_t)(bm.limit_port & 0xff) << 16);
        native_charger_stats[15] = bm.limit_result;
    }
    void syncSleepHold(bool externalKnown, bool external) {
        const uint64_t until = __atomic_load_n(&gAdspWakeHoldUntilMs, __ATOMIC_ACQUIRE);
        const bool inGrace = until != 0ULL && chargeNowMs() < until;
        const bool usbOnline = ((bm.valid >> BmUsbOnline) & 1u) && bm.value[BmUsbOnline] != 0;
        uint32_t uGen = 0u, uStatus = 0u;
        const bool ucsiConn = qcom_ucsi_connection && qcom_ucsi_connection(&uGen, &uStatus) &&
                              (((uStatus >> 19) & 1u) != 0u);
        const bool cpActive = ((bm.valid >> BmFastchgMode) & 1u) && bm.value[BmFastchgMode] != 0;
        const bool cableHeld = !usbDisconnected && (wallLatched || lastExternal || ucsiConn || cpActive);
        const int32_t want = (external || usbOnline || cableHeld || (!externalKnown && inGrace) || inGrace) ? 1 : 0;
        __atomic_store_n(&native_charger_online_hold, want, __ATOMIC_RELEASE);
    }
    void stepThermal(const ShengBatterySnapshot &s) {
        const bool panelOff = effectivePanelBlank();
        sheng_battmgr_set_panel_blank(&bm, panelOff ? 1 : 0);
        if (!chargeAuthEnabled || !thermalWriteEnabled) return;
        const uint64_t now = chargeNowMs();
        if (authDiagRechecks > 0u && authDiagRecheckDueMs != 0ULL && now >= authDiagRecheckDueMs) {
            if (s.external && !isPcUsbDataPort() && auth.adapter_verified &&
                (auth.state == ChargeDone || auth.state == ChargeFailed)) {
                auth.diagnostic_due = 1;
                authDiagRechecks--;
                authDiagRecheckDueMs = authDiagRechecks ? (now + 10000ULL) : 0ULL;
                scheduleAuthTimer(now);
            } else if (!s.external) {
                authDiagRechecks = 0;
                authDiagRecheckDueMs = 0;
            }
        }
        const uint32_t dt = lastThermalMs && now >= lastThermalMs ? (uint32_t)(now - lastThermalMs) : SHENG_CT_POLL_MS;
        lastThermalMs = now;
        const uint32_t maxLevel = sheng_battmgr_thermal_level_max(&bm);
        ShengCtInput in = {};
        in.battery_mc = s.temperature_valid ? s.temperature * 10 : SHENG_CT_TEMP_NONE;
        in.board_valid = 0u;  // liuqin board NTCs not mapped; falls back cleanly to ADSP battery_mc
        in.usb_mc = SHENG_CT_TEMP_NONE;
        in.usb_valid = 0u;
        const bool effectiveExternal = s.external || (!usbDisconnected && (lastExternal || wallLatched));
        in.external = effectiveExternal ? 1u : 0u;
        in.panel_off = panelOff ? 1u : 0u;
        in.gpu_busy_pm = 0u;
        in.dt_ms = dt;
        in.max_level = maxLevel;
        ShengCtOutput out = {};
        sheng_ct_step(&thermal, &in, &out);
        // Clamp target FCC to ADSP's reported BATT_CHG_CTRL_LIM_MAX (when in uA) so we never
        // send an out-of-range 13.4 A value that liuqin 67W ADSP rejects or clamps.
        uint32_t maxFccUa = 12200000u;
        if (((bm.valid >> BmThermalLevelMax) & 1u) &&
            bm.value[BmThermalLevelMax] >= 1000000 && bm.value[BmThermalLevelMax] <= 13400000) {
            maxFccUa = (uint32_t)bm.value[BmThermalLevelMax];
        }
        const uint32_t targetFccUa = out.fcc_ua > maxFccUa ? maxFccUa : out.fcc_ua;
        // Keep XM_PROP_THERMAL_REMOVE steady across transient PD->PPS online glitches so
        // ADSP does not drop out of 2:1 fast-charge mode during renegotiation.
        const bool wallExternal = effectiveExternal && (wallLatched || !isPcUsbDataPort());
        const bool wantThermalRemove = thermalRemoveEnabled && wallExternal && out.thermal_level == 0u;
        const bool liftNeeded = effectiveExternal && out.thermal_level == 0u &&
            ((bm.valid >> BmThermalLevel) & 1u) && bm.value[BmThermalLevel] > 0 &&
            bm.value[BmThermalLevel] < 6000000 && bm.thermal_acked != 0;
        const bool fccLiftNeeded = fccWriteEnabled && effectiveExternal && targetFccUa >= 6000000u &&
            ((bm.valid >> BmChargeCurrent) & 1u) && bm.value[BmChargeCurrent] > 0 &&
            bm.value[BmChargeCurrent] < 6000000 && bm.fcc_acked != targetFccUa;
        const bool trLiftNeeded = thermalRemoveEnabled &&
            ((wantThermalRemove && bm.thermal_remove_acked != 1) ||
             (!wantThermalRemove && bm.thermal_remove_acked == 1));
        if (out.write_due || liftNeeded || fccLiftNeeded || trLiftNeeded) {
            sheng_battmgr_set_thermal_level(&bm, (int)out.thermal_level);
            if (fccWriteEnabled) {
                sheng_battmgr_set_fcc_ua(&bm, targetFccUa);
            }
            if (thermalRemoveEnabled) {
                sheng_battmgr_set_thermal_remove(&bm, wantThermalRemove ? 1 : 0);
            }
        }
        if (thermalTimer) {
            if (effectiveExternal || thermal.need_reset_send) thermalTimer->setTimeoutMS(SHENG_CT_POLL_MS);
            else thermalTimer->cancelTimeout();
        }
    }
    void logChargeTelemetry(const ShengBatterySnapshot &s) {
        const int online = s.external ? 1 : 0;
        const int usbType = ((bm.valid >> BmUsbAdapter) & 1u) ? bm.value[BmUsbAdapter]
                            : (((bm.valid >> BmUsbType) & 1u) ? bm.value[BmUsbType] : -1);
        const int realType = ((bm.valid >> BmRealType) & 1u) ? bm.value[BmRealType] : -1;
        const int powerMax = ((bm.valid >> BmPowerMax) & 1u) ? bm.value[BmPowerMax] : s.adapter_watts;
        const unsigned pdAuth = auth.adapter_verified ? 1u
                                : ((((bm.valid >> BmPdVerified) & 1u) && bm.value[BmPdVerified] == 1) ? 1u : 0u);
        unsigned gaugeAuth = auth.gauge_verified & 3u;
        if (((bm.valid >> BmAuthentic) & 1u) && bm.value[BmAuthentic] == 1) gaugeAuth |= 1u;
        if (((bm.valid >> BmSlaveAuthentic) & 1u) && bm.value[BmSlaveAuthentic] == 1) gaugeAuth |= 2u;
        const int fastchgMode = ((bm.valid >> BmFastchgMode) & 1u) ? bm.value[BmFastchgMode]
                                : (((auth.diagnostic_valid >> ChargeFastMode) & 1u) ? auth.diagnostic[ChargeFastMode] : -1);
        const int thermalLvl = ((bm.valid >> BmThermalLevel) & 1u) ? bm.value[BmThermalLevel] : (int)thermal.applied_level;
        const unsigned fccMa = (((bm.valid >> BmChargeCurrent) & 1u) && bm.value[BmChargeCurrent] > 0)
                               ? (unsigned)(bm.value[BmChargeCurrent] / 1000)
                               : (unsigned)(thermal.applied_fcc_ua / 1000u);
        const bool effExternal = s.external || (!usbDisconnected && (lastExternal || wallLatched));
        const int curUsbMv = ((bm.valid >> BmUsbVoltage) & 1u) ? (bm.value[BmUsbVoltage] / 1000) : 0;
        const bool unplugTransient = (curUsbMv < 4000) && (fastchgMode <= 0) && (s.current_ma <= 0);
        bool peakUpdated = false;
        if (effExternal && s.current_ma > peakChargeMa) { peakChargeMa = s.current_ma; peakUpdated = true; }
        if (effExternal && powerMax > peakPowerMaxW) { peakPowerMaxW = powerMax; peakUpdated = true; }
        if (effExternal && fastchgMode > peakFastchgMode) { peakFastchgMode = fastchgMode; peakUpdated = true; }
        if (effExternal && !unplugTransient && !isPcUsbDataPort() && (realType >= 2 || powerMax > 33 || pdAuth != 0u)) {
            wallLatched = true;
            if (pdAuth > peakPdAuth) { peakPdAuth = pdAuth; peakUpdated = true; }
            const int32_t nextAuthState = (auth.state != ChargeIdle || lastWallAuthState < 0)
                                          ? (int32_t)auth.state : lastWallAuthState;
            if (lastWallAuthState != nextAuthState || lastWallAuthResult != auth.result ||
                (realType >= 2 && lastWallRealType != realType) || lastWallFccMa != (int32_t)fccMa ||
                lastWallThermalLevel != thermalLvl || (fastchgMode >= 0 && lastWallFastchgMode != fastchgMode)) {
                peakUpdated = true;
            }
            lastWallAuthState = nextAuthState;
            lastWallAuthResult = auth.result;
            if (realType >= 2) lastWallRealType = realType;
            if (fastchgMode >= 0) lastWallFastchgMode = fastchgMode;
            if ((bm.valid >> BmUsbVoltage) & 1u) {
                lastWallUsbMv = bm.value[BmUsbVoltage] / 1000;
                if (lastWallUsbMv > peakUsbMv) { peakUsbMv = lastWallUsbMv; peakUpdated = true; }
            }
            if ((bm.valid >> BmUsbCurrent) & 1u) {
                lastWallUsbMa = bm.value[BmUsbCurrent] / 1000;
                if (lastWallUsbMa > peakUsbMa) { peakUsbMa = lastWallUsbMa; peakUpdated = true; }
            }
            if ((bm.valid >> BmUsbLimit) & 1u) lastWallUsbLimitMa = bm.value[BmUsbLimit] / 1000;
            if ((bm.valid >> BmUsbMax) & 1u) lastWallUsbMaxMa = bm.value[BmUsbMax] / 1000;
            if ((auth.diagnostic_valid >> ChargeAdapterSvid) & 1u) {
                if (lastWallSvid != auth.diagnostic[ChargeAdapterSvid]) peakUpdated = true;
                lastWallSvid = auth.diagnostic[ChargeAdapterSvid];
            }
            if ((auth.diagnostic_valid >> ChargePdo2) & 1u) {
                if (lastWallPdo2 != auth.diagnostic[ChargePdo2]) peakUpdated = true;
                lastWallPdo2 = auth.diagnostic[ChargePdo2];
            }
            if ((auth.diagnostic_valid >> ChargeAdapterIdValue) & 1u) {
                if (lastWallAdapterId != auth.diagnostic[ChargeAdapterIdValue]) peakUpdated = true;
                lastWallAdapterId = auth.diagnostic[ChargeAdapterIdValue];
            }
            if ((auth.diagnostic_valid >> ChargeQuickType) & 1u) {
                if (lastWallQuickType != auth.diagnostic[ChargeQuickType]) peakUpdated = true;
                lastWallQuickType = auth.diagnostic[ChargeQuickType];
                if (lastWallQuickType > peakQuickType) { peakQuickType = lastWallQuickType; peakUpdated = true; }
            }
            if ((auth.diagnostic_valid >> ChargeApdoMax) & 1u) {
                if (lastWallApdoMax != auth.diagnostic[ChargeApdoMax]) peakUpdated = true;
                lastWallApdoMax = auth.diagnostic[ChargeApdoMax];
                if (lastWallApdoMax > peakApdoMax) { peakApdoMax = lastWallApdoMax; peakUpdated = true; }
            }
            if ((auth.diagnostic_valid >> ChargePpsPtf) & 1u) {
                if (lastWallCurrentState != auth.diagnostic[ChargePpsPtf]) peakUpdated = true;
                lastWallCurrentState = auth.diagnostic[ChargePpsPtf];
            }
            if ((auth.diagnostic_valid >> ChargePump1Ok) & 1u) lastWallCp1Ok = auth.diagnostic[ChargePump1Ok];
            if ((auth.diagnostic_valid >> ChargePump2Ok) & 1u) lastWallCp2Ok = auth.diagnostic[ChargePump2Ok];
            if ((auth.diagnostic_valid >> ChargePump1Current) & 1u) {
                lastWallCp1Ibus = auth.diagnostic[ChargePump1Current];
                if (lastWallCp1Ibus > peakCp1Ibus) { peakCp1Ibus = lastWallCp1Ibus; peakUpdated = true; }
            }
            if ((auth.diagnostic_valid >> ChargePump2Current) & 1u) {
                lastWallCp2Ibus = auth.diagnostic[ChargePump2Current];
                if (lastWallCp2Ibus > peakCp2Ibus) { peakCp2Ibus = lastWallCp2Ibus; peakUpdated = true; }
            }
            if ((auth.diagnostic_valid >> ChargePumpVoltage) & 1u) {
                lastWallCpVbus = auth.diagnostic[ChargePumpVoltage];
                if (lastWallCpVbus > peakCpVbus) { peakCpVbus = lastWallCpVbus; peakUpdated = true; }
            }
            if ((auth.diagnostic_valid >> ChargePumpBatteryVoltage) & 1u) lastWallCpVbat = auth.diagnostic[ChargePumpBatteryVoltage];
            if ((auth.diagnostic_valid >> ChargeFg1Ibatt) & 1u) lastWallFg1Ma = auth.diagnostic[ChargeFg1Ibatt];
            if ((auth.diagnostic_valid >> ChargeFg2Ibatt) & 1u) lastWallFg2Ma = auth.diagnostic[ChargeFg2Ibatt];
            if ((auth.diagnostic_valid >> ChargeDieTemp) & 1u) lastWallDieTemp = auth.diagnostic[ChargeDieTemp];
            if ((auth.diagnostic_valid >> ChargeSlaveDieTemp) & 1u) lastWallSlaveDieTemp = auth.diagnostic[ChargeSlaveDieTemp];
            if ((auth.diagnostic_valid >> ChargeConnTemp) & 1u) lastWallConnTemp = auth.diagnostic[ChargeConnTemp];
            lastWallFccMa = (int32_t)fccMa;
            if (lastWallFccMa > peakFccMa) { peakFccMa = lastWallFccMa; peakUpdated = true; }
            lastWallThermalLevel = thermalLvl;
            if (lastWallThermalLevel > peakThermalLevel) { peakThermalLevel = lastWallThermalLevel; peakUpdated = true; }
        }
        if (liuqin_pen_dock_update) {
            const bool h3v = ((bm.valid >> BmPenHall3) & 1u) != 0u;
            const bool h4v = ((bm.valid >> BmPenHall4) & 1u) != 0u;
            const bool socv = ((bm.valid >> BmPenSoc) & 1u) != 0u;
            const bool iov = ((bm.valid >> BmPenTxIout) & 1u) != 0u;
            const bool vov = ((bm.valid >> BmPenTxVout) & 1u) != 0u;
            const int32_t h3 = h3v ? bm.value[BmPenHall3] : 1;
            const int32_t h4 = h4v ? bm.value[BmPenHall4] : 1;
            const uint32_t docked = (h3v && h4v && !(!!h3 && !!h4)) ? 1u : 0u;
            const int32_t rawSoc = socv ? bm.value[BmPenSoc] : -1;
            const uint32_t penSoc = (rawSoc >= 0 && rawSoc <= 100) ? (uint32_t)rawSoc : 0x7fu;
            const int32_t txIout = iov ? bm.value[BmPenTxIout] : 0;
            const int32_t txVout = vov ? bm.value[BmPenTxVout] : 0;
            const uint32_t vmask = (h3v ? 1u : 0u) | (h4v ? 2u : 0u) | (socv ? 4u : 0u) |
                                   (iov ? 8u : 0u) | (vov ? 16u : 0u);
            liuqin_pen_dock_update(docked, penSoc, txIout, txVout, h3, h4, vmask);
        }
        const uint32_t thermalSig = (uint32_t)(thermalLvl > 100 ? (thermalLvl / 100000) : thermalLvl) & 0xffu;
        const uint64_t sig = ((uint64_t)(online & 1) << 0) |
                             ((uint64_t)(usbType & 0xff) << 4) |
                             ((uint64_t)(realType & 0xff) << 12) |
                             ((uint64_t)(pdAuth & 1u) << 20) |
                             ((uint64_t)(gaugeAuth & 3u) << 21) |
                             ((uint64_t)(fastchgMode > 0 ? 1u : 0u) << 23) |
                             ((uint64_t)thermalSig << 24) |
                             ((uint64_t)((fccMa / 100u) & 0xfffu) << 32) |
                             ((uint64_t)(auth.state & 0x1fu) << 44);
        if (sig != lastChargeSig) {
            lastChargeSig = sig;
            IOLog("[charge] online=%d usb=%d real=%d pmax=%dW v=%dmV i=%dmA pd=%u fg=%u fm=%d auth=%u/%d t=%d tset=%u/%d trem=%u/%d fcc=%umA/%u\n",
                  online, usbType, realType, powerMax, s.voltage_mv, s.current_ma,
                  pdAuth, gaugeAuth, fastchgMode, auth.state, auth.result, thermalLvl,
                  bm.thermal_sets, bm.thermal_result, bm.thermal_remove_sets, bm.thermal_remove_result, fccMa, bm.fcc_sets);
        }
        const uint64_t tsig = sig ^ ((uint64_t)(uint32_t)(s.current_ma / 50) << 49) ^
                              ((uint64_t)((bm.thermal_sets + bm.thermal_remove_sets + bm.fcc_sets + bm.blank_sets) & 0xffu) << 56) ^
                              ((uint64_t)(uint32_t)(powerMax & 0xff) << 1) ^
                              ((uint64_t)(thermalRemoveEnabled ? 1u : 0u) << 3);
        if (peakUpdated || tsig != lastTelemetrySig) {
            lastTelemetrySig = tsig;
            if (OSDictionary *tel = OSDictionary::withCapacity(96)) {
                const auto put = [&](const char *k, int64_t v) {
                    OSNumber *n = OSNumber::withNumber((unsigned long long)(int32_t)v, 32);
                    if (n) { tel->setObject(k, n); n->release(); }
                };
                const int thermalMax = ((bm.valid >> BmThermalLevelMax) & 1u) ? bm.value[BmThermalLevelMax] : -1;
                const int usbLimitMa = ((bm.valid >> BmUsbLimit) & 1u) ? bm.value[BmUsbLimit] / 1000 : -1;
                const int usbMaxMa = ((bm.valid >> BmUsbMax) & 1u) ? bm.value[BmUsbMax] / 1000 : -1;
                const int usbMv = ((bm.valid >> BmUsbVoltage) & 1u) ? bm.value[BmUsbVoltage] / 1000 : -1;
                const int usbMa = ((bm.valid >> BmUsbCurrent) & 1u) ? bm.value[BmUsbCurrent] / 1000 : -1;
                const int fg1Rm = ((bm.valid >> BmGauge1Remaining) & 1u) ? bm.value[BmGauge1Remaining] : -1;
                const int fg1Fcc = ((bm.valid >> BmGauge1Full) & 1u) ? bm.value[BmGauge1Full] : -1;
                const int fg2Rm = ((bm.valid >> BmGauge2Remaining) & 1u) ? bm.value[BmGauge2Remaining] : -1;
                const int fg2Fcc = ((bm.valid >> BmGauge2Full) & 1u) ? bm.value[BmGauge2Full] : -1;
                uint32_t ucsiGen = 0u, ucsiStatus = 0u;
                if (qcom_ucsi_connection) (void)qcom_ucsi_connection(&ucsiGen, &ucsiStatus);
                put("Online", online);
                put("UsbType", usbType);
                put("RealType", realType);
                put("PowerMaxW", powerMax);
                put("PeakPowerMaxW", peakPowerMaxW);
                put("FastchgMode", fastchgMode);
                put("PeakFastchgMode", peakFastchgMode);
                put("CurrentMa", s.current_ma);
                put("PeakChargeMa", peakChargeMa);
                put("FccMa", (int64_t)fccMa);
                put("FccSets", bm.fcc_sets);
                put("FccResult", bm.fcc_result);
                put("ThermalRemove", thermalRemoveEnabled ? 1 : 0);
                put("ThermalRemoveAcked", bm.thermal_remove_acked);
                put("ThermalRemoveSets", bm.thermal_remove_sets);
                put("ThermalRemoveResult", bm.thermal_remove_result);
                put("PanelBlank", effectivePanelBlank() ? 1 : 0);
                put("PanelBlankSets", bm.blank_sets);
                put("PanelBlankResult", bm.blank_result);
                put("SleepHold", __atomic_load_n(&native_charger_online_hold, __ATOMIC_ACQUIRE));
                put("ThermalLevel", thermalLvl);
                put("ThermalMax", thermalMax);
                put("ThermalSets", bm.thermal_sets);
                put("ThermalResult", bm.thermal_result);
                put("UsbLimitMa", usbLimitMa);
                put("UsbMaxMa", usbMaxMa);
                put("UsbMv", usbMv);
                put("UsbMa", usbMa);
                put("UcsiGen", (int64_t)ucsiGen);
                put("UcsiStatus", (int64_t)ucsiStatus);
                put("OnlineGlitches", onlineGlitches);
                put("PdAuth", pdAuth);
                put("GaugeAuth", gaugeAuth);
                put("SlaveGaugeAuth", (gaugeAuth >> 1) & 1u);
                put("Fg1Rm", fg1Rm);
                put("Fg1Fcc", fg1Fcc);
                put("Fg2Rm", fg2Rm);
                put("Fg2Fcc", fg2Fcc);
                put("AuthGen", auth.generation);
                put("AuthState", auth.state);
                put("AuthResult", auth.result);
                put("AuthErrors", auth.errors);
                put("AuthRetries", auth.retries);
                put("PeakPdAuth", peakPdAuth);
                put("PeakCp1Ibus", peakCp1Ibus);
                put("PeakCp2Ibus", peakCp2Ibus);
                put("PeakCpVbus", peakCpVbus);
                put("PeakUsbMv", peakUsbMv);
                put("PeakUsbMa", peakUsbMa);
                put("PeakFccMa", peakFccMa);
                put("PeakThermalLevel", peakThermalLevel);
                put("PeakApdoMax", peakApdoMax);
                put("PeakQuickType", peakQuickType);
                put("LastWallAuthState", lastWallAuthState);
                put("LastWallAuthResult", lastWallAuthResult);
                put("LastWallRealType", lastWallRealType);
                put("LastWallSvid", lastWallSvid);
                put("LastWallPdo2", lastWallPdo2);
                put("LastWallAdapterId", lastWallAdapterId);
                put("LastWallFastchgMode", lastWallFastchgMode);
                put("LastWallQuickType", lastWallQuickType);
                put("LastWallApdoMax", lastWallApdoMax);
                put("LastWallCurrentState", lastWallCurrentState);
                put("LastWallFccMa", lastWallFccMa);
                put("LastWallThermalLevel", lastWallThermalLevel);
                put("LastWallUsbMv", lastWallUsbMv);
                put("LastWallUsbMa", lastWallUsbMa);
                put("LastWallUsbLimitMa", lastWallUsbLimitMa);
                put("LastWallUsbMaxMa", lastWallUsbMaxMa);
                put("LastWallCp1Ok", lastWallCp1Ok);
                put("LastWallCp2Ok", lastWallCp2Ok);
                put("LastWallCp1Ibus", lastWallCp1Ibus);
                put("LastWallCp2Ibus", lastWallCp2Ibus);
                put("LastWallCpVbus", lastWallCpVbus);
                put("LastWallCpVbat", lastWallCpVbat);
                put("LastWallFg1Ma", lastWallFg1Ma);
                put("LastWallFg2Ma", lastWallFg2Ma);
                put("LastWallDieTemp", lastWallDieTemp);
                put("LastWallSlaveDieTemp", lastWallSlaveDieTemp);
                put("LastWallConnTemp", lastWallConnTemp);
                setProperty("ShengChargeTelemetry", tel);
                tel->release();
            }
        }
    }
    void publish() {
        ShengBatterySnapshot s;
        sheng_battmgr_snapshot(&bm, &s);
        const bool cpActive = ((bm.valid >> BmFastchgMode) & 1u) && bm.value[BmFastchgMode] != 0;
        const bool effExternal = s.external || (!usbDisconnected && (lastExternal || wallLatched || cpActive));
        syncSleepHold(s.source_known != 0, effExternal);
        setBatteryInstalled(s.present);
        if (s.source_known) {
            setExternalConnected(effExternal);
            setExternalChargeCapable(effExternal);
            // iPadOS powerd reads AppleRawExternalConnected to allow displayed battery % to rise while charging.
            flag("AppleRawExternalConnected", effExternal);
            if (effExternal != lastExternal) {
                lastExternal = effExternal;
                if (refresh) refresh->setTimeoutMS(refreshIntervalMs());
            }
        }
        if (s.source_known && s.status_known) setIsCharging(effExternal && (s.charging || cpActive));
        setAtWarnLevel(s.present && !effExternal && s.percent <= 10);
        setAtCriticalLevel(s.critical);
        setCurrentCapacity((unsigned)s.percent);
        setMaxCapacity(100);
        setVoltage((unsigned)(s.voltage_mv > 0 ? s.voltage_mv : 0));
        if (bm.valid & (UINT64_C(1) << BmCurrent)) setAmperage(s.current_ma);
        if (s.cycles > 0) setCycleCount((unsigned)s.cycles);
        setTimeRemaining(s.charging ? (s.time_to_full_min >= 0 ? s.time_to_full_min : 0xffff)
                                    : (s.time_to_empty_min >= 0 ? s.time_to_empty_min : 0xffff));
        if (s.source_known && s.status_known) flag("FullyCharged", s.fully_charged);
        string(kIOPMPSBatteryHealthKey, "Good");
        number("PermanentFailureStatus", 0);
        if (s.full_mah > 0 && s.design_mah > 0) {
            int pct = (s.full_mah * 100 + s.design_mah / 2) / s.design_mah;
            if (pct < 1) pct = 1;
            if (pct > 100) pct = 100;
            number("MaximumCapacityPercent", pct);
        }
        if (bm.valid & (UINT64_C(1) << BmCurrent)) number("InstantAmperage", s.current_ma);
        if (s.temperature_valid) number("Temperature", s.temperature);
        if (s.raw_mah > 0) number("AppleRawCurrentCapacity", s.raw_mah);
        if (s.full_mah > 0) {number("AppleRawMaxCapacity", s.full_mah); number("NominalChargeCapacity", s.full_mah);}
        if (s.design_mah > 0) number("DesignCapacity", s.design_mah);
        if (OSDictionary *bdata = OSDictionary::withCapacity(8)) {
            const auto putNum = [&](const char *k, int64_t v) {
                OSNumber *n = OSNumber::withNumber((unsigned long long)v, 32);
                if (n) {bdata->setObject(k, n); n->release();}
            };
            if (s.design_mah > 0) putNum("DesignCapacity", s.design_mah);
            if (s.full_mah > 0) {
                putNum("NominalChargeCapacity", s.full_mah);
                putNum("FullChargeCapacity", s.full_mah);
            }
            putNum("CycleCount", s.cycles > 0 ? s.cycles : 0);
            putNum("PermanentFailureStatus", 0);
            putNum("StateOfCharge", s.percent);
            const OSSymbol *key = OSSymbol::withCString("BatteryData");
            if (key) setPSProperty(key, bdata);
            OSSafeReleaseNULL(key);
            bdata->release();
        }
        if (OSDictionary *cdata = OSDictionary::withCapacity(4)) {
            const auto putNum = [&](const char *k, uint32_t v) {
                OSNumber *n = OSNumber::withNumber((unsigned long long)v, 32);
                if (n) {cdata->setObject(k, n); n->release();}
            };
            const uint32_t notChargingReason = (!s.external || s.charging) ? 0u : 0x1u;
            putNum("IsCharging", s.charging ? 1u : 0u);
            putNum("NotChargingReason", notChargingReason);
            putNum("SlowChargingReason", 0u);
            const OSSymbol *key = OSSymbol::withCString("ChargerData");
            if (key) setPSProperty(key, cdata);
            OSSafeReleaseNULL(key);
            cdata->release();
        }
        OSDictionary *adapter = OSDictionary::withCapacity(5);
        if (adapter) {
            OSNumber *family = OSNumber::withNumber(s.adapter_family, 32);
            if (family) {adapter->setObject(kIOPMPSAdapterDetailsFamilyKey, family); family->release();}
            if (s.external) {
                OSNumber *w = OSNumber::withNumber((unsigned long long)s.adapter_watts, 32), *mv = OSNumber::withNumber((unsigned long long)s.adapter_mv, 32),
                         *ma = OSNumber::withNumber((unsigned long long)s.adapter_ma, 32);
                if (w) {adapter->setObject(kIOPMPSAdapterDetailsWattsKey, w); w->release();}
                if (mv) {adapter->setObject(kIOPMPSAdapterDetailsVoltage, mv); mv->release();}
                if (ma) {adapter->setObject(kIOPMPSAdapterDetailsAmperageKey, ma); ma->release();}
            }
            const OSSymbol *key = OSSymbol::withCString(kIOPMPSAdapterDetailsKey);
            if (key) setPSProperty(key, adapter);
            OSSafeReleaseNULL(key);
            adapter->release();
        }
        native_battery_stats[1] = s.percent; native_battery_stats[2] = s.voltage_mv; native_battery_stats[3] = s.current_ma;
        native_battery_stats[4] = s.temperature;
        native_battery_stats[5] = s.present | s.external << 1 | s.charging << 2 | s.fully_charged << 3 | bm.enabled << 4;
        native_battery_stats[10] = ((bm.valid >> BmUsbType) & 1u) ? bm.value[BmUsbType] : -1;
        native_battery_stats[11] = s.full_mah; native_battery_stats[12] = s.design_mah; native_battery_stats[13] = s.cycles;
        recordRaw();
        if (chargeAuthEnabled) stepThermal(s);
        logChargeTelemetry(s);
        if (!published && !s.charge_known) return;  // no charge reading yet: 0 % would read as an empty battery
        if (!published) {
            // The properties are in place before anyone finds the service.
            published = true;
            registerService();
            native_battery_stats[0] = 4;
        }
        updateStatus();
    }
    void counters() {
        native_battery_stats[6] = (int32_t)bm.cycles_done;
        native_battery_stats[7] = (int32_t)bm.responses;
        native_battery_stats[8] = (int32_t)(bm.timeouts | bm.errors << 16);
        native_battery_stats[9] = (int32_t)bm.notifications;
        native_battery_stats[14] = (native_battery_stats[14] & 0xffff) | (int32_t)(bm.ignored << 16);
        native_charger_auth_stats[0] = (int32_t)auth.state;
        native_charger_auth_stats[1] = (int32_t)auth.generation;
        native_charger_auth_stats[2] = auth.result; native_charger_auth_stats[3] = auth.last_result;
        native_charger_auth_stats[4] = (int32_t)auth.gauge_verified; native_charger_auth_stats[5] = (int32_t)auth.adapter_verified;
        native_charger_auth_stats[6] = auth.pending ? (int32_t)(auth.opcode | auth.property << 8) : 0;
        native_charger_auth_stats[7] = (int32_t)auth.reads; native_charger_auth_stats[8] = (int32_t)auth.writes;
        native_charger_auth_stats[9] = (int32_t)auth.errors; native_charger_auth_stats[10] = (int32_t)auth.timeouts;
        native_charger_auth_stats[11] = (int32_t)auth.retries; native_charger_auth_stats[12] = auth.host_ready;
        native_charger_auth_stats[13] = (int32_t)auth.diagnostic_valid;
        constexpr unsigned kMaxDiag = (unsigned)(sizeof(native_charger_auth_stats) / sizeof(native_charger_auth_stats[0])) - 14u;
        for (unsigned i = 0; i < ChargeDiagnosticCount && i < kMaxDiag; ++i)
            native_charger_auth_stats[14+i] = ((auth.diagnostic_valid >> i) & 1u) ? auth.diagnostic[i] : -1;
    }
    void handle(int result) {
        if (result == BmCycleDone) {
            publish();
            if (chargeAuthEnabled && !observeCable() && ((bm.valid >> BmUsbOnline) & 1u)) {
                const uint64_t now = chargeNowMs();
                int type = ((bm.valid >> BmUsbAdapter) & 1u) ? bm.value[BmUsbAdapter] : 0;
                if (!type && ((bm.valid >> BmUsbType) & 1u)) type = bm.value[BmUsbType];
                if (type < 6 && ((bm.valid >> BmRealType) & 1u) && bm.value[BmRealType] >= 6 && bm.value[BmRealType] <= 8)
                    type = bm.value[BmRealType];
                sheng_charge_auth_observe(&auth, bm.value[BmUsbOnline], type, now);
                scheduleAuthTimer(now);
            }
        }
        pump();
        counters();
    }

    static void inboxAction(OSObject *owner, IOInterruptEventSource *, int) {
        ShengBattery *self = OSDynamicCast(ShengBattery, owner);
        if (!self || !self->channel) return;
        if (__atomic_exchange_n(&self->channelChanged, 0u, __ATOMIC_ACQ_REL)) {
            const bool up = __atomic_load_n(&self->channelUp, __ATOMIC_ACQUIRE) != 0;
            // A down/up pair may coalesce into one event. Remember the loss so the latest cover state is always replayed.
            if (__atomic_exchange_n(&self->channelLost, 0u, __ATOMIC_ACQ_REL)) {
                self->request->cancelTimeout();
                self->authTimer->cancelTimeout();
                self->thermalTimer->cancelTimeout();
                sheng_battmgr_init(&self->bm);
                sheng_charge_auth_init(&self->auth, self->chargeAuthEnabled ? &kChargeCrypto : nullptr);
                sheng_ct_init(&self->thermal);
                self->lastThermalMs = 0;
                self->lastGaugeVerified = 0;
                self->onlineZeroStreak = 0;
                self->authDiagRechecks = 0;
                self->authDiagRecheckDueMs = 0;
                self->cableKnown = self->usbDisconnected = self->lastAdapterVerified = self->lastExternal = self->wallLatched = false;
                self->bm.sdp_limit_ua = self->sdpLimit;
                self->wasUp = false;
            }
            const bool before = self->wasUp;
            self->wasUp = up;
            if (up && !before) {
                const int attached = __atomic_load_n(&gKeyboardAttached, __ATOMIC_ACQUIRE);
                if (attached >= 0) sheng_battmgr_keyboard(&self->bm, attached);
                native_battery_stats[0] = self->published ? 4 : 3;
                uint8_t enable[SHENG_BATTMGR_ENABLE_BYTES];
                sheng_adsp_send(self->channel, enable, sheng_battmgr_enable_request(enable));
                if (qcom_ucsi_start && self->ucsiDelayMs) {self->ucsiPending = true; self->ucsiTimer->setTimeoutMS(self->ucsiDelayMs);}
                else if (qcom_ucsi_start) self->ucsiSend(qcom_ucsi_start(self->ucsiOut));
                sheng_battmgr_refresh(&self->bm, 1);
                self->pump();
                self->refresh->setTimeoutMS(self->refreshIntervalMs());
            }
            if (!up && before) {
                self->request->cancelTimeout(); self->authTimer->cancelTimeout(); self->thermalTimer->cancelTimeout();
                sheng_battmgr_init(&self->bm); self->bm.sdp_limit_ua = self->sdpLimit;
                sheng_charge_auth_init(&self->auth, self->chargeAuthEnabled ? &kChargeCrypto : nullptr);
                sheng_ct_init(&self->thermal);
                self->lastThermalMs = 0;
                self->lastGaugeVerified = 0;
                self->onlineZeroStreak = 0;
                self->authDiagRechecks = 0;
                self->authDiagRecheckDueMs = 0;
                self->cableKnown = self->usbDisconnected = self->lastAdapterVerified = self->lastExternal = self->wallLatched = false;
                self->syncSleepHold(true, false);
            }
        }
        const int attached = __atomic_load_n(&gKeyboardAttached, __ATOMIC_ACQUIRE);
        if (self->wasUp && attached >= 0) {
            sheng_battmgr_keyboard(&self->bm, attached);
            self->pump();
        }
        if (self->wasUp) {
            sheng_battmgr_set_panel_blank(&self->bm, self->effectivePanelBlank() ? 1 : 0);
            if (__atomic_exchange_n(&gForceRefreshWanted, 0u, __ATOMIC_ACQ_REL)) {
                sheng_battmgr_refresh(&self->bm, 0);
            }
            self->pump();
        }
        for (;;) {
            uint8_t data[kMessage];
            uint32_t length = 0;
            IOSimpleLockLock(self->ringLock);
            if (self->ringCount) {
                auto &slot = self->ring[self->ringHead];
                length = slot.length;
                memcpy(data, slot.data, length);
                self->ringHead = (self->ringHead + 1) % kRing;
                self->ringCount--;
            }
            IOSimpleLockUnlock(self->ringLock);
            if (!length) break;
            if (qcom_ucsi_receive && length >= 4 && (data[0] | data[1] << 8 | data[2] << 16 | (uint32_t)data[3] << 24) == 32779u) {
                self->ucsiSend(qcom_ucsi_receive(data, length, self->ucsiOut));
                self->observeCable();
                self->pump();
                continue;
            }
            if (sheng_charge_auth_receive(&self->auth, data, length, chargeNowMs())) {
                self->request->cancelTimeout();
                if (self->auth.gauge_verified != self->lastGaugeVerified) {
                    self->lastGaugeVerified = self->auth.gauge_verified;
                    if ((self->auth.gauge_verified & 3u) == 3u) {
                        sheng_battmgr_reset_thermal_ack(&self->bm);
                        sheng_battmgr_refresh(&self->bm, 1);
                    }
                }
                if (self->auth.adapter_verified && !self->lastAdapterVerified) {
                    self->lastAdapterVerified = true;
                    self->authDiagRechecks = 3;
                    self->authDiagRecheckDueMs = chargeNowMs() + 5000ULL;
                    sheng_battmgr_reset_thermal_ack(&self->bm);
                    sheng_battmgr_refresh(&self->bm, 1);
                }
                if (self->auth.state == ChargeDiagnostics && !self->auth.diagnostic_cursor)
                    sheng_battmgr_refresh(&self->bm, 1);
                self->handle(BmAnswer);
                continue;
            }
            const bool onlineReply = self->bm.in_flight && self->bm.cursor == BmUsbOnline;
            const int result = sheng_battmgr_receive(&self->bm, data, length);
            if (onlineReply && (result == BmAnswer || result == BmCycleDone) && ((self->bm.valid >> BmUsbOnline) & 1u)) {
                if (self->bm.value[BmUsbOnline] == 0) {
                    uint32_t uGen = 0, uStatus = 0;
                    const bool ucsiKnown = qcom_ucsi_connection && qcom_ucsi_connection(&uGen, &uStatus);
                    const bool ucsiConn = ucsiKnown && (((uStatus >> 19) & 1u) != 0u);
                    self->onlineZeroStreak++;
                    if (ucsiConn || (!ucsiKnown && self->onlineZeroStreak < 3u)) {
                        /* Transient PD -> PPS switchover drop while CC cable stays connected:
                         * never kill MiPPS auth or reset thermal/FCC acks mid-renegotiation. */
                        self->onlineGlitches++;
                    } else {
                        const bool wasDisconnected = self->usbDisconnected;
                        self->usbDisconnected = true;
                        if (!wasDisconnected) {
                            self->lastAdapterVerified = false;
                            self->wallLatched = false;
                            self->lastGaugeVerified = 0;
                            self->authDiagRechecks = 0;
                            self->authDiagRecheckDueMs = 0;
                            sheng_charge_auth_observe(&self->auth, 0, 0, chargeNowMs());
                            self->authTimer->cancelTimeout();
                            sheng_battmgr_reset_thermal_ack(&self->bm);
                        }
                        self->syncSleepHold(true, false);
                    }
                } else {
                    self->onlineZeroStreak = 0;
                    self->usbDisconnected = false;
                    self->syncSleepHold(true, true);
                }
            }
            if (result == BmAnswer || result == BmCycleDone) self->request->cancelTimeout();
            self->handle(result);
        }
    }
    static void requestAction(OSObject *owner, IOTimerEventSource *) {
        ShengBattery *self = OSDynamicCast(ShengBattery, owner);
        if (!self || !self->wasUp) return;
        if (self->auth.pending) {
            sheng_charge_auth_timeout(&self->auth, chargeNowMs()); self->handle(BmAnswer); return;
        }
        const uint32_t before = self->bm.cycles_done;
        sheng_battmgr_timeout(&self->bm);
        self->handle(self->bm.cycles_done != before ? BmCycleDone : BmAnswer);
    }
    static void refreshAction(OSObject *owner, IOTimerEventSource *sender) {
        ShengBattery *self = OSDynamicCast(ShengBattery, owner);
        if (!self || !self->wasUp) return;
        sheng_battmgr_refresh(&self->bm, ++self->refreshes % kSlowEvery == 0);
        self->handle(BmAnswer);
        sender->setTimeoutMS(self->refreshIntervalMs());
    }
    static void authAction(OSObject *owner, IOTimerEventSource *) {
        ShengBattery *self = OSDynamicCast(ShengBattery, owner);
        if (self && self->wasUp) self->handle(BmAnswer);
    }
    static void thermalAction(OSObject *owner, IOTimerEventSource *) {
        ShengBattery *self = OSDynamicCast(ShengBattery, owner);
        if (!self || !self->wasUp || !self->chargeAuthEnabled || !self->thermalWriteEnabled) return;
        ShengBatterySnapshot s;
        sheng_battmgr_snapshot(&self->bm, &s);
        self->stepThermal(s);
        self->pump();
    }

public:
    bool startBattery() {
        sheng_battmgr_init(&bm);
        sheng_ct_init(&thermal);
        // Enable SM8475 liuqin single-cell 67W MiPPS fast-charge auth by default; charge-auth=0 disables it.
        uint32_t authentication = 1;
        PE_parse_boot_argn("charge-auth", &authentication, sizeof authentication);
        chargeAuthEnabled = authentication != 0;
        uint32_t thermalWrite = 1;
        PE_parse_boot_argn("charge-thermal-write", &thermalWrite, sizeof thermalWrite);
        thermalWriteEnabled = thermalWrite != 0;
        uint32_t thermalRemove = 1;
        PE_parse_boot_argn("charge-thermal-remove", &thermalRemove, sizeof thermalRemove);
        thermalRemoveEnabled = thermalRemove != 0;
        uint32_t fccWrite = 1;
        PE_parse_boot_argn("charge-fcc-write", &fccWrite, sizeof fccWrite);
        fccWriteEnabled = fccWrite != 0;
        uint32_t blankForce = 0;
        PE_parse_boot_argn("charge-blank-force", &blankForce, sizeof blankForce);
        forceBlankState = blankForce != 0;
        sheng_charge_auth_init(&auth, chargeAuthEnabled ? &kChargeCrypto : nullptr);
        uint32_t ma = 0;
        if (PE_parse_boot_argn("usb-sdp-ma", &ma, sizeof ma)) bm.sdp_limit_ua = ma > 3000 ? 3000000u : ma * 1000u;
        sdpLimit = bm.sdp_limit_ua;
        uint32_t delay = 0;
        if (PE_parse_boot_argn("ucsi-delay", &delay, sizeof delay)) ucsiDelayMs = delay > 600 ? 600000u : delay * 1000u;
        loop = IOWorkLoop::workLoop();
        ringLock = IOSimpleLockAlloc();
        inbox = IOInterruptEventSource::interruptEventSource(this, &ShengBattery::inboxAction);
        request = IOTimerEventSource::timerEventSource(this, &ShengBattery::requestAction);
        refresh = IOTimerEventSource::timerEventSource(this, &ShengBattery::refreshAction);
        ucsiTimer = IOTimerEventSource::timerEventSource(this, &ShengBattery::ucsiTick);
        authTimer = IOTimerEventSource::timerEventSource(this, &ShengBattery::authAction);
        thermalTimer = IOTimerEventSource::timerEventSource(this, &ShengBattery::thermalAction);
        if (!loop || !ringLock || !inbox || !request || !refresh || !ucsiTimer || !authTimer || !thermalTimer ||
            loop->addEventSource(inbox) != kIOReturnSuccess ||
            loop->addEventSource(request) != kIOReturnSuccess || loop->addEventSource(refresh) != kIOReturnSuccess ||
            loop->addEventSource(ucsiTimer) != kIOReturnSuccess || loop->addEventSource(authTimer) != kIOReturnSuccess ||
            loop->addEventSource(thermalTimer) != kIOReturnSuccess)
            return false;
        native_battery_stats[0] = 1;
        const ShengAdspClient client = {&ShengBattery::dspState, &ShengBattery::dspReceive};
        channel = sheng_adsp_channel ? sheng_adsp_channel("PMIC_RTR_ADSP_APPS", 1024, 4, 0, &client, this) : nullptr;
        if (!channel) return false;
        native_battery_stats[0] = 2;
        __atomic_store_n(&gKeyboardInbox, inbox, __ATOMIC_RELEASE);
        inbox->interruptOccurred(nullptr, nullptr, 0);  // replay a cover state received before this service started
        return true;
    }
};
OSDefineMetaClassAndStructors(ShengBattery, IOPMPowerSource)

// Called by BatteryProbe.cpp once this file's classes are registered.
extern "C" void sheng_battery_start(void) {
    ShengBattery *battery = OSTypeAlloc(ShengBattery);
    if (!battery || !battery->init() || !battery->attach(IOService::getPlatform())) {
        if (battery) battery->release();
        native_battery_stats[0] = -1;
        return;
    }
    if (!battery->startBattery()) {
        native_battery_stats[0] = native_battery_stats[0] > 0 ? -native_battery_stats[0] - 1 : -1;
        battery->detach(IOService::getPlatform());
        battery->release();
        return;
    }
    battery->release();  // the platform's attachment keeps it
}

// Nonblocking handoff; PMIC requests stay on the battery work loop and share its one-request queue.
extern "C" void sheng_battery_keyboard_attached(int attached) {
    __atomic_store_n(&gKeyboardAttached, attached ? 1 : 0, __ATOMIC_RELEASE);
    IOInterruptEventSource *event = __atomic_load_n(&gKeyboardInbox, __ATOMIC_ACQUIRE);
    if (event) event->interruptOccurred(nullptr, nullptr, 0);
}

extern "C" void sheng_battery_panel_blank(int blank) {
    __atomic_store_n(&gPanelBlankOverride, blank ? 1 : 0, __ATOMIC_RELEASE);
    IOInterruptEventSource *event = __atomic_load_n(&gKeyboardInbox, __ATOMIC_ACQUIRE);
    if (event) event->interruptOccurred(nullptr, nullptr, 0);
}

extern "C" void native_charger_kick_refresh(void) {
    __atomic_store_n(&gAdspWakeHoldUntilMs, chargeNowMs() + kAdspWakeGraceMs, __ATOMIC_RELEASE);
    __atomic_store_n(&native_charger_online_hold, 1, __ATOMIC_RELEASE);
    __atomic_store_n(&gForceRefreshWanted, 1u, __ATOMIC_RELEASE);
    IOInterruptEventSource *event = __atomic_load_n(&gKeyboardInbox, __ATOMIC_ACQUIRE);
    if (event) event->interruptOccurred(nullptr, nullptr, 0);
}
