#!/usr/bin/env python3
"""Build Linux v7.0.14 ath11k PCI/MHI for Xiaomi Pad 6 Pro (liuqin, SM8475, QCA6490)
using UniXNU/Ath12kWifi's shared station ABI, targeting arm64e iPadOS 27 (24A446).

Also generates build/liuqin-wifi/LiuqinWifiInputs.h from configs/liuqin-wifi-sm8475.json.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]


def find_tool(name):
    for cand in (
        f'/opt/homebrew/opt/llvm/bin/{name}',
        f'/usr/local/opt/llvm/bin/{name}',
        shutil.which(name) or '',
    ):
        if cand and Path(cand).is_file():
            return cand
    return subprocess.check_output(['xcrun', '-f', name], text=True).strip()


def generate_inputs_header(profile_path, out_header):
    profile = json.loads(profile_path.read_text())
    if profile['soc'] != 'SM8475' or profile['pci']['device'] != 0x1103:
        raise RuntimeError('SM8475 QCA6490 profile required')
    header = (
        'struct PongWifiPhyEntry {unsigned off,value,delay;};\n'
        'static constexpr PongWifiPhyEntry kPongWifiPhy[]={\n'
        + ''.join('{%d,%d,%d},\n' % tuple(e) for e in profile['pcie']['phy_sequence'])
        + '};\n'
        'struct PongWifiRail {const char *name;unsigned mv,maxMv,ppid,type,subtype;};\n'
        'static constexpr PongWifiRail kPongWifiRails[]={\n'
    )
    # Use the exact 5 WLAN supplies from liuqin-mainline.dts wcn6855-pmu + 2 PCIe0 PHY LDOs.
    liuqin_rails = {'smpe2', 'smpb11', 'smpb10', 'smpc1', 'smpb12'}
    for e in profile['rails']:
        if e['resource'] not in liuqin_rails:
            continue
        physical = e.get('physical', {})
        ppid = (physical.get('spmi_slave', 0) << 8) | physical.get('peripheral', 0)
        header += '{%s,%d,%d,%d,%d,%d},\n' % (
            json.dumps(e['resource']),
            (e['request'][0] + 999) // 1000,
            e['request'][1] // 1000,
            ppid,
            physical.get('type', 0),
            physical.get('subtype', 0),
        )
    for e in profile['pcie']['analogue_rails']:
        header += '{%s,%d,%d,0,0,0},\n' % (
            json.dumps(e['resource']),
            (e['microvolts'] + 999) // 1000,
            e['microvolts'] // 1000,
        )
    header += '};\n'
    domain = profile['pcie']['power_domain']
    header += 'static constexpr unsigned kPongPcieCollapseVote=%du,kPongPcieCollapseMask=%du;\n' % (
        domain['collapse_vote'] - 0x100000,
        1 << domain['collapse_bit'],
    )
    pcie = profile['pcie']
    for name, value in (
        ('kPongPciePhyStatus', pcie['phy_status_offset']),
        ('kPongPciePhyStatusMask', 1 << pcie['phy_status_bit']),
        ('kPongPciePhyPowerDown', pcie['phy_power_down_offset']),
        ('kPongPcieAuxMhz', pcie['aux_clock_mhz']),
        ('kPongPcieEpLatencyMs', pcie['endpoint_latency_ms']),
        ('kPongPcieTargetSpeed', pcie['target_link_speed']),
        ('kPongPciePerstDelayUs', pcie['perst_delay_us']),
    ):
        header += f'static constexpr unsigned {name}={value}u;\n'
    out_header.write_text(header)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--linux', type=Path, default=Path(os.environ.get('LIUQIN_LINUX_ATH11K') or ''))
    p.add_argument('--shared', type=Path, default=Path(os.environ.get('LIUQIN_ATH12K_SHARED') or ''))
    p.add_argument('--output-dir', type=Path, default=None)
    p.add_argument('--jobs', type=int, default=4)
    a = p.parse_args()

    device = Path(os.environ.get('UNIXNU_DEVICE') or ROOT).resolve()
    out = (a.output_dir or (ROOT / 'build/liuqin-wifi')).resolve()
    out.mkdir(parents=True, exist_ok=True)
    generate_inputs_header(device / 'configs/liuqin-wifi-sm8475.json', out / 'PongWifiInputs.h')

    linux = a.linux.resolve() if str(a.linux) else Path('/nonexistent')
    shared = a.shared.resolve() if str(a.shared) else Path('/nonexistent')
    if not (linux / 'drivers/net/wireless/ath/ath11k/pci.c').is_file():
        raise RuntimeError(f'Linux ath11k PCI sources required at {linux}')
    for file in ('include/nw_abi.h', 'shim/src/lx_rt.c', 'src/nw_sta.c'):
        if not (shared / file).is_file():
            raise RuntimeError(f'UniXNU Ath12kWifi shared ABI required: {shared / file}')

    source = linux / 'drivers/net/wireless/ath/ath11k'
    gen = out / 'ath11k'
    gen.mkdir(exist_ok=True)
    for f in source.glob('*'):
        if f.suffix not in ('.c', '.h') or f.name == 'trace.h':
            continue
        target = gen / f.name
        if target.exists() or target.is_symlink():
            target.unlink()
        target.symlink_to(f)
    traces = sorted({v for f in source.glob('*.[ch]') for v in re.findall(r'\btrace_ath11k_[a-z0-9_]+', f.read_text())})
    (gen / 'trace.h').write_text(
        '\n'.join('#define ' + n + '(...) ' + ('0' if n.endswith('_enabled') else '((void)0)') for n in traces) + '\n'
    )
    spectral = out / 'spectral_common.h'
    if spectral.exists() or spectral.is_symlink():
        spectral.unlink()
    spectral.symlink_to(source.parent / 'spectral_common.h')

    for name in ('core.h', 'dp_rx.c'):
        content = (source / name).read_text().replace('unsigned long jiffies;', 'unsigned long bp_jiffies;').replace(
            'bp_stats->jiffies', 'bp_stats->bp_jiffies'
        )
        (gen / name).unlink()
        (gen / name).write_text(content)

    pc = (source / 'pci.c').read_text()
    for old, new in (
        ('static int ath11k_pci_init(void)', 'int pong_ath11k_pci_init(void)'),
        ('static void ath11k_pci_exit(void)', 'void pong_ath11k_pci_exit(void)'),
        ('module_exit(ath11k_pci_exit);', 'module_exit(pong_ath11k_pci_exit);'),
    ):
        if pc.count(old) != 1:
            raise RuntimeError('Linux PCI entry differs: ' + old)
        pc = pc.replace(old, new)
    (gen / 'pci.c').unlink()
    (gen / 'pci.c').write_text(pc)

    # Select board data file by actual QMI chip/board ID (matches Xiaomi/Qualcomm modem image/qca6490/bdwlan*).
    core = (gen / 'core.c').read_text()
    needle = '\tbd->fw = ath11k_core_firmware_request(ab, name);'
    replacement = r"""    char pong_bdf[48];
    if (!strcmp(name, ATH11K_DEFAULT_BOARD_FILE)) {
        u32 id = ab->qmi.target.board_id;
        const char *prefix = (ab->qmi.target.chip_id & 0x10) ? "bdwlang" : "bdwlan";
        if (id == 0xff) snprintf(pong_bdf, sizeof pong_bdf, "%s.elf", prefix);
        else if (id < 0xff) snprintf(pong_bdf, sizeof pong_bdf, "%s.e%02x", prefix, id);
        else snprintf(pong_bdf, sizeof pong_bdf, "bdwlan%02x.e%02x", (id >> 8) & 255, id & 255);
        name = pong_bdf;
        ath11k_info(ab, "liuqin: actual QMI board firmware %s\n", name);
    }
""" + needle
    if core.count(needle) != 1:
        raise RuntimeError('ath11k BDF request ABI differs')
    (gen / 'core.c').unlink()
    (gen / 'core.c').write_text(core.replace(needle, replacement))

    # Route all WCN6855 REO hash buckets to SW1 (reo_dst_ring[0]) so single-queue
    # polling never delivers one TCP flow out of order across 4 REO rings.
    hw_src = (source / 'hw.c').read_text()
    reo_old = (
        'static void ath11k_hw_wcn6855_reo_setup(struct ath11k_base *ab)\n'
        '{\n'
        '\tu32 reo_base = HAL_SEQ_WCSS_UMAC_REO_REG;\n'
        '\tu32 val;\n'
        '\t/* Each hash entry uses four bits to map to a particular ring. */\n'
        '\tu32 ring_hash_map = HAL_HASH_ROUTING_RING_SW1 << 0 |\n'
        '\t\tHAL_HASH_ROUTING_RING_SW2 << 4 |\n'
        '\t\tHAL_HASH_ROUTING_RING_SW3 << 8 |\n'
        '\t\tHAL_HASH_ROUTING_RING_SW4 << 12 |\n'
        '\t\tHAL_HASH_ROUTING_RING_SW1 << 16 |\n'
        '\t\tHAL_HASH_ROUTING_RING_SW2 << 20 |\n'
        '\t\tHAL_HASH_ROUTING_RING_SW3 << 24 |\n'
        '\t\tHAL_HASH_ROUTING_RING_SW4 << 28;'
    )
    reo_new = (
        'static void ath11k_hw_wcn6855_reo_setup(struct ath11k_base *ab)\n'
        '{\n'
        '\tu32 reo_base = HAL_SEQ_WCSS_UMAC_REO_REG;\n'
        '\tu32 val;\n'
        '\t/* Route all 16 REO hash buckets to SW1 (reo_dst_ring[0]) to prevent cross-ring TCP reordering. */\n'
        '\tu32 ring_hash_map = HAL_HASH_ROUTING_RING_SW1 << 0 |\n'
        '\t\tHAL_HASH_ROUTING_RING_SW1 << 4 |\n'
        '\t\tHAL_HASH_ROUTING_RING_SW1 << 8 |\n'
        '\t\tHAL_HASH_ROUTING_RING_SW1 << 12 |\n'
        '\t\tHAL_HASH_ROUTING_RING_SW1 << 16 |\n'
        '\t\tHAL_HASH_ROUTING_RING_SW1 << 20 |\n'
        '\t\tHAL_HASH_ROUTING_RING_SW1 << 24 |\n'
        '\t\tHAL_HASH_ROUTING_RING_SW1 << 28;'
    )
    if hw_src.count(reo_old) != 1:
        raise RuntimeError(f'ath11k WCN6855 REO hash map ABI differs (count={hw_src.count(reo_old)})')
    (gen / 'hw.c').unlink()
    (gen / 'hw.c').write_text(hw_src.replace(reo_old, reo_new))

    # Clear cached ar->hw_rate_code on disassoc / early vdev stop and guard
    # start_vdev_delay against applying a stale 2.4 GHz CCK management rate
    # to a 5/6 GHz vdev (which triggers QCA6490 MHI_CB_EE_RDDM on 5 GHz Auth TX
    # after a 2.4 GHz -> 5 GHz reconnect).
    mac_src = (source / 'mac.c').read_text()
    disassoc_old = '\tarvif->is_up = false;\n\n\tmemset(&arvif->rekey_data, 0, sizeof(arvif->rekey_data));'
    disassoc_new = '\tarvif->is_up = false;\n\tar->hw_rate_code = 0;\n\n\tmemset(&arvif->rekey_data, 0, sizeof(arvif->rekey_data));'
    if mac_src.count(disassoc_old) != 1:
        raise RuntimeError(f'ath11k mac.c disassoc marker differs (count={mac_src.count(disassoc_old)})')
    mac_src = mac_src.replace(disassoc_old, disassoc_new, 1)

    stop_old = '\tarvif->is_started = false;\n\n\t/* TODO: Setup ps and cts/rts protection */\n\treturn 0;\n}'
    stop_new = '\tarvif->is_started = false;\n\tar->hw_rate_code = 0;\n\n\t/* TODO: Setup ps and cts/rts protection */\n\treturn 0;\n}'
    if mac_src.count(stop_old) != 1:
        raise RuntimeError(f'ath11k mac.c stop_vdev_early marker differs (count={mac_src.count(stop_old)})')
    mac_src = mac_src.replace(stop_old, stop_new, 1)

    rate_old = (
        '\t/* Reconfigure hardware rate code since it is cleared by firmware.\n'
        '\t */\n'
        '\tif (ar->hw_rate_code > 0) {\n'
        '\t\tu32 vdev_param = WMI_VDEV_PARAM_MGMT_RATE;'
    )
    rate_new = (
        '\t/* Reconfigure hardware rate code since it is cleared by firmware,\n'
        '\t * but never apply a stale 2.4 GHz CCK rate on a 5/6 GHz vdev.\n'
        '\t */\n'
        '\tif (ar->hw_rate_code > 0 &&\n'
        '\t    arvif->chanctx.def.chan &&\n'
        '\t    arvif->chanctx.def.chan->band != NL80211_BAND_2GHZ &&\n'
        '\t    (((ar->hw_rate_code >> ATH11K_RC_PREAMBLE_OFFSET) & 0x7) == WMI_RATE_PREAMBLE_CCK))\n'
        '\t\tar->hw_rate_code = 0;\n'
        '\tif (ar->hw_rate_code > 0) {\n'
        '\t\tu32 vdev_param = WMI_VDEV_PARAM_MGMT_RATE;'
    )
    if mac_src.count(rate_old) != 1:
        raise RuntimeError(f'ath11k mac.c start_vdev_delay rate marker differs (count={mac_src.count(rate_old)})')
    mac_src = mac_src.replace(rate_old, rate_new, 1)
    (gen / 'mac.c').unlink()
    (gen / 'mac.c').write_text(mac_src)

    mac = (shared / 'src/nw_mac80211.c').read_text()
    mac += r"""
struct ieee80211_sta *ieee80211_find_sta_by_ifaddr(struct ieee80211_hw *hw, const u8 *addr, const u8 *local) {
    if (hw != g_hw || !g_sta || !ether_addr_equal(g_sta->addr, addr)) return 0;
    for (int i = 0; i < g_nvif; ++i) if (!local || ether_addr_equal(g_vif[i]->addr, local)) return g_sta;
    return 0;
}
void ieee80211_queue_work(struct ieee80211_hw *hw, struct work_struct *work) { if (hw == g_hw) lx_queue_work(work); }
"""
    (out / 'nw_mac80211_pong.c').write_text(mac)

    pinned = out / 'pinned'
    pinned.mkdir(exist_ok=True)
    # Match UniXNU/Ath12kWifi tools/pin-headers.sh verbatim.
    same_path_headers = (
        'linux/mhi.h', 'linux/ieee80211.h', 'linux/soc/qcom/qmi.h', 'linux/jhash.h',
        'linux/netdev_features.h', 'linux/kconfig.h', 'linux/rbtree.h',
        'linux/rbtree_types.h', 'linux/rbtree_augmented.h', 'linux/once_lite.h',
        'linux/fips.h', 'linux/if_arp.h', 'uapi/linux/if_arp.h',
        'kunit/visibility.h', 'kunit/static_stub.h', 'crypto/arc4.h', 'crypto/aes.h',
        'linux/acpi_amd_wbrf.h', 'linux/mpls.h', 'uapi/linux/mpls.h',
        'linux/device/faux.h', 'linux/units.h', 'net/cfg80211-wext.h',
        'net/cfg80211.h', 'net/regulatory.h', 'net/codel.h', 'net/codel_impl.h',
        'net/ieee80211_radiotap.h', 'net/fq.h', 'net/fq_impl.h',
        'net/dropreason.h', 'net/dropreason-core.h',
    )
    inputs = {h: h for h in same_path_headers}
    inputs.update({
        'linux/nl80211.h': 'uapi/linux/nl80211.h',
        'linux/rfkill.h': 'uapi/linux/rfkill.h',
        'uapi/linux/rfkill.h': 'uapi/linux/rfkill.h',
        'net/mac80211.real.h': 'net/mac80211.h',
    })
    inputs.update({
        str(f.relative_to(linux / 'include')): str(f.relative_to(linux / 'include'))
        for f in (linux / 'include/linux').glob('ieee80211-*.h')
    })
    for target, name in inputs.items():
        src = linux / 'include' / name
        if not src.is_file():
            raise RuntimeError('Missing Linux public header: ' + str(src))
        dest = pinned / target
        dest.parent.mkdir(parents=True, exist_ok=True)
        if dest.exists() or dest.is_symlink():
            dest.unlink()
        dest.symlink_to(src)

    netdev_src = (linux / 'include/linux/netdevice.h').read_text()
    netdev_blocks = []
    for ename in ('netdev_priv_flags', 'netdev_stat_type', 'netdev_cmd'):
        m = re.search(r'enum ' + ename + r'\s*\{.*?\};', netdev_src, re.S)
        if not m:
            raise RuntimeError('Missing upstream netdevice enum: ' + ename)
        netdev_blocks.append(m.group())
    (pinned / 'linux/netdevice_enums.h').write_text(
        '/* SPDX-License-Identifier: GPL-2.0 */\n'
        '#ifndef NW_NETDEVICE_ENUMS_H\n#define NW_NETDEVICE_ENUMS_H\n'
        + '\n'.join(netdev_blocks) + '\n#endif\n'
    )

    mhi = out / 'mhi'
    mhi.mkdir(exist_ok=True)
    for name in ('init.c', 'main.c', 'pm.c', 'boot.c', 'internal.h'):
        dest = mhi / name
        if dest.exists() or dest.is_symlink():
            dest.unlink()
        dest.symlink_to(linux / 'drivers/bus/mhi/host' / name)
    (mhi / 'trace.h').write_text((shared / 'shim/mhi/trace.h').read_text())
    common = out / 'common.h'
    if common.exists() or common.is_symlink():
        common.unlink()
    common.symlink_to(linux / 'drivers/bus/mhi/common.h')

    clang = subprocess.check_output(['xcrun', '-f', 'clang'], text=True).strip()
    resource = subprocess.check_output([clang, '-print-resource-dir'], text=True).strip() + '/include'
    overlay = device / 'drivers/LiuqinWifi/ath11k/compat'
    flags = [
        '-target', 'arm64e-apple-ios27.0', '-mkernel', '-Os', '-g0', '-ffreestanding',
        '-fno-builtin', '-fno-common', '-fno-strict-aliasing', '-fwrapv', '-fno-stack-protector',
        '-fno-delete-null-pointer-checks', '-mgeneral-regs-only', '-std=gnu11',
        '-Wno-incompatible-pointer-types', '-Wno-error', '-Wno-unused-value',
        '-nostdinc', '-isystem', str(shared / 'shim/libc'), '-isystem', resource,
        '-I', str(overlay), '-include', 'PongCompat.h', '-I', str(shared / 'shim/include'),
        '-I', str(shared / 'include'), '-I', str(pinned), '-I', str(shared / 'src'),
        '-I', str(gen), '-I', str(out), '-I', str(source.parent), '-DCONFIG_ATH11K_PCI=1',
        '-DLX_BOOT_SETTLE_MS=0',
    ]
    ath = 'core hal hal_tx hal_rx wmi mac reg htc qmi dp dp_tx dp_rx ce peer dbring hw pcic fw p2p mhi pci'.split()
    jobs = [(gen / (n + '.c'), out / ('ath11k_' + n + '.o'), []) for n in ath]
    jobs += [(mhi / (n + '.c'), out / ('mhi_' + n + '.o'), ['-I', str(mhi)]) for n in ('init', 'main', 'pm', 'boot')]

    sta = (shared / 'src/nw_sta.c').read_text()
    begin = sta.index('static void make_nonce(u8 *out) {')
    end = sta.index('static void derive_ptk(void)', begin)
    sta = sta[:begin] + 'extern void PongWifiRandom(void *, size_t);\nstatic void make_nonce(u8 *out) { PongWifiRandom(out, 32); }\n' + sta[end:]
    # ath11k (non-MLO) implements .bss_info_changed instead of .link_info_changed / .vif_cfg_changed.
    # Route both calls through bss_info_changed when the MLO callbacks are NULL to avoid jumping to 0x0 on join.
    bss_helpers = (
        'static inline void nw_link_info_changed(struct ieee80211_hw *hw, struct ieee80211_vif *vif, '
        'struct ieee80211_bss_conf *info, u64 changed) {\n'
        '    if (g_ops->link_info_changed) g_ops->link_info_changed(hw, vif, info, changed);\n'
        '    else if (g_ops->bss_info_changed) g_ops->bss_info_changed(hw, vif, info, changed);\n'
        '}\n'
        'static inline void nw_vif_cfg_changed(struct ieee80211_hw *hw, struct ieee80211_vif *vif, u64 changed) {\n'
        '    if (g_ops->vif_cfg_changed) g_ops->vif_cfg_changed(hw, vif, changed);\n'
        '    else if (g_ops->bss_info_changed) g_ops->bss_info_changed(hw, vif, &vif->bss_conf, changed);\n'
        '}\n'
    )
    marker = 'static int add_station(void) {'
    assert marker in sta, 'nw_sta.c add_station marker missing'
    sta = sta.replace(marker, bss_helpers + marker, 1)
    assert 'g_ops->link_info_changed(' in sta and 'g_ops->vif_cfg_changed(' in sta
    sta = sta.replace('g_ops->link_info_changed(', 'nw_link_info_changed(')
    sta = sta.replace('g_ops->vif_cfg_changed(', 'nw_vif_cfg_changed(')

    def sta_rep(old, new, label):
        nonlocal sta
        assert old in sta, f'nw_sta.c {label} marker missing'
        sta = sta.replace(old, new, 1)

    # 1) Campus Wi-Fi & 802.1X WPA2-Enterprise (BUAA-Mobile / eduroam) + stability fixes
    #    ported from hardware-verified iPadOS 18 build-pong-ath11k.py.
    sta_rep('#define MAX_BSS 48', '#define MAX_BSS 128', 'MAX_BSS')
    sta_rep(
        'static struct { int kind; u8 ssid[32]; u8 ssid_len; u8 bssid[6]; int has_bssid; char pass[65]; int pass_len; int has_pass; } g_req;',
        'static struct { int kind; u8 ssid[32]; u8 ssid_len; u8 bssid[6]; int has_bssid; char pass[65]; int pass_len; int has_pass; int auth_mode; } g_req;\n'
        'struct key_req { int pairwise, idx, cipher, len; u8 key[64]; };\n'
        'static struct key_req g_keyq[8]; static unsigned g_keyq_head, g_keyq_tail;\n'
        'struct ba_req { u8 kind, token, amsdu; u16 tid, ssn, buf_size, timeout; };\n'
        'static struct ba_req g_baq[8]; static unsigned g_baq_head, g_baq_tail;',
        'g_req_and_keyq',
    )
    sta_rep(
        '  int secure; u8 pmk[32]; u8 ptk[48]; u8 anonce[32], snonce[32]; u64 replay; int have_replay; int ptk_ready; int hs_stage;',
        '  int secure, eap, eap_pmk; u8 group_cipher[4]; u8 akm_type; u8 pending_key[512]; int pending_key_len;\n'
        '  u8 pmk[32]; u8 ptk[48]; u8 anonce[32], snonce[32]; u64 replay; int have_replay; int ptk_ready; int hs_stage;',
        'conn_eap_fields',
    )
    sta_rep(
        'static int rsn_check(const u8 *e) {\n'
        '  if (!e) return -1;\n'
        '  const u8 *p = e + 2, *end = e + 2 + e[1]; if (end - p < 2) return -1; p += 2;                         /* version */\n'
        '  if (end - p < 4) return -1; p += 4;                                                                /* group cipher: any is accepted for receive */\n'
        '  if (end - p < 2) return -1; unsigned n = p[0] | p[1] << 8; p += 2; int ccmp = 0;\n'
        '  for (unsigned i = 0; i < n; i++) { if (end - p < 4) return -1; if (!memcmp(p, OUI_RSN, 3) && p[3] == 4) ccmp = 1; p += 4; }\n'
        '  if (end - p < 2) return -1; n = p[0] | p[1] << 8; p += 2; int psk = 0;\n'
        '  for (unsigned i = 0; i < n; i++) { if (end - p < 4) return -1; if (!memcmp(p, OUI_RSN, 3) && p[3] == 2) psk = 1; p += 4; }\n'
        '  u16 caps = end - p >= 2 ? (u16)(p[0] | p[1] << 8) : 0;\n'
        '  if (!ccmp || !psk) return -2;\n'
        '  if (caps & 0x0040) return -2;                                                                      /* management frame protection required */\n'
        '  return 0; }',
        'static int ap_has_wmm(void) {\n'
        '  return cfg80211_find_vendor_elem(0x0050f2, 2, C.ap.ie, C.ap.ie_len) != 0; }\n'
        'static int rsn_check(const u8 *e, int want_eap, u8 group_out[4], u8 *akm_out) {\n'
        '  if (!e) return -1;\n'
        '  const u8 *p = e + 2, *end = e + 2 + e[1]; if (end - p < 2) return -1; p += 2;\n'
        '  if (end - p < 4) return -1; if (group_out) memcpy(group_out, p, 4); p += 4;\n'
        '  if (end - p < 2) return -1; unsigned n = p[0] | p[1] << 8; p += 2; int ccmp = 0;\n'
        '  for (unsigned i = 0; i < n; i++) { if (end - p < 4) return -1; if (!memcmp(p, OUI_RSN, 3) && p[3] == 4) ccmp = 1; p += 4; }\n'
        '  if (end - p < 2) return -1; n = p[0] | p[1] << 8; p += 2; u8 akm = 0;\n'
        '  for (unsigned i = 0; i < n; i++) {\n'
        '    if (end - p < 4) return -1;\n'
        '    if (!memcmp(p, OUI_RSN, 3)) {\n'
        '      if (want_eap && p[3] == 1) akm = 1;\n'
        '      else if (!want_eap && p[3] == 2) akm = 2;\n'
        '    }\n'
        '    p += 4;\n'
        '  }\n'
        '  u16 caps = end - p >= 2 ? (u16)(p[0] | p[1] << 8) : 0;\n'
        '  if (!ccmp || !akm) return -2;\n'
        '  if (!want_eap && (caps & 0x0040)) return -2;\n'
        '  if (akm_out) *akm_out = akm;\n'
        '  return 0; }',
        'rsn_check',
    )
    sta_rep(
        '  u16 caps = WLAN_CAPABILITY_ESS | (C.secure ? WLAN_CAPABILITY_PRIVACY : 0) | WLAN_CAPABILITY_SHORT_SLOT_TIME;\n'
        '  u8 *b = skb_put(skb, 4); b[0] = caps; b[1] = caps >> 8; b[2] = 10; b[3] = 0;                   /* listen interval 10 */\n'
        '  u8 *e = skb_put(skb, 2 + C.ssid_len); e[0] = WLAN_EID_SSID; e[1] = C.ssid_len; memcpy(e + 2, C.ssid, C.ssid_len);\n'
        '  int five = C.ap.freq >= 4900; const int *r = five ? rates_5g : rates_2g; int nr = five ? 8 : 12;\n'
        '  int first = nr > 8 ? 8 : nr; e = skb_put(skb, 2 + first); e[0] = WLAN_EID_SUPP_RATES; e[1] = first; for (int i = 0; i < first; i++) e[2 + i] = r[i];\n'
        '  if (nr > 8) { e = skb_put(skb, 2 + nr - 8); e[0] = WLAN_EID_EXT_SUPP_RATES; e[1] = nr - 8; for (int i = 8; i < nr; i++) e[2 + i - 8] = r[i]; }\n'
        '  if (C.secure) {   /* RSN: version 1, group CCMP, pairwise CCMP, key management PSK, no capabilities */\n'
        '    static const u8 rsn[] = { WLAN_EID_RSN, 20, 1, 0, 0x00, 0x0f, 0xac, 4, 1, 0, 0x00, 0x0f, 0xac, 4, 1, 0, 0x00, 0x0f, 0xac, 2, 0, 0 };\n'
        '    skb_put_data(skb, rsn, sizeof rsn); }\n'
        '  if (g_ht_ie_len) skb_put_data(skb, g_ht_ie, g_ht_ie_len);\n'
        '  if (g_vht_ie_len) skb_put_data(skb, g_vht_ie, g_vht_ie_len);',
        '  int five = C.ap.freq >= 4900;\n'
        '  u16 caps = WLAN_CAPABILITY_ESS | ((C.secure || C.eap) ? WLAN_CAPABILITY_PRIVACY : 0) | (five ? 0 : WLAN_CAPABILITY_SHORT_SLOT_TIME);\n'
        '  u8 *b = skb_put(skb, 4); b[0] = caps; b[1] = caps >> 8; b[2] = 10; b[3] = 0;\n'
        '  u8 *e = skb_put(skb, 2 + C.ssid_len); e[0] = WLAN_EID_SSID; e[1] = C.ssid_len; memcpy(e + 2, C.ssid, C.ssid_len);\n'
        '  const int *r = five ? rates_5g : rates_2g; int nr = five ? 8 : 12;\n'
        '  int first = nr > 8 ? 8 : nr; e = skb_put(skb, 2 + first); e[0] = WLAN_EID_SUPP_RATES; e[1] = first; for (int i = 0; i < first; i++) e[2 + i] = r[i];\n'
        '  if (nr > 8) { e = skb_put(skb, 2 + nr - 8); e[0] = WLAN_EID_EXT_SUPP_RATES; e[1] = nr - 8; for (int i = 8; i < nr; i++) e[2 + i - 8] = r[i]; }\n'
        '  if (C.secure || C.eap) {\n'
        '    u8 rsn[22] = { WLAN_EID_RSN, 20, 1, 0, 0x00, 0x0f, 0xac, 4, 1, 0, 0x00, 0x0f, 0xac, 4, 1, 0, 0x00, 0x0f, 0xac, 2, 0, 0 };\n'
        '    if (C.group_cipher[0] || C.group_cipher[1] || C.group_cipher[2] || C.group_cipher[3]) memcpy(rsn + 4, C.group_cipher, 4);\n'
        '    if (C.akm_type) rsn[19] = C.akm_type;\n'
        '    skb_put_data(skb, rsn, sizeof rsn); }\n'
        '  if (g_ht_ie_len) skb_put_data(skb, g_ht_ie, g_ht_ie_len);\n'
        '  if (g_vht_ie_len) skb_put_data(skb, g_vht_ie, g_vht_ie_len);\n'
        '  if (ap_has_wmm()) {\n'
        '    static const u8 wmm_ie[] = { WLAN_EID_VENDOR_SPECIFIC, 7, 0x00, 0x50, 0xf2, 0x02, 0x00, 0x01, 0x00 };\n'
        '    skb_put_data(skb, wmm_ie, sizeof wmm_ie); }',
        'send_assoc',
    )
    # Intersect VHT MCS map with local STA streams (keep chanctx rx_chains=1 for WCN6855 stability).
    sta_rep(
        '    v->vht_supported = true; v->cap = cap; v->vht_mcs = ap->supp_mcs;\n'
        '    int vn = 0; const u16 map = le16_to_cpu(ap->supp_mcs.rx_mcs_map);',
        '    v->vht_supported = true; v->cap = cap; v->vht_mcs = ap->supp_mcs;\n'
        '    { int onss = 0; for (int i = 0; i < 4; i++) if (sb->ht_cap.mcs.rx_mask[i]) onss = i + 1;\n'
        '      if (!onss) onss = 1;\n'
        '      u16 arx = le16_to_cpu(ap->supp_mcs.rx_mcs_map), orx = le16_to_cpu(sb->vht_cap.vht_mcs.rx_mcs_map);\n'
        '      u16 atx = le16_to_cpu(ap->supp_mcs.tx_mcs_map), otx = le16_to_cpu(sb->vht_cap.vht_mcs.tx_mcs_map);\n'
        '      u16 rrx = 0xffff, rtx = 0xffff;\n'
        '      for (int i = 0; i < 8; i++) {\n'
        '        unsigned ar = (arx >> (2 * i)) & 3, or_ = (orx >> (2 * i)) & 3;\n'
        '        unsigned at = (atx >> (2 * i)) & 3, ot = (otx >> (2 * i)) & 3;\n'
        '        unsigned mr = (i < onss && ar != 3 && or_ != 3) ? (ar < or_ ? ar : or_) : 3;\n'
        '        unsigned mt = (i < onss && at != 3 && ot != 3) ? (at < ot ? at : ot) : 3;\n'
        '        rrx = (u16)((rrx & ~(3u << (2 * i))) | (mr << (2 * i)));\n'
        '        rtx = (u16)((rtx & ~(3u << (2 * i))) | (mt << (2 * i)));\n'
        '      }\n'
        '      v->vht_mcs.rx_mcs_map = cpu_to_le16(rrx); v->vht_mcs.tx_mcs_map = cpu_to_le16(rtx); }\n'
        '    int vn = 0; const u16 map = le16_to_cpu(v->vht_mcs.rx_mcs_map);',
        'vht_mcs_intersect',
    )
    # Allow 64-frame RX A-MPDU aggregation (keep chanctx rx_chains=1 for stability).
    sta_rep('sta->max_rx_aggregation_subframes = 8;', 'sta->max_rx_aggregation_subframes = 64;', 'max_rx_agg_64')
    sta_rep('  sta->wme = true;', '  sta->wme = ap_has_wmm() != 0;', 'sta_wme')
    # Pass C.sta for broadcast/multicast TX too so Open AP DHCP/ARP frames get a valid peer in ath11k.
    sta_rep(
        '  struct ieee80211_tx_control ctl = { .sta = is_multicast_ether_addr(e) ? 0 : C.sta };',
        '  struct ieee80211_tx_control ctl = { .sta = C.sta };',
        'tx_eth_sta',
    )
    sta_rep(
        '  if (eth[12] == 0x88 && eth[13] == 0x8e) return;   /* EAPOL belongs to the handshake */',
        '  if (eth[12] == 0x88 && eth[13] == 0x8e && !(C.eap && (!C.eap_pmk || eth[15] != 3))) return;',
        'to_eth_eapol',
    )
    sta_rep(
        'static void send_eapol(const struct eapol_key *k, unsigned total) {\n'
        '  struct sk_buff *skb = new_frame(total + 64); if (!skb) return;\n'
        '  struct ieee80211_hdr *h = skb_put_zero(skb, 26); h->frame_control = cpu_to_le16(IEEE80211_FTYPE_DATA | IEEE80211_STYPE_QOS_DATA | IEEE80211_FCTL_TODS);\n'
        '  memcpy(h->addr1, C.ap.bssid, 6); memcpy(h->addr2, g_vif->addr, 6); memcpy(h->addr3, C.ap.bssid, 6); h->seq_ctrl = cpu_to_le16(C.seq++ << 4);\n'
        '  /* like mac80211\'s control port frames: the highest priority (voice, TID 7) */\n'
        '  ((u8 *)h)[24] = 7; skb->priority = 7;\n'
        '  static const u8 snap[8] = { 0xaa, 0xaa, 3, 0, 0, 0, 0x88, 0x8e }; skb_put_data(skb, snap, 8); skb_put_data(skb, k, total);\n'
        '  skb->protocol = cpu_to_be16(ETH_P_PAE);   /* the driver sends the handshake as an 802.11 frame on an Ethernet interface */\n'
        '  tx_frame(skb); }',
        'static void send_eapol_raw(const u8 *payload, unsigned total) {\n'
        '  struct sk_buff *skb = new_frame(total + 64); if (!skb) return;\n'
        '  int qos = C.sta ? C.sta->wme : 1;\n'
        '  struct ieee80211_hdr *h = skb_put_zero(skb, qos ? 26 : 24);\n'
        '  u16 fc = IEEE80211_FTYPE_DATA | (qos ? IEEE80211_STYPE_QOS_DATA : IEEE80211_STYPE_DATA) | IEEE80211_FCTL_TODS;\n'
        '  if (C.ptk_key) fc |= IEEE80211_FCTL_PROTECTED;\n'
        '  h->frame_control = cpu_to_le16(fc);\n'
        '  memcpy(h->addr1, C.ap.bssid, 6); memcpy(h->addr2, g_vif->addr, 6); memcpy(h->addr3, C.ap.bssid, 6); h->seq_ctrl = cpu_to_le16(C.seq++ << 4);\n'
        '  if (qos) ((u8 *)h)[24] = 7;\n'
        '  skb->priority = 7;\n'
        '  static const u8 snap[8] = { 0xaa, 0xaa, 3, 0, 0, 0, 0x88, 0x8e }; skb_put_data(skb, snap, 8); skb_put_data(skb, payload, total);\n'
        '  skb->protocol = cpu_to_be16(ETH_P_PAE);\n'
        '  struct ieee80211_tx_info *info = IEEE80211_SKB_CB(skb); memset(info, 0, sizeof *info);\n'
        '  info->control.vif = g_vif; info->control.hw_key = C.ptk_key;\n'
        '  struct ieee80211_tx_control ctl = { .sta = C.sta };\n'
        '  C.last_tx = lx_now_ms(); g_ops->tx(g_hw, &ctl, skb); }\n'
        'static void send_eapol(const struct eapol_key *k, unsigned total) { send_eapol_raw((const u8 *)k, total); }\n'
        'static void send_nullfunc(void) {\n'
        '  if (!C.sta || !g_vif) return;\n'
        '  struct sk_buff *skb = new_frame(32); if (!skb) return;\n'
        '  struct ieee80211_hdr *h = skb_put_zero(skb, 24);\n'
        '  h->frame_control = cpu_to_le16(IEEE80211_FTYPE_DATA | IEEE80211_STYPE_NULLFUNC | IEEE80211_FCTL_TODS);\n'
        '  memcpy(h->addr1, C.ap.bssid, 6); memcpy(h->addr2, g_vif->addr, 6); memcpy(h->addr3, C.ap.bssid, 6); h->seq_ctrl = cpu_to_le16(C.seq++ << 4);\n'
        '  tx_frame(skb); }',
        'send_eapol_raw_and_nullfunc',
    )
    sta_rep(
        'static int install_key(int pairwise, int idx, const u8 *key, int len) {\n'
        '  struct ieee80211_key_conf *kc = lx_alloc(sizeof *kc + 32, 1); if (!kc) return -ENOMEM;\n'
        '  kc->cipher = WLAN_CIPHER_SUITE_CCMP; kc->keyidx = idx; kc->keylen = len; kc->icv_len = 8; kc->iv_len = 8; kc->hw_key_idx = 0xff; kc->link_id = -1;\n'
        '  kc->flags = pairwise ? IEEE80211_KEY_FLAG_PAIRWISE : 0; memcpy(kc->key, key, len);\n'
        '  int r = g_ops->set_key(g_hw, SET_KEY, g_vif, pairwise ? C.sta : 0, kc);\n'
        '  if (r) { lx_log(3, "wifi: installing the %s key failed: %d", pairwise ? "pairwise" : "group", r); lx_free(kc); return r; }\n'
        '  if (pairwise) { C.ptk_key = kc; } else { C.gtk_key = kc; }\n'
        '  return 0; }',
        'static int install_key_cipher(int pairwise, int idx, u32 suite, const u8 *key, int len) {\n'
        '  if (!C.sta || !g_vif) return -ENODEV;\n'
        '  if (pairwise && C.ptk_key) { g_ops->set_key(g_hw, DISABLE_KEY, g_vif, C.sta, C.ptk_key); lx_free(C.ptk_key); C.ptk_key = 0; }\n'
        '  if (!pairwise && C.gtk_key) { g_ops->set_key(g_hw, DISABLE_KEY, g_vif, 0, C.gtk_key); lx_free(C.gtk_key); C.gtk_key = 0; }\n'
        '  if (!key || !len) return 0;\n'
        '  struct ieee80211_key_conf *kc = lx_alloc(sizeof *kc + 32, 1); if (!kc) return -ENOMEM;\n'
        '  kc->cipher = suite; kc->keyidx = idx; kc->keylen = len;\n'
        '  kc->icv_len = (suite == WLAN_CIPHER_SUITE_TKIP) ? 4 : 8;\n'
        '  kc->iv_len = 8; kc->hw_key_idx = 0xff; kc->link_id = -1;\n'
        '  kc->flags = pairwise ? IEEE80211_KEY_FLAG_PAIRWISE : 0; memcpy(kc->key, key, len);\n'
        '  int r = g_ops->set_key(g_hw, SET_KEY, g_vif, pairwise ? C.sta : 0, kc);\n'
        '  if (r) { lx_log(3, "wifi: installing the %s key (suite %08x len %d) failed: %d", pairwise ? "pairwise" : "group", suite, len, r); lx_free(kc); return r; }\n'
        '  if (pairwise) { C.ptk_key = kc; } else { C.gtk_key = kc; }\n'
        '  return 0; }\n'
        'static int install_key(int pairwise, int idx, const u8 *key, int len) {\n'
        '  u32 suite = (!pairwise && len == 32) ? WLAN_CIPHER_SUITE_TKIP : WLAN_CIPHER_SUITE_CCMP;\n'
        '  return install_key_cipher(pairwise, idx, suite, key, len); }',
        'install_key_cipher',
    )
    sta_rep(
        '    static const u8 rsn[] = { WLAN_EID_RSN, 20, 1, 0, 0x00, 0x0f, 0xac, 4, 1, 0, 0x00, 0x0f, 0xac, 4, 1, 0, 0x00, 0x0f, 0xac, 2, 0, 0 };\n'
        '    unsigned body = sizeof *o - 4 + sizeof rsn; o->len[0] = body >> 8; o->len[1] = body; o->info[0] = 0x01; o->info[1] = 0x0a; o->keylen[0] = 0;',
        '    u8 rsn[22] = { WLAN_EID_RSN, 20, 1, 0, 0x00, 0x0f, 0xac, 4, 1, 0, 0x00, 0x0f, 0xac, 4, 1, 0, 0x00, 0x0f, 0xac, 2, 0, 0 };\n'
        '    if (C.group_cipher[0] || C.group_cipher[1] || C.group_cipher[2] || C.group_cipher[3]) memcpy(rsn + 4, C.group_cipher, 4);\n'
        '    if (C.akm_type) rsn[19] = C.akm_type;\n'
        '    unsigned body = sizeof *o - 4 + sizeof rsn; o->len[0] = body >> 8; o->len[1] = body; o->info[0] = 0x01; o->info[1] = 0x0a; o->keylen[0] = 0;',
        'eapol_m2_rsn',
    )
    sta_rep(
        '  if (C.gtk_len && install_key(0, C.gtk_idx, C.gtk, 16)) { connect_done(NW_RES_FAILED); return; }',
        '  if (C.gtk_len && install_key(0, C.gtk_idx, C.gtk, C.gtk_len)) { connect_done(NW_RES_FAILED); return; }',
        'install_gtk_len',
    )
    sta_rep(
        '    C.gtk_len = gtk && gtklen >= 16 ? 16 : 0; C.gtk_idx = gtkid; if (C.gtk_len) memcpy(C.gtk, gtk, 16);',
        '    C.gtk_len = gtk ? (gtklen >= 32 && C.group_cipher[3] == 2 ? 32 : (gtklen >= 16 ? 16 : 0)) : 0;\n'
        '    C.gtk_idx = gtkid; if (C.gtk_len) memcpy(C.gtk, gtk, C.gtk_len);',
        'gtk_len_m3',
    )
    sta_rep(
        '    if (gtk && gtklen >= 16) install_key(0, gtkid, gtk, 16);',
        '    if (gtk && gtklen >= 16) install_key(0, gtkid, gtk, (gtklen >= 32 && C.group_cipher[3] == 2) ? 32 : 16);',
        'gtk_len_rekey',
    )
    sta_rep(
        '    if (C.secure) { C.state = NW_STA_KEYS; lx_log(6, "wifi: associated, waiting for the key handshake"); }\n'
        '    else finish_authorized();',
        '    if (C.eap) {\n'
        '      C.state = NW_STA_KEYS; lx_log(6, "wifi: associated (802.1X), waiting for eapolclient");\n'
        '      connect_done(NW_RES_OK); lx_queue_delayed(&g_timer, 100);\n'
        '    } else if (C.secure) { C.state = NW_STA_KEYS; lx_log(6, "wifi: associated, waiting for the key handshake"); }\n'
        '    else finish_authorized();',
        'assoc_resp_eap',
    )
    sta_rep(
        '    if (rs->flag & RX_FLAG_8023) {   /* the hardware already made an Ethernet frame of it */\n'
        '      nw_wifi_stats.frames++;\n'
        '      if (skb->len >= 14 && !(skb->data[12] == 0x88 && skb->data[13] == 0x8e) && C.state >= NW_STA_KEYS && nw_events.rx) nw_events.rx(skb->data, skb->len);\n'
        '      return; }',
        '    if (rs->flag & RX_FLAG_8023) {\n'
        '      nw_wifi_stats.frames++;\n'
        '      if (skb->len >= 14) {\n'
        '        int is_eapol = (skb->data[12] == 0x88 && skb->data[13] == 0x8e);\n'
        '        if (is_eapol) {\n'
        '          u8 etype = (skb->len >= 16) ? skb->data[15] : 0xff;\n'
        '          if (etype == 0) { if (C.eap && C.state >= NW_STA_KEYS && nw_events.rx) nw_events.rx(skb->data, skb->len); }\n'
        '          else if (etype == 3) {\n'
        '            if (C.eap && !C.eap_pmk && C.state >= NW_STA_KEYS) {\n'
        '              int plen = (int)(skb->len - 14);\n'
        '              if (plen > 0 && plen <= (int)sizeof C.pending_key) { memcpy(C.pending_key, skb->data + 14, plen); C.pending_key_len = plen; lx_log(6, "wifi: buffered early 802.1X EAPOL-Key (802.3) len=%d", plen); }\n'
        '            } else if ((C.secure || C.eap_pmk) && C.state >= NW_STA_KEYS) handle_eapol(skb->data + 14, skb->len - 14);\n'
        '          } else if (C.eap && C.state >= NW_STA_KEYS && nw_events.rx) nw_events.rx(skb->data, skb->len);\n'
        '        } else if (C.state == NW_STA_UP && nw_events.rx) nw_events.rx(skb->data, skb->len);\n'
        '      }\n'
        '      return; }',
        'rx_8023_eapol',
    )
    sta_rep(
        '    if (skb->len >= hl + 8 && skb->data[hl + 6] == 0x88 && skb->data[hl + 7] == 0x8e && skb->data[hl] == 0xaa) { if (C.secure) handle_eapol(skb->data + hl + 8, skb->len - hl - 8); return; }',
        '    if (skb->len >= hl + 8 && skb->data[hl + 6] == 0x88 && skb->data[hl + 7] == 0x8e && skb->data[hl] == 0xaa) {\n'
        '      int plen = (int)(skb->len - hl - 8); u8 etype = (plen >= 2) ? skb->data[hl + 9] : 0xff;\n'
        '      if (etype == 0) { if (C.eap) to_eth(skb); }\n'
        '      else if (etype == 3) {\n'
        '        if (C.eap && !C.eap_pmk) {\n'
        '          if (plen > 0 && plen <= (int)sizeof C.pending_key) { memcpy(C.pending_key, skb->data + hl + 8, plen); C.pending_key_len = plen; lx_log(6, "wifi: buffered early 802.1X EAPOL-Key (802.11) len=%d", plen); }\n'
        '        } else if (C.secure || C.eap_pmk) handle_eapol(skb->data + hl + 8, plen);\n'
        '      } else if (C.eap) to_eth(skb);\n'
        '      return; }',
        'rx_80211_eapol',
    )
    sta_rep(
        '  g_vif->bss_conf.bssid = g_no_bssid; C.ptk_ready = 0; C.hs_stage = 0; C.have_replay = 0; C.chanctx_up = 0;',
        '  g_vif->bss_conf.bssid = g_no_bssid; C.ptk_ready = 0; C.hs_stage = 0; C.have_replay = 0; C.chanctx_up = 0; C.eap = 0; C.eap_pmk = 0; C.akm_type = 0; C.pending_key_len = 0; memset(C.pending_key, 0, sizeof C.pending_key); memset(C.group_cipher, 0, sizeof C.group_cipher); g_baq_head = g_baq_tail = 0; memset(g_baq, 0, sizeof g_baq);',
        'teardown_reset_eap',
    )
    sta_rep(
        'static void timer_fn(struct work_struct *w) {',
        '#define AUTH_BL_MAX 8\n'
        '#define AUTH_BL_MS 30000ULL\n'
        'static struct { u8 bssid[6]; u64 until; } g_auth_bl[AUTH_BL_MAX];\n'
        'static int auth_bl_active(const u8 *bssid, u64 now) {\n'
        '  for (int i = 0; i < AUTH_BL_MAX; i++)\n'
        '    if (g_auth_bl[i].until > now && !memcmp(g_auth_bl[i].bssid, bssid, 6)) return 1;\n'
        '  return 0;\n'
        '}\n'
        'static void auth_bl_add(const u8 *bssid, u64 now) {\n'
        '  int slot = 0; u64 oldest = ~0ULL;\n'
        '  for (int i = 0; i < AUTH_BL_MAX; i++) {\n'
        '    if (!memcmp(g_auth_bl[i].bssid, bssid, 6)) { slot = i; break; }\n'
        '    if (g_auth_bl[i].until <= now) { slot = i; break; }\n'
        '    if (g_auth_bl[i].until < oldest) { oldest = g_auth_bl[i].until; slot = i; }\n'
        '  }\n'
        '  memcpy(g_auth_bl[slot].bssid, bssid, 6);\n'
        '  g_auth_bl[slot].until = now + AUTH_BL_MS;\n'
        '  lx_log(4, "wifi: blacklisting %02x:%02x:%02x:%02x:%02x:%02x for 30s after auth timeout",\n'
        '         bssid[0], bssid[1], bssid[2], bssid[3], bssid[4], bssid[5]);\n'
        '}\n'
        'static void timer_fn(struct work_struct *w) {',
        'auth_bl_helpers',
    )
    sta_rep(
        '  case NW_STA_AUTH: if (now - C.last_tx >= STEP_TIMEOUT_MS) { if (++C.tries > 7) { connect_done(NW_RES_TIMEOUT); return; } lx_log(6, "wifi: authentication sent again (try %d)", C.tries + 1); send_auth(); } break;',
        '  case NW_STA_AUTH: if (now - C.last_tx >= STEP_TIMEOUT_MS) { if (++C.tries > 7) { auth_bl_add(C.ap.bssid, now); connect_done(NW_RES_TIMEOUT); return; } lx_log(6, "wifi: authentication sent again (try %d)", C.tries + 1); send_auth(); } break;',
        'timer_auth_blacklist',
    )
    sta_rep(
        '  struct bss *best = 0;\n'
        '  lock();\n'
        '  for (int i = 0; i < g_nbss; i++) { struct bss *b = &g_bss[i]; if (b->ssid_len != g_req.ssid_len || memcmp(b->ssid, g_req.ssid, b->ssid_len)) continue;\n'
        '    if (g_req.has_bssid && memcmp(b->bssid, g_req.bssid, 6)) continue; if (!best || b->signal > best->signal) best = b; }\n'
        '  if (best) C.ap = *best;',
        '  struct bss *best = 0, *fallback = 0; int best_score = -1000, fb_score = -1000;\n'
        '  u64 now = lx_now_ms();\n'
        '  lock();\n'
        '  for (int i = 0; i < g_nbss; i++) {\n'
        '    struct bss *b = &g_bss[i];\n'
        '    if (b->ssid_len != g_req.ssid_len || memcmp(b->ssid, g_req.ssid, b->ssid_len)) continue;\n'
        '    if (g_req.has_bssid && memcmp(b->bssid, g_req.bssid, 6)) continue;\n'
        '    int score = b->signal + ((!g_req.has_bssid && b->freq >= 4900 && b->signal >= -75) ? 10 : 0);\n'
        '    if (!g_req.has_bssid && auth_bl_active(b->bssid, now)) {\n'
        '      if (!fallback || score > fb_score) { fallback = b; fb_score = score; }\n'
        '      continue;\n'
        '    }\n'
        '    if (!best || score > best_score) { best = b; best_score = score; }\n'
        '  }\n'
        '  if (!best) best = fallback;\n'
        '  if (best) C.ap = *best;',
        'start_connect_5g_and_blacklist',
    )
    sta_rep(
        '    if (C.state == NW_STA_KEYS && now - C.started >= 8000) { lx_log(4, "wifi: key handshake timed out at stage %d (tx acked %u, not acked %u, dropped %u)", C.hs_stage, nw_eapol_tx[0], nw_eapol_tx[1], nw_eapol_tx[2]); connect_done(C.hs_stage ? NW_RES_BAD_KEY : NW_RES_TIMEOUT); return; } break;',
        '    { u64 lim = (C.eap && C.hs_stage == 0) ? 60000ULL : 8000ULL;\n'
        '      if (C.state == NW_STA_KEYS && now - C.started >= lim) {\n'
        '        lx_log(4, "wifi: key handshake timed out at stage %d eap=%d (tx acked %u, not acked %u, dropped %u)", C.hs_stage, C.eap, nw_eapol_tx[0], nw_eapol_tx[1], nw_eapol_tx[2]);\n'
        '        if (C.eap) { teardown(1, 0); return; }\n'
        '        connect_done(C.hs_stage ? NW_RES_BAD_KEY : NW_RES_TIMEOUT); return; } } break;',
        'timer_eap_timeout',
    )
    sta_rep(
        '  const u8 *rsn = find_rsn(C.ap.ie, C.ap.ie_len); C.secure = g_req.has_pass;\n'
        '  if (C.secure) {\n'
        '    if (rsn_check(rsn)) { lx_log(4, "wifi: network security not supported"); connect_done(NW_RES_UNSUPPORTED); return; }\n'
        '    if (g_req.pass_len == 64) { for (int i = 0; i < 32; i++) { unsigned v; const char *s = g_req.pass + 2 * i; int hi = (s[0] <= \'9\' ? s[0] - \'0\' : (s[0] | 32) - \'a\' + 10), lo = (s[1] <= \'9\' ? s[1] - \'0\' : (s[1] | 32) - \'a\' + 10); v = hi << 4 | lo; C.pmk[i] = v; } }\n'
        '    else nw_pbkdf2_sha1(g_req.pass, g_req.pass_len, C.ssid, C.ssid_len, 4096, C.pmk, 32);\n'
        '  } else if (rsn) { lx_log(4, "wifi: network needs a passphrase"); connect_done(NW_RES_BAD_KEY); return; }',
        '  const u8 *rsn = find_rsn(C.ap.ie, C.ap.ie_len);\n'
        '  C.eap = (g_req.auth_mode == 2); C.eap_pmk = 0; C.secure = g_req.has_pass && !C.eap;\n'
        '  C.pending_key_len = 0; memset(C.pending_key, 0, sizeof C.pending_key);\n'
        '  memset(C.group_cipher, 0, sizeof C.group_cipher); C.akm_type = 0;\n'
        '  if (C.eap) {\n'
        '    if (rsn_check(rsn, 1, C.group_cipher, &C.akm_type)) { lx_log(4, "wifi: 802.1X RSN not supported"); connect_done(NW_RES_UNSUPPORTED); return; }\n'
        '  } else if (C.secure) {\n'
        '    if (rsn_check(rsn, 0, C.group_cipher, &C.akm_type)) { lx_log(4, "wifi: network security not supported"); connect_done(NW_RES_UNSUPPORTED); return; }\n'
        '    if (g_req.pass_len == 64) { for (int i = 0; i < 32; i++) { unsigned v; const char *s = g_req.pass + 2 * i; int hi = (s[0] <= \'9\' ? s[0] - \'0\' : (s[0] | 32) - \'a\' + 10), lo = (s[1] <= \'9\' ? s[1] - \'0\' : (s[1] | 32) - \'a\' + 10); v = hi << 4 | lo; C.pmk[i] = v; } }\n'
        '    else nw_pbkdf2_sha1(g_req.pass, g_req.pass_len, C.ssid, C.ssid_len, 4096, C.pmk, 32);\n'
        '  } else if (rsn) { lx_log(4, "wifi: network needs a passphrase"); connect_done(NW_RES_BAD_KEY); return; }',
        'start_connect_eap',
    )
    sta_rep(
        '    if (C.state == NW_STA_UP && it->len >= 14) tx_eth(it->data, it->len);',
        '    if (it->len >= 14) {\n'
        '      if (it->data[12] == 0x88 && it->data[13] == 0x8e && (C.state == NW_STA_UP || (C.eap && C.state == NW_STA_KEYS)))\n'
        '        send_eapol_raw(it->data + 14, it->len - 14);\n'
        '      else if (C.state == NW_STA_UP) tx_eth(it->data, it->len);\n'
        '    }',
        'send_queued_eapol',
    )
    sta_rep('if (g_txq_n >= 128) return -2;', 'if (g_txq_n >= 512) return -2;', 'txq_512')
    sta_rep(
        'int nw_wifi_connect(const uint8_t *ssid, size_t len, const uint8_t *bssid, const char *pass, size_t plen) {\n'
        '  if (len > 32 || plen > 64) return -1; if (pass && plen < 8) return -1;\n'
        '  lock(); g_req.kind = REQ_CONNECT; g_req.ssid_len = len; memset(g_req.ssid, 0, 32); memcpy(g_req.ssid, ssid, len);\n'
        '  g_req.has_bssid = bssid != 0; if (bssid) memcpy(g_req.bssid, bssid, 6); g_req.has_pass = pass != 0; g_req.pass_len = pass ? plen : 0; if (pass) memcpy(g_req.pass, pass, plen); unlock(); return 0; }',
        'int nw_wifi_connect_ex(const uint8_t *ssid, size_t len, const uint8_t *bssid, const char *pass, size_t plen, int auth_mode) {\n'
        '  if (len > 32 || plen > 64) return -1; if (pass && plen < 8) return -1;\n'
        '  lock(); g_req.kind = REQ_CONNECT; g_req.ssid_len = len; memset(g_req.ssid, 0, 32); memcpy(g_req.ssid, ssid, len);\n'
        '  g_req.has_bssid = bssid != 0; if (bssid) memcpy(g_req.bssid, bssid, 6); g_req.has_pass = pass != 0; g_req.pass_len = pass ? plen : 0; g_req.auth_mode = auth_mode;\n'
        '  if (pass) memcpy(g_req.pass, pass, plen); unlock(); return 0; }\n'
        'int nw_wifi_connect(const uint8_t *ssid, size_t len, const uint8_t *bssid, const char *pass, size_t plen) {\n'
        '  return nw_wifi_connect_ex(ssid, len, bssid, pass, plen, pass ? 1 : 0); }\n'
        'int nw_wifi_set_key(int pairwise, int idx, int cipher, const uint8_t *key, size_t len) {\n'
        '  if (len > 64) return -1;\n'
        '  lock();\n'
        '  unsigned next = (g_keyq_tail + 1) & 7u;\n'
        '  if (next == g_keyq_head) { unlock(); return -2; }\n'
        '  struct key_req *kr = &g_keyq[g_keyq_tail];\n'
        '  kr->pairwise = pairwise; kr->idx = idx; kr->cipher = cipher; kr->len = (int)len;\n'
        '  memset(kr->key, 0, sizeof kr->key); if (key && len) memcpy(kr->key, key, len);\n'
        '  g_keyq_tail = next; unlock(); return 0; }\n'
        'static void drain_keys(void) {\n'
        '  for (;;) {\n'
        '    struct key_req kr;\n'
        '    lock();\n'
        '    if (g_keyq_head == g_keyq_tail) { unlock(); return; }\n'
        '    kr = g_keyq[g_keyq_head]; memset(&g_keyq[g_keyq_head], 0, sizeof g_keyq[0]);\n'
        '    g_keyq_head = (g_keyq_head + 1) & 7u; unlock();\n'
        '    if (C.state < NW_STA_ASSOC || !C.sta) continue;\n'
        '    if ((kr.cipher == 6 || kr.cipher == 9) && kr.len >= 32) {\n'
        '      memcpy(C.pmk, kr.key, 32); C.eap_pmk = 1; C.started = lx_now_ms();\n'
        '      lx_log(6, "wifi: 802.1X PMK installed from eapolclient (cipher=%d len=%d pending_key=%d)", kr.cipher, kr.len, C.pending_key_len);\n'
        '      if (C.pending_key_len > 0) {\n'
        '        u8 pk[512]; int pk_len = C.pending_key_len; memcpy(pk, C.pending_key, pk_len);\n'
        '        C.pending_key_len = 0; memset(C.pending_key, 0, sizeof C.pending_key);\n'
        '        handle_eapol(pk, pk_len); memset(pk, 0, sizeof pk);\n'
        '      }\n'
        '    } else if ((kr.cipher == 6 || kr.cipher == 9) && kr.len == 0) {\n'
        '      C.eap_pmk = 0; memset(C.pmk, 0, sizeof C.pmk);\n'
        '      C.pending_key_len = 0; memset(C.pending_key, 0, sizeof C.pending_key);\n'
        '    } else if (kr.cipher == 0 || kr.len == 0) {\n'
        '      install_key_cipher(kr.pairwise, kr.idx, WLAN_CIPHER_SUITE_CCMP, 0, 0);\n'
        '    } else if (kr.cipher == 5 && kr.len >= 16) {\n'
        '      if (!install_key_cipher(kr.pairwise, kr.idx, WLAN_CIPHER_SUITE_CCMP, kr.key, 16) && kr.pairwise && C.state != NW_STA_UP) {\n'
        '        if (!set_sta_state(IEEE80211_STA_AUTHORIZED)) { C.state = NW_STA_UP; C.bmiss_at = 0; nw_wifi_stats.stage = 8; C.hb_at = lx_now_ms(); C.hb_frames = nw_wifi_stats.frames; C.hb_beacons = nw_wifi_stats.beacons; C.hb_quiet = 0; lx_log(6, "wifi: 802.1X authorized (CCMP)"); connect_done(NW_RES_OK); }\n'
        '      }\n'
        '    } else if (kr.cipher == 3 && kr.len >= 32) {\n'
        '      if (!install_key_cipher(kr.pairwise, kr.idx, WLAN_CIPHER_SUITE_TKIP, kr.key, 32) && kr.pairwise && C.state != NW_STA_UP) {\n'
        '        if (!set_sta_state(IEEE80211_STA_AUTHORIZED)) { C.state = NW_STA_UP; C.bmiss_at = 0; nw_wifi_stats.stage = 8; C.hb_at = lx_now_ms(); C.hb_frames = nw_wifi_stats.frames; C.hb_beacons = nw_wifi_stats.beacons; C.hb_quiet = 0; lx_log(6, "wifi: 802.1X authorized (TKIP)"); connect_done(NW_RES_OK); }\n'
        '      }\n'
        '    }\n'
        '    memset(&kr, 0, sizeof kr);\n'
        '  }\n'
        '}\n'
        'static void drain_ba(void) {\n'
        '  while (g_baq_head != g_baq_tail) {\n'
        '    struct ba_req br = g_baq[g_baq_head];\n'
        '    g_baq_head = (g_baq_head + 1) & 7u;\n'
        '    if (C.state < NW_STA_ASSOC || !C.sta) continue;\n'
        '    if (br.kind == 1) {\n'
        '      int rc = -EOPNOTSUPP;\n'
        '      if (g_ops->ampdu_action) {\n'
        '        struct ieee80211_ampdu_params ap;\n'
        '        memset(&ap, 0, sizeof ap);\n'
        '        ap.action = IEEE80211_AMPDU_RX_START;\n'
        '        ap.sta = C.sta; ap.tid = br.tid; ap.ssn = br.ssn; ap.buf_size = br.buf_size;\n'
        '        ap.amsdu = br.amsdu != 0; ap.timeout = br.timeout;\n'
        '        rc = g_ops->ampdu_action(g_hw, g_vif, &ap);\n'
        '      }\n'
        '      u16 status = rc ? 37 : 0;\n'
        '      u16 rcap = (br.amsdu ? 1u : 0u) | (1u << 1) | ((br.tid & 0xfu) << 2) | ((br.buf_size & 0x3ffu) << 6);\n'
        '      struct sk_buff *resp = new_frame(64);\n'
        '      if (resp) {\n'
        '        mgmt_header(resp, IEEE80211_FTYPE_MGMT | IEEE80211_STYPE_ACTION);\n'
        '        u8 *rb = skb_put(resp, 9);\n'
        '        rb[0] = 3; rb[1] = 1; rb[2] = br.token;\n'
        '        rb[3] = status & 0xff; rb[4] = status >> 8;\n'
        '        rb[5] = rcap & 0xff; rb[6] = rcap >> 8;\n'
        '        rb[7] = br.timeout & 0xff; rb[8] = br.timeout >> 8;\n'
        '        tx_frame(resp);\n'
        '      }\n'
        '      lx_log(6, "wifi: ADDBA req tid=%u ssn=%u win=%u amsdu=%d -> rc=%d", br.tid, br.ssn, br.buf_size, br.amsdu ? 1 : 0, rc);\n'
        '    } else if (br.kind == 2) {\n'
        '      if (g_ops->ampdu_action) {\n'
        '        struct ieee80211_ampdu_params ap;\n'
        '        memset(&ap, 0, sizeof ap);\n'
        '        ap.action = IEEE80211_AMPDU_RX_STOP;\n'
        '        ap.sta = C.sta; ap.tid = br.tid;\n'
        '        g_ops->ampdu_action(g_hw, g_vif, &ap);\n'
        '      }\n'
        '      lx_log(6, "wifi: DELBA tid=%u", br.tid);\n'
        '    }\n'
        '  }\n'
        '}',
        'connect_ex_and_keys',
    )
    sta_rep(
        '    else if (kind == REQ_CONNECT) start_connect();\n'
        '    if (g_connect_waits && !g_scan_running) { g_connect_waits = 0; start_connect(); }\n'
        '    else if (kind == REQ_DISCONNECT && C.state >= NW_STA_AUTH) { teardown(0, 0); C.state = NW_STA_IDLE; }\n'
        '    if (C.state == NW_STA_UP || C.state >= NW_STA_AUTH) send_queued(); } }',
        '    else if (kind == REQ_CONNECT) { if (C.state >= NW_STA_AUTH) { teardown(0, 0); C.state = NW_STA_IDLE; } start_connect(); }\n'
        '    if (g_connect_waits && !g_scan_running) { g_connect_waits = 0; if (C.state >= NW_STA_AUTH) { teardown(0, 0); C.state = NW_STA_IDLE; } start_connect(); }\n'
        '    else if (kind == REQ_DISCONNECT && C.state >= NW_STA_AUTH) { teardown(0, 0); C.state = NW_STA_IDLE; }\n'
        '    drain_keys();\n'
        '    drain_ba();\n'
        '    if (C.state == NW_STA_UP || C.state >= NW_STA_AUTH) send_queued(); } }',
        'nw_sta_run_drain',
    )
    sta_rep(
        '  if (C.state == NW_STA_UP) { if (!C.bmiss_at) { C.bmiss_at = lx_now_ms(); C.bmiss_frames = nw_wifi_stats.frames; lx_log(6, "wifi: beacon miss reported, waiting 5 s for frames"); } return; }',
        '  if (C.state == NW_STA_UP) { if (!C.bmiss_at) { C.bmiss_at = lx_now_ms(); C.bmiss_frames = nw_wifi_stats.frames; lx_log(6, "wifi: beacon miss reported, probing AP and waiting 10 s"); send_nullfunc(); } return; }',
        'bmiss_probe',
    )
    sta_rep(
        '  if (now - C.bmiss_at >= 5000) { lx_log(4, "wifi: beacon miss and nothing received for 5 s: link lost"); C.bmiss_at = 0; teardown(1, 0); } }',
        '  if (now - C.bmiss_at >= 10000) { lx_log(4, "wifi: beacon miss and nothing received for 10 s: link lost"); C.bmiss_at = 0; teardown(1, 0); } }',
        'bmiss_10s',
    )
    # 1b) b103: Wi-Fi scan watchdog, cancel_hw_scan sync, -110 backoff, no double scan_done, BSS cache clear & wake liveness
    sta_rep(
        '/* ---- scanning ---- */\n'
        'static void do_scan(const u8 *ssid, u8 len) {\n'
        '  if (!g_hw || !g_vif || g_scan_running || g_connect_waits || (C.state >= NW_STA_AUTH && C.state != NW_STA_UP)) return;',
        '/* ---- scanning ---- */\n'
        'static u64 g_scan_started_ms = 0;\n'
        'static u64 g_scan_backoff_until = 0;\n'
        'static void send_nullfunc(void);\n'
        'static void cancel_stuck_scan(const char *why) {\n'
        '  lx_log(4, "wifi: %s clearing stuck scan", why);\n'
        '  if (g_ops && g_ops->cancel_hw_scan && g_hw && g_vif) g_ops->cancel_hw_scan(g_hw, g_vif);\n'
        '  if (g_scan_running) {\n'
        '    g_scan_running = 0; g_scan_started_ms = 0;\n'
        '    if (nw_events.scan_done) nw_events.scan_done(0);\n'
        '  }\n'
        '  g_scan_backoff_until = lx_now_ms() + 1500;\n'
        '}\n'
        'void nw_wifi_clear_bss_cache(void) {\n'
        '  lock(); g_nbss = 0; nw_wifi_stats.bss_seen = 0; unlock();\n'
        '}\n'
        'void nw_wifi_on_wake(void) {\n'
        '  u64 now = lx_now_ms();\n'
        '  if (g_scan_running && g_scan_started_ms && (now - g_scan_started_ms) > 8000) {\n'
        '    cancel_stuck_scan("wake");\n'
        '  }\n'
        '  if (C.state == NW_STA_UP) {\n'
        '    send_nullfunc();\n'
        '    if (C.hb_quiet < 5) C.hb_quiet = 5;\n'
        '  }\n'
        '}\n'
        'static void do_scan(const u8 *ssid, u8 len) {\n'
        '  u64 scan_now = lx_now_ms();\n'
        '  if (g_scan_running && g_scan_started_ms && (scan_now - g_scan_started_ms) > 15000) {\n'
        '    cancel_stuck_scan("do_scan");\n'
        '    scan_now = lx_now_ms();\n'
        '  }\n'
        '  if (g_scan_backoff_until && scan_now < g_scan_backoff_until) {\n'
        '    if (!g_scan_running && nw_events.scan_done) nw_events.scan_done(0);\n'
        '    return;\n'
        '  }\n'
        '  if (!g_hw || !g_vif || g_scan_running || g_connect_waits || (C.state >= NW_STA_AUTH && C.state != NW_STA_UP)) {\n'
        '    if (!g_scan_running && nw_events.scan_done) nw_events.scan_done(0);\n'
        '    return;\n'
        '  }',
        'b103_do_scan_guard',
    )
    sta_rep(
        '  g_scan_running = 1; nw_wifi_stats.stage = 5;',
        '  g_scan_running = 1; g_scan_started_ms = lx_now_ms(); nw_wifi_stats.stage = 5;',
        'b103_scan_start_ts',
    )
    sta_rep(
        '  if (r) { lx_log(3, "wifi: scan request failed: %d", r); nw_wifi_stats.last_err = r; g_scan_running = 0; if (nw_events.scan_done) nw_events.scan_done(0); }',
        '  if (r) {\n'
        '    lx_log(3, "wifi: scan request failed: %d", r); nw_wifi_stats.last_err = r;\n'
        '    if (r == -110 || r == -16) g_scan_backoff_until = lx_now_ms() + 1500;\n'
        '    if (g_scan_running) { g_scan_running = 0; g_scan_started_ms = 0; if (nw_events.scan_done) nw_events.scan_done(0); }\n'
        '  }',
        'b103_scan_fail_nodup',
    )
    sta_rep(
        'void nw_sta_scan_done(bool aborted) {\n'
        '  g_scan_running = 0; nw_wifi_stats.scans++; nw_wifi_stats.stage = 6;',
        'void nw_sta_scan_done(bool aborted) {\n'
        '  g_scan_running = 0; g_scan_started_ms = 0; nw_wifi_stats.scans++; nw_wifi_stats.stage = 6;',
        'b103_scan_done_ts',
    )
    sta_rep(
        '  if (f || bc) { if (C.hb_quiet) lx_log(6, "wifi: frames arrive again after %u quiet seconds", C.hb_quiet); C.hb_quiet = 0; if (n % 10) return; nw_wifi_htt_stats(37); }\n'
        '  else C.hb_quiet++;',
        '  if (g_scan_running && g_scan_started_ms && (now - g_scan_started_ms) > 15000) {\n'
        '    cancel_stuck_scan("heartbeat");\n'
        '  }\n'
        '  if (f || bc) { if (C.hb_quiet) lx_log(6, "wifi: frames arrive again after %u quiet seconds", C.hb_quiet); C.hb_quiet = 0; if (n % 10) return; nw_wifi_htt_stats(37); }\n'
        '  else {\n'
        '    C.hb_quiet++;\n'
        '    if (C.hb_quiet == 4) { send_nullfunc(); }\n'
        '    else if (C.hb_quiet >= 8) {\n'
        '      lx_log(4, "wifi: %u quiet seconds with no beacons/frames: tearing down dead AP link", C.hb_quiet);\n'
        '      C.bmiss_at = 0; C.hb_quiet = 0; teardown(1, 0); return;\n'
        '    }\n'
        '  }',
        'b103_heartbeat_liveness',
    )
    # 2) Queue 802.11 Block Ack (ADDBA Request / DELBA) Action frames from RX context
    #    and execute ampdu_action + ADDBA Response in drain_ba() on the worker loop
    #    (avoids sleeping WMI calls inside the RX handler while still programming REO BA).
    deauth_target = '  if ((ieee80211_is_deauth(m->frame_control) || ieee80211_is_disassoc(m->frame_control)) && C.state >= NW_STA_AUTH) {'
    addba_handler = (
        '  if (C.state >= NW_STA_ASSOC && C.sta && ((fc & 0x00fc) == 0x00d0) && skb->len >= 30) {\n'
        '    const u8 *ab = skb->data + 24;\n'
        '    if (ab[0] == 3 && ab[1] == 0 && skb->len >= 33) { /* ADDBA Request */\n'
        '      u8 token = ab[2];\n'
        '      u16 capab = (u16)ab[3] | ((u16)ab[4] << 8);\n'
        '      u16 timeout = (u16)ab[5] | ((u16)ab[6] << 8);\n'
        '      u16 ssn_ctrl = (u16)ab[7] | ((u16)ab[8] << 8);\n'
        '      u16 tid = (capab >> 2) & 0xf;\n'
        '      u16 buf_size = (capab >> 6) & 0x3ff;\n'
        '      u16 ssn = ssn_ctrl >> 4;\n'
        '      u8 amsdu = (capab & 1) ? 1 : 0;\n'
        '      if (!buf_size || buf_size > 64) buf_size = 64;\n'
        '      unsigned next = (g_baq_tail + 1) & 7u;\n'
        '      if (next != g_baq_head) {\n'
        '        struct ba_req *br = &g_baq[g_baq_tail];\n'
        '        br->kind = 1; br->token = token; br->amsdu = amsdu;\n'
        '        br->tid = tid; br->ssn = ssn; br->buf_size = buf_size; br->timeout = timeout;\n'
        '        g_baq_tail = next;\n'
        '      }\n'
        '      lx_log(6, "wifi: ADDBA rx queued tid=%u ssn=%u win=%u amsdu=%d", tid, ssn, buf_size, amsdu ? 1 : 0);\n'
        '      return;\n'
        '    }\n'
        '    if (ab[0] == 3 && ab[1] == 2 && skb->len >= 30) { /* DELBA */\n'
        '      u16 param = (u16)ab[2] | ((u16)ab[3] << 8);\n'
        '      u16 tid = (param >> 12) & 0xf;\n'
        '      if (param & (1u << 11)) {\n'
        '        unsigned next = (g_baq_tail + 1) & 7u;\n'
        '        if (next != g_baq_head) {\n'
        '          struct ba_req *br = &g_baq[g_baq_tail];\n'
        '          memset(br, 0, sizeof *br);\n'
        '          br->kind = 2; br->tid = tid;\n'
        '          g_baq_tail = next;\n'
        '        }\n'
        '      }\n'
        '      lx_log(6, "wifi: DELBA rx queued tid=%u init=%u", tid, (param >> 11) & 1);\n'
        '      return;\n'
        '    }\n'
        '  }\n'
    )
    sta_rep(deauth_target, addba_handler + deauth_target, 'addba_delba')

    (out / 'nw_sta_pong.c').write_text(sta)

    common_sources = [
        'src/nw_crypto.c', 'src/nw_mac80211.c', 'src/nw_net.c', 'src/nw_netdev.c',
        'src/nw_pci.c', 'src/nw_qrtr.c', 'src/nw_qrtr_mhi.c', 'src/nw_sta.c',
        'src/nw_events.c', 'src/nw_control.c', 'src/nw_control_wire.c',
        'shim/src/lx_rt.c', 'shim/src/mhi_hook.c',
    ]
    jobs += [
        ((out / 'nw_sta_pong.c') if n == 'src/nw_sta.c'
         else (out / 'nw_mac80211_pong.c') if n == 'src/nw_mac80211.c'
         else shared / n,
         out / ('shared_' + Path(n).stem + '.o'), [])
        for n in common_sources
    ]
    jobs += [(linux / 'lib/rbtree.c', out / 'rbtree.o', [])]
    jobs += [(linux / ('drivers/soc/qcom/' + n + '.c'), out / (n + '.o'), []) for n in ('qmi_interface', 'qmi_encdec')]
    jobs += [(device / 'drivers/LiuqinWifi/ath11k/PongAth11k.c', out / 'PongAth11k.o', [])]

    def compile_one(job):
        src, obj, extra = job
        cmd = [clang, *flags, *extra, '-c', str(src), '-o', str(obj)]
        r = subprocess.run(cmd, capture_output=True, text=True)
        (out / (obj.stem + '.log')).write_text(r.stdout + r.stderr)
        if r.returncode:
            print(f'FAIL {obj.name}:\n{(r.stdout + r.stderr)[-1200:]}', file=sys.stderr)
        return obj.name if r.returncode else None

    with ThreadPoolExecutor(a.jobs) as pool:
        failed = [r for r in pool.map(compile_one, jobs) if r]
    if failed:
        raise SystemExit('ath11k compile failures: ' + ', '.join(failed))

    archive = out / 'libLiuqinAth11k.a'
    linked = out / 'ath11k-combined.o'
    subprocess.run(['xcrun', 'ld', '-r', '-arch', 'arm64e', *[str(o) for _, o, _ in jobs], '-o', str(linked)], check=True)

    nm = find_tool('llvm-nm')
    objcopy = find_tool('llvm-objcopy')
    undefined = subprocess.check_output([nm, '-u', '-j', str(linked)], text=True).splitlines()
    allowed = {
        '_PongWifiRandom', '_bzero', '_memcmp', '_memcpy', '_memmove', '_memset',
        '_snprintf', '_strchr', '_strcmp', '_strlen', '_strncmp', '_strncpy', '_strtoul', '_vsnprintf',
    }
    extra_undef = sorted(set(undefined) - allowed)
    if extra_undef:
        raise RuntimeError('unimplemented ath11k imports: ' + repr(extra_undef))

    exports = {'_PongWifiRandom', '_nw_wifi_where'}
    defined = subprocess.check_output([nm, '--defined-only', '--extern-only', '-j', str(linked)], text=True).splitlines()
    renames = {n: '_pong11_' + n[1:] for n in defined if not n.startswith('_nw_wifi_') and n not in exports}
    mapping = out / 'symbol-map.txt'
    mapping.write_text(''.join(k + ' ' + v + '\n' for k, v in renames.items()))
    namespaced = out / 'LiuqinAth11k-linked.o'
    subprocess.run([objcopy, '--redefine-syms=' + str(mapping), str(linked), str(namespaced)], check=True)
    archive.unlink(missing_ok=True)
    subprocess.run(['xcrun', 'libtool', '-static', '-o', str(archive), str(namespaced)], check=True)
    print(f'Built {archive}')


if __name__ == '__main__':
    main()
