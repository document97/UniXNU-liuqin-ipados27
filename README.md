# UniXNU-liuqin (Xiaomi Pad 6 Pro / 小米平板 6 Pro)

[English](#english) | [简体中文](#简体中文)

---

## English

**UniXNU Format 2** device repository for **Xiaomi Pad 6 Pro** (`liuqin`, Qualcomm SM8475 / Snapdragon 8+ Gen 1, **8 GB LPDDR5 + 128 GB UFS 3.1 / CSOT `m81_42_02_0b` `1800×2880@120Hz`** default SKU in this fork, with automatic Tianma panel fallback and adaptable to 256 GB / 512 GB) running **standalone iPadOS 27.0.1 (`24A446`, `arm64e`, `xnu-12377.121.6`, `liuqin-b102`)**. Forked from [jcs66/UniXNU-liuqin-ipados27](https://github.com/jcs66/UniXNU-liuqin-ipados27).

For full hardware inputs and technical records, see [porting.toml](porting.toml) and [reports/build73-daily-driver.md](reports/build73-daily-driver.md).

### Hardware Status (`ipados-27.0.1-24A446` / `liuqin-b102`)

| Subsystem | Status | Notes |
| --- | --- | --- |
| **UEFI & Standalone Boot** | Verified | `uefi-sheng` (`WaipioPkg`) + `SimpleFbDxe`, Android v4 `boot.img` (`payload.size_mib = 176`, fits 192 MiB `boot_a`), boots standalone on HyperOS without vendor DXE blobs (`reboot-fastboot` removed by default) |
| **CPU & Deep Sleep** | Verified | 8-core SMP (`cpufreq=4`, `cpufreq-l3=1`), low-idle CPU/L3/GPU DCVS, **`platform-sleep=1` M2/M3 deep sleep & wake verified on real hardware** |
| **Storage (UFS 3.1)** | Verified | `ShengUfs` LUN 0, verified OS/SystemOS/App Cryptex + persistent APFS Data (`data-persist=2`; **128 GB** SKU `first_lba = 2758144`, `last_lba = 30491642`, `data_gib = 80`, iPad Storage 86 GB display fix) |
| **Display & Backlight** | Verified | `1800×2880@120Hz` DPU 8.1 async flip (`dpu-scanout=2`, `dpu-vblank=1`, hardware VSync IRQ 115, `vsync=120`) + KTZ8866 brightness slider & automatic wake backlight restore |
| **GPU (Adreno 730v3 `0x07030002`)** | Verified | **NativeMetal V2** (`NativeAdrenoMetalV2` + GMU 730.1 + ZAP + 316-shader `.nmir3` `--ios-air-cache` + 13-level GPU DCVS `gpu-dcvs=1` + XR10 / `RGBA16Float` preserved + Weather/SpringBoard safety fixes) |
| **Touch, Stylus & Buttons** | Verified | Novatek NT36532 dual-cascade multi-touch (CSOT `m81_42_02_0b` auto-detect with Tianma fallback when `touch-fw` is omitted; manual `touch-fw=0/1` override supported) + **240 Hz Xiaomi Smart Pen** (pressure/tilt/buttons + BLE GATT battery + SpringBoard HUD popup + Settings Bluetooth battery) + PMIC power/volume buttons |
| **Sensors (SLPI)** | Verified | `liuqin-sensors-fs.zsf1` + `LiuqinSensorsHID.dylib` (accelerometer auto-rotation + ambient light sensor ALS) |
| **Wi-Fi (QCA6490 / WCN6855)** | Verified | PCIe0 + MHI + `ath11k`, WMM/A-MPDU 64-frame RX BA + REO hash to SW1 ring (~50.9 Mbps real throughput verified), 2.4/5 GHz WPA2, 0 drops |
| **Bluetooth (QCA6490)** | Verified | QCA6490 UART20 (`QcaBluetooth`), BLE & Classic discovery + Xiaomi Smart Pen GATT battery telemetry |
| **Audio & Media Playback** | Verified | 4×CS35L41 quad speakers + WCD938x mic (`audio=5`) + `ShengAudio.driver` HAL + `LiuqinAudioSession.dylib` (clamps `preferredIOBufferDuration <= 1024/48000s` on 19.2 MHz timer); Photos App & Safari web video+audio verified smooth |
| **Power, Fast Charge & Thermal** | Verified | SM8475 **67W MiPPS fast charge** (`svid=0x2717 / pmax=67W / 6.1A`) + ADSP PMIC GLINK battery telemetry + SM8475 TSENS thermal cap (`thermal=1`, `thermal-level=1`) + DWC3 USB OTG (`usbmux` / `pymobiledevice3`) |
| **System Services & AppleAuthStore** | Verified | Vendored `UniXNU-AppleAuthStore` (`libunixnu_apple_auth_store.dylib` + `unixnu-anisetted` + FairPlay `fpdec` + `apple-auth-store-inject.patch` + `csops-entitlements-teamid.patch`): Apple ID, iCloud, App Store, APNs, `locationd`, `backupd` SerialNumber fix, iPad Storage 86 GB fix, Settings icons fix |
| **Known Limitations (WIP)** | In Progress | OpenGL ES (`CAEAGLLayer`) video apps (e.g. VLC, Bilibili mobile) play audio with black video; SM8475 VPU2 hardware video decode not yet ported; Files app "Browse" tab crashes in `DesktopServicesPriv`; `disp-standby` DSI/DISP_CC screen-off clock gating kept disabled (`disp-standby=0`) pending SM8475 register verification |

### Panel Vendor Note (`touch-fw`)

Xiaomi Pad 6 Pro ships with two NT36532 dual-chip cascade LCD panels:
- **CSOT (`m81_42_02_0b`, `pid=0x5973`)**
- **Tianma (`m81_36_02_0a`, `pid=0x5974`)**

`board.toml` omits `touch-fw` so `TouchProbe` automatically tries CSOT first (zero extra delay on CSOT units) and falls back to Tianma if firmware download or `fw_info` fails. If a Tianma unit loads CSOT firmware with left/right half-screen touch inversion, add `touch-fw=1` to `kernel_args` (or `touch-fw=0` to force CSOT).

### Building & Safe Testing

1. Default configuration targets **8 GB + 128 GB (CSOT)**. For 256 GB (`last_lba = 61731834`, `data_gib = 200`) or 512 GB (`last_lba = 124212218`, `data_gib = 440`) SKUs, adjust `[userdata]` / `data_gib` in `board.toml` and `--gib` (plus Data seed cache key) in `codemagic.yaml` / `.github/workflows/macos-build.yml`. Keep `kernel_args` under the 1000-byte UEFI command-line budget.
2. **Test non-destructively in RAM first** (never overwrites any partition):
   ```bash
   fastboot --set-active=a
   fastboot boot boot.img
   ```
3. **Initialize persistent APFS Data once**: pass `data-reset=1` on the first boot, then boot normally with `data-persist=2`.
4. **Standalone installation (optional)**: back up stock `boot_a` first and verify its SHA-256 before flashing `fastboot flash boot_a boot.img`.

### Developer Debugging Options (Opt-in)

- **Apple DeveloperDiskImage & Remote Control**: Mounting the official `DeveloperDiskImage` (`pymobiledevice3 mounter auto-mount`), remote screenshots (`dvt screenshot`), app launch (`dvt launch`), and native HID touch input (`core-device hid tap`) work out of the box, with a stable Wi-Fi MAC / UDID across reboots.
- **Auto-Reboot to Fastboot (`reboot-fastboot=1`, off by default)**: Omitted from `board.toml` so standalone `boot_a` daily-driver builds reboot normally. For unattended local testing, append `reboot-fastboot=1` to `boot-args` to pre-arm PMIC SDAM `0x48` so restarts land back in Fastboot without holding volume buttons.

---

## 简体中文

**小米平板 6 Pro**（`liuqin`，骁龙 8+ Gen 1 / SM8475，本仓库默认适配 **8GB LPDDR5 + 128GB UFS 3.1 / 华星屏 CSOT `m81_42_02_0b` `1800×2880@120Hz`**，支持天马屏自动回退，亦可按需修改 `board.toml` 与 CI `--gib` 适配 256GB / 512GB）的 **UniXNU Format 2** 设备仓库，运行独立 **iPadOS 27.0.1 (`24A446`, `arm64e`, `xnu-12377.121.6`, `liuqin-b102`)**。基于上游 [jcs66/UniXNU-liuqin-ipados27](https://github.com/jcs66/UniXNU-liuqin-ipados27) 维护。

### 硬件与功能状态（`liuqin-b102` 真机实测）

| 子系统 | 状态 | 说明 |
| --- | --- | --- |
| **UEFI 与独立启动** | 已验证 | `uefi-sheng` + Android v4 `boot.img`（`payload.size_mib = 176`，适配 192 MiB `boot_a`），HyperOS 底层免电脑独立启动（默认已移除 `reboot-fastboot`） |
| **CPU 与深度休眠** | 已验证 | 8 核 SMP（`cpufreq=4`、`cpufreq-l3=1`）+ 低待机 CPU/L3/GPU DCVS，**`platform-sleep=1` M2/M3 深度休眠与亮屏唤醒真机通过** |
| **UFS 3.1 存储** | 已验证 | `ShengUfs` + APFS 持久化数据卷（`data-persist=2`，默认 **128 GB** 分区 `first_lba = 2758144`、`last_lba = 30491642`、`data_gib = 80`，已修复 iPad 储存空间 86G 显示） |
| **屏幕与背光** | 已验证 | `1800×2880@120Hz` DPU 8.1 异步翻页（`dpu-scanout=2`、`dpu-vblank=1`，硬件 VSync IRQ 115）+ KTZ8866 亮度调节与唤醒自动恢复背光 |
| **GPU（Adreno 730v3 `0x07030002`）** | 已验证 | **NativeMetal V2**（`NativeAdrenoMetalV2` + GMU 730.1 + ZAP + 316-shader `.nmir3` `--ios-air-cache` + 13 档 GPU DCVS + 保留 XR10 / `RGBA16Float` 渲染格式 + 天气/SpringBoard 稳定性修复） |
| **触控、手写笔与按键** | 已验证 | NT36532 双级联多点触控（省略 `touch-fw` 时优先华星屏并自动回退天马屏，仍支持手动 `touch-fw=0/1`）+ **240Hz 小米焦点触控笔**（压感/倾角/侧键 + BLE GATT 电量读取 + SpringBoard 顶部灵动胶囊弹窗 + 设置蓝牙电量显示）+ 电源/音量实体键 |
| **传感器（SLPI）** | 已验证 | `liuqin-sensors-fs.zsf1` + `LiuqinSensorsHID.dylib`（加速度计自动旋屏 + 环境光传感器 ALS） |
| **Wi-Fi（WCN6855）** | 已验证 | `ath11k` + WMM/A-MPDU 64 帧 RX BA + REO 路由修复（实测吞吐 ~50.9 Mbps），2.4/5 GHz 稳定不断流 |
| **蓝牙（QCA6490）** | 已验证 | UART20 `QcaBluetooth`，BLE/经典蓝牙扫描及小米焦点触控笔 GATT 电量通信 |
| **音频与视频播放** | 已验证 | 四扬声器 + 板载麦克风（`audio=5`）+ `ShengAudio.driver` + `LiuqinAudioSession.dylib`（将 `preferredIOBufferDuration` 钳制在 `<= 1024/48000 s`）；照片 App 与 Safari 网页视频音画同步流畅播放 |
| **快充、电池与温控** | 已验证 | SM8475 **67W 小米私有 PPS 快充**（`svid=0x2717 / pmax=67W / 6.1A`）+ ADSP PMIC GLINK 电量遥测 + SM8475 TSENS 温控限频（`thermal=1`、`thermal-level=1`）+ USB OTG（`usbmux` / `pymobiledevice3`） |
| **系统服务与 AppleAuthStore** | 已验证 | 内置 `UniXNU-AppleAuthStore`（`libunixnu_apple_auth_store.dylib` + `unixnu-anisetted` + FairPlay `fpdec` + `apple-auth-store-inject.patch` + `csops-entitlements-teamid.patch`）：支持 Apple ID、iCloud、App Store、APNs、`locationd`、`backupd` 序列号修复、iPad 储存空间 86G 修复、设置图标修复 |
| **已知待修复问题** | 进行中 | VLC / 哔哩哔哩客户端等 OpenGL ES（`CAEAGLLayer`）视频播放有声音无画面（黑屏）；暂未实现 SM8475 VPU2 硬件视频解码；文件 App「浏览」页在 `DesktopServicesPriv` 闪退；`disp-standby` 息屏 DSI/DISP_CC 时钟门控在完成 SM8475 寄存器全量实机验证前默认保持关闭（`disp-standby=0`） |

### 屏幕厂商说明（`touch-fw`）

小米平板 6 Pro 存在两种 NT36532 双级联屏幕固件：
- **华星屏（CSOT `m81_42_02_0b`，`pid=0x5973`）**
- **天马屏（Tianma `m81_36_02_0a`，`pid=0x5974`）**

`board.toml` 默认省略 `touch-fw`，`TouchProbe` 会优先加载华星屏固件（华星机零额外耗时），若下载或 `fw_info` 失败则自动回退天马屏固件。若天马屏设备出现左右半屏触控反转，可在 `board.toml` 的 `kernel_args` 中显式追加 `touch-fw=1`（强制华星屏则追加 `touch-fw=0`）。

### 安全测试与安装

1. **强烈建议先纯内存启动测试**（不写入任何分区，重启即恢复原系统）：
   ```bash
   fastboot --set-active=a
   fastboot boot boot.img
   ```
2. **首次初始化 APFS 数据卷**：首次启动带 `data-reset=1`，完成后切回 `data-persist=2` 保留数据。
3. **可选刷入 `boot_a` 实现脱离电脑独立启动**：务必先备份原厂 `boot_a` 并校验 SHA-256，再执行 `fastboot flash boot_a boot.img`。随时刷回备份的 `boot_a.img` 即可恢复 HyperOS。

### 开发者调试选项（默认关闭，按需开启）

- **官方开发者镜像与远程调试**：开箱支持通过 `pymobiledevice3` 自动挂载官方 `DeveloperDiskImage`（`mounter auto-mount`），进行远程截屏（`dvt screenshot`）、启动应用（`dvt launch`）和原生点击控制（`core-device hid tap`）；同时已固定 Wi-Fi 网卡 MAC 地址，重启后设备 UDID 不再变化，无需重复点击「信任此电脑」。
- **重启自动进 Fastboot（`reboot-fastboot=1`，默认关闭）**：`board.toml` 中默认不开启，不影响日常独立启动后的正常重启。如需无人值守自动化调试，可在本地测试镜像启动参数中追加 `reboot-fastboot=1`，开机阶段会预写高通 PMIC SDAM `0x48` 标记，重启或异常时自动落回 Fastboot 模式。

## References / 参考链接

- [UniXNU Documentation](https://unixnu.com/)
- [Device Porting Record (`porting.toml`)](porting.toml)
- [Build 73 Verification Report](reports/build73-daily-driver.md)
