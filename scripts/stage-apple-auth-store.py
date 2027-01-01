#!/usr/bin/env python3
"""Build and stage UniXNU-AppleAuthStore (libunixnu_apple_auth_store.dylib,
unixnu-anisetted, merged xpc/launchd.plist, and trustcache CDHashes) into an
existing NGPUADD2 gpuaddon.bin and owner-trust.bundle."""
import argparse
import json
import plistlib
import re
import shutil
import struct
import subprocess
import sys
import zlib
from pathlib import Path

DEVICE_ROOT = Path(__file__).resolve().parents[1]
AAS_ROOT = DEVICE_ROOT / 'apple-auth-store'


def cdhash_of(path: Path, detached: Path | None = None) -> str:
    opts = ['--detached', str(detached)] if detached is not None else []
    subprocess.run(['codesign', '--verify', '--strict', *opts, str(path)], check=True)
    detail = subprocess.run(
        ['codesign', '--display', '--verbose=4', *opts, str(path)],
        check=True, capture_output=True, text=True,
    ).stderr
    match = re.search(r'^CDHash=([0-9a-f]{40})$', detail, re.M)
    if not match:
        raise SystemExit(f'no CDHash for {path}')
    return match.group(1)


def extract_addon_entry(addon_path: Path, target_name: str) -> bytes | None:
    data = addon_path.read_bytes()
    if data[:8] != b'NGPUADD2' or len(data) < 24:
        raise SystemExit(f'invalid NGPUADD2 addon: {addon_path}')
    count = struct.unpack_from('<I', data, 8)[0]
    at = 24
    for _ in range(count):
        plen, _mode, size, packed = struct.unpack_from('<IIQQ', data, at)
        at += 24
        name = data[at:at + plen - 1].decode('utf-8')
        at += (plen + 7) & ~7
        body = zlib.decompress(data[at:at + packed])
        if len(body) != size:
            raise SystemExit(f'corrupt NGPUADD2 entry {name}')
        at += (packed + 7) & ~7
        if name == target_name:
            return body
    return None


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--unixnu', type=Path, required=True, help='UniXNU core repository root')
    parser.add_argument('--in-addon', type=Path, required=True, help='Input gpuaddon.bin')
    parser.add_argument('--in-trust', type=Path, required=True, help='Input owner-trust.bundle')
    parser.add_argument('--out-addon', type=Path, required=True, help='Output gpuaddon.bin')
    parser.add_argument('--out-trust', type=Path, required=True, help='Output owner-trust.bundle')
    parser.add_argument('--work-dir', type=Path, required=True, help='Scratch staging directory')
    parser.add_argument('--cache-dir', type=Path, default=None, help='Persistent cache directory for MbedTLS/apple-auth static libs')
    parser.add_argument('--target', default='arm64e-apple-ios27.0', help='Clang target triple')
    parser.add_argument('--pagesize', type=int, default=16384, choices=(4096, 16384), help='Codesign page size')
    args = parser.parse_args()

    unixnu = args.unixnu.resolve()
    in_addon = args.in_addon.resolve()
    in_trust = args.in_trust.resolve()
    out_addon = args.out_addon.resolve()
    out_trust = args.out_trust.resolve()
    work = args.work_dir.resolve()
    if work.exists():
        shutil.rmtree(work)
    work.mkdir(parents=True, exist_ok=True)
    out_addon.parent.mkdir(parents=True, exist_ok=True)
    out_trust.parent.mkdir(parents=True, exist_ok=True)

    cache_dir = (args.cache_dir or (work / 'anisetted-cache')).resolve()
    cache_dir.mkdir(parents=True, exist_ok=True)

    compat_out = work / 'compat'
    subprocess.run([
        sys.executable, str(AAS_ROOT / 'scripts/build-compat.py'),
        '--output', str(compat_out),
        '--target', args.target,
        '--pagesize', str(args.pagesize),
    ], check=True)
    dylib = compat_out / 'lib/libunixnu_apple_auth_store.dylib'
    dylib_cdhash = cdhash_of(dylib)

    # Also build & sign hal/LiuqinAudioSession.m into /usr/lib/LiuqinAudioSession.dylib
    # so third-party apps get AVAudioSession buffer clamping (-66681 fix) and iPad
    # non-classic fullscreen sizing on both cache-hit and cache-miss CI builds.
    sdk = subprocess.check_output(['xcrun', '--sdk', 'iphoneos', '--show-sdk-path'], text=True).strip()
    audio_sess_src = DEVICE_ROOT / 'hal/LiuqinAudioSession.m'
    audio_sess_dylib = compat_out / 'lib/LiuqinAudioSession.dylib'
    subprocess.run([
        'xcrun', 'clang',
        '-target', args.target,
        '-isysroot', sdk,
        '-dynamiclib', '-O2', '-g0', '-fobjc-arc',
        '-Wall', '-Wextra', '-Wno-deprecated-declarations', '-Wno-undeclared-selector',
        '-Wl,-not_for_dyld_shared_cache',
        '-install_name', '/usr/lib/LiuqinAudioSession.dylib',
        str(audio_sess_src),
        '-framework', 'Foundation',
        '-o', str(audio_sess_dylib),
    ], check=True)
    audio_sess_dylib.chmod(0o755)
    subprocess.run([
        'codesign', '--force', '--sign', '-',
        '--pagesize', str(args.pagesize),
        '--identifier', 'org.unixnu.liuqin.audio-session',
        str(audio_sess_dylib),
    ], check=True)
    audio_sess_cdhash = cdhash_of(audio_sess_dylib)

    # Build & sign hal/LiuqinSensorsHID.c into /usr/lib/LiuqinSensorsHID.dylib
    # so backboardd gets virtual Apple Pencil (NT36532 240Hz stylus) and SLPI sensor HID bridges.
    sensors_hid_src = DEVICE_ROOT / 'hal/LiuqinSensorsHID.c'
    sensors_hid_dylib = compat_out / 'lib/LiuqinSensorsHID.dylib'
    subprocess.run([
        'xcrun', 'clang',
        '-target', args.target,
        '-isysroot', sdk,
        '-dynamiclib', '-O2', '-g0', '-fblocks',
        '-Wall', '-Wextra', '-Wno-deprecated-declarations', '-Wno-unused-parameter',
        '-Wl,-not_for_dyld_shared_cache',
        '-install_name', '/usr/lib/LiuqinSensorsHID.dylib',
        str(sensors_hid_src),
        '-framework', 'CoreFoundation',
        '-lobjc',
        '-o', str(sensors_hid_dylib),
    ], check=True)
    sensors_hid_dylib.chmod(0o755)
    subprocess.run([
        'codesign', '--force', '--sign', '-',
        '--pagesize', str(args.pagesize),
        '--identifier', 'org.unixnu.liuqin.sensors-hid',
        str(sensors_hid_dylib),
    ], check=True)
    sensors_hid_cdhash = cdhash_of(sensors_hid_dylib)

    libexec_dir = work / 'libexec'
    libexec_dir.mkdir(parents=True, exist_ok=True)
    daemon = libexec_dir / 'unixnu-anisetted'
    subprocess.run([
        sys.executable, str(AAS_ROOT / 'scripts/build-anisetted.py'),
        '--cache-dir', str(cache_dir),
        '--output', str(daemon),
        '--target', args.target,
        '--pagesize', str(args.pagesize),
        '--sign',
    ], check=True)
    daemon_cdhash = cdhash_of(daemon)

    sapd_bin = libexec_dir / 'unixnu-sapd'
    subprocess.run([
        sys.executable, str(AAS_ROOT / 'sapd/scripts/build-sapd.py'),
        '--cache-dir', str(cache_dir / 'unicorn-ios'),
        '--output', str(sapd_bin),
        '--pagesize', str(args.pagesize),
        '--sign',
    ], check=True)
    sapd_cdhash = cdhash_of(sapd_bin)

    fp_engines_dir = libexec_dir / 'unixnu-fp-engines'
    fp_engines_dir.mkdir(parents=True, exist_ok=True)
    subprocess.run([
        sys.executable, str(AAS_ROOT / 'sapd/scripts/fetch-aoskit.py'),
        '--cache-dir', str(cache_dir / 'aoskit'),
        '--output', str(fp_engines_dir),
    ], check=True)
    subprocess.run([
        sys.executable, str(AAS_ROOT / 'sapd/scripts/fetch-fp-engines.py'),
        '--cache-dir', str(cache_dir / 'fp-engines'),
        '--output', str(fp_engines_dir),
    ], check=True)

    cdhashes = [dylib_cdhash, audio_sess_cdhash, sensors_hid_cdhash, daemon_cdhash, sapd_cdhash]
    addon_pairs = [
        'apple-auth-store/lib', str(compat_out / 'lib'),
        'apple-auth-store/libexec', str(libexec_dir),
    ]

    raw_launchd = extract_addon_entry(in_addon, 'xpc/launchd.plist')
    launchd_cdhash = None
    if raw_launchd is not None:
        merged = plistlib.loads(raw_launchd)
        launch_daemons = merged.setdefault('LaunchDaemons', {})
        job_plist = AAS_ROOT / 'anisetted/org.unixnu.anisetted.plist'
        launch_daemons['/System/Library/LaunchDaemons/org.unixnu.anisetted.plist'] = plistlib.loads(job_plist.read_bytes())
        sapd_plist = AAS_ROOT / 'sapd/org.unixnu.sapd.plist'
        launch_daemons['/System/Library/LaunchDaemons/org.unixnu.sapd.plist'] = plistlib.loads(sapd_plist.read_bytes())
        # Match UniXNU-sheng/skip-setup: Metal IconRendering + CPU CoreImage avoids transparent 56 px Settings icons.
        icon_key = '/System/Library/LaunchDaemons/com.apple.iconservices.iconservicesagent.plist'
        icon_job = merged.get('LaunchDaemons', {}).get(icon_key)
        if isinstance(icon_job, dict):
            icon_env = icon_job.setdefault('EnvironmentVariables', {})
            icon_env['FORCE_SOFTWARE_RENDERER'] = '0'
            icon_env['CI_ENABLE_METAL_GPU'] = '0'
            icon_env['CI_ENABLE_MPS'] = '0'
        # Allow spaceattributiond to load without ADT /filesystems/e-apfs so iPad Storage category sizing runs.
        sa_key = '/System/Library/LaunchDaemons/com.apple.spaceattributiond.plist'
        sa_job = merged.get('LaunchDaemons', {}).get(sa_key)
        if isinstance(sa_job, dict) and '_LimitLoadToDeviceTree' in sa_job:
            sa_job.pop('_LimitLoadToDeviceTree', None)
        # Prevent iOS/iPadOS 27 os_state AB-BA deadlock in locationd and cap respawn rate.
        loc_key = '/System/Library/LaunchDaemons/com.apple.locationd.plist'
        loc_job = merged.get('LaunchDaemons', {}).get(loc_key)
        if isinstance(loc_job, dict):
            loc_env = loc_job.setdefault('EnvironmentVariables', {})
            loc_env['OS_ACTIVITY_MODE'] = 'off'
            if not isinstance(loc_job.get('ThrottleInterval'), int) or loc_job['ThrottleInterval'] < 10:
                loc_job['ThrottleInterval'] = 10
        # Prevent mid-purchase Jetsam highwater kills on appstored when present in launchd.plist.
        appstored_key = '/System/Library/LaunchDaemons/com.apple.appstored.plist'
        appstored_job = merged.get('LaunchDaemons', {}).get(appstored_key)
        if isinstance(appstored_job, dict):
            jetsam = appstored_job.get('JetsamProperties')
            if isinstance(jetsam, dict):
                for jkey in ('ActiveHardMemoryLimit', 'ActiveSoftMemoryLimit', 'MemoryLimit'):
                    cur_lim = jetsam.get(jkey)
                    if isinstance(cur_lim, int) and 0 < cur_lim < 256:
                        jetsam[jkey] = 256
                if 'ActiveHardMemoryLimit' not in jetsam and 'MemoryLimit' not in jetsam:
                    jetsam['ActiveHardMemoryLimit'] = 256
        xpc_dir = work / 'xpc'
        xpc_dir.mkdir(parents=True, exist_ok=True)
        dst_plist = xpc_dir / 'launchd.plist'
        dst_sig = xpc_dir / 'launchd.plist.sig'
        dst_plist.write_bytes(plistlib.dumps(merged, fmt=plistlib.FMT_XML, sort_keys=False))
        subprocess.run(['plutil', '-convert', 'binary1', str(dst_plist)], check=True)
        subprocess.run([
            'codesign', '--force', '--sign', '-',
            '--pagesize', str(args.pagesize),
            '--digest-algorithm', 'sha256',
            '--identifier', 'org.unixnu.wifi.launchd-cache',
            '--detached', str(dst_sig),
            str(dst_plist),
        ], check=True)
        launchd_cdhash = cdhash_of(dst_plist, dst_sig)
        cdhashes.append(launchd_cdhash)
        addon_pairs.extend(['xpc', str(xpc_dir)])
    else:
        raise SystemExit(f'xpc/launchd.plist not found in input gpuaddon.bin ({in_addon}); refusing to ship without unixnu-anisetted LaunchDaemon')

    subprocess.run([
        sys.executable, str(unixnu / 'scripts/addon-add-dir.py'),
        str(in_addon), str(out_addon),
        *addon_pairs,
    ], check=True)

    subprocess.run([
        sys.executable, str(unixnu / 'scripts/trust-append-module.py'),
        str(in_trust), str(out_trust),
        *cdhashes,
    ], check=True)

    report = {
        'target': args.target,
        'pagesize': args.pagesize,
        'cdhashes': {
            'libunixnu_apple_auth_store.dylib': dylib_cdhash,
            'LiuqinAudioSession.dylib': audio_sess_cdhash,
            'LiuqinSensorsHID.dylib': sensors_hid_cdhash,
            'unixnu-anisetted': daemon_cdhash,
            'unixnu-sapd': sapd_cdhash,
            **({'xpc/launchd.plist': launchd_cdhash} if launchd_cdhash else {}),
        },
        'out_addon': str(out_addon),
        'out_trust': str(out_trust),
    }
    (work / 'report.json').write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')
    print(f'Staged AppleAuthStore ({len(cdhashes)} CDHashes): {out_addon}')


if __name__ == '__main__':
    main()
