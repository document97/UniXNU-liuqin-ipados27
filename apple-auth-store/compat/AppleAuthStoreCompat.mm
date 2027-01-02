// SPDX-License-Identifier: MIT
// Unified iOS 27 Apple ID / iCloud / APNs / Activation / Keychain / App Store /
// FairPlay / Installd / Passd / NEHelper compatibility interpose library.
// Stock Apple AMFI + Sandbox + APFS safe (DYLD_INTERPOSE, zero jailbreak/HFSX).
#import <Foundation/Foundation.h>
#import <Security/Security.h>
#include <arpa/inet.h>
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <mach-o/dyld.h>
#include <mach-o/loader.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <notify.h>
#include <objc/message.h>
#include <objc/runtime.h>
#include <os/log.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>
#include <xpc/xpc.h>

#include "../anisetted/anisetted_http.h"
#include "compat_policy.h"
#include "fp_dead_xpc.h"

#ifndef DYLD_INTERPOSE
#define DYLD_INTERPOSE(_replacement, _replacee) \
	__attribute__((used)) static struct { const void *replacement; const void *replacee; } \
	_interpose_##_replacee __attribute__((section("__DATA,__interpose"))) = { \
		(const void *)(unsigned long)&_replacement, \
		(const void *)(unsigned long)&_replacee \
	};
#endif

#define UNIXNU_AUTH_DISABLE_SENTINEL "/private/var/db/unixnu-auth/disable_auth_compat"
#define UNIXNU_AUTH_DEFAULT_ANI_URL  "http://127.0.0.1:6969/"
#define UNIXNU_SAPD_ABSINTHE_URL     "http://127.0.0.1:8099/absinthe-sign"
#define UNIXNU_FP_APPS_ROOT_PRIV     "/private/var/containers/Bundle/Application"
#define UNIXNU_FP_APPS_ROOT_VAR      "/var/containers/Bundle/Application"
#define UNIXNU_FP_ARMED_MARKER_PATH  "/private/var/containers/Bundle/Application/.fpdec_armed"
#define UNIXNU_NE_FLAG_PRIMARY       "/private/var/db/unixnu-auth/ne_vpn_compat"
#define UNIXNU_NE_FLAG_FALLBACK      "/private/var/preferences/com.apple.networkextension.unixnu_compat"

extern "C" {
int bootstrap_look_up(uint32_t bp, const char *service_name, uint32_t *sp);
int bootstrap_look_up2(uint32_t bp, const char *service_name, uint32_t *sp, pid_t target_pid, uint64_t flags);
xpc_connection_t unixnu_orig_xpc_connection_create_mach_service(
    const char *name, dispatch_queue_t targetq, uint64_t flags)
    XPC_RETURNS_RETAINED __asm__("_xpc_connection_create_mach_service");
CFTypeRef MGCopyAnswer(CFStringRef key);
CFTypeRef MGCopyAnswerWithError(CFStringRef key, int *outError);
CFDictionaryRef MGCopyMultipleAnswers(CFArrayRef keys, CFDictionaryRef options);
Boolean MGGetBoolAnswer(CFStringRef key);
SInt32 MGGetSInt32Answer(CFStringRef key, SInt32 defaultVal);
SInt64 MGGetSInt64Answer(CFStringRef key, SInt64 defaultVal);
CFStringRef MGGetStringAnswer(CFStringRef key);
}

#define SAPD_SIGN_URL "http://127.0.0.1:8099/sign"
#define DEFAULT_STOREFRONT "143441-1,30"
#define RW_STOREFRONT_PERSIST_PATH "/private/var/db/unixnu-auth/storefront.txt"
#define RW_NAC_SERIAL_PERSIST_PATH "/private/var/db/unixnu-auth/nac_serial.txt"
#define RW_FALLBACK_SERIAL_NUMBER "C02ZM0A0MD6N"
#define RW_FALLBACK_UNIQUE_DEVICE_ID "00008142-001A2B3C4D5E6F70"

static NSString *rw_get_aligned_serial_number(void);
static NSString *rw_get_aligned_udid(void);
static void rw_note_aligned_serial_number(NSString *srl);

static const char *const kAbsintheRequestsJSON =
    "[{\"criteria\":{\"path\":\"/buyProduct\",\"buyParams\":{\"addFunds\":\"true\"},\"host\":\"buy.itunes.apple.com\"},\"body\":true},"
    "{\"headers\":[\"X-Apple-I-Client-Time\"],\"criteria\":{\"regex\":\"^https://.*-?buy[.]itunes[.]apple[.]com.*/offers/device($|[?].*)\"},\"body\":true},"
    "{\"criteria\":{\"regex\":\"^(http|https)://.*-?buy[.]itunes[.]apple[.]com/commerce/adoption/eligibility.*\"},\"body\":true},"
    "{\"criteria\":{\"regex\":\"^(http|https)://.*-?buy[.]itunes[.]apple[.]com/WebObjects/MZFinance[.]woa/wa((/com[.]apple[.]jingle[.]app[.]finance[.]DirectAction)?)/adopt.*\"},\"body\":false,\"params\":[\"udid\",\"serial-no\"]},"
    "{\"criteria\":{\"regex\":\"^(http|https)://play[.]itunes[.]apple[.]com/WebObjects/MZPlay[.]woa/wa/eligibility/deviceAccountCheck.*\"},\"body\":true},"
    "{\"criteria\":{\"regex\":\"^(http|https)://musicstatus[.]itunes[.]apple[.]com/v1/eligibility/deviceAccountCheck.*\"},\"body\":true},"
    "{\"criteria\":{\"regex\":\"^(http|https)://mzstorekit(-sb)?[.]itunes[.]apple[.]com/inApps/v1/refund.*\"},\"body\":false,\"params\":[\"guid\"]},"
    "{\"criteria\":{\"path\":\"/v1/owl/signToken\",\"host\":\"news-client.apple.com\",\"params\":[\"udid\",\"serial-no\"]},\"body\":true},"
    "{\"criteria\":{\"path\":\"/account/reengagement/token/evaluate\"},\"body\":true},"
    "{\"criteria\":{\"path\":\"/adAttribution/reengagement/token/evaluate\"},\"body\":true},"
    "{\"criteria\":{\"regex\":\"^(http|https)://amp-api[.]apps-marketplace[.]apple[.]com/report/2/xp_app_install\"},\"body\":true}]";

static char g_proc[64] = "unknown";
static NSString *g_storefront = nil;
static bool g_is_appstore = false;
static bool g_is_appstored = false;
static bool g_is_payment_angel = false;
static bool g_is_store_proc = false;
static bool g_is_accountsd = false;
static bool g_is_appleaccountd = false;
static bool g_is_preferences = false;
static bool g_is_spaceattributiond = false;
static bool g_is_passd = false;
static bool g_is_itunescloudd = false;
static bool g_is_fp_guard_only = false;
static bool g_is_akd = false;
static bool g_is_mad = false;
static bool g_is_installd = false;
static bool g_is_cdpd = false;
static bool g_is_cloudd = false;
static bool g_is_icloud_kc_only = false;
static bool g_is_apsd = false;
static bool g_is_nehelper = false;
static bool g_is_springboard = false;
static bool g_is_backupd = false;
static bool g_fp_ipc_active = false;
static bool g_disabled = false;
static bool g_needs_kc_compat = false;
static bool g_fp_force_probe = false;
static volatile int g_itunescloudd_all_done = 0;
static volatile int g_fp_guard_only_all_done = 0;
static volatile int g_appstore_all_done = 0;
static volatile int g_mescal_ams_done = 0;
static volatile int g_store_ams_done = 0;
static volatile int g_store_rp_done = 0;
static volatile int g_store_req_done = 0;
static volatile int g_ams_ani_done = 0;
static volatile int g_ams_kb_done = 0;
static volatile int g_ani_url_sandbox_denied = 0;

/* BEGIN RW_V54_AUTH_LOGIC */
typedef enum {
	RW_APS_ACTION_PASSTHROUGH = 0,
	RW_APS_ACTION_FAST_NIL = 1,
} rw_aps_action_t;

typedef enum {
	RW_AA_PROV_PASSTHROUGH = 0,
	RW_AA_PROV_NIL_NO_DSID = 1,
	RW_AA_PROV_RELAY_DICT = 2,
} rw_aa_prov_action_t;

typedef enum {
	RW_AMS_ANI_PASSTHROUGH = 0,
	RW_AMS_ANI_TYPE1_MD = 1,
	RW_AMS_ANI_TYPE2_AMD = 2,
} rw_ams_ani_mode_t;

typedef enum {
	RW_AMS_MD_PASSTHROUGH = 0,
	RW_AMS_MD_RETURN_HEADERS = 1,
	RW_AMS_MD_RETURN_EMPTY = 2,
} rw_ams_md_http_action_t;

static inline rw_aps_action_t
rw_akd_aps_token_decide(bool in_probe, bool has_ivars, bool has_queue, bool has_conn, bool has_token)
{
	if (in_probe || !has_ivars || !has_queue) {
		return RW_APS_ACTION_PASSTHROUGH;
	}
	if (has_conn && has_token) {
		return RW_APS_ACTION_PASSTHROUGH;
	}
	return RW_APS_ACTION_FAST_NIL;
}

static inline rw_aa_prov_action_t
rw_aa_dev_prov_decide(bool anisette_enabled, bool has_dsid_ivar, bool dsid_nonnil,
    size_t mid_len, size_t otp_len)
{
	if (!anisette_enabled) {
		return RW_AA_PROV_PASSTHROUGH;
	}
	if (has_dsid_ivar && !dsid_nonnil) {
		return RW_AA_PROV_NIL_NO_DSID;
	}
	if (mid_len > 0 && otp_len > 0) {
		return RW_AA_PROV_RELAY_DICT;
	}
	return RW_AA_PROV_PASSTHROUGH;
}

static inline bool
rw_aa_should_skip_absinthe(bool anisette_enabled, bool has_completion)
{
	return anisette_enabled && has_completion;
}

static inline bool
rw_proc_wants_aa_hooks(const char *proc)
{
	if (proc == NULL) {
		return false;
	}
	return strcmp(proc, "Preferences") == 0 ||
	    strcmp(proc, "appleaccountd") == 0 ||
	    strcmp(proc, "accountsd") == 0 ||
	    strcmp(proc, "ind") == 0 ||
	    strcmp(proc, "familycircled") == 0;
}

static inline bool
rw_proc_is_preferences_only(const char *proc)
{
	return proc != NULL && strcmp(proc, "Preferences") == 0;
}

static inline bool
rw_proc_is_passd_only(const char *proc)
{
	return proc != NULL && strcmp(proc, "passd") == 0;
}

static inline __attribute__((unused)) bool
rw_proc_is_itunescloudd_only(const char *proc)
{
	return proc != NULL && strcmp(proc, "itunescloudd") == 0;
}

static inline rw_ams_ani_mode_t
rw_ams_anisette_decide(bool anisette_enabled, long type)
{
	if (!anisette_enabled) {
		return RW_AMS_ANI_PASSTHROUGH;
	}
	if (type == 2L) {
		return RW_AMS_ANI_TYPE2_AMD;
	}
	if (type == 1L) {
		return RW_AMS_ANI_TYPE1_MD;
	}
	return RW_AMS_ANI_PASSTHROUGH;
}

static inline bool
rw_fp_should_accept_verify(bool is_stub)
{
	return is_stub;
}

static inline rw_ams_md_http_action_t
rw_ams_md_http_decide(long http_status, bool has_mid, bool has_otp)
{
	if (http_status == 200L && has_mid && has_otp) {
		return RW_AMS_MD_RETURN_HEADERS;
	}
	if (http_status == 404L) {
		return RW_AMS_MD_RETURN_EMPTY;
	}
	return RW_AMS_MD_PASSTHROUGH;
}

static inline bool
rw_ams_rp_rate_allow(int64_t last_ts, int64_t now_ts, int64_t window_sec)
{
	if (window_sec <= 0) {
		return true;
	}
	if (last_ts == 0) {
		return true;
	}
	if (now_ts < last_ts) {
		return true;
	}
	return (now_ts - last_ts) >= window_sec;
}

static inline bool
rw_ams_prov_task_should_relay(bool loopback_enabled, long type, uint64_t dsid, size_t data_len)
{
	if (!loopback_enabled || data_len == 0u) {
		return false;
	}
	if (type == 2L) {
		return true;
	}
	if (type == 1L && dsid > 0ULL && dsid != UINT64_MAX && dsid != (UINT64_MAX - 1ULL)) {
		return true;
	}
	return false;
}

typedef enum {
	RW_LOCAL_ACCT_PASSTHROUGH = 0,
	RW_LOCAL_ACCT_PROMISE_LOCAL = 1,
} rw_local_acct_action_t;

static inline rw_local_acct_action_t
rw_store_acct_for_media_decide(bool has_local_acct, bool has_promise_cls)
{
	return (has_local_acct && has_promise_cls)
	    ? RW_LOCAL_ACCT_PROMISE_LOCAL
	    : RW_LOCAL_ACCT_PASSTHROUGH;
}

static inline bool
rw_kbsync_sanitize_hw_guid(const char *raw, char *out, size_t cap)
{
	if (out != NULL && cap > 0u) {
		out[0] = '\0';
	}
	if (raw == NULL || out == NULL || cap < 41u) {
		return false;
	}
	size_t n = 0u;
	for (size_t i = 0u; raw[i] != '\0'; i++) {
		if (i >= 64u) {
			out[0] = '\0';
			return false;
		}
		unsigned char c = (unsigned char)raw[i];
		if (c == '-' || c == ':') {
			continue;
		}
		if (c >= '0' && c <= '9') {
			if (n >= 40u) {
				out[0] = '\0';
				return false;
			}
			out[n++] = (char)c;
		} else if (c >= 'a' && c <= 'f') {
			if (n >= 40u) {
				out[0] = '\0';
				return false;
			}
			out[n++] = (char)c;
		} else if (c >= 'A' && c <= 'F') {
			if (n >= 40u) {
				out[0] = '\0';
				return false;
			}
			out[n++] = (char)(c + ('a' - 'A'));
		} else {
			out[0] = '\0';
			return false;
		}
	}
	if (n != 12u && n != 40u) {
		out[0] = '\0';
		return false;
	}
	out[n] = '\0';
	return true;
}

/*
 * passd CoreData financed XPC store redirect decision:
 * Strictly matches g_is_passd && store_type == "NSXPCStore" &&
 * xpc_service_name has prefix "com.apple.financed." (e.g. "com.apple.financed.service.coredatastore").
 * Never touches passd's own SQLite stores or any non-passd process.
 */
static inline bool
rw_passd_should_redirect_xpc_store(bool is_passd, const char *store_type, const char *xpc_service_name)
{
	static const char k_xpc_type[] = "NSXPCStore";
	static const char k_fin_prefix[] = "com.apple.financed.";
	if (!is_passd || store_type == NULL || xpc_service_name == NULL) {
		return false;
	}
	if (strcmp(store_type, k_xpc_type) != 0) {
		return false;
	}
	return strncmp(xpc_service_name, k_fin_prefix, sizeof(k_fin_prefix) - 1u) == 0;
}

/*
 * v58-wave4: Reverse Push (APSR) disable + synchronous NSBundle post-load rehook helpers.
 * - 23G90 -[AMSURLProtocolHandler shouldEnableReversePushForTask:] (0x1933ac410) checks
 *   +[AMSDefaults reversePushEnabled] == 2 (AMSDefaultsReversePushDisabled) and immediately
 *   returns [AMSPromise promiseWithResult:[AMSBoolean booleanWithBool:NO]], avoiding the
 *   35.34s Connection APSR timeout against unprovisioned apsd on buyProduct.
 * - On iOS 26.6.2 dyld4, _dyld_register_func_for_add_image fires for lazily dlopen'd
 *   AppleMediaServices BEFORE libobjc map_images registers its ObjC classes. Bumping an
 *   atomic image epoch in rw_image_added and re-running rw_install_all_objc_hooks()
 *   synchronously after NSBundle -load / -loadAndReturnError: / -principalClass guarantees
 *   accountsd hooks install before a single line of AMSAccountAuthenticationPlugin executes.
 */
#define RW_AMS_REVERSE_PUSH_DISABLED 2L

static inline bool
rw_ams_should_disable_reverse_push(bool is_store_proc)
{
	return is_store_proc;
}

static inline long
rw_ams_reverse_push_override(bool is_store_proc)
{
	return is_store_proc ? RW_AMS_REVERSE_PUSH_DISABLED : 0L;
}

static inline bool
rw_bundle_load_needs_rehook(bool load_ok, uint32_t epoch_before, uint32_t epoch_after)
{
	return load_ok && (epoch_before != epoch_after);
}

static inline bool
rw_image_base_wants_rehook(bool is_passd, bool is_preferences, const char *base)
{
	if (base == NULL || base[0] == '\0') {
		return false;
	}
	if (is_passd) {
		return strcmp(base, "CoreData") == 0 ||
		    strcmp(base, "FinanceKit") == 0 ||
		    strcmp(base, "FinanceDaemon") == 0;
	}
	if (is_preferences) {
		return strcmp(base, "AppleAccount") == 0 ||
		    strcmp(base, "AuthKit") == 0;
	}
	return strcmp(base, "NetworkServiceProxy") == 0 ||
	    strcmp(base, "AppleMediaServices") == 0 ||
	    strcmp(base, "AMSAccountAuthenticationPlugin") == 0 ||
	    strcmp(base, "AMSAccountNotificationPlugin") == 0 ||
	    strcmp(base, "AppStoreDaemon") == 0 ||
	    strcmp(base, "AccountsDaemon") == 0 ||
	    strcmp(base, "AuthKit") == 0 ||
	    strcmp(base, "AuthKitDaemon") == 0 ||
	    strcmp(base, "AppleIDAuthSupport") == 0 ||
	    strcmp(base, "AppleAccount") == 0 ||
	    strcmp(base, "StoreServices") == 0 ||
	    strcmp(base, "iTunesStore") == 0;
}

/*
 * v58-wave6a: appstored DownloadDispatch plaintext IPA fallback helpers (Path B).
 * 23G90 iOS buyProduct returns FairPlay-wrapped dpInfo v1 ("hi32", 112B/512B encrypted
 * blocks) which cannot be decrypted without hardware FairPlay silicon. Querying
 * downloaddispatch.itunes.apple.com (Configurator/2.18 UA + paired kbsync/guid6/serial)
 * yields the exact same IPA without dpInfo so appstored skips DecryptDataConsumer and
 * StreamingUnzipService extracts cleanly via non-streamable ZIP passthrough.
 */
static inline int
rw_dd_ascii_tolower(int c)
{
	return (c >= 'A' && c <= 'Z') ? (c + ('a' - 'A')) : c;
}

static inline bool
rw_dd_has_suffix_ci(const char *s, size_t slen, const char *suffix)
{
	size_t suflen;
	if (s == NULL || suffix == NULL) {
		return false;
	}
	suflen = strlen(suffix);
	if (slen < suflen) {
		return false;
	}
	for (size_t i = 0u; i < suflen; i++) {
		if (rw_dd_ascii_tolower((unsigned char)s[slen - suflen + i]) !=
		    rw_dd_ascii_tolower((unsigned char)suffix[i])) {
			return false;
		}
	}
	return true;
}

static inline bool
rw_dd_str_eq_ci(const char *a, const char *b)
{
	if (a == NULL || b == NULL) {
		return false;
	}
	while (*a != '\0' && *b != '\0') {
		if (rw_dd_ascii_tolower((unsigned char)*a) !=
		    rw_dd_ascii_tolower((unsigned char)*b)) {
			return false;
		}
		a++;
		b++;
	}
	return *a == '\0' && *b == '\0';
}

static inline int
rw_dd_hex_nibble(unsigned char c)
{
	if (c >= '0' && c <= '9') return (int)(c - '0');
	if (c >= 'a' && c <= 'f') return (int)(c - 'a' + 10);
	if (c >= 'A' && c <= 'F') return (int)(c - 'A' + 10);
	return -1;
}

static inline bool
rw_dd_parse_guid6_hex(const char *raw, uint8_t hw6_out[6], char upper12_out[13])
{
	static const char k_hex[] = "0123456789ABCDEF";
	uint8_t nibbles[12];
	size_t n = 0u;

	if (upper12_out != NULL) {
		upper12_out[0] = '\0';
	}
	if (raw == NULL) {
		return false;
	}
	for (size_t i = 0u; raw[i] != '\0'; i++) {
		unsigned char c = (unsigned char)raw[i];
		if (i >= 32u) {
			return false;
		}
		if (c == ':' || c == '-') {
			continue;
		}
		int v = rw_dd_hex_nibble(c);
		if (v < 0 || n >= 12u) {
			return false;
		}
		nibbles[n++] = (uint8_t)v;
	}
	if (n != 12u) {
		return false;
	}
	for (size_t i = 0u; i < 6u; i++) {
		uint8_t b = (uint8_t)((nibbles[i * 2u] << 4) | nibbles[i * 2u + 1u]);
		if (hw6_out != NULL) {
			hw6_out[i] = b;
		}
		if (upper12_out != NULL) {
			upper12_out[i * 2u] = k_hex[b >> 4];
			upper12_out[i * 2u + 1u] = k_hex[b & 0x0fu];
		}
	}
	if (upper12_out != NULL) {
		upper12_out[12] = '\0';
	}
	return true;
}

static inline void
rw_dd_build_serial_bytes(const uint8_t hw6[6], uint8_t out9[9])
{
	static const uint8_t k_prefix[5] = { 0x54u, 0xc8u, 0xb0u, 0xa9u, 0x88u };
	if (hw6 == NULL || out9 == NULL) {
		return;
	}
	memcpy(out9, k_prefix, 5u);
	memcpy(out9 + 5u, hw6 + 2u, 4u);
}

static inline bool
rw_kbsync_select_hw_mode(const char *raw_guid, bool force_store_guid, char *out, size_t cap)
{
	if (out != NULL && cap > 0u) {
		out[0] = '\0';
	}
	if (force_store_guid) {
		return false;
	}
	return rw_kbsync_sanitize_hw_guid(raw_guid, out, cap);
}

static inline bool
rw_dd_should_rewrite_package(bool is_appstored, bool loopback_enabled,
    size_t dp_info_len, uint64_t item_id)
{
	return is_appstored && loopback_enabled && dp_info_len > 0u && item_id > 0ULL;
}

static inline bool
rw_dd_header_value_safe(const char *val, size_t max_len)
{
	size_t len = 0u;
	if (val == NULL || val[0] == '\0' || max_len == 0u) {
		return false;
	}
	for (; val[len] != '\0'; len++) {
		unsigned char c = (unsigned char)val[len];
		if (len >= max_len || c < 0x20u || c == 0x7fu) {
			return false;
		}
	}
	return len > 0u;
}

static inline bool
rw_dd_cookie_host_allowed(const char *host)
{
	size_t len;
	if (!rw_dd_header_value_safe(host, 255u)) {
		return false;
	}
	len = strlen(host);
	for (size_t i = 0u; i < len; i++) {
		unsigned char c = (unsigned char)host[i];
		if (c == ' ' || c == '@' || c == ':' || c == '/' || c == '?' || c == '#') {
			return false;
		}
	}
	if (rw_dd_str_eq_ci(host, "itunes.apple.com") ||
	    rw_dd_str_eq_ci(host, "apps.apple.com")) {
		return true;
	}
	return (len > 17u && rw_dd_has_suffix_ci(host, len, ".itunes.apple.com")) ||
	    (len > 15u && rw_dd_has_suffix_ci(host, len, ".apps.apple.com"));
}

static inline bool
rw_dd_is_buy_host(const char *host)
{
	size_t len;
	if (!rw_dd_cookie_host_allowed(host)) {
		return false;
	}
	len = strlen(host);
	if (rw_dd_str_eq_ci(host, "buy.itunes.apple.com")) {
		return true;
	}
	/* Allow pod-prefixed pXX-buy.itunes.apple.com (alnum prefix only) */
	if (len <= 21u || len > 64u || !rw_dd_has_suffix_ci(host, len, "-buy.itunes.apple.com")) {
		return false;
	}
	size_t pfx_len = len - 21u;
	for (size_t i = 0u; i < pfx_len; i++) {
		unsigned char c = (unsigned char)host[i];
		bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
		    (c >= '0' && c <= '9');
		if (!ok) {
			return false;
		}
	}
	return true;
}

static inline bool
rw_dd_validate_asset(const char *url, size_t dp_info_len, uint64_t file_size)
{
	size_t len;
	const char *host_start;
	const char *host_end;
	size_t host_len;

	(void)file_size;
	if (dp_info_len != 0u || url == NULL) {
		return false;
	}
	if (strncmp(url, "https://", 8u) != 0) {
		return false;
	}
	len = strlen(url);
	if (len <= 10u || len > 16384u) {
		return false;
	}
	for (size_t i = 0u; i < len; i++) {
		unsigned char c = (unsigned char)url[i];
		if (c < 0x20u || c == 0x7fu || c == '\\' || c == '#') {
			return false;
		}
	}
	host_start = url + 8u;
	host_end = host_start;
	while (*host_end != '\0' && *host_end != '/' && *host_end != '?') {
		unsigned char c = (unsigned char)*host_end;
		if (c == '@' || c == ':' || c == ' ' || c == '%') {
			return false;
		}
		host_end++;
	}
	host_len = (size_t)(host_end - host_start);
	if (host_len == 0u || host_len > 255u) {
		return false;
	}
	return (host_len > 10u && rw_dd_has_suffix_ci(host_start, host_len, ".apple.com")) ||
	    (host_len > 14u && rw_dd_has_suffix_ci(host_start, host_len, ".cdn-apple.com")) ||
	    (host_len > 12u && rw_dd_has_suffix_ci(host_start, host_len, ".mzstatic.com"));
}

/*
 * v58-wave13: Realistic disk_usage estimator (1.5x compressed IPA or Apple uncompressedSize,
 * preserving monotonicity against existing_disk_usage & overflow safety). Avoids 3x phantom
 * inflation (823.6 MB for a 274.5 MB IPA) triggering false "insufficient storage" on 5.5 GiB /var.
 */
static inline uint64_t
rw_dd_compute_disk_usage_ex(uint64_t existing_disk_usage, uint64_t file_size, uint64_t uncompressed_size)
{
	uint64_t half = file_size / 2ULL;
	uint64_t est = (file_size <= (UINT64_MAX - half)) ? (file_size + half) : UINT64_MAX;
	uint64_t need = (uncompressed_size > est) ? uncompressed_size : est;
	return existing_disk_usage > need ? existing_disk_usage : need;
}

static inline uint64_t
rw_dd_compute_disk_usage(uint64_t existing_disk_usage, uint64_t file_size)
{
	return rw_dd_compute_disk_usage_ex(existing_disk_usage, file_size, 0ULL);
}

#define RW_STORE_LOG_MAX_BYTES 65536u
#define RW_STORE_LOG_TAIL_KEEP_BYTES 32768u

typedef enum {
	RW_STORE_LOG_SKIP = 0,
	RW_STORE_LOG_APPEND = 1,
	RW_STORE_LOG_ROTATE_KEEP_TAIL = 2,
} rw_store_log_action_t;

static inline bool
rw_store_log_should_tee(bool is_appstored, size_t cur_size, size_t line_len, size_t max_bytes)
{
	return is_appstored && line_len > 0u && max_bytes > 0u &&
	    cur_size <= max_bytes && line_len <= (max_bytes - cur_size);
}

static inline __attribute__((unused)) rw_store_log_action_t
rw_store_log_plan_write(bool is_appstored, size_t cur_size, size_t line_len, size_t max_bytes)
{
	if (!is_appstored || line_len == 0u || max_bytes == 0u || line_len > max_bytes) {
		return RW_STORE_LOG_SKIP;
	}
	if (cur_size <= max_bytes && line_len <= (max_bytes - cur_size)) {
		return RW_STORE_LOG_APPEND;
	}
	return RW_STORE_LOG_ROTATE_KEEP_TAIL;
}

static inline __attribute__((unused)) size_t
rw_store_log_tail_offset(const uint8_t *buf, size_t len, size_t keep_max)
{
	if (buf == NULL || len == 0u || keep_max == 0u) {
		return len;
	}
	if (len <= keep_max) {
		return 0u;
	}
	size_t start = len - keep_max;
	for (size_t i = start; i < len; i++) {
		if (buf[i] == '\n') {
			return i + 1u;
		}
	}
	return start;
}

static inline bool
rw_store_log_should_reset_on_init(bool is_appstored, int64_t file_mtime, int64_t boot_sec,
    size_t file_size, size_t max_bytes)
{
	if (!is_appstored) {
		return false;
	}
	if (max_bytes == 0u || file_size >= max_bytes) {
		return true;
	}
	if (boot_sec <= 0 || file_mtime <= 0) {
		return true;
	}
	return file_mtime < boot_sec;
}

/*
 * v58-wave9: Pod host derivation, cookie domain matching, strict redirect allowlist,
 * and zero-PII diagnostic key/message sanitizers for appstored Path B plaintext IPA fallback.
 */
static inline bool
rw_dd_build_pod_buy_host(const char *pod_raw, char *out, size_t cap)
{
	if (out != NULL && cap > 0u) {
		out[0] = '\0';
	}
	if (pod_raw == NULL || out == NULL || cap < 26u) {
		return false;
	}
	while (*pod_raw == ' ' || *pod_raw == '\t') {
		pod_raw++;
	}
	if (*pod_raw == 'p' || *pod_raw == 'P') {
		pod_raw++;
	}
	char digits[6];
	size_t nd = 0u;
	while (*pod_raw >= '0' && *pod_raw <= '9') {
		if (nd >= 4u) {
			return false;
		}
		digits[nd++] = *pod_raw++;
	}
	while (*pod_raw == ' ' || *pod_raw == '\t') {
		pod_raw++;
	}
	if (nd == 0u || digits[0] == '0' || *pod_raw != '\0') {
		return false;
	}
	digits[nd] = '\0';
	static const char k_sfx[] = "-buy.itunes.apple.com";
	size_t need = 1u + nd + sizeof(k_sfx);
	if (need > cap) {
		return false;
	}
	out[0] = 'p';
	memcpy(out + 1u, digits, nd);
	memcpy(out + 1u + nd, k_sfx, sizeof(k_sfx));
	return rw_dd_is_buy_host(out);
}

static inline void
rw_dd_extract_pod_tag(const char *buy_host, char *out, size_t cap)
{
	if (out == NULL || cap == 0u) {
		return;
	}
	out[0] = '\0';
	if (buy_host == NULL || !rw_dd_is_buy_host(buy_host)) {
		if (cap >= 5u) {
			memcpy(out, "none", 5u);
		}
		return;
	}
	if (rw_dd_str_eq_ci(buy_host, "buy.itunes.apple.com")) {
		if (cap >= 4u) {
			memcpy(out, "buy", 4u);
		}
		return;
	}
	size_t len = strlen(buy_host);
	size_t pfx_len = (len > 21u) ? (len - 21u) : 0u;
	if (pfx_len == 0u || pfx_len >= cap || pfx_len > 12u) {
		if (cap >= 5u) {
			memcpy(out, "none", 5u);
		}
		return;
	}
	for (size_t i = 0u; i < pfx_len; i++) {
		out[i] = (char)rw_dd_ascii_tolower((unsigned char)buy_host[i]);
	}
	out[pfx_len] = '\0';
}

static inline bool
rw_dd_cookie_domain_matches_host(const char *cookie_domain, const char *target_host)
{
	if (cookie_domain == NULL || target_host == NULL) {
		return false;
	}
	if (*cookie_domain == '.') {
		cookie_domain++;
	}
	if (!rw_dd_header_value_safe(cookie_domain, 255u) ||
	    !rw_dd_cookie_host_allowed(target_host)) {
		return false;
	}
	size_t dlen = strlen(cookie_domain);
	size_t hlen = strlen(target_host);
	/* Restrict cookie domains to apple.com / *.apple.com */
	bool is_apple = rw_dd_str_eq_ci(cookie_domain, "apple.com") ||
	    (dlen > 10u && rw_dd_has_suffix_ci(cookie_domain, dlen, ".apple.com"));
	if (!is_apple || hlen < dlen) {
		return false;
	}
	if (hlen == dlen) {
		return rw_dd_str_eq_ci(target_host, cookie_domain);
	}
	return target_host[hlen - dlen - 1u] == '.' &&
	    rw_dd_has_suffix_ci(target_host, hlen, cookie_domain);
}

static inline bool
rw_dd_redirect_url_allowed(const char *url, char *host_out, size_t host_cap)
{
	if (host_out != NULL && host_cap > 0u) {
		host_out[0] = '\0';
	}
	if (url == NULL || strncmp(url, "https://", 8u) != 0) {
		return false;
	}
	size_t len = strlen(url);
	if (len <= 12u || len > 2048u) {
		return false;
	}
	for (size_t i = 0u; i < len; i++) {
		unsigned char c = (unsigned char)url[i];
		if (c <= 0x20u || c == 0x7fu || c == '\\' || c == '#') {
			return false;
		}
	}
	const char *h0 = url + 8u;
	const char *h1 = h0;
	while (*h1 != '\0' && *h1 != '/' && *h1 != '?') {
		unsigned char c = (unsigned char)*h1;
		if (c == '@' || c == ':' || c == '%') {
			return false;
		}
		h1++;
	}
	size_t hlen = (size_t)(h1 - h0);
	if (hlen == 0u || hlen >= 256u || *h1 != '/') {
		return false;
	}
	char host[256];
	for (size_t i = 0u; i < hlen; i++) {
		host[i] = (char)rw_dd_ascii_tolower((unsigned char)h0[i]);
	}
	host[hlen] = '\0';

	const char *p0 = h1;
	const char *p1 = p0;
	while (*p1 != '\0' && *p1 != '?') {
		if (*p1 == '%') {
			return false;
		}
		p1++;
	}
	size_t plen = (size_t)(p1 - p0);
	if (plen == 0u || plen >= 256u) {
		return false;
	}
	char path[256];
	memcpy(path, p0, plen);
	path[plen] = '\0';

	bool ok = false;
	if (strcmp(host, "downloaddispatch.itunes.apple.com") == 0) {
		ok = strcmp(path, "/WebObjects/DownloadDispatch.woa/wa/ent/download") == 0 ||
		    strcmp(path, "/ent/download") == 0 ||
		    strcmp(path, "/r/redownload") == 0 ||
		    strcmp(path, "/up/updateProduct") == 0;
	} else if (rw_dd_is_buy_host(host)) {
		ok = strcmp(path, "/WebObjects/MZFinance.woa/wa/volumeStoreDownloadProduct") == 0 ||
		    strcmp(path, "/WebObjects/MZFinance.woa/wa/redownloadProduct") == 0 ||
		    strcmp(path, "/WebObjects/MZFinance.woa/wa/buyProduct") == 0 ||
		    strcmp(path, "/WebObjects/MZBuy.woa/wa/buyProduct") == 0;
	}
	if (ok && host_out != NULL && host_cap > hlen) {
		memcpy(host_out, host, hlen + 1u);
	}
	return ok;
}

static inline bool
rw_dd_is_mzat_cookie_name(const char *name)
{
	if (name == NULL) {
		return false;
	}
	size_t len = strlen(name);
	size_t dpos = 0u;
	if (len >= 8u &&
	    rw_dd_ascii_tolower((unsigned char)name[0]) == 'm' &&
	    rw_dd_ascii_tolower((unsigned char)name[1]) == 'z' &&
	    name[2] == '_' &&
	    rw_dd_ascii_tolower((unsigned char)name[3]) == 'a' &&
	    rw_dd_ascii_tolower((unsigned char)name[4]) == 't') {
		if (name[5] == '0' && name[6] == '-') {
			dpos = 7u;
		} else if (len >= 11u && name[5] == '_' &&
		    rw_dd_ascii_tolower((unsigned char)name[6]) == 's' &&
		    rw_dd_ascii_tolower((unsigned char)name[7]) == 's' &&
		    rw_dd_ascii_tolower((unsigned char)name[8]) == 'l' &&
		    name[9] == '-') {
			dpos = 10u;
		}
	}
	if (dpos == 0u || dpos >= len) {
		return false;
	}
	for (size_t i = dpos; i < len; i++) {
		if (name[i] < '0' || name[i] > '9') {
			return false;
		}
	}
	return true;
}

static inline bool
rw_dd_is_safe_diag_key(const char *key)
{
	static const char *const k_safe[] = {
		"failureType", "customerMessage", "status", "jingleDocType",
		"songList", "downloads", "dialog", "action", "metrics",
		"errorNumber", "cancel-purchase-batch", "pings",
		"is-purchased-redownload", "dsPersonId", "keybag",
		"m-allowed", "subscriptions", "page-data",
	};
	if (key == NULL || key[0] == '\0') {
		return false;
	}
	for (size_t i = 0u; i < sizeof(k_safe) / sizeof(k_safe[0]); i++) {
		if (strcmp(key, k_safe[i]) == 0) {
			return true;
		}
	}
	return false;
}

static inline void
rw_dd_sanitize_customer_msg(const char *raw, char *out, size_t cap)
{
	if (out == NULL || cap == 0u) {
		return;
	}
	out[0] = '\0';
	if (raw == NULL || raw[0] == '\0') {
		if (cap >= 5u) {
			memcpy(out, "none", 5u);
		}
		return;
	}
	size_t max_out = cap - 1u;
	if (max_out > 64u) {
		max_out = 64u;
	}
	size_t opos = 0u;
	bool saw_non_ascii = false;
	const char *p = raw;
	while (*p != '\0' && opos < max_out) {
		while (*p != '\0' && ((unsigned char)*p <= 0x20u || (unsigned char)*p >= 0x7fu)) {
			if ((unsigned char)*p >= 0x80u) {
				saw_non_ascii = true;
			}
			p++;
		}
		if (*p == '\0') {
			break;
		}
		const char *t0 = p;
		size_t digits = 0u;
		size_t letters = 0u;
		size_t tok_chars = 0u;
		bool redact = false;
		while (*p != '\0' && (unsigned char)*p > 0x20u && (unsigned char)*p < 0x7fu) {
			unsigned char c = (unsigned char)*p;
			if (c == '@' || c == '=' || c == ';' || c == '"' || c == '\'' || c == '\\') {
				redact = true;
			}
			if (c >= '0' && c <= '9') {
				digits++;
			} else if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) {
				letters++;
			}
			tok_chars++;
			p++;
		}
		size_t tlen = (size_t)(p - t0);
		if (tlen >= 3u) {
			for (size_t j = 0u; j + 2u < tlen; j++) {
				if (t0[j] == ':' && t0[j + 1u] == '/' && t0[j + 2u] == '/') {
					redact = true;
					break;
				}
			}
		}
		if (digits >= 8u || (tok_chars >= 20u && ((digits > 0u && letters > 0u) || tok_chars >= 24u))) {
			redact = true;
		}
		if (opos > 0u) {
			if (opos + 1u >= max_out) {
				break;
			}
			out[opos++] = ' ';
		}
		if (redact) {
			if (opos + 3u > max_out) {
				break;
			}
			out[opos++] = '<';
			out[opos++] = 'R';
			out[opos++] = '>';
		} else {
			for (size_t j = 0u; j < tlen && opos < max_out; j++) {
				unsigned char c = (unsigned char)t0[j];
				out[opos++] = (c >= 0x20u && c < 0x7fu) ? (char)c : '?';
			}
		}
	}
	if (opos == 0u) {
		if (saw_non_ascii && cap >= 10u) {
			memcpy(out, "non_ascii", 10u);
		} else if (cap >= 5u) {
			memcpy(out, "none", 5u);
		}
		return;
	}
	out[opos] = '\0';
}

/*
 * v58-wave11: Session-bound GUID (12-hex MAC or 40-hex iOS deviceGUID) parser,
 * winning buyProduct auth-header & structural body-key allowlists (zero PII).
 */
static inline bool
rw_dd_parse_hw_tail4_hex(const char *raw, uint8_t tail4_out[4], char clean_out[41], size_t *hex_len_out)
{
	static const char k_hex[] = "0123456789ABCDEF";
	uint8_t nibbles[40];
	size_t n = 0u;

	if (clean_out != NULL) {
		clean_out[0] = '\0';
	}
	if (hex_len_out != NULL) {
		*hex_len_out = 0u;
	}
	if (raw == NULL) {
		return false;
	}
	for (size_t i = 0u; raw[i] != '\0'; i++) {
		unsigned char c = (unsigned char)raw[i];
		if (i >= 64u) {
			return false;
		}
		if (c == ':' || c == '-') {
			continue;
		}
		int v = rw_dd_hex_nibble(c);
		if (v < 0 || n >= 40u) {
			return false;
		}
		nibbles[n++] = (uint8_t)v;
	}
	if (n != 12u && n != 24u && n != 32u && n != 40u) {
		return false;
	}
	size_t nbytes = n / 2u;
	for (size_t i = 0u; i < nbytes; i++) {
		uint8_t b = (uint8_t)((nibbles[i * 2u] << 4) | nibbles[i * 2u + 1u]);
		if (clean_out != NULL) {
			clean_out[i * 2u] = k_hex[b >> 4];
			clean_out[i * 2u + 1u] = k_hex[b & 0x0fu];
		}
		if (tail4_out != NULL && i >= (nbytes - 4u)) {
			tail4_out[i - (nbytes - 4u)] = b;
		}
	}
	if (clean_out != NULL) {
		clean_out[n] = '\0';
	}
	if (hex_len_out != NULL) {
		*hex_len_out = n;
	}
	return true;
}

static inline void
rw_dd_build_serial_bytes_tail4(const uint8_t tail4[4], uint8_t out9[9])
{
	static const uint8_t k_prefix[5] = { 0x54u, 0xc8u, 0xb0u, 0xa9u, 0x88u };
	if (tail4 == NULL || out9 == NULL) {
		return;
	}
	memcpy(out9, k_prefix, 5u);
	memcpy(out9 + 5u, tail4, 4u);
}

static inline bool
rw_dd_is_buy_product_path(const char *path)
{
	if (path == NULL) {
		return false;
	}
	return strcmp(path, "/WebObjects/MZBuy.woa/wa/buyProduct") == 0 ||
	    strcmp(path, "/WebObjects/MZFinance.woa/wa/buyProduct") == 0;
}

static inline bool
rw_dd_is_cloneable_auth_header(const char *name)
{
	static const char *const k_allowed[] = {
		"X-Token",
		"X-Dsid",
		"iCloud-DSID",
		"X-Apple-ADSID",
		"X-Apple-GS-Token",
		"X-Apple-GS-Token-Identifier",
		"X-Apple-Store-Front",
		"X-Apple-Tz",
		"X-Apple-Client-Versions",
		"X-Apple-Client-Application",
		"X-Apple-I-MD",
		"X-Apple-I-MD-M",
		"X-Apple-I-MD-RINFO",
		"X-Apple-I-MD-LU",
		"X-Apple-I-SRL-NO",
		"X-MMe-Client-Info",
		"X-Mme-Device-Id",
		"Accept-Language",
		"X-Apple-Requesting-Process",
		"X-Apple-Issuing-Process",
	};
	if (name == NULL || name[0] == '\0') {
		return false;
	}
	for (size_t i = 0u; i < sizeof(k_allowed) / sizeof(k_allowed[0]); i++) {
		if (rw_dd_str_eq_ci(name, k_allowed[i])) {
			return true;
		}
	}
	return false;
}

static inline bool
rw_dd_is_safe_req_body_key(const char *key)
{
	static const char *const k_safe[] = {
		"salableAdamId", "pricingParameters", "productType", "needDiv",
		"guid", "kbsync", "sbsync", "serialNumber",
		"buyWithoutAuthorization", "hasDoneAgeCheck", "hasAskedToFulfillPreorder",
		"appExtVrsId", "externalVersionId", "creditDisplay", "price",
		"origPage", "origPageLocation", "mtEventTime", "isRedownload",
		"ageCheck", "deviceId", "machineName", "vid",
		"hasAppThinning", "clientCorrelationKey", "pg", "quantity",
		"bid", "bvrs", "appName", "offerName",
		"hasConfirmedDownload", "requestType", "isFree", "isUpdate", "isInApp",
	};
	if (key == NULL || key[0] == '\0') {
		return false;
	}
	for (size_t i = 0u; i < sizeof(k_safe) / sizeof(k_safe[0]); i++) {
		if (strcmp(key, k_safe[i]) == 0) {
			return true;
		}
	}
	return false;
}

/*
 * v58-wave12: 23G90 appstored thinning-header strip (X-Apple-TA-Device / X-Apple-TA-OS-Version),
 * full buyProduct header cloning filter, zero-PII key-name sanitizer, Mescal sign strategy,
 * and self-contained RFC 3174 SHA-1 (zero deprecated CommonCrypto warnings, zero PrivateFrameworks).
 */
typedef enum {
	RW_DD_SIGN_NONE = 0,
	RW_DD_SIGN_AMS_BAG = 1,
	RW_DD_SIGN_SHA1_20 = 2,
} rw_dd_sign_mode_t;

static inline bool
rw_dd_has_prefix_ci(const char *s, const char *pfx)
{
	if (s == NULL || pfx == NULL) {
		return false;
	}
	while (*pfx != '\0') {
		if (*s == '\0' ||
		    rw_dd_ascii_tolower((unsigned char)*s) != rw_dd_ascii_tolower((unsigned char)*pfx)) {
			return false;
		}
		s++;
		pfx++;
	}
	return true;
}

static inline bool
rw_dd_is_thinning_header(const char *name)
{
	if (name == NULL || name[0] == '\0') {
		return false;
	}
	return rw_dd_str_eq_ci(name, "X-Apple-TA-Device") ||
	    rw_dd_str_eq_ci(name, "X-Apple-TA-OS-Version") ||
	    rw_dd_has_prefix_ci(name, "X-Apple-TA-") ||
	    rw_dd_has_prefix_ci(name, "X-Apple-Thinning") ||
	    rw_dd_has_prefix_ci(name, "X-Apple-Asset-Thinning");
}

static inline bool
rw_dd_sanitize_key_name(const char *name, char *out, size_t cap)
{
	if (out != NULL && cap > 0u) {
		out[0] = '\0';
	}
	if (name == NULL || name[0] == '\0' || out == NULL || cap < 2u) {
		return false;
	}
	size_t len = 0u;
	while (name[len] != '\0') {
		unsigned char c = (unsigned char)name[len];
		bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
		    (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.';
		if (!ok || len >= 48u || len + 1u >= cap) {
			out[0] = '\0';
			return false;
		}
		out[len] = (char)c;
		len++;
	}
	out[len] = '\0';
	return len > 0u;
}

static inline bool
rw_dd_is_cloneable_buy_header(const char *name)
{
	static const char *const k_deny[] = {
		"Host", "Content-Length", "Content-Type", "Connection",
		"Keep-Alive", "Transfer-Encoding", "Proxy-Connection",
		"TE", "Trailer", "Upgrade", "Accept-Encoding",
		"Cookie", "User-Agent", "X-Apple-ActionSignature",
		"X-Apple-AMD", "X-Apple-AMD-M", "X-Apple-AMD-RINFO",
		"X-Apple-MD", "X-Apple-MD-M",
		"X-Apple-I-MD", "X-Apple-I-MD-M", "X-Apple-I-MD-RINFO", "X-Apple-I-MD-LU",
	};
	char clean[64];
	if (!rw_dd_sanitize_key_name(name, clean, sizeof(clean))) {
		return false;
	}
	if (rw_dd_is_thinning_header(clean)) {
		return false;
	}
	for (size_t i = 0u; i < sizeof(k_deny) / sizeof(k_deny[0]); i++) {
		if (rw_dd_str_eq_ci(clean, k_deny[i])) {
			return false;
		}
	}
	return true;
}

static inline rw_dd_sign_mode_t
rw_dd_select_sign_mode(bool has_bag, int attempt)
{
	if (attempt <= 0) {
		return has_bag ? RW_DD_SIGN_AMS_BAG : RW_DD_SIGN_SHA1_20;
	}
	if (attempt == 1) {
		return has_bag ? RW_DD_SIGN_SHA1_20 : RW_DD_SIGN_NONE;
	}
	return RW_DD_SIGN_NONE;
}

static inline uint32_t
rw_dd_rotl32(uint32_t x, unsigned n)
{
	return (x << n) | (x >> (32u - n));
}

static inline void
rw_dd_sha1_block(uint32_t state[5], const uint8_t blk[64])
{
	uint32_t w[80];
	for (unsigned i = 0u; i < 16u; i++) {
		w[i] = ((uint32_t)blk[i * 4u] << 24) |
		    ((uint32_t)blk[i * 4u + 1u] << 16) |
		    ((uint32_t)blk[i * 4u + 2u] << 8) |
		    (uint32_t)blk[i * 4u + 3u];
	}
	for (unsigned i = 16u; i < 80u; i++) {
		w[i] = rw_dd_rotl32(w[i - 3u] ^ w[i - 8u] ^ w[i - 14u] ^ w[i - 16u], 1u);
	}
	uint32_t a = state[0], b = state[1], c = state[2], d = state[3], e = state[4];
	for (unsigned i = 0u; i < 80u; i++) {
		uint32_t f, k;
		if (i < 20u) {
			f = (b & c) | ((~b) & d);
			k = 0x5A827999u;
		} else if (i < 40u) {
			f = b ^ c ^ d;
			k = 0x6ED9EBA1u;
		} else if (i < 60u) {
			f = (b & c) | (b & d) | (c & d);
			k = 0x8F1BBCDCu;
		} else {
			f = b ^ c ^ d;
			k = 0xCA62C1D6u;
		}
		uint32_t tmp = rw_dd_rotl32(a, 5u) + f + e + k + w[i];
		e = d;
		d = c;
		c = rw_dd_rotl32(b, 30u);
		b = a;
		a = tmp;
	}
	state[0] += a;
	state[1] += b;
	state[2] += c;
	state[3] += d;
	state[4] += e;
}

static inline void
rw_dd_sha1(const uint8_t *data, size_t len, uint8_t out20[20])
{
	uint32_t state[5] = {
		0x67452301u, 0xEFCDAB89u, 0x98BADCFEu, 0x10325476u, 0xC3D2E1F0u
	};
	if (out20 == NULL) {
		return;
	}
	if (data == NULL) {
		len = 0u;
	}
	size_t off = 0u;
	while (len - off >= 64u) {
		rw_dd_sha1_block(state, data + off);
		off += 64u;
	}
	uint8_t tail[128];
	memset(tail, 0, sizeof(tail));
	size_t rem = len - off;
	if (rem > 0u) {
		memcpy(tail, data + off, rem);
	}
	tail[rem] = 0x80u;
	size_t padded = (rem < 56u) ? 64u : 128u;
	uint64_t bitlen = (uint64_t)len * 8ULL;
	for (unsigned i = 0u; i < 8u; i++) {
		tail[padded - 1u - i] = (uint8_t)((bitlen >> (i * 8u)) & 0xffu);
	}
	rw_dd_sha1_block(state, tail);
	if (padded == 128u) {
		rw_dd_sha1_block(state, tail + 64u);
	}
	for (unsigned i = 0u; i < 5u; i++) {
		out20[i * 4u] = (uint8_t)((state[i] >> 24) & 0xffu);
		out20[i * 4u + 1u] = (uint8_t)((state[i] >> 16) & 0xffu);
		out20[i * 4u + 2u] = (uint8_t)((state[i] >> 8) & 0xffu);
		out20[i * 4u + 3u] = (uint8_t)(state[i] & 0xffu);
	}
}

/*
 * v58-wave16: Monotonic exponential backoff / circuit breaker (shared for loopback
 * sapd/anisetted recovery and native fairplayd negative-cache storm suppression) +
 * main-thread synchronous timeout cap.
 */
typedef struct {
	uint32_t fail_streak;
	int64_t  until_ms;
} rw_backoff_state_t;

static inline __attribute__((unused)) bool
rw_backoff_is_open(const rw_backoff_state_t *b, int64_t now_ms)
{
	if (b == NULL || b->fail_streak == 0u || b->until_ms <= 0LL) {
		return false;
	}
	return now_ms < b->until_ms;
}

static inline __attribute__((unused)) int64_t
rw_backoff_record_failure(rw_backoff_state_t *b, int64_t now_ms, int64_t base_ms, int64_t max_ms)
{
	if (b == NULL || base_ms <= 0LL || max_ms < base_ms) {
		return 0LL;
	}
	if (b->fail_streak < 16u) {
		b->fail_streak++;
	}
	int64_t delay = base_ms;
	for (uint32_t i = 1u; i < b->fail_streak; i++) {
		if (delay >= max_ms / 2LL) {
			delay = max_ms;
			break;
		}
		delay *= 2LL;
	}
	if (delay > max_ms) {
		delay = max_ms;
	}
	b->until_ms = (now_ms <= INT64_MAX - delay) ? (now_ms + delay) : INT64_MAX;
	return delay;
}

static inline __attribute__((unused)) void
rw_backoff_record_success(rw_backoff_state_t *b)
{
	if (b == NULL) {
		return;
	}
	b->fail_streak = 0u;
	b->until_ms = 0LL;
}

static inline __attribute__((unused)) int64_t
rw_sync_effective_timeout_sec(int64_t requested_sec, bool is_main_thread)
{
	if (requested_sec <= 0LL || !rw_sync_http_allow_nsurlsession(is_main_thread)) {
		return 0LL;
	}
	if (requested_sec > 60LL) {
		requested_sec = 60LL;
	}
	return requested_sec;
}

/*
 * v58-wave17: Startup console log coalescer, dyld add_image replay/filetype gate,
 * and routine-vs-error console verbosity decision helpers (zero heap, pure C).
 */
#define RW_STORE_MH_BUNDLE          8u
#define RW_STORE_IMG_ACT_NONE       0u
#define RW_STORE_IMG_ACT_PROBE_VFX  1u
#define RW_STORE_IMG_ACT_REHOOK     2u

typedef enum {
	RW_GRP_PAT = 0,
	RW_GRP_MESCAL,
	RW_GRP_SSV,
	RW_GRP_FP,
	RW_GRP_ACD,
	RW_GRP_ACD_AMS,
	RW_GRP_RP,
	RW_GRP_AMS,
	RW_GRP_ASD,
	RW_GRP_KC,
	RW_GRP_AK_APS,
	RW_GRP_AA,
	RW_GRP_AK_NAT,
	RW_GRP_AK_SVC,
	RW_GRP_AK_APC,
	RW_GRP_AK_REQ,
	RW_GRP_AMS_ANI,
	RW_GRP_AMS_KB,
	RW_GRP_IPA,
	RW_GRP_PASSD,
	RW_GRP_MAD,
	RW_GRP_VFX,
	RW_GRP_COUNT
} rw_store_hook_group_t;

typedef struct {
	uint16_t counts[RW_GRP_COUNT];
	uint32_t total_hooks;
} rw_store_boot_summary_t;

static inline __attribute__((unused)) bool
rw_store_verbose_enabled(const char *env_val)
{
	if (env_val == NULL || env_val[0] == '\0') {
		return false;
	}
	return strcmp(env_val, "1") == 0 ||
	       strcmp(env_val, "true") == 0 || strcmp(env_val, "TRUE") == 0 ||
	       strcmp(env_val, "yes") == 0 || strcmp(env_val, "YES") == 0 ||
	       strcmp(env_val, "on") == 0 || strcmp(env_val, "ON") == 0;
}

static inline __attribute__((unused)) bool
rw_store_should_emit_routine_console(bool verbose, bool is_error)
{
	return is_error || verbose;
}

static inline __attribute__((unused)) uint32_t
rw_store_add_image_decide(bool in_register, bool is_passd, bool is_preferences,
    bool metal_vfx_hooked, uint32_t filetype, bool has_dylib_id, const char *base_name)
{
	if (in_register) {
		return RW_STORE_IMG_ACT_NONE;
	}
	uint32_t act = RW_STORE_IMG_ACT_NONE;
	if (!is_passd && !is_preferences && !metal_vfx_hooked && filetype == RW_STORE_MH_BUNDLE) {
		act |= RW_STORE_IMG_ACT_PROBE_VFX;
	}
	if (has_dylib_id && base_name != NULL &&
	    rw_image_base_wants_rehook(is_passd, is_preferences, base_name)) {
		act |= RW_STORE_IMG_ACT_REHOOK;
	}
	return act;
}

static inline __attribute__((unused)) void
rw_store_boot_summary_init(rw_store_boot_summary_t *s)
{
	if (s != NULL) {
		memset(s, 0, sizeof(*s));
	}
}

static inline __attribute__((unused)) void
rw_store_boot_summary_record(rw_store_boot_summary_t *s, rw_store_hook_group_t grp, int cnt)
{
	if (s == NULL || cnt <= 0 || (unsigned)grp >= (unsigned)RW_GRP_COUNT) {
		return;
	}
	uint32_t add = (uint32_t)cnt;
	uint32_t cur = (uint32_t)s->counts[grp];
	if (cur + add > 65535u) {
		add = 65535u - cur;
	}
	s->counts[grp] = (uint16_t)(cur + add);
	if (s->total_hooks <= UINT32_MAX - add) {
		s->total_hooks += add;
	} else {
		s->total_hooks = UINT32_MAX;
	}
}

static inline __attribute__((unused)) size_t
rw_store_boot_summary_format(const rw_store_boot_summary_t *s, char *out, size_t cap)
{
	static const char *const k_names[RW_GRP_COUNT] = {
		"pat", "mescal", "ssv", "fp", "acd", "acd_ams", "rp", "ams", "asd", "kc",
		"ak_aps", "aa", "ak_nat", "ak_svc", "ak_apc", "ak_req", "ams_ani", "ams_kb",
		"ipa", "passd", "mad", "vfx"
	};
	if (out == NULL || cap == 0u) {
		return 0u;
	}
	out[0] = '\0';
	if (s == NULL || s->total_hooks == 0u) {
		if (cap >= 5u) {
			memcpy(out, "none", 5u);
			return 4u;
		}
		return 0u;
	}
	size_t pos = 0u;
	for (unsigned i = 0u; i < (unsigned)RW_GRP_COUNT; i++) {
		uint16_t c = s->counts[i];
		if (c == 0u) {
			continue;
		}
		const char *nm = k_names[i];
		size_t nlen = strlen(nm);
		char num[8];
		size_t dlen = 0u;
		uint16_t v = c;
		do {
			num[dlen++] = (char)('0' + (v % 10u));
			v = (uint16_t)(v / 10u);
		} while (v != 0u && dlen < sizeof(num));
		size_t need = (pos > 0u ? 1u : 0u) + nlen + 1u + dlen;
		if (pos + need >= cap) {
			break;
		}
		if (pos > 0u) {
			out[pos++] = ',';
		}
		memcpy(out + pos, nm, nlen);
		pos += nlen;
		out[pos++] = ':';
		while (dlen > 0u) {
			out[pos++] = num[--dlen];
		}
	}
	out[pos] = '\0';
	return pos;
}

/*
 * v58-wave20: Mach-O header bounds, quiet background boot banners, on-demand
 * storefront/VFX scoping, and skip-late-registration when daemon hooks are complete.
 */
#define RW_STORE_MH_MAGIC_64         0xfeedfacfu
#define RW_STORE_MAX_NCMDS           4096u
#define RW_STORE_MAX_SIZEOFCMDS      (4u * 1024u * 1024u)
#define RW_STORE_MIN_DYLIB_NAME_OFF  24u

static inline __attribute__((unused)) bool
rw_store_macho_header_valid(uint32_t magic, uint32_t ncmds, uint32_t sizeofcmds)
{
	if (magic != RW_STORE_MH_MAGIC_64) {
		return false;
	}
	if (ncmds == 0u || ncmds > RW_STORE_MAX_NCMDS) {
		return false;
	}
	if (sizeofcmds < 8u || sizeofcmds > RW_STORE_MAX_SIZEOFCMDS) {
		return false;
	}
	return true;
}

static inline __attribute__((unused)) bool
rw_store_dylib_name_offset_valid(uint32_t name_off, uint32_t cmdsize)
{
	return name_off >= RW_STORE_MIN_DYLIB_NAME_OFF && name_off < cmdsize;
}

static inline __attribute__((unused)) bool
rw_store_should_log_boot_banner(bool is_appstored, bool is_appstore, bool verbose)
{
	return is_appstored || is_appstore || verbose;
}

static inline __attribute__((unused)) bool
rw_store_should_log_fp_backoff(bool is_appstored, bool verbose)
{
	return is_appstored || verbose;
}

static inline __attribute__((unused)) bool
rw_store_proc_needs_storefront(bool is_store_proc)
{
	return is_store_proc;
}

static inline __attribute__((unused)) bool
rw_store_proc_wants_vfx(const char *proc)
{
	if (proc == NULL || proc[0] == '\0') {
		return false;
	}
	return strcmp(proc, "Weather") == 0 ||
	       strcmp(proc, "WeatherWidget") == 0 ||
	       strcmp(proc, "weatherd") == 0 ||
	       strcmp(proc, "AppStore") == 0 ||
	       strcmp(proc, "WeatherPoster") == 0 ||
	       strcmp(proc, "SpringBoard") == 0;
}

static inline __attribute__((unused)) bool
rw_store_should_register_late_hooks(
    bool is_passd,
    bool is_preferences,
    bool is_akd,
    bool passd_all_done,
    bool pref_all_done,
    bool akd_all_done)
{
	if (is_passd && passd_all_done) {
		return false;
	}
	if (is_preferences && pref_all_done) {
		return false;
	}
	if (is_akd && akd_all_done) {
		return false;
	}
	return true;
}

static inline __attribute__((unused)) uint32_t
rw_store_add_image_decide_v20(
    bool in_register,
    bool is_passd,
    bool is_preferences,
    bool wants_vfx,
    bool metal_vfx_hooked,
    bool hooks_complete,
    uint32_t filetype,
    bool has_dylib_id,
    const char *base_name)
{
	if (in_register) {
		return RW_STORE_IMG_ACT_NONE;
	}
	uint32_t act = RW_STORE_IMG_ACT_NONE;
	if (wants_vfx && !is_passd && !is_preferences && !metal_vfx_hooked &&
	    filetype == RW_STORE_MH_BUNDLE) {
		act |= RW_STORE_IMG_ACT_PROBE_VFX;
	}
	if (!hooks_complete && has_dylib_id && base_name != NULL &&
	    rw_image_base_wants_rehook(is_passd, is_preferences, base_name)) {
		act |= RW_STORE_IMG_ACT_REHOOK;
	}
	return act;
}

/*
 * v58-wave21: Zero-IPC fairplayd daemon presence gate, narrow FairPlay XPC lookup
 * suppression (com.apple.fairplayd.{xpc,versioned,} only; never touches active
 * com.apple.fairplaydeviceidentityd), passd/itunescloudd FairPlay negative-cache
 * scoping, and AMSKeybag dsid==0 short-circuit when fairplayd is absent.
 */
static inline __attribute__((unused)) bool
rw_store_force_fp_probe_enabled(const char *env_val)
{
	return rw_store_verbose_enabled(env_val);
}

static inline __attribute__((unused)) bool
rw_fp_should_probe_native(bool daemon_files_present, bool force_probe, bool cb_open)
{
	if (!daemon_files_present && !force_probe) {
		return false;
	}
	return !cb_open;
}

static inline __attribute__((unused)) bool
rw_store_is_blocked_fairplay_xpc(bool fp_unavailable, const char *service_name)
{
	if (!fp_unavailable || service_name == NULL || service_name[0] == '\0') {
		return false;
	}
	return strcmp(service_name, "com.apple.fairplayd.xpc") == 0 ||
	       strcmp(service_name, "com.apple.fairplayd.versioned") == 0 ||
	       strcmp(service_name, "com.apple.fairplayd") == 0;
}

static inline __attribute__((unused)) bool
rw_store_proc_wants_fp_guard(bool is_store_proc, bool is_passd, bool is_itunescloudd)
{
	return is_store_proc || is_passd || is_itunescloudd;
}

static inline __attribute__((unused)) bool
rw_store_kb_should_call_orig(bool fp_can_probe)
{
	return fp_can_probe;
}

static inline __attribute__((unused)) bool
rw_store_image_wants_rehook_w21(
    bool is_passd,
    bool is_preferences,
    bool is_itunescloudd,
    const char *base)
{
	if (base == NULL || base[0] == '\0') {
		return false;
	}
	if (is_itunescloudd) {
		return strcmp(base, "AppleMediaServices") == 0 ||
		       strcmp(base, "StoreServices") == 0 ||
		       strcmp(base, "iTunesStore") == 0;
	}
	if (is_passd) {
		if (strcmp(base, "AppleMediaServices") == 0 ||
		    strcmp(base, "StoreServices") == 0 ||
		    strcmp(base, "PassKitCore") == 0) {
			return true;
		}
	}
	return rw_image_base_wants_rehook(is_passd, is_preferences, base);
}

static inline __attribute__((unused)) bool
rw_store_should_register_late_hooks_w21(
    bool is_passd,
    bool is_preferences,
    bool is_akd,
    bool is_itunescloudd,
    bool passd_all_done,
    bool pref_all_done,
    bool akd_all_done,
    bool itunescloudd_all_done)
{
	if (is_itunescloudd && itunescloudd_all_done) {
		return false;
	}
	return rw_store_should_register_late_hooks(
	    is_passd, is_preferences, is_akd,
	    passd_all_done, pref_all_done, akd_all_done);
}

/*
 * v58-wave22: LaunchDaemon-plist-only presence gate (stock APFS still retains
 * /usr/sbin/fairplayd* binaries even when LaunchDaemon plists are absent) +
 * C-level libxpc FairPlay IPC interception (bootstrap_look_up / bootstrap_look_up2 /
 * xpc_connection_create_mach_service) + expanded fp_guard_only process roster.
 */
#define RW_FP_BOOTSTRAP_UNKNOWN_SERVICE 1102

/* rw_proc_is_fp_guard_only() is provided by compat_policy.h */

static inline __attribute__((unused)) bool
rw_store_proc_wants_fp_guard_w22(bool is_store_proc, bool is_passd, bool is_fp_guard_only)
{
	return rw_store_proc_wants_fp_guard(is_store_proc, is_passd, is_fp_guard_only);
}

static inline __attribute__((unused)) bool
rw_store_should_install_fp_ipc_hooks(
    bool is_store_proc,
    bool is_passd,
    bool is_fp_guard_only,
    bool fp_plist_present,
    bool force_probe)
{
	if (!rw_store_proc_wants_fp_guard_w22(is_store_proc, is_passd, is_fp_guard_only)) {
		return false;
	}
	return !fp_plist_present && !force_probe;
}

static inline __attribute__((unused)) bool
rw_store_should_short_circuit_bootstrap(bool fp_unavailable, const char *service_name)
{
	if (!fp_unavailable || service_name == NULL || service_name[0] != 'c') {
		return false;
	}
	return rw_store_is_blocked_fairplay_xpc(true, service_name);
}

static inline __attribute__((unused)) bool
rw_store_image_wants_rehook_w22(
    bool is_passd,
    bool is_preferences,
    bool is_fp_guard_only,
    const char *base)
{
	return rw_store_image_wants_rehook_w21(is_passd, is_preferences, is_fp_guard_only, base);
}

static inline __attribute__((unused)) bool
rw_store_should_register_late_hooks_w22(
    bool is_passd,
    bool is_preferences,
    bool is_akd,
    bool is_fp_guard_only,
    bool passd_all_done,
    bool pref_all_done,
    bool akd_all_done,
    bool fp_guard_only_all_done)
{
	return rw_store_should_register_late_hooks_w21(
	    is_passd, is_preferences, is_akd, is_fp_guard_only,
	    passd_all_done, pref_all_done, akd_all_done, fp_guard_only_all_done);
}

/*
 * FairPlay Route 3 SINF propagation helpers (pure C, zero heap):
 * AppInstallDownloadTask mutates pkg->_propertyValues in memory only without persisting
 * the rewritten Variant B SINF back to storeSystem.db, so AppInstallInstallTask reloads
 * Variant A's stale SINF from SQLite. We propagate the rewritten SINF via a bounded
 * in-memory cache plus a 0600 atomic disk fallback under /private/var/tmp (or appstored's
 * Caches dir) to survive daemon restarts between download and install.
 */
#define RW_DD_SINF_MIN_BYTES         64u
#define RW_DD_SINF_MAX_BYTES         65536u
#define RW_DD_SINF_CACHE_MAX_ENTRIES 32u
#define RW_DD_SINF_FILE_MAX_AGE_SEC  3600LL
#define RW_DD_SINF_DIR_PRIMARY       "/private/var/tmp"
#define RW_DD_SINF_DIR_FALLBACK      "/private/var/mobile/Library/Caches/com.apple.appstored"

static inline __attribute__((unused)) bool
rw_dd_sinf_size_valid(size_t len)
{
	return len >= RW_DD_SINF_MIN_BYTES && len <= RW_DD_SINF_MAX_BYTES;
}

static inline __attribute__((unused)) bool
rw_dd_sinf_format_path(const char *dir, uint64_t item_id, char *out, size_t cap)
{
	if (out != NULL && cap > 0u) {
		out[0] = '\0';
	}
	if (dir == NULL || dir[0] != '/' || item_id == 0ULL || out == NULL || cap < 32u) {
		return false;
	}
	size_t dlen = strlen(dir);
	while (dlen > 1u && dir[dlen - 1u] == '/') {
		dlen--;
	}
	int n = snprintf(out, cap, "%.*s/rw_sinf_%llu.bin",
	    (int)dlen, dir, (unsigned long long)item_id);
	if (n <= 0 || (size_t)n >= cap) {
		out[0] = '\0';
		return false;
	}
	return true;
}

static inline __attribute__((unused)) bool
rw_dd_sinf_file_fresh(int64_t file_mtime, int64_t now_sec, int64_t max_age_sec)
{
	if (max_age_sec <= 0 || now_sec <= 0 || file_mtime <= 0) {
		return true;
	}
	int64_t delta = (now_sec >= file_mtime) ? (now_sec - file_mtime) : (file_mtime - now_sec);
	return delta <= max_age_sec;
}

/*
 * App Store capability compatibility toggle helpers (pure C, host-testable):
 * When /private/var/db/unixnu-auth/store_compat_all.txt enables high-tier reporting,
 * AppStore and appstored see A19 Pro (0x8150) + full gaming/Metal/camera/sensor
 * capabilities without altering global loader device-tree chip-id (0x8015), which
 * Camera/ARKit calibration in inject_torch26.c relies on.
 */
#define RW_STORE_COMPAT_FLAG_PATH "/private/var/db/unixnu-auth/store_compat_all.txt"
#define RW_STORE_COMPAT_CHIP_ID   0x8150LL

static inline __attribute__((unused)) bool
rw_store_compat_parse_flag(const char *s, size_t len)
{
	if (s == NULL || len == 0u) {
		return false;
	}
	size_t i = 0u;
	while (i < len && (s[i] == ' ' || s[i] == '\t' || s[i] == '\r' || s[i] == '\n')) {
		i++;
	}
	size_t j = len;
	while (j > i && (s[j - 1u] == ' ' || s[j - 1u] == '\t' || s[j - 1u] == '\r' || s[j - 1u] == '\n' || s[j - 1u] == '\0')) {
		j--;
	}
	size_t n = j - i;
	if (n == 1u && s[i] == '1') {
		return true;
	}
	if (n == 2u && (s[i] == 'o' || s[i] == 'O') && (s[i + 1u] == 'n' || s[i + 1u] == 'N')) {
		return true;
	}
	if (n == 3u && (s[i] == 'y' || s[i] == 'Y') && (s[i + 1u] == 'e' || s[i + 1u] == 'E') && (s[i + 2u] == 's' || s[i + 2u] == 'S')) {
		return true;
	}
	if (n == 4u && (s[i] == 't' || s[i] == 'T') && (s[i + 1u] == 'r' || s[i + 1u] == 'R') && (s[i + 2u] == 'u' || s[i + 2u] == 'U') && (s[i + 3u] == 'e' || s[i + 3u] == 'E')) {
		return true;
	}
	return false;
}

static inline __attribute__((unused)) bool
rw_store_compat_bool_override(const char *key, bool *out_val)
{
	static const char *const kTrueCaps[] = {
		"iphone-performance-gaming-tier",
		"iphone-ipad-minimum-performance-a12",
		"DeviceSupportsRaytracing",
		"DeviceSupportsMeshShaders",
		"DeviceSupportsMetalFX",
		"DeviceSupports10BitHDR",
		"DeviceSupportsHDR",
		"arm64",
		"arm64e",
		"64-bit-arm",
		"metal",
		"opengles-1",
		"opengles-2",
		"opengles-3",
		"arkit",
		"gamekit",
		"gyroscope",
		"accelerometer",
		"magnetometer",
		"front-facing-camera",
		"rear-facing-camera",
		"still-camera",
		"auto-focus-camera",
		"video-camera",
		"camera-flash",
		"wifi",
		"bluetooth",
		"bluetooth-le",
		"location-services",
		"gps",
		"nfc",
		"healthkit",
		"telephony",
		"sms",
		"microphone",
		"speaker",
		"peer-peer",
	};
	if (key == NULL || key[0] == '\0') {
		return false;
	}
	for (size_t i = 0u; i < sizeof(kTrueCaps) / sizeof(kTrueCaps[0]); i++) {
		if (strcmp(key, kTrueCaps[i]) == 0) {
			if (out_val != NULL) {
				*out_val = true;
			}
			return true;
		}
	}
	return false;
}

static inline __attribute__((unused)) bool
rw_store_compat_i64_override(const char *key, int64_t *out_val)
{
	if (key == NULL || key[0] == '\0') {
		return false;
	}
	if (strcmp(key, "ChipID") == 0) {
		if (out_val != NULL) {
			*out_val = RW_STORE_COMPAT_CHIP_ID;
		}
		return true;
	}
	return false;
}

static inline __attribute__((unused)) bool
rw_arm64_is_branch_or_ret(uint32_t insn)
{
	if ((insn & 0xfc000000u) == 0x14000000u) {
		return true; /* B <imm26> */
	}
	if ((insn & 0xfffffc1fu) == 0xd61f0000u || (insn & 0xfffffc1fu) == 0xd65f0000u) {
		return true; /* BR / RET Xn */
	}
	if (insn == 0xd65f0fffu || insn == 0xd65f0bffu) {
		return true; /* RETAA / RETAB */
	}
	return false;
}

static inline __attribute__((unused)) bool
rw_arm64_decode_b(uint64_t pc, uint32_t insn, uint64_t *out_target)
{
	if ((insn & 0xfc000000u) != 0x14000000u || out_target == NULL) {
		return false;
	}
	int32_t imm26 = (int32_t)(insn & 0x03ffffffu);
	if ((imm26 & 0x02000000) != 0) {
		imm26 |= (int32_t)0xfc000000u;
	}
	*out_target = pc + (uint64_t)((int64_t)imm26 << 2);
	return true;
}

static inline __attribute__((unused)) bool
rw_arm64_safe_for_mshook(const uint32_t *insns, size_t count)
{
	if (insns == NULL || count < 4u) {
		return false;
	}
	for (size_t i = 0u; i < 4u; i++) {
		if (rw_arm64_is_branch_or_ret(insns[i])) {
			return false;
		}
	}
	return true;
}

static inline __attribute__((unused)) bool
rw_mg_pick_hook_pc(
    uint64_t sym_pc,
    const uint32_t *sym_insns,
    size_t sym_count,
    uint64_t *out_pc,
    bool *out_followed_thunk)
{
	if (out_followed_thunk != NULL) {
		*out_followed_thunk = false;
	}
	if (sym_pc == 0ULL || sym_insns == NULL || out_pc == NULL) {
		return false;
	}
	if (sym_count >= 4u && rw_arm64_safe_for_mshook(sym_insns, sym_count)) {
		*out_pc = sym_pc;
		return true;
	}
	/* MGCopyAnswer on iOS 26 is an 8-byte thunk: mov x1, #0; b <MGCopyAnswer_internal> */
	if (sym_count >= 2u && sym_insns[0] == 0xd2800001u &&
	    rw_arm64_decode_b(sym_pc + 4ULL, sym_insns[1], out_pc)) {
		if (out_followed_thunk != NULL) {
			*out_followed_thunk = true;
		}
		return true;
	}
	return false;
}

/*
 * Stage 1 non-SEP iCloud auth helpers:
 *   - Process scoping for BAA exclusion/fill (akd/Preferences/appleaccountd/accountsd)
 *     and AAAbsintheSigner diagnostics/bridge (Preferences/appleaccountd).
 *   - Strict APNs device token hex validator (64..128 even hex chars -> lowercase).
 *   - Optional loopback-only NAC signer config parser (/private/var/db/unixnu-auth/nac_signer.conf).
 */
#define RW_APNS_TOKEN_PATH            "/private/var/db/unixnu-auth/apns_token.txt"
#define RW_APNS_TOKEN_MIN_HEX         64u
#define RW_APNS_TOKEN_MAX_HEX         128u
#define RW_APNS_TOKEN_MAX_FILE_BYTES  256LL
#define RW_APNS_TOKEN_CACHE_TTL_MS    5000LL

#define RW_NAC_SIGNER_CONF_PATH       "/private/var/db/unixnu-auth/nac_signer.conf"
#define RW_NAC_SIGNER_CONF_MAX_BYTES  512LL
#define RW_NAC_SIGNER_CONF_CACHE_MS   5000LL
#define RW_NAC_SIGNER_MAX_BODY_BYTES  (1024u * 1024u)
#define RW_NAC_SIGNER_MAX_REPLY_BYTES 32768u
#define RW_NAC_SIGNER_NONCE_MIN_LEN   8u
#define RW_NAC_SIGNER_NONCE_MAX_LEN   128u

#define RW_POSIX_MODE_IFMT            0170000u
#define RW_POSIX_MODE_IFREG           0100000u
#define RW_POSIX_MODE_IWGRP           0000020u
#define RW_POSIX_MODE_IROTH           0000004u
#define RW_POSIX_MODE_IWOTH           0000002u

static inline __attribute__((unused)) bool
rw_proc_wants_baa_hooks(const char *proc)
{
	if (proc == NULL || proc[0] == '\0') {
		return false;
	}
	return strcmp(proc, "akd") == 0 ||
	       strcmp(proc, "Preferences") == 0 ||
	       strcmp(proc, "appleaccountd") == 0 ||
	       strcmp(proc, "accountsd") == 0 ||
	       strcmp(proc, "ind") == 0 ||
	       strcmp(proc, "familycircled") == 0;
}

static inline __attribute__((unused)) bool
rw_proc_wants_nac_signer_hooks(const char *proc)
{
	if (proc == NULL || proc[0] == '\0') {
		return false;
	}
	return strcmp(proc, "Preferences") == 0 ||
	       strcmp(proc, "appleaccountd") == 0 ||
	       strcmp(proc, "accountsd") == 0 ||
	       strcmp(proc, "ind") == 0;
}

static inline __attribute__((unused)) bool
rw_baa_should_exclude(bool is_baa_proc, bool anisette_enabled)
{
	return is_baa_proc && anisette_enabled;
}

typedef enum {
	RW_BAA_HDRS_PASSTHROUGH = 0,
	RW_BAA_HDRS_USE_SNAPSHOT = 1,
	RW_BAA_HDRS_MERGE_SNAPSHOT = 2,
} rw_baa_hdrs_action_t;

static inline __attribute__((unused)) rw_baa_hdrs_action_t
rw_baa_all_headers_decide(
    bool anisette_enabled,
    bool orig_is_dict,
    bool orig_has_md,
    bool orig_has_mdm,
    bool orig_has_rinfo,
    bool has_snapshot)
{
	if (!anisette_enabled || !has_snapshot) {
		return RW_BAA_HDRS_PASSTHROUGH;
	}
	if (!orig_is_dict) {
		return RW_BAA_HDRS_USE_SNAPSHOT;
	}
	if (!orig_has_md || !orig_has_mdm || !orig_has_rinfo) {
		return RW_BAA_HDRS_MERGE_SNAPSHOT;
	}
	return RW_BAA_HDRS_PASSTHROUGH;
}

static inline __attribute__((unused)) bool
rw_aa_should_skip_absinthe_ex(bool anisette_enabled, bool has_completion, bool nac_bridge_active)
{
	if (nac_bridge_active) {
		return false;
	}
	return rw_aa_should_skip_absinthe(anisette_enabled, has_completion);
}

/*
 * Preferences, appleaccountd, accountsd, and ind invoke
 * -[AAAbsintheSigner signatureForData:completion:] (either directly or via
 * AAURLSessionContext). When no external loopback nac_signer.conf bridge is
 * active, route all NAC-signer processes through on-device unixnu-sapd
 * (/absinthe-sign) off the main thread and cleanly return nil if sapd is
 * unavailable, never falling through to broken in-process _KxmB0CKvgWt (-42184).
 */
static inline __attribute__((unused)) bool
rw_aa_absinthe_signer_should_skip_local(
    const char *proc,
    bool anisette_enabled,
    bool has_completion,
    bool nac_bridge_active)
{
	if (!rw_proc_wants_nac_signer_hooks(proc)) {
		return false;
	}
	return rw_aa_should_skip_absinthe_ex(anisette_enabled, has_completion, nac_bridge_active);
}

static inline __attribute__((unused)) bool
rw_anisette_should_retry_connect(bool is_loopback, long status, int attempt)
{
	return is_loopback && status == 0L && attempt >= 0 && attempt < 1;
}

static inline __attribute__((unused)) bool
rw_cache_is_fresh(int64_t cached_at_ms, int64_t now_ms, int64_t ttl_ms)
{
	if (cached_at_ms <= 0LL || ttl_ms <= 0LL || now_ms < cached_at_ms) {
		return false;
	}
	return (now_ms - cached_at_ms) < ttl_ms;
}

static inline __attribute__((unused)) bool
rw_apns_token_validate_stat(uint32_t st_mode, int64_t st_size)
{
	if ((st_mode & RW_POSIX_MODE_IFMT) != RW_POSIX_MODE_IFREG) {
		return false;
	}
	if ((st_mode & (RW_POSIX_MODE_IWGRP | RW_POSIX_MODE_IWOTH)) != 0u) {
		return false;
	}
	if (st_size < (int64_t)RW_APNS_TOKEN_MIN_HEX || st_size > RW_APNS_TOKEN_MAX_FILE_BYTES) {
		return false;
	}
	return true;
}

/*
 * Strictly validate an APNs device token hex string:
 *   - 64..128 even hex characters, normalized to lowercase.
 *   - Rejects leading/embedded/trailing spaces/tabs, non-hex characters, odd lengths,
 *     multi-line payloads, or out-of-range lengths.
 *   - Allows at most a single trailing LF or CRLF line terminator (POSIX text file).
 */
static inline __attribute__((unused)) bool
rw_apns_parse_token_hex(const char *raw, char *out, size_t cap)
{
	if (out != NULL && cap > 0u) {
		out[0] = '\0';
	}
	if (raw == NULL || out == NULL || cap <= RW_APNS_TOKEN_MAX_HEX) {
		return false;
	}
	size_t n = 0u;
	size_t i = 0u;
	for (; raw[i] != '\0'; i++) {
		unsigned char c = (unsigned char)raw[i];
		if (c == '\r' || c == '\n') {
			if (c == '\r') {
				if (raw[i + 1u] != '\n' || raw[i + 2u] != '\0') {
					out[0] = '\0';
					return false;
				}
			} else if (raw[i + 1u] != '\0') {
				out[0] = '\0';
				return false;
			}
			break;
		}
		if (n >= RW_APNS_TOKEN_MAX_HEX) {
			out[0] = '\0';
			return false;
		}
		if (c >= '0' && c <= '9') {
			out[n++] = (char)c;
		} else if (c >= 'a' && c <= 'f') {
			out[n++] = (char)c;
		} else if (c >= 'A' && c <= 'F') {
			out[n++] = (char)(c + ('a' - 'A'));
		} else {
			out[0] = '\0';
			return false;
		}
	}
	if (n < RW_APNS_TOKEN_MIN_HEX || n > RW_APNS_TOKEN_MAX_HEX || (n & 1u) != 0u) {
		out[0] = '\0';
		return false;
	}
	out[n] = '\0';
	return true;
}

typedef struct {
	bool bridge_enabled;
	bool diag_enabled;
	uint16_t port;
	char nonce[RW_NAC_SIGNER_NONCE_MAX_LEN + 1u];
} rw_nac_signer_conf_t;

static inline __attribute__((unused)) bool
rw_nac_conf_validate_stat(uint32_t st_mode, uint32_t st_uid, int64_t st_size)
{
	if ((st_mode & RW_POSIX_MODE_IFMT) != RW_POSIX_MODE_IFREG) {
		return false;
	}
	if (st_uid != 0u) {
		return false;
	}
	if ((st_mode & (RW_POSIX_MODE_IWGRP | RW_POSIX_MODE_IWOTH)) != 0u) {
		return false;
	}
	if (st_size <= 0LL || st_size > RW_NAC_SIGNER_CONF_MAX_BYTES) {
		return false;
	}
	return true;
}

static inline __attribute__((unused)) bool
rw_nac_parse_loopback_endpoint(const char *val, size_t len, uint16_t *port_out)
{
	static const char k_lo[] = "127.0.0.1:";
	const size_t k_lo_len = sizeof(k_lo) - 1u;
	if (port_out != NULL) {
		*port_out = 0u;
	}
	if (val == NULL || port_out == NULL || len <= k_lo_len || len > k_lo_len + 5u) {
		return false;
	}
	if (memcmp(val, k_lo, k_lo_len) != 0) {
		return false;
	}
	uint32_t port = 0u;
	for (size_t i = k_lo_len; i < len; i++) {
		unsigned char c = (unsigned char)val[i];
		if (c < '0' || c > '9') {
			return false;
		}
		port = port * 10u + (uint32_t)(c - '0');
		if (port > 65535u) {
			return false;
		}
	}
	if (port == 0u || port > 65535u) {
		return false;
	}
	*port_out = (uint16_t)port;
	return true;
}

static inline __attribute__((unused)) bool
rw_nac_validate_nonce(const char *val, size_t len, char *out, size_t cap)
{
	if (out != NULL && cap > 0u) {
		out[0] = '\0';
	}
	if (val == NULL || out == NULL || cap <= RW_NAC_SIGNER_NONCE_MAX_LEN) {
		return false;
	}
	if (len < RW_NAC_SIGNER_NONCE_MIN_LEN || len > RW_NAC_SIGNER_NONCE_MAX_LEN) {
		return false;
	}
	for (size_t i = 0u; i < len; i++) {
		unsigned char c = (unsigned char)val[i];
		bool ok = (c >= '0' && c <= '9') ||
		    (c >= 'a' && c <= 'z') ||
		    (c >= 'A' && c <= 'Z') ||
		    c == '-' || c == '_' || c == '.';
		if (!ok) {
			out[0] = '\0';
			return false;
		}
		out[i] = (char)c;
	}
	out[len] = '\0';
	return true;
}

static inline __attribute__((unused)) bool
rw_nac_parse_bool_tok(const char *val, size_t len, bool *out_val)
{
	if (val == NULL || out_val == NULL || len == 0u || len > 5u) {
		return false;
	}
	if (len == 1u && val[0] == '1') {
		*out_val = true;
		return true;
	}
	if (len == 1u && val[0] == '0') {
		*out_val = false;
		return true;
	}
	char lo[8];
	for (size_t i = 0u; i < len; i++) {
		unsigned char c = (unsigned char)val[i];
		lo[i] = (c >= 'A' && c <= 'Z') ? (char)(c + ('a' - 'A')) : (char)c;
	}
	lo[len] = '\0';
	if (strcmp(lo, "on") == 0 || strcmp(lo, "true") == 0 || strcmp(lo, "yes") == 0) {
		*out_val = true;
		return true;
	}
	if (strcmp(lo, "off") == 0 || strcmp(lo, "false") == 0 || strcmp(lo, "no") == 0) {
		*out_val = false;
		return true;
	}
	return false;
}

/*
 * Parse /private/var/db/unixnu-auth/nac_signer.conf:
 *   Supported key=value lines (comments start with '#', blank lines ignored):
 *     endpoint=127.0.0.1:<port>
 *     nonce=<8..128 safe ASCII token>
 *     diag=0|1|on|off|true|false
 *     enabled=0|1|on|off|true|false  (optional; defaults to enabled when endpoint+nonce present)
 *   Also accepts a single-line shorthand: "127.0.0.1:<port> <nonce>"
 *   Bridge activates ONLY when a valid 127.0.0.1:<port> AND a valid nonce are both configured
 *   and enabled is not explicitly false. Any malformed endpoint/nonce disables bridge safely.
 */
static inline __attribute__((unused)) bool
rw_nac_signer_parse_conf(const char *raw, size_t raw_len, rw_nac_signer_conf_t *out)
{
	if (out == NULL) {
		return false;
	}
	memset(out, 0, sizeof(*out));
	if (raw == NULL || raw_len == 0u || raw_len > (size_t)RW_NAC_SIGNER_CONF_MAX_BYTES) {
		return false;
	}
	bool has_endpoint = false;
	bool has_nonce = false;
	bool explicitly_disabled = false;
	bool invalid_bridge_field = false;
	uint16_t parsed_port = 0u;
	char parsed_nonce[RW_NAC_SIGNER_NONCE_MAX_LEN + 1u];
	parsed_nonce[0] = '\0';

	size_t pos = 0u;
	while (pos < raw_len) {
		size_t line_start = pos;
		while (pos < raw_len && raw[pos] != '\n') {
			if (raw[pos] == '\0') {
				memset(out, 0, sizeof(*out));
				return false;
			}
			pos++;
		}
		size_t line_end = pos;
		if (pos < raw_len && raw[pos] == '\n') {
			pos++;
		}
		if (line_end > line_start && raw[line_end - 1u] == '\r') {
			line_end--;
		}
		while (line_start < line_end && (raw[line_start] == ' ' || raw[line_start] == '\t')) {
			line_start++;
		}
		while (line_end > line_start && (raw[line_end - 1u] == ' ' || raw[line_end - 1u] == '\t')) {
			line_end--;
		}
		if (line_start >= line_end || raw[line_start] == '#') {
			continue;
		}
		const char *line = raw + line_start;
		size_t llen = line_end - line_start;

		const char *eq = (const char *)memchr(line, '=', llen);
		if (eq != NULL) {
			size_t klen = (size_t)(eq - line);
			while (klen > 0u && (line[klen - 1u] == ' ' || line[klen - 1u] == '\t')) {
				klen--;
			}
			const char *val = eq + 1;
			size_t vlen = llen - (size_t)(val - line);
			while (vlen > 0u && (*val == ' ' || *val == '\t')) {
				val++;
				vlen--;
			}
			while (vlen > 0u && (val[vlen - 1u] == ' ' || val[vlen - 1u] == '\t')) {
				vlen--;
			}
			if (klen == 8u && memcmp(line, "endpoint", 8u) == 0) {
				if (rw_nac_parse_loopback_endpoint(val, vlen, &parsed_port)) {
					has_endpoint = true;
				} else {
					invalid_bridge_field = true;
				}
			} else if (klen == 5u && memcmp(line, "nonce", 5u) == 0) {
				if (rw_nac_validate_nonce(val, vlen, parsed_nonce, sizeof(parsed_nonce))) {
					has_nonce = true;
				} else {
					invalid_bridge_field = true;
				}
			} else if (klen == 4u && memcmp(line, "diag", 4u) == 0) {
				bool dv = false;
				if (rw_nac_parse_bool_tok(val, vlen, &dv)) {
					out->diag_enabled = dv;
				}
			} else if (klen == 7u && memcmp(line, "enabled", 7u) == 0) {
				bool ev = false;
				if (rw_nac_parse_bool_tok(val, vlen, &ev)) {
					if (!ev) {
						explicitly_disabled = true;
					}
				} else {
					invalid_bridge_field = true;
				}
			}
		} else {
			/* Shorthand: "127.0.0.1:<port> <nonce>" */
			size_t sp = 0u;
			while (sp < llen && line[sp] != ' ' && line[sp] != '\t') {
				sp++;
			}
			if (sp == 0u || sp >= llen) {
				bool ev = false;
				if (rw_nac_parse_bool_tok(line, llen, &ev) && !ev) {
					explicitly_disabled = true;
				} else {
					invalid_bridge_field = true;
				}
				continue;
			}
			size_t nstart = sp;
			while (nstart < llen && (line[nstart] == ' ' || line[nstart] == '\t')) {
				nstart++;
			}
			if (rw_nac_parse_loopback_endpoint(line, sp, &parsed_port) &&
			    rw_nac_validate_nonce(line + nstart, llen - nstart, parsed_nonce, sizeof(parsed_nonce))) {
				has_endpoint = true;
				has_nonce = true;
			} else {
				invalid_bridge_field = true;
			}
		}
	}

	if (!explicitly_disabled && !invalid_bridge_field && has_endpoint && has_nonce) {
		out->bridge_enabled = true;
		out->port = parsed_port;
		memcpy(out->nonce, parsed_nonce, strlen(parsed_nonce) + 1u);
	}
	return out->bridge_enabled || out->diag_enabled;
}

/*
 * Stage 1B cdpd non-SEP guard helpers (/private/var/db/unixnu-auth/cdpd_guard.txt).
 * Default ON when file is absent; writing "0"/"off"/"false"/"no" disables the guard
 * for 100% native passthrough. Never blocks sign-out, FollowUp clear, or non-interactive queries.
 */
#define RW_CDPD_GUARD_PATH            "/private/var/db/unixnu-auth/cdpd_guard.txt"
#define RW_CDPD_GUARD_MAX_BYTES       64LL
#define RW_CDPD_GUARD_CACHE_TTL_MS    5000LL

typedef enum {
	RW_CDPD_OP_HANDLE_STATE = 0,
	RW_CDPD_OP_REPAIR_CDP = 1,
	RW_CDPD_OP_REPAIR_PDP = 2,
	RW_CDPD_OP_SHOULD_REPAIR = 3,
	RW_CDPD_OP_SHOULD_AUTH_REPAIR = 4,
	RW_CDPD_OP_SHOULD_SILENT_ESCROW = 5,
	RW_CDPD_OP_POST_FOLLOWUP = 6,
	RW_CDPD_OP_ALLOW_ENROLLMENT = 7,
	RW_CDPD_OP_CLEAR_FOLLOWUP = 8,
	RW_CDPD_OP_SIGN_OUT_CLEANUP = 9,
} rw_cdpd_op_t;

static inline __attribute__((unused)) bool
rw_proc_is_cdpd_only(const char *proc)
{
	return proc != NULL && strcmp(proc, "cdpd") == 0;
}

/* rw_proc_is_icloud_kc_only() is provided by compat_policy.h */

static inline __attribute__((unused)) bool
rw_cdpd_guard_validate_stat(uint32_t st_mode, int64_t st_size)
{
	if ((st_mode & RW_POSIX_MODE_IFMT) != RW_POSIX_MODE_IFREG) {
		return false;
	}
	if ((st_mode & (RW_POSIX_MODE_IWGRP | RW_POSIX_MODE_IWOTH)) != 0u) {
		return false;
	}
	if (st_size < 0LL || st_size > RW_CDPD_GUARD_MAX_BYTES) {
		return false;
	}
	return true;
}

/*
 * Parse /private/var/db/unixnu-auth/cdpd_guard.txt:
 *   - Default ON (true) when missing/empty/comment-only/unrecognized.
 *   - Explicit "0" / "off" / "false" / "no" (case-insensitive) -> OFF (false).
 *   - Explicit "1" / "on" / "true" / "yes" -> ON (true).
 */
static inline __attribute__((unused)) bool
rw_cdpd_guard_parse_flag(const char *raw, size_t len)
{
	if (raw == NULL || len == 0u) {
		return true;
	}
	size_t s = 0u;
	while (s < len && (raw[s] == ' ' || raw[s] == '\t' || raw[s] == '\r' || raw[s] == '\n')) {
		s++;
	}
	if (s >= len || raw[s] == '#') {
		return true;
	}
	size_t e = s;
	while (e < len && raw[e] != '\r' && raw[e] != '\n' && raw[e] != ' ' && raw[e] != '\t') {
		e++;
	}
	bool val = true;
	if (rw_nac_parse_bool_tok(raw + s, e - s, &val)) {
		return val;
	}
	return true;
}

/*
 * Decide whether cdpd guard should short-circuit an operation:
 *   - Strictly limited to cdpd when guard_enabled == true.
 *   - Interactive state/repair ops (HANDLE_STATE, REPAIR_CDP, REPAIR_PDP) short-circuit
 *     ONLY when has_ui_provider == true; non-interactive (uiProvider == nil) ALWAYS pass through.
 *   - Repair-check / silent-escrow / post-followup / enrollment ops short-circuit to prevent
 *     Octagon interactive prompts and background repair storms.
 *   - Sign-out, cleanup, and clearFollowUp ops NEVER short-circuit.
 */
static inline __attribute__((unused)) bool
rw_cdpd_should_short_circuit(bool is_cdpd, bool guard_enabled, rw_cdpd_op_t op, bool has_ui_provider)
{
	if (!is_cdpd || !guard_enabled) {
		return false;
	}
	switch (op) {
	case RW_CDPD_OP_HANDLE_STATE:
	case RW_CDPD_OP_REPAIR_CDP:
	case RW_CDPD_OP_REPAIR_PDP:
		return has_ui_provider;
	case RW_CDPD_OP_SHOULD_REPAIR:
	case RW_CDPD_OP_SHOULD_AUTH_REPAIR:
	case RW_CDPD_OP_SHOULD_SILENT_ESCROW:
	case RW_CDPD_OP_POST_FOLLOWUP:
	case RW_CDPD_OP_ALLOW_ENROLLMENT:
		return true;
	case RW_CDPD_OP_CLEAR_FOLLOWUP:
	case RW_CDPD_OP_SIGN_OUT_CLEANUP:
	default:
		return false;
	}
}

/*
 * Stage 2D cloudd compatibility helpers (strictly scoped to cloudd only):
 *   1. Dual-persona normalization: maps libredwood26 legacy synthetic persona UUID
 *      (11111111-1111-4111-8111-000000000501) used by group-0 user apps to the real
 *      kernel Personal Persona (queried dynamically from launchPersona/currentPersona/
 *      UMUserPersonaAttributes, fallback FEEDEEEE-DDDD-CCCC-BBBB-0000000001F5) so
 *      CKPersona / CKDAppContainerTuple / CKDAccountStore / _CKPersonasAreEquivalent
 *      never reject MobileNotes & third-party apps with "Invalid persona for container".
 *   2. C2 / CFNetwork HTTP/3 opt-out for icloud-content.com: forces HTTP/2 over TCP
 *      TLSv1.3 (which enjoys PPPoE TCP MSS clamping) on MMCS upload sessions so
 *      nsurlsessiond does not hit the IPv6 PPPoE 1492 B PMTU black hole over UDP/443 QUIC.
 */
#define RW_LEGACY_SYNTH_PERSONA_UUID        "11111111-1111-4111-8111-000000000501"
#define RW_REAL_PERSONAL_PERSONA_FALLBACK   "FEEDEEEE-DDDD-CCCC-BBBB-0000000001F5"

static inline __attribute__((unused)) bool
rw_proc_is_cloudd_only(const char *proc)
{
	return proc != NULL && strcmp(proc, "cloudd") == 0;
}

static inline __attribute__((unused)) bool
rw_cloudd_is_legacy_synth_persona(const char *persona_str)
{
	static const char k_legacy[] = RW_LEGACY_SYNTH_PERSONA_UUID;
	if (persona_str == NULL) {
		return false;
	}
	size_t n = strlen(persona_str);
	if (n != sizeof(k_legacy) - 1u) {
		return false;
	}
	return rw_dd_str_eq_ci(persona_str, k_legacy);
}

static inline __attribute__((unused)) bool
rw_cloudd_normalize_persona_str(
    const char *in_persona,
    const char *real_personal,
    char *out,
    size_t cap)
{
	if (out != NULL && cap > 0u) {
		out[0] = '\0';
	}
	if (!rw_cloudd_is_legacy_synth_persona(in_persona) || out == NULL || cap == 0u) {
		return false;
	}
	const char *target = RW_REAL_PERSONAL_PERSONA_FALLBACK;
	if (real_personal != NULL && real_personal[0] != '\0' &&
	    !rw_cloudd_is_legacy_synth_persona(real_personal)) {
		target = real_personal;
	}
	size_t tlen = strlen(target);
	if (tlen == 0u || tlen >= cap) {
		out[0] = '\0';
		return false;
	}
	memcpy(out, target, tlen + 1u);
	return true;
}

static inline __attribute__((unused)) bool
rw_cloudd_host_should_disable_http3(const char *host)
{
	static const char k_suffix[] = "icloud-content.com";
	const size_t k_suf_len = sizeof(k_suffix) - 1u;
	if (host == NULL || host[0] == '\0') {
		return false;
	}
	size_t len = strlen(host);
	if (len > 255u) {
		return false;
	}
	/* Trim at most one trailing FQDN dot. */
	if (len > 0u && host[len - 1u] == '.') {
		len--;
	}
	if (len < k_suf_len) {
		return false;
	}
	/* Reject leading dot, double dots, or non-hostname delimiters. */
	if (host[0] == '.') {
		return false;
	}
	for (size_t i = 0u; i < len; i++) {
		unsigned char c = (unsigned char)host[i];
		bool ok = (c >= 'a' && c <= 'z') ||
		          (c >= 'A' && c <= 'Z') ||
		          (c >= '0' && c <= '9') ||
		          c == '-' || c == '.';
		if (!ok) {
			return false;
		}
		if (c == '.' && i + 1u < len && host[i + 1u] == '.') {
			return false;
		}
	}
	if (len >= k_suf_len + 3u &&
	    host[len - 3u] == '.' &&
	    rw_dd_ascii_tolower((unsigned char)host[len - 2u]) == 'c' &&
	    rw_dd_ascii_tolower((unsigned char)host[len - 1u]) == 'n') {
		len -= 3u;
	}
	size_t off = len - k_suf_len;
	for (size_t i = 0u; i < k_suf_len; i++) {
		if (rw_dd_ascii_tolower((unsigned char)host[off + i]) != (unsigned char)k_suffix[i]) {
			return false;
		}
	}
	if (off == 0u) {
		return true;
	}
	return host[off - 1u] == '.';
}

/*
 * Parse C2RequestOptions sessionConfigurationName ("route=<host>:outOfProcess=T:...")
 * and match only the route host against icloud-content.com.
 */
static inline __attribute__((unused)) bool
rw_cloudd_c2_cfg_name_should_disable_http3(const char *cfg_name)
{
	if (cfg_name == NULL || cfg_name[0] == '\0') {
		return false;
	}
	const char *p = cfg_name;
	while (*p != '\0') {
		if ((p == cfg_name || p[-1] == ':' || p[-1] == ';') &&
		    rw_dd_has_prefix_ci(p, "route=")) {
			const char *h = p + 6;
			size_t hlen = 0u;
			while (h[hlen] != '\0' && h[hlen] != ':' && h[hlen] != ';') {
				if (hlen >= 255u) {
					return false;
				}
				hlen++;
			}
			if (hlen > 0u) {
				char host_buf[256];
				memcpy(host_buf, h, hlen);
				host_buf[hlen] = '\0';
				if (rw_cloudd_host_should_disable_http3(host_buf)) {
					return true;
				}
			}
			p = h + hlen;
			continue;
		}
		p++;
	}
	return false;
}

static inline __attribute__((unused)) bool
rw_cloudd_image_wants_rehook(const char *base)
{
	if (base == NULL || base[0] == '\0') {
		return false;
	}
	return strcmp(base, "CloudKit") == 0 ||
	       strcmp(base, "CloudKitDaemon") == 0 ||
	       strcmp(base, "C2") == 0 ||
	       strcmp(base, "UserManagement") == 0;
}

/*
 * Stage 3 native standalone apsd P12 client identity helpers (strictly apsd only).
 * Loads an on-device PKCS#12 push activation identity (cert + RSA private key) into
 * memory via SecPKCS12Import so 23G90 apsd connects directly to courier.push.apple.com:5223
 * without a VM forwarding daemon and without SEP/BAA hardware attestation.
 */
#define RW_APSD_IDENTITY_P12_PRIMARY   "/private/var/db/unixnu-auth/apns_identity.p12"
#define RW_APSD_IDENTITY_P12_FALLBACK  "/private/var/mobile/Library/ApplePushService/apns_identity.p12"
#define RW_APSD_IDENTITY_PASS_PRIMARY  "/private/var/db/unixnu-auth/apns_identity.pass"
#define RW_APSD_IDENTITY_PASS_FALLBACK "/private/var/mobile/Library/ApplePushService/apns_identity.pass"
#define RW_APSD_P12_MIN_BYTES          128LL
#define RW_APSD_P12_MAX_BYTES          65536LL
#define RW_APSD_PASS_MAX_BYTES         256LL
#define RW_APSD_RETRY_TTL_MS           5000LL

static inline __attribute__((unused)) bool
rw_proc_is_apsd_only(const char *proc)
{
	return proc != NULL && strcmp(proc, "apsd") == 0;
}

static inline __attribute__((unused)) bool
rw_apsd_p12_validate_stat(uint32_t st_mode, int64_t st_size)
{
	if ((st_mode & RW_POSIX_MODE_IFMT) != RW_POSIX_MODE_IFREG) {
		return false;
	}
	/* Reject group-writable, world-readable, or world-writable private-key P12 files. */
	if ((st_mode & (RW_POSIX_MODE_IWGRP | RW_POSIX_MODE_IROTH | RW_POSIX_MODE_IWOTH)) != 0u) {
		return false;
	}
	if (st_size < RW_APSD_P12_MIN_BYTES || st_size > RW_APSD_P12_MAX_BYTES) {
		return false;
	}
	return true;
}

static inline __attribute__((unused)) bool
rw_apsd_pass_validate_stat(uint32_t st_mode, int64_t st_size)
{
	if ((st_mode & RW_POSIX_MODE_IFMT) != RW_POSIX_MODE_IFREG) {
		return false;
	}
	if ((st_mode & (RW_POSIX_MODE_IWGRP | RW_POSIX_MODE_IROTH | RW_POSIX_MODE_IWOTH)) != 0u) {
		return false;
	}
	if (st_size < 0LL || st_size > RW_APSD_PASS_MAX_BYTES) {
		return false;
	}
	return true;
}

/*
 * Parse optional single-line PKCS#12 passphrase file (empty passphrase allowed).
 * Strips at most one trailing LF or CRLF; rejects embedded NUL/CR/LF or overflow.
 */
static inline __attribute__((unused)) bool
rw_apsd_parse_passphrase(const char *raw, size_t len, char *out, size_t cap)
{
	if (out != NULL && cap > 0u) {
		out[0] = '\0';
	}
	if (out == NULL || cap == 0u) {
		return false;
	}
	if (raw == NULL || len == 0u) {
		return true;
	}
	size_t n = len;
	if (n > 0u && raw[n - 1u] == '\n') {
		n--;
		if (n > 0u && raw[n - 1u] == '\r') {
			n--;
		}
	}
	if (n >= cap) {
		out[0] = '\0';
		return false;
	}
	for (size_t i = 0u; i < n; i++) {
		if (raw[i] == '\0' || raw[i] == '\r' || raw[i] == '\n') {
			out[0] = '\0';
			return false;
		}
		out[i] = raw[i];
	}
	out[n] = '\0';
	return true;
}

static inline __attribute__((unused)) bool
rw_apsd_should_override_identity(bool is_apsd, bool has_loaded_identity)
{
	return is_apsd && has_loaded_identity;
}

/*
 * GSA GsService2 identity alignment & Anisette reprovision helpers.
 * Strictly scopes Mac OS X provisioning Client-Info / Device-Id alignment to
 * https://gsa.apple.com/grandslam/... inside akd while keeping native iOS headers
 * intact for AppStore, appstored, and setup.icloud.com.
 */
static inline __attribute__((unused)) bool
rw_url_is_gsa_host(const char *url)
{
	if (url == NULL || url[0] == '\0') {
		return false;
	}
	size_t len = 0u;
	for (; url[len] != '\0'; len++) {
		unsigned char c = (unsigned char)url[len];
		if (len >= 2048u || c <= 0x20u || c >= 0x7fu || c == '\\' || c == '@' || c == '#') {
			return false;
		}
	}
	static const char k_scheme[] = "https://";
	const size_t slen = sizeof(k_scheme) - 1u;
	if (len < slen + 13u) {
		return false;
	}
	for (size_t i = 0u; i < slen; i++) {
		if (rw_dd_ascii_tolower((unsigned char)url[i]) != (unsigned char)k_scheme[i]) {
			return false;
		}
	}
	const char *p = url + slen;
	static const char *const k_hosts[] = { "gsa.apple.com", "gsas.apple.com", "idmsa.apple.com" };
	bool host_ok = false;
	for (size_t hi = 0u; hi < sizeof(k_hosts) / sizeof(k_hosts[0]); hi++) {
		size_t hlen = strlen(k_hosts[hi]);
		if (len < slen + hlen) {
			continue;
		}
		bool eq = true;
		for (size_t i = 0u; i < hlen; i++) {
			if (rw_dd_ascii_tolower((unsigned char)p[i]) != (unsigned char)k_hosts[hi][i]) {
				eq = false;
				break;
			}
		}
		if (eq) {
			const char *after = p + hlen;
			if (after[0] == ':' && after[1] == '4' && after[2] == '4' && after[3] == '3') {
				after += 4;
			}
			if (after[0] == '/' || after[0] == '?' || after[0] == '\0') {
				host_ok = true;
				break;
			}
		}
	}
	return host_ok;
}

static inline __attribute__((unused)) const char *
rw_gsa_safe_op_name(const char *op)
{
	if (op == NULL || op[0] == '\0') {
		return "none";
	}
	static const char *const k_ops[] = {
		"init", "complete", "apptokens", "fetch", "rc", "validate", "lookup", "teardown",
	};
	for (size_t i = 0u; i < sizeof(k_ops) / sizeof(k_ops[0]); i++) {
		if (strcmp(op, k_ops[i]) == 0) {
			return k_ops[i];
		}
	}
	return "other";
}

static inline __attribute__((unused)) void
rw_gsa_format_safe_path(const char *url, char *out, size_t cap)
{
	if (out == NULL || cap == 0u) {
		return;
	}
	out[0] = '\0';
	if (url == NULL || url[0] == '\0') {
		return;
	}
	const char *p = strstr(url, "://");
	p = (p != NULL) ? (p + 3) : url;
	size_t n = 0u;
	size_t lim = cap - 1u;
	if (lim > 96u) {
		lim = 96u;
	}
	while (*p != '\0' && *p != '?' && *p != '#' && n < lim) {
		unsigned char c = (unsigned char)*p;
		if (c <= 0x20u || c >= 0x7fu) {
			break;
		}
		out[n++] = (char)c;
		p++;
	}
	out[n] = '\0';
	/* Strip trailing altDSID path segment on /lookup/v2/<altDSID> to preserve zero-PII logs. */
	char *lv2 = strstr(out, "/lookup/v2/");
	if (lv2 != NULL) {
		lv2[10] = '\0';
		return;
	}
	/* Redact any path segment carrying an email, >=7-digit DSID, or UUID/long hex ID. */
	char *slash = strchr(out, '/');
	if (slash == NULL) {
		return;
	}
	char cleaned[104];
	size_t w = (size_t)(slash - out);
	if (w >= sizeof(cleaned) - 1u) {
		return;
	}
	memcpy(cleaned, out, w);
	const char *seg = slash;
	while (*seg != '\0' && w + 1u < sizeof(cleaned)) {
		if (*seg == '/') {
			cleaned[w++] = *seg++;
			continue;
		}
		const char *end = seg;
		bool has_at = false;
		size_t digs = 0u;
		size_t hex_chars = 0u;
		bool all_hex_dash = true;
		while (*end != '\0' && *end != '/') {
			unsigned char ch = (unsigned char)*end;
			if (ch == '@') {
				has_at = true;
			}
			if (ch >= '0' && ch <= '9') {
				digs++;
				hex_chars++;
			} else if ((ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F')) {
				hex_chars++;
			} else if (ch != '-') {
				all_hex_dash = false;
			}
			end++;
		}
		size_t slen = (size_t)(end - seg);
		bool redact = has_at || digs >= 7u || (all_hex_dash && hex_chars >= 12u);
		if (redact) {
			if (w + 1u < sizeof(cleaned)) {
				cleaned[w++] = '*';
			}
		} else {
			for (size_t k = 0u; k < slen && w + 1u < sizeof(cleaned); k++) {
				cleaned[w++] = seg[k];
			}
		}
		seg = end;
	}
	cleaned[w] = '\0';
	size_t out_n = w < lim ? w : lim;
	memcpy(out, cleaned, out_n);
	out[out_n] = '\0';
}

static inline __attribute__((unused)) bool
rw_proc_wants_aa_login_delegates_align(const char *proc)
{
	if (proc == NULL || proc[0] == '\0') {
		return false;
	}
	return strcmp(proc, "accountsd") == 0 ||
	       strcmp(proc, "appleaccountd") == 0 ||
	       strcmp(proc, "Preferences") == 0;
}

static inline __attribute__((unused)) bool
rw_proc_wants_icloud_identity_align(const char *proc)
{
	if (proc == NULL || proc[0] == '\0') {
		return false;
	}
	return strcmp(proc, "accountsd") == 0 ||
	       strcmp(proc, "appleaccountd") == 0 ||
	       strcmp(proc, "Preferences") == 0 ||
	       strcmp(proc, "ind") == 0 ||
	       strcmp(proc, "familycircled") == 0 ||
	       strcmp(proc, "cloudd") == 0;
}

/*
 * Strict HTTPS-only matcher for *.icloud.com (and exact icloud.com).
 * Rejects non-HTTPS, credentials, control/whitespace, double dots, invalid DNS
 * labels, and lookalike suffixes like evilicloud.com or apple.com.
 */
static inline __attribute__((unused)) bool
rw_url_is_icloud_host(const char *url)
{
	if (url == NULL || url[0] == '\0') {
		return false;
	}
	static const char k_https[] = "https://";
	const size_t slen = sizeof(k_https) - 1u;
	for (size_t i = 0u; i < slen; i++) {
		if (url[i] == '\0' ||
		    rw_dd_ascii_tolower((unsigned char)url[i]) != (unsigned char)k_https[i]) {
			return false;
		}
	}
	const char *p = url + slen;
	size_t hlen = 0u;
	char host[128];
	while (p[hlen] != '\0' && p[hlen] != '/' && p[hlen] != '?' && p[hlen] != ':') {
		unsigned char c = (unsigned char)p[hlen];
		if (hlen + 1u >= sizeof(host)) {
			return false;
		}
		bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
		          (c >= '0' && c <= '9') || c == '.' || c == '-';
		if (!ok) {
			return false;
		}
		host[hlen++] = (char)rw_dd_ascii_tolower(c);
	}
	host[hlen] = '\0';
	if (hlen < 10u || host[0] == '.' || host[0] == '-' ||
	    host[hlen - 1u] == '.' || host[hlen - 1u] == '-') {
		return false;
	}
	for (size_t i = 1u; i < hlen; i++) {
		if (host[i] == '.' && host[i - 1u] == '.') {
			return false;
		}
	}
	const char *rest = p + hlen;
	if (rest[0] == ':') {
		if (strncmp(rest, ":443", 4u) != 0) {
			return false;
		}
		rest += 4;
	}
	if (rest[0] != '\0' && rest[0] != '/' && rest[0] != '?') {
		return false;
	}
	for (size_t i = 0u; rest[i] != '\0'; i++) {
		unsigned char c = (unsigned char)rest[i];
		if (i >= 2048u || c <= 0x20u || c >= 0x7fu || c == '\\' || c == '#') {
			return false;
		}
	}
	if (strcmp(host, "icloud.com") == 0 || strcmp(host, "icloud.com.cn") == 0) {
		return true;
	}
	static const char k_suf[] = ".icloud.com";
	static const char k_suf_cn[] = ".icloud.com.cn";
	const size_t suflen = sizeof(k_suf) - 1u;
	const size_t suflen_cn = sizeof(k_suf_cn) - 1u;
	return (hlen > suflen && strcmp(host + (hlen - suflen), k_suf) == 0) ||
	       (hlen > suflen_cn && strcmp(host + (hlen - suflen_cn), k_suf_cn) == 0);
}

static inline __attribute__((unused)) bool
rw_url_is_aa_login_delegates(const char *url)
{
	if (url == NULL || url[0] == '\0') {
		return false;
	}
	size_t len = 0u;
	for (; url[len] != '\0'; len++) {
		unsigned char c = (unsigned char)url[len];
		if (len >= 2048u || c <= 0x20u || c >= 0x7fu || c == '\\' || c == '@' || c == '#') {
			return false;
		}
	}
	static const char k_pfx[] = "https://setup.icloud.com";
	const size_t plen = sizeof(k_pfx) - 1u;
	if (len < plen + 30u) {
		return false;
	}
	for (size_t i = 0u; i < plen; i++) {
		if (rw_dd_ascii_tolower((unsigned char)url[i]) != (unsigned char)k_pfx[i]) {
			return false;
		}
	}
	const char *p = url + plen;
	if (p[0] == '.' && rw_dd_ascii_tolower((unsigned char)p[1]) == 'c' && rw_dd_ascii_tolower((unsigned char)p[2]) == 'n') {
		p += 3;
	}
	if (p[0] == ':' && p[1] == '4' && p[2] == '4' && p[3] == '3') {
		p += 4;
	}
	static const char k_path[] = "/setup/iosbuddy/loginDelegates";
	const size_t path_len = sizeof(k_path) - 1u;
	if (strncmp(p, k_path, path_len) != 0) {
		return false;
	}
	return p[path_len] == '\0' || p[path_len] == '?' || p[path_len] == '/';
}

static inline __attribute__((unused)) bool
rw_url_is_aa_signin_login(const char *url)
{
	if (url == NULL || url[0] == '\0') {
		return false;
	}
	size_t len = 0u;
	for (; url[len] != '\0'; len++) {
		unsigned char c = (unsigned char)url[len];
		if (len >= 2048u || c <= 0x20u || c >= 0x7fu || c == '\\' || c == '@' || c == '#') {
			return false;
		}
	}
	static const char k_pfx[] = "https://setup.icloud.com";
	const size_t plen = sizeof(k_pfx) - 1u;
	if (len < plen + 22u) {
		return false;
	}
	for (size_t i = 0u; i < plen; i++) {
		if (rw_dd_ascii_tolower((unsigned char)url[i]) != (unsigned char)k_pfx[i]) {
			return false;
		}
	}
	const char *p = url + plen;
	if (p[0] == '.' && rw_dd_ascii_tolower((unsigned char)p[1]) == 'c' && rw_dd_ascii_tolower((unsigned char)p[2]) == 'n') {
		p += 3;
	}
	if (p[0] == ':' && p[1] == '4' && p[2] == '4' && p[3] == '3') {
		p += 4;
	}
	static const char k_path[] = "/setup/signin/v2/login";
	const size_t path_len = sizeof(k_path) - 1u;
	if (strncmp(p, k_path, path_len) != 0) {
		return false;
	}
	return p[path_len] == '\0' || p[path_len] == '?' || p[path_len] == '/';
}

static inline __attribute__((unused)) bool
rw_url_is_aa_login_or_create(const char *url)
{
	if (url == NULL || url[0] == '\0') {
		return false;
	}
	size_t len = 0u;
	for (; url[len] != '\0'; len++) {
		unsigned char c = (unsigned char)url[len];
		if (len >= 2048u || c <= 0x20u || c >= 0x7fu || c == '\\' || c == '@' || c == '#') {
			return false;
		}
	}
	static const char k_pfx[] = "https://setup.icloud.com";
	const size_t plen = sizeof(k_pfx) - 1u;
	if (len < plen + 29u) {
		return false;
	}
	for (size_t i = 0u; i < plen; i++) {
		if (rw_dd_ascii_tolower((unsigned char)url[i]) != (unsigned char)k_pfx[i]) {
			return false;
		}
	}
	const char *p = url + plen;
	if (p[0] == '.' && rw_dd_ascii_tolower((unsigned char)p[1]) == 'c' && rw_dd_ascii_tolower((unsigned char)p[2]) == 'n') {
		p += 3;
	}
	if (p[0] == ':' && p[1] == '4' && p[2] == '4' && p[3] == '3') {
		p += 4;
	}
	static const char k_path[] = "/setup/login_or_create_account";
	const size_t path_len = sizeof(k_path) - 1u;
	if (strncmp(p, k_path, path_len) != 0) {
		return false;
	}
	return p[path_len] == '\0' || p[path_len] == '?' || p[path_len] == '/';
}

static inline __attribute__((unused)) bool
rw_url_is_aa_token_exchange(const char *url)
{
	return rw_url_is_aa_login_delegates(url) ||
	       rw_url_is_aa_signin_login(url) ||
	       rw_url_is_aa_login_or_create(url);
}

static inline __attribute__((unused)) const char *
rw_aa_login_safe_endpoint(const char *url)
{
	if (url == NULL || url[0] == '\0') {
		return "none";
	}
	static const char k_pfx[] = "https://setup.icloud.com";
	const size_t plen = sizeof(k_pfx) - 1u;
	for (size_t i = 0u; i < plen; i++) {
		if (url[i] == '\0' ||
		    rw_dd_ascii_tolower((unsigned char)url[i]) != (unsigned char)k_pfx[i]) {
			return "other";
		}
	}
	const char *path = url + plen;
	if (path[0] == '.' && rw_dd_ascii_tolower((unsigned char)path[1]) == 'c' &&
	    rw_dd_ascii_tolower((unsigned char)path[2]) == 'n') {
		path += 3;
	}
	if (path[0] != '/') {
		return "other";
	}
	path++;
	if (strncmp(path, "setup/signin/v2/login", 21u) == 0 &&
	    (path[21] == '\0' || path[21] == '?' || path[21] == '/')) {
		return "signin_v2_login";
	}
	if (strncmp(path, "setup/iosbuddy/loginDelegates", 29u) == 0 &&
	    (path[29] == '\0' || path[29] == '?' || path[29] == '/')) {
		return "loginDelegates";
	}
	if (strncmp(path, "setup/login_or_create_account", 29u) == 0 &&
	    (path[29] == '\0' || path[29] == '?' || path[29] == '/')) {
		return "login_or_create";
	}
	if (strncmp(path, "setup/register/", 15u) == 0) {
		return "register";
	}
	return "other";
}

/*
 * Strict zero-PII diagnostic text sanitizer for AppleAccount HTTP error bodies/messages.
 * Replaces any email-like token ('@'), long digit run (>=7 digits), or long opaque
 * alnum/hex/base64 token (>=20 chars) with '*', collapses whitespace, and caps output.
 */
static inline __attribute__((unused)) void
rw_aa_sanitize_diag_text(const char *in, size_t in_len, char *out, size_t cap)
{
	if (out == NULL || cap == 0u) {
		return;
	}
	out[0] = '\0';
	if (in == NULL || in_len == 0u || cap < 2u) {
		return;
	}
	size_t w = 0u;
	size_t i = 0u;
	bool prev_sp = true;
	while (i < in_len && w + 1u < cap) {
		unsigned char c = (unsigned char)in[i];
		if (c == '\0') {
			break;
		}
		if (c <= 0x20u || c >= 0x7fu) {
			if (!prev_sp && w + 1u < cap) {
				out[w++] = ' ';
				prev_sp = true;
			}
			i++;
			continue;
		}
		/* Scan contiguous non-whitespace word to check for email / long ID / token */
		size_t ws = i;
		bool has_at = false;
		size_t max_dig = 0u;
		size_t cur_dig = 0u;
		size_t max_tok = 0u;
		size_t cur_tok = 0u;
		while (i < in_len) {
			unsigned char ch = (unsigned char)in[i];
			if (ch <= 0x20u || ch >= 0x7fu) {
				break;
			}
			if (ch == '@') {
				has_at = true;
			}
			if (ch >= '0' && ch <= '9') {
				cur_dig++;
				if (cur_dig > max_dig) {
					max_dig = cur_dig;
				}
			} else {
				cur_dig = 0u;
			}
			bool is_tok = (ch >= '0' && ch <= '9') ||
			    (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
			    ch == '+' || ch == '/' || ch == '=' || ch == '_' || ch == '-';
			if (is_tok) {
				cur_tok++;
				if (cur_tok > max_tok) {
					max_tok = cur_tok;
				}
			} else {
				cur_tok = 0u;
			}
			i++;
		}
		size_t wlen = i - ws;
		if (has_at || max_dig >= 7u || max_tok >= 20u) {
			if (w + 1u < cap) {
				out[w++] = '*';
				prev_sp = false;
			}
		} else {
			for (size_t k = 0u; k < wlen && w + 1u < cap; k++) {
				char ch = in[ws + k];
				if (ch == '<' || ch == '>' || ch == '"' || ch == '\'') {
					ch = ' ';
				}
				if (ch == ' ') {
					if (!prev_sp) {
						out[w++] = ' ';
						prev_sp = true;
					}
				} else {
					out[w++] = ch;
					prev_sp = false;
				}
			}
		}
	}
	while (w > 0u && out[w - 1u] == ' ') {
		w--;
	}
	out[w] = '\0';
}

/*
 * Irreversible 24-bit FNV-1a token fingerprint (6 hex chars) strictly for zero-PII
 * change/equality tracking across loginDelegates / signin/v2/login / cloudd / Quota.
 */
static inline __attribute__((unused)) uint32_t
rw_diag_fnv24(const char *s, size_t n)
{
	if (s == NULL || n == 0u) {
		return 0u;
	}
	uint32_t h = 2166136261u;
	for (size_t i = 0u; i < n; i++) {
		h ^= (uint8_t)s[i];
		h *= 16777619u;
	}
	h = (h ^ (h >> 24)) & 0x00ffffffu;
	return h == 0u ? 1u : h;
}

#define RW_AK_PUSH_CMD_LOGIN_CODE 100ULL /* 0x64: AKPushMessageCommandShowLoginCode -> ADIGenerateOTPCode */

static inline __attribute__((unused)) bool
rw_ak_push_should_suppress_cmd(bool anisette_enabled, uint64_t cmd)
{
	return anisette_enabled && cmd == RW_AK_PUSH_CMD_LOGIN_CODE;
}

static inline __attribute__((unused)) bool
rw_url_is_gsa_grandslam(const char *url)
{
	if (url == NULL || url[0] == '\0') {
		return false;
	}
	size_t len = 0u;
	for (; url[len] != '\0'; len++) {
		unsigned char c = (unsigned char)url[len];
		if (len >= 2048u || c <= 0x20u || c >= 0x7fu || c == '\\' || c == '@' || c == '#') {
			return false;
		}
	}
	static const char k_scheme[] = "https://";
	static const char k_host[] = "gsa.apple.com";
	const size_t slen = sizeof(k_scheme) - 1u;
	const size_t hlen = sizeof(k_host) - 1u;
	if (len < slen + hlen + 10u) {
		return false;
	}
	for (size_t i = 0u; i < slen; i++) {
		if (rw_dd_ascii_tolower((unsigned char)url[i]) != (unsigned char)k_scheme[i]) {
			return false;
		}
	}
	const char *p = url + slen;
	for (size_t i = 0u; i < hlen; i++) {
		if (rw_dd_ascii_tolower((unsigned char)p[i]) != (unsigned char)k_host[i]) {
			return false;
		}
	}
	p += hlen;
	if (p[0] == ':' && p[1] == '4' && p[2] == '4' && p[3] == '3') {
		p += 4;
	}
	if (strncmp(p, "/grandslam", 10u) != 0) {
		return false;
	}
	return p[10] == '/' || p[10] == '?' || p[10] == '\0';
}

static inline __attribute__((unused)) bool
rw_gsa_prov_headers_valid(const char *ci, const char *did)
{
	if (ci == NULL || did == NULL || ci[0] == '\0' || did[0] == '\0') {
		return false;
	}
	size_t ci_len = 0u;
	for (; ci[ci_len] != '\0'; ci_len++) {
		unsigned char c = (unsigned char)ci[ci_len];
		if (ci_len >= 256u || c < 0x20u || c >= 0x7fu) {
			return false;
		}
	}
	if (strstr(ci, "<macOS;") != NULL) {
		return false;
	}
	size_t did_len = 0u;
	for (; did[did_len] != '\0'; did_len++) {
		unsigned char c = (unsigned char)did[did_len];
		if (did_len >= 128u || c <= 0x20u || c >= 0x7fu) {
			return false;
		}
	}
	return true;
}

static inline __attribute__((unused)) bool
rw_hdr_is_redwood_internal(const char *key)
{
	static const char k_pfx[] = "x-redwood-";
	if (key == NULL) {
		return false;
	}
	for (size_t i = 0u; i < sizeof(k_pfx) - 1u; i++) {
		if (key[i] == '\0' || rw_dd_ascii_tolower((unsigned char)key[i]) != (unsigned char)k_pfx[i]) {
			return false;
		}
	}
	return true;
}

static inline __attribute__((unused)) bool
rw_anisette_reprov_cooldown_allow(int64_t now_ms, int64_t last_ms, int64_t cooldown_ms)
{
	if (cooldown_ms <= 0LL || last_ms <= 0LL || now_ms < last_ms) {
		return true;
	}
	return (now_ms - last_ms) >= cooldown_ms;
}
/* END RW_V54_AUTH_LOGIC */

#define RW_STORE_CONSOLE_LOG_PRIMARY "/private/var/tmp/store_console.log"
#define RW_STORE_CONSOLE_LOG_FALLBACK "/private/var/mobile/Library/Caches/com.apple.appstored/unixnu_store.log"

static int64_t
rw_store_log_get_boot_sec(void)
{
	int mib[2] = { CTL_KERN, KERN_BOOTTIME };
	struct timeval bt;
	size_t sz = sizeof(bt);
	memset(&bt, 0, sizeof(bt));
	if (sysctl(mib, 2, &bt, &sz, NULL, 0) == 0 && bt.tv_sec > 0) {
		return (int64_t)bt.tv_sec;
	}
	return 0;
}

static int
rw_open_retry(const char *path, int flags, mode_t mode)
{
	int fd;
	do {
		fd = open(path, flags, mode);
	} while (fd < 0 && errno == EINTR);
	return fd;
}

static void
rw_store_log_reset_on_boot(void)
{
	if (!g_is_appstored) {
		return;
	}
	static const char *const k_paths[2] = {
		RW_STORE_CONSOLE_LOG_PRIMARY,
		RW_STORE_CONSOLE_LOG_FALLBACK,
	};
	int64_t boot_sec = rw_store_log_get_boot_sec();
	for (size_t i = 0u; i < 2u; i++) {
		/* Open without O_TRUNC first, validate regular file via fstat(fd), then ftruncate(fd, 0). */
		int fd = rw_open_retry(k_paths[i],
		    O_WRONLY | O_CREAT | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0644);
		if (fd >= 0) {
			struct stat fst;
			bool ok = (fstat(fd, &fst) == 0 && S_ISREG(fst.st_mode));
			if (ok) {
				size_t cur_sz = (fst.st_size > 0) ? (size_t)fst.st_size : 0u;
				bool need_trunc = rw_store_log_should_reset_on_init(true,
				    (int64_t)fst.st_mtime, boot_sec, cur_sz, RW_STORE_LOG_MAX_BYTES);
				if (need_trunc) {
					(void)ftruncate(fd, 0);
				}
			}
			close(fd);
			if (ok) {
				return;
			}
		}
	}
}

static pthread_mutex_t g_store_log_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t g_boot_summary_mu = PTHREAD_MUTEX_INITIALIZER;
static rw_store_boot_summary_t g_boot_summary;
static bool g_store_verbose = false;

static void
rw_record_boot_hooks(rw_store_hook_group_t grp, int cnt)
{
	if (cnt <= 0) {
		return;
	}
	pthread_mutex_lock(&g_boot_summary_mu);
	rw_store_boot_summary_record(&g_boot_summary, grp, cnt);
	pthread_mutex_unlock(&g_boot_summary_mu);
}

static size_t
rw_format_boot_hooks(char *out, size_t cap)
{
	pthread_mutex_lock(&g_boot_summary_mu);
	size_t n = rw_store_boot_summary_format(&g_boot_summary, out, cap);
	pthread_mutex_unlock(&g_boot_summary_mu);
	return n;
}

static int64_t
rw_monotonic_ms(void)
{
	struct timespec ts;
	if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0) {
		return (int64_t)ts.tv_sec * 1000LL + (int64_t)(ts.tv_nsec / 1000000L);
	}
	struct timeval tv;
	gettimeofday(&tv, NULL);
	return (int64_t)tv.tv_sec * 1000LL + (int64_t)(tv.tv_usec / 1000L);
}

static void
rw_write_all_fd(int fd, const void *buf, size_t len)
{
	const uint8_t *p = (const uint8_t *)buf;
	size_t off = 0u;
	while (off < len) {
		ssize_t nw = write(fd, p + off, len - off);
		if (nw < 0 && errno == EINTR) {
			continue;
		}
		if (nw <= 0) {
			break;
		}
		off += (size_t)nw;
	}
}

static void
rw_log_tee_appstored(const char *line, size_t len)
{
	if (!g_is_appstored || line == NULL || len == 0u) {
		return;
	}
	if (len > RW_STORE_LOG_MAX_BYTES) {
		len = RW_STORE_LOG_MAX_BYTES;
	}
	static const char *const k_paths[2] = {
		RW_STORE_CONSOLE_LOG_PRIMARY,
		RW_STORE_CONSOLE_LOG_FALLBACK,
	};
	pthread_mutex_lock(&g_store_log_mu);
	for (size_t i = 0u; i < 2u; i++) {
		int fd = rw_open_retry(k_paths[i], O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK, 0644);
		if (fd < 0) {
			continue;
		}
		struct stat st;
		if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0) {
			close(fd);
			continue;
		}
		size_t cur_sz = (size_t)st.st_size;
		rw_store_log_action_t act = rw_store_log_plan_write(true, cur_sz, len, RW_STORE_LOG_MAX_BYTES);
		if (act == RW_STORE_LOG_APPEND) {
			if (lseek(fd, 0, SEEK_END) >= 0) {
				rw_write_all_fd(fd, line, len);
			}
		} else if (act == RW_STORE_LOG_ROTATE_KEEP_TAIL) {
			size_t keep_cap = (len < RW_STORE_LOG_TAIL_KEEP_BYTES)
			    ? (RW_STORE_LOG_TAIL_KEEP_BYTES - len) : 0u;
			size_t read_sz = (cur_sz <= RW_STORE_LOG_MAX_BYTES) ? cur_sz : RW_STORE_LOG_MAX_BYTES;
			off_t read_off = (off_t)(cur_sz - read_sz);
			size_t kept_len = 0u;
			if (keep_cap > 0u && read_sz > 0u) {
				uint8_t *tmp = (uint8_t *)malloc(read_sz);
				if (tmp != NULL) {
					size_t got = 0u;
					while (got < read_sz) {
						ssize_t nr = pread(fd, tmp + got, read_sz - got, read_off + (off_t)got);
						if (nr < 0 && errno == EINTR) continue;
						if (nr <= 0) break;
						got += (size_t)nr;
					}
					if (got > 0u) {
						size_t tail_off = rw_store_log_tail_offset(tmp, got, keep_cap);
						size_t tail_len = got - tail_off;
						size_t written = 0u;
						while (written < tail_len) {
							ssize_t nw = pwrite(fd, tmp + tail_off + written,
							    tail_len - written, (off_t)written);
							if (nw < 0 && errno == EINTR) continue;
							if (nw <= 0) break;
							written += (size_t)nw;
						}
						if (written == tail_len) {
							kept_len = tail_len;
						}
					}
					free(tmp);
				}
			}
			if (ftruncate(fd, (off_t)kept_len) != 0) {
				(void)ftruncate(fd, 0);
				kept_len = 0u;
			}
			if (lseek(fd, (off_t)kept_len, SEEK_SET) >= 0) {
				rw_write_all_fd(fd, line, len);
			}
		}
		close(fd);
		pthread_mutex_unlock(&g_store_log_mu);
		return;
	}
	pthread_mutex_unlock(&g_store_log_mu);
}

static os_log_t
rw_os_log_handle(void)
{
	static os_log_t s_log = NULL;
	static dispatch_once_t onceToken;
	dispatch_once(&onceToken, ^{
		s_log = os_log_create("org.unixnu.apple-auth-store", "compat");
	});
	return s_log != NULL ? s_log : OS_LOG_DEFAULT;
}

static dispatch_queue_t
rw_rehook_queue(void)
{
	static dispatch_queue_t s_q = nil;
	static dispatch_once_t onceToken;
	dispatch_once(&onceToken, ^{
		s_q = dispatch_queue_create("org.unixnu.apple-auth-store.rehook", DISPATCH_QUEUE_SERIAL);
	});
	return s_q;
}

static void
rw_log(const char *fmt, ...)
{
	char line[1024];
	va_list ap;
	int n;

	va_start(ap, fmt);
	n = vsnprintf(line, sizeof(line), fmt, ap);
	va_end(ap);
	if (n <= 0) {
		return;
	}
	if (n > (int)sizeof(line) - 1) {
		n = (int)sizeof(line) - 1;
	}
	size_t msg_len = (size_t)n;
	while (msg_len > 0u && (line[msg_len - 1u] == '\n' || line[msg_len - 1u] == '\r')) {
		msg_len--;
	}
	if (msg_len > 0u) {
		char saved = line[msg_len];
		line[msg_len] = '\0';
		os_log_with_type(rw_os_log_handle(), OS_LOG_TYPE_DEFAULT, "%{public}s", line);
		line[msg_len] = saved;
	}
	if (g_is_appstored) {
		if (line[n - 1] != '\n') {
			if (n >= (int)sizeof(line) - 1) {
				line[n - 1] = '\n';
			} else {
				line[n++] = '\n';
				line[n] = '\0';
			}
		}
		rw_log_tee_appstored(line, (size_t)n);
	}
}

static bool
rw_hook_method(const char *cls_name, const char *sel_name, bool is_class_method, IMP replacement, IMP *orig_out)
{
	if (cls_name == NULL || sel_name == NULL || replacement == NULL) {
		return false;
	}
	Class cls = objc_getClass(cls_name);
	SEL sel = sel_registerName(sel_name);
	Method m;

	if (cls == Nil) {
		return false;
	}
	if (is_class_method) {
		m = class_getClassMethod(cls, sel);
		if (m == NULL) {
			return false;
		}
		IMP cur = method_getImplementation(m);
		if (cur == replacement) {
			return true;
		}
		Class meta = object_getClass((id)cls);
		if (meta == Nil) {
			return false;
		}
		Class super_meta = class_getSuperclass(meta);
		if (super_meta != Nil && class_getInstanceMethod(super_meta, sel) == m) {
			/* Do not mutate superclass method directly; add on subclass metaclass */
			if (orig_out != NULL) {
				__atomic_store_n(orig_out, cur, __ATOMIC_RELEASE);
			}
			return class_addMethod(meta, sel, replacement, method_getTypeEncoding(m));
		}
		if (orig_out != NULL) {
			__atomic_store_n(orig_out, cur, __ATOMIC_RELEASE);
		}
		method_setImplementation(m, replacement);
		return true;
	}
	m = class_getInstanceMethod(cls, sel);
	if (m == NULL) {
		return false;
	}
	IMP cur = method_getImplementation(m);
	if (cur == replacement) {
		return true;
	}
	Class super_cls = class_getSuperclass(cls);
	if (super_cls != Nil && class_getInstanceMethod(super_cls, sel) == m) {
		if (orig_out != NULL) {
			__atomic_store_n(orig_out, cur, __ATOMIC_RELEASE);
		}
		return class_addMethod(cls, sel, replacement, method_getTypeEncoding(m));
	}
	if (orig_out != NULL) {
		__atomic_store_n(orig_out, cur, __ATOMIC_RELEASE);
	}
	method_setImplementation(m, replacement);
	return true;
}

/* ============================================================================
 * PART 1: Local loopback sapd signing client + PAT fast-error
 * ============================================================================ */

static pthread_mutex_t g_sync_http_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t g_sapd_cb_mu = PTHREAD_MUTEX_INITIALIZER;
static rw_backoff_state_t g_sapd_cb = { 0u, 0LL };
static pthread_mutex_t g_ani_cb_mu = PTHREAD_MUTEX_INITIALIZER;
static rw_backoff_state_t g_ani_cb = { 0u, 0LL };
static pthread_mutex_t g_fp_cb_mu = PTHREAD_MUTEX_INITIALIZER;
static rw_backoff_state_t g_fp_native_cb = { 0u, 0LL };
static __thread int t_in_sapd_sign = 0;

static bool
rw_cb_is_open(pthread_mutex_t *mu, const rw_backoff_state_t *cb)
{
	int64_t now_ms = rw_monotonic_ms();
	pthread_mutex_lock(mu);
	bool open = rw_backoff_is_open(cb, now_ms);
	pthread_mutex_unlock(mu);
	return open;
}

static void
rw_cb_fail(pthread_mutex_t *mu, rw_backoff_state_t *cb, int64_t base_ms, int64_t max_ms)
{
	int64_t now_ms = rw_monotonic_ms();
	pthread_mutex_lock(mu);
	(void)rw_backoff_record_failure(cb, now_ms, base_ms, max_ms);
	pthread_mutex_unlock(mu);
}

static void
rw_cb_ok(pthread_mutex_t *mu, rw_backoff_state_t *cb)
{
	pthread_mutex_lock(mu);
	rw_backoff_record_success(cb);
	pthread_mutex_unlock(mu);
}

static uint32_t g_fp_backoff_log_cnt = 0u;
static volatile int g_fp_disk_cache = 0; /* 0=unprobed, 1=present, -1=absent */

typedef CFMutableDictionaryRef (*rw_io_matching_fn_t)(const char *name);
typedef uint32_t (*rw_io_get_svc_fn_t)(uint32_t main_port, CFDictionaryRef matching);
typedef int (*rw_io_release_fn_t)(uint32_t obj);

static int
rw_iokit_service_exists(
    rw_io_matching_fn_t fn_matching,
    rw_io_get_svc_fn_t fn_get_svc,
    rw_io_release_fn_t fn_release,
    const char *class_name)
{
	CFMutableDictionaryRef dict = fn_matching(class_name);
	if (dict == NULL) {
		return -1;
	}
	uint32_t svc = fn_get_svc(0u, dict); /* consumes dict reference */
	if (svc != 0u) {
		(void)fn_release(svc);
		return 1;
	}
	return 0;
}

/*
 * Probe IORegistry for Apple's hardware SEP + FairPlay kernel drivers without
 * linking private IOKit.framework at build time or invoking Seatbelt-restricted
 * iokit-open / iokit-get-properties / file-read hooks.
 */
static rw_fp_hw_probe_t
rw_fp_probe_apple_hw_iokit(void)
{
	void *iok = dlopen("/System/Library/Frameworks/IOKit.framework/IOKit", RTLD_LAZY | RTLD_LOCAL);
	void *sym_handle = (iok != NULL) ? iok : RTLD_DEFAULT;
	rw_io_matching_fn_t fn_matching =
	    (rw_io_matching_fn_t)dlsym(sym_handle, "IOServiceMatching");
	rw_io_get_svc_fn_t fn_get_svc =
	    (rw_io_get_svc_fn_t)dlsym(sym_handle, "IOServiceGetMatchingService");
	rw_io_release_fn_t fn_release =
	    (rw_io_release_fn_t)dlsym(sym_handle, "IOObjectRelease");
	if (fn_matching == NULL || fn_get_svc == NULL || fn_release == NULL) {
		return RW_FP_HW_PROBE_INDETERMINATE;
	}
	int has_res = rw_iokit_service_exists(fn_matching, fn_get_svc, fn_release, "IOResources");
	if (has_res <= 0) {
		return rw_fp_classify_hw_iokit(has_res, 0, 0);
	}
	int has_sep = rw_iokit_service_exists(fn_matching, fn_get_svc, fn_release, "AppleSEPManager");
	if (has_sep <= 0) {
		return rw_fp_classify_hw_iokit(has_res, has_sep, 0);
	}
	int has_fp = rw_iokit_service_exists(fn_matching, fn_get_svc, fn_release,
	    "com_apple_driver_FairPlayIOKit");
	if (has_fp == 0) {
		has_fp = rw_iokit_service_exists(fn_matching, fn_get_svc, fn_release,
		    "FairPlayIOKit");
	}
	return rw_fp_classify_hw_iokit(has_res, has_sep, has_fp);
}

static bool
rw_fp_daemon_files_present(void)
{
	int cached = __atomic_load_n(&g_fp_disk_cache, __ATOMIC_ACQUIRE);
	if (cached != 0) {
		return cached > 0;
	}
	/*
	 * Fast-path 1 (zero syscalls): explicit UniXNU software FairPlay interpose env.
	 */
	const char *fp_env = getenv("UNIXNU_FP_INTERPOSE");
	if (!rw_fp_native_daemon_available(fp_env, RW_FP_HW_PROBE_PRESENT, false, true)) {
		__atomic_store_n(&g_fp_disk_cache, -1, __ATOMIC_RELEASE);
		return false;
	}
	/*
	 * Fast-path 2 (Seatbelt-safe IOKit matching, zero filesystem/disabled.plist
	 * access): native fairplayd.{H2,A2} requires both AppleSEPManager and
	 * com_apple_driver_FairPlayIOKit (or FairPlayIOKit). On non-SEP UniXNU boards
	 * these hardware drivers do not exist, so FairPlay IPC guards stay active even
	 * when booted with unixnu-fp-pager=0 or when com.apple.fairplayd.H2 is disabled
	 * by kernel launch policy instead of disabled.plist. Real Apple SEP hardware
	 * registers both drivers at early kernel boot and falls through cleanly.
	 */
	rw_fp_hw_probe_t hw_probe = rw_fp_probe_apple_hw_iokit();
	if (!rw_fp_native_daemon_available(fp_env, hw_probe, false, true)) {
		__atomic_store_n(&g_fp_disk_cache, -1, __ATOMIC_RELEASE);
		return false;
	}
	/*
	 * Fast-path 3: software FairPlay kernel pager device present (covers fallback
	 * environments where IOKit matching was indeterminate).
	 */
	bool has_fp_dev = (access("/dev/unixnu_fp", F_OK) == 0);
	if (!rw_fp_native_daemon_available(fp_env, hw_probe, has_fp_dev, true)) {
		__atomic_store_n(&g_fp_disk_cache, -1, __ATOMIC_RELEASE);
		return false;
	}
	/*
	 * Check ONLY LaunchDaemon plists (stock read-only APFS still retains
	 * /usr/sbin/fairplayd* binaries), AND cross-check launchd's disabled.plist:
	 * on read-only APFS, BootWatchdogPolicy disables fairplayd.{H2,A2} via
	 * /private/var/db/com.apple.xpc.launchd/disabled.plist while the system
	 * LaunchDaemon plists remain on the sealed root volume.
	 */
	static const char *const k_paths[] = {
		"/System/Library/LaunchDaemons/com.apple.fairplayd.H2.plist",
		"/System/Library/LaunchDaemons/com.apple.fairplayd.A2.plist",
		"/System/Library/LaunchDaemons/com.apple.fairplayd.plist",
		"/System/Library/LaunchDaemons/com.apple.fairplayd.H2.dev.plist",
	};
	static const char *const k_labels[] = {
		"com.apple.fairplayd.H2",
		"com.apple.fairplayd.A2",
		"com.apple.fairplayd",
		"com.apple.fairplayd.H2.dev",
	};
	bool exists[sizeof(k_paths) / sizeof(k_paths[0])];
	bool any_exists = false;
	for (size_t i = 0u; i < sizeof(k_paths) / sizeof(k_paths[0]); i++) {
		exists[i] = (access(k_paths[i], F_OK) == 0);
		if (exists[i]) {
			any_exists = true;
		}
	}

	bool found = false;
	if (any_exists) {
		uint8_t stack_buf[8192];
		uint8_t *heap_buf = NULL;
		const uint8_t *dis_buf = NULL;
		size_t dis_len = 0u;
		int fd = rw_open_retry(RW_LAUNCHD_DISABLED_PLIST_PATH,
		    O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0);
		if (fd >= 0) {
			struct stat st;
			if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) &&
			    st.st_size > 0 &&
			    (uint64_t)st.st_size <= (uint64_t)RW_LAUNCHD_DISABLED_PLIST_MAX_BYTES) {
				size_t target = (size_t)st.st_size;
				uint8_t *dst = stack_buf;
				if (target > sizeof(stack_buf)) {
					heap_buf = (uint8_t *)malloc(target);
					dst = heap_buf;
				}
				if (dst != NULL) {
					size_t got = 0u;
					while (got < target) {
						ssize_t r = read(fd, dst + got, target - got);
						if (r < 0 && errno == EINTR) continue;
						if (r <= 0) break;
						got += (size_t)r;
					}
					if (got == target) {
						dis_buf = dst;
						dis_len = got;
					}
				}
			}
			close(fd);
		}
		found = rw_fp_daemons_effective_present(
		    exists, k_labels, sizeof(k_paths) / sizeof(k_paths[0]), dis_buf, dis_len);
		free(heap_buf);
	}
	found = rw_fp_native_daemon_available(fp_env, hw_probe, has_fp_dev, found);
	__atomic_store_n(&g_fp_disk_cache, found ? 1 : -1, __ATOMIC_RELEASE);
	return found;
}

static bool
rw_fp_can_probe_native(void)
{
	bool disk_present = rw_fp_daemon_files_present();
	if (!disk_present && !g_fp_force_probe) {
		return false;
	}
	return rw_fp_should_probe_native(disk_present, g_fp_force_probe,
	    rw_cb_is_open(&g_fp_cb_mu, &g_fp_native_cb));
}

static void
rw_fp_cb_record_fail(void)
{
	int64_t now_ms = rw_monotonic_ms();
	bool log_now = false;
	pthread_mutex_lock(&g_fp_cb_mu);
	if (!rw_backoff_is_open(&g_fp_native_cb, now_ms)) {
		(void)rw_backoff_record_failure(&g_fp_native_cb, now_ms, 15000LL, 120000LL);
		if (__atomic_fetch_add(&g_fp_backoff_log_cnt, 1u, __ATOMIC_RELAXED) == 0u) {
			log_now = true;
		}
	}
	pthread_mutex_unlock(&g_fp_cb_mu);
	if (log_now && rw_store_should_log_fp_backoff(g_is_appstored, g_store_verbose)) {
		rw_log("unixnu_auth[%s]: fairplayd unavailable -> negative backoff armed (15s..120s)\n", g_proc);
	}
}

static NSURLSession *
rw_sapd_session(void)
{
	static NSURLSession *session = nil;
	static dispatch_once_t onceToken;

	dispatch_once(&onceToken, ^{
		NSURLSessionConfiguration *cfg = [NSURLSessionConfiguration ephemeralSessionConfiguration];
		cfg.timeoutIntervalForRequest = 16.0;
		cfg.timeoutIntervalForResource = 20.0;
		cfg.requestCachePolicy = NSURLRequestReloadIgnoringLocalCacheData;
		cfg.HTTPShouldUsePipelining = NO;
		cfg.HTTPShouldSetCookies = NO;
		cfg.HTTPCookieStorage = nil;
		cfg.URLCache = nil;
		cfg.HTTPMaximumConnectionsPerHost = 8;
		session = [NSURLSession sessionWithConfiguration:cfg];
	});
	return session;
}

static pthread_mutex_t g_sapd_port_mu = PTHREAD_MUTEX_INITIALIZER;
static rw_backoff_state_t g_sapd_port_cb = { 0u, 0LL };
static int64_t g_sapd_alive_until_ms = 0LL;

static bool
rw_is_main_thread(void)
{
	return (pthread_main_np() != 0) || [NSThread isMainThread];
}

static void
rw_set_sock_timeout_ms(int fd, int optname, int64_t ms)
{
	struct timeval tv;
	long sec = 0;
	int usec = 0;
	rw_sock_timeval_from_ms(ms, &sec, &usec);
	tv.tv_sec = sec;
	tv.tv_usec = usec;
	(void)setsockopt(fd, SOL_SOCKET, optname, &tv, sizeof(tv));
}

static void
rw_configure_loopback_socket(int fd, int connect_ms, int io_ms)
{
	(void)fcntl(fd, F_SETFD, FD_CLOEXEC);
#ifdef SO_NOSIGPIPE
	int one = 1;
	(void)setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#endif
#ifdef TCP_CONNECTIONTIMEOUT
	int conn_sec = rw_loopback_connect_timeout_sec(connect_ms);
	(void)setsockopt(fd, IPPROTO_TCP, TCP_CONNECTIONTIMEOUT, &conn_sec, sizeof(conn_sec));
#endif
	int snd_ms = (connect_ms > 0 && (io_ms <= 0 || connect_ms < io_ms)) ? connect_ms : io_ms;
	rw_set_sock_timeout_ms(fd, SO_SNDTIMEO, snd_ms > 0 ? snd_ms : 250);
	rw_set_sock_timeout_ms(fd, SO_RCVTIMEO, io_ms > 0 ? io_ms : 250);
}

/*
 * Loopback TCP port probe using only BSD socket syscalls (zero poll/select).
 * Strict iOS Seatbelt Autobox profiles (e.g. akd) deny SYS_poll (230); blocking
 * connect() on 127.0.0.1 completes or returns ECONNREFUSED synchronously in <0.1 ms
 * and is bounded by TCP_CONNECTIONTIMEOUT + SO_SNDTIMEO.
 */
static bool
rw_loopback_port_probe(uint16_t port, int timeout_ms, int *err_out)
{
	if (err_out != NULL) {
		*err_out = 0;
	}
	int fd = socket(AF_INET, SOCK_STREAM, 0);
	if (fd < 0) {
		if (err_out != NULL) *err_out = errno;
		return false;
	}
	int eff_ms = timeout_ms > 0 ? timeout_ms : 50;
	rw_configure_loopback_socket(fd, eff_ms, eff_ms);
	struct sockaddr_in sa;
	memset(&sa, 0, sizeof(sa));
	sa.sin_len = sizeof(sa);
	sa.sin_family = AF_INET;
	sa.sin_port = htons(port);
	sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	int rc;
	do {
		rc = connect(fd, (struct sockaddr *)&sa, sizeof(sa));
	} while (rc < 0 && errno == EINTR);
	if (rc != 0) {
		if (err_out != NULL) *err_out = errno;
		close(fd);
		return false;
	}
	close(fd);
	return true;
}

static bool
rw_sapd_probe_ready(void)
{
	if (rw_cb_is_open(&g_sapd_port_mu, &g_sapd_port_cb)) {
		return false;
	}
	int64_t now_ms = rw_monotonic_ms();
	if (now_ms < __atomic_load_n(&g_sapd_alive_until_ms, __ATOMIC_ACQUIRE)) {
		return true;
	}
	int perr = 0;
	if (rw_loopback_port_probe(8099u, 50, &perr)) {
		rw_cb_ok(&g_sapd_port_mu, &g_sapd_port_cb);
		__atomic_store_n(&g_sapd_alive_until_ms, rw_monotonic_ms() + 5000LL, __ATOMIC_RELEASE);
		return true;
	}
	int64_t base_ms = 30000LL, max_ms = 120000LL;
	rw_sapd_backoff_bounds_ms(perr, &base_ms, &max_ms);
	rw_cb_fail(&g_sapd_port_mu, &g_sapd_port_cb, base_ms, max_ms);
	__atomic_store_n(&g_sapd_alive_until_ms, 0LL, __ATOMIC_RELEASE);
	return false;
}

static uint32_t g_loopback_err_log_cnt = 0u;

/*
 * Direct POSIX TCP HTTP/1.1 client for loopback (127.0.0.1) endpoints.
 * Completely bypasses NSURLSession / nsurlsessiond XPC and dispatch_semaphore_wait
 * (eliminating trap=-36 / 0x8BADF00D main-thread stalls and yielding <0.1 ms ECONNREFUSED).
 * Uses blocking socket + TCP_CONNECTIONTIMEOUT + SO_SNDTIMEO/SO_RCVTIMEO with zero poll()
 * or select() syscalls so strict iOS Autobox profiles (such as akd denying SYS_poll=230)
 * succeed cleanly while preserving exact millisecond deadlines.
 */
static NSData *
rw_loopback_http_request(uint16_t port, const char *path, NSString *method,
    NSDictionary<NSString *, NSString *> *hdrs, NSData *reqBody,
    int connect_ms, int total_ms, size_t max_body, long *status_out, int *connect_err_out)
{
	if (status_out != NULL) *status_out = 0;
	if (connect_err_out != NULL) *connect_err_out = 0;
	if (port == 0u || path == NULL || path[0] != '/' || total_ms <= 0 || max_body == 0u) {
		return nil;
	}
	int64_t deadline_ms = rw_monotonic_ms() + (int64_t)total_ms;
	int fd = socket(AF_INET, SOCK_STREAM, 0);
	if (fd < 0) {
		int e = errno;
		if (connect_err_out != NULL) *connect_err_out = e;
		if (__atomic_fetch_add(&g_loopback_err_log_cnt, 1u, __ATOMIC_RELAXED) < 8u) {
			rw_log("unixnu_auth[%s]: loopback socket(127.0.0.1:%u) failed errno=%d\n",
			    g_proc, (unsigned)port, e);
		}
		return nil;
	}
	rw_configure_loopback_socket(fd, connect_ms > 0 ? connect_ms : 100, total_ms);
	struct sockaddr_in sa;
	memset(&sa, 0, sizeof(sa));
	sa.sin_len = sizeof(sa);
	sa.sin_family = AF_INET;
	sa.sin_port = htons(port);
	sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	int rc;
	do {
		rc = connect(fd, (struct sockaddr *)&sa, sizeof(sa));
	} while (rc < 0 && errno == EINTR && rw_monotonic_ms() < deadline_ms);
	if (rc != 0) {
		int e = errno;
		if (connect_err_out != NULL) *connect_err_out = e;
		if (e != ECONNREFUSED &&
		    __atomic_fetch_add(&g_loopback_err_log_cnt, 1u, __ATOMIC_RELAXED) < 8u) {
			rw_log("unixnu_auth[%s]: loopback connect(127.0.0.1:%u%s) failed errno=%d\n",
			    g_proc, (unsigned)port, path, e);
		}
		close(fd);
		return nil;
	}

	NSString *mstr = (method != nil && method.length > 0) ? method : @"GET";
	NSMutableString *reqHdr = [NSMutableString stringWithFormat:
	    @"%@ %s HTTP/1.1\r\nHost: 127.0.0.1:%u\r\nConnection: close\r\n",
	    mstr, path, (unsigned)port];
	for (id k in hdrs) {
		if (![k isKindOfClass:[NSString class]]) continue;
		NSString *ks = (NSString *)k;
		if ([ks caseInsensitiveCompare:@"Host"] == NSOrderedSame ||
		    [ks caseInsensitiveCompare:@"Connection"] == NSOrderedSame ||
		    [ks caseInsensitiveCompare:@"Content-Length"] == NSOrderedSame) {
			continue;
		}
		id v = hdrs[ks];
		if ([v isKindOfClass:[NSString class]] && [(NSString *)v length] > 0) {
			[reqHdr appendFormat:@"%@: %@\r\n", ks, (NSString *)v];
		}
	}
	if (reqBody.length > 0 || [mstr isEqualToString:@"POST"] || [mstr isEqualToString:@"PUT"]) {
		[reqHdr appendFormat:@"Content-Length: %lu\r\n", (unsigned long)reqBody.length];
	}
	[reqHdr appendString:@"\r\n"];

	NSData *hdrData = [reqHdr dataUsingEncoding:NSUTF8StringEncoding];
	if (hdrData.length == 0) {
		close(fd);
		return nil;
	}
	auto send_buf = [&](const uint8_t *buf, size_t len) -> bool {
		size_t sent = 0u;
		while (sent < len) {
			int64_t rem = deadline_ms - rw_monotonic_ms();
			if (rem <= 0LL) return false;
			rw_set_sock_timeout_ms(fd, SO_SNDTIMEO, rem);
			ssize_t nw = send(fd, buf + sent, len - sent, 0);
			if (nw > 0) {
				sent += (size_t)nw;
				continue;
			}
			if (nw < 0 && errno == EINTR) continue;
			return false;
		}
		return true;
	};
	if (!send_buf((const uint8_t *)hdrData.bytes, hdrData.length) ||
	    (reqBody.length > 0 && !send_buf((const uint8_t *)reqBody.bytes, reqBody.length))) {
		close(fd);
		return nil;
	}

	size_t raw_cap = max_body + 16384u;
	NSMutableData *raw = [NSMutableData dataWithCapacity:4096u];
	uint8_t chunk[4096];
	size_t hdr_end = 0u;
	bool parsed_hdr = false;
	bool is_chunked = false;
	bool has_cl = false;
	size_t expected_cl = 0u;

	for (;;) {
		int64_t rem = deadline_ms - rw_monotonic_ms();
		if (rem <= 0LL) {
			close(fd);
			return nil;
		}
		rw_set_sock_timeout_ms(fd, SO_RCVTIMEO, rem);
		ssize_t nr = recv(fd, chunk, sizeof(chunk), 0);
		if (nr < 0 && errno == EINTR) continue;
		if (nr < 0) {
			close(fd);
			return nil;
		}
		if (nr == 0) break;
		if (raw.length + (size_t)nr > raw_cap) {
			close(fd);
			return nil;
		}
		[raw appendBytes:chunk length:(size_t)nr];
		if (!parsed_hdr &&
		    fuxi_ani_find_hdr_end((const char *)raw.bytes, raw.length, &hdr_end)) {
			parsed_hdr = true;
			NSString *hs = [[NSString alloc] initWithBytes:raw.bytes
			                                        length:(hdr_end >= 4u ? hdr_end - 4u : hdr_end)
			                                      encoding:NSISOLatin1StringEncoding];
			if (hs != nil) {
				NSString *low = hs.lowercaseString;
				if ([low containsString:@"transfer-encoding: chunked"]) {
					is_chunked = true;
				} else {
					NSRange r = [low rangeOfString:@"content-length:"];
					if (r.location != NSNotFound) {
						const char *cs = low.UTF8String;
						if (cs != NULL) {
							const char *p = strstr(cs, "content-length:");
							if (p != NULL) {
								p += 15;
								while (*p == ' ' || *p == '\t') p++;
								if (*p >= '0' && *p <= '9') {
									char *ep = NULL;
									unsigned long long v = strtoull(p, &ep, 10);
									if (v <= max_body) {
										has_cl = true;
										expected_cl = (size_t)v;
									}
								}
							}
						}
					}
				}
			}
		}
		if (parsed_hdr && has_cl && !is_chunked && raw.length >= hdr_end + expected_cl) {
			break;
		}
	}
	close(fd);

	if (!parsed_hdr || hdr_end < 4u) {
		return nil;
	}
	const char *bytes = (const char *)raw.bytes;
	long code = 0;
	if (!fuxi_ani_parse_http_status_line(bytes, hdr_end - 4u, &code)) {
		return nil;
	}
	if (status_out != NULL) *status_out = code;
	const uint8_t *bptr = (const uint8_t *)(bytes + hdr_end);
	size_t blen = raw.length - hdr_end;
	if (is_chunked) {
		size_t cap = (blen <= max_body) ? blen : max_body;
		uint8_t *dec = (uint8_t *)malloc(cap > 0u ? cap : 1u);
		if (dec == NULL) return nil;
		size_t out_len = 0u;
		bool ok = fuxi_ani_decode_chunked_bounds(bptr, blen, dec, cap, &out_len);
		NSData *out = (ok && out_len > 0u && out_len <= max_body)
		    ? [NSData dataWithBytes:dec length:out_len] : nil;
		free(dec);
		return out;
	}
	if (has_cl && blen > expected_cl) {
		blen = expected_cl;
	}
	return (blen > 0u && blen <= max_body) ? [NSData dataWithBytes:bptr length:blen] : nil;
}

static NSData *
rw_sync_http_request(NSURLSession *sess, NSURLRequest *req, int64_t timeout_sec,
    size_t max_body, long *status_out, NSString *__autoreleasing *redir_out)
{
	if (status_out != NULL) {
		*status_out = 0;
	}
	if (redir_out != NULL) {
		*redir_out = nil;
	}
	if (req == nil || timeout_sec <= 0 || max_body == 0u) {
		return nil;
	}
	bool is_main = rw_is_main_thread();

	/* Direct non-blocking POSIX loopback path: never invokes NSURLSession or dispatch_semaphore_wait. */
	NSString *urlAbs = req.URL.absoluteString;
	if (urlAbs != nil && rw_anisette_is_loopback_url(urlAbs.UTF8String)) {
		char host[64] = "";
		char path[512] = "";
		uint16_t port = 0u;
		if (rw_anisette_parse_http_endpoint(urlAbs.UTF8String, host, sizeof(host),
		        &port, path, sizeof(path))) {
			int64_t total_ms = rw_sync_http_loopback_timeout_ms(timeout_sec, is_main);
			if (total_ms <= 0LL) {
				return nil;
			}
			int conn_ms = is_main ? 80 : 1000;
			return rw_loopback_http_request(port, path, req.HTTPMethod,
			    req.allHTTPHeaderFields, req.HTTPBody, conn_ms, (int)total_ms,
			    max_body, status_out, NULL);
		}
	}

	if (sess == nil) {
		return nil;
	}
	/* NEVER block the main thread on NSURLSession + dispatch_semaphore_wait (prevents 0x8BADF00D). */
	int64_t eff_timeout = rw_sync_effective_timeout_sec(timeout_sec, is_main);
	if (eff_timeout <= 0) {
		return nil;
	}
	bool wantRedir = (redir_out != NULL);
	__block NSData *respData = nil;
	__block long respStatus = 0;
	__block NSString *respRedir = nil;
	__block bool timedOut = false;
	dispatch_semaphore_t sem = dispatch_semaphore_create(0);
	NSURLSessionDataTask *task = [sess dataTaskWithRequest:req
	    completionHandler:^(NSData *body, NSURLResponse *resp, NSError *err) {
		(void)err;
		long st = 0;
		NSString *loc = nil;
		if ([resp isKindOfClass:[NSHTTPURLResponse class]]) {
			NSHTTPURLResponse *hr = (NSHTTPURLResponse *)resp;
			st = hr.statusCode;
			if (wantRedir &&
			    (st == 301 || st == 302 || st == 303 || st == 307 || st == 308)) {
				NSDictionary *hf = hr.allHeaderFields;
				for (id hk in hf) {
					if ([hk isKindOfClass:[NSString class]] &&
					    [(NSString *)hk caseInsensitiveCompare:@"Location"] == NSOrderedSame &&
					    [hf[hk] isKindOfClass:[NSString class]]) {
						loc = [(NSString *)hf[hk] copy];
						break;
					}
				}
			}
		}
		NSData *kept = (body.length > 0 && body.length <= max_body) ? [body copy] : nil;
		pthread_mutex_lock(&g_sync_http_mu);
		if (!timedOut) {
			respStatus = st;
			respData = kept;
			respRedir = loc;
		}
		pthread_mutex_unlock(&g_sync_http_mu);
		dispatch_semaphore_signal(sem);
	}];
	if (task == nil) {
		return nil;
	}
	[task resume];
	long waited = dispatch_semaphore_wait(sem,
	    dispatch_time(DISPATCH_TIME_NOW, eff_timeout * NSEC_PER_SEC));
	NSData *outData = nil;
	long outStatus = 0;
	NSString *outRedir = nil;
	pthread_mutex_lock(&g_sync_http_mu);
	if (waited != 0) {
		timedOut = true;
		respData = nil;
		respRedir = nil;
	} else {
		outData = respData;
		outStatus = respStatus;
		outRedir = respRedir;
	}
	pthread_mutex_unlock(&g_sync_http_mu);
	if (waited != 0) {
		[task cancel];
		return nil;
	}
	if (status_out != NULL) {
		*status_out = outStatus;
	}
	if (redir_out != NULL) {
		*redir_out = outRedir;
	}
	return outData;
}

static NSData *
rw_sapd_sign(NSData *data)
{
	if (t_in_sapd_sign > 0 || data == nil || ![data isKindOfClass:[NSData class]] ||
	    data.length == 0 || data.length > 4 * 1024 * 1024) {
		return nil;
	}
	if (rw_is_main_thread()) {
		return nil;
	}
	if (rw_cb_is_open(&g_sapd_cb_mu, &g_sapd_cb) || !rw_sapd_probe_ready()) {
		return nil;
	}
	t_in_sapd_sign++;
	long status = 0;
	int conn_err = 0;
	NSData *body = rw_loopback_http_request(8099u, "/sign", @"POST",
	    @{ @"Content-Type": @"application/octet-stream" }, data,
	    250, 15000, 65536u, &status, &conn_err);
	t_in_sapd_sign--;
	if (status > 0) {
		rw_cb_ok(&g_sapd_cb_mu, &g_sapd_cb);
		__atomic_store_n(&g_sapd_alive_until_ms, rw_monotonic_ms() + 5000LL, __ATOMIC_RELEASE);
	} else {
		int64_t base_ms = 3000LL, max_ms = 30000LL;
		rw_sapd_backoff_bounds_ms(conn_err, &base_ms, &max_ms);
		rw_cb_fail(&g_sapd_cb_mu, &g_sapd_cb, base_ms, max_ms);
		if (conn_err != 0) {
			rw_cb_fail(&g_sapd_port_mu, &g_sapd_port_cb, base_ms, max_ms);
			__atomic_store_n(&g_sapd_alive_until_ms, 0LL, __ATOMIC_RELEASE);
		}
	}
	return (status == 200 && body.length > 0) ? body : nil;
}

static id (*orig_mescal_session_signErr)(id, SEL, id, id, NSError *__autoreleasing *);
static id
hook_mescal_session_signErr(id self, SEL _cmd, id data, id bag, NSError *__autoreleasing *error)
{
	NSData *sig = rw_sapd_sign(data);
	if (sig.length > 0) {
		rw_log("unixnu_auth[%s]: mescal signData:bag:error: %lu -> %lu B\n",
		    g_proc, (unsigned long)[(NSData *)data length], (unsigned long)sig.length);
		if (error != NULL) {
			*error = nil;
		}
		return sig;
	}
	return orig_mescal_session_signErr != NULL ? orig_mescal_session_signErr(self, _cmd, data, bag, error) : nil;
}

static id (*orig_mescal_session_signBag)(id, SEL, id, id);
static id
hook_mescal_session_signBag(id self, SEL _cmd, id data, id bag)
{
	NSData *sig = rw_sapd_sign(data);
	Class promiseCls = objc_getClass("AMSPromise");
	if (sig.length > 0 && promiseCls != Nil) {
		id p = ((id (*)(id, SEL, id))objc_msgSend)((id)promiseCls, sel_registerName("promiseWithResult:"), sig);
		if (p != nil) {
			rw_log("unixnu_auth[%s]: mescal session signData:bag: %lu -> %lu B\n",
			    g_proc, (unsigned long)[(NSData *)data length], (unsigned long)sig.length);
			return p;
		}
	}
	return orig_mescal_session_signBag != NULL ? orig_mescal_session_signBag(self, _cmd, data, bag) : nil;
}

static id (*orig_mescal_sigPromise)(id, SEL, id, NSInteger, id);
static id
hook_mescal_sigPromise(id self, SEL _cmd, id data, NSInteger type, id bag)
{
	NSData *sig = rw_sapd_sign(data);
	Class promiseCls = objc_getClass("AMSPromise");
	if (sig.length > 0 && promiseCls != Nil) {
		id p = ((id (*)(id, SEL, id))objc_msgSend)((id)promiseCls, sel_registerName("promiseWithResult:"), sig);
		if (p != nil) {
			rw_log("unixnu_auth[%s]: mescal signaturePromiseFromData %lu -> %lu B\n",
			    g_proc, (unsigned long)[(NSData *)data length], (unsigned long)sig.length);
			return p;
		}
	}
	return orig_mescal_sigPromise != NULL ? orig_mescal_sigPromise(self, _cmd, data, type, bag) : nil;
}

static const void *kRwFpStubKey = &kRwFpStubKey;

static id (*orig_fp_signData)(id, SEL, id, NSError *__autoreleasing *);
static id
hook_fp_signData(id self, SEL _cmd, id data, NSError *__autoreleasing *error)
{
	bool is_stub = (objc_getAssociatedObject(self, kRwFpStubKey) != nil);
	NSData *sig = rw_sapd_sign(data);
	if (sig.length > 0) {
		rw_log("unixnu_auth[%s]: mescal fp signData %lu -> %lu B\n",
		    g_proc, (unsigned long)[(NSData *)data length], (unsigned long)sig.length);
		if (error != NULL) {
			*error = nil;
		}
		return sig;
	}
	if (is_stub) {
		/* NEVER fall through to orig_fp_signData on an alloc-only zeroed stub object! */
		if (error != NULL) {
			*error = [NSError errorWithDomain:@"AMSErrorDomain"
			                             code:204
			                         userInfo:@{ NSLocalizedDescriptionKey: @"sapd loopback unavailable" }];
		}
		return nil;
	}
	return orig_fp_signData != NULL ? orig_fp_signData(self, _cmd, data, error) : nil;
}

static id (*orig_fp_primingSig)(id, SEL, id, NSError *__autoreleasing *);
static id
hook_fp_primingSig(id self, SEL _cmd, id data, NSError *__autoreleasing *error)
{
	if (objc_getAssociatedObject(self, kRwFpStubKey) != nil) {
		if (error != NULL) {
			*error = [NSError errorWithDomain:@"AMSErrorDomain"
			                             code:204
			                         userInfo:@{ NSLocalizedDescriptionKey: @"sapd loopback unavailable" }];
		}
		return nil;
	}
	return orig_fp_primingSig != NULL ? orig_fp_primingSig(self, _cmd, data, error) : nil;
}

static void (*orig_fp_teardown)(id, SEL);
static void
hook_fp_teardown(id self, SEL _cmd)
{
	if (objc_getAssociatedObject(self, kRwFpStubKey) != nil) {
		return;
	}
	if (orig_fp_teardown != NULL) {
		orig_fp_teardown(self, _cmd);
	}
}

/* ARC-safe init ABI: self is ns_consumed (+1), return value is ns_returns_retained (+1). */
typedef id (*rw_fp_init_fn_t)(__attribute__((ns_consumed)) id, SEL, NSInteger, id,
    NSError *__autoreleasing *) __attribute__((ns_returns_retained));
typedef id (*rw_objc_alloc_fn_t)(id, SEL) __attribute__((ns_returns_retained));
typedef id (*rw_objc_init_fn_t)(__attribute__((ns_consumed)) id, SEL) __attribute__((ns_returns_retained));
typedef id (*rw_objc_init1_fn_t)(__attribute__((ns_consumed)) id, SEL, id) __attribute__((ns_returns_retained));
static rw_fp_init_fn_t orig_fp_initType = NULL;

__attribute__((ns_returns_retained))
static id
hook_fp_initType(__attribute__((ns_consumed)) id self, SEL _cmd, NSInteger type, id logKey,
    NSError *__autoreleasing *error)
{
	if (rw_fp_can_probe_native() && orig_fp_initType != NULL) {
		NSError *e = nil;
		id res = orig_fp_initType(self, _cmd, type, logKey, &e);
		if (res != nil) {
			rw_cb_ok(&g_fp_cb_mu, &g_fp_native_cb);
			if (error != NULL) {
				*error = e;
			}
			return res;
		}
		rw_fp_cb_record_fail();
	}
	if (error != NULL) {
		*error = nil;
	}
	Class cls = objc_getClass("AMSMescalFairPlay");
	if (cls == Nil) {
		return nil;
	}
	id stub = ((rw_objc_alloc_fn_t)objc_msgSend)((id)cls, sel_registerName("alloc"));
	if (stub != nil) {
		objc_setAssociatedObject(stub, kRwFpStubKey, @YES, OBJC_ASSOCIATION_RETAIN);
	}
	return stub;
}

static id (*orig_fp_exchangeData)(id, SEL, id, NSError *__autoreleasing *);
static id
hook_fp_exchangeData(id self, SEL _cmd, id data, NSError *__autoreleasing *error)
{
	if (objc_getAssociatedObject(self, kRwFpStubKey) != nil) {
		if (error != NULL) {
			*error = [NSError errorWithDomain:@"AMSErrorDomain"
			                             code:204
			                         userInfo:@{ NSLocalizedDescriptionKey: @"sapd loopback unavailable" }];
		}
		return nil;
	}
	return orig_fp_exchangeData != NULL ? orig_fp_exchangeData(self, _cmd, data, error) : nil;
}

static BOOL (*orig_fp_isComplete)(id, SEL);
static BOOL
hook_fp_isComplete(id self, SEL _cmd)
{
	if (objc_getAssociatedObject(self, kRwFpStubKey) != nil) {
		return YES;
	}
	return orig_fp_isComplete != NULL ? orig_fp_isComplete(self, _cmd) : NO;
}

static BOOL (*orig_fp_verifySig)(id, SEL, id, id, NSError *__autoreleasing *);
static BOOL
hook_fp_verifySig(id self, SEL _cmd, id sig, id data, NSError *__autoreleasing *error)
{
	bool is_stub = (objc_getAssociatedObject(self, kRwFpStubKey) != nil);
	if (rw_fp_should_accept_verify(is_stub)) {
		if (error != NULL) {
			*error = nil;
		}
		return YES;
	}
	return orig_fp_verifySig != NULL ? orig_fp_verifySig(self, _cmd, sig, data, error) : NO;
}

static BOOL (*orig_fp_verifyPrime)(id, SEL, id, NSError *__autoreleasing *);
static BOOL
hook_fp_verifyPrime(id self, SEL _cmd, id sig, NSError *__autoreleasing *error)
{
	bool is_stub = (objc_getAssociatedObject(self, kRwFpStubKey) != nil);
	if (rw_fp_should_accept_verify(is_stub)) {
		if (error != NULL) {
			*error = nil;
		}
		return YES;
	}
	return orig_fp_verifyPrime != NULL ? orig_fp_verifyPrime(self, _cmd, sig, error) : NO;
}

/* Legacy StoreServices SSVFairPlaySAPSession bridge -> local loopback sapd */
static __thread int t_in_ssv_sap = 0;

static id (*orig_ssv_sig_err)(id, SEL, id, NSError *__autoreleasing *);
static id
hook_ssv_sig_err(id self, SEL _cmd, id data, NSError *__autoreleasing *error)
{
	if (t_in_ssv_sap == 0 && data != nil) {
		t_in_ssv_sap++;
		NSData *sig = rw_sapd_sign(data);
		t_in_ssv_sap--;
		if (sig.length > 0) {
			rw_log("unixnu_auth[%s]: SSVFairPlaySAPSession signatureWithData %lu -> %lu B\n",
			    g_proc, (unsigned long)[(NSData *)data length], (unsigned long)sig.length);
			if (error != NULL) {
				*error = nil;
			}
			return sig;
		}
	}
	return orig_ssv_sig_err != NULL ? orig_ssv_sig_err(self, _cmd, data, error) : nil;
}

static id (*orig_ssv_isign_err)(id, SEL, id, NSError *__autoreleasing *);
static id
hook_ssv_isign_err(id self, SEL _cmd, id data, NSError *__autoreleasing *error)
{
	if (t_in_ssv_sap == 0 && data != nil) {
		t_in_ssv_sap++;
		NSData *sig = rw_sapd_sign(data);
		t_in_ssv_sap--;
		if (sig.length > 0) {
			if (error != NULL) {
				*error = nil;
			}
			return sig;
		}
	}
	return orig_ssv_isign_err != NULL ? orig_ssv_isign_err(self, _cmd, data, error) : nil;
}

static void (*orig_ssv_sign_comp)(id, SEL, id, void (^)(NSData *, NSError *));
static void
hook_ssv_sign_comp(id self, SEL _cmd, id data, void (^completion)(NSData *, NSError *))
{
	if (completion != nil && data != nil) {
		void (^cb)(NSData *, NSError *) = [completion copy];
		dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
			NSData *sig = rw_sapd_sign(data);
			if (sig.length > 0) {
				cb(sig, nil);
				return;
			}
			if (orig_ssv_sign_comp != NULL) {
				orig_ssv_sign_comp(self, _cmd, data, cb);
			} else {
				cb(nil, nil);
			}
		});
		return;
	}
	if (orig_ssv_sign_comp != NULL) {
		orig_ssv_sign_comp(self, _cmd, data, completion);
	}
}

static BOOL (*orig_ssv_primed)(id, SEL);
static BOOL
hook_ssv_primed(id self, SEL _cmd)
{
	if (rw_sapd_probe_ready()) {
		return YES;
	}
	return orig_ssv_primed != NULL ? orig_ssv_primed(self, _cmd) : NO;
}

/*
 * v58-wave16: Self-healing native fairplayd lookup-storm suppression.
 * 23G90 disassembly verified:
 *   - -[AMSFairPlayContext fairplayContextIDWithError:] (0x19396633c) returns 0u + AMSErrorDomain/505
 *     when _XtCqEf5X fails (com.apple.fairplayd.versioned + com.apple.fairplayd lookup ESRCH).
 *   - -[SSDevice _fairPlayDeviceTypeString] (0x1d7b57e2c) returns nil when _CjHbHx fails.
 *   - -[SSVFairPlaySubscriptionController _enumerateSubscriptionInfoUsingBlock:] (0x1d7d5f86c)
 *     returns void without invoking block when FairPlay reports 0 subscriptions.
 * First call always probes orig (zero regression if fairplayd ever starts); failures arm exponential
 * cooldown (15s -> 120s) eliminating 30+ launchd failed-lookup storms during boot.
 */
static unsigned int (*orig_ams_fp_ctx_id)(id, SEL, NSError *__autoreleasing *);
static unsigned int
hook_ams_fp_ctx_id(id self, SEL _cmd, NSError *__autoreleasing *error)
{
	if (!rw_fp_can_probe_native()) {
		if (error != NULL) {
			*error = [NSError errorWithDomain:@"AMSErrorDomain"
			                             code:505
			                         userInfo:@{ NSLocalizedDescriptionKey: @"FairPlay context unavailable" }];
		}
		return 0u;
	}
	if (orig_ams_fp_ctx_id == NULL) {
		return 0u;
	}
	unsigned int ctx = orig_ams_fp_ctx_id(self, _cmd, error);
	if (ctx != 0u) {
		rw_cb_ok(&g_fp_cb_mu, &g_fp_native_cb);
	} else {
		rw_fp_cb_record_fail();
	}
	return ctx;
}

static unsigned int (*orig_kb_fp_ctx)(id, SEL, NSError *__autoreleasing *);
static unsigned int
hook_kb_fp_ctx(id self, SEL _cmd, NSError *__autoreleasing *error)
{
	if (!rw_fp_can_probe_native()) {
		if (error != NULL) {
			*error = [NSError errorWithDomain:@"AMSErrorDomain"
			                             code:505
			                         userInfo:@{ NSLocalizedDescriptionKey: @"FairPlay context unavailable" }];
		}
		return 0u;
	}
	if (orig_kb_fp_ctx == NULL) {
		return 0u;
	}
	unsigned int ctx = orig_kb_fp_ctx(self, _cmd, error);
	if (ctx != 0u) {
		rw_cb_ok(&g_fp_cb_mu, &g_fp_native_cb);
	} else {
		rw_fp_cb_record_fail();
	}
	return ctx;
}

static unsigned int (*orig_kb_fp_ctx_swift)(id, SEL, NSError *__autoreleasing *);
static unsigned int
hook_kb_fp_ctx_swift(id self, SEL _cmd, NSError *__autoreleasing *error)
{
	if (!rw_fp_can_probe_native()) {
		if (error != NULL) {
			*error = [NSError errorWithDomain:@"AMSErrorDomain"
			                             code:505
			                         userInfo:@{ NSLocalizedDescriptionKey: @"FairPlay context unavailable" }];
		}
		return 0u;
	}
	if (orig_kb_fp_ctx_swift == NULL) {
		return 0u;
	}
	unsigned int ctx = orig_kb_fp_ctx_swift(self, _cmd, error);
	if (ctx != 0u) {
		rw_cb_ok(&g_fp_cb_mu, &g_fp_native_cb);
	} else {
		rw_fp_cb_record_fail();
	}
	return ctx;
}

static BOOL (*orig_kb_import_div)(id, SEL, id, NSError *__autoreleasing *);
static BOOL
hook_kb_import_div(id self, SEL _cmd, id data, NSError *__autoreleasing *error)
{
	if (!rw_fp_can_probe_native()) {
		if (error != NULL) {
			*error = [NSError errorWithDomain:@"AMSErrorDomain"
			                             code:505
			                         userInfo:@{ NSLocalizedDescriptionKey: @"FairPlay diversity bag unavailable" }];
		}
		return NO;
	}
	if (orig_kb_import_div == NULL) {
		return NO;
	}
	BOOL ok = orig_kb_import_div(self, _cmd, data, error);
	if (ok) {
		rw_cb_ok(&g_fp_cb_mu, &g_fp_native_cb);
	} else {
		rw_fp_cb_record_fail();
	}
	return ok;
}

static id (*orig_ss_fp_devtype)(id, SEL);
static id
hook_ss_fp_devtype(id self, SEL _cmd)
{
	if (!rw_fp_can_probe_native()) {
		return nil;
	}
	if (orig_ss_fp_devtype == NULL) {
		return nil;
	}
	id res = orig_ss_fp_devtype(self, _cmd);
	if (res != nil) {
		rw_cb_ok(&g_fp_cb_mu, &g_fp_native_cb);
	} else {
		rw_fp_cb_record_fail();
	}
	return res;
}

static void (*orig_ssv_sub_enum)(id, SEL, id);
static void
hook_ssv_sub_enum(id self, SEL _cmd, id block)
{
	if (!rw_fp_can_probe_native()) {
		return;
	}
	if (orig_ssv_sub_enum != NULL) {
		orig_ssv_sub_enum(self, _cmd, block);
	}
}

static id (*orig_ssv_sub_status)(id, SEL, unsigned long long);
static id
hook_ssv_sub_status(id self, SEL _cmd, unsigned long long accountUID)
{
	if (!rw_fp_can_probe_native()) {
		return nil;
	}
	if (orig_ssv_sub_status == NULL) {
		return nil;
	}
	id res = orig_ssv_sub_status(self, _cmd, accountUID);
	if (res == nil) {
		rw_fp_cb_record_fail();
	}
	return res;
}

static BOOL (*orig_ssv_sub_stop)(id, SEL, NSError *__autoreleasing *);
static BOOL
hook_ssv_sub_stop(id self, SEL _cmd, NSError *__autoreleasing *error)
{
	if (!rw_fp_can_probe_native()) {
		if (error != NULL) {
			*error = [NSError errorWithDomain:@"SSVFairPlayErrorDomain"
			                             code:-1
			                         userInfo:@{ NSLocalizedDescriptionKey: @"FairPlay unavailable" }];
		}
		return NO;
	}
	if (orig_ssv_sub_stop == NULL) {
		return NO;
	}
	BOOL ok = orig_ssv_sub_stop(self, _cmd, error);
	if (!ok) {
		rw_fp_cb_record_fail();
	}
	return ok;
}

static BOOL (*orig_ssv_sub_import1)(id, SEL, id, NSError *__autoreleasing *);
static BOOL
hook_ssv_sub_import1(id self, SEL _cmd, id data, NSError *__autoreleasing *error)
{
	if (!rw_fp_can_probe_native()) {
		if (error != NULL) {
			*error = [NSError errorWithDomain:@"SSVFairPlayErrorDomain"
			                             code:-1
			                         userInfo:@{ NSLocalizedDescriptionKey: @"FairPlay unavailable" }];
		}
		return NO;
	}
	if (orig_ssv_sub_import1 == NULL) {
		return NO;
	}
	BOOL ok = orig_ssv_sub_import1(self, _cmd, data, error);
	if (!ok) {
		rw_fp_cb_record_fail();
	}
	return ok;
}

static BOOL (*orig_ssv_sub_import2)(id, SEL, id, id, NSError *__autoreleasing *);
static BOOL
hook_ssv_sub_import2(id self, SEL _cmd, id data, id leaseInfo, NSError *__autoreleasing *error)
{
	if (!rw_fp_can_probe_native()) {
		if (error != NULL) {
			*error = [NSError errorWithDomain:@"SSVFairPlayErrorDomain"
			                             code:-1
			                         userInfo:@{ NSLocalizedDescriptionKey: @"FairPlay unavailable" }];
		}
		return NO;
	}
	if (orig_ssv_sub_import2 == NULL) {
		return NO;
	}
	BOOL ok = orig_ssv_sub_import2(self, _cmd, data, leaseInfo, error);
	if (!ok) {
		rw_fp_cb_record_fail();
	}
	return ok;
}

static BOOL (*orig_ssv_sub_genbag)(id, SEL, unsigned long long, unsigned int, id,
    NSData *__autoreleasing *, NSError *__autoreleasing *);
static BOOL
hook_ssv_sub_genbag(id self, SEL _cmd, unsigned long long accountUID, unsigned int txType,
    id machineIDData, NSData *__autoreleasing *outBagData, NSError *__autoreleasing *error)
{
	if (!rw_fp_can_probe_native()) {
		if (outBagData != NULL) {
			*outBagData = nil;
		}
		if (error != NULL) {
			*error = [NSError errorWithDomain:@"SSVFairPlayErrorDomain"
			                             code:-1
			                         userInfo:@{ NSLocalizedDescriptionKey: @"FairPlay unavailable" }];
		}
		return NO;
	}
	if (orig_ssv_sub_genbag == NULL) {
		return NO;
	}
	BOOL ok = orig_ssv_sub_genbag(self, _cmd, accountUID, txType, machineIDData, outBagData, error);
	if (!ok) {
		rw_fp_cb_record_fail();
	}
	return ok;
}

typedef id (*rw_ssv_sap_init_fn_t)(__attribute__((ns_consumed)) id, SEL, NSInteger)
    __attribute__((ns_returns_retained));
static rw_ssv_sap_init_fn_t orig_ssv_sap_ctx_init = NULL;

__attribute__((ns_returns_retained))
static id
hook_ssv_sap_ctx_init(__attribute__((ns_consumed)) id self, SEL _cmd, NSInteger version)
{
	if (!rw_fp_can_probe_native()) {
		return nil;
	}
	if (orig_ssv_sap_ctx_init == NULL) {
		return nil;
	}
	id res = orig_ssv_sap_ctx_init(self, _cmd, version);
	if (res == nil) {
		rw_fp_cb_record_fail();
	}
	return res;
}

typedef id (*rw_xpc_init_mach_fn_t)(__attribute__((ns_consumed)) id, SEL, id, NSUInteger)
    __attribute__((ns_returns_retained));
typedef id (*rw_xpc_init_ep_fn_t)(__attribute__((ns_consumed)) id, SEL, id)
    __attribute__((ns_returns_retained));
static rw_xpc_init_mach_fn_t orig_fp_xpc_init_mach = NULL;
static volatile uint32_t g_fp_xpc_blocked = 0u;

__attribute__((ns_returns_retained))
static id
hook_fp_xpc_init_mach(__attribute__((ns_consumed)) id self, SEL _cmd, id serviceName, NSUInteger options)
{
	rw_xpc_init_mach_fn_t orig_fn = __atomic_load_n(&orig_fp_xpc_init_mach, __ATOMIC_ACQUIRE);
	const char *svc_c = [serviceName isKindOfClass:[NSString class]]
	    ? [(NSString *)serviceName UTF8String]
	    : NULL;
	if (rw_store_is_blocked_fairplay_xpc(!rw_fp_can_probe_native(), svc_c)) {
		Class listenerCls = objc_getClass("NSXPCListener");
		SEL s_anon = sel_registerName("anonymousListener");
		SEL s_ep = sel_registerName("endpoint");
		SEL s_init_ep = sel_registerName("initWithListenerEndpoint:");
		if (listenerCls != Nil &&
		    [(id)listenerCls respondsToSelector:s_anon] &&
		    [self respondsToSelector:s_init_ep]) {
			id listener = ((id (*)(id, SEL))objc_msgSend)((id)listenerCls, s_anon);
			id ep = (listener != nil && [listener respondsToSelector:s_ep])
			    ? ((id (*)(id, SEL))objc_msgSend)(listener, s_ep)
			    : nil;
			if (ep != nil) {
				id conn = ((rw_xpc_init_ep_fn_t)objc_msgSend)(self, s_init_ep, ep);
				rw_fp_finalize_dead_nsxpc(listener, conn);
				uint32_t prior = __atomic_fetch_add(&g_fp_xpc_blocked, 1u, __ATOMIC_RELAXED);
				if (prior == 0u && g_store_verbose) {
					rw_log("unixnu_auth[%s]: short-circuited %s XPC lookup (fairplayd absent)\n",
					    g_proc, svc_c);
				}
				return conn;
			}
			if (listener != nil) {
				rw_fp_finalize_dead_nsxpc(listener, nil);
			}
		}
	}
	return orig_fn != NULL ? orig_fn(self, _cmd, serviceName, options) : nil;
}

static id
hook_fp_devtype_nil_only(id self, SEL _cmd)
{
	(void)self;
	(void)_cmd;
	return nil;
}

/*
 * v58-wave22: C-level libxpc FairPlay IPC short-circuit.
 * Obfuscated CoreADI/FairPlay C helpers (_XtCqEf5X, _CjHbHx, MusicLibrary/HomeSharing)
 * call bootstrap_look_up / bootstrap_look_up2 / xpc_connection_create_mach_service
 * directly in libxpc.dylib, bypassing ObjC hooks. All 3 23G90 prologues are verified
 * PAC-clean (pacibsp + sub/stp/add, 0 PC-relative instructions in first 4 insns).
 * For xpc_connection_create_mach_service, we synthesize a genuine cancelled client
 * connection via rw_fp_create_dead_xpc_client() on a dedicated private serial
 * background queue (never attaching the caller's targetq, which would deadlock
 * main-thread sync IPC in libdispatch with peer == <self>, and never returning a
 * raw listener, which would SIGABRT on send) with +1 raw ownership matching C/ARC
 * callers and zero launchd IPC.
 */
typedef int (*rw_bs_lookup_fn_t)(uint32_t bp, const char *service_name, uint32_t *sp);
typedef int (*rw_bs_lookup2_fn_t)(uint32_t bp, const char *service_name, uint32_t *sp,
    pid_t target_pid, uint64_t flags);
typedef void *(*rw_xpc_create_mach_fn_t)(const char *name, void *targetq, uint64_t flags);
typedef void *(*rw_xpc_create_anon_fn_t)(const char *name, void *targetq);
typedef void *(*rw_xpc_ep_create_fn_t)(void *listener);
typedef void *(*rw_xpc_create_from_ep_fn_t)(void *endpoint);
typedef void (*rw_xpc_set_tq_fn_t)(void *conn, void *targetq);
typedef void (*rw_xpc_set_ev_fn_t)(void *conn, void *handler_block);
typedef void (*rw_xpc_void_fn_t)(void *obj);

/* FairPlay C-IPC interposed via DYLD_INTERPOSE */
static rw_xpc_create_anon_fn_t g_fn_xpc_create = NULL;
static rw_xpc_ep_create_fn_t g_fn_xpc_ep_create = NULL;
static rw_xpc_create_from_ep_fn_t g_fn_xpc_create_from_ep = NULL;
static rw_xpc_set_tq_fn_t g_fn_xpc_set_tq = NULL;
static rw_xpc_set_ev_fn_t g_fn_xpc_set_ev = NULL;
static rw_xpc_void_fn_t g_fn_xpc_cancel = NULL;
static rw_xpc_void_fn_t g_fn_xpc_resume = NULL;
static rw_xpc_void_fn_t g_fn_xpc_release = NULL;
static pthread_mutex_t g_fp_ipc_mu = PTHREAD_MUTEX_INITIALIZER;
static volatile uint32_t g_fp_c_ipc_blocked = 0u;
static __thread int t_in_fp_xpc_hook = 0;

static int
hook_fp_bootstrap_look_up(uint32_t bp, const char *service_name, uint32_t *sp)
{
	if (__atomic_load_n(&g_fp_ipc_active, __ATOMIC_ACQUIRE) &&
	    rw_store_should_short_circuit_bootstrap(!rw_fp_can_probe_native(), service_name)) {
		if (sp != NULL) {
			*sp = 0u;
		}
		uint32_t prior = __atomic_fetch_add(&g_fp_c_ipc_blocked, 1u, __ATOMIC_RELAXED);
		if (prior == 0u && g_store_verbose) {
			rw_log("unixnu_auth[%s]: short-circuited bootstrap_look_up(%s)\n", g_proc, service_name);
		}
		return RW_FP_BOOTSTRAP_UNKNOWN_SERVICE;
	}
	return bootstrap_look_up(bp, service_name, sp);
}

static int
hook_fp_bootstrap_look_up2(uint32_t bp, const char *service_name, uint32_t *sp,
    pid_t target_pid, uint64_t flags)
{
	if (__atomic_load_n(&g_fp_ipc_active, __ATOMIC_ACQUIRE) &&
	    rw_store_should_short_circuit_bootstrap(!rw_fp_can_probe_native(), service_name)) {
		if (sp != NULL) {
			*sp = 0u;
		}
		uint32_t prior = __atomic_fetch_add(&g_fp_c_ipc_blocked, 1u, __ATOMIC_RELAXED);
		if (prior == 0u && g_store_verbose) {
			rw_log("unixnu_auth[%s]: short-circuited bootstrap_look_up2(%s)\n", g_proc, service_name);
		}
		return RW_FP_BOOTSTRAP_UNKNOWN_SERVICE;
	}
	return bootstrap_look_up2(bp, service_name, sp, target_pid, flags);
}

static XPC_RETURNS_RETAINED xpc_connection_t
hook_fp_xpc_create_mach(const char *name, dispatch_queue_t targetq, uint64_t flags)
{
	if (__atomic_load_n(&g_fp_ipc_active, __ATOMIC_ACQUIRE) &&
	    t_in_fp_xpc_hook == 0 &&
	    rw_store_should_short_circuit_bootstrap(!rw_fp_can_probe_native(), name)) {
		t_in_fp_xpc_hook++;
		xpc_connection_t client = rw_fp_create_dead_xpc_client();
		t_in_fp_xpc_hook--;
		if (client != NULL) {
			uint32_t prior = __atomic_fetch_add(&g_fp_c_ipc_blocked, 1u, __ATOMIC_RELAXED);
			if (prior == 0u && g_store_verbose) {
				rw_log("unixnu_auth[%s]: short-circuited xpc_connection_create_mach_service(%s)\n",
				    g_proc, name);
			}
			return client;
		}
	}
	return unixnu_orig_xpc_connection_create_mach_service(name, targetq, flags);
}

DYLD_INTERPOSE(hook_fp_bootstrap_look_up, bootstrap_look_up);
DYLD_INTERPOSE(hook_fp_bootstrap_look_up2, bootstrap_look_up2);
DYLD_INTERPOSE(hook_fp_xpc_create_mach, unixnu_orig_xpc_connection_create_mach_service);

static void
install_fp_ipc_hooks(void)
{
	static bool fp_ipc_done = false;
	if (!rw_store_proc_wants_fp_guard_w22(g_is_store_proc, g_is_passd, g_is_fp_guard_only)) {
		return;
	}
	if (!rw_store_should_install_fp_ipc_hooks(g_is_store_proc, g_is_passd, g_is_fp_guard_only,
	        rw_fp_daemon_files_present(), g_fp_force_probe)) {
		return;
	}
	pthread_mutex_lock(&g_fp_ipc_mu);
	if (fp_ipc_done) {
		pthread_mutex_unlock(&g_fp_ipc_mu);
		return;
	}
	fp_ipc_done = true;
	rw_xpc_create_anon_fn_t fn_create =
	    (rw_xpc_create_anon_fn_t)dlsym(RTLD_DEFAULT, "xpc_connection_create");
	rw_xpc_ep_create_fn_t fn_ep =
	    (rw_xpc_ep_create_fn_t)dlsym(RTLD_DEFAULT, "xpc_endpoint_create");
	rw_xpc_create_from_ep_fn_t fn_from_ep =
	    (rw_xpc_create_from_ep_fn_t)dlsym(RTLD_DEFAULT, "xpc_connection_create_from_endpoint");
	rw_xpc_set_tq_fn_t fn_set_tq =
	    (rw_xpc_set_tq_fn_t)dlsym(RTLD_DEFAULT, "xpc_connection_set_target_queue");
	rw_xpc_set_ev_fn_t fn_set_ev =
	    (rw_xpc_set_ev_fn_t)dlsym(RTLD_DEFAULT, "xpc_connection_set_event_handler");
	rw_xpc_void_fn_t fn_cancel =
	    (rw_xpc_void_fn_t)dlsym(RTLD_DEFAULT, "xpc_connection_cancel");
	rw_xpc_void_fn_t fn_resume =
	    (rw_xpc_void_fn_t)dlsym(RTLD_DEFAULT, "xpc_connection_resume");
	rw_xpc_void_fn_t fn_release =
	    (rw_xpc_void_fn_t)dlsym(RTLD_DEFAULT, "xpc_release");
	if (fn_create != NULL && fn_ep != NULL && fn_from_ep != NULL &&
	    fn_set_ev != NULL && fn_cancel != NULL && fn_resume != NULL && fn_release != NULL) {
		__atomic_store_n(&g_fn_xpc_create, fn_create, __ATOMIC_RELEASE);
		__atomic_store_n(&g_fn_xpc_ep_create, fn_ep, __ATOMIC_RELEASE);
		__atomic_store_n(&g_fn_xpc_create_from_ep, fn_from_ep, __ATOMIC_RELEASE);
		__atomic_store_n(&g_fn_xpc_set_tq, fn_set_tq, __ATOMIC_RELEASE);
		__atomic_store_n(&g_fn_xpc_set_ev, fn_set_ev, __ATOMIC_RELEASE);
		__atomic_store_n(&g_fn_xpc_cancel, fn_cancel, __ATOMIC_RELEASE);
		__atomic_store_n(&g_fn_xpc_resume, fn_resume, __ATOMIC_RELEASE);
		__atomic_store_n(&g_fn_xpc_release, fn_release, __ATOMIC_RELEASE);
	}
	__atomic_store_n(&g_fp_ipc_active, true, __ATOMIC_RELEASE);
	pthread_mutex_unlock(&g_fp_ipc_mu);
	rw_record_boot_hooks(RW_GRP_FP, 3);
}

static void
install_fp_guard_hooks(void)
{
	static int done_fp_ctx = 0;
	static int done_kb_fp = 0;
	static int done_ss_fp = 0;
	static int done_sap_ctx = 0;
	static int done_fp_xpc = 0;
	static int done_ua_nil = 0;

	if (!rw_store_proc_wants_fp_guard_w22(g_is_store_proc, g_is_passd, g_is_fp_guard_only)) {
		return;
	}
	if (!done_fp_ctx && objc_getClass("AMSFairPlayContext") != Nil) {
		if (rw_hook_method("AMSFairPlayContext", "fairplayContextIDWithError:", false,
		        (IMP)hook_ams_fp_ctx_id, (IMP *)&orig_ams_fp_ctx_id)) {
			done_fp_ctx = 1;
			rw_record_boot_hooks(RW_GRP_FP, 1);
		}
	}
	if (!done_kb_fp && objc_getClass("AMSKeybag") != Nil) {
		int cnt = 0;
		cnt += rw_hook_method("AMSKeybag", "fairplayContextWithError:", false,
		    (IMP)hook_kb_fp_ctx, (IMP *)&orig_kb_fp_ctx) ? 1 : 0;
		cnt += rw_hook_method("AMSKeybag", "fairplayContextWithErrorForSwift:", false,
		    (IMP)hook_kb_fp_ctx_swift, (IMP *)&orig_kb_fp_ctx_swift) ? 1 : 0;
		cnt += rw_hook_method("AMSKeybag", "importDiversityBagWithData:error:", false,
		    (IMP)hook_kb_import_div, (IMP *)&orig_kb_import_div) ? 1 : 0;
		if (cnt > 0) {
			done_kb_fp = 1;
			rw_record_boot_hooks(RW_GRP_FP, cnt);
		}
	}
	if (!done_ss_fp &&
	    (objc_getClass("SSDevice") != Nil || objc_getClass("SSVFairPlaySubscriptionController") != Nil)) {
		int cnt = 0;
		cnt += rw_hook_method("SSDevice", "_fairPlayDeviceTypeString", false,
		    (IMP)hook_ss_fp_devtype, (IMP *)&orig_ss_fp_devtype) ? 1 : 0;
		cnt += rw_hook_method("SSVFairPlaySubscriptionController", "_enumerateSubscriptionInfoUsingBlock:", false,
		    (IMP)hook_ssv_sub_enum, (IMP *)&orig_ssv_sub_enum) ? 1 : 0;
		cnt += rw_hook_method("SSVFairPlaySubscriptionController", "subscriptionStatusForAccountUniqueIdentifier:", false,
		    (IMP)hook_ssv_sub_status, (IMP *)&orig_ssv_sub_status) ? 1 : 0;
		cnt += rw_hook_method("SSVFairPlaySubscriptionController", "stopSubscriptionLease:", false,
		    (IMP)hook_ssv_sub_stop, (IMP *)&orig_ssv_sub_stop) ? 1 : 0;
		cnt += rw_hook_method("SSVFairPlaySubscriptionController", "importSubscriptionKeyBagData:returningError:", false,
		    (IMP)hook_ssv_sub_import1, (IMP *)&orig_ssv_sub_import1) ? 1 : 0;
		cnt += rw_hook_method("SSVFairPlaySubscriptionController", "importSubscriptionKeyBagData:leaseInfoData:returningError:", false,
		    (IMP)hook_ssv_sub_import2, (IMP *)&orig_ssv_sub_import2) ? 1 : 0;
		cnt += rw_hook_method("SSVFairPlaySubscriptionController",
		    "generateSubscriptionBagRequestWithAccountUniqueIdentifier:transactionType:machineIDData:returningSubscriptionBagData:error:",
		    false, (IMP)hook_ssv_sub_genbag, (IMP *)&orig_ssv_sub_genbag) ? 1 : 0;
		if (cnt > 0) {
			done_ss_fp = 1;
			rw_record_boot_hooks(RW_GRP_FP, cnt);
		}
	}
	if (!done_sap_ctx && objc_getClass("SSVFairPlaySAPContext") != Nil) {
		if (rw_hook_method("SSVFairPlaySAPContext", "initWithSAPVersion:", false,
		        (IMP)hook_ssv_sap_ctx_init, (IMP *)&orig_ssv_sap_ctx_init)) {
			done_sap_ctx = 1;
			rw_record_boot_hooks(RW_GRP_FP, 1);
		}
	}
	if (!done_fp_xpc && objc_getClass("NSXPCConnection") != Nil) {
		if (rw_hook_method("NSXPCConnection", "initWithMachServiceName:options:", false,
		        (IMP)hook_fp_xpc_init_mach, (IMP *)&orig_fp_xpc_init_mach)) {
			done_fp_xpc = 1;
			rw_record_boot_hooks(RW_GRP_FP, 1);
		}
	}
	if (!done_ua_nil && (g_is_passd || g_is_fp_guard_only) && objc_getClass("AMSUserAgent") != Nil) {
		if (rw_hook_method("AMSUserAgent", "_sharedComponentFairPlayDeviceType", false,
		        (IMP)hook_fp_devtype_nil_only, NULL)) {
			done_ua_nil = 1;
			rw_record_boot_hooks(RW_GRP_FP, 1);
		}
	}
	if (g_is_fp_guard_only && done_fp_ctx && done_kb_fp && done_ss_fp && done_sap_ctx && done_fp_xpc && done_ua_nil) {
		__atomic_store_n(&g_fp_guard_only_all_done, 1, __ATOMIC_RELEASE);
		if (g_is_itunescloudd) {
			__atomic_store_n(&g_itunescloudd_all_done, 1, __ATOMIC_RELEASE);
		}
	}
}

static void try_hook_metal_vfx(void) {}

/* NSPPrivateAccessTokenFetcher fast error (eliminates 30s timeout stall) */
static void (*orig_pat_fetch)(id, SEL, dispatch_queue_t, id);
static volatile int g_pat_hooked = 0;

static void
hook_pat_fetch(id self, SEL _cmd, dispatch_queue_t queue, id handler)
{
	(void)self;
	(void)_cmd;
	if (handler == nil) {
		return;
	}
	static int logged = 0;
	if (__atomic_fetch_add(&logged, 1, __ATOMIC_RELAXED) < 2) {
		rw_log("unixnu_auth[%s]: PAT unavailable -> immediate fallback\n", g_proc);
	}
	void (^done)(NSData *, NSError *) = [(void (^)(NSData *, NSError *))handler copy];
	NSError *err = [NSError errorWithDomain:@"NSPErrorDomain"
	                                   code:1
	                               userInfo:@{ NSLocalizedDescriptionKey: @"PAT unavailable on device" }];
	dispatch_queue_t q = queue != nil ? queue : dispatch_get_global_queue(QOS_CLASS_DEFAULT, 0);
	dispatch_async(q, ^{
		done(nil, err);
	});
}

static void
try_hook_pat(void)
{
	if (g_pat_hooked) {
		return;
	}
	if (rw_hook_method("NSPPrivateAccessTokenFetcher", "fetchTokenWithQueue:completionHandler:",
	        false, (IMP)hook_pat_fetch, (IMP *)&orig_pat_fetch)) {
		g_pat_hooked = 1;
		rw_record_boot_hooks(RW_GRP_PAT, 1);
		if (g_store_verbose) {
			rw_log("unixnu_auth[%s]: hooked NSPPrivateAccessTokenFetcher\n", g_proc);
		}
	}
}

static void
install_mescal_hooks(void)
{
	static int done_ams = 0;
	static int done_ssv = 0;
	if (!done_ams &&
	    (objc_getClass("AMSMescalSession") != Nil ||
	     objc_getClass("AMSMescal") != Nil ||
	     objc_getClass("AMSMescalFairPlay") != Nil)) {
		int cnt = 0;
		cnt += rw_hook_method("AMSMescalSession", "signData:bag:error:", false,
		    (IMP)hook_mescal_session_signErr, (IMP *)&orig_mescal_session_signErr) ? 1 : 0;
		cnt += rw_hook_method("AMSMescalSession", "signData:bag:", false,
		    (IMP)hook_mescal_session_signBag, (IMP *)&orig_mescal_session_signBag) ? 1 : 0;
		cnt += rw_hook_method("AMSMescal", "signaturePromiseFromData:type:bag:", true,
		    (IMP)hook_mescal_sigPromise, (IMP *)&orig_mescal_sigPromise) ? 1 : 0;
		cnt += rw_hook_method("AMSMescalFairPlay", "signData:error:", false,
		    (IMP)hook_fp_signData, (IMP *)&orig_fp_signData) ? 1 : 0;
		cnt += rw_hook_method("AMSMescalFairPlay", "primingSignatureForData:error:", false,
		    (IMP)hook_fp_primingSig, (IMP *)&orig_fp_primingSig) ? 1 : 0;
		cnt += rw_hook_method("AMSMescalFairPlay", "_teardownSession", false,
		    (IMP)hook_fp_teardown, (IMP *)&orig_fp_teardown) ? 1 : 0;
		cnt += rw_hook_method("AMSMescalFairPlay", "initWithMescalType:logKey:error:", false,
		    (IMP)hook_fp_initType, (IMP *)&orig_fp_initType) ? 1 : 0;
		cnt += rw_hook_method("AMSMescalFairPlay", "exchangeData:error:", false,
		    (IMP)hook_fp_exchangeData, (IMP *)&orig_fp_exchangeData) ? 1 : 0;
		cnt += rw_hook_method("AMSMescalFairPlay", "isComplete", false,
		    (IMP)hook_fp_isComplete, (IMP *)&orig_fp_isComplete) ? 1 : 0;
		cnt += rw_hook_method("AMSMescalFairPlay", "verifySignature:forData:error:", false,
		    (IMP)hook_fp_verifySig, (IMP *)&orig_fp_verifySig) ? 1 : 0;
		cnt += rw_hook_method("AMSMescalFairPlay", "verifyPrimeSignature:error:", false,
		    (IMP)hook_fp_verifyPrime, (IMP *)&orig_fp_verifyPrime) ? 1 : 0;
		if (cnt > 0) {
			done_ams = 1;
			__atomic_store_n(&g_mescal_ams_done, 1, __ATOMIC_RELEASE);
			rw_record_boot_hooks(RW_GRP_MESCAL, cnt);
			if (g_store_verbose) {
				rw_log("unixnu_auth[%s]: mescal hooks installed (%d)\n", g_proc, cnt);
			}
		}
	}
	if (!done_ssv && g_is_store_proc && objc_getClass("SSVFairPlaySAPSession") != Nil) {
		int cnt = 0;
		cnt += rw_hook_method("SSVFairPlaySAPSession", "signatureWithData:error:", false,
		    (IMP)hook_ssv_sig_err, (IMP *)&orig_ssv_sig_err) ? 1 : 0;
		cnt += rw_hook_method("SSVFairPlaySAPSession", "_signData:error:", false,
		    (IMP)hook_ssv_isign_err, (IMP *)&orig_ssv_isign_err) ? 1 : 0;
		cnt += rw_hook_method("SSVFairPlaySAPSession", "signData:completionBlock:", false,
		    (IMP)hook_ssv_sign_comp, (IMP *)&orig_ssv_sign_comp) ? 1 : 0;
		cnt += rw_hook_method("SSVFairPlaySAPSession", "primed", false,
		    (IMP)hook_ssv_primed, (IMP *)&orig_ssv_primed) ? 1 : 0;
		if (cnt > 0) {
			done_ssv = 1;
			rw_record_boot_hooks(RW_GRP_SSV, cnt);
			if (g_store_verbose) {
				rw_log("unixnu_auth[%s]: SSVFairPlaySAPSession hooks installed (%d)\n", g_proc, cnt);
			}
		}
	}
	install_fp_guard_hooks();
}

/* ============================================================================
 * PART 2: App Store catalog / accountsd / icon / network compatibility
 * ============================================================================ */

static pthread_mutex_t g_token_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t g_token_cv = PTHREAD_COND_INITIALIZER;
static char g_api_token[1536] = "";
static int64_t g_api_token_ts_ms = 0LL;
static volatile int g_api_token_inflight = 0;

static void
rw_store_captured_jwt_cstr(const char *tok, size_t len)
{
	if (!rw_media_token_is_valid_jwt(tok, len)) {
		return;
	}
	int64_t now_ms = rw_monotonic_ms();
	pthread_mutex_lock(&g_token_mu);
	bool changed = (strcmp(g_api_token, tok) != 0);
	strlcpy(g_api_token, tok, sizeof(g_api_token));
	g_api_token_ts_ms = now_ms;
	pthread_cond_broadcast(&g_token_cv);
	pthread_mutex_unlock(&g_token_mu);
	if (changed) {
		rw_log("unixnu_auth[%s]: captured genuine storefront media JWT (%zu chars)\n", g_proc, len);
	}
}

static void
rw_capture_api_token(NSData *data)
{
	if (data == nil || data.length < 40u || data.length > 65536u) {
		return;
	}
	id parsed = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
	if (![parsed isKindOfClass:[NSDictionary class]]) {
		return;
	}
	NSDictionary *dict = (NSDictionary *)parsed;
	id tokObj = dict[@"token"];
	if (![tokObj isKindOfClass:[NSString class]]) {
		tokObj = dict[@"mediaToken"];
	}
	if (![tokObj isKindOfClass:[NSString class]]) {
		id sub = dict[@"data"];
		if ([sub isKindOfClass:[NSDictionary class]]) {
			tokObj = ((NSDictionary *)sub)[@"token"];
		}
	}
	if (![tokObj isKindOfClass:[NSString class]]) {
		return;
	}
	const char *cs = [(NSString *)tokObj UTF8String];
	if (cs == NULL) {
		return;
	}
	rw_store_captured_jwt_cstr(cs, strlen(cs));
}

static bool
rw_media_token_obj_is_poisoned(id tokObj)
{
	if (tokObj == nil || ![tokObj respondsToSelector:sel_registerName("tokenString")]) {
		return false;
	}
	id ts = ((id (*)(id, SEL))objc_msgSend)(tokObj, sel_registerName("tokenString"));
	if (![ts isKindOfClass:[NSString class]]) {
		return false;
	}
	const char *cs = [(NSString *)ts UTF8String];
	return cs != NULL && rw_media_token_is_poisoned_fake(cs, strlen(cs));
}

static id
rw_make_media_token(void)
{
	Class tokCls = objc_getClass("AMSMediaToken");
	if (tokCls == Nil) {
		return nil;
	}
	char buf[1536] = "";
	int64_t ts_ms = 0LL;
	pthread_mutex_lock(&g_token_mu);
	strlcpy(buf, g_api_token, sizeof(buf));
	ts_ms = g_api_token_ts_ms;
	pthread_mutex_unlock(&g_token_mu);

	size_t blen = strlen(buf);
	int64_t now_ms = rw_monotonic_ms();
	/* NEVER fabricate a fake token string; only construct from a fresh genuine JWT. */
	if (blen == 0u || !rw_media_token_is_valid_jwt(buf, blen) ||
	    ts_ms <= 0LL || now_ms < ts_ms || (now_ms - ts_ms) >= 3600000LL) {
		return nil;
	}
	NSString *tokStr = [NSString stringWithUTF8String:buf];
	if (tokStr == nil) {
		return nil;
	}
	NSDate *exp = [NSDate dateWithTimeIntervalSinceNow:3600.0];
	typedef id (*rw_media_tok_init_fn_t)(__attribute__((ns_consumed)) id, SEL, id, id, double, BOOL)
	    __attribute__((ns_returns_retained));
	id alloc = ((rw_objc_alloc_fn_t)objc_msgSend)((id)tokCls, sel_registerName("alloc"));
	if (alloc == nil) {
		return nil;
	}
	return ((rw_media_tok_init_fn_t)objc_msgSend)(
	    alloc, sel_registerName("initWithString:expirationDate:lifetime:valid:"),
	    tokStr, exp, 3600.0, YES);
}

/* accountsd: initialize iTunes Store account type once on daemon queue */
static id (*orig_acd_moc)(id, SEL);
static id
hook_acd_moc(id self, SEL _cmd)
{
	static int ran = 0;
	id ctx = orig_acd_moc != NULL ? orig_acd_moc(self, _cmd) : nil;
	if (__atomic_exchange_n(&ran, 1, __ATOMIC_ACQ_REL) == 0) {
		Class initCls = objc_getClass("ACDDatabaseInitializer");
		if (initCls != Nil) {
			id alloc = ((rw_objc_alloc_fn_t)objc_msgSend)((id)initCls, sel_registerName("alloc"));
			id initr = alloc != nil ? ((rw_objc_init1_fn_t)objc_msgSend)(
			    alloc, sel_registerName("initWithDatabaseConnection:"), self) : nil;
			if (initr != nil) {
				((void (*)(id, SEL))objc_msgSend)(initr, sel_registerName("_addiTunesStoreAccountType"));
				NSError *err = nil;
				BOOL ok = ((BOOL (*)(id, SEL, NSError *__autoreleasing *))objc_msgSend)(
				    self, sel_registerName("saveWithError:"), &err);
				if (rw_store_should_emit_routine_console(g_store_verbose, !ok || err != nil)) {
					rw_log("unixnu_auth[accountsd]: _addiTunesStoreAccountType saved=%d err=%s\n",
					    ok ? 1 : 0, err ? err.localizedDescription.UTF8String : "none");
				}
			}
		}
	}
	return ctx;
}

/* Dynamic Storefront learner & getters (Wave 12) */
static pthread_mutex_t g_sf_mu = PTHREAD_MUTEX_INITIALIZER;
static __thread int t_in_sf_resolve = 0;

static bool
rw_storefront_is_valid(NSString *sf)
{
	if (![sf isKindOfClass:[NSString class]]) {
		return false;
	}
	const char *s = sf.UTF8String;
	if (s == NULL || s[0] < '1' || s[0] > '9') {
		return false;
	}
	size_t len = strlen(s);
	if (len == 0u || len > 48u) {
		return false;
	}
	for (size_t i = 0u; i < len; i++) {
		unsigned char c = (unsigned char)s[i];
		if (c < 0x21u || c > 0x7eu) {
			return false;
		}
	}
	return true;
}

static NSString *
rw_current_storefront(void)
{
	pthread_mutex_lock(&g_sf_mu);
	NSString *cur = g_storefront;
	pthread_mutex_unlock(&g_sf_mu);
	return cur != nil ? cur : @DEFAULT_STOREFRONT;
}

static void
rw_learn_storefront(NSString *sf, bool persist)
{
	if (!rw_storefront_is_valid(sf)) {
		return;
	}
	NSString *copySf = [sf copy];
	bool changed = false;
	pthread_mutex_lock(&g_sf_mu);
	if (g_storefront == nil || ![g_storefront isEqualToString:copySf]) {
		g_storefront = copySf;
		changed = true;
	}
	pthread_mutex_unlock(&g_sf_mu);
	if (changed) {
		rw_log("unixnu_auth[%s]: learned dynamic storefront=%s\n", g_proc, copySf.UTF8String);
		if (persist) {
			char tmpPath[128];
			snprintf(tmpPath, sizeof(tmpPath), "%s.%d.tmp", RW_STOREFRONT_PERSIST_PATH, (int)getpid());
			int fd = open(tmpPath, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, 0644);
			if (fd >= 0) {
				const char *utf8 = copySf.UTF8String;
				size_t ulen = utf8 != NULL ? strlen(utf8) : 0u;
				bool ok = (ulen > 0u && write(fd, utf8, ulen) == (ssize_t)ulen && write(fd, "\n", 1u) == 1);
				close(fd);
				if (ok) {
					(void)rename(tmpPath, RW_STOREFRONT_PERSIST_PATH);
				} else {
					(void)unlink(tmpPath);
				}
			}
		}
	}
}

static id (*orig_ams_storefront)(id, SEL);

static NSString *
rw_resolve_active_or_current_storefront(void)
{
	if (t_in_sf_resolve == 0 && orig_ams_storefront != NULL) {
		t_in_sf_resolve++;
		Class storeCls = objc_getClass("ACAccountStore");
		SEL sharedSel = sel_registerName("ams_sharedAccountStore");
		SEL activeSel = sel_registerName("ams_activeiTunesAccount");
		SEL sfSel = sel_registerName("ams_storefront");
		if (storeCls != Nil && [storeCls respondsToSelector:sharedSel]) {
			id store = ((id (*)(id, SEL))objc_msgSend)(storeCls, sharedSel);
			if (store != nil && [store respondsToSelector:activeSel]) {
				id acct = ((id (*)(id, SEL))objc_msgSend)(store, activeSel);
				if (acct != nil) {
					id activeSf = orig_ams_storefront(acct, sfSel);
					if ([activeSf isKindOfClass:[NSString class]] && rw_storefront_is_valid((NSString *)activeSf)) {
						rw_learn_storefront((NSString *)activeSf, true);
						t_in_sf_resolve--;
						return (NSString *)activeSf;
					}
				}
			}
		}
		t_in_sf_resolve--;
	}
	return rw_current_storefront();
}

static bool
rw_account_is_local(id acct)
{
	if (acct == nil) {
		return false;
	}
	SEL localSel = sel_registerName("ams_isLocalAccount");
	if ([acct respondsToSelector:localSel]) {
		return ((BOOL (*)(id, SEL))objc_msgSend)(acct, localSel) != NO;
	}
	return false;
}

static id
hook_ams_storefront(id self, SEL _cmd)
{
	id was = orig_ams_storefront != NULL ? orig_ams_storefront(self, _cmd) : nil;
	if ([was isKindOfClass:[NSString class]] && rw_storefront_is_valid((NSString *)was)) {
		if (!rw_account_is_local(self)) {
			rw_learn_storefront((NSString *)was, true);
		}
		return was;
	}
	return rw_resolve_active_or_current_storefront();
}

static id (*orig_ams_storefront_media)(id, SEL, id);
static id
hook_ams_storefront_media(id self, SEL _cmd, id mediaType)
{
	id was = orig_ams_storefront_media != NULL ? orig_ams_storefront_media(self, _cmd, mediaType) : nil;
	if ([was isKindOfClass:[NSString class]] && rw_storefront_is_valid((NSString *)was)) {
		if (!rw_account_is_local(self)) {
			rw_learn_storefront((NSString *)was, true);
		}
		return was;
	}
	return rw_resolve_active_or_current_storefront();
}

static id (*orig_cached_storefront)(id, SEL);
static id
hook_cached_storefront(id self, SEL _cmd)
{
	id was = orig_cached_storefront != NULL ? orig_cached_storefront(self, _cmd) : nil;
	if ([was isKindOfClass:[NSString class]] && rw_storefront_is_valid((NSString *)was)) {
		return was;
	}
	return rw_resolve_active_or_current_storefront();
}

static id (*orig_bag_storefront_fixed)(id, SEL, id);
static id
hook_bag_storefront_fixed(id self, SEL _cmd, id mediaType)
{
	id was = orig_bag_storefront_fixed != NULL ? orig_bag_storefront_fixed(self, _cmd, mediaType) : nil;
	if ([was isKindOfClass:[NSString class]] && rw_storefront_is_valid((NSString *)was)) {
		return was;
	}
	return rw_resolve_active_or_current_storefront();
}

static id (*orig_bag_storefront_active)(id, SEL, id);
static id
hook_bag_storefront_active(id self, SEL _cmd, id mediaType)
{
	id was = orig_bag_storefront_active != NULL ? orig_bag_storefront_active(self, _cmd, mediaType) : nil;
	if ([was isKindOfClass:[NSString class]] && rw_storefront_is_valid((NSString *)was)) {
		return was;
	}
	return rw_resolve_active_or_current_storefront();
}

/* Deadlock & compatibility guards */
static id (*orig_fp_devtype)(id, SEL);
static id
hook_fp_devtype(id self, SEL _cmd)
{
	/*
	 * Return nil on non-SEP boards (matching hook_fp_devtype_accountsd and
	 * hook_fp_devtype_nil_only) to avoid FairPlay -42184 without polluting
	 * AppStore's User-Agent with a bogus client token.
	 */
	if (!rw_fp_can_probe_native()) {
		return nil;
	}
	return orig_fp_devtype != NULL ? orig_fp_devtype(self, _cmd) : nil;
}

/*
 * accountsd-specific -[AMSUserAgent _sharedComponentFairPlayDeviceType]:
 * 23G90 AppleMediaServices (0x1932ea7a0) formats "dt:%lu" or returns nil when
 * AMSFairPlayGetDeviceType fails (-42184). Returning nil directly suppresses the
 * -42184 FairPlay error while keeping the authentic Accounts/113 iOS/26.6.2 UA intact.
 */
static id (*orig_fp_devtype_acd)(id, SEL);
static id
hook_fp_devtype_accountsd(id self, SEL _cmd)
{
	(void)self;
	(void)_cmd;
	return nil;
}

static id
rw_account_continue_block(id self, SEL _cmd, id block)
{
	(void)_cmd;
	Class promiseCls = objc_getClass("AMSPromise");
	if (promiseCls != Nil) {
		id p = ((id (*)(id, SEL, id))objc_msgSend)(
		    (id)promiseCls, sel_registerName("promiseWithResult:"), self);
		if (p != nil) {
			if (block != nil) {
				return ((id (*)(id, SEL, id))objc_msgSend)(p, sel_registerName("continueWithBlock:"), block);
			}
			return p;
		}
	}
	if (block != nil) {
		id (^cb)(id, id) = (id (^)(id, id))block;
		return cb(self, nil);
	}
	return nil;
}

static id
rw_account_then_block(id self, SEL _cmd, id block)
{
	(void)_cmd;
	Class promiseCls = objc_getClass("AMSPromise");
	if (promiseCls != Nil) {
		id p = ((id (*)(id, SEL, id))objc_msgSend)(
		    (id)promiseCls, sel_registerName("promiseWithResult:"), self);
		if (p != nil) {
			if (block != nil) {
				return ((id (*)(id, SEL, id))objc_msgSend)(p, sel_registerName("thenWithBlock:"), block);
			}
			return p;
		}
	}
	if (block != nil) {
		id (^cb)(id) = (id (^)(id))block;
		return cb(self);
	}
	return nil;
}

static void
rw_teach_account_promise(void)
{
	static int done = 0;
	if (__atomic_load_n(&done, __ATOMIC_ACQUIRE)) {
		return;
	}
	Class acctCls = objc_getClass("ACAccount");
	if (acctCls == Nil) {
		return;
	}
	if (__atomic_exchange_n(&done, 1, __ATOMIC_ACQ_REL) != 0) {
		return;
	}
	if (class_getInstanceMethod(acctCls, sel_registerName("continueWithBlock:")) == NULL) {
		class_addMethod(acctCls, sel_registerName("continueWithBlock:"), (IMP)rw_account_continue_block, "@@:@?");
	}
	if (class_getInstanceMethod(acctCls, sel_registerName("thenWithBlock:")) == NULL) {
		class_addMethod(acctCls, sel_registerName("thenWithBlock:"), (IMP)rw_account_then_block, "@@:@?");
	}
}

static __thread int t_in_acct_for_media = 0;
static id (*orig_acct_for_media)(id, SEL, id, BOOL);
static id
hook_acct_for_media(id self, SEL _cmd, id mediaType, BOOL updateSf)
{
	rw_teach_account_promise();
	/*
	 * Never invoke synchronous ams_localiTunesAccount XPC on the main thread
	 * or re-entrantly; delegate straight to Apple's asynchronous promise path.
	 */
	if (rw_is_main_thread() || t_in_acct_for_media > 0) {
		return orig_acct_for_media != NULL ? orig_acct_for_media(self, _cmd, mediaType, updateSf) : nil;
	}
	id local = nil;
	SEL localSel = sel_registerName("ams_localiTunesAccount");
	if ([self respondsToSelector:localSel]) {
		t_in_acct_for_media++;
		local = ((id (*)(id, SEL))objc_msgSend)(self, localSel);
		t_in_acct_for_media--;
	}
	Class promiseCls = objc_getClass("AMSPromise");
	if (rw_store_acct_for_media_decide(local != nil, promiseCls != Nil) == RW_LOCAL_ACCT_PROMISE_LOCAL) {
		return ((id (*)(id, SEL, id))objc_msgSend)((id)promiseCls, sel_registerName("promiseWithResult:"), local);
	}
	if (orig_acct_for_media != NULL) {
		return orig_acct_for_media(self, _cmd, mediaType, updateSf);
	}
	return nil;
}

static id (*orig_update_sf)(id, SEL, id);
static id
hook_update_sf(id self, SEL _cmd, id account)
{
	Class bpCls = objc_getClass("AMSBinaryPromise");
	if (bpCls != Nil) {
		return ((id (*)(id, SEL))objc_msgSend)((id)bpCls, sel_registerName("promiseWithSuccess"));
	}
	if (orig_update_sf != NULL) {
		return orig_update_sf(self, _cmd, account);
	}
	return nil;
}

static void (*orig_asd_start_purchase)(id, SEL, id, id);
static void
hook_asd_start_purchase(id self, SEL _cmd, id purchase, id handler)
{
	long long item_id = 0;
	NSString *bidStr = nil;
	if (purchase != nil) {
		SEL itemSel = sel_registerName("itemID");
		if ([purchase respondsToSelector:itemSel]) {
			id num = ((id (*)(id, SEL))objc_msgSend)(purchase, itemSel);
			if ([num isKindOfClass:[NSNumber class]]) {
				item_id = [(NSNumber *)num longLongValue];
			}
		}
		SEL bidSel = sel_registerName("bundleID");
		if ([purchase respondsToSelector:bidSel]) {
			id bid = ((id (*)(id, SEL))objc_msgSend)(purchase, bidSel);
			if ([bid isKindOfClass:[NSString class]]) {
				bidStr = (NSString *)bid;
			}
		}
	}
	const char *bundle = (bidStr != nil && bidStr.UTF8String != NULL && bidStr.UTF8String[0] != '\0')
	    ? bidStr.UTF8String : "nil";
	rw_log("unixnu_auth[%s]: ASDPurchaseManager startPurchase item=%lld bundle=%s\n",
	    g_proc, item_id, bundle);
	if (orig_asd_start_purchase != NULL) {
		orig_asd_start_purchase(self, _cmd, purchase, handler);
	}
}

static NSString *rw_anisette_configured_url(void);
static void rw_dd_capture_purchase_bag(id bag);
static void rw_dd_capture_purchase_account(id acct);

/*
 * App Store passwordless free downloads (setting=3 Never) and 15-minute repeat
 * purchase grace window (setting=2 Sometimes / 900s).
 */
#define UNIXNU_PURCHASE_AUTH_NOTIFY_NAME "org.unixnu.purchase.auth15m"
static int64_t g_last_purchase_auth_mono_sec = 0LL;
static int32_t g_pwd_settings_sync_once = 0;
static volatile int g_store_ams_ui_dialog_done = 0;

static int
rw_purchase_auth_notify_token(void)
{
	static dispatch_once_t once;
	static int tok = -1;
	dispatch_once(&once, ^{
		int t = -1;
		if (notify_register_check(UNIXNU_PURCHASE_AUTH_NOTIFY_NAME, &t) == NOTIFY_STATUS_OK) {
			tok = t;
		}
	});
	return tok;
}

static int64_t
rw_purchase_mono_now_sec(void)
{
	struct timespec ts;
	if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0) {
		return (int64_t)ts.tv_sec;
	}
	return 0LL;
}

static void
rw_note_purchase_auth_ok(const char *src)
{
	int64_t now = rw_purchase_mono_now_sec();
	if (now > 0LL) {
		__atomic_store_n(&g_last_purchase_auth_mono_sec, now, __ATOMIC_RELEASE);
		int tok = rw_purchase_auth_notify_token();
		if (tok >= 0) {
			(void)notify_set_state(tok, (uint64_t)now);
		}
		rw_log("unixnu_auth[%s]: 15-min purchase auth window armed (src=%s)\n",
		    g_proc, src ? src : "?");
	}
}

static bool
rw_within_15min_auth_window(void)
{
	int64_t now = rw_purchase_mono_now_sec();
	if (now <= 0LL) {
		return false;
	}
	int64_t last = __atomic_load_n(&g_last_purchase_auth_mono_sec, __ATOMIC_ACQUIRE);
	if (last > 0LL && now >= last && (now - last) < 900LL) {
		return true;
	}
	int tok = rw_purchase_auth_notify_token();
	if (tok >= 0) {
		uint64_t shared_ts = 0ULL;
		if (notify_get_state(tok, &shared_ts) == NOTIFY_STATUS_OK && shared_ts > 0ULL) {
			int64_t st = (int64_t)shared_ts;
			if (now >= st && (now - st) < 900LL) {
				__atomic_store_n(&g_last_purchase_auth_mono_sec, st, __ATOMIC_RELEASE);
				return true;
			}
		}
	}
	return false;
}

static void
rw_sync_password_settings_once(id acct, id bag)
{
	if (!g_is_appstored || acct == nil || bag == nil) {
		return;
	}
	if (__atomic_exchange_n(&g_pwd_settings_sync_once, 1, __ATOMIC_ACQ_REL) != 0) {
		return;
	}
	Class taskCls = objc_getClass("AMSPasswordSettingsTask");
	SEL initSel = sel_registerName("initWithFreeSetting:paidSetting:account:bag:");
	SEL syncSel = sel_registerName("performSync");
	if (taskCls == Nil || ![taskCls instancesRespondToSelector:initSel] ||
	    ![taskCls instancesRespondToSelector:syncSel]) {
		return;
	}
	id strongAcct = acct;
	id strongBag = bag;
	dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
		id allocObj = ((id (*)(Class, SEL))objc_msgSend)(taskCls, sel_registerName("alloc"));
		id task = allocObj != nil
		    ? ((id (*)(id, SEL, NSUInteger, NSUInteger, id, id))objc_msgSend)(
		          allocObj, initSel, (NSUInteger)3, (NSUInteger)2, strongAcct, strongBag)
		    : nil;
		if (task == nil) {
			return;
		}
		id promise = ((id (*)(id, SEL))objc_msgSend)(task, syncSel);
		SEL finSel = sel_registerName("addFinishBlock:");
		if (promise != nil && [promise respondsToSelector:finSel]) {
			void (^cb)(id, id) = ^(id res, id err) {
				rw_log("unixnu_auth[appstored]: AMSPasswordSettingsTask(free=never,paid=15m) res=%d err=%ld\n",
				    res != nil ? 1 : 0,
				    [err isKindOfClass:[NSError class]] ? (long)[(NSError *)err code] : 0L);
			};
			((void (*)(id, SEL, id))objc_msgSend)(promise, finSel, cb);
		}
	});
}

static bool
rw_nsstr_contains_ci(NSString *s, const char *needle)
{
	if (s == nil || needle == NULL || ![s isKindOfClass:[NSString class]]) {
		return false;
	}
	const char *u = s.UTF8String;
	return (u != NULL && strcasestr(u, needle) != NULL);
}

static NSString *
rw_dialog_find_15min_action_id(id req, char *titleBuf, size_t titleCap, char *btnsBuf, size_t btnsCap)
{
	if (titleBuf != NULL && titleCap > 0u) titleBuf[0] = '\0';
	if (btnsBuf != NULL && btnsCap > 0u) btnsBuf[0] = '\0';
	if (req == nil) {
		return nil;
	}
	NSString *title = nil;
	NSString *msg = nil;
	NSArray *actions = nil;
	SEL titleSel = sel_registerName("title");
	SEL msgSel = sel_registerName("message");
	SEL actsSel = sel_registerName("buttonActions");
	if ([req respondsToSelector:titleSel]) {
		id obj = ((id (*)(id, SEL))objc_msgSend)(req, titleSel);
		if ([obj isKindOfClass:[NSString class]]) title = (NSString *)obj;
	}
	if ([req respondsToSelector:msgSel]) {
		id obj = ((id (*)(id, SEL))objc_msgSend)(req, msgSel);
		if ([obj isKindOfClass:[NSString class]]) msg = (NSString *)obj;
	}
	if ([req respondsToSelector:actsSel]) {
		id obj = ((id (*)(id, SEL))objc_msgSend)(req, actsSel);
		if ([obj isKindOfClass:[NSArray class]]) actions = (NSArray *)obj;
	}
	if (titleBuf != NULL && titleCap > 1u && title != nil && title.UTF8String != NULL) {
		strlcpy(titleBuf, title.UTF8String, titleCap);
	}
	bool hasPwdCtx = rw_nsstr_contains_ci(title, "password") || rw_nsstr_contains_ci(msg, "password") ||
	    rw_nsstr_contains_ci(title, "\xe5\xaf\x86\xe7\xa0\x81") || rw_nsstr_contains_ci(msg, "\xe5\xaf\x86\xe7\xa0\x81") ||
	    rw_nsstr_contains_ci(title, "require") || rw_nsstr_contains_ci(msg, "require") ||
	    rw_nsstr_contains_ci(title, "\xe9\x9c\x80\xe8\xa6\x81") || rw_nsstr_contains_ci(msg, "\xe9\x9c\x80\xe8\xa6\x81") ||
	    rw_nsstr_contains_ci(msg, "purchase") || rw_nsstr_contains_ci(msg, "\xe8\xb4\xad\xe4\xb9\xb0");
	bool hasFreeCtx = rw_nsstr_contains_ci(title, "free") || rw_nsstr_contains_ci(msg, "free") ||
	    rw_nsstr_contains_ci(title, "\xe5\x85\x8d\xe8\xb4\xb9") || rw_nsstr_contains_ci(msg, "\xe5\x85\x8d\xe8\xb4\xb9");
	NSString *fifteenId = nil;
	NSString *freeYesId = nil;
	size_t bpos = 0u;
	SEL idSel = sel_registerName("identifier");
	NSUInteger actCnt = actions != nil ? actions.count : 0u;
	for (id act in actions) {
		NSString *at = nil;
		NSString *aid = nil;
		if ([act respondsToSelector:titleSel]) {
			id obj = ((id (*)(id, SEL))objc_msgSend)(act, titleSel);
			if ([obj isKindOfClass:[NSString class]]) at = (NSString *)obj;
		}
		if ([act respondsToSelector:idSel]) {
			id obj = ((id (*)(id, SEL))objc_msgSend)(act, idSel);
			if ([obj isKindOfClass:[NSString class]]) aid = (NSString *)obj;
		}
		if (btnsBuf != NULL && btnsCap > 2u && at != nil && at.UTF8String != NULL) {
			size_t alen = strlen(at.UTF8String);
			if (bpos > 0u && bpos + 1u < btnsCap) btnsBuf[bpos++] = '|';
			size_t avail = (bpos + 1u < btnsCap) ? (btnsCap - 1u - bpos) : 0u;
			if (avail > 0u) {
				size_t cp = alen < avail ? alen : avail;
				memcpy(btnsBuf + bpos, at.UTF8String, cp);
				bpos += cp;
				btnsBuf[bpos] = '\0';
			}
		}
		if (rw_nsstr_contains_ci(at, "always") || rw_nsstr_contains_ci(at, "\xe5\xa7\x8b\xe7\xbb\x88") ||
		    rw_nsstr_contains_ci(at, "password") || rw_nsstr_contains_ci(at, "\xe5\xaf\x86\xe7\xa0\x81")) {
			hasPwdCtx = true;
		}
		if (fifteenId == nil && aid != nil && rw_nsstr_contains_ci(at, "15")) {
			fifteenId = aid;
		}
		if (freeYesId == nil && aid != nil && hasFreeCtx) {
			bool isNeg = rw_nsstr_contains_ci(at, "not") || rw_nsstr_contains_ci(at, "never") ||
			    rw_nsstr_contains_ci(at, "cancel") || rw_nsstr_contains_ci(at, "\xe5\x90\xa6") ||
			    rw_nsstr_contains_ci(at, "\xe4\xb8\x8d") || rw_nsstr_contains_ci(at, "\xe5\x8f\x96\xe6\xb6\x88") ||
			    rw_nsstr_contains_ci(at, "\xe4\xbb\xa5\xe5\x90\x8e") ||
			    (at != nil && [at caseInsensitiveCompare:@"no"] == NSOrderedSame);
			bool isPos = rw_nsstr_contains_ci(at, "yes") || rw_nsstr_contains_ci(at, "save") ||
			    rw_nsstr_contains_ci(at, "\xe6\x98\xaf") || rw_nsstr_contains_ci(at, "\xe4\xbf\x9d\xe5\xad\x98") ||
			    rw_nsstr_contains_ci(at, "\xe5\xad\x98\xe5\x82\xa8") || rw_nsstr_contains_ci(at, "\xe5\xa5\xbd") ||
			    rw_nsstr_contains_ci(at, "\xe7\xa1\xae\xe5\xae\x9a");
			if (isPos && !isNeg) {
				freeYesId = aid;
			}
		}
	}
	if (actCnt >= 2u && hasPwdCtx) {
		if (fifteenId != nil) return fifteenId;
		if (hasFreeCtx && freeYesId != nil) return freeYesId;
	}
	return nil;
}

static id
rw_handle_ams_dialog_present(id self, SEL _cmd, id (*orig_fn)(id, SEL), const char *clsName)
{
	if (!(g_is_appstored || g_is_appstore) || self == nil) {
		return orig_fn != NULL ? orig_fn(self, _cmd) : nil;
	}
	SEL reqSel = sel_registerName("request");
	id req = [self respondsToSelector:reqSel] ? ((id (*)(id, SEL))objc_msgSend)(self, reqSel) : nil;
	char titleBuf[96];
	char btnsBuf[160];
	NSString *chosenId = rw_dialog_find_15min_action_id(req, titleBuf, sizeof(titleBuf), btnsBuf, sizeof(btnsBuf));
	bool in15m = rw_within_15min_auth_window();
	rw_log("unixnu_auth[%s]: %s present title=%s btns=%s match15=%d in15m=%d\n",
	    g_proc, clsName ? clsName : "AMSDialog", titleBuf[0] ? titleBuf : "?",
	    btnsBuf[0] ? btnsBuf : "?", chosenId != nil ? 1 : 0, in15m ? 1 : 0);
	if (chosenId != nil && in15m) {
		Class resCls = objc_getClass("AMSDialogResult");
		Class promiseCls = objc_getClass("AMSPromise");
		SEL initResSel = sel_registerName("initWithOriginalRequest:selectedActionIdentifier:");
		SEL promResSel = sel_registerName("promiseWithResult:");
		if (resCls != Nil && promiseCls != Nil &&
		    [resCls instancesRespondToSelector:initResSel] &&
		    [(id)promiseCls respondsToSelector:promResSel]) {
			id allocObj = ((id (*)(Class, SEL))objc_msgSend)(resCls, sel_registerName("alloc"));
			id resObj = allocObj != nil
			    ? ((id (*)(id, SEL, id, id))objc_msgSend)(allocObj, initResSel, req, chosenId)
			    : nil;
			if (resObj != nil) {
				id prom = ((id (*)(Class, SEL, id))objc_msgSend)(promiseCls, promResSel, resObj);
				if (prom != nil) {
					rw_log("unixnu_auth[%s]: %s auto-accepted 15-min password prompt within active window\n",
					    g_proc, clsName ? clsName : "AMSDialog");
					return prom;
				}
			}
		}
	}
	id prom = orig_fn != NULL ? orig_fn(self, _cmd) : nil;
	if (chosenId != nil && prom != nil) {
		SEL finSel = sel_registerName("addFinishBlock:");
		if ([prom respondsToSelector:finSel]) {
			NSString *expectId = [chosenId copy];
			void (^cb)(id, id) = ^(id res, id err) {
				(void)err;
				SEL selIdSel = sel_registerName("selectedActionIdentifier");
				if (res != nil && [res respondsToSelector:selIdSel]) {
					id picked = ((id (*)(id, SEL))objc_msgSend)(res, selIdSel);
					if ([picked isKindOfClass:[NSString class]] && [(NSString *)picked isEqualToString:expectId]) {
						rw_note_purchase_auth_ok("AMSDialog15mUser");
					}
				}
			};
			((void (*)(id, SEL, id))objc_msgSend)(prom, finSel, cb);
		}
	}
	return prom;
}

static id (*orig_ams_sys_alert_present)(id, SEL);
static id
hook_ams_sys_alert_present(id self, SEL _cmd)
{
	return rw_handle_ams_dialog_present(self, _cmd, orig_ams_sys_alert_present, "AMSSystemAlertDialogTask");
}

static id (*orig_ams_alert_present)(id, SEL);
static id
hook_ams_alert_present(id self, SEL _cmd)
{
	return rw_handle_ams_dialog_present(self, _cmd, orig_ams_alert_present, "AMSAlertDialogTask");
}

static id (*orig_ams_ui_alert_present)(id, SEL);
static id
hook_ams_ui_alert_present(id self, SEL _cmd)
{
	return rw_handle_ams_dialog_present(self, _cmd, orig_ams_ui_alert_present, "AMSUIAlertDialogTask");
}

static id (*orig_ams_encode_purchase)(id, SEL);
static id
hook_ams_encode_purchase(id self, SEL _cmd)
{
	int has_acct = 0;
	int is_free = -1;
	int has_bp = 0;
	int stripped_thin = 0;
	id capBag = nil;
	id capAcct = nil;
	SEL bagSel = sel_registerName("bag");
	if (g_is_appstored && self != nil && [self respondsToSelector:bagSel]) {
		id bag = ((id (*)(id, SEL))objc_msgSend)(self, bagSel);
		if (bag != nil) {
			capBag = bag;
			rw_dd_capture_purchase_bag(bag);
		}
	}
	SEL infoSel = sel_registerName("purchaseInfo");
	id info = (self != nil && [self respondsToSelector:infoSel])
	    ? ((id (*)(id, SEL))objc_msgSend)(self, infoSel) : nil;
	if (info != nil) {
		SEL acctSel = sel_registerName("account");
		if ([info respondsToSelector:acctSel]) {
			id acctObj = ((id (*)(id, SEL))objc_msgSend)(info, acctSel);
			has_acct = (acctObj != nil) ? 1 : 0;
			if (acctObj != nil) {
				capAcct = acctObj;
				rw_dd_capture_purchase_account(acctObj);
			}
		}
		if (g_is_appstored && capAcct != nil && capBag != nil) {
			rw_sync_password_settings_once(capAcct, capBag);
		}
		SEL freeSel = sel_registerName("isFree");
		if ([info respondsToSelector:freeSel]) {
			is_free = ((BOOL (*)(id, SEL))objc_msgSend)(info, freeSel) ? 1 : 0;
		}
		if (is_free == 1 || rw_within_15min_auth_window()) {
			SEL setAuthedSel = sel_registerName("setHasBeenAuthedForBuy:");
			if ([info respondsToSelector:setAuthedSel]) {
				((void (*)(id, SEL, BOOL))objc_msgSend)(info, setAuthedSel, YES);
			}
		}
		SEL bpSel = sel_registerName("buyParams");
		if ([info respondsToSelector:bpSel]) {
			has_bp = (((id (*)(id, SEL))objc_msgSend)(info, bpSel) != nil) ? 1 : 0;
		}
		/* v58-wave12: Mirror 23G90 appstored universal-variant path ("Requesting universal variant,
		 * not adding thinning headers") BEFORE AMSMescal signs the native buyProduct request. */
		NSString *baseStr = g_is_appstored ? rw_anisette_configured_url() : nil;
		bool loopback = (baseStr != nil && rw_anisette_is_loopback_url(baseStr.UTF8String));
		SEL ahSel = sel_registerName("additionalHeaders");
		SEL setAhSel = sel_registerName("setAdditionalHeaders:");
		if (loopback && [info respondsToSelector:ahSel] && [info respondsToSelector:setAhSel]) {
			id ahObj = ((id (*)(id, SEL))objc_msgSend)(info, ahSel);
			if ([ahObj isKindOfClass:[NSDictionary class]] && [(NSDictionary *)ahObj count] > 0) {
				NSDictionary *ah = (NSDictionary *)ahObj;
				NSMutableDictionary *cleanAh = [NSMutableDictionary dictionaryWithCapacity:ah.count];
				char strippedNames[128] = "";
				size_t spos = 0u;
				for (id k in ah) {
					if ([k isKindOfClass:[NSString class]] &&
					    rw_dd_is_thinning_header([(NSString *)k UTF8String])) {
						char kn[64];
						if (rw_dd_sanitize_key_name([(NSString *)k UTF8String], kn, sizeof(kn))) {
							size_t kl = strlen(kn);
							if (spos + kl + 2u < sizeof(strippedNames)) {
								if (spos > 0u) strippedNames[spos++] = ',';
								memcpy(strippedNames + spos, kn, kl);
								spos += kl;
								strippedNames[spos] = '\0';
							}
						}
						stripped_thin++;
						continue;
					}
					cleanAh[k] = ah[k];
				}
				if (stripped_thin > 0) {
					((void (*)(id, SEL, id))objc_msgSend)(info, setAhSel, cleanAh);
					rw_log("unixnu_auth[%s]: AMSPurchaseRequestEncoder stripped thinning headers (%d: %s)\n",
					    g_proc, stripped_thin, strippedNames[0] ? strippedNames : "unknown");
				}
			}
		}
	}
	rw_log("unixnu_auth[%s]: AMSPurchaseRequestEncoder encodeRequest acct=%d free=%d bp=%d thin_strip=%d\n",
	    g_proc, has_acct, is_free, has_bp, stripped_thin);
	return orig_ams_encode_purchase != NULL ? orig_ams_encode_purchase(self, _cmd) : nil;
}

static void (*orig_add_cookies4)(id, SEL, id, id, id, BOOL);
static void
hook_add_cookies4(id self, SEL _cmd, id account, id client, id bag, BOOL cleanup)
{
	/* Only skip anonymous/local catalog account to avoid accountsd deadlock; pass real signed-in Apple IDs through! */
	if (account == nil) {
		return;
	}
	SEL localSel = sel_registerName("ams_isLocalAccount");
	if ([account respondsToSelector:localSel] &&
	    ((BOOL (*)(id, SEL))objc_msgSend)(account, localSel)) {
		return;
	}
	if (orig_add_cookies4 != NULL) {
		orig_add_cookies4(self, _cmd, account, client, bag, cleanup);
	}
}

static BOOL
hook_no_remote_signing(id self, SEL _cmd)
{
	(void)self;
	(void)_cmd;
	return NO;
}

/* Network request hooks: disable AppSSO & disable HTTP/3 on amp-api/mzstatic */
static void
rw_apply_request_flags(id req, NSURL *url)
{
	if (req == nil) {
		return;
	}
	SEL ssoSel = sel_registerName("set_preventsAppSSO:");
	if ([req respondsToSelector:ssoSel]) {
		((void (*)(id, SEL, BOOL))objc_msgSend)(req, ssoSel, YES);
	}
	NSString *host = url.host;
	if (host != nil && ([host containsString:@"amp-api"] || [host containsString:@"mzstatic.com"])) {
		SEL h3Sel = sel_registerName("setAssumesHTTP3Capable:");
		if ([req respondsToSelector:h3Sel]) {
			((void (*)(id, SEL, BOOL))objc_msgSend)(req, h3Sel, NO);
		}
	}
}

/* ARC-safe init ABI: consumes +1 self and returns +1 retained without autorelease churn */
typedef id (*rw_mreq_init_fn_t)(__attribute__((ns_consumed)) id, SEL, NSURL *,
    NSURLRequestCachePolicy, NSTimeInterval) __attribute__((ns_returns_retained));
static rw_mreq_init_fn_t orig_mreq_initURL;
__attribute__((ns_returns_retained))
static id
hook_mreq_initURL(__attribute__((ns_consumed)) id self, SEL _cmd, NSURL *url,
    NSURLRequestCachePolicy policy, NSTimeInterval timeout)
{
	id r = orig_mreq_initURL != NULL ? orig_mreq_initURL(self, _cmd, url, policy, timeout) : nil;
	rw_apply_request_flags(r, url);
	return r;
}

static void (*orig_mreq_setURL)(id, SEL, NSURL *);
static void
hook_mreq_setURL(id self, SEL _cmd, NSURL *url)
{
	if (orig_mreq_setURL != NULL) {
		orig_mreq_setURL(self, _cmd, url);
	}
	rw_apply_request_flags(self, url);
}

static NSString *rw_anisette_configured_url(void);

/*
 * accountsd MZAuth legacy SAP v200 compatibility rewrite + HTTP 429 Retry-After backoff (Wave 21):
 * Default mode is RW_AUTH_NATIVE_FAST: rewrite POST https://auth.itunes.apple.com/auth/v1/native
 * -> /auth/v1/native/fast, preserving all AMSURLRequestEncoder headers, cookies, and HTTP body.
 * Apple's /auth/v1/native silently returns 0-byte HTTP 200 for native iPadOS UA + SAP v200, and
 * returns HTTP 500/301 for iTunes/12.13 UA. /auth/v1/native/fast succeeds with HTTP 200 + XML plist,
 * occasionally gating the first request with HTTP 429 + Retry-After: 10 from sketchy. Respecting
 * Retry-After and retrying /auth/v1/native/fast succeeds on the same connection once the window elapses.
 */
static volatile int g_auth_native_log_cnt = 0;
static volatile int64_t g_auth_native_fast_next_ok_ms = 0LL;

static NSHTTPURLResponse *
rw_extract_http_response(id result, id error)
{
	if (result != nil) {
		if ([result isKindOfClass:[NSHTTPURLResponse class]]) {
			return (NSHTTPURLResponse *)result;
		}
		if ([result respondsToSelector:@selector(response)]) {
			id r = ((id (*)(id, SEL))objc_msgSend)(result, @selector(response));
			if ([r isKindOfClass:[NSHTTPURLResponse class]]) {
				return (NSHTTPURLResponse *)r;
			}
		}
	}
	if ([error isKindOfClass:[NSError class]]) {
		NSError *nerr = (NSError *)error;
		id r = nerr.userInfo[@"AMSServerResponse"];
		if ([r isKindOfClass:[NSHTTPURLResponse class]]) {
			return (NSHTTPURLResponse *)r;
		}
		id r2 = nerr.userInfo[@"NSHTTPURLResponse"];
		if ([r2 isKindOfClass:[NSHTTPURLResponse class]]) {
			return (NSHTTPURLResponse *)r2;
		}
	}
	return nil;
}

static bool
rw_is_http_429_result_or_error(id result, id error)
{
	NSHTTPURLResponse *resp = rw_extract_http_response(result, error);
	if (resp != nil && resp.statusCode == 429) {
		return true;
	}
	if ([error isKindOfClass:[NSError class]]) {
		NSError *nerr = (NSError *)error;
		if (nerr.code == 429) {
			return true;
		}
		id scObj = nerr.userInfo[@"AMSStatusCode"];
		if ([scObj isKindOfClass:[NSNumber class]] && [(NSNumber *)scObj integerValue] == 429) {
			return true;
		}
		NSString *desc = nerr.description;
		if (desc != nil && ([desc containsString:@"Status Code: 429"] ||
		    [desc containsString:@"statusCode: 429"] || [desc containsString:@"AMSStatusCode=429"])) {
			return true;
		}
	}
	return false;
}

static long
rw_extract_retry_after_sec(id result, id error)
{
	long sec = 10L;
	NSHTTPURLResponse *resp = rw_extract_http_response(result, error);
	if (resp != nil && [resp.allHeaderFields isKindOfClass:[NSDictionary class]]) {
		NSDictionary *hdrs = resp.allHeaderFields;
		for (id k in hdrs) {
			if ([k isKindOfClass:[NSString class]] &&
			    [(NSString *)k caseInsensitiveCompare:@"Retry-After"] == NSOrderedSame) {
				id v = hdrs[k];
				long parsed = [v respondsToSelector:@selector(integerValue)] ? (long)[v integerValue] : 0L;
				if (parsed > 0L) {
					sec = parsed;
				}
				break;
			}
		}
	}
	if (sec < 2L) sec = 2L;
	if (sec > 15L) sec = 15L;
	return sec;
}

static id
rw_rewrite_accountsd_auth_request_ex(id req, bool *didRewriteFastOut)
{
	if (didRewriteFastOut != NULL) {
		*didRewriteFastOut = false;
	}
	if (!g_is_accountsd || req == nil || ![req isKindOfClass:[NSURLRequest class]]) {
		return req;
	}
	NSURLRequest *urlReq = (NSURLRequest *)req;
	NSURL *url = urlReq.URL;
	NSString *method = urlReq.HTTPMethod;
	NSString *host = url.host;
	NSString *path = url.path;
	if (url == nil || method == nil || host == nil || path == nil) {
		return req;
	}
	/* Fast-path non-target requests without touching filesystem */
	if (rw_auth_native_should_rewrite(true, true, RW_AUTH_NATIVE_FAST,
	        method.UTF8String, host.UTF8String, path.UTF8String) == RW_AUTH_NATIVE_OFF) {
		return req;
	}
	if (rw_anisette_configured_url() == nil) {
		return req;
	}
	rw_auth_native_mode_t rawMode = rw_auth_native_read_mode_uid(RW_AUTH_NATIVE_MODE_PATH, (uid_t)0);
	rw_auth_native_mode_t effMode = rw_auth_native_should_rewrite(
	    g_is_accountsd, true, rawMode, method.UTF8String, host.UTF8String, path.UTF8String);
	if (effMode == RW_AUTH_NATIVE_FAST) {
		NSURLComponents *comps = [NSURLComponents componentsWithURL:url resolvingAgainstBaseURL:NO];
		if (comps == nil) {
			return req;
		}
		comps.path = @"/auth/v1/native/fast";
		NSURL *newURL = comps.URL;
		if (newURL == nil) {
			return req;
		}
		NSMutableURLRequest *mreq = [urlReq mutableCopy];
		if (mreq == nil) {
			return req;
		}
		mreq.URL = newURL;
		if (didRewriteFastOut != NULL) {
			*didRewriteFastOut = true;
		}
		if (__atomic_load_n(&g_auth_native_log_cnt, __ATOMIC_RELAXED) < 8 &&
		    __atomic_fetch_add(&g_auth_native_log_cnt, 1, __ATOMIC_RELAXED) < 8) {
			rw_log("unixnu_auth[accountsd]: auth_native mode=fast path=/auth/v1/native -> /auth/v1/native/fast\n");
		}
		return mreq;
	}
	if (effMode == RW_AUTH_NATIVE_ITUNES_UA) {
		NSMutableURLRequest *mreq = [urlReq mutableCopy];
		if (mreq == nil) {
			return req;
		}
		[mreq setValue:@RW_AUTH_NATIVE_ITUNES_UA_STR forHTTPHeaderField:@"User-Agent"];
		if (__atomic_load_n(&g_auth_native_log_cnt, __ATOMIC_RELAXED) < 8 &&
		    __atomic_fetch_add(&g_auth_native_log_cnt, 1, __ATOMIC_RELAXED) < 8) {
			rw_log("unixnu_auth[accountsd]: auth_native mode=itunes-ua path=/auth/v1/native ua=iTunes/12.13\n");
		}
		return mreq;
	}
	if (__atomic_load_n(&g_auth_native_log_cnt, __ATOMIC_RELAXED) < 8 &&
	    __atomic_fetch_add(&g_auth_native_log_cnt, 1, __ATOMIC_RELAXED) < 8) {
		rw_log("unixnu_auth[accountsd]: auth_native mode=direct path=/auth/v1/native (native UA + sapd)\n");
	}
	return req;
}

static void rw_dd_capture_request_headers(id req);
static void rw_dd_capture_response_cookies(id result);
static void rw_dd_try_rescue_buy_http500(NSURL *u, id result, id error, void (^origDone)(id, id));

/* Capture storefront apiToken (non-accountsd) or rewrite accountsd /auth/v1/native on AMSURLSession */
static __thread int t_in_ams_sess_create = 0;

static void
rw_schedule_auth_native_fast_retry(
    id retrySess,
    NSURLRequest *fastReqCopy,
    int attempt,
    long retrySec,
    id lastRes,
    id lastErr,
    void (^origDone)(id, id))
{
	int64_t now_ms = rw_monotonic_ms();
	int64_t base_delay_ms = (int64_t)retrySec * 1000LL + (attempt == 1 ? 600LL : 1200LL);
	int64_t target_ms = now_ms + base_delay_ms;
	int64_t prev_ok = __atomic_load_n(&g_auth_native_fast_next_ok_ms, __ATOMIC_ACQUIRE);
	if (prev_ok > target_ms) {
		target_ms = prev_ok + 300LL;
	}
	int64_t delay_ms = target_ms - now_ms;
	if (delay_ms < 2000LL) delay_ms = 2000LL;
	if (delay_ms > 18000LL) delay_ms = 18000LL;
	__atomic_store_n(&g_auth_native_fast_next_ok_ms, now_ms + delay_ms, __ATOMIC_RELEASE);

	rw_log("unixnu_auth[accountsd]: /auth/v1/native/fast HTTP 429 (Retry-After=%lds) -> retry #%d in %lldms\n",
	    retrySec, attempt, (long long)delay_ms);

	dispatch_time_t when = dispatch_time(DISPATCH_TIME_NOW, delay_ms * NSEC_PER_MSEC);
	dispatch_after(when, dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
		@autoreleasepool {
			SEL dtpSel = sel_registerName("dataTaskPromiseWithRequest:");
			SEL finSel = sel_registerName("addFinishBlock:");
			NSURLRequest *reqCopy = [fastReqCopy copy];
			if (retrySess == nil || reqCopy == nil || ![retrySess respondsToSelector:dtpSel]) {
				origDone(lastRes, lastErr);
				return;
			}
			t_in_ams_sess_create++;
			id prom = ((id (*)(id, SEL, id))objc_msgSend)(retrySess, dtpSel, reqCopy);
			t_in_ams_sess_create--;
			if (prom == nil || ![prom respondsToSelector:finSel]) {
				origDone(lastRes, lastErr);
				return;
			}
			void (^finBlk)(id, id) = ^(id retryRes, id retryErr) {
				if (rw_is_http_429_result_or_error(retryRes, retryErr) && attempt < 2) {
					long nextSec = rw_extract_retry_after_sec(retryRes, retryErr);
					rw_schedule_auth_native_fast_retry(retrySess, fastReqCopy, attempt + 1,
					    nextSec, retryRes, retryErr, origDone);
					return;
				}
				rw_log("unixnu_auth[accountsd]: /auth/v1/native/fast retry #%d completed (hasRes=%d hasErr=%d)\n",
				    attempt, retryRes != nil ? 1 : 0, retryErr != nil ? 1 : 0);
				if (retryRes != nil && retryErr == nil) {
					origDone(retryRes, nil);
				} else {
					origDone(retryRes != nil ? retryRes : lastRes,
					    retryErr != nil ? retryErr : lastErr);
				}
			};
			((void (*)(id, SEL, id))objc_msgSend)(prom, finSel, finBlk);
		}
	});
}

static void
rw_prepare_ams_sess_args(id sess, id req, id h2, id __autoreleasing *effReqOut, id __autoreleasing *effH2Out)
{
	*effReqOut = req;
	*effH2Out = h2;
	if (g_is_accountsd) {
		bool didFast = false;
		id effReq = rw_rewrite_accountsd_auth_request_ex(req, &didFast);
		*effReqOut = effReq;
		if (didFast && h2 != nil && sess != nil && [effReq isKindOfClass:[NSURLRequest class]]) {
			NSURLRequest *fastReqCopy = [(NSURLRequest *)effReq copy];
			void (^origDone)(id, id) = [(void (^)(id, id))h2 copy];
			id retrySess = sess;
			void (^wrappedFast)(id, id) = ^(id result, id error) {
				if (rw_is_http_429_result_or_error(result, error)) {
					long retrySec = rw_extract_retry_after_sec(result, error);
					rw_schedule_auth_native_fast_retry(retrySess, fastReqCopy, 1,
					    retrySec, result, error, origDone);
					return;
				}
				origDone(result, error);
			};
			*effH2Out = wrappedFast;
		}
		return;
	}
	NSURL *u = [req respondsToSelector:@selector(URL)] ? ((NSURL *(*)(id, SEL))objc_msgSend)(req, @selector(URL)) : nil;
	NSString *us = u.absoluteString;
	bool want_api_tok = (us != nil && [us containsString:@"apiToken"]);
	bool want_dd_cap = false;
	bool is_buy_prod = false;
	if (g_is_appstored) {
		rw_dd_capture_request_headers(req);
		NSString *host = u.host;
		NSString *path = u.path;
		if (host != nil && rw_dd_cookie_host_allowed(host.UTF8String)) {
			want_dd_cap = true;
		}
		if (host != nil && path != nil &&
		    rw_dd_is_buy_host(host.UTF8String) &&
		    [path isEqualToString:@"/WebObjects/MZBuy.woa/wa/buyProduct"]) {
			is_buy_prod = true;
		}
	}
	if ((want_api_tok || want_dd_cap || is_buy_prod) && h2 != nil) {
		if (want_api_tok) {
			pthread_mutex_lock(&g_token_mu);
			__atomic_fetch_add(&g_api_token_inflight, 1, __ATOMIC_ACQ_REL);
			pthread_mutex_unlock(&g_token_mu);
		}
		void (^origDone)(id, id) = [(void (^)(id, id))h2 copy];
		NSURL *reqURLCopy = [u copy];
		__block int32_t tok_done = 0;
		void (^wrapped)(id, id) = ^(id result, id error) {
			if (want_api_tok) {
				if (error == nil && result != nil && [result respondsToSelector:sel_registerName("data")]) {
					long http_st = 200L;
					if ([result respondsToSelector:@selector(response)]) {
						id r = ((id (*)(id, SEL))objc_msgSend)(result, @selector(response));
						if ([r isKindOfClass:[NSHTTPURLResponse class]]) {
							http_st = (long)[(NSHTTPURLResponse *)r statusCode];
						}
					}
					if (http_st == 200L) {
						NSData *d = ((NSData *(*)(id, SEL))objc_msgSend)(result, sel_registerName("data"));
						rw_capture_api_token(d);
					}
				}
				if (__atomic_exchange_n(&tok_done, 1, __ATOMIC_ACQ_REL) == 0) {
					pthread_mutex_lock(&g_token_mu);
					if (__atomic_fetch_sub(&g_api_token_inflight, 1, __ATOMIC_ACQ_REL) <= 1) {
						pthread_cond_broadcast(&g_token_cv);
					}
					pthread_mutex_unlock(&g_token_mu);
				}
			}
			if (want_dd_cap && result != nil) {
				rw_dd_capture_response_cookies(result);
			}
			if (is_buy_prod && rw_anisette_configured_url() != nil) {
				long buyHttpSt = 0L;
				if (result != nil && [result respondsToSelector:@selector(response)]) {
					id r = ((id (*)(id, SEL))objc_msgSend)(result, @selector(response));
					if ([r isKindOfClass:[NSHTTPURLResponse class]]) {
						buyHttpSt = (long)[(NSHTTPURLResponse *)r statusCode];
					}
				}
				bool is500 = (buyHttpSt >= 500L);
				if (!is500 && [error isKindOfClass:[NSError class]]) {
					NSError *nerr = (NSError *)error;
					id scObj = nerr.userInfo[@"AMSStatusCode"];
					if ([scObj isKindOfClass:[NSNumber class]]) {
						if ([(NSNumber *)scObj integerValue] >= 500) {
							is500 = true;
						}
					} else if ([nerr.domain isEqualToString:@"AMSErrorDomain"] &&
					    nerr.code == 301L && buyHttpSt == 0L) {
						NSString *desc = nerr.description;
						if (desc == nil || [desc containsString:@"500"] || [desc containsString:@"ServerError"]) {
							is500 = true;
						}
					}
				}
				if (is500) {
					dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
						@autoreleasepool {
							rw_dd_try_rescue_buy_http500(reqURLCopy, result, error, origDone);
						}
					});
					return;
				}
			}
			origDone(result, error);
		};
		*effH2Out = wrapped;
	}
}

static void (*orig_sess_create)(id, SEL, id, unsigned long long, id, id, id);
static void
hook_sess_create(id self, SEL _cmd, id req, unsigned long long sp, id activity, id h1, id h2)
{
	if (orig_sess_create == NULL) {
		return;
	}
	if (t_in_ams_sess_create > 0) {
		orig_sess_create(self, _cmd, req, sp, activity, h1, h2);
		return;
	}
	id effReq = req;
	id effH2 = h2;
	rw_prepare_ams_sess_args(self, req, h2, &effReq, &effH2);
	t_in_ams_sess_create++;
	orig_sess_create(self, _cmd, effReq, sp, activity, h1, effH2);
	t_in_ams_sess_create--;
}

static void (*orig_sess_create4)(id, SEL, id, id, id, id);
static void
hook_sess_create4(id self, SEL _cmd, id req, id activity, id h1, id h2)
{
	if (orig_sess_create4 == NULL) {
		return;
	}
	if (t_in_ams_sess_create > 0) {
		orig_sess_create4(self, _cmd, req, activity, h1, h2);
		return;
	}
	id effReq = req;
	id effH2 = h2;
	rw_prepare_ams_sess_args(self, req, h2, &effReq, &effH2);
	t_in_ams_sess_create++;
	orig_sess_create4(self, _cmd, effReq, activity, h1, effH2);
	t_in_ams_sess_create--;
}

/* Purge any stale poisoned @"redwood-media-token" left in persistent store by older builds */
static id (*orig_token_store_retrieve)(id, SEL);
static id
hook_token_store_retrieve(id self, SEL _cmd)
{
	id tok = orig_token_store_retrieve != NULL ? orig_token_store_retrieve(self, _cmd) : nil;
	if (tok != nil && rw_media_token_obj_is_poisoned(tok)) {
		rw_log("unixnu_auth[%s]: purging poisoned cached media token\n", g_proc);
		SEL delSel = sel_registerName("deleteToken");
		if ([self respondsToSelector:delSel]) {
			(void)((id (*)(id, SEL))objc_msgSend)(self, delSel);
		}
		return nil;
	}
	return tok;
}

/* AppStore fetchMediaToken: preserve genuine Apple media tokens, never fabricate a fake token or stall 12s */
static id (*orig_fetch_media_token)(id, SEL);
static id
hook_fetch_media_token(id self, SEL _cmd)
{
	if (orig_fetch_media_token == NULL) {
		return nil;
	}
	if (!g_is_appstore) {
		return orig_fetch_media_token(self, _cmd);
	}
	Class mutCls = objc_getClass("AMSMutablePromise");
	id ours = mutCls != Nil ? [[mutCls alloc] init] : nil;
	id real = orig_fetch_media_token(self, _cmd);
	if (ours == nil || real == nil || ![real respondsToSelector:sel_registerName("addFinishBlock:")]) {
		return real;
	}
	void (^finishWithErr)(id) = ^(id errObj) {
		if (((BOOL (*)(id, SEL))objc_msgSend)(ours, sel_registerName("isFinished"))) {
			return;
		}
		if ([ours respondsToSelector:sel_registerName("finishWithError:")]) {
			NSError *ferr = [errObj isKindOfClass:[NSError class]]
			    ? (NSError *)errObj
			    : [NSError errorWithDomain:@"AMSErrorDomain"
			                          code:301
			                      userInfo:@{ NSLocalizedDescriptionKey: @"media token unavailable" }];
			((void (*)(id, SEL, id))objc_msgSend)(ours, sel_registerName("finishWithError:"), ferr);
		}
	};
	void (^finishBlock)(id, id) = ^(id result, id error) {
		if (((BOOL (*)(id, SEL))objc_msgSend)(ours, sel_registerName("isFinished"))) {
			return;
		}
		if (result != nil) {
			if (rw_media_token_obj_is_poisoned(result)) {
				rw_log("unixnu_auth[%s]: rejecting poisoned media token from native cache\n", g_proc);
				SEL invSel = sel_registerName("invalidateMediaToken");
				if ([self respondsToSelector:invSel]) {
					((void (*)(id, SEL))objc_msgSend)(self, invSel);
				}
				finishWithErr(error);
				return;
			}
			if ([result respondsToSelector:sel_registerName("tokenString")]) {
				id ts = ((id (*)(id, SEL))objc_msgSend)(result, sel_registerName("tokenString"));
				if ([ts isKindOfClass:[NSString class]] && [(NSString *)ts UTF8String] != NULL) {
					const char *cs = [(NSString *)ts UTF8String];
					rw_store_captured_jwt_cstr(cs, strlen(cs));
				}
			}
			((void (*)(id, SEL, id))objc_msgSend)(ours, sel_registerName("finishWithResult:"), result);
			return;
		}

		id immediate = rw_make_media_token();
		if (immediate != nil) {
			((void (*)(id, SEL, id))objc_msgSend)(ours, sel_registerName("finishWithResult:"), immediate);
			return;
		}
		if (__atomic_load_n(&g_api_token_inflight, __ATOMIC_ACQUIRE) <= 0) {
			finishWithErr(error);
			return;
		}

		/* Bounded <=2s wait ONLY while an apiToken request is actually in flight. */
		dispatch_async(dispatch_get_global_queue(QOS_CLASS_DEFAULT, 0), ^{
			int64_t end_ms = rw_monotonic_ms() + 2000LL;
			pthread_mutex_lock(&g_token_mu);
			while (g_api_token[0] == '\0' &&
			       __atomic_load_n(&g_api_token_inflight, __ATOMIC_ACQUIRE) > 0) {
				int64_t rem_ms = end_ms - rw_monotonic_ms();
				if (rem_ms <= 0LL) {
					break;
				}
#ifdef __APPLE__
				struct timespec rel;
				rel.tv_sec = (time_t)(rem_ms / 1000LL);
				rel.tv_nsec = (long)((rem_ms % 1000LL) * 1000000LL);
				if (pthread_cond_timedwait_relative_np(&g_token_cv, &g_token_mu, &rel) != 0) {
					break;
				}
#else
				struct timespec ts;
				struct timeval tv;
				gettimeofday(&tv, NULL);
				ts.tv_sec = tv.tv_sec + (time_t)(rem_ms / 1000LL);
				ts.tv_nsec = tv.tv_usec * 1000L + (long)((rem_ms % 1000LL) * 1000000LL);
				if (ts.tv_nsec >= 1000000000L) {
					ts.tv_sec++;
					ts.tv_nsec -= 1000000000L;
				}
				if (pthread_cond_timedwait(&g_token_cv, &g_token_mu, &ts) != 0) {
					break;
				}
#endif
			}
			pthread_mutex_unlock(&g_token_mu);

			if (!((BOOL (*)(id, SEL))objc_msgSend)(ours, sel_registerName("isFinished"))) {
				id made = rw_make_media_token();
				if (made != nil) {
					((void (*)(id, SEL, id))objc_msgSend)(ours, sel_registerName("finishWithResult:"), made);
				} else {
					finishWithErr(error);
				}
			}
		});
	};
	((void (*)(id, SEL, id))objc_msgSend)(real, sel_registerName("addFinishBlock:"), finishBlock);
	return ours;
}

/* Fix Placeholder.mill iconArtwork URLs -> sibling real artwork URL */
static int
rw_fix_icons_walk(id obj, int depth)
{
	if (obj == nil || depth >= 32) {
		return 0;
	}
	int changed = 0;
	if ([obj isKindOfClass:[NSDictionary class]]) {
		static NSString *const iconKeys[4] = {
			@"iconArtwork", @"customIconArtwork", @"circularIconArtwork", @"ovalIconArtwork"
		};
		static NSString *const artKeys[4] = {
			@"artwork", @"customArtwork", @"circularArtwork", @"ovalArtwork"
		};
		NSDictionary *dict = (NSDictionary *)obj;
		for (int i = 0; i < 4; i++) {
			id ia = dict[iconKeys[i]];
			id aw = dict[artKeys[i]];
			if ([ia isKindOfClass:[NSMutableDictionary class]] && [aw isKindOfClass:[NSDictionary class]]) {
				id iau = ((NSDictionary *)ia)[@"url"];
				id awu = ((NSDictionary *)aw)[@"url"];
				if ([iau isKindOfClass:[NSString class]] && [awu isKindOfClass:[NSString class]] &&
				    [(NSString *)iau containsString:@"Placeholder.mill"] &&
				    ![(NSString *)awu containsString:@"Placeholder.mill"]) {
					((NSMutableDictionary *)ia)[@"url"] = awu;
					changed++;
				}
			}
		}
		for (id val in dict.allValues) {
			changed += rw_fix_icons_walk(val, depth + 1);
		}
	} else if ([obj isKindOfClass:[NSArray class]]) {
		for (id item in (NSArray *)obj) {
			changed += rw_fix_icons_walk(item, depth + 1);
		}
	}
	return changed;
}

static id (*orig_result_data)(id, SEL);
static id
hook_result_data(id self, SEL _cmd)
{
	if (orig_result_data == NULL) {
		return nil;
	}
	NSData *data = orig_result_data(self, _cmd);
	if (!g_is_appstore || data == nil) {
		return data;
	}
	static char kIconCacheKey;
	id cached = objc_getAssociatedObject(self, &kIconCacheKey);
	if (cached != nil) {
		return cached == (id)kCFBooleanFalse ? data : cached;
	}
	id resp = [self respondsToSelector:@selector(response)] ? ((id (*)(id, SEL))objc_msgSend)(self, @selector(response)) : nil;
	NSURL *u = [resp respondsToSelector:@selector(URL)] ? ((NSURL *(*)(id, SEL))objc_msgSend)(resp, @selector(URL)) : nil;
	NSString *us = u.absoluteString;
	NSData *patched = nil;
	if (us != nil && [us containsString:@"amp-api"] &&
	    data.length >= 16u && data.length <= 4u * 1024u * 1024u &&
	    memmem(data.bytes, data.length, "Placeholder.mill", 16u) != NULL) {
		NSError *err = nil;
		id root = [NSJSONSerialization JSONObjectWithData:data options:NSJSONReadingMutableContainers error:&err];
		if (root != nil && rw_fix_icons_walk(root, 0) > 0) {
			patched = [NSJSONSerialization dataWithJSONObject:root options:0 error:&err];
		}
	}
	objc_setAssociatedObject(self, &kIconCacheKey, patched != nil ? (id)patched : (id)kCFBooleanFalse, OBJC_ASSOCIATION_RETAIN);
	return patched != nil ? patched : data;
}

/* ISAMSBagShim absinthe-requests fallback */
static NSArray *
rw_absinthe_array(void)
{
	static NSArray *arr = nil;
	static dispatch_once_t onceToken;
	dispatch_once(&onceToken, ^{
		NSData *d = [NSData dataWithBytes:kAbsintheRequestsJSON length:strlen(kAbsintheRequestsJSON)];
		id obj = [NSJSONSerialization JSONObjectWithData:d options:0 error:nil];
		if ([obj isKindOfClass:[NSArray class]]) {
			arr = (NSArray *)obj;
		}
	});
	return arr;
}

static id (*orig_shim_arrayForKey)(id, SEL, id);
static id
hook_shim_arrayForKey(id self, SEL _cmd, id key)
{
	id r = orig_shim_arrayForKey != NULL ? orig_shim_arrayForKey(self, _cmd, key) : nil;
	if (r == nil && [key isKindOfClass:[NSString class]] && [(NSString *)key isEqualToString:@"absinthe-requests"]) {
		return rw_absinthe_array();
	}
	return r;
}

static id (*orig_shim_bagVal)(id, SEL, id, NSInteger);
static id
hook_shim_bagVal(id self, SEL _cmd, id key, NSInteger valType)
{
	id r = orig_shim_bagVal != NULL ? orig_shim_bagVal(self, _cmd, key, valType) : nil;
	if (r == nil && [key isKindOfClass:[NSString class]] && [(NSString *)key isEqualToString:@"absinthe-requests"]) {
		return rw_absinthe_array();
	}
	return r;
}

static NSInteger (*orig_ams_reverse_push_enabled)(id, SEL);
static NSInteger
hook_ams_reverse_push_enabled(id self, SEL _cmd)
{
	if (rw_ams_should_disable_reverse_push(g_is_store_proc)) {
		return (NSInteger)rw_ams_reverse_push_override(g_is_store_proc);
	}
	return orig_ams_reverse_push_enabled != NULL ? orig_ams_reverse_push_enabled(self, _cmd) : 0;
}

static id (*orig_ams_should_enable_rp)(id, SEL, id);
static uint32_t g_rp_disable_log_cnt = 0;
static id
hook_ams_should_enable_rp(id self, SEL _cmd, id task)
{
	if (rw_ams_should_disable_reverse_push(g_is_store_proc)) {
		Class promiseCls = objc_getClass("AMSPromise");
		Class boolCls = objc_getClass("AMSBoolean");
		if (promiseCls != Nil && boolCls != Nil) {
			id noObj = ((id (*)(id, SEL, BOOL))objc_msgSend)(
			    (id)boolCls, sel_registerName("booleanWithBool:"), NO);
			id p = noObj != nil ? ((id (*)(id, SEL, id))objc_msgSend)(
			    (id)promiseCls, sel_registerName("promiseWithResult:"), noObj) : nil;
			if (p != nil) {
				if (g_store_verbose &&
				    __atomic_fetch_add(&g_rp_disable_log_cnt, 1u, __ATOMIC_RELAXED) < 1u) {
					rw_log("unixnu_auth[%s]: Reverse push disabled -> direct HTTPS (skip 35s APSR hang)\n",
					    g_proc);
				}
				return p;
			}
		}
	}
	return orig_ams_should_enable_rp != NULL ? orig_ams_should_enable_rp(self, _cmd, task) : nil;
}

static void
install_store_hooks(void)
{
	if (!g_is_store_proc) {
		return;
	}
	static bool done_acd = false;
	static bool done_acd_ams = false;
	static bool done_ams = false;
	static bool done_rp = false;
	static bool done_asd = false;
	static bool done_req = false;
	static bool done_shim = false;

	if (g_is_accountsd && !done_acd) {
		if (rw_hook_method("ACDDatabaseConnection", "managedObjectContext", false,
		        (IMP)hook_acd_moc, (IMP *)&orig_acd_moc)) {
			done_acd = true;
			rw_record_boot_hooks(RW_GRP_ACD, 1);
			if (g_store_verbose) {
				rw_log("unixnu_auth[accountsd]: hooked ACDDatabaseConnection\n");
			}
		}
	}
	if (g_is_accountsd && !done_acd_ams && objc_getClass("AMSURLSession") != Nil) {
		int cnt = 0;
		cnt += rw_hook_method("AMSURLSession",
		    "createDataTaskWithRequest:signpostID:activity:dataTaskCreationCompletionHandler:requestCompletionHandler:",
		    false, (IMP)hook_sess_create, (IMP *)&orig_sess_create) ? 1 : 0;
		cnt += rw_hook_method("AMSURLSession",
		    "createDataTaskWithRequest:activity:dataTaskCreationCompletionHandler:requestCompletionHandler:",
		    false, (IMP)hook_sess_create4, (IMP *)&orig_sess_create4) ? 1 : 0;
		cnt += rw_hook_method("AMSDefaults", "enableRemoteSecuritySigning", true,
		    (IMP)hook_no_remote_signing, NULL) ? 1 : 0;
		cnt += rw_hook_method("AMSURLRequestEncoder", "enableRemoteSecuritySigning", false,
		    (IMP)hook_no_remote_signing, NULL) ? 1 : 0;
		cnt += rw_hook_method("AMSUserAgent", "_sharedComponentFairPlayDeviceType", false,
		    (IMP)hook_fp_devtype_accountsd, (IMP *)&orig_fp_devtype_acd) ? 1 : 0;
		if (cnt > 0) {
			done_acd_ams = true;
			rw_record_boot_hooks(RW_GRP_ACD_AMS, cnt);
			if (g_store_verbose) {
				rw_log("unixnu_auth[accountsd]: auth_native/AMS hooks installed (%d)\n", cnt);
			}
		}
	}
	if (!done_rp &&
	    (objc_getClass("AMSDefaults") != Nil || objc_getClass("AMSURLProtocolHandler") != Nil)) {
		int cnt = 0;
		cnt += rw_hook_method("AMSDefaults", "reversePushEnabled", true,
		    (IMP)hook_ams_reverse_push_enabled, (IMP *)&orig_ams_reverse_push_enabled) ? 1 : 0;
		cnt += rw_hook_method("AMSURLProtocolHandler", "shouldEnableReversePushForTask:", false,
		    (IMP)hook_ams_should_enable_rp, (IMP *)&orig_ams_should_enable_rp) ? 1 : 0;
		if (cnt > 0) {
			done_rp = true;
			__atomic_store_n(&g_store_rp_done, 1, __ATOMIC_RELEASE);
			rw_record_boot_hooks(RW_GRP_RP, cnt);
			if (g_store_verbose) {
				rw_log("unixnu_auth[%s]: AMS Reverse Push disabled (%d)\n", g_proc, cnt);
			}
		}
	}
	if (!done_req) {
		if (rw_hook_method("NSMutableURLRequest", "initWithURL:cachePolicy:timeoutInterval:", false,
		        (IMP)hook_mreq_initURL, (IMP *)&orig_mreq_initURL)) {
			rw_hook_method("NSMutableURLRequest", "setURL:", false,
			    (IMP)hook_mreq_setURL, (IMP *)&orig_mreq_setURL);
			done_req = true;
			__atomic_store_n(&g_store_req_done, 1, __ATOMIC_RELEASE);
		}
	}
	if (!g_is_accountsd && !done_ams && objc_getClass("AMSBagNetworkDataSource") != Nil) {
		int cnt = 0;
		cnt += rw_hook_method("ACAccount", "ams_storefront", false, (IMP)hook_ams_storefront, (IMP *)&orig_ams_storefront) ? 1 : 0;
		cnt += rw_hook_method("ACAccount", "ams_storefrontForMediaType:", false, (IMP)hook_ams_storefront_media, (IMP *)&orig_ams_storefront_media) ? 1 : 0;
		cnt += rw_hook_method("AMSBagNetworkDataSource", "cachedStorefront", false, (IMP)hook_cached_storefront, (IMP *)&orig_cached_storefront) ? 1 : 0;
		cnt += rw_hook_method("AMSBagFixedAccountProvider", "bagStorefrontForAccountMediaType:", false, (IMP)hook_bag_storefront_fixed, (IMP *)&orig_bag_storefront_fixed) ? 1 : 0;
		cnt += rw_hook_method("AMSBagActiveAccountProvider", "bagStorefrontForAccountMediaType:", false, (IMP)hook_bag_storefront_active, (IMP *)&orig_bag_storefront_active) ? 1 : 0;
		cnt += rw_hook_method("AMSUserAgent", "_sharedComponentFairPlayDeviceType", false, (IMP)hook_fp_devtype, (IMP *)&orig_fp_devtype) ? 1 : 0;
		cnt += rw_hook_method("ACAccountStore", "_ams_localiTunesAccountForAccountMediaType:updateStorefront:", false, (IMP)hook_acct_for_media, (IMP *)&orig_acct_for_media) ? 1 : 0;
		cnt += rw_hook_method("ACAccountStore", "_updateStorefrontInLocalAccount:", false, (IMP)hook_update_sf, (IMP *)&orig_update_sf) ? 1 : 0;
		cnt += rw_hook_method("NSMutableURLRequest", "ams_addCookiesForAccount:clientInfo:bag:cleanupGlobalCookies:", false, (IMP)hook_add_cookies4, (IMP *)&orig_add_cookies4) ? 1 : 0;
		cnt += rw_hook_method("AMSDefaults", "enableRemoteSecuritySigning", true, (IMP)hook_no_remote_signing, NULL) ? 1 : 0;
		cnt += rw_hook_method("AMSURLRequestEncoder", "enableRemoteSecuritySigning", false, (IMP)hook_no_remote_signing, NULL) ? 1 : 0;
		cnt += rw_hook_method("AMSURLSession", "createDataTaskWithRequest:signpostID:activity:dataTaskCreationCompletionHandler:requestCompletionHandler:", false,
		    (IMP)hook_sess_create, (IMP *)&orig_sess_create) ? 1 : 0;
		cnt += rw_hook_method("AMSURLSession", "createDataTaskWithRequest:activity:dataTaskCreationCompletionHandler:requestCompletionHandler:", false,
		    (IMP)hook_sess_create4, (IMP *)&orig_sess_create4) ? 1 : 0;
		cnt += rw_hook_method("AMSMediaTokenService", "fetchMediaToken", false, (IMP)hook_fetch_media_token, (IMP *)&orig_fetch_media_token) ? 1 : 0;
		cnt += rw_hook_method("AMSMediaTokenServiceStore", "retrieveToken", false, (IMP)hook_token_store_retrieve, (IMP *)&orig_token_store_retrieve) ? 1 : 0;
		cnt += rw_hook_method("AMSURLResult", "data", false, (IMP)hook_result_data, (IMP *)&orig_result_data) ? 1 : 0;
		cnt += rw_hook_method("AMSPurchaseRequestEncoder", "encodeRequest", false, (IMP)hook_ams_encode_purchase, (IMP *)&orig_ams_encode_purchase) ? 1 : 0;
		cnt += rw_hook_method("AMSSystemAlertDialogTask", "present", false, (IMP)hook_ams_sys_alert_present, (IMP *)&orig_ams_sys_alert_present) ? 1 : 0;
		cnt += rw_hook_method("AMSAlertDialogTask", "present", false, (IMP)hook_ams_alert_present, (IMP *)&orig_ams_alert_present) ? 1 : 0;
		if (cnt > 0) {
			done_ams = true;
			__atomic_store_n(&g_store_ams_done, 1, __ATOMIC_RELEASE);
			rw_record_boot_hooks(RW_GRP_AMS, cnt);
			if (g_store_verbose) {
				rw_log("unixnu_auth[%s]: store AMS hooks installed (%d, sf=%s)\n", g_proc, cnt, g_storefront.UTF8String);
			}
		}
	}
	if (!g_is_accountsd && __atomic_load_n(&g_store_ams_ui_dialog_done, __ATOMIC_ACQUIRE) == 0 &&
	    objc_getClass("AMSUIAlertDialogTask") != Nil) {
		if (rw_hook_method("AMSUIAlertDialogTask", "present", false,
		        (IMP)hook_ams_ui_alert_present, (IMP *)&orig_ams_ui_alert_present)) {
			__atomic_store_n(&g_store_ams_ui_dialog_done, 1, __ATOMIC_RELEASE);
			rw_log("unixnu_auth[%s]: AMSUIAlertDialogTask present hook armed\n", g_proc);
		}
	}
	if (!g_is_accountsd && !done_asd && objc_getClass("ASDPurchaseManager") != Nil) {
		if (rw_hook_method("ASDPurchaseManager", "startPurchase:withResultHandler:", false,
		        (IMP)hook_asd_start_purchase, (IMP *)&orig_asd_start_purchase)) {
			done_asd = true;
			rw_record_boot_hooks(RW_GRP_ASD, 1);
			if (g_store_verbose) {
				rw_log("unixnu_auth[%s]: ASDPurchaseManager purchase trace armed\n", g_proc);
			}
		}
	}
	if (!done_shim && objc_getClass("ISAMSBagShim") != Nil) {
		done_shim = true;
		rw_hook_method("ISAMSBagShim", "arrayForKey:", false, (IMP)hook_shim_arrayForKey, (IMP *)&orig_shim_arrayForKey);
		rw_hook_method("ISAMSBagShim", "_bagValueForKey:valueType:", false, (IMP)hook_shim_bagVal, (IMP *)&orig_shim_bagVal);
	}
}

/* ============================================================================
 * PART 3: Keychain protection-class mapping (akpu/SecAccessControl -> cku)
 *         via DYLD_INTERPOSE + ACDKeychain/ACDKeychainManager ObjC hooks,
 *         plus MobileGestalt DYLD_INTERPOSE (mobileactivationd + store compat)
 * ============================================================================ */

static pthread_mutex_t g_kc_hook_mu = PTHREAD_MUTEX_INITIALIZER;
static __thread int t_in_sec_item = 0;

static CFDictionaryRef
rw_adjust_kc_dict(CFDictionaryRef dict)
{
	if (dict == NULL || CFGetTypeID(dict) != CFDictionaryGetTypeID()) {
		return NULL;
	}
	CFTypeRef ac = CFDictionaryGetValue(dict, kSecAttrAccessControl);
	CFTypeRef acc = CFDictionaryGetValue(dict, kSecAttrAccessible);
	if (ac != NULL) {
		CFMutableDictionaryRef copy = CFDictionaryCreateMutableCopy(NULL, 0, dict);
		if (copy != NULL) {
			CFDictionaryRemoveValue(copy, kSecAttrAccessControl);
			CFDictionarySetValue(copy, kSecAttrAccessible, kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly);
		}
		return copy;
	}
	if (acc != NULL && CFGetTypeID(acc) == CFStringGetTypeID() &&
	    CFEqual(acc, kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly)) {
		CFMutableDictionaryRef copy = CFDictionaryCreateMutableCopy(NULL, 0, dict);
		if (copy != NULL) {
			CFDictionarySetValue(copy, kSecAttrAccessible, kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly);
		}
		return copy;
	}
	return NULL;
}

static id
rw_downgrade_objc_dict(id dict)
{
	if (![dict isKindOfClass:[NSDictionary class]]) {
		return dict;
	}
	CFDictionaryRef fixed = rw_adjust_kc_dict((__bridge CFDictionaryRef)dict);
	return fixed != NULL ? CFBridgingRelease(fixed) : dict;
}

static id
rw_downgrade_objc_acc(id acc)
{
	if ([acc isKindOfClass:[NSString class]] &&
	    CFEqual((__bridge CFTypeRef)acc, kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly)) {
		return (__bridge id)kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly;
	}
	return acc;
}

static OSStatus
hook_SecItemAdd(CFDictionaryRef attrs, CFTypeRef *result)
{
	if (!__atomic_load_n(&g_needs_kc_compat, __ATOMIC_ACQUIRE) || t_in_sec_item > 0) {
		return SecItemAdd(attrs, result);
	}
	t_in_sec_item++;
	CFDictionaryRef adj = rw_adjust_kc_dict(attrs);
	OSStatus st;
	if (adj != NULL) {
		st = SecItemAdd(adj, result);
		CFRelease(adj);
	} else {
		st = SecItemAdd(attrs, result);
	}
	t_in_sec_item--;
	return st;
}

static OSStatus
hook_SecItemUpdate(CFDictionaryRef query, CFDictionaryRef attrs)
{
	if (!__atomic_load_n(&g_needs_kc_compat, __ATOMIC_ACQUIRE) || t_in_sec_item > 0) {
		return SecItemUpdate(query, attrs);
	}
	t_in_sec_item++;
	CFDictionaryRef adj = rw_adjust_kc_dict(attrs);
	OSStatus st;
	if (adj != NULL) {
		st = SecItemUpdate(query, adj);
		CFRelease(adj);
	} else {
		st = SecItemUpdate(query, attrs);
	}
	t_in_sec_item--;
	return st;
}

DYLD_INTERPOSE(hook_SecItemAdd, SecItemAdd);
DYLD_INTERPOSE(hook_SecItemUpdate, SecItemUpdate);

static void (*orig_acd_kc_add)(id, SEL, id, id, id, id, id, NSError *__autoreleasing *);
static void (*orig_acd_kc_update)(id, SEL, id, id, id, id, id, NSError *__autoreleasing *);
static void (*orig_acd_mgr_add)(id, SEL, id, id, id, id, id, BOOL, BOOL, NSError *__autoreleasing *);
static void (*orig_acd_mgr_set)(id, SEL, id, id, id, id, id, BOOL, BOOL, id, NSError *__autoreleasing *);

static void
hook_acd_kc_add(id self, SEL _cmd, id svc, id user, id grp, id pwd, id opts, NSError *__autoreleasing *err)
{
	if (orig_acd_kc_add != NULL) {
		orig_acd_kc_add(self, _cmd, svc, user, grp, pwd, rw_downgrade_objc_dict(opts), err);
	}
}

static void
hook_acd_kc_update(id self, SEL _cmd, id svc, id user, id grp, id vals, id opts, NSError *__autoreleasing *err)
{
	if (orig_acd_kc_update != NULL) {
		orig_acd_kc_update(self, _cmd, svc, user, grp, rw_downgrade_objc_dict(vals), rw_downgrade_objc_dict(opts), err);
	}
}

static void
hook_acd_mgr_add(id self, SEL _cmd, id item, id svc, id user, id grp, id acc, BOOL sync, BOOL touchID, NSError *__autoreleasing *err)
{
	(void)touchID;
	if (orig_acd_mgr_add != NULL) {
		orig_acd_mgr_add(self, _cmd, item, svc, user, grp, rw_downgrade_objc_acc(acc), sync, NO, err);
	}
}

static void
hook_acd_mgr_set(id self, SEL _cmd, id item, id svc, id user, id grp, id acc, BOOL sync, BOOL touchID, id opts, NSError *__autoreleasing *err)
{
	(void)touchID;
	if (orig_acd_mgr_set != NULL) {
		orig_acd_mgr_set(self, _cmd, item, svc, user, grp, rw_downgrade_objc_acc(acc), sync, NO, rw_downgrade_objc_dict(opts), err);
	}
}

static void
install_akd_kc_hooks(void)
{
	static bool kc_done = false;
	if (!g_needs_kc_compat) {
		return;
	}
	pthread_mutex_lock(&g_kc_hook_mu);
	if (kc_done) {
		pthread_mutex_unlock(&g_kc_hook_mu);
		return;
	}
	kc_done = true;
	int cnt = 2; /* SecItemAdd + SecItemUpdate via DYLD_INTERPOSE */
	if (objc_getClass("ACDKeychain") != Nil) {
		cnt += rw_hook_method("ACDKeychain", "addItemWithServiceName:username:accessGroup:passwordData:options:error:",
		    true, (IMP)hook_acd_kc_add, (IMP *)&orig_acd_kc_add) ? 1 : 0;
		cnt += rw_hook_method("ACDKeychain", "updateItemForServiceName:username:accessGroup:newValues:options:error:",
		    true, (IMP)hook_acd_kc_update, (IMP *)&orig_acd_kc_update) ? 1 : 0;
	}
	if (objc_getClass("ACDKeychainManager") != Nil) {
		cnt += rw_hook_method("ACDKeychainManager", "_keychainLock_addItem:forServiceName:username:accessGroup:accessibility:syncable:requiresTouchID:error:",
		    true, (IMP)hook_acd_mgr_add, (IMP *)&orig_acd_mgr_add) ? 1 : 0;
		cnt += rw_hook_method("ACDKeychainManager", "_keychainLock_setItem:forServiceName:username:accessGroup:accessibility:syncable:requiresTouchID:options:error:",
		    true, (IMP)hook_acd_mgr_set, (IMP *)&orig_acd_mgr_set) ? 1 : 0;
	}
	pthread_mutex_unlock(&g_kc_hook_mu);
	rw_record_boot_hooks(RW_GRP_KC, cnt);
}

static pthread_mutex_t g_store_compat_mu = PTHREAD_MUTEX_INITIALIZER;
static int64_t g_store_compat_last_check_ns = -1;
static bool g_store_compat_cached_on = false;
static bool g_store_compat_mg_done = false;

static bool
rw_store_compat_enabled(void)
{
	struct timespec ts;
	int64_t now_ns = 0;
	if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0) {
		now_ns = (int64_t)ts.tv_sec * 1000000000LL + (int64_t)ts.tv_nsec;
	}
	pthread_mutex_lock(&g_store_compat_mu);
	if (g_store_compat_last_check_ns >= 0 && now_ns > 0 &&
	    (now_ns - g_store_compat_last_check_ns) < 3000000000LL) {
		bool cached = g_store_compat_cached_on;
		pthread_mutex_unlock(&g_store_compat_mu);
		return cached;
	}
	bool enabled = false;
	int fd = rw_open_retry(RW_STORE_COMPAT_FLAG_PATH, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0);
	if (fd >= 0) {
		struct stat st;
		if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode)) {
			char buf[32];
			ssize_t n;
			do {
				n = read(fd, buf, sizeof(buf) - 1u);
			} while (n < 0 && errno == EINTR);
			if (n > 0) {
				buf[n] = '\0';
				enabled = rw_store_compat_parse_flag(buf, (size_t)n);
			}
		}
		close(fd);
	}
	g_store_compat_cached_on = enabled;
	g_store_compat_last_check_ns = now_ns;
	pthread_mutex_unlock(&g_store_compat_mu);
	return enabled;
}

static bool
rw_cfstring_to_cstr(CFStringRef key, char *buf, size_t cap)
{
	if (key == NULL || buf == NULL || cap == 0u) {
		return false;
	}
	if (CFGetTypeID(key) != CFStringGetTypeID()) {
		return false;
	}
	return CFStringGetCString(key, buf, (CFIndex)cap, kCFStringEncodingUTF8) ? true : false;
}

static uint32_t g_disk_usage_fix_log_cnt = 0;

static unsigned long long
rw_compute_fixed_total_disk_cap(void)
{
	CFTypeRef du = MGCopyAnswer(CFSTR("DiskUsage"));
	if (du == NULL) {
		return 0ULL;
	}
	unsigned long long fixed = 0ULL;
	if (CFGetTypeID(du) == CFDictionaryGetTypeID()) {
		NSDictionary *d = (__bridge NSDictionary *)du;
		id td = d[@"TotalDiskCapacity"];
		id tdata = d[@"TotalDataCapacity"];
		id tsys = d[@"TotalSystemCapacity"];
		if ([td isKindOfClass:[NSNumber class]] && [tdata isKindOfClass:[NSNumber class]]) {
			unsigned long long diskCap = [td unsignedLongLongValue];
			unsigned long long dataCap = [tdata unsignedLongLongValue];
			unsigned long long sysCap = [tsys isKindOfClass:[NSNumber class]]
			    ? [tsys unsignedLongLongValue] : 0ULL;
			if (diskCap >= 20000000000ULL && (dataCap == 0ULL || diskCap >= dataCap)) {
				fixed = diskCap;
			} else if (dataCap > 0ULL && diskCap > 0ULL && diskCap < dataCap) {
				fixed = dataCap + (sysCap > 0ULL ? sysCap : diskCap);
			} else if (dataCap >= 20000000000ULL) {
				fixed = dataCap + sysCap;
			}
		}
	}
	CFRelease(du);
	return fixed;
}

static CFTypeRef
rw_normalize_preferences_mg_answer(CFStringRef key, CFTypeRef ans)
{
	if (ans == NULL || !g_is_preferences || key == NULL) {
		return ans;
	}
	char kbuf[64];
	if (!rw_cfstring_to_cstr(key, kbuf, sizeof(kbuf))) {
		return ans;
	}
	if (strcmp(kbuf, "DiskUsage") == 0 && CFGetTypeID(ans) == CFDictionaryGetTypeID()) {
		NSDictionary *origDict = (__bridge NSDictionary *)ans;
		id totalDiskObj = origDict[@"TotalDiskCapacity"];
		id totalDataObj = origDict[@"TotalDataCapacity"];
		id totalSysObj = origDict[@"TotalSystemCapacity"];
		if ([totalDiskObj isKindOfClass:[NSNumber class]] &&
		    [totalDataObj isKindOfClass:[NSNumber class]]) {
			unsigned long long diskCap = [totalDiskObj unsignedLongLongValue];
			unsigned long long dataCap = [totalDataObj unsignedLongLongValue];
			unsigned long long sysCap = [totalSysObj isKindOfClass:[NSNumber class]]
			    ? [totalSysObj unsignedLongLongValue] : 0ULL;
			if (dataCap > 0ULL && diskCap > 0ULL && diskCap < dataCap) {
				unsigned long long fixedDiskCap = dataCap + (sysCap > 0ULL ? sysCap : diskCap);
				NSMutableDictionary *mut = [origDict mutableCopy];
				mut[@"TotalDiskCapacity"] = @(fixedDiskCap);
				if (__atomic_fetch_add(&g_disk_usage_fix_log_cnt, 1, __ATOMIC_RELAXED) < 8) {
					rw_log("unixnu_auth[Preferences]: fixed DiskUsage TotalDiskCapacity %llu -> %llu\n",
					    diskCap, fixedDiskCap);
				}
				CFRelease(ans);
				return (__bridge_retained CFTypeRef)mut;
			}
		}
	} else if (strcmp(kbuf, "TotalDiskCapacity") == 0 && CFGetTypeID(ans) == CFNumberGetTypeID()) {
		unsigned long long cur = [(__bridge NSNumber *)ans unsignedLongLongValue];
		unsigned long long fixed = rw_compute_fixed_total_disk_cap();
		if (fixed > cur) {
			if (__atomic_fetch_add(&g_disk_usage_fix_log_cnt, 1, __ATOMIC_RELAXED) < 8) {
				rw_log("unixnu_auth[Preferences]: fixed TotalDiskCapacity %llu -> %llu\n", cur, fixed);
			}
			CFRelease(ans);
			return (__bridge_retained CFTypeRef)@(fixed);
		}
	}
	return ans;
}

static CFTypeRef
hook_MGCopyAnswer(CFStringRef key)
{
	if (g_is_mad && key != NULL) {
		char kbuf[64];
		if (rw_cfstring_to_cstr(key, kbuf, sizeof(kbuf))) {
			int val = -1;
			if (strcmp(kbuf, "CertificateProductionStatus") == 0 ||
			    strcmp(kbuf, "EffectiveProductionStatusAp") == 0) {
				val = 0;
			} else if (strcmp(kbuf, "CertificateSecurityMode") == 0 ||
			           strcmp(kbuf, "EffectiveSecurityModeSEP") == 0) {
				val = 1;
			}
			if (val >= 0) {
				return CFNumberCreate(kCFAllocatorDefault, kCFNumberIntType, &val);
			}
		}
	}
	if ((g_is_appstore || g_is_appstored || g_is_installd) && rw_store_compat_enabled()) {
		char kbuf[128];
		if (rw_cfstring_to_cstr(key, kbuf, sizeof(kbuf))) {
			int64_t i64v = 0;
			if (rw_store_compat_i64_override(kbuf, &i64v)) {
				return CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt64Type, &i64v);
			}
			bool bval = false;
			if (rw_store_compat_bool_override(kbuf, &bval)) {
				CFBooleanRef ref = bval ? kCFBooleanTrue : kCFBooleanFalse;
				CFRetain(ref);
				return ref;
			}
		}
	}
	CFTypeRef ans = MGCopyAnswer(key);
	ans = rw_normalize_preferences_mg_answer(key, ans);
	if ((g_is_appstore || g_is_appstored || g_is_installd ||
	     g_is_preferences || g_is_appleaccountd || g_is_accountsd || g_is_akd || g_is_backupd) && key != NULL) {
		char kbuf[64];
		if (rw_cfstring_to_cstr(key, kbuf, sizeof(kbuf)) &&
		    (ans == NULL || (CFGetTypeID(ans) == CFStringGetTypeID() && CFStringGetLength((CFStringRef)ans) == 0))) {
			if (strcmp(kbuf, "SerialNumber") == 0) {
				if (ans != NULL) CFRelease(ans);
				NSString *srl = rw_get_aligned_serial_number();
				return CFStringCreateWithCString(kCFAllocatorDefault,
				    srl.UTF8String ? srl.UTF8String : RW_FALLBACK_SERIAL_NUMBER, kCFStringEncodingUTF8);
			}
			if (strcmp(kbuf, "UniqueDeviceID") == 0) {
				if (ans != NULL) CFRelease(ans);
				NSString *udid = rw_get_aligned_udid();
				return CFStringCreateWithCString(kCFAllocatorDefault,
				    udid.UTF8String ? udid.UTF8String : RW_FALLBACK_UNIQUE_DEVICE_ID, kCFStringEncodingUTF8);
			}
		}
	}
	if (ans == NULL && key != NULL) {
		char kbuf[64];
		if (rw_cfstring_to_cstr(key, kbuf, sizeof(kbuf)) &&
		    strcmp(kbuf, "HardwarePlatform") == 0) {
			return CFStringCreateCopy(kCFAllocatorDefault, CFSTR("t8142"));
		}
	}
	return ans;
}

static CFTypeRef
hook_MGCopyAnswerWithError(CFStringRef key, int *outError)
{
	CFTypeRef ans = MGCopyAnswerWithError(key, outError);
	ans = rw_normalize_preferences_mg_answer(key, ans);
	if ((g_is_appstore || g_is_appstored || g_is_installd ||
	     g_is_preferences || g_is_appleaccountd || g_is_accountsd || g_is_akd || g_is_backupd) && key != NULL) {
		char kbuf[64];
		if (rw_cfstring_to_cstr(key, kbuf, sizeof(kbuf)) &&
		    (ans == NULL || (CFGetTypeID(ans) == CFStringGetTypeID() && CFStringGetLength((CFStringRef)ans) == 0))) {
			if (strcmp(kbuf, "SerialNumber") == 0) {
				if (ans != NULL) CFRelease(ans);
				if (outError != NULL) *outError = 0;
				NSString *srl = rw_get_aligned_serial_number();
				return CFStringCreateWithCString(kCFAllocatorDefault,
				    srl.UTF8String ? srl.UTF8String : RW_FALLBACK_SERIAL_NUMBER, kCFStringEncodingUTF8);
			}
			if (strcmp(kbuf, "UniqueDeviceID") == 0) {
				if (ans != NULL) CFRelease(ans);
				if (outError != NULL) *outError = 0;
				NSString *udid = rw_get_aligned_udid();
				return CFStringCreateWithCString(kCFAllocatorDefault,
				    udid.UTF8String ? udid.UTF8String : RW_FALLBACK_UNIQUE_DEVICE_ID, kCFStringEncodingUTF8);
			}
		}
	}
	return ans;
}

static CFDictionaryRef
hook_MGCopyMultipleAnswers(CFArrayRef keys, CFDictionaryRef options)
{
	CFDictionaryRef ans = MGCopyMultipleAnswers(keys, options);
	bool wantsSerial = false;
	bool wantsUdid = false;
	if (keys != NULL && CFGetTypeID(keys) == CFArrayGetTypeID()) {
		NSArray *reqKeys = (__bridge NSArray *)keys;
		for (id k in reqKeys) {
			if (![k isKindOfClass:[NSString class]]) continue;
			if ([(NSString *)k isEqualToString:@"SerialNumber"]) wantsSerial = true;
			else if ([(NSString *)k isEqualToString:@"UniqueDeviceID"]) wantsUdid = true;
		}
	}
	if (ans == NULL) {
		if (!wantsSerial && !wantsUdid) return NULL;
		NSMutableDictionary *fb = [NSMutableDictionary dictionary];
		if (wantsSerial) {
			NSString *srl = rw_get_aligned_serial_number();
			fb[@"SerialNumber"] = (srl.length > 0 ? srl : @RW_FALLBACK_SERIAL_NUMBER);
		}
		if (wantsUdid) {
			NSString *udid = rw_get_aligned_udid();
			fb[@"UniqueDeviceID"] = (udid.length > 0 ? udid : @RW_FALLBACK_UNIQUE_DEVICE_ID);
		}
		return (__bridge_retained CFDictionaryRef)fb;
	}
	if (CFGetTypeID(ans) != CFDictionaryGetTypeID()) {
		return ans;
	}
	NSDictionary *orig = (__bridge NSDictionary *)ans;
	bool needSerialFix = false;
	bool needUdidFix = false;
	if (wantsSerial) {
		id sObj = orig[@"SerialNumber"];
		if (![sObj isKindOfClass:[NSString class]] || [(NSString *)sObj length] == 0) {
			needSerialFix = true;
		}
	}
	if (wantsUdid) {
		id uObj = orig[@"UniqueDeviceID"];
		if (![uObj isKindOfClass:[NSString class]] || [(NSString *)uObj length] == 0) {
			needUdidFix = true;
		}
	}
	id du = g_is_preferences ? orig[@"DiskUsage"] : nil;
	id tdc = g_is_preferences ? orig[@"TotalDiskCapacity"] : nil;
	if (!needSerialFix && !needUdidFix && du == nil && tdc == nil) {
		return ans;
	}
	NSMutableDictionary *mut = [orig mutableCopy];
	bool changed = false;
	if (needSerialFix) {
		NSString *srl = rw_get_aligned_serial_number();
		mut[@"SerialNumber"] = (srl.length > 0 ? srl : @RW_FALLBACK_SERIAL_NUMBER);
		changed = true;
	}
	if (needUdidFix) {
		NSString *udid = rw_get_aligned_udid();
		mut[@"UniqueDeviceID"] = (udid.length > 0 ? udid : @RW_FALLBACK_UNIQUE_DEVICE_ID);
		changed = true;
	}
	if ([du isKindOfClass:[NSDictionary class]]) {
		CFRetain((__bridge CFTypeRef)du);
		CFTypeRef fixedDu = rw_normalize_preferences_mg_answer(CFSTR("DiskUsage"), (__bridge CFTypeRef)du);
		if (fixedDu != NULL) {
			NSDictionary *fd = (__bridge_transfer NSDictionary *)fixedDu;
			if (fd != du) {
				mut[@"DiskUsage"] = fd;
				changed = true;
			}
		}
	}
	if ([tdc isKindOfClass:[NSNumber class]]) {
		unsigned long long cur = [(NSNumber *)tdc unsignedLongLongValue];
		unsigned long long fixed = rw_compute_fixed_total_disk_cap();
		if (fixed > cur) {
			mut[@"TotalDiskCapacity"] = @(fixed);
			changed = true;
		}
	}
	if (!changed) {
		return ans;
	}
	CFRelease(ans);
	return (__bridge_retained CFDictionaryRef)mut;
}

static Boolean
hook_MGGetBoolAnswer(CFStringRef key)
{
	if ((g_is_appstore || g_is_appstored || g_is_installd) && rw_store_compat_enabled()) {
		char kbuf[128];
		bool bval = false;
		if (rw_cfstring_to_cstr(key, kbuf, sizeof(kbuf)) &&
		    rw_store_compat_bool_override(kbuf, &bval)) {
			return bval ? true : false;
		}
	}
	return MGGetBoolAnswer(key);
}

static SInt32
hook_MGGetSInt32Answer(CFStringRef key, SInt32 defaultVal)
{
	if ((g_is_appstore || g_is_appstored || g_is_installd) && rw_store_compat_enabled()) {
		char kbuf[128];
		int64_t i64v = 0;
		if (rw_cfstring_to_cstr(key, kbuf, sizeof(kbuf)) &&
		    rw_store_compat_i64_override(kbuf, &i64v)) {
			return (SInt32)i64v;
		}
	}
	return MGGetSInt32Answer(key, defaultVal);
}

static SInt64
hook_MGGetSInt64Answer(CFStringRef key, SInt64 defaultVal)
{
	if ((g_is_appstore || g_is_appstored || g_is_installd) && rw_store_compat_enabled()) {
		char kbuf[128];
		int64_t i64v = 0;
		if (rw_cfstring_to_cstr(key, kbuf, sizeof(kbuf)) &&
		    rw_store_compat_i64_override(kbuf, &i64v)) {
			return (SInt64)i64v;
		}
	}
	SInt64 v = MGGetSInt64Answer(key, defaultVal);
	if (g_is_preferences && key != NULL) {
		char kbuf[64];
		if (rw_cfstring_to_cstr(key, kbuf, sizeof(kbuf)) &&
		    strcmp(kbuf, "TotalDiskCapacity") == 0) {
			unsigned long long fixed = rw_compute_fixed_total_disk_cap();
			if (fixed > (unsigned long long)(v > 0 ? v : 0)) {
				return (SInt64)fixed;
			}
		}
	}
	return v;
}

static CFStringRef
hook_MGGetStringAnswer(CFStringRef key)
{
	CFStringRef ans = MGGetStringAnswer(key);
	if (key != NULL) {
		char kbuf[64];
		if (rw_cfstring_to_cstr(key, kbuf, sizeof(kbuf)) &&
		    (ans == NULL || CFGetTypeID(ans) != CFStringGetTypeID() || CFStringGetLength(ans) == 0)) {
			if (strcmp(kbuf, "SerialNumber") == 0) {
				if (ans != NULL) CFRelease(ans);
				NSString *srl = rw_get_aligned_serial_number();
				return CFStringCreateWithCString(kCFAllocatorDefault,
				    (srl && srl.UTF8String) ? srl.UTF8String : RW_FALLBACK_SERIAL_NUMBER, kCFStringEncodingUTF8);
			}
			if (strcmp(kbuf, "UniqueDeviceID") == 0) {
				if (ans != NULL) CFRelease(ans);
				NSString *udid = rw_get_aligned_udid();
				return CFStringCreateWithCString(kCFAllocatorDefault,
				    (udid && udid.UTF8String) ? udid.UTF8String : RW_FALLBACK_UNIQUE_DEVICE_ID, kCFStringEncodingUTF8);
			}
		}
	}
	return ans;
}

#if TARGET_OS_IPHONE
extern "C" void AudioServicesPlaySystemSoundWithCompletion(uint32_t inSystemSoundID, void (^inCompletionBlock)(void));
extern "C" void AudioServicesPlayAlertSoundWithCompletion(uint32_t inSystemSoundID, void (^inCompletionBlock)(void));

static void
hook_AudioServicesPlaySystemSoundWithCompletion(uint32_t inSystemSoundID, void (^inCompletionBlock)(void))
{
	if (!g_is_payment_angel || inCompletionBlock == nil) {
		AudioServicesPlaySystemSoundWithCompletion(inSystemSoundID, inCompletionBlock);
		return;
	}
	rw_log("unixnu_auth[ServicesPaymentAngel]: AudioServicesPlaySystemSoundWithCompletion(id=%u) watchdog armed (500ms)\n",
	    inSystemSoundID);
	void (^cb)(void) = [inCompletionBlock copy];
	__block int32_t fired = 0;
	void (^wrapped)(void) = ^{
		if (__atomic_exchange_n(&fired, 1, __ATOMIC_ACQ_REL) == 0) {
			cb();
		}
	};
	dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(500LL * NSEC_PER_MSEC)),
	    dispatch_get_main_queue(), ^{
		if (__atomic_exchange_n(&fired, 1, __ATOMIC_ACQ_REL) == 0) {
			rw_log("unixnu_auth[ServicesPaymentAngel]: AudioServices system-sound watchdog fired completion (id=%u)\n",
			    inSystemSoundID);
			cb();
		}
	});
	AudioServicesPlaySystemSoundWithCompletion(inSystemSoundID, wrapped);
}

static void
hook_AudioServicesPlayAlertSoundWithCompletion(uint32_t inSystemSoundID, void (^inCompletionBlock)(void))
{
	if (!g_is_payment_angel || inCompletionBlock == nil) {
		AudioServicesPlayAlertSoundWithCompletion(inSystemSoundID, inCompletionBlock);
		return;
	}
	rw_log("unixnu_auth[ServicesPaymentAngel]: AudioServicesPlayAlertSoundWithCompletion(id=%u) watchdog armed (500ms)\n",
	    inSystemSoundID);
	void (^cb)(void) = [inCompletionBlock copy];
	__block int32_t fired = 0;
	void (^wrapped)(void) = ^{
		if (__atomic_exchange_n(&fired, 1, __ATOMIC_ACQ_REL) == 0) {
			cb();
		}
	};
	dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(500LL * NSEC_PER_MSEC)),
	    dispatch_get_main_queue(), ^{
		if (__atomic_exchange_n(&fired, 1, __ATOMIC_ACQ_REL) == 0) {
			rw_log("unixnu_auth[ServicesPaymentAngel]: AudioServices alert-sound watchdog fired completion (id=%u)\n",
			    inSystemSoundID);
			cb();
		}
	});
	AudioServicesPlayAlertSoundWithCompletion(inSystemSoundID, wrapped);
}

DYLD_INTERPOSE(hook_MGCopyAnswer, MGCopyAnswer);
DYLD_INTERPOSE(hook_MGCopyAnswerWithError, MGCopyAnswerWithError);
DYLD_INTERPOSE(hook_MGCopyMultipleAnswers, MGCopyMultipleAnswers);
DYLD_INTERPOSE(hook_MGGetBoolAnswer, MGGetBoolAnswer);
DYLD_INTERPOSE(hook_MGGetSInt32Answer, MGGetSInt32Answer);
DYLD_INTERPOSE(hook_MGGetSInt64Answer, MGGetSInt64Answer);
DYLD_INTERPOSE(hook_MGGetStringAnswer, MGGetStringAnswer);
DYLD_INTERPOSE(hook_AudioServicesPlaySystemSoundWithCompletion, AudioServicesPlaySystemSoundWithCompletion);
DYLD_INTERPOSE(hook_AudioServicesPlayAlertSoundWithCompletion, AudioServicesPlayAlertSoundWithCompletion);
#endif

static id (*orig_mi_check_caps)(id, SEL, id, id, NSError *__autoreleasing *);
static id
hook_mi_check_caps(id self, SEL _cmd, id caps, id options, NSError *__autoreleasing *error)
{
	if (rw_store_compat_enabled()) {
		if (error != NULL) {
			*error = nil;
		}
		return @{ @"CapabilitiesMatch": @YES };
	}
	return orig_mi_check_caps != NULL ? orig_mi_check_caps(self, _cmd, caps, options, error) : nil;
}

static id (*orig_ams_hardware_platform)(id, SEL);
static id
hook_ams_hardware_platform(id self, SEL _cmd)
{
	id res = (orig_ams_hardware_platform != NULL) ? orig_ams_hardware_platform(self, _cmd) : nil;
	if ([res isKindOfClass:[NSString class]] && [(NSString *)res length] > 0) {
		return res;
	}
	return @"t8142";
}

static NSString *(*orig_ams_serial_number)(id, SEL);
static NSString *
hook_ams_serial_number(id self, SEL _cmd)
{
	NSString *(*orig_fn)(id, SEL) = __atomic_load_n(&orig_ams_serial_number, __ATOMIC_ACQUIRE);
	NSString *sn = orig_fn != NULL ? orig_fn(self, _cmd) : nil;
	if (![sn isKindOfClass:[NSString class]] || sn.length == 0) {
		return rw_get_aligned_serial_number();
	}
	return sn;
}

static void
install_store_compat_mg_hooks(void)
{
	static bool ams_hw_done = false;
	static bool ams_sn_done = false;
	if (objc_getClass("AMSDevice") != Nil) {
		if (!__atomic_load_n(&ams_hw_done, __ATOMIC_ACQUIRE)) {
			if (rw_hook_method("AMSDevice", "hardwarePlatform", true,
			    (IMP)hook_ams_hardware_platform, (IMP *)&orig_ams_hardware_platform)) {
				__atomic_store_n(&ams_hw_done, true, __ATOMIC_RELEASE);
			}
		}
		if (!__atomic_load_n(&ams_sn_done, __ATOMIC_ACQUIRE) &&
		    (g_is_appstore || g_is_appstored || g_is_installd)) {
			if (rw_hook_method("AMSDevice", "serialNumber", true,
			    (IMP)hook_ams_serial_number, (IMP *)&orig_ams_serial_number)) {
				__atomic_store_n(&ams_sn_done, true, __ATOMIC_RELEASE);
			}
		}
	}
	if (!g_is_appstore && !g_is_appstored && !g_is_installd) {
		return;
	}
	pthread_mutex_lock(&g_store_compat_mu);
	if (g_store_compat_mg_done) {
		pthread_mutex_unlock(&g_store_compat_mu);
		return;
	}
	g_store_compat_mg_done = true;
	pthread_mutex_unlock(&g_store_compat_mu);

	int mi_hooked = 0;
	if (g_is_installd && objc_getClass("MICapabilitiesManager") != Nil) {
		if (rw_hook_method("MICapabilitiesManager", "checkCapabilities:withOptions:error:",
		    false, (IMP)hook_mi_check_caps, (IMP *)&orig_mi_check_caps)) {
			mi_hooked++;
		}
	}
	if (g_store_verbose) {
		rw_log("unixnu_auth[%s]: store_compat_all mi=%d active=%d\n",
		    g_proc, mi_hooked, rw_store_compat_enabled() ? 1 : 0);
	}
}

/* ============================================================================
 * PART 3B: mobileactivationd local activation state (strictly scoped to mad)
 * ============================================================================ */

static BOOL (*orig_mad_should_hactivate)(id, SEL);
static BOOL
hook_mad_should_hactivate(id self, SEL _cmd)
{
	(void)self;
	(void)_cmd;
	static int logged = 0;
	if (g_store_verbose && __atomic_exchange_n(&logged, 1, __ATOMIC_ACQ_REL) == 0) {
		rw_log("unixnu_auth[mobileactivationd]: -[DeviceType should_hactivate] -> YES\n");
	}
	return YES;
}

static void (*orig_mad_get_state)(id, SEL, void (^)(id, id));
static void
hook_mad_get_state(id self, SEL _cmd, void (^completion)(id, id))
{
	if (orig_mad_get_state == NULL) {
		if (completion != nil) {
			completion(@"Activated", nil);
		}
		return;
	}
	if (completion == nil) {
		orig_mad_get_state(self, _cmd, completion);
		return;
	}
	void (^cb)(id, id) = [completion copy];
	void (^wrapped)(id, id) = ^(id state, id err) {
		if ([state isKindOfClass:[NSDictionary class]]) {
			NSDictionary *d = (NSDictionary *)state;
			id cur = d[@"ActivationState"];
			if ([cur isKindOfClass:[NSString class]] && [(NSString *)cur isEqualToString:@"Activated"] && err == nil) {
				cb(state, nil);
				return;
			}
			NSMutableDictionary *md = [d mutableCopy];
			md[@"ActivationState"] = @"Activated";
			cb(md, nil);
			return;
		}
		if ([state isKindOfClass:[NSString class]]) {
			cb(@"Activated", nil);
			return;
		}
		cb(state != nil ? state : @"Activated", state != nil ? err : nil);
	};
	orig_mad_get_state(self, _cmd, wrapped);
}

static void
install_mad_hooks(void)
{
	if (!g_is_mad) {
		return;
	}
	int cnt = 0;
	cnt += rw_hook_method("DeviceType", "should_hactivate", false,
	    (IMP)hook_mad_should_hactivate, (IMP *)&orig_mad_should_hactivate) ? 1 : 0;
	cnt += rw_hook_method("MobileActivationDaemon", "getActivationStateWithCompletionBlock:", false,
	    (IMP)hook_mad_get_state, (IMP *)&orig_mad_get_state) ? 1 : 0;
	rw_record_boot_hooks(RW_GRP_MAD, cnt);
	if (rw_store_should_log_boot_banner(false, false, g_store_verbose)) {
		rw_log("unixnu_auth[mobileactivationd]: loaded (mad=1 hooks=mad:%d)\n", cnt);
	}
}

/* ============================================================================
 * PART 4: Opt-in Anisette-v3 HTTP Relay (AKNativeAnisetteService /
 *         AKAnisetteProvisioningController / AMSAnisette)
 *
 * Default OFF (when /private/var/db/unixnu-auth/anisette_url.txt is absent or
 * "off", 100% passthrough to Apple's original implementation).
 * ============================================================================ */

static __thread int t_in_anisette_fetch = 0;

static volatile int g_ani_warmup_inflight = 0;
static volatile int g_store_amd_warmup_inflight = 0;

static NSString *
rw_anisette_configured_url(void)
{
	char raw[320] = "";
	char clean[320] = "";
	if (g_disabled) {
		return nil;
	}
	if (__atomic_load_n(&g_ani_url_sandbox_denied, __ATOMIC_ACQUIRE) != 0) {
		return @UNIXNU_AUTH_DEFAULT_ANI_URL;
	}
	int fd = rw_open_retry(RW_ANISETTE_URL_PATH, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0);
	if (fd < 0) {
		int saved_errno = errno;
		if (rw_anisette_open_err_uses_default(saved_errno)) {
			if (saved_errno == EPERM || saved_errno == EACCES) {
				__atomic_store_n(&g_ani_url_sandbox_denied, 1, __ATOMIC_RELEASE);
			}
			return @UNIXNU_AUTH_DEFAULT_ANI_URL;
		}
		return nil;
	}
	struct stat st;
	if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
		close(fd);
		return nil;
	}
	ssize_t n;
	do {
		n = read(fd, raw, sizeof(raw) - 1u);
	} while (n < 0 && errno == EINTR);
	close(fd);
	if (n <= 0) {
		return nil;
	}
	raw[n] = '\0';
	if (!rw_anisette_sanitize_url(raw, clean, sizeof(clean))) {
		return nil;
	}
	return [NSString stringWithUTF8String:clean];
}

static NSDictionary *
rw_fetch_anisette_headers_ex(bool include_gsa_meta)
{
	if (t_in_anisette_fetch > 0 || rw_cb_is_open(&g_ani_cb_mu, &g_ani_cb)) {
		return nil;
	}
	NSString *urlStr = rw_anisette_configured_url();
	if (urlStr == nil) {
		return nil;
	}
	NSURL *url = [NSURL URLWithString:urlStr];
	if (url == nil) {
		return nil;
	}

	bool is_main = rw_is_main_thread();
	bool is_loopback = rw_anisette_is_loopback_url(urlStr.UTF8String);
	if (is_main && !is_loopback) {
		return nil;
	}

	t_in_anisette_fetch++;
	NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:url];
	req.HTTPMethod = @"GET";
	[req setValue:@"UnixnuAnisette/1.0" forHTTPHeaderField:@"User-Agent"];
	[req setValue:@"application/json" forHTTPHeaderField:@"Accept"];

	long status = 0;
	NSData *respData = nil;
	for (int attempt = 0; ; attempt++) {
		status = 0;
		respData = rw_sync_http_request(rw_sapd_session(), req, 12, 65536u, &status, NULL);
		if (is_main || !rw_anisette_should_retry_connect(is_loopback, status, attempt)) {
			break;
		}
		usleep(100000);
	}
	t_in_anisette_fetch--;

	if (status == 0 || status == 503) {
		if (is_main && status == 0 && is_loopback) {
			/* Main-thread 250 ms cap hit while anisetted may still be provisioning: warm async without tripping shared CB. */
			if (__atomic_exchange_n(&g_ani_warmup_inflight, 1, __ATOMIC_ACQ_REL) == 0) {
				dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
					@autoreleasepool {
						(void)rw_fetch_anisette_headers_ex(include_gsa_meta);
					}
					__atomic_store_n(&g_ani_warmup_inflight, 0, __ATOMIC_RELEASE);
				});
			}
			return nil;
		}
		rw_cb_fail(&g_ani_cb_mu, &g_ani_cb, 2000LL, 16000LL);
		return nil;
	}
	rw_cb_ok(&g_ani_cb_mu, &g_ani_cb);
	if (status != 200 || respData == nil) {
		return nil;
	}
	id parsed = [NSJSONSerialization JSONObjectWithData:respData options:0 error:nil];
	if (![parsed isKindOfClass:[NSDictionary class]]) {
		return nil;
	}
	NSDictionary *dict = (NSDictionary *)parsed;
	id otp = dict[@"X-Apple-I-MD"];
	id mid = dict[@"X-Apple-I-MD-M"];
	if (![otp isKindOfClass:[NSString class]] || [(NSString *)otp length] == 0 ||
	    ![mid isKindOfClass:[NSString class]] || [(NSString *)mid length] == 0) {
		return nil;
	}

	NSMutableDictionary *out = [NSMutableDictionary dictionaryWithCapacity:12];
	static NSString *const kCopyKeys[] = {
		@"X-Apple-I-MD", @"X-Apple-I-MD-M", @"X-Apple-I-MD-RINFO",
		@"X-Apple-I-MD-LU", @"X-Apple-I-SRL-NO",
		@"X-Apple-I-Client-Time", @"X-Apple-I-TimeZone", @"X-Apple-Locale",
	};
	for (size_t i = 0; i < sizeof(kCopyKeys) / sizeof(kCopyKeys[0]); i++) {
		id v = dict[kCopyKeys[i]];
		if ([v isKindOfClass:[NSString class]] && [(NSString *)v length] > 0) {
			out[kCopyKeys[i]] = v;
		} else if ([v isKindOfClass:[NSNumber class]]) {
			out[kCopyKeys[i]] = [(NSNumber *)v stringValue];
		}
	}
	/* Only propagate X-MMe-Client-Info when paired with X-Mme-Device-Id and free of edge-blocked "macOS;" */
	id ci = dict[@"X-MMe-Client-Info"];
	id devId = dict[@"X-Mme-Device-Id"];
	if ([ci isKindOfClass:[NSString class]] && [(NSString *)ci length] > 0 &&
	    [devId isKindOfClass:[NSString class]] && [(NSString *)devId length] > 0 &&
	    ![(NSString *)ci containsString:@"<macOS;"]) {
		out[@"X-MMe-Client-Info"] = ci;
		out[@"X-Mme-Device-Id"] = devId;
	}
	/* Opt-in internal GSA provisioning identity metadata (never returned to generic callers) */
	if (include_gsa_meta) {
		id gsaCi = dict[@"X-Redwood-GSA-Client-Info"];
		id gsaDevId = dict[@"X-Redwood-GSA-Device-Id"];
		if ([gsaCi isKindOfClass:[NSString class]] && [gsaDevId isKindOfClass:[NSString class]] &&
		    rw_gsa_prov_headers_valid([(NSString *)gsaCi UTF8String], [(NSString *)gsaDevId UTF8String])) {
			out[@"X-Redwood-GSA-Client-Info"] = gsaCi;
			out[@"X-Redwood-GSA-Device-Id"] = gsaDevId;
		}
	}
	if (out[@"X-Apple-I-MD-RINFO"] == nil) {
		out[@"X-Apple-I-MD-RINFO"] = [NSString stringWithFormat:@"%llu", (unsigned long long)RW_ANISETTE_DEFAULT_RINFO];
	}
	id srlIn = out[@"X-Apple-I-SRL-NO"];
	if ([srlIn isKindOfClass:[NSString class]] && [(NSString *)srlIn length] >= 8u &&
	    ![(NSString *)srlIn isEqualToString:@"0"]) {
		rw_note_aligned_serial_number((NSString *)srlIn);
	}
	return out;
}

static NSDictionary *
rw_fetch_anisette_headers(void)
{
	return rw_fetch_anisette_headers_ex(false);
}

static id
rw_build_ak_anisette_data(NSDictionary *hdrs)
{
	if (hdrs == nil) {
		return nil;
	}
	Class cls = objc_getClass("AKAnisetteData");
	if (cls == Nil) {
		return nil;
	}
	id allocObj = ((rw_objc_alloc_fn_t)objc_msgSend)((id)cls, sel_registerName("alloc"));
	id data = allocObj != nil ? ((rw_objc_init_fn_t)objc_msgSend)(allocObj, sel_registerName("init")) : nil;
	if (data == nil) {
		return nil;
	}
	NSString *mid = hdrs[@"X-Apple-I-MD-M"];
	NSString *otp = hdrs[@"X-Apple-I-MD"];
	NSString *rinfoStr = hdrs[@"X-Apple-I-MD-RINFO"];
	uint64_t rinfo = rw_anisette_parse_rinfo(rinfoStr != nil ? rinfoStr.UTF8String : NULL);

	((void (*)(id, SEL, id))objc_msgSend)(data, sel_registerName("setMachineID:"), mid);
	((void (*)(id, SEL, id))objc_msgSend)(data, sel_registerName("setOneTimePassword:"), otp);
	((void (*)(id, SEL, uint64_t))objc_msgSend)(data, sel_registerName("setRoutingInfo:"), rinfo);
	return data;
}

static id
rw_build_ak_attestation_data(NSDictionary *hdrs)
{
	if (hdrs == nil) {
		return nil;
	}
	Class cls = objc_getClass("AKAttestationData");
	if (cls == Nil) {
		return nil;
	}
	NSMutableDictionary *attDict = [NSMutableDictionary dictionaryWithCapacity:4];
	static NSString *const kAttKeys[] = {
		@"X-Apple-I-MD", @"X-Apple-I-MD-M", @"X-Apple-I-MD-RINFO", @"X-Apple-I-MD-LU"
	};
	for (size_t i = 0; i < sizeof(kAttKeys) / sizeof(kAttKeys[0]); i++) {
		id v = hdrs[kAttKeys[i]];
		if ([v isKindOfClass:[NSString class]] && [(NSString *)v length] > 0) {
			attDict[kAttKeys[i]] = v;
		}
	}
	if (attDict[@"X-Apple-I-MD"] == nil || attDict[@"X-Apple-I-MD-M"] == nil) {
		return nil;
	}
	id allocObj = ((rw_objc_alloc_fn_t)objc_msgSend)((id)cls, sel_registerName("alloc"));
	return allocObj != nil
	    ? ((rw_objc_init1_fn_t)objc_msgSend)(allocObj, sel_registerName("initWithDictionary:"), attDict)
	    : nil;
}

static id
rw_build_ak_baa_attestation_data(NSDictionary *hdrs)
{
	id akd = rw_build_ak_anisette_data(hdrs);
	if (akd == nil) {
		return nil;
	}
	Class cls = objc_getClass("AKBAAAttestationData");
	if (cls == Nil) {
		return nil;
	}
	id allocObj = ((rw_objc_alloc_fn_t)objc_msgSend)((id)cls, sel_registerName("alloc"));
	id baa = allocObj != nil ? ((rw_objc_init_fn_t)objc_msgSend)(allocObj, sel_registerName("init")) : nil;
	if (baa == nil) {
		return nil;
	}
	SEL updSel = sel_registerName("updateFromAnisetteData:");
	if ([baa respondsToSelector:updSel]) {
		((void (*)(id, SEL, id))objc_msgSend)(baa, updSel, akd);
	} else {
		NSString *mid = hdrs[@"X-Apple-I-MD-M"];
		NSString *otp = hdrs[@"X-Apple-I-MD"];
		NSString *rinfoStr = hdrs[@"X-Apple-I-MD-RINFO"];
		uint64_t rinfo = rw_anisette_parse_rinfo(rinfoStr != nil ? rinfoStr.UTF8String : NULL);
		((void (*)(id, SEL, id))objc_msgSend)(baa, sel_registerName("setMachineID:"), mid);
		((void (*)(id, SEL, id))objc_msgSend)(baa, sel_registerName("setOneTimePassword:"), otp);
		((void (*)(id, SEL, uint64_t))objc_msgSend)(baa, sel_registerName("setRoutingInfo:"), rinfo);
	}
	SEL exclSel = sel_registerName("setClientOrHostExcludesBAA:");
	if ([baa respondsToSelector:exclSel]) {
		((void (*)(id, SEL, BOOL))objc_msgSend)(baa, exclSel, YES);
	}
	return baa;
}

static_assert(RW_POSIX_MODE_IFMT == (uint32_t)S_IFMT &&
    RW_POSIX_MODE_IFREG == (uint32_t)S_IFREG &&
    RW_POSIX_MODE_IWGRP == (uint32_t)S_IWGRP &&
    RW_POSIX_MODE_IWOTH == (uint32_t)S_IWOTH,
    "POSIX stat mode bit constants mismatch");

/*
 * Stage 1 non-SEP iCloud auth BAA exclusion & AKBAAAttestationData population hooks.
 * Strictly scoped to akd / Preferences / appleaccountd / accountsd when Anisette relay is enabled.
 */
static __thread int t_in_baa_hook = 0;
static uint32_t g_baa_log_cnt = 0;

static bool
rw_baa_has_mid_otp(id obj)
{
	if (obj == nil) {
		return false;
	}
	SEL midSel = sel_registerName("machineID");
	SEL otpSel = sel_registerName("oneTimePassword");
	if (![obj respondsToSelector:midSel] || ![obj respondsToSelector:otpSel]) {
		return false;
	}
	id mid = ((id (*)(id, SEL))objc_msgSend)(obj, midSel);
	id otp = ((id (*)(id, SEL))objc_msgSend)(obj, otpSel);
	return [mid isKindOfClass:[NSString class]] && [(NSString *)mid length] > 0 &&
	       [otp isKindOfClass:[NSString class]] && [(NSString *)otp length] > 0;
}

static void
rw_baa_fill_from_hdrs(id baa, NSDictionary *hdrs)
{
	if (baa == nil || hdrs == nil) {
		return;
	}
	id midObj = hdrs[@"X-Apple-I-MD-M"];
	id otpObj = hdrs[@"X-Apple-I-MD"];
	if (![midObj isKindOfClass:[NSString class]] || [(NSString *)midObj length] == 0 ||
	    ![otpObj isKindOfClass:[NSString class]] || [(NSString *)otpObj length] == 0) {
		return;
	}
	NSString *rinfoStr = [hdrs[@"X-Apple-I-MD-RINFO"] isKindOfClass:[NSString class]]
	    ? (NSString *)hdrs[@"X-Apple-I-MD-RINFO"] : nil;
	uint64_t rinfo = rw_anisette_parse_rinfo(rinfoStr != nil ? rinfoStr.UTF8String : NULL);

	SEL setMid = sel_registerName("setMachineID:");
	SEL setOtp = sel_registerName("setOneTimePassword:");
	SEL setRi = sel_registerName("setRoutingInfo:");
	SEL setExcl = sel_registerName("setClientOrHostExcludesBAA:");
	if ([baa respondsToSelector:setMid]) {
		((void (*)(id, SEL, id))objc_msgSend)(baa, setMid, midObj);
	}
	if ([baa respondsToSelector:setOtp]) {
		((void (*)(id, SEL, id))objc_msgSend)(baa, setOtp, otpObj);
	}
	if ([baa respondsToSelector:setRi]) {
		((void (*)(id, SEL, uint64_t))objc_msgSend)(baa, setRi, rinfo);
	}
	if ([baa respondsToSelector:setExcl]) {
		((void (*)(id, SEL, BOOL))objc_msgSend)(baa, setExcl, YES);
	}
}

static BOOL (*orig_ak_device_strong_id)(id, SEL);
static BOOL
hook_ak_device_strong_id(id self, SEL _cmd)
{
	if (rw_baa_should_exclude(rw_proc_wants_baa_hooks(g_proc), rw_anisette_configured_url() != nil)) {
		if (g_store_verbose && __atomic_fetch_add(&g_baa_log_cnt, 1, __ATOMIC_RELAXED) < 4) {
			rw_log("unixnu_auth[%s]: AKDevice.isStrongDeviceIdentitySupported -> NO\n", g_proc);
		}
		return NO;
	}
	BOOL (*orig_fn)(id, SEL) = __atomic_load_n(&orig_ak_device_strong_id, __ATOMIC_ACQUIRE);
	return orig_fn != NULL ? orig_fn(self, _cmd) : NO;
}

static void (*orig_ak_should_exclude_baa)(id, SEL, id, id, void (^)(BOOL, NSError *));
static void
hook_ak_should_exclude_baa(id self, SEL _cmd, id procName, id hostName, void (^completion)(BOOL, NSError *))
{
	if (rw_baa_should_exclude(rw_proc_wants_baa_hooks(g_proc), rw_anisette_configured_url() != nil)) {
		if (completion != nil) {
			void (^cb)(BOOL, NSError *) = [completion copy];
			dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
				cb(YES, nil);
			});
		}
		if (g_store_verbose && __atomic_fetch_add(&g_baa_log_cnt, 1, __ATOMIC_RELAXED) < 4) {
			rw_log("unixnu_auth[%s]: AKStrongDeviceIdentitySigner _shouldExcludeBAA -> YES\n", g_proc);
		}
		return;
	}
	void (*orig_fn)(id, SEL, id, id, void (^)(BOOL, NSError *)) =
	    __atomic_load_n(&orig_ak_should_exclude_baa, __ATOMIC_ACQUIRE);
	if (orig_fn != NULL) {
		orig_fn(self, _cmd, procName, hostName, completion);
	}
}

static BOOL (*orig_nat_vm_baa_exempt)(id, SEL);
static BOOL
hook_nat_vm_baa_exempt(id self, SEL _cmd)
{
	if (rw_baa_should_exclude(rw_proc_wants_baa_hooks(g_proc), rw_anisette_configured_url() != nil)) {
		if (g_store_verbose && __atomic_fetch_add(&g_baa_log_cnt, 1, __ATOMIC_RELAXED) < 4) {
			rw_log("unixnu_auth[%s]: AKNativeAnisetteService._isProcessExemptedFromVMBAA -> YES\n", g_proc);
		}
		return YES;
	}
	BOOL (*orig_fn)(id, SEL) = __atomic_load_n(&orig_nat_vm_baa_exempt, __ATOMIC_ACQUIRE);
	return orig_fn != NULL ? orig_fn(self, _cmd) : NO;
}

static void (*orig_baa_update_from_anisette)(id, SEL, id);
static void
hook_baa_update_from_anisette(id self, SEL _cmd, id anisetteData)
{
	void (*orig_fn)(id, SEL, id) = __atomic_load_n(&orig_baa_update_from_anisette, __ATOMIC_ACQUIRE);
	if (t_in_baa_hook > 0 || !rw_baa_should_exclude(rw_proc_wants_baa_hooks(g_proc),
	        rw_anisette_configured_url() != nil)) {
		if (orig_fn != NULL) {
			orig_fn(self, _cmd, anisetteData);
		}
		return;
	}
	t_in_baa_hook++;
	NSDictionary *hdrs = nil;
	id useData = anisetteData;
	if (!rw_baa_has_mid_otp(useData)) {
		hdrs = rw_fetch_anisette_headers();
		id made = rw_build_ak_anisette_data(hdrs);
		if (made != nil) {
			useData = made;
		}
	}
	if (orig_fn != NULL) {
		orig_fn(self, _cmd, useData);
	}
	if (!rw_baa_has_mid_otp(self)) {
		if (hdrs == nil) {
			hdrs = rw_fetch_anisette_headers();
		}
		rw_baa_fill_from_hdrs(self, hdrs);
	}
	t_in_baa_hook--;
}

static void (*orig_baa_encode_with_coder)(id, SEL, id);
static void
hook_baa_encode_with_coder(id self, SEL _cmd, id coder)
{
	void (*orig_fn)(id, SEL, id) = __atomic_load_n(&orig_baa_encode_with_coder, __ATOMIC_ACQUIRE);
	if (t_in_baa_hook == 0 && rw_baa_should_exclude(rw_proc_wants_baa_hooks(g_proc),
	        rw_anisette_configured_url() != nil)) {
		t_in_baa_hook++;
		if (!rw_baa_has_mid_otp(self)) {
			NSDictionary *hdrs = rw_fetch_anisette_headers();
			if (hdrs != nil) {
				rw_baa_fill_from_hdrs(self, hdrs);
				if (__atomic_fetch_add(&g_baa_log_cnt, 1, __ATOMIC_RELAXED) < 4) {
					rw_log("unixnu_auth[%s]: AKBAAAttestationData encodeWithCoder filled from Anisette snapshot\n",
					    g_proc);
				}
			}
		}
		t_in_baa_hook--;
	}
	if (orig_fn != NULL) {
		orig_fn(self, _cmd, coder);
	}
}

static NSDictionary *(*orig_baa_all_headers)(id, SEL);
static NSDictionary *
hook_baa_all_headers(id self, SEL _cmd)
{
	NSDictionary *(*orig_fn)(id, SEL) = __atomic_load_n(&orig_baa_all_headers, __ATOMIC_ACQUIRE);
	bool active = (t_in_baa_hook == 0) &&
	    rw_baa_should_exclude(rw_proc_wants_baa_hooks(g_proc), rw_anisette_configured_url() != nil);
	if (!active) {
		return orig_fn != NULL ? orig_fn(self, _cmd) : nil;
	}
	t_in_baa_hook++;
	NSDictionary *hdrs = nil;
	if (!rw_baa_has_mid_otp(self)) {
		hdrs = rw_fetch_anisette_headers();
		rw_baa_fill_from_hdrs(self, hdrs);
	}
	NSDictionary *origDict = orig_fn != NULL ? orig_fn(self, _cmd) : nil;
	bool origIsDict = [origDict isKindOfClass:[NSDictionary class]];
	bool origHasMd = origIsDict &&
	    [origDict[@"X-Apple-I-MD"] isKindOfClass:[NSString class]] &&
	    [(NSString *)origDict[@"X-Apple-I-MD"] length] > 0;
	bool origHasMdm = origIsDict &&
	    [origDict[@"X-Apple-I-MD-M"] isKindOfClass:[NSString class]] &&
	    [(NSString *)origDict[@"X-Apple-I-MD-M"] length] > 0;
	bool origHasRinfo = origIsDict &&
	    (([origDict[@"X-Apple-I-MD-RINFO"] isKindOfClass:[NSString class]] &&
	      [(NSString *)origDict[@"X-Apple-I-MD-RINFO"] length] > 0) ||
	     [origDict[@"X-Apple-I-MD-RINFO"] isKindOfClass:[NSNumber class]]);

	if ((!origIsDict || !origHasMd || !origHasMdm || !origHasRinfo) && hdrs == nil) {
		hdrs = rw_fetch_anisette_headers();
	}
	rw_baa_hdrs_action_t act = rw_baa_all_headers_decide(
	    true, origIsDict, origHasMd, origHasMdm, origHasRinfo, hdrs != nil);
	NSDictionary *result = origDict;
	if (act == RW_BAA_HDRS_USE_SNAPSHOT) {
		if (__atomic_fetch_add(&g_baa_log_cnt, 1, __ATOMIC_RELAXED) < 4) {
			rw_log("unixnu_auth[%s]: AKBAAAttestationData allHeaders orig=nil -> snapshot fallback\n", g_proc);
		}
		NSMutableDictionary *pub = [NSMutableDictionary dictionaryWithCapacity:hdrs.count];
		for (NSString *k in hdrs) {
			if (![k isKindOfClass:[NSString class]] || rw_hdr_is_redwood_internal(k.UTF8String)) {
				continue;
			}
			id v = hdrs[k];
			if ([v isKindOfClass:[NSString class]] && [(NSString *)v length] > 0) {
				pub[k] = v;
			}
		}
		result = [pub copy];
	} else if (act == RW_BAA_HDRS_MERGE_SNAPSHOT) {
		NSMutableDictionary *merged = [NSMutableDictionary dictionaryWithDictionary:origDict];
		for (NSString *k in hdrs) {
			if (![k isKindOfClass:[NSString class]] || rw_hdr_is_redwood_internal(k.UTF8String)) {
				continue;
			}
			id v = hdrs[k];
			if ([v isKindOfClass:[NSString class]] && [(NSString *)v length] > 0) {
				merged[k] = v;
			}
		}
		if (__atomic_fetch_add(&g_baa_log_cnt, 1, __ATOMIC_RELAXED) < 4) {
			rw_log("unixnu_auth[%s]: AKBAAAttestationData allHeaders merged missing Anisette keys\n", g_proc);
		}
		result = [merged copy];
	}
	t_in_baa_hook--;
	return result;
}

static NSData *rw_anisette_loopback_req(NSString *method, NSString *pathSuffix,
    NSString *contentType, NSData *reqBody, long *statusOut);

static int64_t g_gsa_id_cache_ts_ms = 0LL;
static int64_t g_ani_reprov_last_ms = 0LL;
static uint32_t g_ani_reprov_log_cnt = 0;

static int64_t g_ani_reprov_win_start_ms = 0LL;
static uint32_t g_ani_reprov_win_cnt = 0u;

static bool
rw_trigger_anisette_reprovision(const char *reason)
{
	int64_t now_ms = rw_monotonic_ms();
	int64_t last_ms = __atomic_load_n(&g_ani_reprov_last_ms, __ATOMIC_ACQUIRE);
	/* Wave 14 circuit-breaker: if akd calls eraseAnisette again inside the 15 s
	 * cooldown or more than twice within 60 s, return false so akd breaks out
	 * cleanly instead of spinning in an infinite SRP reprovisioning loop. */
	if (!rw_anisette_reprov_cooldown_allow(now_ms, last_ms, 15000LL)) {
		if (__atomic_fetch_add(&g_ani_reprov_log_cnt, 1, __ATOMIC_RELAXED) < 24) {
			rw_log("unixnu_auth[%s]: Anisette /reprovision (%s) -> circuit-open (cooldown)\n",
			    g_proc, reason != NULL ? reason : "sync");
		}
		return false;
	}
	int64_t win_start = __atomic_load_n(&g_ani_reprov_win_start_ms, __ATOMIC_ACQUIRE);
	if (win_start == 0LL || (now_ms - win_start) >= 60000LL || now_ms < win_start) {
		__atomic_store_n(&g_ani_reprov_win_start_ms, now_ms, __ATOMIC_RELEASE);
		__atomic_store_n(&g_ani_reprov_win_cnt, 0u, __ATOMIC_RELEASE);
	}
	if (__atomic_load_n(&g_ani_reprov_win_cnt, __ATOMIC_ACQUIRE) >= 2u) {
		if (__atomic_fetch_add(&g_ani_reprov_log_cnt, 1, __ATOMIC_RELAXED) < 24) {
			rw_log("unixnu_auth[%s]: Anisette /reprovision (%s) -> circuit-open (max=2/60s)\n",
			    g_proc, reason != NULL ? reason : "sync");
		}
		return false;
	}
	if (!__atomic_compare_exchange_n(&g_ani_reprov_last_ms, &last_ms, now_ms,
	        false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
		return false;
	}
	__atomic_fetch_add(&g_ani_reprov_win_cnt, 1u, __ATOMIC_RELAXED);
	long st = 0;
	NSData *resp = rw_anisette_loopback_req(@"GET", @"/reprovision", nil, nil, &st);
	bool ok = (st == 200 && resp != nil && resp.length > 0);
	__atomic_store_n(&g_gsa_id_cache_ts_ms, 0LL, __ATOMIC_RELEASE);
	if (__atomic_fetch_add(&g_ani_reprov_log_cnt, 1, __ATOMIC_RELAXED) < 24) {
		rw_log("unixnu_auth[%s]: Anisette /reprovision (%s) -> status=%ld ok=%d\n",
		    g_proc, reason != NULL ? reason : "sync", st, ok ? 1 : 0);
	}
	return ok;
}

/* AKNativeAnisetteService hooks (inside akd) */
static void (*orig_nat_fetch)(id, SEL, BOOL, void (^)(id, NSError *));
static void
hook_nat_fetch(id self, SEL _cmd, BOOL prov, void (^completion)(id, NSError *))
{
	if (completion != nil && rw_anisette_configured_url() != nil) {
		void (^cb)(id, NSError *) = [completion copy];
		dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
			NSDictionary *hdrs = rw_fetch_anisette_headers();
			id akd = rw_build_ak_anisette_data(hdrs);
			if (akd != nil) {
				id riObj = hdrs[@"X-Apple-I-MD-RINFO"];
				const char *ris = ([riObj isKindOfClass:[NSString class]] && [(NSString *)riObj UTF8String] != NULL)
				    ? [(NSString *)riObj UTF8String] : "none";
				rw_log("unixnu_auth[%s]: AKNativeAnisetteService relay OK (rinfo=%s)\n",
				    g_proc, ris);
				cb(akd, nil);
				return;
			}
			if (orig_nat_fetch != NULL) {
				orig_nat_fetch(self, _cmd, prov, cb);
			} else {
				cb(nil, nil);
			}
		});
		return;
	}
	if (orig_nat_fetch != NULL) {
		orig_nat_fetch(self, _cmd, prov, completion);
	}
}

/* AKAnisetteProvisioningService XPC delegate hooks (inside akd) */
static void (*orig_svc_fetch)(id, SEL, id, BOOL, void (^)(id, NSError *));
static void
hook_svc_fetch(id self, SEL _cmd, id ctx, BOOL prov, void (^completion)(id, NSError *))
{
	if (completion != nil && rw_anisette_configured_url() != nil) {
		void (^cb)(id, NSError *) = [completion copy];
		dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
			NSDictionary *hdrs = rw_fetch_anisette_headers();
			id akd = rw_build_ak_anisette_data(hdrs);
			if (akd != nil) {
				id riObj = hdrs[@"X-Apple-I-MD-RINFO"];
				const char *ris = ([riObj isKindOfClass:[NSString class]] && [(NSString *)riObj UTF8String] != NULL)
				    ? [(NSString *)riObj UTF8String] : "none";
				rw_log("unixnu_auth[%s]: AKAnisetteProvisioningService XPC relay OK (rinfo=%s)\n",
				    g_proc, ris);
				cb(akd, nil);
				return;
			}
			if (orig_svc_fetch != NULL) {
				orig_svc_fetch(self, _cmd, ctx, prov, cb);
			} else {
				cb(nil, nil);
			}
		});
		return;
	}
	if (orig_svc_fetch != NULL) {
		orig_svc_fetch(self, _cmd, ctx, prov, completion);
	}
}

static void (*orig_svc_prov)(id, SEL, id, void (^)(BOOL, NSError *));
static void
hook_svc_prov(id self, SEL _cmd, id ctx, void (^completion)(BOOL, NSError *))
{
	if (completion != nil && rw_anisette_configured_url() != nil) {
		void (^cb)(BOOL, NSError *) = [completion copy];
		dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
			if (rw_fetch_anisette_headers() != nil) {
				cb(YES, nil);
				return;
			}
			if (orig_svc_prov != NULL) {
				orig_svc_prov(self, _cmd, ctx, cb);
			} else {
				cb(NO, nil);
			}
		});
		return;
	}
	if (orig_svc_prov != NULL) {
		orig_svc_prov(self, _cmd, ctx, completion);
	}
}

static void (*orig_svc_sync)(id, SEL, id, id, void (^)(BOOL, NSError *));
static void
hook_svc_sync(id self, SEL _cmd, id ctx, id simData, void (^completion)(BOOL, NSError *))
{
	if (completion != nil && rw_anisette_configured_url() != nil) {
		void (^cb)(BOOL, NSError *) = [completion copy];
		dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
			if (rw_fetch_anisette_headers() != nil) {
				cb(YES, nil);
				return;
			}
			if (orig_svc_sync != NULL) {
				orig_svc_sync(self, _cmd, ctx, simData, cb);
			} else {
				cb(NO, nil);
			}
		});
		return;
	}
	if (orig_svc_sync != NULL) {
		orig_svc_sync(self, _cmd, ctx, simData, completion);
	}
}

static void (*orig_nat_prov)(id, SEL, void (^)(BOOL, NSError *));
static void
hook_nat_prov(id self, SEL _cmd, void (^completion)(BOOL, NSError *))
{
	if (completion != nil && rw_anisette_configured_url() != nil) {
		void (^cb)(BOOL, NSError *) = [completion copy];
		dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
			if (rw_fetch_anisette_headers() != nil) {
				cb(YES, nil);
				return;
			}
			if (orig_nat_prov != NULL) {
				orig_nat_prov(self, _cmd, cb);
			} else {
				cb(NO, nil);
			}
		});
		return;
	}
	if (orig_nat_prov != NULL) {
		orig_nat_prov(self, _cmd, completion);
	}
}

static void (*orig_nat_sync)(id, SEL, id, void (^)(BOOL, NSError *));
static void
hook_nat_sync(id self, SEL _cmd, id simData, void (^completion)(BOOL, NSError *))
{
	if (completion != nil && rw_anisette_configured_url() != nil) {
		void (^cb)(BOOL, NSError *) = [completion copy];
		dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
			if (rw_fetch_anisette_headers() != nil) {
				cb(YES, nil);
				return;
			}
			if (orig_nat_sync != NULL) {
				orig_nat_sync(self, _cmd, simData, cb);
			} else {
				cb(NO, nil);
			}
		});
		return;
	}
	if (orig_nat_sync != NULL) {
		orig_nat_sync(self, _cmd, simData, completion);
	}
}

static void (*orig_nat_erase)(id, SEL, void (^)(BOOL, NSError *));
static void
hook_nat_erase(id self, SEL _cmd, void (^completion)(BOOL, NSError *))
{
	if (completion != nil && rw_anisette_configured_url() != nil) {
		void (^cb)(BOOL, NSError *) = [completion copy];
		dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
			if (rw_trigger_anisette_reprovision("nat_erase")) {
				cb(YES, nil);
				return;
			}
			if (orig_nat_erase != NULL) {
				orig_nat_erase(self, _cmd, cb);
			} else {
				cb(NO, nil);
			}
		});
		return;
	}
	if (orig_nat_erase != NULL) {
		orig_nat_erase(self, _cmd, completion);
	}
}

static void (*orig_nat_legacy)(id, SEL, id, void (^)(id, NSError *));
static void
hook_nat_legacy(id self, SEL _cmd, id dsid, void (^completion)(id, NSError *))
{
	if (completion != nil && rw_anisette_configured_url() != nil) {
		void (^cb)(id, NSError *) = [completion copy];
		dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
			id akd = rw_build_ak_anisette_data(rw_fetch_anisette_headers());
			if (akd != nil) {
				cb(akd, nil);
				return;
			}
			if (orig_nat_legacy != NULL) {
				orig_nat_legacy(self, _cmd, dsid, cb);
			} else {
				cb(nil, nil);
			}
		});
		return;
	}
	if (orig_nat_legacy != NULL) {
		orig_nat_legacy(self, _cmd, dsid, completion);
	}
}

static uint32_t g_att_relay_log_cnt = 0u;

static void (*orig_nat_att_req)(id, SEL, id, void (^)(id, NSError *));
static void
hook_nat_att_req(id self, SEL _cmd, id reqData, void (^completion)(id, NSError *))
{
	if (completion != nil && rw_anisette_configured_url() != nil) {
		void (^cb)(id, NSError *) = [completion copy];
		dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
			id baa = rw_build_ak_baa_attestation_data(rw_fetch_anisette_headers());
			if (baa != nil) {
				if (__atomic_fetch_add(&g_att_relay_log_cnt, 1u, __ATOMIC_RELAXED) < 8u) {
					rw_log("unixnu_auth[%s]: AKNativeAnisetteService attestation relay OK\n", g_proc);
				}
				cb(baa, nil);
				return;
			}
			if (orig_nat_att_req != NULL) {
				orig_nat_att_req(self, _cmd, reqData, cb);
			} else {
				cb(nil, nil);
			}
		});
		return;
	}
	if (orig_nat_att_req != NULL) {
		orig_nat_att_req(self, _cmd, reqData, completion);
	}
}

/* iOS 26 AKAnisetteProvisioningDaemonProtocol XPC hooks on AKAnisetteProvisioningService */
static void (*orig_svc_fetch_dev)(id, SEL, BOOL, id, void (^)(id, NSError *));
static void
hook_svc_fetch_dev(id self, SEL _cmd, BOOL prov, id device, void (^completion)(id, NSError *))
{
	if (completion != nil && rw_anisette_configured_url() != nil) {
		void (^cb)(id, NSError *) = [completion copy];
		dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
			NSDictionary *hdrs = rw_fetch_anisette_headers();
			id akd = rw_build_ak_anisette_data(hdrs);
			if (akd != nil) {
				cb(akd, nil);
				return;
			}
			if (orig_svc_fetch_dev != NULL) {
				orig_svc_fetch_dev(self, _cmd, prov, device, cb);
			} else {
				cb(nil, nil);
			}
		});
		return;
	}
	if (orig_svc_fetch_dev != NULL) {
		orig_svc_fetch_dev(self, _cmd, prov, device, completion);
	}
}

static void (*orig_svc_prov_dev)(id, SEL, id, void (^)(BOOL, NSError *));
static void
hook_svc_prov_dev(id self, SEL _cmd, id device, void (^completion)(BOOL, NSError *))
{
	if (completion != nil && rw_anisette_configured_url() != nil) {
		void (^cb)(BOOL, NSError *) = [completion copy];
		dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
			if (rw_fetch_anisette_headers() != nil) {
				cb(YES, nil);
				return;
			}
			if (orig_svc_prov_dev != NULL) {
				orig_svc_prov_dev(self, _cmd, device, cb);
			} else {
				cb(NO, nil);
			}
		});
		return;
	}
	if (orig_svc_prov_dev != NULL) {
		orig_svc_prov_dev(self, _cmd, device, completion);
	}
}

static void (*orig_svc_sync_dev)(id, SEL, id, id, void (^)(BOOL, NSError *));
static void
hook_svc_sync_dev(id self, SEL _cmd, id simData, id device, void (^completion)(BOOL, NSError *))
{
	if (completion != nil && rw_anisette_configured_url() != nil) {
		void (^cb)(BOOL, NSError *) = [completion copy];
		dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
			if (rw_fetch_anisette_headers() != nil) {
				cb(YES, nil);
				return;
			}
			if (orig_svc_sync_dev != NULL) {
				orig_svc_sync_dev(self, _cmd, simData, device, cb);
			} else {
				cb(NO, nil);
			}
		});
		return;
	}
	if (orig_svc_sync_dev != NULL) {
		orig_svc_sync_dev(self, _cmd, simData, device, completion);
	}
}

static void (*orig_svc_erase_dev)(id, SEL, id, void (^)(BOOL, NSError *));
static void
hook_svc_erase_dev(id self, SEL _cmd, id device, void (^completion)(BOOL, NSError *))
{
	if (completion != nil && rw_anisette_configured_url() != nil) {
		void (^cb)(BOOL, NSError *) = [completion copy];
		dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
			if (rw_trigger_anisette_reprovision("svc_erase_dev")) {
				cb(YES, nil);
				return;
			}
			NSError *err = [NSError errorWithDomain:@"AKAnisetteError" code:-8004 userInfo:nil];
			cb(NO, err);
		});
		return;
	}
	if (orig_svc_erase_dev != NULL) {
		orig_svc_erase_dev(self, _cmd, device, completion);
	}
}

static void (*orig_svc_reset_id)(id, SEL, void (^)(NSError *));
static void
hook_svc_reset_id(id self, SEL _cmd, void (^completion)(NSError *))
{
	if (completion != nil && rw_anisette_configured_url() != nil) {
		void (^cb)(NSError *) = [completion copy];
		dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
			if (rw_trigger_anisette_reprovision("svc_reset_id")) {
				cb(nil);
				return;
			}
			if (orig_svc_reset_id != NULL) {
				orig_svc_reset_id(self, _cmd, cb);
			} else {
				cb(nil);
			}
		});
		return;
	}
	if (orig_svc_reset_id != NULL) {
		orig_svc_reset_id(self, _cmd, completion);
	}
}

/* 23G90 AKAnisetteProvisioningDaemonProtocol: block signature is void (^)(uint64_t, NSError *) */
static void (*orig_svc_set_time_adj)(id, SEL, id, void (^)(uint64_t, NSError *));
static void
hook_svc_set_time_adj(id self, SEL _cmd, id serverTime, void (^completion)(uint64_t, NSError *))
{
	if (completion != nil && rw_anisette_configured_url() != nil) {
		void (^cb)(uint64_t, NSError *) = [completion copy];
		dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
			cb(1ULL, nil);
		});
		return;
	}
	if (orig_svc_set_time_adj != NULL) {
		orig_svc_set_time_adj(self, _cmd, serverTime, completion);
	}
}

static void (*orig_svc_refresh_baa)(id, SEL, void (^)(NSError *));
static void
hook_svc_refresh_baa(id self, SEL _cmd, void (^completion)(NSError *))
{
	if (completion != nil && rw_anisette_configured_url() != nil) {
		void (^cb)(NSError *) = [completion copy];
		dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
			cb(nil);
		});
		return;
	}
	if (orig_svc_refresh_baa != NULL) {
		orig_svc_refresh_baa(self, _cmd, completion);
	}
}

static void (*orig_svc_legacy_dev)(id, SEL, id, id, void (^)(id, NSError *));
static void
hook_svc_legacy_dev(id self, SEL _cmd, id dsid, id device, void (^completion)(id, NSError *))
{
	if (completion != nil && rw_anisette_configured_url() != nil) {
		void (^cb)(id, NSError *) = [completion copy];
		dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
			id akd = rw_build_ak_anisette_data(rw_fetch_anisette_headers());
			if (akd != nil) {
				cb(akd, nil);
				return;
			}
			if (orig_svc_legacy_dev != NULL) {
				orig_svc_legacy_dev(self, _cmd, dsid, device, cb);
			} else {
				cb(nil, nil);
			}
		});
		return;
	}
	if (orig_svc_legacy_dev != NULL) {
		orig_svc_legacy_dev(self, _cmd, dsid, device, completion);
	}
}

static void (*orig_svc_legacy_ctx)(id, SEL, id, id, void (^)(id, NSError *));
static void
hook_svc_legacy_ctx(id self, SEL _cmd, id ctx, id dsid, void (^completion)(id, NSError *))
{
	if (completion != nil && rw_anisette_configured_url() != nil) {
		void (^cb)(id, NSError *) = [completion copy];
		dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
			id akd = rw_build_ak_anisette_data(rw_fetch_anisette_headers());
			if (akd != nil) {
				cb(akd, nil);
				return;
			}
			if (orig_svc_legacy_ctx != NULL) {
				orig_svc_legacy_ctx(self, _cmd, ctx, dsid, cb);
			} else {
				cb(nil, nil);
			}
		});
		return;
	}
	if (orig_svc_legacy_ctx != NULL) {
		orig_svc_legacy_ctx(self, _cmd, ctx, dsid, completion);
	}
}

static void (*orig_svc_att_req)(id, SEL, id, void (^)(id, NSError *));
static void
hook_svc_att_req(id self, SEL _cmd, id reqData, void (^completion)(id, NSError *))
{
	if (completion != nil && rw_anisette_configured_url() != nil) {
		void (^cb)(id, NSError *) = [completion copy];
		dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
			id baa = rw_build_ak_baa_attestation_data(rw_fetch_anisette_headers());
			if (baa != nil) {
				if (__atomic_fetch_add(&g_att_relay_log_cnt, 1u, __ATOMIC_RELAXED) < 8u) {
					rw_log("unixnu_auth[%s]: AKAnisetteProvisioningService attestation relay OK\n", g_proc);
				}
				cb(baa, nil);
				return;
			}
			if (orig_svc_att_req != NULL) {
				orig_svc_att_req(self, _cmd, reqData, cb);
			} else {
				cb(nil, nil);
			}
		});
		return;
	}
	if (orig_svc_att_req != NULL) {
		orig_svc_att_req(self, _cmd, reqData, completion);
	}
}

/* iOS 27 internal in-process SRP helper entry point (_attestationDataForRequestData:completion:) */
static void (*orig_svc_iatt_req)(id, SEL, id, void (^)(id, NSError *));
static void
hook_svc_iatt_req(id self, SEL _cmd, id reqData, void (^completion)(id, NSError *))
{
	if (completion != nil && rw_anisette_configured_url() != nil) {
		void (^cb)(id, NSError *) = [completion copy];
		dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
			id baa = rw_build_ak_baa_attestation_data(rw_fetch_anisette_headers());
			if (baa != nil) {
				if (__atomic_fetch_add(&g_att_relay_log_cnt, 1u, __ATOMIC_RELAXED) < 8u) {
					rw_log("unixnu_auth[%s]: AKAnisetteProvisioningService _attestation relay OK\n", g_proc);
				}
				cb(baa, nil);
				return;
			}
			if (orig_svc_iatt_req != NULL) {
				orig_svc_iatt_req(self, _cmd, reqData, cb);
			} else {
				cb(nil, nil);
			}
		});
		return;
	}
	if (orig_svc_iatt_req != NULL) {
		orig_svc_iatt_req(self, _cmd, reqData, completion);
	}
}

static void (*orig_svc_att_dev)(id, SEL, id, id, void (^)(id, NSError *));
static void
hook_svc_att_dev(id self, SEL _cmd, id device, id req, void (^completion)(id, NSError *))
{
	if (completion != nil && rw_anisette_configured_url() != nil) {
		void (^cb)(id, NSError *) = [completion copy];
		dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
			id att = rw_build_ak_attestation_data(rw_fetch_anisette_headers());
			if (att != nil) {
				cb(att, nil);
				return;
			}
			if (orig_svc_att_dev != NULL) {
				orig_svc_att_dev(self, _cmd, device, req, cb);
			} else {
				cb(nil, nil);
			}
		});
		return;
	}
	if (orig_svc_att_dev != NULL) {
		orig_svc_att_dev(self, _cmd, device, req, completion);
	}
}

/* AKAnisetteProvisioningController hooks (client-side AuthKit.framework) */
static id (*orig_apc_data_err)(id, SEL, NSError *__autoreleasing *);
static id
hook_apc_data_err(id self, SEL _cmd, NSError *__autoreleasing *error)
{
	if (rw_anisette_configured_url() != nil) {
		id akd = rw_build_ak_anisette_data(rw_fetch_anisette_headers());
		if (akd != nil) {
			if (error != NULL) *error = nil;
			return akd;
		}
	}
	return orig_apc_data_err != NULL ? orig_apc_data_err(self, _cmd, error) : nil;
}

static void (*orig_apc_data_comp)(id, SEL, void (^)(id, NSError *));
static void
hook_apc_data_comp(id self, SEL _cmd, void (^completion)(id, NSError *))
{
	if (completion != nil && rw_anisette_configured_url() != nil) {
		void (^cb)(id, NSError *) = [completion copy];
		dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
			id akd = rw_build_ak_anisette_data(rw_fetch_anisette_headers());
			if (akd != nil) {
				cb(akd, nil);
				return;
			}
			if (orig_apc_data_comp != NULL) {
				orig_apc_data_comp(self, _cmd, cb);
			} else {
				cb(nil, nil);
			}
		});
		return;
	}
	if (orig_apc_data_comp != NULL) {
		orig_apc_data_comp(self, _cmd, completion);
	}
}

static id (*orig_apc_req_err)(id, SEL, id, NSError *__autoreleasing *);
static id
hook_apc_req_err(id self, SEL _cmd, id req, NSError *__autoreleasing *error)
{
	if (rw_anisette_configured_url() != nil) {
		id akd = rw_build_ak_anisette_data(rw_fetch_anisette_headers());
		if (akd != nil) {
			if (error != NULL) *error = nil;
			return akd;
		}
	}
	return orig_apc_req_err != NULL ? orig_apc_req_err(self, _cmd, req, error) : nil;
}

static void (*orig_apc_req_comp)(id, SEL, id, void (^)(id, NSError *));
static void
hook_apc_req_comp(id self, SEL _cmd, id req, void (^completion)(id, NSError *))
{
	if (completion != nil && rw_anisette_configured_url() != nil) {
		void (^cb)(id, NSError *) = [completion copy];
		dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
			id akd = rw_build_ak_anisette_data(rw_fetch_anisette_headers());
			if (akd != nil) {
				cb(akd, nil);
				return;
			}
			if (orig_apc_req_comp != NULL) {
				orig_apc_req_comp(self, _cmd, req, cb);
			} else {
				cb(nil, nil);
			}
		});
		return;
	}
	if (orig_apc_req_comp != NULL) {
		orig_apc_req_comp(self, _cmd, req, completion);
	}
}

static id (*orig_apc_fetch_err)(id, SEL, BOOL, NSError *__autoreleasing *);
static id
hook_apc_fetch_err(id self, SEL _cmd, BOOL prov, NSError *__autoreleasing *error)
{
	if (rw_anisette_configured_url() != nil) {
		id akd = rw_build_ak_anisette_data(rw_fetch_anisette_headers());
		if (akd != nil) {
			if (error != NULL) *error = nil;
			return akd;
		}
	}
	return orig_apc_fetch_err != NULL ? orig_apc_fetch_err(self, _cmd, prov, error) : nil;
}

static void (*orig_apc_fetch_comp)(id, SEL, BOOL, void (^)(id, NSError *));
static void
hook_apc_fetch_comp(id self, SEL _cmd, BOOL prov, void (^completion)(id, NSError *))
{
	if (completion != nil && rw_anisette_configured_url() != nil) {
		void (^cb)(id, NSError *) = [completion copy];
		dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
			id akd = rw_build_ak_anisette_data(rw_fetch_anisette_headers());
			if (akd != nil) {
				cb(akd, nil);
				return;
			}
			if (orig_apc_fetch_comp != NULL) {
				orig_apc_fetch_comp(self, _cmd, prov, cb);
			} else {
				cb(nil, nil);
			}
		});
		return;
	}
	if (orig_apc_fetch_comp != NULL) {
		orig_apc_fetch_comp(self, _cmd, prov, completion);
	}
}

static id (*orig_apc_ifetch_err)(id, SEL, BOOL, NSError *__autoreleasing *);
static id
hook_apc_ifetch_err(id self, SEL _cmd, BOOL prov, NSError *__autoreleasing *error)
{
	if (rw_anisette_configured_url() != nil) {
		id akd = rw_build_ak_anisette_data(rw_fetch_anisette_headers());
		if (akd != nil) {
			if (error != NULL) *error = nil;
			return akd;
		}
	}
	return orig_apc_ifetch_err != NULL ? orig_apc_ifetch_err(self, _cmd, prov, error) : nil;
}

static void (*orig_apc_ifetch_comp)(id, SEL, BOOL, void (^)(id, NSError *));
static void
hook_apc_ifetch_comp(id self, SEL _cmd, BOOL prov, void (^completion)(id, NSError *))
{
	if (completion != nil && rw_anisette_configured_url() != nil) {
		void (^cb)(id, NSError *) = [completion copy];
		dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
			id akd = rw_build_ak_anisette_data(rw_fetch_anisette_headers());
			if (akd != nil) {
				cb(akd, nil);
				return;
			}
			if (orig_apc_ifetch_comp != NULL) {
				orig_apc_ifetch_comp(self, _cmd, prov, cb);
			} else {
				cb(nil, nil);
			}
		});
		return;
	}
	if (orig_apc_ifetch_comp != NULL) {
		orig_apc_ifetch_comp(self, _cmd, prov, completion);
	}
}

static void (*orig_apc_legacy_comp)(id, SEL, id, void (^)(id, NSError *));
static void
hook_apc_legacy_comp(id self, SEL _cmd, id dsid, void (^completion)(id, NSError *))
{
	if (completion != nil && rw_anisette_configured_url() != nil) {
		void (^cb)(id, NSError *) = [completion copy];
		dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
			id akd = rw_build_ak_anisette_data(rw_fetch_anisette_headers());
			if (akd != nil) {
				cb(akd, nil);
				return;
			}
			if (orig_apc_legacy_comp != NULL) {
				orig_apc_legacy_comp(self, _cmd, dsid, cb);
			} else {
				cb(nil, nil);
			}
		});
		return;
	}
	if (orig_apc_legacy_comp != NULL) {
		orig_apc_legacy_comp(self, _cmd, dsid, completion);
	}
}

static void (*orig_apc_sync_comp)(id, SEL, id, void (^)(BOOL, NSError *));
static void
hook_apc_sync_comp(id self, SEL _cmd, id simData, void (^completion)(BOOL, NSError *))
{
	if (completion != nil && rw_anisette_configured_url() != nil) {
		void (^cb)(BOOL, NSError *) = [completion copy];
		dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
			if (rw_fetch_anisette_headers() != nil) {
				cb(YES, nil);
				return;
			}
			if (orig_apc_sync_comp != NULL) {
				orig_apc_sync_comp(self, _cmd, simData, cb);
			} else {
				cb(NO, nil);
			}
		});
		return;
	}
	if (orig_apc_sync_comp != NULL) {
		orig_apc_sync_comp(self, _cmd, simData, completion);
	}
}

static void (*orig_apc_erase_comp)(id, SEL, void (^)(BOOL, NSError *));
static void
hook_apc_erase_comp(id self, SEL _cmd, void (^completion)(BOOL, NSError *))
{
	if (completion != nil && rw_anisette_configured_url() != nil) {
		void (^cb)(BOOL, NSError *) = [completion copy];
		dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
			if (rw_trigger_anisette_reprovision("apc_erase")) {
				cb(YES, nil);
				return;
			}
			NSError *err = [NSError errorWithDomain:@"AKAnisetteError" code:-8004 userInfo:nil];
			cb(NO, err);
		});
		return;
	}
	if (orig_apc_erase_comp != NULL) {
		orig_apc_erase_comp(self, _cmd, completion);
	}
}

static void (*orig_apc_reset_id)(id, SEL, void (^)(NSError *));
static void
hook_apc_reset_id(id self, SEL _cmd, void (^completion)(NSError *))
{
	if (completion != nil && rw_anisette_configured_url() != nil) {
		void (^cb)(NSError *) = [completion copy];
		dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
			if (rw_trigger_anisette_reprovision("apc_reset_id")) {
				cb(nil);
				return;
			}
			if (orig_apc_reset_id != NULL) {
				orig_apc_reset_id(self, _cmd, cb);
			} else {
				cb(nil);
			}
		});
		return;
	}
	if (orig_apc_reset_id != NULL) {
		orig_apc_reset_id(self, _cmd, completion);
	}
}

/* 23G90 AKAnisetteProvisioningController client-side block signature is void (^)(NSError *) */
static void (*orig_apc_set_time_adj)(id, SEL, id, void (^)(NSError *));
static void
hook_apc_set_time_adj(id self, SEL _cmd, id serverTime, void (^completion)(NSError *))
{
	if (completion != nil && rw_anisette_configured_url() != nil) {
		void (^cb)(NSError *) = [completion copy];
		dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
			cb(nil);
		});
		return;
	}
	if (orig_apc_set_time_adj != NULL) {
		orig_apc_set_time_adj(self, _cmd, serverTime, completion);
	}
}

static void (*orig_apc_refresh_baa)(id, SEL, void (^)(NSError *));
static void
hook_apc_refresh_baa(id self, SEL _cmd, void (^completion)(NSError *))
{
	if (completion != nil && rw_anisette_configured_url() != nil) {
		void (^cb)(NSError *) = [completion copy];
		dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
			cb(nil);
		});
		return;
	}
	if (orig_apc_refresh_baa != NULL) {
		orig_apc_refresh_baa(self, _cmd, completion);
	}
}

static void (*orig_apc_prov_comp)(id, SEL, void (^)(BOOL, NSError *));
static void
hook_apc_prov_comp(id self, SEL _cmd, void (^completion)(BOOL, NSError *))
{
	if (completion != nil && rw_anisette_configured_url() != nil) {
		void (^cb)(BOOL, NSError *) = [completion copy];
		dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
			if (rw_fetch_anisette_headers() != nil) {
				cb(YES, nil);
				return;
			}
			if (orig_apc_prov_comp != NULL) {
				orig_apc_prov_comp(self, _cmd, cb);
			} else {
				cb(NO, nil);
			}
		});
		return;
	}
	if (orig_apc_prov_comp != NULL) {
		orig_apc_prov_comp(self, _cmd, completion);
	}
}

static NSDictionary *
rw_fetch_store_amd_headers(void)
{
	if (t_in_anisette_fetch > 0 || rw_cb_is_open(&g_ani_cb_mu, &g_ani_cb)) {
		return nil;
	}
	NSString *baseStr = rw_anisette_configured_url();
	if (baseStr == nil) {
		return nil;
	}
	/* Only hit /store on local redwood_anisetted loopback; fallback cleanly for remote servers */
	if (![baseStr hasPrefix:@"http://127.0.0.1:"] && ![baseStr hasPrefix:@"http://localhost:"]) {
		return rw_fetch_anisette_headers();
	}
	NSString *trimmed = [baseStr hasSuffix:@"/"] ? [baseStr substringToIndex:baseStr.length - 1] : baseStr;
	NSURL *url = [NSURL URLWithString:[trimmed stringByAppendingString:@"/store"]];
	if (url == nil) {
		return nil;
	}

	t_in_anisette_fetch++;
	NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:url];
	req.HTTPMethod = @"GET";
	[req setValue:@"UnixnuAnisette/1.0" forHTTPHeaderField:@"User-Agent"];
	[req setValue:@"application/json" forHTTPHeaderField:@"Accept"];

	bool is_main = rw_is_main_thread();
	bool is_loopback = rw_anisette_is_loopback_url(baseStr.UTF8String);
	long status = 0;
	NSData *respData = nil;
	for (int attempt = 0; ; attempt++) {
		status = 0;
		respData = rw_sync_http_request(rw_sapd_session(), req, 12, 65536u, &status, NULL);
		if (is_main || !rw_anisette_should_retry_connect(is_loopback, status, attempt)) {
			break;
		}
		usleep(100000);
	}
	t_in_anisette_fetch--;

	if (status == 0 || status == 503) {
		if (is_main && status == 0 && is_loopback) {
			if (__atomic_exchange_n(&g_store_amd_warmup_inflight, 1, __ATOMIC_ACQ_REL) == 0) {
				dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
					@autoreleasepool {
						(void)rw_fetch_store_amd_headers();
					}
					__atomic_store_n(&g_store_amd_warmup_inflight, 0, __ATOMIC_RELEASE);
				});
			}
			return nil;
		}
		rw_cb_fail(&g_ani_cb_mu, &g_ani_cb, 2000LL, 16000LL);
		return nil;
	}
	rw_cb_ok(&g_ani_cb_mu, &g_ani_cb);
	if (status != 200 || respData == nil) {
		return nil;
	}
	id parsed = [NSJSONSerialization JSONObjectWithData:respData options:0 error:nil];
	if (![parsed isKindOfClass:[NSDictionary class]]) {
		return nil;
	}
	NSDictionary *dict = (NSDictionary *)parsed;
	id otp = dict[@"X-Apple-AMD"];
	id mid = dict[@"X-Apple-AMD-M"];
	if (![otp isKindOfClass:[NSString class]] || [(NSString *)otp length] == 0 ||
	    ![mid isKindOfClass:[NSString class]] || [(NSString *)mid length] == 0) {
		return nil;
	}
	/* Stock 23G90 AMSAnisette +_headersForRequest:account:type: (type == 2) emits ONLY X-Apple-AMD and X-Apple-AMD-M. */
	return @{
		@"X-Apple-AMD": otp,
		@"X-Apple-AMD-M": mid,
	};
}

/* AMSAnisette + AMSAnisetteProvisionTask hooks:
 * - Stock 23G90 +[AMSAnisette headersForRequest:account:type:bag:] (0x193402844) checks BOTH
 *   md-domains (type=1) and amd-domains (type=2), calls +_headersForRequest:account:type:, and merges both.
 *   Do NOT short-circuit headersForRequest:account:type:bag:; hook ONLY +_headersForRequest:account:type:
 *   so buyProduct receives both X-Apple-AMD* (type=2, dsid=-1) and per-DSID Store V1 X-Apple-MD* (type=1).
 * - Hook AMSAnisetteProvisionTask's two CoreADI leaves (_startProvisioningWithOutputSessionID:error: and
 *   _processFinishProvisioningResult:sessionID:error:) so stock AMS executes md-finish-provisioning /
 *   amd-finish-provisioning with genuine account tokens, cookies, guid, kbsync, and keybag import. */

static uint64_t
rw_account_extract_dsid(id account)
{
	if (account == nil) {
		return 0ULL;
	}
	SEL dsidSel = sel_registerName("ams_DSID");
	if (![account respondsToSelector:dsidSel]) {
		return 0ULL;
	}
	id d = ((id (*)(id, SEL))objc_msgSend)(account, dsidSel);
	if ([d isKindOfClass:[NSNumber class]]) {
		return [(NSNumber *)d unsignedLongLongValue];
	}
	if ([d isKindOfClass:[NSString class]]) {
		uint64_t v = 0ULL;
		if (rw_anisette_parse_u64_strict([(NSString *)d UTF8String], &v)) {
			return v;
		}
	}
	return 0ULL;
}

static NSData *
rw_anisette_loopback_req(NSString *method, NSString *pathSuffix, NSString *contentType,
    NSData *reqBody, long *statusOut)
{
	if (statusOut != NULL) {
		*statusOut = 0;
	}
	if (t_in_anisette_fetch > 0 || method == nil || pathSuffix == nil) {
		return nil;
	}
	if (rw_cb_is_open(&g_ani_cb_mu, &g_ani_cb) && [method isEqualToString:@"GET"]) {
		return nil;
	}
	NSString *baseStr = rw_anisette_configured_url();
	if (baseStr == nil || !rw_anisette_is_loopback_url(baseStr.UTF8String)) {
		return nil;
	}
	NSString *trimmed = [baseStr hasSuffix:@"/"] ? [baseStr substringToIndex:baseStr.length - 1] : baseStr;
	NSURL *url = [NSURL URLWithString:[trimmed stringByAppendingString:pathSuffix]];
	if (url == nil) {
		return nil;
	}

	t_in_anisette_fetch++;
	NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:url];
	req.HTTPMethod = method;
	[req setValue:@"UnixnuAnisette/1.0" forHTTPHeaderField:@"User-Agent"];
	[req setValue:@"application/json" forHTTPHeaderField:@"Accept"];
	if (contentType != nil) {
		[req setValue:contentType forHTTPHeaderField:@"Content-Type"];
	}
	if (reqBody != nil) {
		req.HTTPBody = reqBody;
	}

	long respStatus = 0;
	NSData *respData = rw_sync_http_request(rw_sapd_session(), req, 18, 65536u, &respStatus, NULL);
	t_in_anisette_fetch--;

	if (respStatus == 0 || respStatus == 503) {
		rw_cb_fail(&g_ani_cb_mu, &g_ani_cb, 2000LL, 16000LL);
	} else {
		rw_cb_ok(&g_ani_cb_mu, &g_ani_cb);
	}
	if (statusOut != NULL) {
		*statusOut = respStatus;
	}
	return respData;
}

static uint32_t g_md_unprov_log_cnt = 0;

static NSDictionary *
rw_ams_anisette_headers_for_type(long type, id account)
{
	NSString *baseStr = rw_anisette_configured_url();
	rw_ams_ani_mode_t mode = rw_ams_anisette_decide(baseStr != nil, type);
	if (mode == RW_AMS_ANI_TYPE2_AMD) {
		return rw_fetch_store_amd_headers();
	}
	if (mode == RW_AMS_ANI_TYPE1_MD && baseStr != nil && rw_anisette_is_loopback_url(baseStr.UTF8String)) {
		uint64_t dsid = rw_account_extract_dsid(account);
		if (dsid == 0ULL || dsid == UINT64_MAX || dsid == (UINT64_MAX - 1ULL)) {
			return @{};
		}
		long st = 0;
		NSString *suffix = [NSString stringWithFormat:@"/md?dsid=%llu", (unsigned long long)dsid];
		NSData *resp = rw_anisette_loopback_req(@"GET", suffix, nil, nil, &st);
		id otp = nil, mid = nil;
		if (st == 200 && resp.length > 0) {
			id parsed = [NSJSONSerialization JSONObjectWithData:resp options:0 error:nil];
			if ([parsed isKindOfClass:[NSDictionary class]]) {
				otp = ((NSDictionary *)parsed)[@"X-Apple-MD"];
				mid = ((NSDictionary *)parsed)[@"X-Apple-MD-M"];
			}
		}
		bool hasOtp = [otp isKindOfClass:[NSString class]] && [(NSString *)otp length] > 0;
		bool hasMid = [mid isKindOfClass:[NSString class]] && [(NSString *)mid length] > 0;
		rw_ams_md_http_action_t act = rw_ams_md_http_decide(st, hasMid, hasOtp);
		if (act == RW_AMS_MD_RETURN_HEADERS) {
			/* Stock 23G90 +[AMSAnisette _headersForRequest:account:type:] (0x1938bb24c..0x1938bb2e0, type == 1)
			 * emits ONLY X-Apple-MD and X-Apple-MD-M (24B Store V4 OTP envelope for account.ams_DSID). */
			return @{
				@"X-Apple-MD": otp,
				@"X-Apple-MD-M": mid,
			};
		}
		if (act == RW_AMS_MD_RETURN_EMPTY) {
			if (__atomic_fetch_add(&g_md_unprov_log_cnt, 1, __ATOMIC_RELAXED) < 6) {
				rw_log("unixnu_auth[%s]: AMSAnisette type=1 dsid=%llu unprovisioned (404) -> empty dict (await SP)\n",
				    g_proc, (unsigned long long)dsid);
			}
			return @{};
		}
	}
	return nil;
}

static id (*orig_ams_anisette_ihdrs)(id, SEL, id, id, long);
static id
hook_ams_anisette_ihdrs(id self, SEL _cmd, id req, id account, long type)
{
	NSDictionary *hdrs = rw_ams_anisette_headers_for_type(type, account);
	if (hdrs != nil) {
		return hdrs;
	}
	return orig_ams_anisette_ihdrs != NULL ? orig_ams_anisette_ihdrs(self, _cmd, req, account, type) : nil;
}

static id (*orig_ams_ani_handle_action)(id, SEL, id, id, id, long, id);
static uint32_t g_ams_act_log_cnt = 0;
static id
hook_ams_ani_handle_action(id self, SEL _cmd, id actionName, id actionData, id account, long type, id bag)
{
	if (__atomic_fetch_add(&g_ams_act_log_cnt, 1, __ATOMIC_RELAXED) < 12) {
		const char *an = [actionName isKindOfClass:[NSString class]] ? [(NSString *)actionName UTF8String] : "(nil)";
		unsigned long dlen = [actionData isKindOfClass:[NSData class]] ? (unsigned long)[(NSData *)actionData length] : 0UL;
		uint64_t dsid = rw_account_extract_dsid(account);
		rw_log("unixnu_auth[%s]: AMSAnisette _handleActionName=%s type=%ld data=%lu B dsid=%llu\n",
		    g_proc, an ? an : "(nil)", type, dlen, (unsigned long long)dsid);
	}
	return orig_ams_ani_handle_action != NULL
	    ? orig_ams_ani_handle_action(self, _cmd, actionName, actionData, account, type, bag) : nil;
}

static pthread_mutex_t g_reprov_mu = PTHREAD_MUTEX_INITIALIZER;
static int64_t g_last_reprov[4] = { 0, 0, 0, 0 };

static bool
rw_trigger_local_erase(long type, id account, bool *rate_limited_out)
{
	if (rate_limited_out != NULL) {
		*rate_limited_out = false;
	}
	if (t_in_anisette_fetch > 0 || (type != 1 && type != 2)) {
		return false;
	}
	NSString *baseStr = rw_anisette_configured_url();
	if (baseStr == nil || !rw_anisette_is_loopback_url(baseStr.UTF8String)) {
		return false;
	}
	uint64_t dsid = (type == 1) ? rw_account_extract_dsid(account) : 0ULL;
	if (type == 1 && (dsid == 0ULL || dsid == UINT64_MAX || dsid == (UINT64_MAX - 1ULL))) {
		return false;
	}
	int64_t now = (int64_t)time(NULL);
	pthread_mutex_lock(&g_reprov_mu);
	if (!rw_ams_rp_rate_allow(g_last_reprov[type], now, 15LL)) {
		pthread_mutex_unlock(&g_reprov_mu);
		if (rate_limited_out != NULL) {
			*rate_limited_out = true;
		}
		return false;
	}
	g_last_reprov[type] = now;
	pthread_mutex_unlock(&g_reprov_mu);

	NSString *suffix = (type == 2)
	    ? @"/store/erase"
	    : [NSString stringWithFormat:@"/md/erase?dsid=%llu", (unsigned long long)dsid];
	long st = 0;
	(void)rw_anisette_loopback_req(@"POST", suffix, nil, nil, &st);
	if (st == 200) {
		rw_log("unixnu_auth[%s]: AMSAnisette local erase OK (type=%ld dsid=%llu)\n",
		    g_proc, type, (unsigned long long)dsid);
		return true;
	}
	return false;
}

static id (*orig_ams_ani_erase)(id, SEL, long, id);
static id
hook_ams_ani_erase(id self, SEL _cmd, long type, id account)
{
	NSString *baseStr = rw_anisette_configured_url();
	if (baseStr != nil && rw_anisette_is_loopback_url(baseStr.UTF8String) && (type == 1 || type == 2)) {
		bool limited = false;
		if (rw_trigger_local_erase(type, account, &limited)) {
			Class actCls = objc_getClass("AMSURLAction");
			if (actCls != Nil) {
				id retry = ((id (*)(id, SEL))objc_msgSend)((id)actCls, sel_registerName("retryAction"));
				if (retry != nil) {
					return retry;
				}
			}
		}
		if (limited) {
			rw_log("unixnu_auth[%s]: AMSAnisette RP rate-limited (type=%ld) -> stop retry loop\n", g_proc, type);
			return nil;
		}
	}
	return orig_ams_ani_erase != NULL ? orig_ams_ani_erase(self, _cmd, type, account) : nil;
}

static id (*orig_ams_ani_sync)(id, SEL, id, long, id, id);
static id
hook_ams_ani_sync(id self, SEL _cmd, id actionData, long type, id account, id bag)
{
	NSString *baseStr = rw_anisette_configured_url();
	if (baseStr != nil && rw_anisette_is_loopback_url(baseStr.UTF8String) && (type == 1 || type == 2)) {
		bool limited = false;
		if (rw_trigger_local_erase(type, account, &limited)) {
			Class actCls = objc_getClass("AMSURLAction");
			if (actCls != Nil) {
				id retry = ((id (*)(id, SEL))objc_msgSend)((id)actCls, sel_registerName("retryAction"));
				if (retry != nil) {
					return retry;
				}
			}
		}
		if (limited) {
			rw_log("unixnu_auth[%s]: AMSAnisette SM rate-limited (type=%ld) -> stop retry loop\n", g_proc, type);
			return nil;
		}
	}
	return orig_ams_ani_sync != NULL ? orig_ams_ani_sync(self, _cmd, actionData, type, account, bag) : nil;
}

/*
 * AMSAnisetteProvisionTask CoreADI leaves (23G90 0x1938bc920 & 0x1938bc484):
 * Stock AMSAnisetteProvisionTask performs POST md-finish-provisioning / amd-finish-provisioning
 * with real account tokens, cookies, guid, kbsync and dsId; we bridge ONLY the two CoreADI leaves
 * to redwood_anisetted (/md/start + /md/finish for type=1, /store/start + /store/finish for type=2).
 */
static NSData *(*orig_ams_prov_start)(id, SEL, uint32_t *, NSError *__autoreleasing *);
static NSData *
hook_ams_prov_start(id self, SEL _cmd, uint32_t *outSessionID, NSError *__autoreleasing *error)
{
	NSString *baseStr = rw_anisette_configured_url();
	bool loopback = (baseStr != nil && rw_anisette_is_loopback_url(baseStr.UTF8String));
	long type = [self respondsToSelector:sel_registerName("type")]
	    ? ((long (*)(id, SEL))objc_msgSend)(self, sel_registerName("type")) : 0L;
	id account = [self respondsToSelector:sel_registerName("account")]
	    ? ((id (*)(id, SEL))objc_msgSend)(self, sel_registerName("account")) : nil;
	id dataObj = [self respondsToSelector:sel_registerName("data")]
	    ? ((id (*)(id, SEL))objc_msgSend)(self, sel_registerName("data")) : nil;
	NSData *spim = [dataObj isKindOfClass:[NSData class]] ? (NSData *)dataObj : nil;
	uint64_t dsid = (type == 1L) ? rw_account_extract_dsid(account) : 0ULL;

	if (!rw_ams_prov_task_should_relay(loopback, type, dsid, spim != nil ? (size_t)spim.length : 0u)) {
		return orig_ams_prov_start != NULL ? orig_ams_prov_start(self, _cmd, outSessionID, error) : nil;
	}

	NSString *suffix = (type == 2L)
	    ? @"/store/start"
	    : [NSString stringWithFormat:@"/md/start?dsid=%llu", (unsigned long long)dsid];
	long st = 0;
	NSData *resp = rw_anisette_loopback_req(@"POST", suffix, @"application/octet-stream", spim, &st);
	if (st == 200 && resp.length > 0) {
		id parsed = [NSJSONSerialization JSONObjectWithData:resp options:0 error:nil];
		if ([parsed isKindOfClass:[NSDictionary class]]) {
			id sidObj = ((NSDictionary *)parsed)[@"session_id"];
			id cpimB64 = ((NSDictionary *)parsed)[@"cpim"];
			uint32_t sid = [sidObj isKindOfClass:[NSNumber class]] ? [(NSNumber *)sidObj unsignedIntValue] : 0u;
			NSData *cpim = [cpimB64 isKindOfClass:[NSString class]]
			    ? [[NSData alloc] initWithBase64EncodedString:(NSString *)cpimB64 options:NSDataBase64DecodingIgnoreUnknownCharacters] : nil;
			if (sid > 0u && cpim.length > 0) {
				if (outSessionID != NULL) *outSessionID = sid;
				if (error != NULL) *error = nil;
				rw_log("unixnu_auth[%s]: AMSAnisetteProvisionTask start OK (type=%ld dsid=%llu sid=%u spim=%lu -> cpim=%lu B)\n",
				    g_proc, type, (unsigned long long)dsid, sid, (unsigned long)spim.length, (unsigned long)cpim.length);
				return cpim;
			}
		}
	}
	NSString *detail = resp.length > 0 ? [[NSString alloc] initWithData:resp encoding:NSUTF8StringEncoding] : @"";
	rw_log("unixnu_auth[%s]: AMSAnisetteProvisionTask start FAIL (type=%ld dsid=%llu http=%ld %.120s)\n",
	    g_proc, type, (unsigned long long)dsid, st, detail.UTF8String ? detail.UTF8String : "");
	if (error != NULL) {
		*error = [NSError errorWithDomain:@"AMSErrorDomain"
		                             code:307
		                         userInfo:@{ NSLocalizedDescriptionKey: @"redwood_anisetted start provisioning failed" }];
	}
	return nil;
}

static BOOL (*orig_ams_prov_finish)(id, SEL, id, uint32_t, NSError *__autoreleasing *);
static BOOL
hook_ams_prov_finish(id self, SEL _cmd, id result, uint32_t sessionID, NSError *__autoreleasing *error)
{
	NSString *baseStr = rw_anisette_configured_url();
	bool loopback = (baseStr != nil && rw_anisette_is_loopback_url(baseStr.UTF8String));
	long type = [self respondsToSelector:sel_registerName("type")]
	    ? ((long (*)(id, SEL))objc_msgSend)(self, sel_registerName("type")) : 0L;
	id account = [self respondsToSelector:sel_registerName("account")]
	    ? ((id (*)(id, SEL))objc_msgSend)(self, sel_registerName("account")) : nil;
	uint64_t dsid = (type == 1L) ? rw_account_extract_dsid(account) : 0ULL;

	if (!rw_ams_prov_task_should_relay(loopback, type, dsid, sessionID > 0u ? 1u : 0u)) {
		return orig_ams_prov_finish != NULL ? orig_ams_prov_finish(self, _cmd, result, sessionID, error) : NO;
	}

	id obj = (result != nil && [result respondsToSelector:sel_registerName("object")])
	    ? ((id (*)(id, SEL))objc_msgSend)(result, sel_registerName("object")) : nil;
	NSDictionary *dict = [obj isKindOfClass:[NSDictionary class]] ? (NSDictionary *)obj : nil;
	id si = dict[@"settingInfo"];
	id tk = dict[@"transportKey"];
	id kb = dict[@"keybag"];

	/* Exact match to 23G90 0x1938bc5f8..0x1938bc638: import optional keybag into AMSKeybag */
	NSData *kbData = nil;
	if ([kb isKindOfClass:[NSData class]] && [(NSData *)kb length] > 0) {
		kbData = (NSData *)kb;
	} else if ([kb isKindOfClass:[NSString class]] && [(NSString *)kb length] > 0) {
		kbData = [[NSData alloc] initWithBase64EncodedString:(NSString *)kb options:NSDataBase64DecodingIgnoreUnknownCharacters];
	}
	if (kbData.length > 0) {
		Class kbCls = objc_getClass("AMSKeybag");
		if (kbCls != Nil) {
			id kbInst = ((id (*)(id, SEL))objc_msgSend)((id)kbCls, sel_registerName("sharedInstance"));
			if (kbInst != nil && [kbInst respondsToSelector:sel_registerName("importKeybagWithData:error:")]) {
				NSError *kbErr = nil;
				BOOL kbOk = ((BOOL (*)(id, SEL, id, NSError *__autoreleasing *))objc_msgSend)(
				    kbInst, sel_registerName("importKeybagWithData:error:"), kbData, &kbErr);
				if (!kbOk) {
					rw_log("unixnu_auth[%s]: AMSAnisetteProvisionTask importKeybag failed\n", g_proc);
					if (error != NULL) *error = kbErr;
					return NO;
				}
			}
		}
	}

	NSString *siStr = [si isKindOfClass:[NSString class]] ? (NSString *)si
	    : ([si isKindOfClass:[NSData class]] ? [(NSData *)si base64EncodedStringWithOptions:0] : nil);
	NSString *tkStr = [tk isKindOfClass:[NSString class]] ? (NSString *)tk
	    : ([tk isKindOfClass:[NSData class]] ? [(NSData *)tk base64EncodedStringWithOptions:0] : nil);
	if (siStr.length == 0 || tkStr.length == 0) {
		rw_log("unixnu_auth[%s]: AMSAnisetteProvisionTask finish missing settingInfo/transportKey (type=%ld dsid=%llu)\n",
		    g_proc, type, (unsigned long long)dsid);
		if (error != NULL) {
			*error = [NSError errorWithDomain:@"AMSErrorDomain"
			                             code:307
			                         userInfo:@{ NSLocalizedDescriptionKey: @"finish provisioning response missing settingInfo/transportKey" }];
		}
		return NO;
	}

	NSDictionary *payload = @{ @"settingInfo": siStr, @"transportKey": tkStr };
	NSData *jsonBody = [NSJSONSerialization dataWithJSONObject:payload options:0 error:nil];
	NSString *suffix = (type == 2L)
	    ? [NSString stringWithFormat:@"/store/finish?session_id=%u", sessionID]
	    : [NSString stringWithFormat:@"/md/finish?dsid=%llu&session_id=%u", (unsigned long long)dsid, sessionID];
	long st = 0;
	NSData *resp = rw_anisette_loopback_req(@"POST", suffix, @"application/json", jsonBody, &st);
	if (st == 200) {
		if (error != NULL) *error = nil;
		rw_log("unixnu_auth[%s]: AMSAnisetteProvisionTask finish OK (type=%ld dsid=%llu sid=%u)\n",
		    g_proc, type, (unsigned long long)dsid, sessionID);
		return YES;
	}
	NSString *detail = resp.length > 0 ? [[NSString alloc] initWithData:resp encoding:NSUTF8StringEncoding] : @"";
	rw_log("unixnu_auth[%s]: AMSAnisetteProvisionTask finish FAIL (type=%ld dsid=%llu sid=%u http=%ld %.140s)\n",
	    g_proc, type, (unsigned long long)dsid, sessionID, st, detail.UTF8String ? detail.UTF8String : "");
	if (error != NULL) {
		*error = [NSError errorWithDomain:@"AMSErrorDomain"
		                             code:307
		                         userInfo:@{ NSLocalizedDescriptionKey: @"redwood_anisetted finish provisioning failed" }];
	}
	return NO;
}

/* ============================================================================
 * PART 4B: Opt-in AMSKeybag (kbsync / importKeybag) loopback fallback
 * Only activates when local loopback redwood_anisetted is enabled AND native
 * FairPlay keybag fails (AMSErrorDomain/505 on non-FairPlay silicon).
 * ============================================================================ */

static __thread int t_in_kb_sync = 0;
static __thread int t_in_kb_import = 0;

static NSData *
rw_fetch_local_kbsync_for_hw(uint64_t dsid, NSString *explicitHw, bool force_store_guid,
    char *guid_out, size_t guid_cap)
{
	if (guid_out != NULL && guid_cap > 0u) {
		guid_out[0] = '\0';
	}
	if (dsid == 0ULL || t_in_anisette_fetch > 0 || rw_cb_is_open(&g_ani_cb_mu, &g_ani_cb)) {
		return nil;
	}
	NSString *baseStr = rw_anisette_configured_url();
	if (baseStr == nil || !rw_anisette_is_loopback_url(baseStr.UTF8String)) {
		return nil;
	}
	NSString *trimmed = [baseStr hasSuffix:@"/"] ? [baseStr substringToIndex:baseStr.length - 1] : baseStr;
	char hw_buf[41] = "";
	if (!force_store_guid && [explicitHw isKindOfClass:[NSString class]] && explicitHw.length > 0) {
		(void)rw_kbsync_select_hw_mode(explicitHw.UTF8String, false, hw_buf, sizeof(hw_buf));
	}
	if (!force_store_guid && hw_buf[0] == '\0') {
		Class devCls = objc_getClass("AMSDevice");
		SEL guidSel = sel_registerName("deviceGUID");
		if (devCls != Nil && [(id)devCls respondsToSelector:guidSel]) {
			id guidObj = ((id (*)(id, SEL))objc_msgSend)((id)devCls, guidSel);
			if ([guidObj isKindOfClass:[NSString class]]) {
				(void)rw_kbsync_select_hw_mode([(NSString *)guidObj UTF8String],
				    false, hw_buf, sizeof(hw_buf));
			}
		}
	}
	NSString *full = (hw_buf[0] != '\0')
	    ? [NSString stringWithFormat:@"%@/kbsync?dsid=%llu&hw=%s", trimmed, (unsigned long long)dsid, hw_buf]
	    : [NSString stringWithFormat:@"%@/kbsync?dsid=%llu", trimmed, (unsigned long long)dsid];
	NSURL *url = [NSURL URLWithString:full];
	if (url == nil) {
		return nil;
	}

	t_in_anisette_fetch++;
	NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:url];
	req.HTTPMethod = @"GET";
	[req setValue:@"UnixnuAnisette/1.0" forHTTPHeaderField:@"User-Agent"];
	[req setValue:@"application/json" forHTTPHeaderField:@"Accept"];

	long status = 0;
	NSData *respData = rw_sync_http_request(rw_sapd_session(), req, 4, 16384u, &status, NULL);
	t_in_anisette_fetch--;

	if (status == 0 || status == 503) {
		rw_cb_fail(&g_ani_cb_mu, &g_ani_cb, 2000LL, 16000LL);
		return nil;
	}
	rw_cb_ok(&g_ani_cb_mu, &g_ani_cb);
	if (status != 200 || respData == nil) {
		return nil;
	}
	id parsed = [NSJSONSerialization JSONObjectWithData:respData options:0 error:nil];
	if (![parsed isKindOfClass:[NSDictionary class]]) {
		return nil;
	}
	NSDictionary *dict = (NSDictionary *)parsed;
	id b64 = dict[@"kbsync"];
	if (![b64 isKindOfClass:[NSString class]] || [(NSString *)b64 length] < 64) {
		return nil;
	}
	NSData *pkt = [[NSData alloc] initWithBase64EncodedString:(NSString *)b64 options:0];
	if (pkt.length < 64) {
		return nil;
	}
	if (guid_out != NULL && guid_cap > 0u) {
		id g = dict[@"guid"];
		if ([g isKindOfClass:[NSString class]] && [(NSString *)g UTF8String] != NULL) {
			strlcpy(guid_out, [(NSString *)g UTF8String], guid_cap);
		}
	}
	return pkt;
}

static NSData *
rw_fetch_local_kbsync_ex(uint64_t dsid, bool force_store_guid, char *guid_out, size_t guid_cap)
{
	return rw_fetch_local_kbsync_for_hw(dsid, nil, force_store_guid, guid_out, guid_cap);
}

static NSData *
rw_fetch_local_kbsync(uint64_t dsid)
{
	return rw_fetch_local_kbsync_ex(dsid, false, NULL, 0u);
}

static uint64_t
rw_extract_dsid(id accountID)
{
	if ([accountID isKindOfClass:[NSNumber class]]) {
		return [(NSNumber *)accountID unsignedLongLongValue];
	}
	if ([accountID isKindOfClass:[NSString class]]) {
		uint64_t v = 0ULL;
		if (rw_anisette_parse_u64_strict([(NSString *)accountID UTF8String], &v)) {
			return v;
		}
	}
	return 0ULL;
}

typedef id (*rw_kb_sync_fn_t)(id, SEL, id, unsigned int, NSError *__autoreleasing *);
static rw_kb_sync_fn_t orig_kb_sync_acct = NULL;
static rw_kb_sync_fn_t orig_kb_sync_legacy = NULL;
static rw_kb_sync_fn_t orig_kb_sync_swift = NULL;

static id
rw_kb_sync_common(rw_kb_sync_fn_t orig_fn, id self, SEL _cmd, id accountID,
    unsigned int txType, NSError *__autoreleasing *error)
{
	if (orig_fn == NULL) {
		return nil;
	}
	if (t_in_kb_sync > 0) {
		return orig_fn(self, _cmd, accountID, txType, error);
	}
	NSError *origErr = nil;
	uint64_t dsid = rw_extract_dsid(accountID);
	NSString *baseStr = rw_anisette_configured_url();
	bool loopback = (baseStr != nil && rw_anisette_is_loopback_url(baseStr.UTF8String));
	bool can_probe = rw_fp_can_probe_native();
	if (!rw_store_kb_should_call_orig(can_probe)) {
		if (loopback && dsid != 0ULL) {
			NSData *pkt = rw_fetch_local_kbsync(dsid);
			if (pkt.length > 0) {
				rw_log("unixnu_auth[%s]: AMSKeybag kbsync fallback OK (dsid=%llu tx=%u -> %lu B)\n",
				    g_proc, (unsigned long long)dsid, txType, (unsigned long)pkt.length);
				if (error != NULL) *error = nil;
				return pkt;
			}
		}
		if (error != NULL) {
			*error = [NSError errorWithDomain:@"AMSErrorDomain"
			                             code:505
			                         userInfo:@{ NSLocalizedDescriptionKey: @"FairPlay keybag unavailable" }];
		}
		return nil;
	}
	t_in_kb_sync++;
	id res = orig_fn(self, _cmd, accountID, txType, &origErr);
	t_in_kb_sync--;
	if (res != nil && [res isKindOfClass:[NSData class]] && [(NSData *)res length] > 0) {
		rw_cb_ok(&g_fp_cb_mu, &g_fp_native_cb);
		if (error != NULL) *error = origErr;
		return res;
	}
	rw_fp_cb_record_fail();
	if (dsid != 0ULL) {
		NSData *pkt = rw_fetch_local_kbsync(dsid);
		if (pkt.length > 0) {
			rw_log("unixnu_auth[%s]: AMSKeybag kbsync fallback OK (dsid=%llu tx=%u -> %lu B)\n",
			    g_proc, (unsigned long long)dsid, txType, (unsigned long)pkt.length);
			if (error != NULL) *error = nil;
			return pkt;
		}
	}
	if (error != NULL) *error = origErr;
	return res;
}

static id hook_kb_sync_acct(id self, SEL _cmd, id accountID, unsigned int txType, NSError *__autoreleasing *error) {
	return rw_kb_sync_common(orig_kb_sync_acct, self, _cmd, accountID, txType, error);
}
static id hook_kb_sync_legacy(id self, SEL _cmd, id accountID, unsigned int txType, NSError *__autoreleasing *error) {
	return rw_kb_sync_common(orig_kb_sync_legacy, self, _cmd, accountID, txType, error);
}
static id hook_kb_sync_swift(id self, SEL _cmd, id accountID, unsigned int txType, NSError *__autoreleasing *error) {
	return rw_kb_sync_common(orig_kb_sync_swift, self, _cmd, accountID, txType, error);
}

typedef BOOL (*rw_kb_import_fn_t)(id, SEL, id, NSError *__autoreleasing *);
static rw_kb_import_fn_t orig_kb_import = NULL;
static rw_kb_import_fn_t orig_kb_import_legacy = NULL;

static BOOL
rw_kb_import_common(rw_kb_import_fn_t orig_fn, id self, SEL _cmd, id data, NSError *__autoreleasing *error)
{
	if (orig_fn == NULL) {
		return NO;
	}
	if (t_in_kb_import > 0) {
		return orig_fn(self, _cmd, data, error);
	}
	NSString *baseStr = rw_anisette_configured_url();
	bool loopback = (baseStr != nil && rw_anisette_is_loopback_url(baseStr.UTF8String));
	bool can_probe = rw_fp_can_probe_native();
	if (!rw_store_kb_should_call_orig(can_probe)) {
		if (loopback &&
		    [data isKindOfClass:[NSData class]] && [(NSData *)data length] > 0) {
			if (error != NULL) *error = nil;
			return YES;
		}
		if (error != NULL) {
			*error = [NSError errorWithDomain:@"AMSErrorDomain"
			                             code:505
			                         userInfo:@{ NSLocalizedDescriptionKey: @"FairPlay keybag unavailable" }];
		}
		return NO;
	}
	NSError *origErr = nil;
	t_in_kb_import++;
	BOOL ok = orig_fn(self, _cmd, data, &origErr);
	t_in_kb_import--;
	if (ok) {
		rw_cb_ok(&g_fp_cb_mu, &g_fp_native_cb);
		if (error != NULL) *error = origErr;
		return YES;
	}
	rw_fp_cb_record_fail();
	if (loopback &&
	    [data isKindOfClass:[NSData class]] && [(NSData *)data length] > 0) {
		static int logged = 0;
		if (__atomic_fetch_add(&logged, 1, __ATOMIC_RELAXED) < 4) {
			rw_log("unixnu_auth[%s]: AMSKeybag importKeybag accepted (%lu B)\n",
			    g_proc, (unsigned long)[(NSData *)data length]);
		}
		if (error != NULL) *error = nil;
		return YES;
	}
	if (error != NULL) *error = origErr;
	return NO;
}

static BOOL hook_kb_import(id self, SEL _cmd, id data, NSError *__autoreleasing *error) {
	return rw_kb_import_common(orig_kb_import, self, _cmd, data, error);
}
static BOOL hook_kb_import_legacy(id self, SEL _cmd, id data, NSError *__autoreleasing *error) {
	return rw_kb_import_common(orig_kb_import_legacy, self, _cmd, data, error);
}

#define RW_AKD_GSA_DIAG_LOG_PATH "/private/var/tmp/akd_gsa_diag.log"
#define RW_AKD_GSA_DIAG_MAX_BYTES 131072LL
#define RW_AKD_GSA_DIAG_MAX_LINES 1024u

static pthread_mutex_t g_gsa_id_mu = PTHREAD_MUTEX_INITIALIZER;
static NSString *g_gsa_cached_ci = nil;
static NSString *g_gsa_cached_did = nil;
static NSString *g_gsa_cached_lu = nil;
static NSString *g_gsa_cached_srl = nil;

static void
rw_note_aligned_serial_number(NSString *srl)
{
	if (![srl isKindOfClass:[NSString class]] || srl.length < 8u || srl.length > 32u ||
	    [srl isEqualToString:@"0"]) {
		return;
	}
	NSString *cp = [srl copy];
	pthread_mutex_lock(&g_gsa_id_mu);
	g_gsa_cached_srl = cp;
	pthread_mutex_unlock(&g_gsa_id_mu);
}

static NSString *
rw_get_aligned_serial_number(void)
{
	pthread_mutex_lock(&g_gsa_id_mu);
	NSString *cur = g_gsa_cached_srl;
	pthread_mutex_unlock(&g_gsa_id_mu);
	if (cur != nil && cur.length >= 8u) {
		return cur;
	}
	char buf[48] = "";
	int fd = open(RW_NAC_SERIAL_PERSIST_PATH, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
	if (fd >= 0) {
		ssize_t n = read(fd, buf, sizeof(buf) - 1u);
		close(fd);
		if (n > 0) {
			buf[n] = '\0';
			buf[strcspn(buf, "\r\n \t")] = '\0';
		}
	}
	if (strlen(buf) >= 8u && strlen(buf) <= 32u) {
		NSString *parsed = [NSString stringWithUTF8String:buf];
		if (parsed.length >= 8u) {
			rw_note_aligned_serial_number(parsed);
			return parsed;
		}
	}
	return @RW_FALLBACK_SERIAL_NUMBER;
}

static NSString *
rw_get_aligned_udid(void)
{
	NSString *srl = rw_get_aligned_serial_number();
	const char *s = (srl != nil && srl.UTF8String != NULL && srl.length > 0) ? srl.UTF8String : RW_FALLBACK_SERIAL_NUMBER;
	uint64_t h = 14695981039346656037ULL;
	for (const unsigned char *p = (const unsigned char *)s; *p != '\0'; ++p) {
		h ^= (uint64_t)(*p);
		h *= 1099511628211ULL;
	}
	return [NSString stringWithFormat:@"00008142-%016llX", (unsigned long long)h];
}
static pthread_mutex_t g_gsa_diag_mu = PTHREAD_MUTEX_INITIALIZER;
static uint32_t g_gsa_diag_lines = 0;
static volatile int g_gsa_diag_denied = 0;

static void
rw_gsa_diag_write_line(const char *line, size_t wlen)
{
	if (line == NULL || wlen == 0u ||
	    __atomic_load_n(&g_gsa_diag_denied, __ATOMIC_ACQUIRE) != 0) {
		return;
	}
	pthread_mutex_lock(&g_gsa_diag_mu);
	int fd = rw_open_retry(RW_AKD_GSA_DIAG_LOG_PATH,
	    O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK, 0644);
	if (fd >= 0) {
		struct stat st;
		if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_size < RW_AKD_GSA_DIAG_MAX_BYTES) {
			ssize_t wr = write(fd, line, wlen);
			(void)wr;
		}
		close(fd);
	} else if (errno == EPERM || errno == EACCES) {
		__atomic_store_n(&g_gsa_diag_denied, 1, __ATOMIC_RELEASE);
	}
	pthread_mutex_unlock(&g_gsa_diag_mu);
}

static void
rw_gsa_diag_append(const char *hook_name, const char *url_cstr, const char *op_cstr,
    int has_cpd, int aligned)
{
	if (!(g_is_akd || g_is_preferences || g_is_appleaccountd || g_is_accountsd)) {
		return;
	}
	if (__atomic_fetch_add(&g_gsa_diag_lines, 1, __ATOMIC_RELAXED) >= RW_AKD_GSA_DIAG_MAX_LINES) {
		return;
	}
	char spath[104];
	rw_gsa_format_safe_path(url_cstr, spath, sizeof(spath));
	char line[256];
	int n = snprintf(line, sizeof(line), "[%s] %s path=%s op=%s cpd=%d aligned=%d\n",
	    g_proc, hook_name != NULL ? hook_name : "gsa",
	    spath[0] != '\0' ? spath : "none",
	    rw_gsa_safe_op_name(op_cstr), has_cpd, aligned);
	if (n <= 0) {
		return;
	}
	size_t wlen = (size_t)n >= sizeof(line) ? (sizeof(line) - 1u) : (size_t)n;
	rw_gsa_diag_write_line(line, wlen);
}

static void
rw_aa_login_diag_append(const char *tag, const char *ep, long http_st, long plist_st, int nac_flag)
{
	if (!rw_proc_wants_nac_signer_hooks(g_proc)) {
		return;
	}
	if (__atomic_fetch_add(&g_gsa_diag_lines, 1, __ATOMIC_RELAXED) >= RW_AKD_GSA_DIAG_MAX_LINES) {
		return;
	}
	char line[256];
	int n = snprintf(line, sizeof(line), "[%s] %s ep=%s http=%ld status=%ld nac=%d\n",
	    g_proc, tag != NULL ? tag : "aa_login",
	    ep != NULL ? ep : "none", http_st, plist_st, nac_flag);
	if (n <= 0) {
		return;
	}
	size_t wlen = (size_t)n >= sizeof(line) ? (sizeof(line) - 1u) : (size_t)n;
	rw_gsa_diag_write_line(line, wlen);
	rw_log("unixnu_auth[%s]: %s ep=%s http=%ld status=%ld nac=%d\n",
	    g_proc, tag != NULL ? tag : "aa_login",
	    ep != NULL ? ep : "none", http_st, plist_st, nac_flag);
}

static void
rw_aa_delegates_diag_append(long http_st, long plist_st, int mobileme_ok)
{
	if (!rw_proc_wants_aa_login_delegates_align(g_proc)) {
		return;
	}
	if (__atomic_fetch_add(&g_gsa_diag_lines, 1, __ATOMIC_RELAXED) >= RW_AKD_GSA_DIAG_MAX_LINES) {
		return;
	}
	char line[256];
	int n = snprintf(line, sizeof(line),
	    "[%s] AALoginDelegatesResp ep=loginDelegates http=%ld status=%ld mobileme_ok=%d\n",
	    g_proc, http_st, plist_st, mobileme_ok);
	if (n <= 0) {
		return;
	}
	size_t wlen = (size_t)n >= sizeof(line) ? (sizeof(line) - 1u) : (size_t)n;
	rw_gsa_diag_write_line(line, wlen);
}

static void
rw_aa_raw_diag_append(const char *tag, const char *body)
{
	if (!rw_proc_wants_aa_login_delegates_align(g_proc) || body == NULL) {
		return;
	}
	if (__atomic_fetch_add(&g_gsa_diag_lines, 1, __ATOMIC_RELAXED) >= RW_AKD_GSA_DIAG_MAX_LINES) {
		return;
	}
	char line[384];
	int n = snprintf(line, sizeof(line), "[%s] %s %s\n",
	    g_proc, tag != NULL ? tag : "AADiag", body);
	if (n <= 0) {
		return;
	}
	size_t wlen = (size_t)n >= sizeof(line) ? (sizeof(line) - 1u) : (size_t)n;
	rw_gsa_diag_write_line(line, wlen);
	rw_log("unixnu_auth[%s]: %s %.280s\n", g_proc, tag != NULL ? tag : "AADiag", body);
}

static bool
rw_get_cached_gsa_identity(NSString *__autoreleasing *ciOut, NSString *__autoreleasing *didOut,
    NSString *__autoreleasing *luOut)
{
	int64_t now_ms = rw_monotonic_ms();
	int64_t cached_ts = __atomic_load_n(&g_gsa_id_cache_ts_ms, __ATOMIC_ACQUIRE);
	if (cached_ts > 0LL && (now_ms - cached_ts) >= 0LL && (now_ms - cached_ts) < 60000LL) {
		pthread_mutex_lock(&g_gsa_id_mu);
		NSString *ci = g_gsa_cached_ci;
		NSString *did = g_gsa_cached_did;
		NSString *lu = g_gsa_cached_lu;
		pthread_mutex_unlock(&g_gsa_id_mu);
		if (ci.length > 0 && did.length > 0) {
			if (ciOut != NULL) *ciOut = ci;
			if (didOut != NULL) *didOut = did;
			if (luOut != NULL) *luOut = lu;
			return true;
		}
	}
	NSDictionary *hdrs = rw_fetch_anisette_headers_ex(true);
	id ciObj = hdrs[@"X-Redwood-GSA-Client-Info"];
	id didObj = hdrs[@"X-Redwood-GSA-Device-Id"];
	id luObj = hdrs[@"X-Apple-I-MD-LU"];
	if (![ciObj isKindOfClass:[NSString class]] || [(NSString *)ciObj length] == 0 ||
	    ![didObj isKindOfClass:[NSString class]] || [(NSString *)didObj length] == 0) {
		return false;
	}
	NSString *ciStr = [(NSString *)ciObj copy];
	NSString *didStr = [(NSString *)didObj copy];
	NSString *luStr = ([luObj isKindOfClass:[NSString class]] && [(NSString *)luObj length] > 0)
	    ? [(NSString *)luObj copy] : nil;
	pthread_mutex_lock(&g_gsa_id_mu);
	g_gsa_cached_ci = ciStr;
	g_gsa_cached_did = didStr;
	g_gsa_cached_lu = luStr;
	pthread_mutex_unlock(&g_gsa_id_mu);
	__atomic_store_n(&g_gsa_id_cache_ts_ms, now_ms, __ATOMIC_RELEASE);
	if (ciOut != NULL) *ciOut = ciStr;
	if (didOut != NULL) *didOut = didStr;
	if (luOut != NULL) *luOut = luStr;
	return true;
}

static bool
rw_url_wants_aligned_identity(const char *url)
{
	if (url == NULL || url[0] == '\0') {
		return false;
	}
	if (rw_url_is_gsa_host(url)) {
		return true;
	}
	return rw_proc_wants_icloud_identity_align(g_proc) && rw_url_is_icloud_host(url);
}

static uint32_t g_icloud_align_log_cnt = 0u;

static void
rw_apply_gsa_identity_to_mreq(NSMutableURLRequest *mreq, NSDictionary *hdrs, const char *hook_name)
{
	if (mreq == nil) {
		return;
	}
	NSString *reqUrlStr = mreq.URL.absoluteString;
	if (reqUrlStr == nil || !rw_url_wants_aligned_identity(reqUrlStr.UTF8String)) {
		return;
	}
	bool isIcloud = rw_url_is_icloud_host(reqUrlStr.UTF8String);
	NSString *gsaCi = nil;
	NSString *gsaDevId = nil;
	NSString *gsaLu = nil;
	if (hdrs != nil) {
		id ciObj = hdrs[@"X-Redwood-GSA-Client-Info"];
		id didObj = hdrs[@"X-Redwood-GSA-Device-Id"];
		id luObj = hdrs[@"X-Apple-I-MD-LU"];
		if ([ciObj isKindOfClass:[NSString class]] && [(NSString *)ciObj length] > 0) {
			gsaCi = (NSString *)ciObj;
		}
		if ([didObj isKindOfClass:[NSString class]] && [(NSString *)didObj length] > 0) {
			gsaDevId = (NSString *)didObj;
		}
		if ([luObj isKindOfClass:[NSString class]] && [(NSString *)luObj length] > 0) {
			gsaLu = (NSString *)luObj;
		}
	}
	if (gsaCi == nil || gsaDevId == nil) {
		(void)rw_get_cached_gsa_identity(&gsaCi, &gsaDevId, &gsaLu);
	}
	if (gsaCi.length > 0 && gsaDevId.length > 0) {
		[mreq setValue:gsaCi forHTTPHeaderField:@"X-MMe-Client-Info"];
		[mreq setValue:gsaDevId forHTTPHeaderField:@"X-Mme-Device-Id"];
		[mreq setValue:gsaDevId forHTTPHeaderField:@"X-Apple-I-Provisioning-Device-Id"];
		if (isIcloud) {
			[mreq setValue:gsaDevId forHTTPHeaderField:@"Device-UDID"];
			[mreq setValue:gsaDevId forHTTPHeaderField:@"X-Apple-Device-Id"];
			if ([mreq valueForHTTPHeaderField:@"X-Client-UDID"] != nil) {
				[mreq setValue:gsaDevId forHTTPHeaderField:@"X-Client-UDID"];
			}
		}
		if (gsaLu.length > 0) {
			[mreq setValue:gsaLu forHTTPHeaderField:@"X-Apple-I-MD-LU"];
		}
		NSString *gsaSrl = rw_get_aligned_serial_number();
		if (gsaSrl.length >= 8u) {
			[mreq setValue:gsaSrl forHTTPHeaderField:@"X-Apple-I-SRL-NO"];
		}
		if (!isIcloud || __atomic_fetch_add(&g_icloud_align_log_cnt, 1u, __ATOMIC_RELAXED) < 20u) {
			rw_gsa_diag_append(hook_name, reqUrlStr.UTF8String, NULL, 0, 1);
		}
	}
}

/* NSMutableURLRequest (AuthKit) -ak_addAnisetteHeaders: injects paired MD/MD-M/RINFO/LU/SRL/Client-Info */
static void (*orig_ak_add_anisette_hdrs)(id, SEL);
static void
hook_ak_add_anisette_hdrs(id self, SEL _cmd)
{
	if (rw_anisette_configured_url() != nil && [self isKindOfClass:[NSMutableURLRequest class]]) {
		NSMutableURLRequest *mreq = (NSMutableURLRequest *)self;
		NSString *reqUrlStr = mreq.URL.absoluteString;
		bool wantAlign = (reqUrlStr != nil && rw_url_wants_aligned_identity(reqUrlStr.UTF8String));
		NSDictionary *hdrs = rw_fetch_anisette_headers_ex(wantAlign);
		if (hdrs != nil) {
			for (NSString *k in hdrs) {
				if (![k isKindOfClass:[NSString class]] || rw_hdr_is_redwood_internal(k.UTF8String)) {
					continue;
				}
				id v = hdrs[k];
				if ([v isKindOfClass:[NSString class]] && [(NSString *)v length] > 0) {
					[mreq setValue:(NSString *)v forHTTPHeaderField:k];
				}
			}
			if (wantAlign) {
				rw_apply_gsa_identity_to_mreq(mreq, hdrs, "ak_addAnisette");
			}
			return;
		}
	}
	if (orig_ak_add_anisette_hdrs != NULL) {
		orig_ak_add_anisette_hdrs(self, _cmd);
	}
}

/*
 * NSMutableURLRequest (AuthKit) GSA/iCloud identity alignment hooks for
 * AKAppleIDServerResourceLoadDelegate & iCloudQuota (p158-quota.icloud.com).
 * Strictly no-op on AppStore / appstored / non-iCloud hosts.
 */
static void (*orig_ak_add_attest_hdrs)(id, SEL);
static void
hook_ak_add_attest_hdrs(id self, SEL _cmd)
{
	if (orig_ak_add_attest_hdrs != NULL) {
		orig_ak_add_attest_hdrs(self, _cmd);
	}
	if (rw_anisette_configured_url() != nil && [self isKindOfClass:[NSMutableURLRequest class]]) {
		NSMutableURLRequest *mreq = (NSMutableURLRequest *)self;
		NSString *reqUrlStr = mreq.URL.absoluteString;
		if (reqUrlStr != nil && rw_url_wants_aligned_identity(reqUrlStr.UTF8String)) {
			NSDictionary *hdrs = rw_fetch_anisette_headers_ex(true);
			if (hdrs != nil) {
				static NSString *const kAttAniKeys[] = {
					@"X-Apple-I-MD", @"X-Apple-I-MD-M",
					@"X-Apple-I-MD-RINFO", @"X-Apple-I-MD-LU",
				};
				for (size_t i = 0; i < sizeof(kAttAniKeys) / sizeof(kAttAniKeys[0]); i++) {
					id v = hdrs[kAttAniKeys[i]];
					if ([v isKindOfClass:[NSString class]] && [(NSString *)v length] > 0) {
						[mreq setValue:(NSString *)v forHTTPHeaderField:kAttAniKeys[i]];
					}
				}
				rw_apply_gsa_identity_to_mreq(mreq, hdrs, "ak_addAttest");
			}
		}
	}
}

static void (*orig_ak_add_client_info_hdr)(id, SEL);
static void
hook_ak_add_client_info_hdr(id self, SEL _cmd)
{
	if (orig_ak_add_client_info_hdr != NULL) {
		orig_ak_add_client_info_hdr(self, _cmd);
	}
	if (rw_anisette_configured_url() != nil && [self isKindOfClass:[NSMutableURLRequest class]]) {
		NSMutableURLRequest *mreq = (NSMutableURLRequest *)self;
		NSString *reqUrlStr = mreq.URL.absoluteString;
		if (reqUrlStr != nil && rw_url_wants_aligned_identity(reqUrlStr.UTF8String)) {
			NSString *gsaCi = nil;
			if (rw_get_cached_gsa_identity(&gsaCi, NULL, NULL) && gsaCi.length > 0) {
				[mreq setValue:gsaCi forHTTPHeaderField:@"X-MMe-Client-Info"];
				if (!rw_url_is_icloud_host(reqUrlStr.UTF8String) ||
				    __atomic_fetch_add(&g_icloud_align_log_cnt, 1u, __ATOMIC_RELAXED) < 20u) {
					rw_gsa_diag_append("ak_addClientInfo", reqUrlStr.UTF8String, NULL, 0, 1);
				}
			}
		}
	}
}

static void (*orig_ak_add_device_udid_hdr)(id, SEL);
static void
hook_ak_add_device_udid_hdr(id self, SEL _cmd)
{
	if (orig_ak_add_device_udid_hdr != NULL) {
		orig_ak_add_device_udid_hdr(self, _cmd);
	}
	if (rw_anisette_configured_url() != nil && [self isKindOfClass:[NSMutableURLRequest class]]) {
		NSMutableURLRequest *mreq = (NSMutableURLRequest *)self;
		NSString *reqUrlStr = mreq.URL.absoluteString;
		if (reqUrlStr != nil && rw_url_wants_aligned_identity(reqUrlStr.UTF8String)) {
			rw_apply_gsa_identity_to_mreq(mreq, nil, "ak_addDeviceUDID");
		}
	}
}

static void (*orig_ak_add_prov_udid_hdr)(id, SEL);
static void
hook_ak_add_prov_udid_hdr(id self, SEL _cmd)
{
	if (orig_ak_add_prov_udid_hdr != NULL) {
		orig_ak_add_prov_udid_hdr(self, _cmd);
	}
	if (rw_anisette_configured_url() != nil && [self isKindOfClass:[NSMutableURLRequest class]]) {
		NSMutableURLRequest *mreq = (NSMutableURLRequest *)self;
		NSString *reqUrlStr = mreq.URL.absoluteString;
		if (reqUrlStr != nil && rw_url_wants_aligned_identity(reqUrlStr.UTF8String)) {
			NSString *gsaDevId = nil;
			if (rw_get_cached_gsa_identity(NULL, &gsaDevId, NULL) && gsaDevId.length > 0) {
				[mreq setValue:gsaDevId forHTTPHeaderField:@"X-Apple-I-Provisioning-Device-Id"];
				if (!rw_url_is_icloud_host(reqUrlStr.UTF8String) ||
				    __atomic_fetch_add(&g_icloud_align_log_cnt, 1u, __ATOMIC_RELAXED) < 20u) {
					rw_gsa_diag_append("ak_addProvUDID", reqUrlStr.UTF8String, NULL, 0, 1);
				}
			}
		}
	}
}

static void
rw_dict_set_key_ci(NSMutableDictionary *dict, NSString *key, id val)
{
	if (dict == nil || key == nil) {
		return;
	}
	NSMutableArray<NSString *> *dups = nil;
	for (id ek in dict) {
		if ([ek isKindOfClass:[NSString class]] &&
		    [(NSString *)ek caseInsensitiveCompare:key] == NSOrderedSame &&
		    ![(NSString *)ek isEqualToString:key]) {
			if (dups == nil) {
				dups = [NSMutableArray arrayWithCapacity:2];
			}
			[dups addObject:(NSString *)ek];
		}
	}
	for (NSString *dk in dups) {
		[dict removeObjectForKey:dk];
	}
	if (val != nil) {
		dict[key] = val;
	}
}

/*
 * AppleIDAuthSupport.framework AIASSession GsService2 identity alignment (strictly akd-only).
 * 23G90 akd sends SRP init/complete requests through -[AIASSession requestWithURL:data:clientInfo:...]
 * to https://gsa.apple.com/grandslam/GsService2. Apple GSA enforces that both HTTP headers
 * (X-MMe-Client-Info, X-Mme-Device-Id) and Request.cpd match the ADI provisioning identity from
 * redwood_anisetted (otherwise returning ec=-22410 or ec=-80044). Scoped strictly to g_is_akd +
 * gsa.apple.com/grandslam/... so AppStore/appstored/setup.icloud.com preserve native iOS headers.
 */
static id (*orig_aias_req_with_url)(id, SEL, id, id, id, id, id, id, id, id);
static __thread int t_in_aias_hook = 0;
static uint32_t g_aias_gsa_log_cnt = 0;

static id
hook_aias_request_with_url(id self, SEL _cmd, id url, id data, id clientInfo,
    id proxiedClientInfo, id companionClientInfo, id teamId, id clientId, id additionalHeaders)
{
	id (*orig_fn)(id, SEL, id, id, id, id, id, id, id, id) =
	    __atomic_load_n(&orig_aias_req_with_url, __ATOMIC_ACQUIRE);
	id effData = data;
	id effClientInfo = clientInfo;
	id effAddHdrs = additionalHeaders;

	if (t_in_aias_hook == 0 && g_is_akd && rw_anisette_configured_url() != nil &&
	    [url isKindOfClass:[NSURL class]]) {
		NSString *urlStr = [(NSURL *)url absoluteString];
		if (urlStr != nil && rw_url_is_gsa_host(urlStr.UTF8String)) {
			t_in_aias_hook++;
			NSDictionary *hdrs = rw_fetch_anisette_headers_ex(true);
			id gsaCi = hdrs[@"X-Redwood-GSA-Client-Info"];
			id gsaDevId = hdrs[@"X-Redwood-GSA-Device-Id"];
			const char *opCstr = NULL;
			if ([data isKindOfClass:[NSDictionary class]]) {
				id oObj = [(NSDictionary *)data objectForKey:@"o"];
				if ([oObj isKindOfClass:[NSString class]]) {
					opCstr = [(NSString *)oObj UTF8String];
				}
			}
			if ([gsaCi isKindOfClass:[NSString class]] && [(NSString *)gsaCi length] > 0 &&
			    [gsaDevId isKindOfClass:[NSString class]] && [(NSString *)gsaDevId length] > 0) {
				effClientInfo = gsaCi;

				NSMutableDictionary *mHdrs = [additionalHeaders isKindOfClass:[NSDictionary class]]
				    ? [(NSDictionary *)additionalHeaders mutableCopy]
				    : [NSMutableDictionary dictionaryWithCapacity:8];
				rw_dict_set_key_ci(mHdrs, @"X-MMe-Client-Info", gsaCi);
				rw_dict_set_key_ci(mHdrs, @"X-Mme-Device-Id", gsaDevId);
				if (mHdrs[@"X-Apple-I-Provisioning-Device-Id"] != nil) {
					rw_dict_set_key_ci(mHdrs, @"X-Apple-I-Provisioning-Device-Id", gsaDevId);
				}
				static NSString *const kGsaAniKeys[] = {
					@"X-Apple-I-MD", @"X-Apple-I-MD-M",
					@"X-Apple-I-MD-RINFO", @"X-Apple-I-MD-LU",
				};
				for (size_t i = 0; i < sizeof(kGsaAniKeys) / sizeof(kGsaAniKeys[0]); i++) {
					id v = hdrs[kGsaAniKeys[i]];
					if ([v isKindOfClass:[NSString class]] && [(NSString *)v length] > 0) {
						rw_dict_set_key_ci(mHdrs, kGsaAniKeys[i], v);
					}
				}
				effAddHdrs = [mHdrs copy];

				bool hasCpd = false;
				if ([data isKindOfClass:[NSDictionary class]]) {
					NSDictionary *dataDict = (NSDictionary *)data;
					id cpdObj = dataDict[@"cpd"];
					if ([cpdObj isKindOfClass:[NSDictionary class]]) {
						hasCpd = true;
						NSMutableDictionary *mData = [dataDict mutableCopy];
						NSMutableDictionary *mCpd = [(NSDictionary *)cpdObj mutableCopy];
						rw_dict_set_key_ci(mCpd, @"X-Mme-Device-Id", gsaDevId);
						if (mCpd[@"X-MMe-Client-Info"] != nil) {
							rw_dict_set_key_ci(mCpd, @"X-MMe-Client-Info", gsaCi);
						}
						if (mCpd[@"X-Apple-I-Provisioning-Device-Id"] != nil) {
							rw_dict_set_key_ci(mCpd, @"X-Apple-I-Provisioning-Device-Id", gsaDevId);
						}
						for (size_t i = 0; i < sizeof(kGsaAniKeys) / sizeof(kGsaAniKeys[0]); i++) {
							NSString *k = kGsaAniKeys[i];
							id v = hdrs[k];
							if (![v isKindOfClass:[NSString class]] || [(NSString *)v length] == 0) {
								continue;
							}
							if ([k isEqualToString:@"X-Apple-I-MD-RINFO"] &&
							    [mCpd[k] isKindOfClass:[NSNumber class]]) {
								uint64_t rv = rw_anisette_parse_rinfo([(NSString *)v UTF8String]);
								rw_dict_set_key_ci(mCpd, k, @(rv));
							} else {
								rw_dict_set_key_ci(mCpd, k, v);
							}
						}
						mData[@"cpd"] = [mCpd copy];
						effData = [mData copy];
					}
				}
				rw_gsa_diag_append("AIASSession", urlStr.UTF8String, opCstr, hasCpd ? 1 : 0, 1);
				if (__atomic_fetch_add(&g_aias_gsa_log_cnt, 1, __ATOMIC_RELAXED) < 8) {
					rw_log("unixnu_auth[%s]: AIASSession aligned GSA identity (has_cpd=%d)\n",
					    g_proc, hasCpd ? 1 : 0);
				}
			} else {
				rw_gsa_diag_append("AIASSession", urlStr.UTF8String, opCstr, 0, 0);
			}
			t_in_aias_hook--;
		}
	}
	return orig_fn != NULL
	    ? orig_fn(self, _cmd, url, effData, effClientInfo, proxiedClientInfo,
	          companionClientInfo, teamId, clientId, effAddHdrs)
	    : nil;
}

/*
 * akd: -[AKAppleIDPushHelperService _publicAPSToken] fast-nil guard.
 * 23G90 akd (0x100195ea4 / sub_1001964d8) calls dispatch_sync(_pushServiceQueue, ...) and
 * waits up to AKTimeout (30s) on _apsTokenSemaphore whenever _apsConnection != nil and
 * [_apsConnection publicToken] == nil. Probe [_apsConnection publicToken] on _pushServiceQueue:
 * if non-nil, pass through 100% to orig (zero regression if APNs works); if nil, return nil
 * immediately (identical return value to post-30s timeout without touching AKTimeout).
 */
static NSData *(*orig_ak_public_aps_token)(id, SEL);
static __thread int t_in_ak_aps_probe = 0;
static uint32_t g_ak_aps_skip_log_cnt = 0;

static NSData *
hook_ak_public_aps_token(id self, SEL _cmd)
{
	if (t_in_ak_aps_probe > 0 || self == nil) {
		return orig_ak_public_aps_token != NULL ? orig_ak_public_aps_token(self, _cmd) : nil;
	}
	Class cls = object_getClass(self);
	Ivar q_ivar = cls != Nil ? class_getInstanceVariable(cls, "_pushServiceQueue") : NULL;
	Ivar conn_ivar = cls != Nil ? class_getInstanceVariable(cls, "_apsConnection") : NULL;
	bool has_ivars = (q_ivar != NULL && conn_ivar != NULL &&
	    ivar_getOffset(q_ivar) > 0 && ivar_getOffset(conn_ivar) > 0);
	if (!has_ivars) {
		return orig_ak_public_aps_token != NULL ? orig_ak_public_aps_token(self, _cmd) : nil;
	}
	id q_obj = object_getIvar(self, q_ivar);
	if (q_obj == nil) {
		return orig_ak_public_aps_token != NULL ? orig_ak_public_aps_token(self, _cmd) : nil;
	}
	dispatch_queue_t q = (dispatch_queue_t)q_obj;
	__block bool has_conn = false;
	__block bool has_tok = false;
	SEL pub_sel = sel_registerName("publicToken");

	t_in_ak_aps_probe++;
	const char *cur_lbl = dispatch_queue_get_label(DISPATCH_CURRENT_QUEUE_LABEL);
	const char *q_lbl = dispatch_queue_get_label(q);
	if (cur_lbl != NULL && q_lbl != NULL && q_lbl[0] != '\0' && strcmp(cur_lbl, q_lbl) == 0) {
		id conn = object_getIvar(self, conn_ivar);
		has_conn = (conn != nil);
		if (conn != nil && [conn respondsToSelector:pub_sel]) {
			NSData *tok = ((NSData *(*)(id, SEL))objc_msgSend)(conn, pub_sel);
			has_tok = (tok != nil);
		}
	} else {
		dispatch_sync(q, ^{
			id conn = object_getIvar(self, conn_ivar);
			has_conn = (conn != nil);
			if (conn != nil && [conn respondsToSelector:pub_sel]) {
				NSData *tok = ((NSData *(*)(id, SEL))objc_msgSend)(conn, pub_sel);
				has_tok = (tok != nil);
			}
		});
	}
	t_in_ak_aps_probe--;

	if (rw_akd_aps_token_decide(false, true, true, has_conn, has_tok) == RW_APS_ACTION_PASSTHROUGH) {
		return orig_ak_public_aps_token != NULL ? orig_ak_public_aps_token(self, _cmd) : nil;
	}
	if (__atomic_fetch_add(&g_ak_aps_skip_log_cnt, 1, __ATOMIC_RELAXED) < 4) {
		rw_log("unixnu_auth[akd]: _publicAPSToken fast-nil (conn=%d, skip 30s APSTokenPopulate wait)\n",
		    has_conn ? 1 : 0);
	}
	return nil;
}

/*
 * akd: -[AKAppleIDPushHelperService _shouldProcessPushMessage:withAccount:] (0x1001976ec).
 * With native standalone APNs active on non-SEP hardware, Apple delivers 2FA login-code push
 * notifications (command == 0x64 / 100) to this device. Approving the prompt calls
 * +[AKAppleIDCodeGenerator generateLoginCode:] -> com.apple.adid (ADIGenerateOTPCode), which
 * always fails -45017 -> AKAnisetteError -8004 ("Unable to generate verification code").
 * Suppress ONLY command == 100 via Apple's native gate so FollowUp/device-list/PCS/circle
 * pushes pass through untouched while 2FA approval cleanly stays on real trusted devices/SMS.
 */
static BOOL (*orig_ak_should_process_push)(id, SEL, id, id);
static uint32_t g_ak_push_suppress_log_cnt = 0;

static BOOL
hook_ak_should_process_push(id self, SEL _cmd, id message, id account)
{
	if (g_is_akd && message != nil) {
		SEL cmd_sel = sel_registerName("command");
		if ([message respondsToSelector:cmd_sel]) {
			uint64_t cmd = ((NSUInteger (*)(id, SEL))objc_msgSend)(message, cmd_sel);
			if (rw_ak_push_should_suppress_cmd(rw_anisette_configured_url() != nil, cmd)) {
				if (__atomic_fetch_add(&g_ak_push_suppress_log_cnt, 1, __ATOMIC_RELAXED) < 16) {
					rw_log("unixnu_auth[akd]: suppress 2FA login-code push cmd=%llu (non-SEP adid unavailable)\n",
					    (unsigned long long)cmd);
				}
				rw_gsa_diag_append("push_suppress", "akd/push/login_code", "none", 0, 1);
				return NO;
			}
		}
	}
	BOOL (*orig_fn)(id, SEL, id, id) = __atomic_load_n(&orig_ak_should_process_push, __ATOMIC_ACQUIRE);
	return orig_fn != NULL ? orig_fn(self, _cmd, message, account) : NO;
}

/*
 * Stage 1 APNs Token injection for -[AKAppleIDPushHelperService publicAPSTokenString].
 * Reads /private/var/db/unixnu-auth/apns_token.txt (0644, 64..128 even hex chars) with a
 * short 5s monotonic TTL cache. When absent or invalid, transparently delegates to orig
 * without ever fabricating an invalid token string.
 */
static pthread_mutex_t g_apns_tok_mu = PTHREAD_MUTEX_INITIALIZER;
static int64_t g_apns_tok_cached_at_ms = 0LL;
static bool g_apns_tok_valid = false;
static char g_apns_tok_buf[RW_APNS_TOKEN_MAX_HEX + 1u];
static uint32_t g_apns_tok_log_cnt = 0;

static bool
rw_read_cached_apns_token(char *out, size_t cap)
{
	if (out == NULL || cap <= RW_APNS_TOKEN_MAX_HEX) {
		return false;
	}
	out[0] = '\0';
	int64_t now_ms = rw_monotonic_ms();
	pthread_mutex_lock(&g_apns_tok_mu);
	if (rw_cache_is_fresh(g_apns_tok_cached_at_ms, now_ms, RW_APNS_TOKEN_CACHE_TTL_MS)) {
		bool ok = g_apns_tok_valid;
		if (ok) {
			strlcpy(out, g_apns_tok_buf, cap);
		}
		pthread_mutex_unlock(&g_apns_tok_mu);
		return ok;
	}
	pthread_mutex_unlock(&g_apns_tok_mu);

	char parsed[RW_APNS_TOKEN_MAX_HEX + 1u];
	parsed[0] = '\0';
	bool valid = false;
	int fd = rw_open_retry(RW_APNS_TOKEN_PATH, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0);
	if (fd >= 0) {
		struct stat st;
		if (fstat(fd, &st) == 0 &&
		    rw_apns_token_validate_stat((uint32_t)st.st_mode, (int64_t)st.st_size)) {
			char raw[RW_APNS_TOKEN_MAX_FILE_BYTES + 1];
			ssize_t n;
			do {
				n = read(fd, raw, (size_t)RW_APNS_TOKEN_MAX_FILE_BYTES);
			} while (n < 0 && errno == EINTR);
			if (n > 0) {
				raw[n] = '\0';
				valid = rw_apns_parse_token_hex(raw, parsed, sizeof(parsed));
			}
		}
		close(fd);
	}

	pthread_mutex_lock(&g_apns_tok_mu);
	g_apns_tok_cached_at_ms = now_ms;
	g_apns_tok_valid = valid;
	if (valid) {
		strlcpy(g_apns_tok_buf, parsed, sizeof(g_apns_tok_buf));
		strlcpy(out, parsed, cap);
	} else {
		g_apns_tok_buf[0] = '\0';
	}
	pthread_mutex_unlock(&g_apns_tok_mu);
	return valid;
}

static NSString *(*orig_ak_public_aps_token_string)(id, SEL);
static NSString *
hook_ak_public_aps_token_string(id self, SEL _cmd)
{
	char tok[RW_APNS_TOKEN_MAX_HEX + 1u];
	if (rw_read_cached_apns_token(tok, sizeof(tok))) {
		NSString *nsTok = [NSString stringWithUTF8String:tok];
		if (nsTok != nil && nsTok.length >= RW_APNS_TOKEN_MIN_HEX) {
			if (__atomic_fetch_add(&g_apns_tok_log_cnt, 1, __ATOMIC_RELAXED) < 4) {
				rw_log("unixnu_auth[%s]: AKAppleIDPushHelperService publicAPSTokenString -> file (len=%lu)\n",
				    g_proc, (unsigned long)nsTok.length);
			}
			return nsTok;
		}
	}
	NSString *(*orig_fn)(id, SEL) = __atomic_load_n(&orig_ak_public_aps_token_string, __ATOMIC_ACQUIRE);
	return orig_fn != NULL ? orig_fn(self, _cmd) : nil;
}

/*
 * AppleAccount (Preferences / appleaccountd / accountsd):
 * 23G90 -[AADeviceProvisioningSession deviceProvisioningInfo] (0x1b953417c) calls static
 * CoreADI _qi864985u0 in-process and returns @{@"mid_data": b64NSString, @"otp_data": b64NSString}
 * consumed by addProvisioningInfoToURLRequest:sendEmptyValues: (X-Apple-MD-M / X-Apple-MD) and
 * addProvisioningInfoToAARequest:withFallback:. Relay paired GSA MID/OTP when opt-in enabled.
 */
static NSDictionary *(*orig_aa_dev_prov_info)(id, SEL);
static uint32_t g_aa_prov_log_cnt = 0;

static NSDictionary *
hook_aa_dev_prov_info(id self, SEL _cmd)
{
	bool enabled = (rw_anisette_configured_url() != nil);
	if (!enabled) {
		return orig_aa_dev_prov_info != NULL ? orig_aa_dev_prov_info(self, _cmd) : nil;
	}
	Class cls = object_getClass(self);
	Ivar dsid_ivar = cls != Nil ? class_getInstanceVariable(cls, "_dsid") : NULL;
	bool has_dsid_ivar = (dsid_ivar != NULL && ivar_getOffset(dsid_ivar) > 0);
	bool dsid_nonnil = has_dsid_ivar ? (object_getIvar(self, dsid_ivar) != nil) : true;
	if (has_dsid_ivar && !dsid_nonnil) {
		return nil;
	}
	NSDictionary *hdrs = rw_fetch_anisette_headers();
	NSString *mid = [hdrs[@"X-Apple-I-MD-M"] isKindOfClass:[NSString class]] ? hdrs[@"X-Apple-I-MD-M"] : nil;
	NSString *otp = [hdrs[@"X-Apple-I-MD"] isKindOfClass:[NSString class]] ? hdrs[@"X-Apple-I-MD"] : nil;
	rw_aa_prov_action_t act = rw_aa_dev_prov_decide(enabled, has_dsid_ivar, dsid_nonnil,
	    mid != nil ? (size_t)mid.length : 0, otp != nil ? (size_t)otp.length : 0);
	if (act == RW_AA_PROV_NIL_NO_DSID) {
		return nil;
	}
	if (act == RW_AA_PROV_RELAY_DICT) {
		if (__atomic_fetch_add(&g_aa_prov_log_cnt, 1, __ATOMIC_RELAXED) < 4) {
			rw_log("unixnu_auth[%s]: AADeviceProvisioningSession relay OK (mid_len=%lu otp_len=%lu)\n",
			    g_proc, (unsigned long)mid.length, (unsigned long)otp.length);
		}
		return @{
			@"mid_data": mid,
			@"otp_data": otp,
		};
	}
	return orig_aa_dev_prov_info != NULL ? orig_aa_dev_prov_info(self, _cmd) : nil;
}

/*
 * Stage 1 AAAbsintheSigner diagnostic observer + optional loopback NAC signer bridge
 * (Preferences / appleaccountd only). Default OFF: activates only when root-owned
 * /private/var/db/unixnu-auth/nac_signer.conf explicitly configures 127.0.0.1:<port> + nonce.
 * Never logs account identifiers, passwords, nonces, request bodies, or raw signatures.
 */
static pthread_mutex_t g_nac_conf_mu = PTHREAD_MUTEX_INITIALIZER;
static int64_t g_nac_conf_cached_at_ms = 0LL;
static rw_nac_signer_conf_t g_nac_conf_cache;
static pthread_mutex_t g_nac_cb_mu = PTHREAD_MUTEX_INITIALIZER;
static rw_backoff_state_t g_nac_cb = { 0u, 0LL };
static uint64_t g_nac_req_seq = 0ULL;
static uint32_t g_nac_diag_log_cnt = 0;

static void
rw_read_cached_nac_conf(rw_nac_signer_conf_t *out)
{
	if (out == NULL) {
		return;
	}
	memset(out, 0, sizeof(*out));
	int64_t now_ms = rw_monotonic_ms();
	pthread_mutex_lock(&g_nac_conf_mu);
	if (rw_cache_is_fresh(g_nac_conf_cached_at_ms, now_ms, RW_NAC_SIGNER_CONF_CACHE_MS)) {
		*out = g_nac_conf_cache;
		pthread_mutex_unlock(&g_nac_conf_mu);
		return;
	}
	pthread_mutex_unlock(&g_nac_conf_mu);

	rw_nac_signer_conf_t parsed;
	memset(&parsed, 0, sizeof(parsed));
	int fd = rw_open_retry(RW_NAC_SIGNER_CONF_PATH, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0);
	if (fd >= 0) {
		struct stat st;
		if (fstat(fd, &st) == 0 &&
		    rw_nac_conf_validate_stat((uint32_t)st.st_mode, (uint32_t)st.st_uid, (int64_t)st.st_size)) {
			char raw[RW_NAC_SIGNER_CONF_MAX_BYTES + 1];
			ssize_t n;
			do {
				n = read(fd, raw, (size_t)RW_NAC_SIGNER_CONF_MAX_BYTES);
			} while (n < 0 && errno == EINTR);
			if (n > 0) {
				raw[n] = '\0';
				(void)rw_nac_signer_parse_conf(raw, (size_t)n, &parsed);
			}
		}
		close(fd);
	}

	pthread_mutex_lock(&g_nac_conf_mu);
	g_nac_conf_cached_at_ms = now_ms;
	g_nac_conf_cache = parsed;
	*out = parsed;
	pthread_mutex_unlock(&g_nac_conf_mu);
}

static bool
rw_nac_read_all(int fd, void *buf, size_t len)
{
	uint8_t *p = (uint8_t *)buf;
	size_t off = 0u;
	while (off < len) {
		ssize_t nr = read(fd, p + off, len - off);
		if (nr < 0 && errno == EINTR) {
			continue;
		}
		if (nr <= 0) {
			return false;
		}
		off += (size_t)nr;
	}
	return true;
}

static bool
rw_nac_write_all(int fd, const void *buf, size_t len)
{
	const uint8_t *p = (const uint8_t *)buf;
	size_t off = 0u;
	while (off < len) {
		ssize_t nw = write(fd, p + off, len - off);
		if (nw < 0 && errno == EINTR) {
			continue;
		}
		if (nw <= 0) {
			return false;
		}
		off += (size_t)nw;
	}
	return true;
}

static NSData *
rw_nac_bridge_sign(const rw_nac_signer_conf_t *conf, NSData *body)
{
	if (conf == NULL || !conf->bridge_enabled || conf->port == 0u || conf->nonce[0] == '\0' ||
	    body == nil || body.length == 0u || body.length > RW_NAC_SIGNER_MAX_BODY_BYTES) {
		return nil;
	}
	int fd = socket(AF_INET, SOCK_STREAM, 0);
	if (fd < 0) {
		return nil;
	}
	rw_configure_loopback_socket(fd, 2000, 8000);

	struct sockaddr_in addr;
	memset(&addr, 0, sizeof(addr));
	addr.sin_len = sizeof(addr);
	addr.sin_family = AF_INET;
	addr.sin_port = htons(conf->port);
	addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

	int rc;
	do {
		rc = connect(fd, (struct sockaddr *)&addr, sizeof(addr));
	} while (rc < 0 && errno == EINTR);
	if (rc != 0) {
		close(fd);
		return nil;
	}
	rw_set_sock_timeout_ms(fd, SO_SNDTIMEO, 4000);
	rw_set_sock_timeout_ms(fd, SO_RCVTIMEO, 8000);

	uint64_t req_id = __atomic_add_fetch(&g_nac_req_seq, 1ULL, __ATOMIC_RELAXED);
	NSString *nonceStr = [NSString stringWithUTF8String:conf->nonce];
	NSString *bodyEnc = [body base64EncodedStringWithOptions:0];
	if (nonceStr == nil || bodyEnc == nil) {
		close(fd);
		return nil;
	}
	NSDictionary *reqObj = @{
		@"op": @"nac-sign",
		@"nonce": nonceStr,
		@"request": @(req_id),
		@"body": bodyEnc,
	};
	NSData *wireReq = [NSJSONSerialization dataWithJSONObject:reqObj options:0 error:nil];
	if (wireReq == nil || wireReq.length == 0u || wireReq.length > 1500000u) {
		close(fd);
		return nil;
	}
	uint32_t reqLenNet = htonl((uint32_t)wireReq.length);
	if (!rw_nac_write_all(fd, &reqLenNet, sizeof(reqLenNet)) ||
	    !rw_nac_write_all(fd, wireReq.bytes, wireReq.length)) {
		close(fd);
		return nil;
	}

	uint32_t repLenNet = 0u;
	if (!rw_nac_read_all(fd, &repLenNet, sizeof(repLenNet))) {
		close(fd);
		return nil;
	}
	uint32_t repLen = ntohl(repLenNet);
	if (repLen == 0u || repLen > RW_NAC_SIGNER_MAX_REPLY_BYTES) {
		close(fd);
		return nil;
	}
	NSMutableData *wireRep = [NSMutableData dataWithLength:repLen];
	if (wireRep == nil || !rw_nac_read_all(fd, wireRep.mutableBytes, repLen)) {
		close(fd);
		return nil;
	}
	close(fd);

	id parsed = [NSJSONSerialization JSONObjectWithData:wireRep options:0 error:nil];
	if (![parsed isKindOfClass:[NSDictionary class]]) {
		return nil;
	}
	NSDictionary *rep = (NSDictionary *)parsed;
	id repNonce = rep[@"nonce"];
	id repReq = rep[@"request"];
	id repSig = rep[@"signature"];
	if (![repNonce isKindOfClass:[NSString class]] || ![(NSString *)repNonce isEqualToString:nonceStr] ||
	    ![repReq isKindOfClass:[NSNumber class]] || [(NSNumber *)repReq unsignedLongLongValue] != req_id ||
	    ![repSig isKindOfClass:[NSString class]] || [(NSString *)repSig length] == 0u) {
		return nil;
	}
	NSData *outSig = [[NSData alloc] initWithBase64EncodedString:(NSString *)repSig options:0];
	if (outSig == nil || outSig.length == 0u || outSig.length > 16384u) {
		return nil;
	}
	return outSig;
}

static pthread_mutex_t g_sapd_nac_cb_mu = PTHREAD_MUTEX_INITIALIZER;
static rw_backoff_state_t g_sapd_nac_cb = { 0u, 0LL };

static NSData *
unixnu_sapd_absinthe_sign(NSData *body)
{
	if (rw_is_main_thread()) {
		return nil;
	}
	if (rw_cb_is_open(&g_sapd_nac_cb_mu, &g_sapd_nac_cb) || !rw_sapd_probe_ready()) {
		return nil;
	}
	NSData *payload = body != nil ? body : [NSData data];
	long status = 0;
	int conn_err = 0;
	NSData *resp = rw_loopback_http_request(8099u, "/absinthe-sign", @"POST",
	    @{ @"Content-Type": @"application/octet-stream" }, payload,
	    250, 45000, 65536u, &status, &conn_err);
	if (status == 200 && resp != nil && resp.length > 0u && resp.length <= 16384u) {
		rw_cb_ok(&g_sapd_nac_cb_mu, &g_sapd_nac_cb);
		__atomic_store_n(&g_sapd_alive_until_ms, rw_monotonic_ms() + 5000LL, __ATOMIC_RELEASE);
		return resp;
	}
	int64_t base_ms = 3000LL, max_ms = 30000LL;
	rw_sapd_backoff_bounds_ms(conn_err, &base_ms, &max_ms);
	rw_cb_fail(&g_sapd_nac_cb_mu, &g_sapd_nac_cb, base_ms, max_ms);
	if (conn_err != 0) {
		rw_cb_fail(&g_sapd_port_mu, &g_sapd_port_cb, base_ms, max_ms);
		__atomic_store_n(&g_sapd_alive_until_ms, 0LL, __ATOMIC_RELEASE);
	}
	return nil;
}

static NSData *
unixnu_priority_nac_sign(NSData *body)
{
	rw_nac_signer_conf_t conf;
	rw_read_cached_nac_conf(&conf);
	if (conf.bridge_enabled && body != nil && body.length > 0u &&
	    body.length <= RW_NAC_SIGNER_MAX_BODY_BYTES &&
	    !rw_cb_is_open(&g_nac_cb_mu, &g_nac_cb)) {
		NSData *sig = rw_nac_bridge_sign(&conf, body);
		if (sig != nil) {
			rw_cb_ok(&g_nac_cb_mu, &g_nac_cb);
			return sig;
		}
		rw_cb_fail(&g_nac_cb_mu, &g_nac_cb, 2000LL, 15000LL);
	}
	return unixnu_sapd_absinthe_sign(body);
}

static NSString *(*orig_ak_absinthe_sig_req)(id, SEL, NSURLRequest *);
static void (*orig_ak_absinthe_sig_req_comp)(id, SEL, NSURLRequest *, void (^)(NSString *, NSError *));

static NSString *
hook_ak_absinthe_sig_req(id self, SEL _cmd, NSURLRequest *req)
{
	(void)self;
	(void)_cmd;
	NSData *body = (req != nil && req.HTTPBody.length > 0u) ? [req.HTTPBody copy] : [NSData data];
	NSData *sig = unixnu_priority_nac_sign(body);
	return (sig != nil && sig.length > 0u) ? [sig base64EncodedStringWithOptions:0] : nil;
}

static void
hook_ak_absinthe_sig_req_comp(id self, SEL _cmd, NSURLRequest *req, void (^completion)(NSString *, NSError *))
{
	(void)self;
	(void)_cmd;
	if (completion == nil) {
		return;
	}
	NSData *body = (req != nil && req.HTTPBody.length > 0u) ? [req.HTTPBody copy] : [NSData data];
	void (^cb)(NSString *, NSError *) = [completion copy];
	dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
		@autoreleasepool {
			NSData *sig = unixnu_priority_nac_sign(body);
			NSString *b64 = (sig != nil && sig.length > 0u) ? [sig base64EncodedStringWithOptions:0] : nil;
			cb(b64, nil);
		}
	});
}

static void (*orig_ak_srl_sign_req)(id, SEL, NSMutableURLRequest *);
static void (*orig_ak_srl_sign_req_comp)(id, SEL, NSMutableURLRequest *, void (^)(BOOL, NSError *));
static void (*orig_ak_srl_sign_common)(id, SEL, NSMutableURLRequest *);
static void (*orig_rui_load_req)(id, SEL, NSMutableURLRequest *);
static void (*orig_rui_load_req_main)(id, SEL, NSMutableURLRequest *);

static void
unixnu_align_webview_request(NSMutableURLRequest *req)
{
	if (![req isKindOfClass:[NSMutableURLRequest class]] || req.URL == nil) {
		return;
	}
	const char *ustr = req.URL.absoluteString.UTF8String;
	if (ustr == NULL || !rw_url_is_icloud_host(ustr)) {
		return;
	}
	NSDictionary *ani = rw_fetch_anisette_headers_ex(true);
	if (ani == nil) {
		return;
	}
	NSString *md = ani[@"X-Apple-I-MD"];
	NSString *mdm = ani[@"X-Apple-I-MD-M"];
	NSString *lu = ani[@"X-Apple-I-MD-LU"];
	NSString *rinfo = ani[@"X-Apple-I-MD-RINFO"];
	NSString *ci = ani[@"X-Redwood-GSA-Client-Info"];
	NSString *dev = ani[@"X-Redwood-GSA-Device-Id"];
	if ([md isKindOfClass:[NSString class]] && md.length > 0u) [req setValue:md forHTTPHeaderField:@"X-Apple-I-MD"];
	if ([mdm isKindOfClass:[NSString class]] && mdm.length > 0u) [req setValue:mdm forHTTPHeaderField:@"X-Apple-I-MD-M"];
	if ([lu isKindOfClass:[NSString class]] && lu.length > 0u) [req setValue:lu forHTTPHeaderField:@"X-Apple-I-MD-LU"];
	NSString *srl = rw_get_aligned_serial_number();
	if (srl.length >= 8u) [req setValue:srl forHTTPHeaderField:@"X-Apple-I-SRL-NO"];
	if ([rinfo isKindOfClass:[NSString class]] && rinfo.length > 0u) [req setValue:rinfo forHTTPHeaderField:@"X-Apple-I-MD-RINFO"];
	if ([ci isKindOfClass:[NSString class]] && ci.length > 0u) [req setValue:ci forHTTPHeaderField:@"X-MMe-Client-Info"];
	if ([dev isKindOfClass:[NSString class]] && dev.length > 0u) {
		[req setValue:dev forHTTPHeaderField:@"X-Mme-Device-Id"];
		[req setValue:dev forHTTPHeaderField:@"X-Apple-I-Provisioning-Device-Id"];
	}
}

static void
hook_ak_srl_sign_req(id self, SEL _cmd, NSMutableURLRequest *req)
{
	if (orig_ak_srl_sign_req != NULL) {
		orig_ak_srl_sign_req(self, _cmd, req);
	}
	unixnu_align_webview_request(req);
}

static void
hook_ak_srl_sign_req_comp(id self, SEL _cmd, NSMutableURLRequest *req, void (^completion)(BOOL, NSError *))
{
	void (*orig_fn)(id, SEL, NSMutableURLRequest *, void (^)(BOOL, NSError *)) =
	    __atomic_load_n(&orig_ak_srl_sign_req_comp, __ATOMIC_ACQUIRE);
	if (orig_fn != NULL) {
		void (^cb)(BOOL, NSError *) = completion != nil ? [completion copy] : nil;
		orig_fn(self, _cmd, req, ^(BOOL ok, NSError *err) {
			unixnu_align_webview_request(req);
			if (cb != nil) cb(ok, err);
		});
	} else {
		unixnu_align_webview_request(req);
		if (completion != nil) completion(YES, nil);
	}
}

static void
hook_ak_srl_sign_common(id self, SEL _cmd, NSMutableURLRequest *req)
{
	if (orig_ak_srl_sign_common != NULL) {
		orig_ak_srl_sign_common(self, _cmd, req);
	}
	unixnu_align_webview_request(req);
}

static void
hook_rui_load_req(id self, SEL _cmd, NSMutableURLRequest *req)
{
	unixnu_align_webview_request(req);
	if (orig_rui_load_req != NULL) {
		orig_rui_load_req(self, _cmd, req);
	}
}

static void
hook_rui_load_req_main(id self, SEL _cmd, NSMutableURLRequest *req)
{
	unixnu_align_webview_request(req);
	if (orig_rui_load_req_main != NULL) {
		orig_rui_load_req_main(self, _cmd, req);
	}
}

static void (*orig_aa_absinthe_signer_sig)(id, SEL, NSData *, void (^)(NSData *, NSError *));
static void
hook_aa_absinthe_signer_sig(id self, SEL _cmd, NSData *data, void (^completion)(NSData *, NSError *))
{
	void (*orig_fn)(id, SEL, NSData *, void (^)(NSData *, NSError *)) =
	    __atomic_load_n(&orig_aa_absinthe_signer_sig, __ATOMIC_ACQUIRE);
	rw_nac_signer_conf_t conf;
	rw_read_cached_nac_conf(&conf);
	bool diag = conf.diag_enabled || g_store_verbose;
	size_t in_len = [data isKindOfClass:[NSData class]] ? (size_t)data.length : 0u;

	if (conf.bridge_enabled && completion != nil &&
	    [data isKindOfClass:[NSData class]] && in_len > 0u && in_len <= RW_NAC_SIGNER_MAX_BODY_BYTES &&
	    !rw_cb_is_open(&g_nac_cb_mu, &g_nac_cb)) {
		void (^cb)(NSData *, NSError *) = [completion copy];
		NSData *bodyCopy = [data copy];
		rw_nac_signer_conf_t confCopy = conf;
		dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
			@autoreleasepool {
				NSData *outSig = rw_nac_bridge_sign(&confCopy, bodyCopy);
				if (outSig != nil) {
					rw_cb_ok(&g_nac_cb_mu, &g_nac_cb);
					rw_aa_login_diag_append("AAAbsintheBridge", "absinthe_sign",
					    1L, (long)in_len, (int)outSig.length);
					if (diag && __atomic_fetch_add(&g_nac_diag_log_cnt, 1, __ATOMIC_RELAXED) < 16) {
						rw_log("unixnu_auth[%s]: AAAbsintheSigner bridge OK (in_len=%zu out_len=%lu)\n",
						    g_proc, in_len, (unsigned long)outSig.length);
					}
					cb(outSig, nil);
					return;
				}
				rw_cb_fail(&g_nac_cb_mu, &g_nac_cb, 2000LL, 15000LL);
				rw_aa_login_diag_append("AAAbsintheBridge", "absinthe_sign",
				    0L, (long)in_len, 0);
				if (diag && __atomic_fetch_add(&g_nac_diag_log_cnt, 1, __ATOMIC_RELAXED) < 16) {
					rw_log("unixnu_auth[%s]: AAAbsintheSigner bridge unavailable/timeout -> orig fallback (in_len=%zu)\n",
					    g_proc, in_len);
				}
				if (orig_fn != NULL) {
					orig_fn(self, _cmd, bodyCopy, cb);
				} else {
					cb(nil, nil);
				}
			}
		});
		return;
	}

	if (rw_aa_absinthe_signer_should_skip_local(g_proc, rw_anisette_configured_url() != nil,
	        completion != nil, conf.bridge_enabled)) {
		void (^cb)(NSData *, NSError *) = [completion copy];
		NSData *bodyCopy = [data isKindOfClass:[NSData class]] ? [data copy] : [NSData data];
		dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
			@autoreleasepool {
				NSData *sapdSig = unixnu_sapd_absinthe_sign(bodyCopy);
				if (__atomic_fetch_add(&g_nac_diag_log_cnt, 1, __ATOMIC_RELAXED) < 16) {
					unsigned long slen = [sapdSig isKindOfClass:[NSData class]] ? (unsigned long)sapdSig.length : 0UL;
					rw_log("unixnu_auth[%s]: AAAbsintheSigner via sapd (in_len=%zu sig_len=%lu)\n",
					    g_proc, in_len, slen);
				}
				cb(sapdSig, nil);
			}
		});
		return;
	}

	if (diag && completion != nil && orig_fn != NULL) {
		void (^orig_cb)(NSData *, NSError *) = [completion copy];
		orig_fn(self, _cmd, data, ^(NSData *sigOut, NSError *errOut) {
			if (__atomic_fetch_add(&g_nac_diag_log_cnt, 1, __ATOMIC_RELAXED) < 16) {
				const char *edom = (errOut != nil && errOut.domain != nil && errOut.domain.UTF8String != NULL)
				    ? errOut.domain.UTF8String : "none";
				long ecode = errOut != nil ? (long)errOut.code : 0L;
				unsigned long slen = [sigOut isKindOfClass:[NSData class]] ? (unsigned long)sigOut.length : 0UL;
				rw_log("unixnu_auth[%s]: AAAbsintheSigner orig done (in_len=%zu sig_len=%lu err=%s:%ld)\n",
				    g_proc, in_len, slen, edom, ecode);
			}
			orig_cb(sigOut, errOut);
		});
		return;
	}

	if (orig_fn != NULL) {
		orig_fn(self, _cmd, data, completion);
	}
}

/*
 * AppleAccount (Preferences / appleaccountd / accountsd):
 * 23G90 -[AAURLSessionContext _additionalAbsintheHeadersForData:withFlowID:completion:] (0x1b950dfd0)
 * runs in-process static NAC _KxmB0CKvgWt (fails -42184) and its callback (0x1b950e0b8) injects
 * poison header X-MMe-Nas-E: -42184. Caller's completion block_invoke_2 (0x1b950de68) calls
 * dispatch_sync(self->_signingQueue, ...), so invoke completion(nil, nil) asynchronously to
 * guarantee zero deadlock while cleanly omitting X-MMe-Nas-E.
 * When either loopback nac_signer.conf bridge or on-device unixnu-sapd is available in
 * Preferences/appleaccountd/accountsd/ind, allow execution to proceed into hooked
 * -[AAAbsintheSigner signatureForData:completion:] (which signs off the main thread via
 * unixnu-sapd and returns nil instead of falling through to _KxmB0CKvgWt on failure).
 */
static void (*orig_aa_absinthe_hdrs)(id, SEL, id, id, void (^)(NSDictionary *, NSError *));
static uint32_t g_aa_absinthe_log_cnt = 0;

static void
hook_aa_absinthe_hdrs(id self, SEL _cmd, id data, id flowID, void (^completion)(NSDictionary *, NSError *))
{
	bool nac_bridge_active = false;
	bool sapd_active = false;
	if (rw_proc_wants_nac_signer_hooks(g_proc)) {
		rw_nac_signer_conf_t nac_conf;
		rw_read_cached_nac_conf(&nac_conf);
		nac_bridge_active = nac_conf.bridge_enabled;
		if (!nac_bridge_active &&
		    !rw_cb_is_open(&g_sapd_nac_cb_mu, &g_sapd_nac_cb) &&
		    !rw_cb_is_open(&g_sapd_port_mu, &g_sapd_port_cb)) {
			/* Never probe loopback sockets synchronously on the main thread;
			 * hooked AAAbsintheSigner dispatches unixnu_sapd_absinthe_sign()
			 * asynchronously and returns nil (never -42184) if sapd is down. */
			sapd_active = rw_is_main_thread() ? true : rw_sapd_probe_ready();
		}
	}
	if (rw_aa_should_skip_absinthe_ex(rw_anisette_configured_url() != nil, completion != nil,
	        nac_bridge_active || sapd_active)) {
		if (__atomic_fetch_add(&g_aa_absinthe_log_cnt, 1, __ATOMIC_RELAXED) < 4) {
			rw_log("unixnu_auth[%s]: AAURLSessionContext skip local Absinthe (omit X-MMe-Nas-E)\n",
			    g_proc);
		}
		void (^cb)(NSDictionary *, NSError *) = [completion copy];
		dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
			cb(nil, nil);
		});
		return;
	}
	if (orig_aa_absinthe_hdrs != NULL) {
		orig_aa_absinthe_hdrs(self, _cmd, data, flowID, completion);
	}
}

/*
 * Zero-PII observer for 23G90 -[AALoginAccountResponse _parseResponse:responseBody:]
 * (0x1b94f95fc: (NSInteger httpStatus, NSDictionary *responseBody) -> void).
 * Records only allowlisted endpoint label, HTTP status, numeric plist status, and
 * whether loopback NAC bridge is configured; never reads or logs credentials/PII.
 */
static void (*orig_aa_login_acct_parse)(id, SEL, NSInteger, id);
static void
hook_aa_login_acct_parse(id self, SEL _cmd, NSInteger httpStatus, id responseBody)
{
	void (*orig_fn)(id, SEL, NSInteger, id) =
	    __atomic_load_n(&orig_aa_login_acct_parse, __ATOMIC_ACQUIRE);
	if (orig_fn != NULL) {
		orig_fn(self, _cmd, httpStatus, responseBody);
	}
	if (!rw_proc_wants_nac_signer_hooks(g_proc) || self == nil) {
		return;
	}
	const char *ep = "signin_v2_login";
	SEL hrSel = sel_registerName("httpResponse");
	if ([self respondsToSelector:hrSel]) {
		id hrObj = ((id (*)(id, SEL))objc_msgSend)(self, hrSel);
		if ([hrObj isKindOfClass:[NSHTTPURLResponse class]]) {
			NSString *u = [(NSHTTPURLResponse *)hrObj URL].absoluteString;
			if (u != nil && u.UTF8String != NULL) {
				ep = rw_aa_login_safe_endpoint(u.UTF8String);
			}
		}
	}
	long plistSt = -9999L;
	SEL stSel = sel_registerName("status");
	if ([self respondsToSelector:stSel]) {
		id stObj = ((id (*)(id, SEL))objc_msgSend)(self, stSel);
		if ([stObj respondsToSelector:@selector(integerValue)]) {
			plistSt = (long)[stObj integerValue];
		}
	}
	if (plistSt == -9999L && [responseBody isKindOfClass:[NSDictionary class]]) {
		NSDictionary *rb = (NSDictionary *)responseBody;
		id altSt = rb[@"status"];
		if (altSt == nil) {
			altSt = rb[@"errorCode"];
		}
		if (altSt == nil) {
			altSt = rb[@"error"];
		}
		if ([altSt respondsToSelector:@selector(integerValue)]) {
			plistSt = (long)[altSt integerValue];
		}
	}
	rw_nac_signer_conf_t nac_conf;
	rw_read_cached_nac_conf(&nac_conf);
	rw_aa_login_diag_append("AALoginAccountResp", ep, (long)httpStatus, plistSt,
	    nac_conf.bridge_enabled ? 1 : 0);
}

/*
 * AppleAccount PET->iCloud token-exchange GSA/ADI identity alignment (strictly
 * accountsd / appleaccountd / Preferences + exact setup.icloud.com
 * /setup/iosbuddy/loginDelegates and /setup/signin/v2/login):
 * akd mints the GSA PET on gsa.apple.com using redwood_anisetted's ADI identity
 * (X-Redwood-GSA-Client-Info + X-Redwood-GSA-Device-Id + X-Apple-I-MD*). Aligning
 * ONLY these two token-exchange requests keeps all other setup.icloud.com,
 * AppStore, appstored, and cloudd traffic 100% native iOS.
 */
static NSString *rw_dd_collect_safe_key_csv(NSArray *keys, bool (*filter_fn)(const char *));

static bool
rw_align_aa_body_plist_dict(NSMutableDictionary *md, NSString *didStr, NSString *srlStr, int depth)
{
	if (md == nil || depth > 4) {
		return false;
	}
	bool changed = false;
	NSArray *keys = [md allKeys];
	for (id k in keys) {
		if (![k isKindOfClass:[NSString class]]) {
			continue;
		}
		NSString *ks = (NSString *)k;
		id val = md[ks];
		if ([val isKindOfClass:[NSString class]]) {
			if (didStr.length > 0 &&
			    ([ks caseInsensitiveCompare:@"udid"] == NSOrderedSame ||
			     [ks caseInsensitiveCompare:@"deviceUDID"] == NSOrderedSame ||
			     [ks caseInsensitiveCompare:@"device-udid"] == NSOrderedSame)) {
				if (![(NSString *)val isEqualToString:didStr]) {
					md[ks] = didStr;
					changed = true;
				}
			} else if (srlStr.length >= 8u &&
			           ([ks caseInsensitiveCompare:@"serialNumber"] == NSOrderedSame ||
			            [ks caseInsensitiveCompare:@"serial-number"] == NSOrderedSame)) {
				if (![(NSString *)val isEqualToString:srlStr]) {
					md[ks] = srlStr;
					changed = true;
				}
			}
		} else if ([val isKindOfClass:[NSMutableDictionary class]]) {
			if (rw_align_aa_body_plist_dict((NSMutableDictionary *)val, didStr, srlStr, depth + 1)) {
				changed = true;
			}
		}
	}
	return changed;
}

static id
rw_align_aa_token_exchange_req(id reqObj, const char *hookTag)
{
	if (reqObj == nil || !rw_proc_wants_aa_login_delegates_align(g_proc) ||
	    rw_anisette_configured_url() == nil || ![reqObj isKindOfClass:[NSURLRequest class]]) {
		return reqObj;
	}
	NSString *reqUrlStr = [(NSURLRequest *)reqObj URL].absoluteString;
	if (reqUrlStr == nil || !rw_url_is_aa_token_exchange(reqUrlStr.UTF8String)) {
		return reqObj;
	}
	NSDictionary *hdrs = rw_fetch_anisette_headers_ex(true);
	id ciObj = hdrs[@"X-Redwood-GSA-Client-Info"];
	id didObj = hdrs[@"X-Redwood-GSA-Device-Id"];
	id luObj = hdrs[@"X-Apple-I-MD-LU"];
	id mdObj = hdrs[@"X-Apple-I-MD"];
	id mdmObj = hdrs[@"X-Apple-I-MD-M"];
	if (![ciObj isKindOfClass:[NSString class]] || [(NSString *)ciObj length] == 0 ||
	    ![didObj isKindOfClass:[NSString class]] || [(NSString *)didObj length] == 0) {
		rw_gsa_diag_append(hookTag, reqUrlStr.UTF8String, NULL, 0, 0);
		return reqObj;
	}
	NSMutableURLRequest *mreq = [reqObj isKindOfClass:[NSMutableURLRequest class]]
	    ? (NSMutableURLRequest *)reqObj
	    : [(NSURLRequest *)reqObj mutableCopy];
	if (mreq == nil) {
		return reqObj;
	}
	[mreq setValue:(NSString *)ciObj forHTTPHeaderField:@"X-MMe-Client-Info"];
	[mreq setValue:(NSString *)didObj forHTTPHeaderField:@"X-Mme-Device-Id"];
	[mreq setValue:(NSString *)didObj forHTTPHeaderField:@"Device-UDID"];
	[mreq setValue:(NSString *)didObj forHTTPHeaderField:@"X-Apple-I-Provisioning-Device-Id"];
	if ([mreq valueForHTTPHeaderField:@"X-Client-UDID"] != nil) {
		[mreq setValue:(NSString *)didObj forHTTPHeaderField:@"X-Client-UDID"];
	}
	if ([mreq valueForHTTPHeaderField:@"X-Apple-Device-Id"] != nil) {
		[mreq setValue:(NSString *)didObj forHTTPHeaderField:@"X-Apple-Device-Id"];
	}
	if ([luObj isKindOfClass:[NSString class]] && [(NSString *)luObj length] > 0) {
		[mreq setValue:(NSString *)luObj forHTTPHeaderField:@"X-Apple-I-MD-LU"];
	}
	NSString *srlStr = rw_get_aligned_serial_number();
	if (srlStr.length >= 8u) {
		[mreq setValue:srlStr forHTTPHeaderField:@"X-Apple-I-SRL-NO"];
	}
	if ([mdObj isKindOfClass:[NSString class]] && [(NSString *)mdObj length] > 0 &&
	    [mdmObj isKindOfClass:[NSString class]] && [(NSString *)mdmObj length] > 0) {
		[mreq setValue:(NSString *)mdObj forHTTPHeaderField:@"X-Apple-MD"];
		[mreq setValue:(NSString *)mdmObj forHTTPHeaderField:@"X-Apple-MD-M"];
	}
	NSData *origBody = mreq.HTTPBody;
	if (origBody.length > 0 && origBody.length <= 65536u) {
		NSPropertyListFormat plFmt = NSPropertyListXMLFormat_v1_0;
		id plObj = [NSPropertyListSerialization propertyListWithData:origBody
		                                                     options:NSPropertyListMutableContainersAndLeaves
		                                                      format:&plFmt
		                                                       error:nil];
		if ([plObj isKindOfClass:[NSMutableDictionary class]]) {
			NSMutableDictionary *root = (NSMutableDictionary *)plObj;
			bool bodyChanged = rw_align_aa_body_plist_dict(root, (NSString *)didObj, srlStr, 0);
			if (bodyChanged) {
				NSData *newBody = [NSPropertyListSerialization dataWithPropertyList:root
				                                                             format:plFmt
				                                                            options:0
				                                                              error:nil];
				if (newBody.length > 0) {
					mreq.HTTPBody = newBody;
				}
			}
			NSString *topKeys = rw_dd_collect_safe_key_csv([root allKeys], NULL);
			id delObj = root[@"delegates"];
			NSString *delKeys = [delObj isKindOfClass:[NSDictionary class]]
			    ? rw_dd_collect_safe_key_csv([(NSDictionary *)delObj allKeys], NULL) : nil;
			char bdiag[240];
			snprintf(bdiag, sizeof(bdiag), "tag=%s changed=%d len=%lu keys=%.80s dels=%.80s",
			    hookTag ? hookTag : "?", bodyChanged ? 1 : 0, (unsigned long)mreq.HTTPBody.length,
			    topKeys.UTF8String ? topKeys.UTF8String : "none",
			    delKeys.UTF8String ? delKeys.UTF8String : "none");
			rw_aa_raw_diag_append("AATokenExchBody", bdiag);
		}
	}
	rw_gsa_diag_append(hookTag, reqUrlStr.UTF8String, NULL, 0, 1);
	return mreq;
}

static id (*orig_aa_base_req_url_req)(id, SEL);
static id
hook_aa_base_req_url_req(id self, SEL _cmd)
{
	id (*orig_fn)(id, SEL) = __atomic_load_n(&orig_aa_base_req_url_req, __ATOMIC_ACQUIRE);
	id reqObj = orig_fn != NULL ? orig_fn(self, _cmd) : nil;
	if (reqObj == nil || !rw_proc_wants_icloud_identity_align(g_proc) ||
	    rw_anisette_configured_url() == nil || ![reqObj isKindOfClass:[NSURLRequest class]]) {
		return reqObj;
	}
	NSString *reqUrlStr = [(NSURLRequest *)reqObj URL].absoluteString;
	if (reqUrlStr == nil || !rw_url_is_icloud_host(reqUrlStr.UTF8String)) {
		return reqObj;
	}
	NSMutableURLRequest *mreq = [reqObj isKindOfClass:[NSMutableURLRequest class]]
	    ? (NSMutableURLRequest *)reqObj
	    : [(NSURLRequest *)reqObj mutableCopy];
	if (mreq == nil) {
		return reqObj;
	}
	rw_apply_gsa_identity_to_mreq(mreq, nil, "AAReqAlign");
	return mreq;
}

static void (*orig_aa_add_devid_hdr)(id, SEL);
static void
hook_aa_add_devid_hdr(id self, SEL _cmd)
{
	void (*orig_fn)(id, SEL) = __atomic_load_n(&orig_aa_add_devid_hdr, __ATOMIC_ACQUIRE);
	if (orig_fn != NULL) {
		orig_fn(self, _cmd);
	}
	if (rw_proc_wants_icloud_identity_align(g_proc) &&
	    rw_anisette_configured_url() != nil && [self isKindOfClass:[NSMutableURLRequest class]]) {
		rw_apply_gsa_identity_to_mreq((NSMutableURLRequest *)self, nil, "aa_addDeviceID");
	}
}

static id (*orig_aa_login_delegates_url_req)(id, SEL);
static id
hook_aa_login_delegates_url_req(id self, SEL _cmd)
{
	id (*orig_fn)(id, SEL) = __atomic_load_n(&orig_aa_login_delegates_url_req, __ATOMIC_ACQUIRE);
	id reqObj = orig_fn != NULL ? orig_fn(self, _cmd) : nil;
	return rw_align_aa_token_exchange_req(reqObj, "AALoginDelegatesReq");
}

static id (*orig_aa_login_acct_url_req)(id, SEL);
static id
hook_aa_login_acct_url_req(id self, SEL _cmd)
{
	id (*orig_fn)(id, SEL) = __atomic_load_n(&orig_aa_login_acct_url_req, __ATOMIC_ACQUIRE);
	id reqObj = orig_fn != NULL ? orig_fn(self, _cmd) : nil;
	return rw_align_aa_token_exchange_req(reqObj, "AALoginAccountReq");
}

static id
rw_dict_get_key_ci(NSDictionary *dict, NSString *key)
{
	if (dict == nil || key == nil) {
		return nil;
	}
	id direct = dict[key];
	if (direct != nil) {
		return direct;
	}
	for (id ek in dict) {
		if ([ek isKindOfClass:[NSString class]] &&
		    [(NSString *)ek caseInsensitiveCompare:key] == NSOrderedSame) {
			return dict[ek];
		}
	}
	return nil;
}

/*
 * Verified 23G90 ABI (0x1b950e41c / 0x1b950e67c):
 * -[AAURLSessionContext URLSession:task:getAppleIDHeadersForResponse:completionHandler:]
 * completionHandler is void (^)(BOOL shouldRetry, NSDictionary *headers).
 */
static void (*orig_aa_ctx_appleid_hdrs)(id, SEL, id, id, id, void (^)(BOOL, NSDictionary *));
static void
hook_aa_ctx_appleid_hdrs(id self, SEL _cmd, id session, id task, id response,
    void (^completionHandler)(BOOL, NSDictionary *))
{
	void (*orig_fn)(id, SEL, id, id, id, void (^)(BOOL, NSDictionary *)) =
	    __atomic_load_n(&orig_aa_ctx_appleid_hdrs, __ATOMIC_ACQUIRE);
	if (orig_fn == NULL) {
		if (completionHandler != nil) {
			completionHandler(NO, nil);
		}
		return;
	}
	NSString *taskUrlStr = nil;
	bool hasClientUdid = false;
	int reqHasAuth = 0;
	int reqHasMd = 0;
	unsigned long reqBodyLen = 0UL;
	if (rw_proc_wants_icloud_identity_align(g_proc) &&
	    rw_anisette_configured_url() != nil && completionHandler != nil && task != nil) {
		id req = nil;
		if ([task respondsToSelector:@selector(currentRequest)]) {
			req = ((id (*)(id, SEL))objc_msgSend)(task, @selector(currentRequest));
		}
		if (req == nil && [task respondsToSelector:@selector(originalRequest)]) {
			req = ((id (*)(id, SEL))objc_msgSend)(task, @selector(originalRequest));
		}
		if ([req isKindOfClass:[NSURLRequest class]]) {
			NSURLRequest *ureq = (NSURLRequest *)req;
			taskUrlStr = ureq.URL.absoluteString;
			hasClientUdid = ([ureq valueForHTTPHeaderField:@"X-Client-UDID"] != nil);
			NSString *authHdr = [ureq valueForHTTPHeaderField:@"Authorization"];
			reqHasAuth = (authHdr != nil && authHdr.length > 0) ? 1 : 0;
			NSString *mdHdr = [ureq valueForHTTPHeaderField:@"X-Apple-MD"];
			reqHasMd = (mdHdr != nil && mdHdr.length > 0) ? 1 : 0;
			reqBodyLen = (unsigned long)ureq.HTTPBody.length;
		}
	}
	if (taskUrlStr == nil || !rw_url_is_icloud_host(taskUrlStr.UTF8String)) {
		orig_fn(self, _cmd, session, task, response, completionHandler);
		return;
	}
	void (^cb)(BOOL, NSDictionary *) = [completionHandler copy];
	NSString *urlCopy = [taskUrlStr copy];
	orig_fn(self, _cmd, session, task, response, ^(BOOL shouldRetry, NSDictionary *hdrsIn) {
		if (shouldRetry) {
			NSString *gsaCi = nil;
			NSString *gsaDevId = nil;
			NSString *gsaLu = nil;
			if (rw_get_cached_gsa_identity(&gsaCi, &gsaDevId, &gsaLu) &&
			    gsaCi.length > 0 && gsaDevId.length > 0) {
				NSMutableDictionary *m = [hdrsIn isKindOfClass:[NSDictionary class]]
				    ? [hdrsIn mutableCopy]
				    : [NSMutableDictionary dictionaryWithCapacity:10];
				int hadDevId = (rw_dict_get_key_ci(m, @"X-Apple-Device-Id") != nil) ? 1 : 0;
				id srlObj = rw_dict_get_key_ci(m, @"X-Apple-I-SRL-NO");
				unsigned long srlLen = [srlObj isKindOfClass:[NSString class]]
				    ? (unsigned long)[(NSString *)srlObj length] : 0UL;
				int hasNas = (rw_dict_get_key_ci(m, @"X-MMe-Nas-Qualify") != nil) ? 1 : 0;
				int hasNasE = (rw_dict_get_key_ci(m, @"X-MMe-Nas-E") != nil) ? 1 : 0;
				int hasImd = (rw_dict_get_key_ci(m, @"X-Apple-I-MD") != nil &&
				    rw_dict_get_key_ci(m, @"X-Apple-I-MD-M") != nil) ? 1 : 0;
				int hasRinfo = (rw_dict_get_key_ci(m, @"X-Apple-I-MD-RINFO") != nil) ? 1 : 0;

				rw_dict_set_key_ci(m, @"X-MMe-Client-Info", gsaCi);
				rw_dict_set_key_ci(m, @"X-Mme-Device-Id", gsaDevId);
				rw_dict_set_key_ci(m, @"Device-UDID", gsaDevId);
				rw_dict_set_key_ci(m, @"X-Apple-I-Provisioning-Device-Id", gsaDevId);
				if (hadDevId || rw_url_is_icloud_host(urlCopy.UTF8String)) {
					rw_dict_set_key_ci(m, @"X-Apple-Device-Id", gsaDevId);
				}
				if (hasClientUdid) {
					rw_dict_set_key_ci(m, @"X-Client-UDID", gsaDevId);
				}
				if (gsaLu.length > 0) {
					rw_dict_set_key_ci(m, @"X-Apple-I-MD-LU", gsaLu);
				}
				NSString *gsaSrl = rw_get_aligned_serial_number();
				if (gsaSrl.length >= 8u) {
					rw_dict_set_key_ci(m, @"X-Apple-I-SRL-NO", gsaSrl);
					srlLen = (unsigned long)gsaSrl.length;
				}
				if (rw_url_is_aa_token_exchange(urlCopy.UTF8String) ||
				    __atomic_fetch_add(&g_icloud_align_log_cnt, 1u, __ATOMIC_RELAXED) < 20u) {
					rw_gsa_diag_append("AAURLSessionCtx", urlCopy.UTF8String, NULL, 0, 1);
				}
				if (rw_url_is_aa_signin_login(urlCopy.UTF8String) ||
				    rw_url_is_aa_login_or_create(urlCopy.UTF8String)) {
					char wbuf[224];
					snprintf(wbuf, sizeof(wbuf),
					    "ep=%s auth=%d md=%d imd=%d rinfo=%d nas=%d nas_e=%d had_devid=%d srl_len=%lu body=%lu",
					    rw_aa_login_safe_endpoint(urlCopy.UTF8String),
					    reqHasAuth, reqHasMd, hasImd, hasRinfo,
					    hasNas, hasNasE, hadDevId, srlLen, reqBodyLen);
					rw_aa_raw_diag_append("AATokenExchWire", wbuf);
				}
				cb(shouldRetry, [m copy]);
				return;
			}
			rw_gsa_diag_append("AAURLSessionCtx", urlCopy.UTF8String, NULL, 0, 0);
		}
		cb(shouldRetry, hdrsIn);
	});
}

/*
 * Extract strictly zero-PII com.apple.mobileme sub-status & token lengths/FNV24 fingerprints
 * from AALoginDelegatesResponse / AALoginAccountResponse responseDictionary.
 */
static void
rw_aa_extract_mm_token_diag(NSDictionary *rd, long *mmStOut,
    unsigned long *mmLenOut, uint32_t *mmH6Out,
    unsigned long *ckLenOut, uint32_t *ckH6Out)
{
	*mmStOut = -9999L;
	*mmLenOut = 0UL;
	*mmH6Out = 0u;
	*ckLenOut = 0UL;
	*ckH6Out = 0u;
	if (![rd isKindOfClass:[NSDictionary class]]) {
		return;
	}
	id dels = rd[@"delegates"];
	id mmObj = [dels isKindOfClass:[NSDictionary class]]
	    ? ((NSDictionary *)dels)[@"com.apple.mobileme"] : nil;
	if (![mmObj isKindOfClass:[NSDictionary class]]) {
		return;
	}
	NSDictionary *mm = (NSDictionary *)mmObj;
	id stObj = mm[@"status"];
	if ([stObj respondsToSelector:@selector(integerValue)]) {
		*mmStOut = (long)[stObj integerValue];
	}
	id sdObj = mm[@"service-data"];
	id tokObj = [sdObj isKindOfClass:[NSDictionary class]]
	    ? ((NSDictionary *)sdObj)[@"tokens"] : nil;
	if (![tokObj isKindOfClass:[NSDictionary class]]) {
		tokObj = mm[@"tokens"];
	}
	if (![tokObj isKindOfClass:[NSDictionary class]]) {
		return;
	}
	NSDictionary *toks = (NSDictionary *)tokObj;
	id mmeTok = toks[@"mmeAuthToken"];
	if ([mmeTok isKindOfClass:[NSString class]] && [(NSString *)mmeTok UTF8String] != NULL) {
		const char *s = [(NSString *)mmeTok UTF8String];
		size_t n = strlen(s);
		*mmLenOut = (unsigned long)n;
		*mmH6Out = rw_diag_fnv24(s, n);
	}
	id ckTok = toks[@"cloudKitToken"];
	if ([ckTok isKindOfClass:[NSString class]] && [(NSString *)ckTok UTF8String] != NULL) {
		const char *s = [(NSString *)ckTok UTF8String];
		size_t n = strlen(s);
		*ckLenOut = (unsigned long)n;
		*ckH6Out = rw_diag_fnv24(s, n);
	}
}

static void (*orig_aa_set_auth_token)(id, SEL, id);
static uint32_t g_aa_set_tok_cnt = 0u;
static void
hook_aa_set_auth_token(id self, SEL _cmd, id token)
{
	void (*orig_fn)(id, SEL, id) = __atomic_load_n(&orig_aa_set_auth_token, __ATOMIC_ACQUIRE);
	if (rw_proc_wants_aa_login_delegates_align(g_proc) &&
	    __atomic_fetch_add(&g_aa_set_tok_cnt, 1u, __ATOMIC_RELAXED) < 48u) {
		unsigned long tlen = 0UL;
		uint32_t th6 = 0u;
		if ([token isKindOfClass:[NSString class]] && [(NSString *)token UTF8String] != NULL) {
			const char *s = [(NSString *)token UTF8String];
			size_t n = strlen(s);
			tlen = (unsigned long)n;
			th6 = rw_diag_fnv24(s, n);
		}
		char buf[96];
		snprintf(buf, sizeof(buf), "len=%lu h6=%06x", tlen, th6);
		rw_aa_raw_diag_append("AASetAuthToken", buf);
	}
	if (orig_fn != NULL) {
		orig_fn(self, _cmd, token);
	}
}

static id (*orig_aa_get_auth_token)(id, SEL);
static uint64_t g_aa_get_tok_last = UINT64_MAX;
static id
hook_aa_get_auth_token(id self, SEL _cmd)
{
	id (*orig_fn)(id, SEL) = __atomic_load_n(&orig_aa_get_auth_token, __ATOMIC_ACQUIRE);
	id ret = orig_fn != NULL ? orig_fn(self, _cmd) : nil;
	if (rw_proc_wants_aa_login_delegates_align(g_proc)) {
		unsigned long tlen = 0UL;
		uint32_t th6 = 0u;
		if ([ret isKindOfClass:[NSString class]] && [(NSString *)ret UTF8String] != NULL) {
			const char *s = [(NSString *)ret UTF8String];
			size_t n = strlen(s);
			tlen = (unsigned long)n;
			th6 = rw_diag_fnv24(s, n);
		}
		uint64_t sig = (((uint64_t)tlen) << 24) | (uint64_t)th6;
		if (__atomic_exchange_n(&g_aa_get_tok_last, sig, __ATOMIC_RELAXED) != sig) {
			char buf[96];
			snprintf(buf, sizeof(buf), "len=%lu h6=%06x", tlen, th6);
			rw_aa_raw_diag_append("AAGetAuthToken", buf);
		}
	}
	return ret;
}

static uint32_t g_aa_http401_cnt = 0u;
static uint32_t g_aa_http200_cnt = 0u;

/*
 * ARC-safe zero-PII observer for 23G90 -[AAResponse initWithHTTPResponse:data:mediaType:]
 * (0x1b951bdb8): records ONLY HTTP status, numeric plist status, safe plist key names,
 * irreversible 24-bit token fingerprints, and strictly sanitized error text.
 */
typedef id (*rw_aa_resp_init_media_fn_t)(__attribute__((ns_consumed)) id, SEL, id, id, id)
    __attribute__((ns_returns_retained));
static rw_aa_resp_init_media_fn_t orig_aa_resp_init_media = NULL;

__attribute__((ns_returns_retained))
static id
hook_aa_resp_init_media(__attribute__((ns_consumed)) id self, SEL _cmd,
    id httpResponse, id data, id mediaType)
{
	rw_aa_resp_init_media_fn_t orig_fn =
	    __atomic_load_n(&orig_aa_resp_init_media, __ATOMIC_ACQUIRE);
	if (orig_fn == NULL) {
		return nil;
	}
	id ret = orig_fn(self, _cmd, httpResponse, data, mediaType);
	if (ret != nil && rw_proc_wants_aa_login_delegates_align(g_proc) &&
	    [httpResponse isKindOfClass:[NSHTTPURLResponse class]]) {
		NSHTTPURLResponse *hr = (NSHTTPURLResponse *)httpResponse;
		NSString *u = hr.URL.absoluteString;
		SEL rdSel = sel_registerName("responseDictionary");
		id rdObj = [ret respondsToSelector:rdSel]
		    ? ((id (*)(id, SEL))objc_msgSend)(ret, rdSel) : nil;
		if (u != nil && rw_url_is_aa_login_delegates(u.UTF8String)) {
			long httpSt = (long)hr.statusCode;
			long plistSt = -9999L;
			int mmOk = -1;
			SEL stSel = sel_registerName("status");
			if ([ret respondsToSelector:stSel]) {
				id stObj = ((id (*)(id, SEL))objc_msgSend)(ret, stSel);
				if ([stObj respondsToSelector:@selector(integerValue)]) {
					plistSt = (long)[stObj integerValue];
				}
			}
			SEL rpSel = sel_registerName("responseParametersForServiceIdentifier:");
			if ([ret respondsToSelector:rpSel]) {
				id mmDict = ((id (*)(id, SEL, id))objc_msgSend)(ret, rpSel, @"com.apple.mobileme");
				if ([mmDict isKindOfClass:[NSDictionary class]]) {
					id mmSt = [(NSDictionary *)mmDict objectForKey:@"status"];
					if ([mmSt respondsToSelector:@selector(integerValue)]) {
						mmOk = ([(id)mmSt integerValue] == 0) ? 1 : 0;
					}
				}
			}
			rw_aa_delegates_diag_append(httpSt, plistSt, mmOk);
			long mmSt2 = -9999L;
			unsigned long mmLen = 0UL, ckLen = 0UL;
			uint32_t mmH6 = 0u, ckH6 = 0u;
			rw_aa_extract_mm_token_diag([rdObj isKindOfClass:[NSDictionary class]] ? (NSDictionary *)rdObj : nil,
			    &mmSt2, &mmLen, &mmH6, &ckLen, &ckH6);
			char tbuf[160];
			snprintf(tbuf, sizeof(tbuf), "ep=loginDelegates mm_st=%ld mm_len=%lu mm_h6=%06x ck_len=%lu ck_h6=%06x",
			    mmSt2, mmLen, mmH6, ckLen, ckH6);
			rw_aa_raw_diag_append("AATokenExchTokens", tbuf);
		} else if (u != nil && (rw_url_is_aa_signin_login(u.UTF8String) ||
		    rw_url_is_aa_login_or_create(u.UTF8String))) {
			long httpSt = (long)hr.statusCode;
			unsigned long dlen = [data isKindOfClass:[NSData class]]
			    ? (unsigned long)[(NSData *)data length] : 0UL;
			char ctBuf[40] = "none";
			NSString *ctStr = [hr valueForHTTPHeaderField:@"Content-Type"];
			if ([ctStr isKindOfClass:[NSString class]] && ctStr.UTF8String != NULL) {
				const char *cs = ctStr.UTF8String;
				size_t cl = strcspn(cs, "; \t\r\n");
				rw_aa_sanitize_diag_text(cs, cl, ctBuf, sizeof(ctBuf));
			}
			char keysBuf[96] = "none";
			char msgBuf[112] = "none";
			if ([rdObj isKindOfClass:[NSDictionary class]]) {
				NSDictionary *rd = (NSDictionary *)rdObj;
				size_t kp = 0u;
				keysBuf[0] = '\0';
				for (id k in rd) {
					if (![k isKindOfClass:[NSString class]]) {
						continue;
					}
					const char *ks = [(NSString *)k UTF8String];
					if (ks == NULL) {
						continue;
					}
					char sk[32];
					rw_aa_sanitize_diag_text(ks, strlen(ks), sk, sizeof(sk));
					if (sk[0] == '\0') {
						continue;
					}
					int wn = snprintf(keysBuf + kp, sizeof(keysBuf) - kp, "%s%s",
					    kp > 0u ? "," : "", sk);
					if (wn <= 0 || kp + (size_t)wn >= sizeof(keysBuf) - 1u) {
						break;
					}
					kp += (size_t)wn;
				}
				if (keysBuf[0] == '\0') {
					strlcpy(keysBuf, "empty", sizeof(keysBuf));
				}
				static NSString *const kMsgKeys[] = {
					@"status-message", @"localizedError", @"errorMessage",
					@"message", @"error", @"title",
				};
				for (size_t mi = 0u; mi < sizeof(kMsgKeys) / sizeof(kMsgKeys[0]); mi++) {
					id mv = rd[kMsgKeys[mi]];
					if ([mv isKindOfClass:[NSString class]] && [(NSString *)mv UTF8String] != NULL) {
						const char *ms = [(NSString *)mv UTF8String];
						rw_aa_sanitize_diag_text(ms, strlen(ms), msgBuf, sizeof(msgBuf));
						if (msgBuf[0] != '\0') {
							break;
						}
					}
				}
			}
			if (strcmp(msgBuf, "none") == 0 && httpSt != 200L &&
			    [data isKindOfClass:[NSData class]] && dlen > 0UL) {
				NSData *nd = (NSData *)data;
				size_t scanLen = (size_t)(dlen > 512UL ? 512UL : dlen);
				rw_aa_sanitize_diag_text((const char *)nd.bytes, scanLen, msgBuf, sizeof(msgBuf));
				if (msgBuf[0] == '\0') {
					strlcpy(msgBuf, "binary", sizeof(msgBuf));
				}
			}
			long mmSt2 = -9999L;
			unsigned long mmLen = 0UL, ckLen = 0UL;
			uint32_t mmH6 = 0u, ckH6 = 0u;
			rw_aa_extract_mm_token_diag([rdObj isKindOfClass:[NSDictionary class]] ? (NSDictionary *)rdObj : nil,
			    &mmSt2, &mmLen, &mmH6, &ckLen, &ckH6);
			char rbuf[352];
			snprintf(rbuf, sizeof(rbuf),
			    "ep=%s http=%ld bytes=%lu ct=%s keys=%s mm_st=%ld mm_len=%lu mm_h6=%06x ck_len=%lu ck_h6=%06x msg=%s",
			    rw_aa_login_safe_endpoint(u.UTF8String),
			    httpSt, dlen, ctBuf, keysBuf, mmSt2, mmLen, mmH6, ckLen, ckH6, msgBuf);
			rw_aa_raw_diag_append("AATokenExchResp", rbuf);
		} else if (u != nil && (long)hr.statusCode == 401L &&
		    strstr(u.UTF8String, "icloud.com") != NULL &&
		    __atomic_fetch_add(&g_aa_http401_cnt, 1u, __ATOMIC_RELAXED) < 24u) {
			char safePath[96] = "other";
			rw_gsa_format_safe_path(u.UTF8String, safePath, sizeof(safePath));
			char msgBuf[96] = "none";
			unsigned long dlen = [data isKindOfClass:[NSData class]]
			    ? (unsigned long)[(NSData *)data length] : 0UL;
			if ([rdObj isKindOfClass:[NSDictionary class]]) {
				NSDictionary *rd = (NSDictionary *)rdObj;
				id mv = rd[@"status-message"] ?: rd[@"localizedError"] ?: rd[@"errorMessage"] ?: rd[@"error"];
				if ([mv isKindOfClass:[NSString class]] && [(NSString *)mv UTF8String] != NULL) {
					rw_aa_sanitize_diag_text([(NSString *)mv UTF8String],
					    strlen([(NSString *)mv UTF8String]), msgBuf, sizeof(msgBuf));
				}
			}
			char ebuf[256];
			snprintf(ebuf, sizeof(ebuf), "path=%s bytes=%lu msg=%s", safePath, dlen, msgBuf);
			rw_aa_raw_diag_append("AAHttp401", ebuf);
		} else if (u != nil && (long)hr.statusCode == 200L &&
		    rw_url_is_icloud_host(u.UTF8String) &&
		    __atomic_fetch_add(&g_aa_http200_cnt, 1u, __ATOMIC_RELAXED) < 16u) {
			char safePath[96] = "other";
			rw_gsa_format_safe_path(u.UTF8String, safePath, sizeof(safePath));
			unsigned long dlen = [data isKindOfClass:[NSData class]]
			    ? (unsigned long)[(NSData *)data length] : 0UL;
			char ebuf[192];
			snprintf(ebuf, sizeof(ebuf), "path=%s bytes=%lu", safePath, dlen);
			rw_aa_raw_diag_append("AAHttp200", ebuf);
		}
	}
	return ret;
}

static volatile int g_passd_all_done = 0;
static volatile int g_pref_all_done = 0;
static volatile int g_akd_all_done = 0;
static bool g_wants_vfx = false;

static void
install_ios27_webview_and_ak_absinthe_hooks(void)
{
	static int done_ak_abs = 0;
	static int done_ak_srl = 0;
	static int done_rui = 0;
	if (!done_ak_abs && objc_getClass("AKAbsintheSigner") != Nil) {
		int c = 0;
		c += rw_hook_method("AKAbsintheSigner", "signatureForURLRequest:", false,
		    (IMP)hook_ak_absinthe_sig_req, (IMP *)&orig_ak_absinthe_sig_req) ? 1 : 0;
		c += rw_hook_method("AKAbsintheSigner", "signatureForURLRequest:completionHandler:", false,
		    (IMP)hook_ak_absinthe_sig_req_comp, (IMP *)&orig_ak_absinthe_sig_req_comp) ? 1 : 0;
		if (c > 0) {
			done_ak_abs = 1;
			rw_record_boot_hooks(RW_GRP_AA, c);
		}
	}
	if (!done_ak_srl && objc_getClass("AKAppleIDServerResourceLoadDelegate") != Nil) {
		int c = 0;
		c += rw_hook_method("AKAppleIDServerResourceLoadDelegate", "signRequest:", false,
		    (IMP)hook_ak_srl_sign_req, (IMP *)&orig_ak_srl_sign_req) ? 1 : 0;
		c += rw_hook_method("AKAppleIDServerResourceLoadDelegate", "signRequest:withCompletionHandler:", false,
		    (IMP)hook_ak_srl_sign_req_comp, (IMP *)&orig_ak_srl_sign_req_comp) ? 1 : 0;
		c += rw_hook_method("AKAppleIDServerResourceLoadDelegate", "signRequestWithCommonHeaders:", false,
		    (IMP)hook_ak_srl_sign_common, (IMP *)&orig_ak_srl_sign_common) ? 1 : 0;
		if (c > 0) {
			done_ak_srl = 1;
			rw_record_boot_hooks(RW_GRP_AA, c);
		}
	}
	if (!done_rui && objc_getClass("RUIHTTPRequest") != Nil) {
		int c = 0;
		c += rw_hook_method("RUIHTTPRequest", "loadRequest:", false,
		    (IMP)hook_rui_load_req, (IMP *)&orig_rui_load_req) ? 1 : 0;
		c += rw_hook_method("RUIHTTPRequest", "_loadRequestMain:", false,
		    (IMP)hook_rui_load_req_main, (IMP *)&orig_rui_load_req_main) ? 1 : 0;
		if (c > 0) {
			done_rui = 1;
			rw_record_boot_hooks(RW_GRP_AA, c);
		}
	}
}

static void
install_anisette_hooks(void)
{
	install_ios27_webview_and_ak_absinthe_hooks();
	static bool done_nat = false;
	static bool done_svc = false;
	static bool done_apc = false;
	static bool done_ams_ani = false;
	static bool done_ams_kb = false;
	static bool done_req_ani = false;
	static bool done_aias = false;
	static bool done_akd_aps = false;
	static bool done_ak_aps_str = false;
	static bool done_baa_dev = false;
	static bool done_baa_signer = false;
	static bool done_baa_data = false;
	static bool done_aa_prov = false;
	static bool done_aa_abs = false;
	static bool done_aa_nac = false;
	static bool done_aa_login_diag = false;
	static bool done_aa_ld_req = false;
	static bool done_aa_la_req = false;
	static bool done_aa_ctx_hdr = false;
	static bool done_aa_resp_diag = false;
	static bool done_aa_set_tok = false;
	static bool done_aa_get_tok = false;
	static bool done_aa_base_req = false;
	static bool done_aa_add_devid = false;

	if (g_is_akd && !done_akd_aps && objc_getClass("AKAppleIDPushHelperService") != Nil) {
		done_akd_aps = true;
		int pcnt = 0;
		if (rw_hook_method("AKAppleIDPushHelperService", "_publicAPSToken",
		        false, (IMP)hook_ak_public_aps_token, (IMP *)&orig_ak_public_aps_token)) {
			pcnt++;
		}
		if (rw_hook_method("AKAppleIDPushHelperService", "_shouldProcessPushMessage:withAccount:",
		        false, (IMP)hook_ak_should_process_push, (IMP *)&orig_ak_should_process_push)) {
			pcnt++;
		}
		if (pcnt > 0) {
			rw_record_boot_hooks(RW_GRP_AK_APS, pcnt);
			if (g_store_verbose) {
				rw_log("unixnu_auth[akd]: AKAppleIDPushHelperService hooks armed (%d)\n", pcnt);
			}
		}
	}
	if (rw_proc_wants_baa_hooks(g_proc)) {
		if (!done_ak_aps_str && objc_getClass("AKAppleIDPushHelperService") != Nil) {
			done_ak_aps_str = true;
			if (rw_hook_method("AKAppleIDPushHelperService", "publicAPSTokenString",
			        false, (IMP)hook_ak_public_aps_token_string, (IMP *)&orig_ak_public_aps_token_string)) {
				rw_record_boot_hooks(RW_GRP_AK_APS, 1);
				if (g_store_verbose) {
					rw_log("unixnu_auth[%s]: AKAppleIDPushHelperService publicAPSTokenString token-file hook armed\n",
					    g_proc);
				}
			}
		}
		if (!done_baa_dev && objc_getClass("AKDevice") != Nil) {
			done_baa_dev = true;
			if (rw_hook_method("AKDevice", "isStrongDeviceIdentitySupported",
			        false, (IMP)hook_ak_device_strong_id, (IMP *)&orig_ak_device_strong_id)) {
				rw_record_boot_hooks(RW_GRP_AK_NAT, 1);
				if (g_store_verbose) {
					rw_log("unixnu_auth[%s]: AKDevice isStrongDeviceIdentitySupported->NO armed\n", g_proc);
				}
			}
		}
		if (!done_baa_signer && objc_getClass("AKStrongDeviceIdentitySigner") != Nil) {
			done_baa_signer = true;
			if (rw_hook_method("AKStrongDeviceIdentitySigner",
			        "_shouldExcludeBAAForProcessName:requestHostName:completion:",
			        false, (IMP)hook_ak_should_exclude_baa, (IMP *)&orig_ak_should_exclude_baa)) {
				rw_record_boot_hooks(RW_GRP_AK_NAT, 1);
				if (g_store_verbose) {
					rw_log("unixnu_auth[%s]: AKStrongDeviceIdentitySigner _shouldExcludeBAA->YES armed\n", g_proc);
				}
			}
		}
		if (!done_baa_data && objc_getClass("AKBAAAttestationData") != Nil) {
			done_baa_data = true;
			int bcnt = 0;
			bcnt += rw_hook_method("AKBAAAttestationData", "updateFromAnisetteData:",
			    false, (IMP)hook_baa_update_from_anisette, (IMP *)&orig_baa_update_from_anisette) ? 1 : 0;
			bcnt += rw_hook_method("AKBAAAttestationData", "encodeWithCoder:",
			    false, (IMP)hook_baa_encode_with_coder, (IMP *)&orig_baa_encode_with_coder) ? 1 : 0;
			bcnt += rw_hook_method("AKBAAAttestationData", "allHeaders",
			    false, (IMP)hook_baa_all_headers, (IMP *)&orig_baa_all_headers) ? 1 : 0;
			rw_record_boot_hooks(RW_GRP_AK_NAT, bcnt);
			if (g_store_verbose && bcnt > 0) {
				rw_log("unixnu_auth[%s]: AKBAAAttestationData Anisette fill/fallback hooks armed (%d)\n",
				    g_proc, bcnt);
			}
		}
	}
	if (rw_proc_wants_aa_hooks(g_proc)) {
		if (!done_aa_prov && objc_getClass("AADeviceProvisioningSession") != Nil) {
			done_aa_prov = true;
			if (rw_hook_method("AADeviceProvisioningSession", "deviceProvisioningInfo",
			        false, (IMP)hook_aa_dev_prov_info, (IMP *)&orig_aa_dev_prov_info)) {
				rw_record_boot_hooks(RW_GRP_AA, 1);
				if (g_store_verbose) {
					rw_log("unixnu_auth[%s]: AADeviceProvisioningSession opt-in relay armed\n", g_proc);
				}
			}
		}
		if (!done_aa_abs && objc_getClass("AAURLSessionContext") != Nil) {
			done_aa_abs = true;
			if (rw_hook_method("AAURLSessionContext", "_additionalAbsintheHeadersForData:withFlowID:completion:",
			        false, (IMP)hook_aa_absinthe_hdrs, (IMP *)&orig_aa_absinthe_hdrs)) {
				rw_record_boot_hooks(RW_GRP_AA, 1);
				if (g_store_verbose) {
					rw_log("unixnu_auth[%s]: AAURLSessionContext opt-in Absinthe skip armed\n", g_proc);
				}
			}
		}
	}
	if (rw_proc_wants_nac_signer_hooks(g_proc)) {
		if (!done_aa_nac && objc_getClass("AAAbsintheSigner") != Nil) {
			done_aa_nac = true;
			if (rw_hook_method("AAAbsintheSigner", "signatureForData:completion:",
			        false, (IMP)hook_aa_absinthe_signer_sig, (IMP *)&orig_aa_absinthe_signer_sig)) {
				rw_record_boot_hooks(RW_GRP_AA, 1);
				if (g_store_verbose) {
					rw_log("unixnu_auth[%s]: AAAbsintheSigner diag+optional loopback bridge armed\n", g_proc);
				}
			}
		}
		if (!done_aa_login_diag && objc_getClass("AALoginAccountResponse") != Nil) {
			done_aa_login_diag = true;
			if (rw_hook_method("AALoginAccountResponse", "_parseResponse:responseBody:",
			        false, (IMP)hook_aa_login_acct_parse, (IMP *)&orig_aa_login_acct_parse)) {
				rw_record_boot_hooks(RW_GRP_AA, 1);
			}
		}
	}
	if (rw_proc_wants_icloud_identity_align(g_proc) && !g_is_cloudd) {
		if (!done_aa_base_req && objc_getClass("AARequest") != Nil) {
			done_aa_base_req = true;
			if (rw_hook_method("AARequest", "urlRequest",
			        false, (IMP)hook_aa_base_req_url_req, (IMP *)&orig_aa_base_req_url_req)) {
				rw_record_boot_hooks(RW_GRP_AA, 1);
			}
		}
		if (!done_aa_add_devid && objc_getClass("NSMutableURLRequest") != Nil) {
			if (rw_hook_method("NSMutableURLRequest", "aa_addDeviceIDHeader",
			        false, (IMP)hook_aa_add_devid_hdr, (IMP *)&orig_aa_add_devid_hdr)) {
				done_aa_add_devid = true;
				rw_record_boot_hooks(RW_GRP_AA, 1);
			}
		}
		if (!done_aa_ctx_hdr && objc_getClass("AAURLSessionContext") != Nil) {
			done_aa_ctx_hdr = true;
			if (rw_hook_method("AAURLSessionContext",
			        "URLSession:task:getAppleIDHeadersForResponse:completionHandler:",
			        false, (IMP)hook_aa_ctx_appleid_hdrs, (IMP *)&orig_aa_ctx_appleid_hdrs)) {
				rw_record_boot_hooks(RW_GRP_AA, 1);
			}
		}
	}
	if (rw_proc_wants_aa_login_delegates_align(g_proc)) {
		if (!done_aa_ld_req && objc_getClass("AALoginDelegatesRequest") != Nil) {
			done_aa_ld_req = true;
			if (rw_hook_method("AALoginDelegatesRequest", "urlRequest",
			        false, (IMP)hook_aa_login_delegates_url_req, (IMP *)&orig_aa_login_delegates_url_req)) {
				rw_record_boot_hooks(RW_GRP_AA, 1);
			}
		}
		if (!done_aa_la_req && objc_getClass("AALoginAccountRequest") != Nil) {
			done_aa_la_req = true;
			if (rw_hook_method("AALoginAccountRequest", "urlRequest",
			        false, (IMP)hook_aa_login_acct_url_req, (IMP *)&orig_aa_login_acct_url_req)) {
				rw_record_boot_hooks(RW_GRP_AA, 1);
			}
		}
		if (!done_aa_resp_diag && objc_getClass("AAResponse") != Nil) {
			done_aa_resp_diag = true;
			if (rw_hook_method("AAResponse", "initWithHTTPResponse:data:mediaType:",
			        false, (IMP)hook_aa_resp_init_media, (IMP *)&orig_aa_resp_init_media)) {
				rw_record_boot_hooks(RW_GRP_AA, 1);
			}
		}
		if (!done_aa_set_tok && objc_getClass("ACAccount") != Nil) {
			if (rw_hook_method("ACAccount", "aa_setAuthToken:",
			        false, (IMP)hook_aa_set_auth_token, (IMP *)&orig_aa_set_auth_token)) {
				done_aa_set_tok = true;
				rw_record_boot_hooks(RW_GRP_AA, 1);
			}
		}
		if (!done_aa_get_tok && objc_getClass("ACAccount") != Nil) {
			if (rw_hook_method("ACAccount", "aa_authToken",
			        false, (IMP)hook_aa_get_auth_token, (IMP *)&orig_aa_get_auth_token)) {
				done_aa_get_tok = true;
				rw_record_boot_hooks(RW_GRP_AA, 1);
			}
		}
	}

	if (!done_nat && objc_getClass("AKNativeAnisetteService") != Nil) {
		done_nat = true;
		int cnt = 0;
		cnt += rw_hook_method("AKNativeAnisetteService", "fetchAnisetteDataAndProvisionIfNecessary:withCompletion:",
		    false, (IMP)hook_nat_fetch, (IMP *)&orig_nat_fetch) ? 1 : 0;
		cnt += rw_hook_method("AKNativeAnisetteService", "provisionAnisetteWithCompletion:",
		    false, (IMP)hook_nat_prov, (IMP *)&orig_nat_prov) ? 1 : 0;
		cnt += rw_hook_method("AKNativeAnisetteService", "syncAnisetteWithSIMData:completion:",
		    false, (IMP)hook_nat_sync, (IMP *)&orig_nat_sync) ? 1 : 0;
		cnt += rw_hook_method("AKNativeAnisetteService", "eraseAnisetteWithCompletion:",
		    false, (IMP)hook_nat_erase, (IMP *)&orig_nat_erase) ? 1 : 0;
		cnt += rw_hook_method("AKNativeAnisetteService", "legacyAnisetteDataForDSID:withCompletion:",
		    false, (IMP)hook_nat_legacy, (IMP *)&orig_nat_legacy) ? 1 : 0;
		cnt += rw_hook_method("AKNativeAnisetteService", "fetchAttestationDataForRequestData:completion:",
		    false, (IMP)hook_nat_att_req, (IMP *)&orig_nat_att_req) ? 1 : 0;
		if (rw_proc_wants_baa_hooks(g_proc)) {
			cnt += rw_hook_method("AKNativeAnisetteService", "_isProcessExemptedFromVMBAA",
			    false, (IMP)hook_nat_vm_baa_exempt, (IMP *)&orig_nat_vm_baa_exempt) ? 1 : 0;
		}
		rw_record_boot_hooks(RW_GRP_AK_NAT, cnt);
		if (g_store_verbose) {
			rw_log("unixnu_auth[%s]: AKNativeAnisetteService opt-in relay armed (%d)\n", g_proc, cnt);
		}
	}
	if (!done_svc && objc_getClass("AKAnisetteProvisioningService") != Nil) {
		done_svc = true;
		int cnt = 0;
		cnt += rw_hook_method("AKAnisetteProvisioningService", "fetchAnisetteDataForContext:provisionIfNecessary:withCompletion:",
		    false, (IMP)hook_svc_fetch, (IMP *)&orig_svc_fetch) ? 1 : 0;
		cnt += rw_hook_method("AKAnisetteProvisioningService", "provisionAnisetteForContext:withCompletion:",
		    false, (IMP)hook_svc_prov, (IMP *)&orig_svc_prov) ? 1 : 0;
		cnt += rw_hook_method("AKAnisetteProvisioningService", "syncAnisetteForContext:withSIMData:completion:",
		    false, (IMP)hook_svc_sync, (IMP *)&orig_svc_sync) ? 1 : 0;
		cnt += rw_hook_method("AKAnisetteProvisioningService", "fetchAnisetteDataAndProvisionIfNecessary:device:completion:",
		    false, (IMP)hook_svc_fetch_dev, (IMP *)&orig_svc_fetch_dev) ? 1 : 0;
		cnt += rw_hook_method("AKAnisetteProvisioningService", "provisionAnisetteForDevice:completion:",
		    false, (IMP)hook_svc_prov_dev, (IMP *)&orig_svc_prov_dev) ? 1 : 0;
		cnt += rw_hook_method("AKAnisetteProvisioningService", "syncAnisetteWithSIMData:device:completion:",
		    false, (IMP)hook_svc_sync_dev, (IMP *)&orig_svc_sync_dev) ? 1 : 0;
		cnt += rw_hook_method("AKAnisetteProvisioningService", "eraseAnisetteForDevice:completion:",
		    false, (IMP)hook_svc_erase_dev, (IMP *)&orig_svc_erase_dev) ? 1 : 0;
		cnt += rw_hook_method("AKAnisetteProvisioningService", "resetDeviceIdentityWithCompletion:",
		    false, (IMP)hook_svc_reset_id, (IMP *)&orig_svc_reset_id) ? 1 : 0;
		cnt += rw_hook_method("AKAnisetteProvisioningService", "setTimeAdjustmentWithServerTime:completion:",
		    false, (IMP)hook_svc_set_time_adj, (IMP *)&orig_svc_set_time_adj) ? 1 : 0;
		cnt += rw_hook_method("AKAnisetteProvisioningService", "refreshBAADeviceTokenWithCompletion:",
		    false, (IMP)hook_svc_refresh_baa, (IMP *)&orig_svc_refresh_baa) ? 1 : 0;
		cnt += rw_hook_method("AKAnisetteProvisioningService", "legacyAnisetteDataForDSID:device:completion:",
		    false, (IMP)hook_svc_legacy_dev, (IMP *)&orig_svc_legacy_dev) ? 1 : 0;
		cnt += rw_hook_method("AKAnisetteProvisioningService", "legacyAnisetteDataForContext:DSID:withCompletion:",
		    false, (IMP)hook_svc_legacy_ctx, (IMP *)&orig_svc_legacy_ctx) ? 1 : 0;
		cnt += rw_hook_method("AKAnisetteProvisioningService", "attestationDataForRequestData:completion:",
		    false, (IMP)hook_svc_att_req, (IMP *)&orig_svc_att_req) ? 1 : 0;
		cnt += rw_hook_method("AKAnisetteProvisioningService", "_attestationDataForRequestData:completion:",
		    false, (IMP)hook_svc_iatt_req, (IMP *)&orig_svc_iatt_req) ? 1 : 0;
		cnt += rw_hook_method("AKAnisetteProvisioningService", "attestationDataForDevice:withRequest:completion:",
		    false, (IMP)hook_svc_att_dev, (IMP *)&orig_svc_att_dev) ? 1 : 0;
		rw_record_boot_hooks(RW_GRP_AK_SVC, cnt);
		if (g_store_verbose) {
			rw_log("unixnu_auth[%s]: AKAnisetteProvisioningService XPC relay armed (%d)\n", g_proc, cnt);
		}
	}
	if (!done_apc && objc_getClass("AKAnisetteProvisioningController") != Nil) {
		done_apc = true;
		int cnt = 0;
		cnt += rw_hook_method("AKAnisetteProvisioningController", "anisetteDataWithError:",
		    false, (IMP)hook_apc_data_err, (IMP *)&orig_apc_data_err) ? 1 : 0;
		cnt += rw_hook_method("AKAnisetteProvisioningController", "anisetteDataWithCompletion:",
		    false, (IMP)hook_apc_data_comp, (IMP *)&orig_apc_data_comp) ? 1 : 0;
		cnt += rw_hook_method("AKAnisetteProvisioningController", "anisetteDataForURLRequest:error:",
		    false, (IMP)hook_apc_req_err, (IMP *)&orig_apc_req_err) ? 1 : 0;
		cnt += rw_hook_method("AKAnisetteProvisioningController", "anisetteDataForURLRequest:completion:",
		    false, (IMP)hook_apc_req_comp, (IMP *)&orig_apc_req_comp) ? 1 : 0;
		cnt += rw_hook_method("AKAnisetteProvisioningController", "fetchAnisetteDataAndProvisionIfNecessary:error:",
		    false, (IMP)hook_apc_fetch_err, (IMP *)&orig_apc_fetch_err) ? 1 : 0;
		cnt += rw_hook_method("AKAnisetteProvisioningController", "fetchAnisetteDataAndProvisionIfNecessary:withCompletion:",
		    false, (IMP)hook_apc_fetch_comp, (IMP *)&orig_apc_fetch_comp) ? 1 : 0;
		cnt += rw_hook_method("AKAnisetteProvisioningController", "_fetchAnisetteDataAndProvisionIfNecessary:error:",
		    false, (IMP)hook_apc_ifetch_err, (IMP *)&orig_apc_ifetch_err) ? 1 : 0;
		cnt += rw_hook_method("AKAnisetteProvisioningController", "_fetchAnisetteDataAndProvisionIfNecessary:withCompletion:",
		    false, (IMP)hook_apc_ifetch_comp, (IMP *)&orig_apc_ifetch_comp) ? 1 : 0;
		cnt += rw_hook_method("AKAnisetteProvisioningController", "legacyAnisetteDataForDSID:withCompletion:",
		    false, (IMP)hook_apc_legacy_comp, (IMP *)&orig_apc_legacy_comp) ? 1 : 0;
		cnt += rw_hook_method("AKAnisetteProvisioningController", "syncWithSIMData:completion:",
		    false, (IMP)hook_apc_sync_comp, (IMP *)&orig_apc_sync_comp) ? 1 : 0;
		cnt += rw_hook_method("AKAnisetteProvisioningController", "eraseWithCompletion:",
		    false, (IMP)hook_apc_erase_comp, (IMP *)&orig_apc_erase_comp) ? 1 : 0;
		cnt += rw_hook_method("AKAnisetteProvisioningController", "resetDeviceIdentityWithCompletion:",
		    false, (IMP)hook_apc_reset_id, (IMP *)&orig_apc_reset_id) ? 1 : 0;
		cnt += rw_hook_method("AKAnisetteProvisioningController", "setTimeAdjustmentWithServerTime:completion:",
		    false, (IMP)hook_apc_set_time_adj, (IMP *)&orig_apc_set_time_adj) ? 1 : 0;
		cnt += rw_hook_method("AKAnisetteProvisioningController", "refreshBAADeviceTokenWithCompletion:",
		    false, (IMP)hook_apc_refresh_baa, (IMP *)&orig_apc_refresh_baa) ? 1 : 0;
		cnt += rw_hook_method("AKAnisetteProvisioningController", "provisionWithCompletion:",
		    false, (IMP)hook_apc_prov_comp, (IMP *)&orig_apc_prov_comp) ? 1 : 0;
		rw_record_boot_hooks(RW_GRP_AK_APC, cnt);
		if (g_store_verbose) {
			rw_log("unixnu_auth[%s]: AKAnisetteProvisioningController opt-in relay armed (%d)\n", g_proc, cnt);
		}
	}
	if (!done_req_ani && objc_getClass("AKAnisetteData") != Nil) {
		int rcnt = 0;
		rcnt += rw_hook_method("NSMutableURLRequest", "ak_addAnisetteHeaders",
		    false, (IMP)hook_ak_add_anisette_hdrs, (IMP *)&orig_ak_add_anisette_hdrs) ? 1 : 0;
		rcnt += rw_hook_method("NSMutableURLRequest", "ak_addAttestationDataHeaders",
		    false, (IMP)hook_ak_add_attest_hdrs, (IMP *)&orig_ak_add_attest_hdrs) ? 1 : 0;
		rcnt += rw_hook_method("NSMutableURLRequest", "ak_addClientInfoHeader",
		    false, (IMP)hook_ak_add_client_info_hdr, (IMP *)&orig_ak_add_client_info_hdr) ? 1 : 0;
		rcnt += rw_hook_method("NSMutableURLRequest", "ak_addDeviceUDIDHeader",
		    false, (IMP)hook_ak_add_device_udid_hdr, (IMP *)&orig_ak_add_device_udid_hdr) ? 1 : 0;
		rcnt += rw_hook_method("NSMutableURLRequest", "ak_addProvisioningUDIDHeader",
		    false, (IMP)hook_ak_add_prov_udid_hdr, (IMP *)&orig_ak_add_prov_udid_hdr) ? 1 : 0;
		if (rcnt > 0) {
			done_req_ani = true;
			rw_record_boot_hooks(RW_GRP_AK_REQ, rcnt);
			if (g_store_verbose) {
				rw_log("unixnu_auth[%s]: NSMutableURLRequest AuthKit GSA header hooks armed (%d)\n",
				    g_proc, rcnt);
			}
		}
	}
	if (g_is_akd && !done_aias && objc_getClass("AIASSession") != Nil) {
		if (rw_hook_method("AIASSession",
		        "requestWithURL:data:clientInfo:proxiedClientInfo:companionClientInfo:appleITeamId:appleIClientId:additionalHeaders:",
		        false, (IMP)hook_aias_request_with_url, (IMP *)&orig_aias_req_with_url)) {
			done_aias = true;
			rw_record_boot_hooks(RW_GRP_AK_REQ, 1);
			if (g_store_verbose) {
				rw_log("unixnu_auth[akd]: AIASSession GSA identity alignment hook armed\n");
			}
		}
	}
	if (!done_ams_ani && !g_is_preferences && objc_getClass("AMSAnisette") != Nil) {
		int cnt = 0;
		/* Do NOT short-circuit +headersForRequest:account:type:bag: so stock AMS merges both V1 MD & V1.5 AMD */
		cnt += rw_hook_method("AMSAnisette", "_headersForRequest:account:type:",
		    true, (IMP)hook_ams_anisette_ihdrs, (IMP *)&orig_ams_anisette_ihdrs) ? 1 : 0;
		cnt += rw_hook_method("AMSAnisette", "_handleActionName:actionData:account:type:bag:",
		    true, (IMP)hook_ams_ani_handle_action, (IMP *)&orig_ams_ani_handle_action) ? 1 : 0;
		cnt += rw_hook_method("AMSAnisette", "_eraseProvisioningForType:account:",
		    true, (IMP)hook_ams_ani_erase, (IMP *)&orig_ams_ani_erase) ? 1 : 0;
		cnt += rw_hook_method("AMSAnisette", "_syncMachineWithActionData:type:account:bag:",
		    true, (IMP)hook_ams_ani_sync, (IMP *)&orig_ams_ani_sync) ? 1 : 0;
		if (objc_getClass("AMSAnisetteProvisionTask") != Nil) {
			cnt += rw_hook_method("AMSAnisetteProvisionTask", "_startProvisioningWithOutputSessionID:error:",
			    false, (IMP)hook_ams_prov_start, (IMP *)&orig_ams_prov_start) ? 1 : 0;
			cnt += rw_hook_method("AMSAnisetteProvisionTask", "_processFinishProvisioningResult:sessionID:error:",
			    false, (IMP)hook_ams_prov_finish, (IMP *)&orig_ams_prov_finish) ? 1 : 0;
		}
		if (cnt > 0) {
			done_ams_ani = true;
			__atomic_store_n(&g_ams_ani_done, 1, __ATOMIC_RELEASE);
			rw_record_boot_hooks(RW_GRP_AMS_ANI, cnt);
			if (g_store_verbose) {
				rw_log("unixnu_auth[%s]: AMSAnisette V1+V1.5 & ProvisionTask opt-in relay armed (%d)\n", g_proc, cnt);
			}
		}
	}
	if (!done_ams_kb && g_is_store_proc && objc_getClass("AMSKeybag") != Nil) {
		int cnt = 0;
		cnt += rw_hook_method("AMSKeybag", "keybagSyncDataWithAccountID:transactionType:error:",
		    false, (IMP)hook_kb_sync_acct, (IMP *)&orig_kb_sync_acct) ? 1 : 0;
		cnt += rw_hook_method("AMSKeybag", "keybagSyncData:transactionType:outError:",
		    false, (IMP)hook_kb_sync_legacy, (IMP *)&orig_kb_sync_legacy) ? 1 : 0;
		cnt += rw_hook_method("AMSKeybag", "keybagSyncDataWithAccountID:transactionType:errorForSwift:",
		    false, (IMP)hook_kb_sync_swift, (IMP *)&orig_kb_sync_swift) ? 1 : 0;
		cnt += rw_hook_method("AMSKeybag", "importKeybagWithData:error:",
		    false, (IMP)hook_kb_import, (IMP *)&orig_kb_import) ? 1 : 0;
		cnt += rw_hook_method("AMSKeybag", "importKeybagData:outError:",
		    false, (IMP)hook_kb_import_legacy, (IMP *)&orig_kb_import_legacy) ? 1 : 0;
		if (cnt > 0) {
			done_ams_kb = true;
			__atomic_store_n(&g_ams_kb_done, 1, __ATOMIC_RELEASE);
			rw_record_boot_hooks(RW_GRP_AMS_KB, cnt);
			if (g_store_verbose) {
				rw_log("unixnu_auth[%s]: AMSKeybag opt-in kbsync fallback armed (%d)\n", g_proc, cnt);
			}
		}
	}
	if (g_is_preferences && done_aa_prov && done_aa_abs && done_aa_nac && done_aa_login_diag &&
	    done_aa_ld_req && done_aa_la_req && done_aa_ctx_hdr && done_aa_resp_diag &&
	    done_baa_dev && done_apc && done_req_ani) {
		__atomic_store_n(&g_pref_all_done, 1, __ATOMIC_RELEASE);
	}
	if (g_is_akd && done_akd_aps && done_ak_aps_str && done_baa_dev && done_baa_signer && done_baa_data &&
	    done_nat && done_svc && done_apc && done_req_ani && done_aias) {
		__atomic_store_n(&g_akd_all_done, 1, __ATOMIC_RELEASE);
	}
}

/* ============================================================================
 * PART 4C: appstored Plaintext .ipa DownloadDispatch Compat (Path B, Wave 9+11)
 * Strictly scoped to g_is_appstored + active loopback redwood_anisetted.
 * When iOS buyProduct returns FairPlay dp_info ("hi32"), transparently fetches
 * a non-dpInfo plaintext universal .ipa using session-bound GUID (matching
 * appstored's winning buyProduct / AMSDevice.deviceGUID), full allowlisted
 * winning auth headers (X-Token, X-Dsid, iCloud-DSID, X-Apple-ADSID,
 * X-Apple-GS-Token*, Store AMD, general ADI X-Apple-I-MD*), and unpolluted
 * winning buyProduct Cookie header across a 6-stage upstream waterfall:
 *   1. DownloadDispatch ent/download (Configurator/2.21 + paired kbsync/tail4 serial)
 *   2. volumeStoreDownloadProduct on account's exact pod (pXX-buy.itunes.apple.com)
 *   3. DownloadDispatch /r/redownload (appExtVrsId)
 *   4. DownloadDispatch /up/updateProduct (appExtVrsId, when evid > 0)
 *   5. ConfiguratorBuy MZFinance.woa/wa/buyProduct (STDRDL + sapd ActionSignature)
 *   6. ClonedAppStoreBuy (appstored's exact winning buyProduct URL/UA/auth/cookie + needDiv=0)
 * Updates AppPackage->_propertyValues so stock appstored skips DecryptDataConsumer
 * and StreamingUnzipService extracts natively via non-streamable ZIP passthrough.
 * ============================================================================ */

#define RW_DD_CONFIGURATOR_UA \
	"Configurator/2.21 (Macintosh; OS X 27.0.1; 26A434) AppleWebKit/0625.2.5.11.6"
#define RW_DD_DOWNLOAD_DISPATCH_URL \
	"https://downloaddispatch.itunes.apple.com/WebObjects/DownloadDispatch.woa/wa/ent/download"
#define RW_DD_VOLUME_STORE_PATH \
	"/WebObjects/MZFinance.woa/wa/volumeStoreDownloadProduct"
#define RW_DD_REDOWNLOAD_URL \
	"https://downloaddispatch.itunes.apple.com/r/redownload"
#define RW_DD_UPDATE_PRODUCT_URL \
	"https://downloaddispatch.itunes.apple.com/up/updateProduct"
#define RW_DD_FINANCE_BUY_PRODUCT_PATH \
	"/WebObjects/MZFinance.woa/wa/buyProduct"
#define RW_DD_BUY_PRODUCT_PATH \
	"/WebObjects/MZBuy.woa/wa/buyProduct"
#define RW_DD_DEFAULT_BUY_HOST "p25-buy.itunes.apple.com"

@interface RWDDNoRedirectDelegate : NSObject <NSURLSessionTaskDelegate>
@end

@implementation RWDDNoRedirectDelegate
- (void)URLSession:(NSURLSession *)session
              task:(NSURLSessionTask *)task
willPerformHTTPRedirection:(NSHTTPURLResponse *)response
        newRequest:(NSURLRequest *)request
 completionHandler:(void (^)(NSURLRequest * _Nullable))completionHandler
{
	(void)session;
	(void)task;
	(void)response;
	(void)request;
	if (completionHandler != nil) {
		completionHandler(nil);
	}
}
@end

static pthread_mutex_t g_dd_cache_mu = PTHREAD_MUTEX_INITIALIZER;
static NSMutableDictionary<NSString *, NSString *> *g_dd_cookies = nil;
static NSMutableDictionary<NSString *, NSString *> *g_dd_buy_cookies = nil;
static NSString *g_dd_xtoken = nil;
static NSString *g_dd_buy_xtoken = nil;
static NSString *g_dd_adsid = nil;
static NSString *g_dd_storefront = nil;
static uint64_t g_dd_dsid = 0ULL;
static NSString *g_dd_buy_host = nil;
static NSMutableDictionary<NSString *, NSString *> *g_dd_win_buy_hdrs = nil;
static NSMutableDictionary<NSString *, NSString *> *g_dd_win_buy_all_hdrs = nil;
static NSDictionary *g_dd_win_buy_body = nil;
static id g_dd_win_buy_bag = nil;
static NSString *g_dd_win_buy_cookie_raw = nil;
static NSString *g_dd_win_buy_ua = nil;
static NSString *g_dd_win_buy_url = nil;
static NSString *g_dd_win_buy_guid = nil;
static NSString *g_dd_win_buy_guid_raw = nil;
static NSString *g_dd_win_buy_hdr_names = nil;
static NSString *g_dd_win_buy_body_keys = nil;
static NSString *g_dd_win_buy_thin_hdrs = nil;
static NSString *g_dd_win_buy_resp_summary = nil;
static __thread int t_in_dd_fetch = 0;

static void
rw_dd_capture_purchase_bag(id bag)
{
	if (!g_is_appstored || bag == nil) {
		return;
	}
	pthread_mutex_lock(&g_dd_cache_mu);
	g_dd_win_buy_bag = bag;
	pthread_mutex_unlock(&g_dd_cache_mu);
}

static void
rw_dd_capture_purchase_account(id acct)
{
	if (!g_is_appstored || acct == nil) {
		return;
	}
	uint64_t encDsid = rw_account_extract_dsid(acct);
	if (encDsid > 0ULL) {
		pthread_mutex_lock(&g_dd_cache_mu);
		g_dd_dsid = encDsid;
		pthread_mutex_unlock(&g_dd_cache_mu);
	}
}

static bool
rw_dd_cookie_name_valid(const char *s)
{
	if (!rw_dd_header_value_safe(s, 256u)) {
		return false;
	}
	for (size_t i = 0u; s[i] != '\0'; i++) {
		char c = s[i];
		if (c == '=' || c == ';' || c == ',' || c == ' ' || c == '\t') {
			return false;
		}
	}
	return true;
}

static bool
rw_dd_cookie_val_valid(const char *s)
{
	if (s == NULL) {
		return false;
	}
	size_t len = 0u;
	for (; s[len] != '\0'; len++) {
		unsigned char c = (unsigned char)s[len];
		if (len >= 8192u || c < 0x20u || c == 0x7fu || c == ';') {
			return false;
		}
	}
	return true;
}

static void
rw_dd_store_cookie_pair(NSMutableDictionary<NSString *, NSString *> *dst, NSString *name, NSString *val)
{
	if (dst == nil || name == nil || val == nil) {
		return;
	}
	if (dst.count >= 128 && dst[name] == nil) {
		return;
	}
	const char *ns = name.UTF8String;
	const char *vs = val.UTF8String;
	if (!rw_dd_cookie_name_valid(ns) || !rw_dd_cookie_val_valid(vs)) {
		return;
	}
	dst[name] = val;
}

static void
rw_dd_merge_cookie_header(NSMutableDictionary<NSString *, NSString *> *dst, NSString *hdr)
{
	if (dst == nil || ![hdr isKindOfClass:[NSString class]] || hdr.length == 0 || hdr.length > 65536) {
		return;
	}
	NSCharacterSet *ws = [NSCharacterSet whitespaceAndNewlineCharacterSet];
	NSArray<NSString *> *parts = [hdr componentsSeparatedByString:@";"];
	for (NSString *part in parts) {
		NSString *trimmed = [part stringByTrimmingCharactersInSet:ws];
		NSRange eq = [trimmed rangeOfString:@"="];
		if (eq.location == NSNotFound || eq.location == 0) {
			continue;
		}
		NSString *k = [[trimmed substringToIndex:eq.location] stringByTrimmingCharactersInSet:ws];
		NSString *v = [[trimmed substringFromIndex:eq.location + 1] stringByTrimmingCharactersInSet:ws];
		rw_dd_store_cookie_pair(dst, k, v);
	}
}

static bool
rw_dd_cookie_not_expired(NSHTTPCookie *c, NSDate *now)
{
	if (c == nil) {
		return false;
	}
	NSDate *exp = c.expiresDate;
	if (exp != nil && [exp compare:now] != NSOrderedDescending) {
		return false;
	}
	return true;
}

static void
rw_dd_merge_cookie_collection(NSMutableDictionary<NSString *, NSString *> *dst, id obj,
    const char *filterTargetHost)
{
	if (dst == nil || obj == nil) {
		return;
	}
	NSDate *now = [NSDate date];
	if ([obj isKindOfClass:[NSArray class]]) {
		for (id elem in (NSArray *)obj) {
			if ([elem isKindOfClass:[NSHTTPCookie class]]) {
				NSHTTPCookie *c = (NSHTTPCookie *)elem;
				if (!rw_dd_cookie_not_expired(c, now)) {
					continue;
				}
				if (filterTargetHost != NULL &&
				    !rw_dd_cookie_domain_matches_host(c.domain.UTF8String, filterTargetHost)) {
					continue;
				}
				rw_dd_store_cookie_pair(dst, c.name, c.value);
			}
		}
	} else if ([obj isKindOfClass:[NSDictionary class]]) {
		NSDictionary *d = (NSDictionary *)obj;
		for (id k in d) {
			id v = d[k];
			if ([v isKindOfClass:[NSHTTPCookie class]]) {
				NSHTTPCookie *c = (NSHTTPCookie *)v;
				if (!rw_dd_cookie_not_expired(c, now)) {
					continue;
				}
				if (filterTargetHost != NULL &&
				    !rw_dd_cookie_domain_matches_host(c.domain.UTF8String, filterTargetHost)) {
					continue;
				}
				rw_dd_store_cookie_pair(dst, c.name, c.value);
			} else if ([k isKindOfClass:[NSString class]] && [v isKindOfClass:[NSString class]]) {
				rw_dd_store_cookie_pair(dst, (NSString *)k, (NSString *)v);
			}
		}
	}
}

static void
rw_dd_set_header_ci(NSMutableDictionary<NSString *, NSString *> *dict, NSString *key, NSString *val)
{
	if (dict == nil || key == nil) {
		return;
	}
	NSMutableArray<NSString *> *dups = nil;
	for (NSString *ek in dict) {
		if ([ek caseInsensitiveCompare:key] == NSOrderedSame && ![ek isEqualToString:key]) {
			if (dups == nil) {
				dups = [NSMutableArray arrayWithCapacity:2];
			}
			[dups addObject:ek];
		}
	}
	for (NSString *dk in dups) {
		[dict removeObjectForKey:dk];
	}
	if (val != nil && val.length > 0) {
		dict[key] = val;
	} else {
		[dict removeObjectForKey:key];
	}
}

static NSString *
rw_dd_collect_safe_key_csv(NSArray *keys, bool (*filter_fn)(const char *))
{
	if (keys.count == 0) {
		return nil;
	}
	NSArray *sorted = [keys sortedArrayUsingComparator:^NSComparisonResult(id a, id b) {
		NSString *sa = [a isKindOfClass:[NSString class]] ? (NSString *)a : @"";
		NSString *sb = [b isKindOfClass:[NSString class]] ? (NSString *)b : @"";
		return [sa caseInsensitiveCompare:sb];
	}];
	char buf[320] = "";
	size_t pos = 0u;
	size_t skipped = 0u;
	for (id k in sorted) {
		if (![k isKindOfClass:[NSString class]]) {
			skipped++;
			continue;
		}
		const char *ks = [(NSString *)k UTF8String];
		char clean[64];
		if (ks == NULL || !rw_dd_sanitize_key_name(ks, clean, sizeof(clean))) {
			skipped++;
			continue;
		}
		if (filter_fn != NULL && !filter_fn(clean)) {
			continue;
		}
		size_t kl = strlen(clean);
		if (pos + kl + 2u < sizeof(buf) - 12u) {
			if (pos > 0u) {
				buf[pos++] = ',';
			}
			memcpy(buf + pos, clean, kl);
			pos += kl;
			buf[pos] = '\0';
		} else {
			skipped++;
		}
	}
	if (skipped > 0u && pos < sizeof(buf) - 10u) {
		snprintf(buf + pos, sizeof(buf) - pos, "%s+%zu", pos > 0u ? "," : "", skipped);
	}
	return (buf[0] != '\0') ? [NSString stringWithUTF8String:buf] : nil;
}

static void rw_dd_capture_buy_resp_diag(NSData *data, long httpStatus);

static void
rw_dd_capture_request_headers(id req)
{
	if (!g_is_appstored || t_in_dd_fetch > 0 || req == nil || ![req isKindOfClass:[NSURLRequest class]]) {
		return;
	}
	NSURLRequest *urlReq = (NSURLRequest *)req;
	NSURL *reqURL = urlReq.URL;
	NSString *host = reqURL.host;
	if (host == nil || !rw_dd_cookie_host_allowed(host.UTF8String)) {
		return;
	}
	bool isBuyHost = rw_dd_is_buy_host(host.UTF8String);
	NSString *path = reqURL.path;
	bool isBuyProduct = isBuyHost && path != nil && rw_dd_is_buy_product_path(path.UTF8String);
	NSDictionary<NSString *, NSString *> *hdrs = urlReq.allHTTPHeaderFields;

	NSString *parsedWinURL = nil;
	NSString *parsedWinGuid = nil;
	NSString *parsedWinGuidRaw = nil;
	NSString *parsedWinHdrNames = nil;
	NSString *parsedWinThinNames = nil;
	NSString *parsedWinBodyKeys = nil;
	NSDictionary *parsedWinBody = nil;
	if (isBuyProduct) {
		NSString *candURL = [NSString stringWithFormat:@"https://%@%@", [host lowercaseString], path];
		if (rw_dd_redirect_url_allowed(candURL.UTF8String, NULL, 0u)) {
			parsedWinURL = candURL;
		}
		NSURLComponents *comps = [NSURLComponents componentsWithURL:reqURL resolvingAgainstBaseURL:NO];
		for (NSURLQueryItem *qi in comps.queryItems) {
			if ([qi.name isKindOfClass:[NSString class]] &&
			    [qi.name caseInsensitiveCompare:@"guid"] == NSOrderedSame &&
			    [qi.value isKindOfClass:[NSString class]]) {
				if (rw_dd_header_value_safe(qi.value.UTF8String, 64u)) {
					parsedWinGuidRaw = [qi.value copy];
				}
				char cleanG[41] = "";
				if (rw_dd_parse_hw_tail4_hex(qi.value.UTF8String, NULL, cleanG, NULL)) {
					parsedWinGuid = [NSString stringWithUTF8String:cleanG];
				}
				break;
			}
		}
		if (hdrs.count > 0) {
			parsedWinHdrNames = rw_dd_collect_safe_key_csv([hdrs allKeys], NULL);
			parsedWinThinNames = rw_dd_collect_safe_key_csv([hdrs allKeys], rw_dd_is_thinning_header);
		}
		NSData *body = urlReq.HTTPBody;
		if (body.length > 0 && body.length <= 262144) {
			id pl = [NSPropertyListSerialization propertyListWithData:body
			                                                  options:NSPropertyListImmutable
			                                                   format:NULL
			                                                    error:nil];
			if ([pl isKindOfClass:[NSDictionary class]]) {
				NSDictionary *bd = (NSDictionary *)pl;
				if (bd.count <= 64) {
					parsedWinBody = [bd copy];
				}
				parsedWinBodyKeys = rw_dd_collect_safe_key_csv([bd allKeys], NULL);
				if ([bd[@"guid"] isKindOfClass:[NSString class]]) {
					NSString *bg = (NSString *)bd[@"guid"];
					if (parsedWinGuidRaw == nil && rw_dd_header_value_safe(bg.UTF8String, 64u)) {
						parsedWinGuidRaw = [bg copy];
					}
					if (parsedWinGuid == nil) {
						char cleanG[41] = "";
						if (rw_dd_parse_hw_tail4_hex(bg.UTF8String, NULL, cleanG, NULL)) {
							parsedWinGuid = [NSString stringWithUTF8String:cleanG];
						}
					}
				}
			}
		}
	}

	pthread_mutex_lock(&g_dd_cache_mu);
	if (g_dd_cookies == nil) {
		g_dd_cookies = [NSMutableDictionary dictionaryWithCapacity:24];
	}
	if (g_dd_buy_cookies == nil) {
		g_dd_buy_cookies = [NSMutableDictionary dictionaryWithCapacity:24];
	}
	if (g_dd_win_buy_hdrs == nil) {
		g_dd_win_buy_hdrs = [NSMutableDictionary dictionaryWithCapacity:16];
	}
	if (g_dd_win_buy_all_hdrs == nil) {
		g_dd_win_buy_all_hdrs = [NSMutableDictionary dictionaryWithCapacity:24];
	}
	if (isBuyHost) {
		g_dd_buy_host = [host lowercaseString];
	}
	if (isBuyProduct) {
		if (parsedWinURL.length > 0) {
			g_dd_win_buy_url = parsedWinURL;
		}
		if (parsedWinGuid.length > 0) {
			g_dd_win_buy_guid = parsedWinGuid;
		}
		if (parsedWinGuidRaw.length > 0) {
			g_dd_win_buy_guid_raw = parsedWinGuidRaw;
		}
		if (parsedWinHdrNames.length > 0 &&
		    (g_dd_win_buy_hdr_names == nil || parsedWinHdrNames.length >= g_dd_win_buy_hdr_names.length)) {
			g_dd_win_buy_hdr_names = parsedWinHdrNames;
		}
		if (parsedWinThinNames.length > 0) {
			g_dd_win_buy_thin_hdrs = parsedWinThinNames;
		}
		if (parsedWinBodyKeys.length > 0) {
			g_dd_win_buy_body_keys = parsedWinBodyKeys;
		}
		if (parsedWinBody.count > 0) {
			g_dd_win_buy_body = parsedWinBody;
		}
	}
	for (NSString *k in hdrs) {
		id vo = hdrs[k];
		if (![k isKindOfClass:[NSString class]] || ![vo isKindOfClass:[NSString class]]) {
			continue;
		}
		NSString *v = (NSString *)vo;
		if ([k caseInsensitiveCompare:@"Cookie"] == NSOrderedSame) {
			rw_dd_merge_cookie_header(g_dd_cookies, v);
			if (isBuyHost) {
				rw_dd_merge_cookie_header(g_dd_buy_cookies, v);
				if (isBuyProduct && rw_dd_header_value_safe(v.UTF8String, 65536u)) {
					g_dd_win_buy_cookie_raw = [v copy];
				}
			}
		} else if ([k caseInsensitiveCompare:@"User-Agent"] == NSOrderedSame) {
			if (isBuyProduct && rw_dd_header_value_safe(v.UTF8String, 512u)) {
				g_dd_win_buy_ua = [v copy];
			}
		} else if ([k caseInsensitiveCompare:@"X-Token"] == NSOrderedSame) {
			if (rw_dd_header_value_safe(v.UTF8String, 4096u)) {
				g_dd_xtoken = [v copy];
				if (isBuyHost) {
					g_dd_buy_xtoken = [v copy];
				}
			}
		} else if ([k caseInsensitiveCompare:@"X-Apple-ADSID"] == NSOrderedSame) {
			if (rw_dd_header_value_safe(v.UTF8String, 128u)) {
				g_dd_adsid = [v copy];
			}
		} else if ([k caseInsensitiveCompare:@"X-Apple-Store-Front"] == NSOrderedSame) {
			if (rw_dd_header_value_safe(v.UTF8String, 64u)) {
				g_dd_storefront = [v copy];
			}
		} else if ([k caseInsensitiveCompare:@"X-Dsid"] == NSOrderedSame ||
		           [k caseInsensitiveCompare:@"iCloud-DSID"] == NSOrderedSame) {
			uint64_t parsed = 0ULL;
			if (rw_anisette_parse_u64_strict(v.UTF8String, &parsed)) {
				if (g_dd_dsid != 0ULL && parsed != g_dd_dsid) {
					[g_dd_cookies removeAllObjects];
					[g_dd_buy_cookies removeAllObjects];
					[g_dd_win_buy_hdrs removeAllObjects];
					[g_dd_win_buy_all_hdrs removeAllObjects];
					g_dd_win_buy_body = nil;
					g_dd_xtoken = nil;
					g_dd_buy_xtoken = nil;
					g_dd_win_buy_cookie_raw = nil;
				}
				g_dd_dsid = parsed;
			}
		}
		if (isBuyProduct && rw_dd_is_cloneable_auth_header(k.UTF8String) &&
		    rw_dd_header_value_safe(v.UTF8String, 4096u) &&
		    (g_dd_win_buy_hdrs.count < 128 || g_dd_win_buy_hdrs[k] != nil)) {
			rw_dd_set_header_ci(g_dd_win_buy_hdrs, k, [v copy]);
		}
		if (isBuyProduct && rw_dd_is_cloneable_buy_header(k.UTF8String) &&
		    rw_dd_header_value_safe(v.UTF8String, 4096u) &&
		    (g_dd_win_buy_all_hdrs.count < 128 || g_dd_win_buy_all_hdrs[k] != nil)) {
			rw_dd_set_header_ci(g_dd_win_buy_all_hdrs, k, [v copy]);
		}
	}
	NSString *learnedReqSf = (g_dd_dsid != 0ULL && g_dd_storefront != nil) ? [g_dd_storefront copy] : nil;
	pthread_mutex_unlock(&g_dd_cache_mu);
	if (learnedReqSf != nil) {
		rw_learn_storefront(learnedReqSf, true);
	}
}

static void
rw_dd_capture_response_cookies(id result)
{
	if (!g_is_appstored || t_in_dd_fetch > 0 || result == nil) {
		return;
	}
	/* Capture final wire headers added by AMSURLSession _prepareRequest:logUUID: */
	if ([result respondsToSelector:@selector(task)]) {
		id taskObj = ((id (*)(id, SEL))objc_msgSend)(result, @selector(task));
		if (taskObj != nil) {
			if ([taskObj respondsToSelector:@selector(originalRequest)]) {
				rw_dd_capture_request_headers(
				    ((id (*)(id, SEL))objc_msgSend)(taskObj, @selector(originalRequest)));
			}
			if ([taskObj respondsToSelector:@selector(currentRequest)]) {
				rw_dd_capture_request_headers(
				    ((id (*)(id, SEL))objc_msgSend)(taskObj, @selector(currentRequest)));
			}
		}
	}
	if (![result respondsToSelector:@selector(response)]) {
		return;
	}
	id respObj = ((id (*)(id, SEL))objc_msgSend)(result, @selector(response));
	if (![respObj isKindOfClass:[NSHTTPURLResponse class]]) {
		return;
	}
	NSHTTPURLResponse *httpResp = (NSHTTPURLResponse *)respObj;
	NSURL *u = httpResp.URL;
	if (u == nil || u.host == nil || !rw_dd_cookie_host_allowed(u.host.UTF8String)) {
		return;
	}
	bool isBuyHost = rw_dd_is_buy_host(u.host.UTF8String);
	NSDictionary *fields = httpResp.allHeaderFields;
	if (![fields isKindOfClass:[NSDictionary class]] || fields.count == 0) {
		return;
	}
	NSArray<NSHTTPCookie *> *cookies = [NSHTTPCookie cookiesWithResponseHeaderFields:fields forURL:u];
	NSString *podHost = nil;
	NSString *respSf = nil;
	for (id rk in fields) {
		if (![rk isKindOfClass:[NSString class]]) {
			continue;
		}
		NSString *ks = (NSString *)rk;
		id rv = fields[rk];
		if (![rv isKindOfClass:[NSString class]]) {
			continue;
		}
		if ([ks caseInsensitiveCompare:@"pod"] == NSOrderedSame) {
			char pbuf[64] = "";
			if (rw_dd_build_pod_buy_host([(NSString *)rv UTF8String], pbuf, sizeof(pbuf))) {
				podHost = [NSString stringWithUTF8String:pbuf];
			}
		} else if ([ks caseInsensitiveCompare:@"X-Set-Apple-Store-Front"] == NSOrderedSame) {
			if (rw_dd_header_value_safe([(NSString *)rv UTF8String], 64u)) {
				respSf = [(NSString *)rv copy];
			}
		}
	}

	pthread_mutex_lock(&g_dd_cache_mu);
	if (g_dd_cookies == nil) {
		g_dd_cookies = [NSMutableDictionary dictionaryWithCapacity:24];
	}
	if (g_dd_buy_cookies == nil) {
		g_dd_buy_cookies = [NSMutableDictionary dictionaryWithCapacity:24];
	}
	if (cookies.count > 0) {
		rw_dd_merge_cookie_collection(g_dd_cookies, cookies, NULL);
		if (isBuyHost) {
			rw_dd_merge_cookie_collection(g_dd_buy_cookies, cookies, NULL);
		}
	}
	if (podHost != nil) {
		g_dd_buy_host = podHost;
	} else if (isBuyHost) {
		g_dd_buy_host = [u.host lowercaseString];
	}
	if (respSf != nil) {
		g_dd_storefront = respSf;
	}
	pthread_mutex_unlock(&g_dd_cache_mu);
	if (respSf != nil) {
		rw_learn_storefront(respSf, true);
	}
	if (isBuyHost && u.path != nil && rw_dd_is_buy_product_path(u.path.UTF8String) &&
	    [result respondsToSelector:sel_registerName("data")]) {
		NSData *respBody = ((NSData *(*)(id, SEL))objc_msgSend)(result, sel_registerName("data"));
		if ([respBody isKindOfClass:[NSData class]] && respBody.length > 0 && respBody.length <= 2 * 1024 * 1024) {
			rw_dd_capture_buy_resp_diag(respBody, httpResp.statusCode);
		}
	}
}

static NSURLSession *
rw_dd_session(void)
{
	static NSURLSession *session = nil;
	static RWDDNoRedirectDelegate *delegate = nil;
	static dispatch_once_t onceToken;

	dispatch_once(&onceToken, ^{
		NSURLSessionConfiguration *cfg = [NSURLSessionConfiguration ephemeralSessionConfiguration];
		cfg.timeoutIntervalForRequest = 10.0;
		cfg.timeoutIntervalForResource = 12.0;
		cfg.requestCachePolicy = NSURLRequestReloadIgnoringLocalCacheData;
		cfg.HTTPShouldSetCookies = NO;
		cfg.HTTPCookieStorage = nil;
		cfg.URLCredentialStorage = nil;
		cfg.URLCache = nil;
		cfg.HTTPShouldUsePipelining = NO;
		cfg.HTTPMaximumConnectionsPerHost = 4;
		delegate = [[RWDDNoRedirectDelegate alloc] init];
		session = [NSURLSession sessionWithConfiguration:cfg delegate:delegate delegateQueue:nil];
	});
	return session;
}

static id
rw_get_ivar_obj(id obj, const char *ivar_name)
{
	if (obj == nil || ivar_name == NULL) {
		return nil;
	}
	Class cls = object_getClass(obj);
	Ivar iv = (cls != Nil) ? class_getInstanceVariable(cls, ivar_name) : NULL;
	if (iv == NULL || ivar_getOffset(iv) <= 0) {
		return nil;
	}
	return object_getIvar(obj, iv);
}

static uint64_t
rw_obj_to_u64(id obj)
{
	if ([obj isKindOfClass:[NSNumber class]]) {
		long long sv = [(NSNumber *)obj longLongValue];
		return (sv > 0) ? (uint64_t)sv : 0ULL;
	}
	if ([obj isKindOfClass:[NSString class]]) {
		uint64_t v = 0ULL;
		if (rw_anisette_parse_u64_strict([(NSString *)obj UTF8String], &v)) {
			return v;
		}
	}
	return 0ULL;
}

static id
rw_dd_find_itunes_account(uint64_t dsid)
{
	Class storeCls = objc_getClass("ACAccountStore");
	if (storeCls == Nil) {
		return nil;
	}
	SEL sharedSel = sel_registerName("ams_sharedAccountStore");
	if (![(id)storeCls respondsToSelector:sharedSel]) {
		return nil;
	}
	id store = ((id (*)(id, SEL))objc_msgSend)((id)storeCls, sharedSel);
	if (store == nil) {
		return nil;
	}
	if (dsid > 0ULL) {
		SEL byDsidSel = sel_registerName("ams_iTunesAccountWithDSID:");
		if ([store respondsToSelector:byDsidSel]) {
			id acct = ((id (*)(id, SEL, id))objc_msgSend)(store, byDsidSel, @(dsid));
			if (acct != nil) {
				return acct;
			}
		}
	}
	SEL activeSel = sel_registerName("ams_activeiTunesAccount");
	if ([store respondsToSelector:activeSel]) {
		return ((id (*)(id, SEL))objc_msgSend)(store, activeSel);
	}
	return nil;
}

/*
 * Resolve genuine Store X-Token (passwordToken) matching 23G90
 * -[NSMutableURLRequest(AppleMediaServices) ams_addXTokenHeaderWithAccount:] (0x193ab2a68):
 *   1. Wire-captured X-Token from appstored's own *-buy.itunes.apple.com request
 *   2. -[ACAccount ams_secureToken] (Keychain secure token, NEVER raw account password!)
 *   3. -[ACAccountStore ams_secureTokenForAccount:]
 *   4. Any wire-captured *.itunes.apple.com X-Token
 */
static NSString *
rw_dd_resolve_secure_token(id acct, NSString *buyXtok, NSString *anyXtok, const char **srcOut)
{
	if (srcOut != NULL) {
		*srcOut = "none";
	}
	if (buyXtok.length > 0 && rw_dd_header_value_safe(buyXtok.UTF8String, 4096u)) {
		if (srcOut != NULL) *srcOut = "buy_hdr";
		return buyXtok;
	}
	if (acct != nil) {
		SEL secSel = sel_registerName("ams_secureToken");
		if ([acct respondsToSelector:secSel]) {
			id tok = ((id (*)(id, SEL))objc_msgSend)(acct, secSel);
			if ([tok isKindOfClass:[NSString class]] &&
			    rw_dd_header_value_safe([(NSString *)tok UTF8String], 4096u)) {
				if (srcOut != NULL) *srcOut = "sec_tok";
				return (NSString *)tok;
			}
		}
		Class storeCls = objc_getClass("ACAccountStore");
		SEL sharedSel = sel_registerName("ams_sharedAccountStore");
		SEL storeSecSel = sel_registerName("ams_secureTokenForAccount:");
		if (storeCls != Nil && [(id)storeCls respondsToSelector:sharedSel]) {
			id store = ((id (*)(id, SEL))objc_msgSend)((id)storeCls, sharedSel);
			if (store != nil && [store respondsToSelector:storeSecSel]) {
				id tok = ((id (*)(id, SEL, id))objc_msgSend)(store, storeSecSel, acct);
				if ([tok isKindOfClass:[NSString class]] &&
				    rw_dd_header_value_safe([(NSString *)tok UTF8String], 4096u)) {
					if (srcOut != NULL) *srcOut = "store_sec";
					return (NSString *)tok;
				}
			}
		}
	}
	if (anyXtok.length > 0 && rw_dd_header_value_safe(anyXtok.UTF8String, 4096u)) {
		if (srcOut != NULL) *srcOut = "any_hdr";
		return anyXtok;
	}
	return nil;
}

static NSString *
rw_dd_build_cookie_header_for_host(id acct, NSString *targetHost,
    NSDictionary<NSString *, NSString *> *genCookies,
    NSDictionary<NSString *, NSString *> *buyCookies,
    NSMutableDictionary<NSString *, NSString *> *outMap,
    size_t *countOut, bool *hasMzAtOut)
{
	NSMutableDictionary<NSString *, NSString *> *m = (outMap != nil)
	    ? outMap : [NSMutableDictionary dictionaryWithCapacity:24];
	[m removeAllObjects];
	const char *hostC = (targetHost != nil) ? targetHost.UTF8String : "downloaddispatch.itunes.apple.com";
	NSURL *targetURL = [NSURL URLWithString:[NSString stringWithFormat:@"https://%s/", hostC]];
	NSURL *buyRootURL = [NSURL URLWithString:@"https://buy.itunes.apple.com/"];

	NSHTTPCookieStorage *cs = [NSHTTPCookieStorage sharedHTTPCookieStorage];
	if (cs != nil) {
		if (buyRootURL != nil) {
			rw_dd_merge_cookie_collection(m, [cs cookiesForURL:buyRootURL], hostC);
		}
		if (targetURL != nil) {
			rw_dd_merge_cookie_collection(m, [cs cookiesForURL:targetURL], hostC);
		}
	}
	if (acct != nil) {
		SEL cAllSel = sel_registerName("ams_cookies");
		if ([acct respondsToSelector:cAllSel]) {
			rw_dd_merge_cookie_collection(m, ((id (*)(id, SEL))objc_msgSend)(acct, cAllSel), hostC);
		}
		SEL cUrlSel = sel_registerName("ams_cookiesForURL:");
		if ([acct respondsToSelector:cUrlSel]) {
			if (buyRootURL != nil) {
				rw_dd_merge_cookie_collection(m,
				    ((id (*)(id, SEL, id))objc_msgSend)(acct, cUrlSel, buyRootURL), hostC);
			}
			if (targetURL != nil) {
				rw_dd_merge_cookie_collection(m,
				    ((id (*)(id, SEL, id))objc_msgSend)(acct, cUrlSel, targetURL), hostC);
			}
		}
	}
	if (genCookies != nil) {
		for (NSString *k in genCookies) {
			rw_dd_store_cookie_pair(m, k, genCookies[k]);
		}
	}
	if (buyCookies != nil) {
		for (NSString *k in buyCookies) {
			rw_dd_store_cookie_pair(m, k, buyCookies[k]);
		}
	}

	bool hasMzAt = false;
	NSMutableString *hdr = [NSMutableString stringWithCapacity:512];
	for (NSString *k in m) {
		if (rw_dd_is_mzat_cookie_name(k.UTF8String)) {
			hasMzAt = true;
		}
		if (hdr.length > 0) {
			[hdr appendString:@"; "];
		}
		[hdr appendFormat:@"%@=%@", k, m[k]];
	}
	if (countOut != NULL) *countOut = (size_t)m.count;
	if (hasMzAtOut != NULL) *hasMzAtOut = hasMzAt;
	return hdr;
}

static NSString *
rw_dd_sign_request(NSMutableURLRequest *req, NSData *xmlBody, id bag,
    rw_dd_sign_mode_t mode, const char **sigUsedOut)
{
	if (sigUsedOut != NULL) {
		*sigUsedOut = "none";
	}
	if (mode == RW_DD_SIGN_NONE || req == nil || xmlBody.length == 0) {
		return nil;
	}
	if (mode == RW_DD_SIGN_AMS_BAG && bag != nil) {
		Class mescalCls = objc_getClass("AMSMescal");
		SEL reqSigSel = sel_registerName("signaturePromiseFromRequest:type:bag:");
		if (mescalCls != Nil && [(id)mescalCls respondsToSelector:reqSigSel]) {
			id prom = ((id (*)(id, SEL, id, NSInteger, id))objc_msgSend)(
			    (id)mescalCls, reqSigSel, req, (NSInteger)1, bag);
			if (prom != nil && [prom respondsToSelector:sel_registerName("addFinishBlock:")]) {
				__block NSString *sigStr = nil;
				__block bool timedOut = false;
				dispatch_semaphore_t sem = dispatch_semaphore_create(0);
				void (^fin)(id, id) = ^(id res, id err) {
					(void)err;
					NSString *cand = nil;
					if ([res isKindOfClass:[NSString class]] && [(NSString *)res length] > 0 &&
					    rw_dd_header_value_safe([(NSString *)res UTF8String], 4096u)) {
						cand = [(NSString *)res copy];
					} else if ([res isKindOfClass:[NSData class]] && [(NSData *)res length] > 0) {
						cand = [(NSData *)res base64EncodedStringWithOptions:0];
					}
					pthread_mutex_lock(&g_sync_http_mu);
					if (!timedOut) {
						sigStr = cand;
					}
					pthread_mutex_unlock(&g_sync_http_mu);
					dispatch_semaphore_signal(sem);
				};
				((void (*)(id, SEL, id))objc_msgSend)(prom, sel_registerName("addFinishBlock:"), fin);
				long waited = dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, 4LL * NSEC_PER_SEC));
				NSString *outSig = nil;
				pthread_mutex_lock(&g_sync_http_mu);
				if (waited != 0) {
					timedOut = true;
				} else {
					outSig = sigStr;
				}
				pthread_mutex_unlock(&g_sync_http_mu);
				if (outSig.length > 0) {
					if (sigUsedOut != NULL) {
						*sigUsedOut = "ams_bag";
					}
					return outSig;
				}
			}
		}
	}
	/* Fallback (or explicit SHA1_20): sign 20-byte SHA-1 of XML body (matches AMSMescal Type 1) */
	uint8_t sha20[20];
	rw_dd_sha1((const uint8_t *)xmlBody.bytes, (size_t)xmlBody.length, sha20);
	NSData *sig = rw_sapd_sign([NSData dataWithBytes:sha20 length:sizeof(sha20)]);
	if (sig.length > 0) {
		NSString *sigB64 = [sig base64EncodedStringWithOptions:0];
		if (sigB64.length > 0) {
			if (sigUsedOut != NULL) {
				*sigUsedOut = "sha1_20";
			}
			return sigB64;
		}
	}
	return nil;
}

static NSData *
rw_dd_post_plist_signed(NSString *urlStr, NSDictionary<NSString *, NSString *> *headers,
    NSDictionary *bodyDict, bool allowAppleRedirects, rw_dd_sign_mode_t signMode, id bag,
    const char **sigUsedOut, long *httpStatusOut)
{
	if (httpStatusOut != NULL) {
		*httpStatusOut = 0;
	}
	if (sigUsedOut != NULL) {
		*sigUsedOut = "none";
	}
	if (urlStr == nil || bodyDict == nil) {
		return nil;
	}
	NSError *serErr = nil;
	NSData *xmlBody = [NSPropertyListSerialization dataWithPropertyList:bodyDict
	                                                             format:NSPropertyListXMLFormat_v1_0
	                                                            options:0
	                                                              error:&serErr];
	if (xmlBody.length == 0) {
		return nil;
	}

	NSURL *curURL = [NSURL URLWithString:urlStr];
	if (curURL == nil) {
		return nil;
	}
	NSMutableDictionary<NSString *, NSString *> *effHdrs = (headers != nil)
	    ? [headers mutableCopy] : [NSMutableDictionary dictionary];
	if (signMode != RW_DD_SIGN_NONE) {
		NSMutableURLRequest *signReq = [NSMutableURLRequest requestWithURL:curURL];
		signReq.HTTPMethod = @"POST";
		signReq.HTTPBody = xmlBody;
		for (NSString *k in effHdrs) {
			NSString *v = effHdrs[k];
			if ([v isKindOfClass:[NSString class]] && v.length > 0) {
				[signReq setValue:v forHTTPHeaderField:k];
			}
		}
		NSString *sigHdr = rw_dd_sign_request(signReq, xmlBody, bag, signMode, sigUsedOut);
		if (sigHdr.length > 0) {
			rw_dd_set_header_ci(effHdrs, @"X-Apple-ActionSignature", sigHdr);
		}
	}
	NSString *origHost = curURL.host.lowercaseString;
	NSData *finalResp = nil;
	long finalStatus = 0;

	int maxHops = allowAppleRedirects ? 4 : 1;
	for (int hop = 0; hop < maxHops; hop++) {
		NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:curURL];
		req.HTTPMethod = @"POST";
		req.HTTPBody = xmlBody;
		for (NSString *k in effHdrs) {
			NSString *v = effHdrs[k];
			if ([v isKindOfClass:[NSString class]] && v.length > 0) {
				[req setValue:v forHTTPHeaderField:k];
			}
		}

		t_in_dd_fetch++;
		long status = 0;
		NSString *redirLoc = nil;
		NSData *respData = rw_sync_http_request(rw_dd_session(), req, 12, 2u * 1024u * 1024u, &status, &redirLoc);
		t_in_dd_fetch--;

		finalStatus = status;
		finalResp = respData;
		if (!allowAppleRedirects || redirLoc.length == 0 || hop + 1 >= maxHops) {
			break;
		}
		NSURL *nextURL = [NSURL URLWithString:redirLoc relativeToURL:curURL].absoluteURL;
		char nextHost[256] = "";
		if (nextURL == nil || !rw_dd_redirect_url_allowed(nextURL.absoluteString.UTF8String, nextHost, sizeof(nextHost))) {
			break;
		}
		/* Never forward X-Token or X-Apple-GS-Token across host boundary on redirect */
		if (origHost != nil && !rw_dd_str_eq_ci(origHost.UTF8String, nextHost)) {
			rw_dd_set_header_ci(effHdrs, @"X-Token", nil);
			rw_dd_set_header_ci(effHdrs, @"X-Apple-GS-Token", nil);
			rw_dd_set_header_ci(effHdrs, @"X-Apple-GS-Token-Identifier", nil);
		}
		curURL = nextURL;
	}

	if (httpStatusOut != NULL) {
		*httpStatusOut = finalStatus;
	}
	return finalResp;
}

static NSData *
rw_dd_post_plist_ex(NSString *urlStr, NSDictionary<NSString *, NSString *> *headers,
    NSDictionary *bodyDict, bool allowAppleRedirects, bool signMescal, long *httpStatusOut)
{
	return rw_dd_post_plist_signed(urlStr, headers, bodyDict, allowAppleRedirects,
	    signMescal ? RW_DD_SIGN_SHA1_20 : RW_DD_SIGN_NONE, nil, NULL, httpStatusOut);
}

typedef struct {
	char fail[32];
	long plist_status;
	size_t songs_count;
	size_t dp_len;
	uint64_t uncompressed_size;
	char keys[128];
	char msg[72];
} rw_dd_diag_t;

static void
rw_dd_diag_init(rw_dd_diag_t *d)
{
	if (d == NULL) {
		return;
	}
	memset(d, 0, sizeof(*d));
	strlcpy(d->fail, "none", sizeof(d->fail));
	d->plist_status = -1;
	strlcpy(d->keys, "none", sizeof(d->keys));
	strlcpy(d->msg, "none", sizeof(d->msg));
}

static void
rw_dd_collect_diag_from_root(NSDictionary *root, rw_dd_diag_t *diag)
{
	if (root == nil || diag == NULL) {
		return;
	}
	/* Collect strictly allowlisted structural top-level key names only */
	char kbuf[128] = "";
	size_t kpos = 0u;
	size_t other_cnt = 0u;
	NSArray *sortedKeys = [[root allKeys] sortedArrayUsingComparator:^NSComparisonResult(id a, id b) {
		NSString *sa = [a isKindOfClass:[NSString class]] ? (NSString *)a : @"";
		NSString *sb = [b isKindOfClass:[NSString class]] ? (NSString *)b : @"";
		return [sa compare:sb];
	}];
	for (id k in sortedKeys) {
		if (![k isKindOfClass:[NSString class]]) {
			other_cnt++;
			continue;
		}
		const char *ks = [(NSString *)k UTF8String];
		if (!rw_dd_is_safe_diag_key(ks)) {
			other_cnt++;
			continue;
		}
		size_t kl = strlen(ks);
		if (kpos + kl + 2u < sizeof(kbuf) - 12u) {
			if (kpos > 0u) {
				kbuf[kpos++] = ',';
			}
			memcpy(kbuf + kpos, ks, kl);
			kpos += kl;
			kbuf[kpos] = '\0';
		}
	}
	if (other_cnt > 0u) {
		snprintf(kbuf + kpos, sizeof(kbuf) - kpos, "%s+%zu", kpos > 0u ? "," : "", other_cnt);
	}
	strlcpy(diag->keys, kbuf[0] != '\0' ? kbuf : "empty", sizeof(diag->keys));

	id cm = root[@"customerMessage"];
	if ([cm isKindOfClass:[NSString class]] && [(NSString *)cm length] > 0) {
		rw_dd_sanitize_customer_msg([(NSString *)cm UTF8String], diag->msg, sizeof(diag->msg));
	}
	id stObj = root[@"status"];
	if ([stObj isKindOfClass:[NSNumber class]]) {
		diag->plist_status = (long)[(NSNumber *)stObj integerValue];
	}
	id songsObj = root[@"songList"];
	if ([songsObj isKindOfClass:[NSArray class]]) {
		diag->songs_count = (size_t)[(NSArray *)songsObj count];
	}
}

static bool
rw_dd_parse_asset_plist(NSData *respData, const char *sourceTag,
    NSString *__autoreleasing *outURL, uint64_t *outFileSize,
    NSArray<NSString *> *__autoreleasing *outChunkHashes, uint32_t *outChunkSize,
    NSData *__autoreleasing *outSinf, const char **outSourceTag,
    rw_dd_diag_t *diagOut)
{
	rw_dd_diag_t localDiag;
	rw_dd_diag_t *diag = (diagOut != NULL) ? diagOut : &localDiag;
	rw_dd_diag_init(diag);

	if (respData.length == 0) {
		strlcpy(diag->fail, "empty_body", sizeof(diag->fail));
		return false;
	}
	id plist = [NSPropertyListSerialization propertyListWithData:respData
	                                                     options:NSPropertyListImmutable
	                                                      format:NULL
	                                                       error:nil];
	if (![plist isKindOfClass:[NSDictionary class]]) {
		strlcpy(diag->fail, "not_plist", sizeof(diag->fail));
		return false;
	}
	NSDictionary *root = (NSDictionary *)plist;
	rw_dd_collect_diag_from_root(root, diag);

	id ft = root[@"failureType"];
	if ([ft isKindOfClass:[NSString class]] && [(NSString *)ft length] > 0) {
		char sft[24];
		rw_dd_sanitize_customer_msg([(NSString *)ft UTF8String], sft, sizeof(sft));
		for (size_t i = 0u; sft[i] != '\0'; i++) {
			if (sft[i] == ' ') sft[i] = '_';
		}
		strlcpy(diag->fail, sft[0] != '\0' ? sft : "fail", sizeof(diag->fail));
		return false;
	}
	if ([ft isKindOfClass:[NSNumber class]] && [(NSNumber *)ft longLongValue] != 0) {
		snprintf(diag->fail, sizeof(diag->fail), "%lld", [(NSNumber *)ft longLongValue]);
		return false;
	}
	id metricsObj = root[@"metrics"];
	if ([metricsObj isKindOfClass:[NSDictionary class]]) {
		id mc = ((NSDictionary *)metricsObj)[@"messageCode"];
		if ([mc isKindOfClass:[NSNumber class]] && [(NSNumber *)mc longLongValue] != 0) {
			snprintf(diag->fail, sizeof(diag->fail), "mc=%lld", [(NSNumber *)mc longLongValue]);
		} else if ([mc isKindOfClass:[NSString class]] && [(NSString *)mc length] > 0 &&
		           ![(NSString *)mc isEqualToString:@"0"]) {
			char smc[20];
			rw_dd_sanitize_customer_msg([(NSString *)mc UTF8String], smc, sizeof(smc));
			for (size_t i = 0u; smc[i] != '\0'; i++) {
				if (smc[i] == ' ') smc[i] = '_';
			}
			snprintf(diag->fail, sizeof(diag->fail), "mc=%s", smc[0] != '\0' ? smc : "err");
		}
	}
	id stObj = root[@"status"];
	if ([stObj isKindOfClass:[NSNumber class]] && [(NSNumber *)stObj integerValue] != 0) {
		if (strcmp(diag->fail, "none") == 0) {
			snprintf(diag->fail, sizeof(diag->fail), "st=%ld", (long)[(NSNumber *)stObj integerValue]);
		}
		return false;
	}
	id songsObj = root[@"songList"];
	if (![songsObj isKindOfClass:[NSArray class]] || [(NSArray *)songsObj count] == 0) {
		if (strcmp(diag->fail, "none") == 0) {
			strlcpy(diag->fail, "no_songs", sizeof(diag->fail));
		}
		return false;
	}
	id firstObj = [(NSArray *)songsObj objectAtIndex:0];
	if (![firstObj isKindOfClass:[NSDictionary class]]) {
		strlcpy(diag->fail, "bad_item", sizeof(diag->fail));
		return false;
	}
	NSDictionary *item = (NSDictionary *)firstObj;
	id urlObj = item[@"URL"];
	if (![urlObj isKindOfClass:[NSString class]]) {
		strlcpy(diag->fail, "no_url", sizeof(diag->fail));
		return false;
	}
	NSString *urlStr = (NSString *)urlObj;
	id dpObj = item[@"dpInfo"] != nil ? item[@"dpInfo"] : item[@"dp-info"];
	size_t dpLen = 0u;
	if ([dpObj isKindOfClass:[NSData class]]) {
		dpLen = (size_t)[(NSData *)dpObj length];
	} else if ([dpObj isKindOfClass:[NSString class]]) {
		dpLen = (size_t)[(NSString *)dpObj length];
	}
	diag->dp_len = dpLen;

	uint64_t fileSize = 0ULL;
	uint64_t uncompressedSize = 0ULL;
	id assetInfo = item[@"asset-info"];
	if ([assetInfo isKindOfClass:[NSDictionary class]]) {
		NSDictionary *ai = (NSDictionary *)assetInfo;
		fileSize = rw_obj_to_u64(ai[@"file-size"]);
		uncompressedSize = rw_obj_to_u64(ai[@"uncompressedSize"]);
		if (uncompressedSize == 0ULL) {
			uncompressedSize = rw_obj_to_u64(ai[@"uncompressed-size"]);
		}
	}
	if (uncompressedSize == 0ULL) {
		uncompressedSize = rw_obj_to_u64(item[@"uncompressedSize"]);
	}
	if (uncompressedSize == 0ULL) {
		uncompressedSize = rw_obj_to_u64(item[@"uncompressed-size"]);
	}
	id metaObj = item[@"metadata"];
	if (uncompressedSize == 0ULL && [metaObj isKindOfClass:[NSDictionary class]]) {
		NSDictionary *md = (NSDictionary *)metaObj;
		uncompressedSize = rw_obj_to_u64(md[@"uncompressedSize"]);
		if (uncompressedSize == 0ULL) {
			uncompressedSize = rw_obj_to_u64(md[@"uncompressed-size"]);
		}
	}
	diag->uncompressed_size = uncompressedSize;
	if (!rw_dd_validate_asset(urlStr.UTF8String, dpLen, fileSize)) {
		strlcpy(diag->fail, dpLen > 0u ? "has_dpinfo" : "bad_url", sizeof(diag->fail));
		return false;
	}

	NSArray<NSString *> *chunkHashes = nil;
	uint32_t chunkSize = 0u;
	id chunksObj = item[@"chunks"];
	if ([chunksObj isKindOfClass:[NSDictionary class]]) {
		NSDictionary *cd = (NSDictionary *)chunksObj;
		uint64_t csz = rw_obj_to_u64(cd[@"chunkSize"]);
		id hObj = cd[@"hashes"];
		if (csz > 0ULL && csz <= (uint64_t)UINT32_MAX &&
		    [hObj isKindOfClass:[NSArray class]] && [(NSArray *)hObj count] > 0) {
			BOOL allStr = YES;
			for (id h in (NSArray *)hObj) {
				if (![h isKindOfClass:[NSString class]] || [(NSString *)h length] < 32) {
					allStr = NO;
					break;
				}
			}
			if (allStr) {
				chunkHashes = (NSArray<NSString *> *)hObj;
				chunkSize = (uint32_t)csz;
			}
		}
	}

	NSData *sinfData = nil;
	id sinfsObj = item[@"sinfs"];
	if ([sinfsObj isKindOfClass:[NSArray class]]) {
		for (id sEntry in (NSArray *)sinfsObj) {
			if ([sEntry isKindOfClass:[NSDictionary class]]) {
				id sd = ((NSDictionary *)sEntry)[@"sinf"];
				if ([sd isKindOfClass:[NSData class]] && [(NSData *)sd length] > 0) {
					sinfData = (NSData *)sd;
					break;
				}
			}
		}
	}

	if (outURL == NULL) {
		return false;
	}
	*outURL = urlStr;
	if (outFileSize != NULL) *outFileSize = fileSize;
	if (outChunkHashes != NULL) *outChunkHashes = chunkHashes;
	if (outChunkSize != NULL) *outChunkSize = chunkSize;
	if (outSinf != NULL) *outSinf = sinfData;
	if (outSourceTag != NULL) *outSourceTag = sourceTag;
	return true;
}

static void
rw_dd_capture_buy_resp_diag(NSData *data, long httpStatus)
{
	if (data.length == 0) {
		return;
	}
	rw_dd_diag_t d;
	(void)rw_dd_parse_asset_plist(data, "NativeBuy",
	    NULL, NULL, NULL, NULL, NULL, NULL, &d);
	NSString *sum = [NSString stringWithFormat:@"http=%ld,fail=%.16s,songs=%zu,dp=%zu,keys=%.64s",
	    httpStatus, d.fail, d.songs_count, d.dp_len, d.keys];
	pthread_mutex_lock(&g_dd_cache_mu);
	g_dd_win_buy_resp_summary = sum;
	pthread_mutex_unlock(&g_dd_cache_mu);
	if (httpStatus != 200L || d.songs_count == 0u) {
		rw_log("unixnu_auth[appstored]: NativeBuy diag http=%ld fail=%.24s st=%ld keys=%.80s msg=\"%.64s\"\n",
		    httpStatus, d.fail, d.plist_status, d.keys, d.msg);
	}
}

static void
rw_dd_set_header_ci_if_missing(NSMutableDictionary<NSString *, NSString *> *dict,
    NSString *key, NSString *val)
{
	if (dict == nil || key == nil || val.length == 0) {
		return;
	}
	for (NSString *ek in dict) {
		if ([ek caseInsensitiveCompare:key] == NSOrderedSame && dict[ek].length > 0) {
			return;
		}
	}
	dict[key] = val;
}

static NSMutableDictionary *
rw_dd_build_cloned_body(NSDictionary *winBuyBody, NSString *itemStr, NSString *evidStr,
    NSString *effGuid, NSString *kbsyncB64, NSString *serialB64,
    NSString *pricingParamOverride, NSString *corrSuffix)
{
	NSMutableDictionary *b = nil;
	if (winBuyBody.count > 0) {
		b = [winBuyBody mutableCopy];
		if (b[@"salableAdamId"] == nil && itemStr.length > 0) {
			b[@"salableAdamId"] = itemStr;
		}
		if (b[@"guid"] == nil && effGuid.length > 0) {
			b[@"guid"] = effGuid;
		}
		if (b[@"kbsync"] == nil && kbsyncB64.length > 0) {
			b[@"kbsync"] = kbsyncB64;
		}
		if (pricingParamOverride.length > 0) {
			b[@"pricingParameters"] = pricingParamOverride;
		}
		b[@"needDiv"] = @"0";
		if (evidStr.length > 0 && b[@"appExtVrsId"] == nil && b[@"externalVersionId"] == nil) {
			b[@"appExtVrsId"] = evidStr;
		}
		/* Refresh mtEventTime & clientCorrelationKey to avoid duplicate-tx Error 1004 replay */
		if (b[@"mtEventTime"] != nil) {
			struct timeval tv;
			gettimeofday(&tv, NULL);
			unsigned long long nowMs = (unsigned long long)tv.tv_sec * 1000ULL +
			    (unsigned long long)(tv.tv_usec / 1000);
			if ([b[@"mtEventTime"] isKindOfClass:[NSNumber class]]) {
				b[@"mtEventTime"] = @(nowMs);
			} else {
				b[@"mtEventTime"] = [NSString stringWithFormat:@"%llu", nowMs];
			}
		}
		if (corrSuffix.length > 0 && [b[@"clientCorrelationKey"] isKindOfClass:[NSString class]]) {
			NSString *origCk = (NSString *)b[@"clientCorrelationKey"];
			if (origCk.length > 0 && origCk.length + corrSuffix.length <= 128) {
				b[@"clientCorrelationKey"] = [origCk stringByAppendingString:corrSuffix];
			}
		}
	} else {
		b = [NSMutableDictionary dictionaryWithDictionary:@{
			@"buyWithoutAuthorization": @"true",
			@"creditDisplay": @"",
			@"guid": effGuid ?: @"",
			@"hasAskedToFulfillPreorder": @"true",
			@"hasDoneAgeCheck": @"true",
			@"kbsync": kbsyncB64 ?: @"",
			@"needDiv": @"0",
			@"pricingParameters": pricingParamOverride.length > 0 ? pricingParamOverride : @"STDRDL",
			@"productType": @"C",
			@"salableAdamId": itemStr ?: @"",
			@"serialNumber": serialB64 ?: @"",
		}];
		if (evidStr.length > 0) {
			b[@"appExtVrsId"] = evidStr;
		}
	}
	return b;
}

static bool
rw_dd_fetch_plaintext_asset(uint64_t itemId, uint64_t evid, uint64_t dsidHint,
    NSString *storefrontHint,
    NSString *__autoreleasing *outURL, uint64_t *outFileSize, uint64_t *outUncompressedSize,
    NSArray<NSString *> *__autoreleasing *outChunkHashes, uint32_t *outChunkSize,
    NSData *__autoreleasing *outSinf, const char **outSourceTag)
{
	if (outUncompressedSize != NULL) {
		*outUncompressedSize = 0ULL;
	}
	if (itemId == 0ULL || outURL == NULL) {
		return false;
	}
	int64_t t0_ms = rw_monotonic_ms();

	id acct = rw_dd_find_itunes_account(dsidHint);
	uint64_t dsid = dsidHint;
	if (dsid == 0ULL && acct != nil) {
		dsid = rw_account_extract_dsid(acct);
	}

	NSString *cachedSf = nil;
	NSString *cachedAnyXtok = nil;
	NSString *cachedBuyXtok = nil;
	NSString *cachedAdsid = nil;
	NSString *cachedBuyHost = nil;
	NSDictionary<NSString *, NSString *> *snapGenCookies = nil;
	NSDictionary<NSString *, NSString *> *snapBuyCookies = nil;
	NSDictionary<NSString *, NSString *> *winBuyHdrs = nil;
	NSDictionary<NSString *, NSString *> *winBuyAllHdrs = nil;
	NSDictionary *winBuyBody = nil;
	id winBuyBag = nil;
	NSString *winBuyCookieRaw = nil;
	NSString *winBuyUA = nil;
	NSString *winBuyURL = nil;
	NSString *winBuyGuid = nil;
	NSString *winBuyGuidRaw = nil;
	NSString *winHdrNames = nil;
	NSString *winBodyKeys = nil;
	NSString *winThinHdrs = nil;
	NSString *winRespSummary = nil;

	pthread_mutex_lock(&g_dd_cache_mu);
	if (dsid == 0ULL) {
		dsid = g_dd_dsid;
	}
	cachedSf = g_dd_storefront;
	cachedAnyXtok = g_dd_xtoken;
	cachedBuyXtok = g_dd_buy_xtoken;
	cachedAdsid = g_dd_adsid;
	cachedBuyHost = g_dd_buy_host;
	snapGenCookies = (g_dd_cookies != nil) ? [g_dd_cookies copy] : nil;
	snapBuyCookies = (g_dd_buy_cookies != nil) ? [g_dd_buy_cookies copy] : nil;
	winBuyHdrs = (g_dd_win_buy_hdrs != nil) ? [g_dd_win_buy_hdrs copy] : nil;
	winBuyAllHdrs = (g_dd_win_buy_all_hdrs != nil) ? [g_dd_win_buy_all_hdrs copy] : nil;
	winBuyBody = g_dd_win_buy_body;
	winBuyBag = g_dd_win_buy_bag;
	winBuyCookieRaw = g_dd_win_buy_cookie_raw;
	winBuyUA = g_dd_win_buy_ua;
	winBuyURL = g_dd_win_buy_url;
	winBuyGuid = g_dd_win_buy_guid;
	winBuyGuidRaw = g_dd_win_buy_guid_raw;
	winHdrNames = g_dd_win_buy_hdr_names;
	winBodyKeys = g_dd_win_buy_body_keys;
	winThinHdrs = g_dd_win_buy_thin_hdrs;
	winRespSummary = g_dd_win_buy_resp_summary;
	pthread_mutex_unlock(&g_dd_cache_mu);

	if (dsid == 0ULL) {
		rw_log("unixnu_auth[appstored]: DownloadDispatch skip item=%llu (no dsid)\n",
		    (unsigned long long)itemId);
		return false;
	}

	/* Obtain session-bound GUID & paired kbsync:
	 *   1. Exact winning buyProduct GUID (12/24/32/40-hex, matches X-Token & mz_at0 session binding!)
	 *   2. AMSDevice.deviceGUID
	 *   3. Fallback store_guid (12-hex) only if device GUID unavailable
	 */
	char rawGuid[48] = "";
	const char *guidSrc = "none";
	NSData *kbsyncData = nil;
	if (winBuyGuid.length > 0) {
		kbsyncData = rw_fetch_local_kbsync_for_hw(dsid, winBuyGuid, false, rawGuid, sizeof(rawGuid));
		if (kbsyncData.length >= 64) {
			guidSrc = "win_buy";
		}
	}
	if (kbsyncData.length < 64) {
		kbsyncData = rw_fetch_local_kbsync_for_hw(dsid, nil, false, rawGuid, sizeof(rawGuid));
		if (kbsyncData.length >= 64) {
			guidSrc = "dev_guid";
		}
	}
	if (kbsyncData.length < 64) {
		kbsyncData = rw_fetch_local_kbsync_ex(dsid, true, rawGuid, sizeof(rawGuid));
		if (kbsyncData.length >= 64) {
			guidSrc = "store_guid";
		}
	}
	uint8_t tail4[4] = { 0u, 0u, 0u, 0u };
	char cleanGuid[41] = "";
	size_t guidHexLen = 0u;
	if (kbsyncData.length < 64 || !rw_dd_parse_hw_tail4_hex(rawGuid, tail4, cleanGuid, &guidHexLen)) {
		rw_log("unixnu_auth[appstored]: DownloadDispatch skip item=%llu (kbsync/guid unavailable)\n",
		    (unsigned long long)itemId);
		return false;
	}
	uint8_t serial9[9];
	rw_dd_build_serial_bytes_tail4(tail4, serial9);
	NSString *serialB64 = [[NSData dataWithBytes:serial9 length:sizeof(serial9)] base64EncodedStringWithOptions:0];
	NSString *kbsyncB64 = [kbsyncData base64EncodedStringWithOptions:0];
	NSString *guidStr = [NSString stringWithUTF8String:cleanGuid];
	NSString *effGuid = (winBuyGuidRaw.length > 0) ? winBuyGuidRaw : guidStr;
	NSString *dsidStr = [NSString stringWithFormat:@"%llu", (unsigned long long)dsid];
	NSString *itemStr = [NSString stringWithFormat:@"%llu", (unsigned long long)itemId];
	NSString *evidStr = (evid > 0ULL) ? [NSString stringWithFormat:@"%llu", (unsigned long long)evid] : nil;

	NSString *storefront = nil;
	if ([storefrontHint isKindOfClass:[NSString class]] && rw_dd_header_value_safe(storefrontHint.UTF8String, 64u)) {
		storefront = storefrontHint;
	} else if (acct != nil && [acct respondsToSelector:sel_registerName("ams_storefront")]) {
		id asf = ((id (*)(id, SEL))objc_msgSend)(acct, sel_registerName("ams_storefront"));
		if ([asf isKindOfClass:[NSString class]] && rw_dd_header_value_safe([(NSString *)asf UTF8String], 64u)) {
			storefront = (NSString *)asf;
		}
	}
	if (storefront == nil) {
		storefront = (cachedSf.length > 0) ? cachedSf : (g_storefront != nil ? g_storefront : @DEFAULT_STOREFRONT);
	}

	const char *xtokSrc = "none";
	NSString *secToken = rw_dd_resolve_secure_token(acct, cachedBuyXtok, cachedAnyXtok, &xtokSrc);

	NSString *adsid = cachedAdsid;
	if (adsid.length == 0 && acct != nil && [acct respondsToSelector:sel_registerName("ams_altDSID")]) {
		id ad = ((id (*)(id, SEL))objc_msgSend)(acct, sel_registerName("ams_altDSID"));
		if ([ad isKindOfClass:[NSString class]] && rw_dd_header_value_safe([(NSString *)ad UTF8String], 128u)) {
			adsid = (NSString *)ad;
		}
	}

	NSMutableDictionary<NSString *, NSString *> *ddCookieMap = [NSMutableDictionary dictionaryWithCapacity:24];
	size_t ddCkCount = 0u;
	bool ddHasMzAt = false;
	NSString *ddCookieHdr = rw_dd_build_cookie_header_for_host(
	    acct, @"downloaddispatch.itunes.apple.com", snapGenCookies, snapBuyCookies,
	    ddCookieMap, &ddCkCount, &ddHasMzAt);

	NSString *buyHost = nil;
	if (cachedBuyHost.length > 0 && rw_dd_is_buy_host(cachedBuyHost.UTF8String)) {
		buyHost = cachedBuyHost;
	} else {
		NSString *itspodVal = ddCookieMap[@"itspod"];
		if (itspodVal.length > 0) {
			char pbuf[64] = "";
			if (rw_dd_build_pod_buy_host(itspodVal.UTF8String, pbuf, sizeof(pbuf))) {
				buyHost = [NSString stringWithUTF8String:pbuf];
			}
		}
	}
	if (buyHost == nil) {
		buyHost = @RW_DD_DEFAULT_BUY_HOST;
	}
	char podTag[16] = "none";
	rw_dd_extract_pod_tag(buyHost.UTF8String, podTag, sizeof(podTag));

	NSMutableDictionary<NSString *, NSString *> *buyCookieMap = [NSMutableDictionary dictionaryWithCapacity:24];
	size_t buyCkCount = 0u;
	bool buyHasMzAt = false;
	NSDictionary<NSString *, NSString *> *buyGenFallback =
	    (snapBuyCookies.count > 0) ? nil : snapGenCookies;
	NSString *buyCookieHdr = rw_dd_build_cookie_header_for_host(
	    acct, buyHost, buyGenFallback, snapBuyCookies,
	    buyCookieMap, &buyCkCount, &buyHasMzAt);

	int hasRawCk = (winBuyCookieRaw.length > 0 &&
	    rw_dd_header_value_safe(winBuyCookieRaw.UTF8String, 65536u)) ? 1 : 0;
	NSString *effBuyCookie = (hasRawCk != 0) ? winBuyCookieRaw : buyCookieHdr;
	NSString *effDdCookie = (hasRawCk != 0) ? winBuyCookieRaw : ddCookieHdr;

	/* Attach all 3 Anisette channels: Store AMD (type=2), Store V1 MD (type=1),
	 * and persistent general GSA ADI (X-Apple-I-MD* via GET /) so md=0 never starves. */
	NSDictionary *amdHdrs = rw_fetch_store_amd_headers();
	NSDictionary *mdHdrs = (acct != nil) ? rw_ams_anisette_headers_for_type(1L, acct) : nil;
	NSDictionary *imdHdrs = rw_fetch_anisette_headers();
	int hasAmd = (amdHdrs != nil && amdHdrs[@"X-Apple-AMD"] != nil && amdHdrs[@"X-Apple-AMD-M"] != nil) ? 1 : 0;
	int hasMd = (mdHdrs != nil && mdHdrs[@"X-Apple-MD"] != nil && mdHdrs[@"X-Apple-MD-M"] != nil) ? 1 : 0;
	int hasImd = (imdHdrs != nil && imdHdrs[@"X-Apple-I-MD"] != nil && imdHdrs[@"X-Apple-I-MD-M"] != nil) ? 1 : 0;
	int hasBag = (winBuyBag != nil) ? 1 : 0;

	/* Configurator base headers for Stages 1..5 */
	NSMutableDictionary<NSString *, NSString *> *baseHdrs = [NSMutableDictionary dictionaryWithCapacity:24];
	if (winBuyHdrs != nil) {
		for (NSString *k in winBuyHdrs) {
			if (!rw_dd_is_cloneable_auth_header(k.UTF8String)) {
				continue;
			}
			NSString *v = winBuyHdrs[k];
			if ([v isKindOfClass:[NSString class]] && rw_dd_header_value_safe(v.UTF8String, 4096u)) {
				rw_dd_set_header_ci(baseHdrs, k, v);
			}
		}
	}
	rw_dd_set_header_ci(baseHdrs, @"User-Agent", @RW_DD_CONFIGURATOR_UA);
	rw_dd_set_header_ci(baseHdrs, @"Accept", @"*/*");
	rw_dd_set_header_ci_if_missing(baseHdrs, @"Accept-Language", @"en-US");
	rw_dd_set_header_ci(baseHdrs, @"X-Dsid", dsidStr);
	rw_dd_set_header_ci(baseHdrs, @"iCloud-DSID", dsidStr);
	rw_dd_set_header_ci_if_missing(baseHdrs, @"X-Apple-Store-Front", storefront);
	rw_dd_set_header_ci_if_missing(baseHdrs, @"X-Apple-Tz", @"0");
	rw_dd_set_header_ci(baseHdrs, @"X-Guid", effGuid);
	if (secToken.length > 0) {
		rw_dd_set_header_ci(baseHdrs, @"X-Token", secToken);
	}
	if (adsid.length > 0) {
		rw_dd_set_header_ci(baseHdrs, @"X-Apple-ADSID", adsid);
	}
	if (imdHdrs != nil) {
		for (NSString *k in imdHdrs) {
			id v = imdHdrs[k];
			if ([v isKindOfClass:[NSString class]] && [(NSString *)v length] > 0) {
				rw_dd_set_header_ci(baseHdrs, k, (NSString *)v);
			}
		}
	}
	if (amdHdrs != nil) {
		for (NSString *k in amdHdrs) {
			id v = amdHdrs[k];
			if ([v isKindOfClass:[NSString class]] && [(NSString *)v length] > 0) {
				rw_dd_set_header_ci(baseHdrs, k, (NSString *)v);
			}
		}
	}
	if (mdHdrs != nil) {
		for (NSString *k in mdHdrs) {
			id v = mdHdrs[k];
			if ([v isKindOfClass:[NSString class]] && [(NSString *)v length] > 0) {
				rw_dd_set_header_ci(baseHdrs, k, (NSString *)v);
			}
		}
	}

	/* Full cloned headers for Stage 6 (preserves exact winning buyProduct headers minus thinning/hop-by-hop) */
	NSMutableDictionary<NSString *, NSString *> *cloneHdrs = [NSMutableDictionary dictionaryWithCapacity:28];
	if (winBuyAllHdrs != nil) {
		for (NSString *k in winBuyAllHdrs) {
			if (!rw_dd_is_cloneable_buy_header(k.UTF8String)) {
				continue;
			}
			NSString *v = winBuyAllHdrs[k];
			if ([v isKindOfClass:[NSString class]] && rw_dd_header_value_safe(v.UTF8String, 4096u)) {
				rw_dd_set_header_ci(cloneHdrs, k, v);
			}
		}
	}
	rw_dd_set_header_ci_if_missing(cloneHdrs, @"Accept", @"*/*");
	rw_dd_set_header_ci_if_missing(cloneHdrs, @"Accept-Language", @"en-US");
	rw_dd_set_header_ci_if_missing(cloneHdrs, @"X-Dsid", dsidStr);
	rw_dd_set_header_ci_if_missing(cloneHdrs, @"iCloud-DSID", dsidStr);
	rw_dd_set_header_ci_if_missing(cloneHdrs, @"X-Apple-Store-Front", storefront);
	rw_dd_set_header_ci_if_missing(cloneHdrs, @"X-Apple-Tz", @"0");
	if (secToken.length > 0) {
		rw_dd_set_header_ci_if_missing(cloneHdrs, @"X-Token", secToken);
	}
	if (adsid.length > 0) {
		rw_dd_set_header_ci_if_missing(cloneHdrs, @"X-Apple-ADSID", adsid);
	}
	if (winBuyUA.length > 0) {
		rw_dd_set_header_ci(cloneHdrs, @"User-Agent", winBuyUA);
	}
	rw_dd_set_header_ci(cloneHdrs, @"Content-Type", @"application/x-apple-plist");
	if (effBuyCookie.length > 0) {
		rw_dd_set_header_ci(cloneHdrs, @"Cookie", effBuyCookie);
	}
	if (imdHdrs != nil) {
		for (NSString *k in imdHdrs) {
			id v = imdHdrs[k];
			if ([v isKindOfClass:[NSString class]] && [(NSString *)v length] > 0) {
				rw_dd_set_header_ci(cloneHdrs, k, (NSString *)v);
			}
		}
	}
	if (amdHdrs != nil) {
		for (NSString *k in amdHdrs) {
			id v = amdHdrs[k];
			if ([v isKindOfClass:[NSString class]] && [(NSString *)v length] > 0) {
				rw_dd_set_header_ci(cloneHdrs, k, (NSString *)v);
			}
		}
	}
	if (mdHdrs != nil) {
		for (NSString *k in mdHdrs) {
			id v = mdHdrs[k];
			if ([v isKindOfClass:[NSString class]] && [(NSString *)v length] > 0) {
				rw_dd_set_header_ci(cloneHdrs, k, (NSString *)v);
			}
		}
	}

	int hasGs = 0;
	for (NSString *k in cloneHdrs) {
		if ([k caseInsensitiveCompare:@"X-Apple-GS-Token"] == NSOrderedSame && cloneHdrs[k].length > 0) {
			hasGs = 1;
			break;
		}
	}

	const char *kbType = "none";
	if (winBuyBody[@"kbsync"] != nil) {
		kbType = [winBuyBody[@"kbsync"] isKindOfClass:[NSData class]] ? "data"
		    : ([winBuyBody[@"kbsync"] isKindOfClass:[NSString class]] ? "str" : "other");
	}
	const char *hdrNamesC = (winHdrNames.length > 0) ? winHdrNames.UTF8String : "none";
	const char *bodyKeysC = (winBodyKeys.length > 0) ? winBodyKeys.UTF8String : "none";
	const char *thinHdrsC = (winThinHdrs.length > 0) ? winThinHdrs.UTF8String : "none";
	const char *respSumC = (winRespSummary.length > 0) ? winRespSummary.UTF8String : "none";
	rw_log("unixnu_auth[appstored]: DownloadDispatch ctx item=%llu pod=%s guid_len=%zu guid_src=%s xtok=%s gs=%d amd=%d md=%d imd=%d raw_ck=%d win_hdrs=%.240s win_body=%.240s bag=%d guid_raw=%zu kb_t=%s win_thin=%.80s win_resp=%.120s\n",
	    (unsigned long long)itemId, podTag, guidHexLen, guidSrc, xtokSrc,
	    hasGs, hasAmd, hasMd, hasImd, hasRawCk, hdrNamesC, bodyKeysC,
	    hasBag, (size_t)winBuyGuidRaw.length, kbType, thinHdrsC, respSumC);

	rw_dd_diag_t diag;

	/* Stage 6 FIRST (v58-wave12): Deep-cloned winning buyProduct with exact plist types,
	 * preserved headers (zero thinning), refreshed correlation/timestamp, and real AMSMescal
	 * bag/SHA-1 signing — runs immediately while winning buyProduct tokens & OTPs are <1s fresh. */
	if (winBuyBody.count > 0 || winBuyUA.length > 0 || hasRawCk != 0) {
		NSString *baseBuyURL = (winBuyURL.length > 0)
		    ? winBuyURL
		    : [NSString stringWithFormat:@"https://%@%s", buyHost, RW_DD_BUY_PRODUCT_PATH];
		bool sawDpOnClone = false;

		/* Stage 6a: Deep-clone + STDRDL + needDiv=0 + AMSMescal bag sign (fallback SHA1_20) */
		if ((rw_monotonic_ms() - t0_ms) < 24000LL) {
			NSMutableDictionary *b6a = rw_dd_build_cloned_body(
			    winBuyBody, itemStr, evidStr, effGuid, kbsyncB64, serialB64, @"STDRDL", @".r1");
			const char *sigUsed = "none";
			long st6a = 0;
			NSData *r6a = rw_dd_post_plist_signed(baseBuyURL, cloneHdrs, b6a, false,
			    rw_dd_select_sign_mode(hasBag != 0, 0), winBuyBag, &sigUsed, &st6a);
			if (st6a == 200 && rw_dd_parse_asset_plist(r6a, "ClonedAppStoreBuy",
			        outURL, outFileSize, outChunkHashes, outChunkSize, outSinf, outSourceTag, &diag)) {
				if (outUncompressedSize != NULL) *outUncompressedSize = diag.uncompressed_size;
				return true;
			}
			if (st6a != 200) {
				(void)rw_dd_parse_asset_plist(r6a, "ClonedAppStoreBuy",
				    NULL, NULL, NULL, NULL, NULL, NULL, &diag);
			}
			if (diag.songs_count > 0 && diag.dp_len > 0) {
				sawDpOnClone = true;
			}
			rw_log("unixnu_auth[appstored]: DownloadDispatch stage6a(deep) miss item=%llu pod=%s http=%ld fail=%.24s st=%ld songs=%zu dp=%zu sig=%s xtok=%s gs=%d amd=%d imd=%d raw_ck=%d keys=%.80s msg=\"%.48s\"\n",
			    (unsigned long long)itemId, podTag, st6a, diag.fail, diag.plist_status,
			    diag.songs_count, diag.dp_len, sigUsed, xtokSrc, hasGs, hasAmd, hasImd, hasRawCk, diag.keys, diag.msg);
		}

		/* Stage 6b: Deep-clone preserving original pricingParameters + needDiv=0 + alt sign mode */
		if ((rw_monotonic_ms() - t0_ms) < 24000LL) {
			NSMutableDictionary *b6b = rw_dd_build_cloned_body(
			    winBuyBody, itemStr, evidStr, effGuid, kbsyncB64, serialB64, nil, @".r2");
			const char *sigUsed = "none";
			long st6b = 0;
			NSData *r6b = rw_dd_post_plist_signed(baseBuyURL, cloneHdrs, b6b, false,
			    rw_dd_select_sign_mode(hasBag != 0, 1), winBuyBag, &sigUsed, &st6b);
			if (st6b == 200 && rw_dd_parse_asset_plist(r6b, "ClonedAppStoreBuy",
			        outURL, outFileSize, outChunkHashes, outChunkSize, outSinf, outSourceTag, &diag)) {
				if (outUncompressedSize != NULL) *outUncompressedSize = diag.uncompressed_size;
				return true;
			}
			if (st6b != 200) {
				(void)rw_dd_parse_asset_plist(r6b, "ClonedAppStoreBuy",
				    NULL, NULL, NULL, NULL, NULL, NULL, &diag);
			}
			if (diag.songs_count > 0 && diag.dp_len > 0) {
				sawDpOnClone = true;
			}
			rw_log("unixnu_auth[appstored]: DownloadDispatch stage6b(native) miss item=%llu pod=%s http=%ld fail=%.24s st=%ld songs=%zu dp=%zu sig=%s xtok=%s gs=%d amd=%d imd=%d raw_ck=%d keys=%.80s msg=\"%.48s\"\n",
			    (unsigned long long)itemId, podTag, st6b, diag.fail, diag.plist_status,
			    diag.songs_count, diag.dp_len, sigUsed, xtokSrc, hasGs, hasAmd, hasImd, hasRawCk, diag.keys, diag.msg);
		}

		/* Stage 6c: Deep-clone on MZFinance.woa/wa/buyProduct (STDRDL + needDiv=0; if MZBuy returned dpInfo, switch UA to Configurator/2.21) */
		if ((rw_monotonic_ms() - t0_ms) < 24000LL) {
			NSMutableDictionary<NSString *, NSString *> *h6c = [cloneHdrs mutableCopy];
			if (sawDpOnClone) {
				rw_dd_set_header_ci(h6c, @"User-Agent", @RW_DD_CONFIGURATOR_UA);
			}
			NSMutableDictionary *b6c = rw_dd_build_cloned_body(
			    winBuyBody, itemStr, evidStr, effGuid, kbsyncB64, serialB64, @"STDRDL", @".r3");
			NSString *u6c = [NSString stringWithFormat:@"https://%@%s", buyHost, RW_DD_FINANCE_BUY_PRODUCT_PATH];
			const char *sigUsed = "none";
			long st6c = 0;
			NSData *r6c = rw_dd_post_plist_signed(u6c, h6c, b6c, false,
			    rw_dd_select_sign_mode(hasBag != 0, 0), winBuyBag, &sigUsed, &st6c);
			if (st6c == 200 && rw_dd_parse_asset_plist(r6c, "ClonedAppStoreBuy",
			        outURL, outFileSize, outChunkHashes, outChunkSize, outSinf, outSourceTag, &diag)) {
				if (outUncompressedSize != NULL) *outUncompressedSize = diag.uncompressed_size;
				return true;
			}
			if (st6c != 200) {
				(void)rw_dd_parse_asset_plist(r6c, "ClonedAppStoreBuy",
				    NULL, NULL, NULL, NULL, NULL, NULL, &diag);
			}
			rw_log("unixnu_auth[appstored]: DownloadDispatch stage6c(fin) miss item=%llu pod=%s http=%ld fail=%.24s st=%ld songs=%zu dp=%zu sig=%s xtok=%s gs=%d amd=%d imd=%d raw_ck=%d keys=%.80s msg=\"%.48s\"\n",
			    (unsigned long long)itemId, podTag, st6c, diag.fail, diag.plist_status,
			    diag.songs_count, diag.dp_len, sigUsed, xtokSrc, hasGs, hasAmd, hasImd, hasRawCk, diag.keys, diag.msg);
		}
	}

	/* Stage 1: DownloadDispatch ent/download (Configurator/2.21 + session GUID + kbsync + AMD/ADI) */
	if ((rw_monotonic_ms() - t0_ms) < 24000LL) {
		NSMutableDictionary<NSString *, NSString *> *h1 = [baseHdrs mutableCopy];
		h1[@"Content-Type"] = @"application/x-apple-plist";
		if (effDdCookie.length > 0) {
			h1[@"Cookie"] = effDdCookie;
		}
		NSMutableDictionary *b1 = [NSMutableDictionary dictionaryWithDictionary:@{
			@"creditDisplay": @"",
			@"guid": effGuid,
			@"salableAdamId": itemStr,
			@"serialNumber": serialB64,
			@"kbsync": kbsyncB64,
		}];
		if (evidStr != nil) {
			b1[@"externalVersionId"] = evidStr;
		}
		NSString *u1 = [NSString stringWithFormat:@"%s?guid=%@", RW_DD_DOWNLOAD_DISPATCH_URL, effGuid];
		long st1 = 0;
		NSData *r1 = rw_dd_post_plist_ex(u1, h1, b1, false, false, &st1);
		if (st1 == 200 && rw_dd_parse_asset_plist(r1, "DownloadDispatch",
		        outURL, outFileSize, outChunkHashes, outChunkSize, outSinf, outSourceTag, &diag)) {
			if (outUncompressedSize != NULL) *outUncompressedSize = diag.uncompressed_size;
			return true;
		}
		if (st1 != 200) {
			(void)rw_dd_parse_asset_plist(r1, "DownloadDispatch",
			    NULL, NULL, NULL, NULL, NULL, NULL, &diag);
		}
		rw_log("unixnu_auth[appstored]: DownloadDispatch stage1 miss item=%llu pod=%s http=%ld fail=%.24s st=%ld songs=%zu dp=%zu xtok=%s amd=%d md=%d imd=%d gs=%d cookies=%zu mzat=%d evid=%d keys=%.80s msg=\"%.48s\"\n",
		    (unsigned long long)itemId, podTag, st1, diag.fail, diag.plist_status,
		    diag.songs_count, diag.dp_len, xtokSrc, hasAmd, hasMd, hasImd, hasGs,
		    ddCkCount, ddHasMzAt ? 1 : 0, evid > 0ULL ? 1 : 0, diag.keys, diag.msg);
	}

	/* Stage 2: volumeStoreDownloadProduct on account pod (canonical ipatool & Asspp primary) */
	if ((rw_monotonic_ms() - t0_ms) < 24000LL) {
		NSMutableDictionary<NSString *, NSString *> *h2 = [baseHdrs mutableCopy];
		h2[@"Content-Type"] = @"application/x-apple-plist";
		if (effBuyCookie.length > 0) {
			h2[@"Cookie"] = effBuyCookie;
		}
		NSMutableDictionary *b2 = [NSMutableDictionary dictionaryWithDictionary:@{
			@"creditDisplay": @"",
			@"guid": effGuid,
			@"kbsync": kbsyncB64,
			@"salableAdamId": @(itemId),
			@"serialNumber": serialB64,
		}];
		if (evidStr != nil) {
			b2[@"externalVersionId"] = evidStr;
		}
		NSString *u2 = [NSString stringWithFormat:@"https://%@%s?guid=%@",
		    buyHost, RW_DD_VOLUME_STORE_PATH, effGuid];
		long st2 = 0;
		NSData *r2 = rw_dd_post_plist_ex(u2, h2, b2, true, false, &st2);
		if (st2 == 200 && rw_dd_parse_asset_plist(r2, "VolumeStore",
		        outURL, outFileSize, outChunkHashes, outChunkSize, outSinf, outSourceTag, &diag)) {
			if (outUncompressedSize != NULL) *outUncompressedSize = diag.uncompressed_size;
			return true;
		}
		if (st2 != 200) {
			(void)rw_dd_parse_asset_plist(r2, "VolumeStore",
			    NULL, NULL, NULL, NULL, NULL, NULL, &diag);
		}
		rw_log("unixnu_auth[appstored]: DownloadDispatch stage2(vol) miss item=%llu pod=%s http=%ld fail=%.24s st=%ld songs=%zu dp=%zu xtok=%s amd=%d md=%d imd=%d gs=%d cookies=%zu mzat=%d keys=%.80s msg=\"%.48s\"\n",
		    (unsigned long long)itemId, podTag, st2, diag.fail, diag.plist_status,
		    diag.songs_count, diag.dp_len, xtokSrc, hasAmd, hasMd, hasImd, hasGs,
		    buyCkCount, buyHasMzAt ? 1 : 0, diag.keys, diag.msg);
	}

	/* Stage 3: DownloadDispatch /r/redownload (canonical ipatool & Asspp fallback; appExtVrsId) */
	if ((rw_monotonic_ms() - t0_ms) < 24000LL) {
		NSMutableDictionary<NSString *, NSString *> *h3 = [baseHdrs mutableCopy];
		h3[@"Content-Type"] = @"application/x-apple-plist";
		if (effDdCookie.length > 0) {
			h3[@"Cookie"] = effDdCookie;
		}
		NSMutableDictionary *b3 = [NSMutableDictionary dictionaryWithDictionary:@{
			@"creditDisplay": @"",
			@"guid": effGuid,
			@"kbsync": kbsyncB64,
			@"salableAdamId": @(itemId),
			@"serialNumber": serialB64,
		}];
		if (evidStr != nil) {
			b3[@"appExtVrsId"] = evidStr;
		}
		NSString *u3 = [NSString stringWithFormat:@"%s?guid=%@", RW_DD_REDOWNLOAD_URL, effGuid];
		long st3 = 0;
		NSData *r3 = rw_dd_post_plist_ex(u3, h3, b3, true, false, &st3);
		if (st3 == 200 && rw_dd_parse_asset_plist(r3, "Redownload",
		        outURL, outFileSize, outChunkHashes, outChunkSize, outSinf, outSourceTag, &diag)) {
			if (outUncompressedSize != NULL) *outUncompressedSize = diag.uncompressed_size;
			return true;
		}
		if (st3 != 200) {
			(void)rw_dd_parse_asset_plist(r3, "Redownload",
			    NULL, NULL, NULL, NULL, NULL, NULL, &diag);
		}
		rw_log("unixnu_auth[appstored]: DownloadDispatch stage3(rdl) miss item=%llu pod=%s http=%ld fail=%.24s st=%ld songs=%zu dp=%zu xtok=%s amd=%d imd=%d keys=%.80s msg=\"%.48s\"\n",
		    (unsigned long long)itemId, podTag, st3, diag.fail, diag.plist_status,
		    diag.songs_count, diag.dp_len, xtokSrc, hasAmd, hasImd, diag.keys, diag.msg);
	}

	/* Stage 4: DownloadDispatch /up/updateProduct (when evid is known) */
	if (evidStr != nil && (rw_monotonic_ms() - t0_ms) < 24000LL) {
		NSMutableDictionary<NSString *, NSString *> *h4 = [baseHdrs mutableCopy];
		h4[@"Content-Type"] = @"application/x-apple-plist";
		if (effDdCookie.length > 0) {
			h4[@"Cookie"] = effDdCookie;
		}
		NSDictionary *b4 = @{
			@"creditDisplay": @"",
			@"guid": effGuid,
			@"kbsync": kbsyncB64,
			@"salableAdamId": @(itemId),
			@"serialNumber": serialB64,
			@"appExtVrsId": evidStr,
		};
		NSString *u4 = [NSString stringWithFormat:@"%s?guid=%@", RW_DD_UPDATE_PRODUCT_URL, effGuid];
		long st4 = 0;
		NSData *r4 = rw_dd_post_plist_ex(u4, h4, b4, true, false, &st4);
		if (st4 == 200 && rw_dd_parse_asset_plist(r4, "UpdateProduct",
		        outURL, outFileSize, outChunkHashes, outChunkSize, outSinf, outSourceTag, &diag)) {
			if (outUncompressedSize != NULL) *outUncompressedSize = diag.uncompressed_size;
			return true;
		}
		if (st4 != 200) {
			(void)rw_dd_parse_asset_plist(r4, "UpdateProduct",
			    NULL, NULL, NULL, NULL, NULL, NULL, &diag);
		}
		rw_log("unixnu_auth[appstored]: DownloadDispatch stage4(upd) miss item=%llu pod=%s http=%ld fail=%.24s st=%ld songs=%zu dp=%zu keys=%.80s msg=\"%.48s\"\n",
		    (unsigned long long)itemId, podTag, st4, diag.fail, diag.plist_status,
		    diag.songs_count, diag.dp_len, diag.keys, diag.msg);
	}

	/* Stage 5: ConfiguratorBuy on MZFinance.woa/wa/buyProduct (STDRDL + SHA-1 Mescal signature) */
	if ((rw_monotonic_ms() - t0_ms) < 24000LL) {
		NSMutableDictionary<NSString *, NSString *> *h5 = [baseHdrs mutableCopy];
		h5[@"Content-Type"] = @"application/x-apple-plist";
		if (effBuyCookie.length > 0) {
			h5[@"Cookie"] = effBuyCookie;
		}
		NSMutableDictionary *b5 = [NSMutableDictionary dictionaryWithDictionary:@{
			@"buyWithoutAuthorization": @"true",
			@"creditDisplay": @"",
			@"guid": effGuid,
			@"hasAskedToFulfillPreorder": @"true",
			@"hasDoneAgeCheck": @"true",
			@"kbsync": kbsyncB64,
			@"needDiv": @"0",
			@"pricingParameters": @"STDRDL",
			@"productType": @"C",
			@"salableAdamId": @(itemId),
			@"serialNumber": serialB64,
		}];
		if (evidStr != nil) {
			b5[@"appExtVrsId"] = evidStr;
		}
		NSString *u5 = [NSString stringWithFormat:@"https://%@%s?guid=%@",
		    buyHost, RW_DD_FINANCE_BUY_PRODUCT_PATH, effGuid];
		long st5 = 0;
		NSData *r5 = rw_dd_post_plist_ex(u5, h5, b5, false, true, &st5);
		if (st5 == 200 && rw_dd_parse_asset_plist(r5, "ConfiguratorBuy",
		        outURL, outFileSize, outChunkHashes, outChunkSize, outSinf, outSourceTag, &diag)) {
			if (outUncompressedSize != NULL) *outUncompressedSize = diag.uncompressed_size;
			return true;
		}
		if (st5 != 200) {
			(void)rw_dd_parse_asset_plist(r5, "ConfiguratorBuy",
			    NULL, NULL, NULL, NULL, NULL, NULL, &diag);
		}
		rw_log("unixnu_auth[appstored]: DownloadDispatch stage5(buy) miss item=%llu pod=%s http=%ld fail=%.24s st=%ld songs=%zu dp=%zu xtok=%s amd=%d imd=%d gs=%d keys=%.80s msg=\"%.48s\"\n",
		    (unsigned long long)itemId, podTag, st5, diag.fail, diag.plist_status,
		    diag.songs_count, diag.dp_len, xtokSrc, hasAmd, hasImd, hasGs, diag.keys, diag.msg);
	}
	return false;
}

static pthread_mutex_t g_dd_sinf_cache_mu = PTHREAD_MUTEX_INITIALIZER;
static NSMutableDictionary<NSNumber *, NSData *> *g_dd_sinf_by_item = nil;
static NSMutableArray<NSNumber *> *g_dd_sinf_item_lru = nil;
static NSMutableDictionary<NSString *, NSData *> *g_dd_sinf_by_bundle = nil;
static NSMutableArray<NSString *> *g_dd_sinf_bundle_lru = nil;
static volatile uint32_t g_dd_sinf_tmp_seq = 0u;

static bool
rw_dd_write_all_checked(int fd, const uint8_t *buf, size_t len)
{
	size_t off = 0u;
	while (off < len) {
		ssize_t nw = write(fd, buf + off, len - off);
		if (nw < 0 && errno == EINTR) {
			continue;
		}
		if (nw <= 0) {
			return false;
		}
		off += (size_t)nw;
	}
	return true;
}

static bool
rw_dd_sinf_persist_file(uint64_t itemId, NSData *sinfData)
{
	if (!g_is_appstored || itemId == 0ULL || sinfData == nil || !rw_dd_sinf_size_valid(sinfData.length)) {
		return false;
	}
	static const char *const k_dirs[2] = {
		RW_DD_SINF_DIR_PRIMARY,
		RW_DD_SINF_DIR_FALLBACK,
	};
	const uint8_t *bytes = (const uint8_t *)sinfData.bytes;
	size_t len = (size_t)sinfData.length;
	uint32_t seq = __atomic_fetch_add(&g_dd_sinf_tmp_seq, 1u, __ATOMIC_RELAXED);
	for (size_t i = 0u; i < 2u; i++) {
		char path[256];
		char tmp_path[300];
		if (!rw_dd_sinf_format_path(k_dirs[i], itemId, path, sizeof(path))) {
			continue;
		}
		int tn = snprintf(tmp_path, sizeof(tmp_path), "%s.tmp.%ld.%u",
		    path, (long)getpid(), (unsigned)seq);
		if (tn <= 0 || (size_t)tn >= sizeof(tmp_path)) {
			continue;
		}
		int fd = rw_open_retry(tmp_path,
		    O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
		if (fd < 0) {
			continue;
		}
		struct stat st;
		bool ok = (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) &&
		    rw_dd_write_all_checked(fd, bytes, len));
		if (close(fd) != 0) {
			ok = false;
		}
		if (ok && rename(tmp_path, path) == 0) {
			return true;
		}
		(void)unlink(tmp_path);
	}
	return false;
}

static void
rw_dd_sinf_cache_store(uint64_t itemId, NSString *bundleId, NSData *sinfData)
{
	if (!g_is_appstored || sinfData == nil || !rw_dd_sinf_size_valid(sinfData.length)) {
		return;
	}
	NSData *copyData = [sinfData copy];
	if (copyData == nil) {
		return;
	}
	pthread_mutex_lock(&g_dd_sinf_cache_mu);
	if (itemId > 0ULL) {
		if (g_dd_sinf_by_item == nil) {
			g_dd_sinf_by_item = [[NSMutableDictionary alloc] initWithCapacity:8];
			g_dd_sinf_item_lru = [[NSMutableArray alloc] initWithCapacity:8];
		}
		NSNumber *k = @(itemId);
		g_dd_sinf_by_item[k] = copyData;
		[g_dd_sinf_item_lru removeObject:k];
		[g_dd_sinf_item_lru addObject:k];
		while (g_dd_sinf_item_lru.count > RW_DD_SINF_CACHE_MAX_ENTRIES) {
			NSNumber *evict = g_dd_sinf_item_lru.firstObject;
			[g_dd_sinf_item_lru removeObjectAtIndex:0];
			if (evict != nil) {
				[g_dd_sinf_by_item removeObjectForKey:evict];
			}
		}
	}
	if (bundleId != nil && bundleId.length > 0 && bundleId.length <= 256) {
		if (g_dd_sinf_by_bundle == nil) {
			g_dd_sinf_by_bundle = [[NSMutableDictionary alloc] initWithCapacity:8];
			g_dd_sinf_bundle_lru = [[NSMutableArray alloc] initWithCapacity:8];
		}
		NSString *bk = [bundleId copy];
		if (bk != nil) {
			g_dd_sinf_by_bundle[bk] = copyData;
			[g_dd_sinf_bundle_lru removeObject:bk];
			[g_dd_sinf_bundle_lru addObject:bk];
			while (g_dd_sinf_bundle_lru.count > RW_DD_SINF_CACHE_MAX_ENTRIES) {
				NSString *evict = g_dd_sinf_bundle_lru.firstObject;
				[g_dd_sinf_bundle_lru removeObjectAtIndex:0];
				if (evict != nil) {
					[g_dd_sinf_by_bundle removeObjectForKey:evict];
				}
			}
		}
	}
	pthread_mutex_unlock(&g_dd_sinf_cache_mu);
	(void)rw_dd_sinf_persist_file(itemId, copyData);
}

/*
 * Wave 13: Full session-bound multi-stage rescue when native MZBuy.woa/wa/buyProduct
 * returns HTTP >= 500 (212 B Windows/Configurator kbsync under iOS AppStore UA).
 * Resolves ACAccount + Keychain ams_secureToken (X-Token) + all 22 ACAccount Store
 * cookies (mz_at0/mz_at_ssl) + 40-hex session GUID paired kbsync + AMD/MD/IMD + GS-Token,
 * prioritizing plaintext IPA responses (zero dpInfo) before falling back to 12-hex store_guid.
 */
static void
rw_dd_try_rescue_buy_http500(NSURL *u, id result, id error, void (^origDone)(id, id))
{
	if (origDone == nil) {
		return;
	}
	NSDictionary *winBuyBody = nil;
	NSString *cachedBuyHost = nil;
	uint64_t dsid = 0ULL;
	NSString *cachedSf = nil;
	NSString *cachedBuyXtok = nil;
	NSString *cachedAnyXtok = nil;
	NSString *cachedAdsid = nil;
	NSString *winBuyCookieRaw = nil;
	NSString *winBuyGuid = nil;
	NSString *winBuyGuidRaw = nil;
	NSString *winBuyUA = nil;
	NSString *winBuyURL = nil;
	NSDictionary<NSString *, NSString *> *snapGenCookies = nil;
	NSDictionary<NSString *, NSString *> *snapBuyCookies = nil;
	NSDictionary<NSString *, NSString *> *winBuyHdrs = nil;
	NSDictionary<NSString *, NSString *> *winBuyAllHdrs = nil;
	pthread_mutex_lock(&g_dd_cache_mu);
	winBuyBody = [g_dd_win_buy_body copy];
	cachedBuyHost = [g_dd_buy_host copy];
	dsid = g_dd_dsid;
	cachedSf = [g_dd_storefront copy];
	cachedBuyXtok = [g_dd_buy_xtoken copy];
	cachedAnyXtok = [g_dd_xtoken copy];
	cachedAdsid = [g_dd_adsid copy];
	winBuyCookieRaw = [g_dd_win_buy_cookie_raw copy];
	winBuyGuid = [g_dd_win_buy_guid copy];
	winBuyGuidRaw = [g_dd_win_buy_guid_raw copy];
	winBuyUA = [g_dd_win_buy_ua copy];
	winBuyURL = [g_dd_win_buy_url copy];
	snapGenCookies = g_dd_cookies != nil ? [g_dd_cookies copy] : nil;
	snapBuyCookies = g_dd_buy_cookies != nil ? [g_dd_buy_cookies copy] : nil;
	winBuyHdrs = g_dd_win_buy_hdrs != nil ? [g_dd_win_buy_hdrs copy] : nil;
	winBuyAllHdrs = g_dd_win_buy_all_hdrs != nil ? [g_dd_win_buy_all_hdrs copy] : nil;
	pthread_mutex_unlock(&g_dd_cache_mu);

	id acct = rw_dd_find_itunes_account(dsid);
	if (dsid == 0ULL && acct != nil) {
		dsid = rw_account_extract_dsid(acct);
	}

	uint64_t itemId = 0ULL;
	id adamObj = winBuyBody[@"salableAdamId"] ?: winBuyBody[@"adamId"];
	if ([adamObj isKindOfClass:[NSNumber class]]) {
		itemId = [(NSNumber *)adamObj unsignedLongLongValue];
	} else if ([adamObj isKindOfClass:[NSString class]]) {
		(void)rw_anisette_parse_u64_strict([(NSString *)adamObj UTF8String], &itemId);
	}
	if (dsid == 0ULL || itemId == 0ULL) {
		rw_log("unixnu_auth[appstored]: MZBuy HTTP500 rescue skip (dsid=%llu item=%llu)\n",
		    (unsigned long long)dsid, (unsigned long long)itemId);
		origDone(result, error);
		return;
	}
	NSString *pricingParam = @"STDRDL";
	id ppObj = winBuyBody[@"pricingParameters"];
	if ([ppObj isKindOfClass:[NSString class]] && [(NSString *)ppObj length] > 0) {
		pricingParam = (NSString *)ppObj;
	}
	NSString *evidStr = nil;
	id evObj = winBuyBody[@"appExtVrsId"] ?: winBuyBody[@"externalVersionId"];
	if ([evObj isKindOfClass:[NSNumber class]] && [(NSNumber *)evObj unsignedLongLongValue] > 0ULL) {
		evidStr = [NSString stringWithFormat:@"%llu", [(NSNumber *)evObj unsignedLongLongValue]];
	} else if ([evObj isKindOfClass:[NSString class]] && [(NSString *)evObj length] > 0) {
		evidStr = (NSString *)evObj;
	}
	NSString *bundleHint = [winBuyBody[@"bid"] isKindOfClass:[NSString class]] ? (NSString *)winBuyBody[@"bid"] : nil;

	/* Extract GUID from failed request URL if not already cached */
	if (u != nil && (winBuyGuid.length == 0 || winBuyGuidRaw.length == 0)) {
		NSURLComponents *comps = [NSURLComponents componentsWithURL:u resolvingAgainstBaseURL:NO];
		for (NSURLQueryItem *qi in comps.queryItems) {
			if ([qi.name isKindOfClass:[NSString class]] &&
			    [qi.name caseInsensitiveCompare:@"guid"] == NSOrderedSame &&
			    [qi.value isKindOfClass:[NSString class]]) {
				if (winBuyGuidRaw.length == 0 && rw_dd_header_value_safe(qi.value.UTF8String, 64u)) {
					winBuyGuidRaw = [qi.value copy];
				}
				char cg[41] = "";
				if (winBuyGuid.length == 0 && rw_dd_parse_hw_tail4_hex(qi.value.UTF8String, NULL, cg, NULL)) {
					winBuyGuid = [NSString stringWithUTF8String:cg];
				}
				break;
			}
		}
	}

	/* 1. Session-bound 40-hex GUID + matching kbsync (matches X-Token & mz_at0 session!) */
	char rawSessGuid[48] = "";
	const char *sessGuidSrc = "none";
	NSData *sessKbData = nil;
	if (winBuyGuid.length > 0) {
		sessKbData = rw_fetch_local_kbsync_for_hw(dsid, winBuyGuid, false, rawSessGuid, sizeof(rawSessGuid));
		if (sessKbData.length >= 64) {
			sessGuidSrc = "win_buy";
		}
	}
	if (sessKbData.length < 64) {
		sessKbData = rw_fetch_local_kbsync_for_hw(dsid, nil, false, rawSessGuid, sizeof(rawSessGuid));
		if (sessKbData.length >= 64) {
			sessGuidSrc = "dev_guid";
		}
	}
	uint8_t sessTail4[4] = { 0u, 0u, 0u, 0u };
	char cleanSessGuidC[41] = "";
	size_t sessGuidLen = 0u;
	NSString *effGuid = nil;
	NSString *sessKbB64 = nil;
	NSString *sessSerialB64 = nil;
	if (sessKbData.length >= 64 && rw_dd_parse_hw_tail4_hex(rawSessGuid, sessTail4, cleanSessGuidC, &sessGuidLen)) {
		uint8_t s9[9];
		rw_dd_build_serial_bytes_tail4(sessTail4, s9);
		sessSerialB64 = [[NSData dataWithBytes:s9 length:sizeof(s9)] base64EncodedStringWithOptions:0];
		sessKbB64 = [sessKbData base64EncodedStringWithOptions:0];
		NSString *cleanSessStr = [NSString stringWithUTF8String:cleanSessGuidC];
		effGuid = (winBuyGuidRaw.length > 0) ? winBuyGuidRaw : cleanSessStr;
	}

	/* 2. Fallback 12-hex store_guid + matching kbsync */
	char rawStoreGuid[48] = "";
	NSData *storeKbData = rw_fetch_local_kbsync_ex(dsid, true, rawStoreGuid, sizeof(rawStoreGuid));
	uint8_t storeTail4[4] = { 0u, 0u, 0u, 0u };
	char cleanStoreGuidC[41] = "";
	size_t storeGuidLen = 0u;
	NSString *cleanStoreGuid = nil;
	NSString *storeKbB64 = nil;
	NSString *storeSerialB64 = nil;
	if (storeKbData.length >= 64 && rw_dd_parse_hw_tail4_hex(rawStoreGuid, storeTail4, cleanStoreGuidC, &storeGuidLen)) {
		uint8_t s9[9];
		rw_dd_build_serial_bytes_tail4(storeTail4, s9);
		storeSerialB64 = [[NSData dataWithBytes:s9 length:sizeof(s9)] base64EncodedStringWithOptions:0];
		storeKbB64 = [storeKbData base64EncodedStringWithOptions:0];
		cleanStoreGuid = [NSString stringWithUTF8String:cleanStoreGuidC];
	}
	if (effGuid == nil && cleanStoreGuid != nil) {
		effGuid = cleanStoreGuid;
		sessKbB64 = storeKbB64;
		sessSerialB64 = storeSerialB64;
		sessGuidLen = storeGuidLen;
		sessGuidSrc = "store_guid";
	}
	if (effGuid == nil || sessKbB64 == nil || sessSerialB64 == nil) {
		rw_log("unixnu_auth[appstored]: MZBuy HTTP500 rescue skip item=%llu (kbsync/guid unavailable)\n",
		    (unsigned long long)itemId);
		origDone(result, error);
		return;
	}

	NSString *dsidStr = [NSString stringWithFormat:@"%llu", (unsigned long long)dsid];
	NSString *itemStr = [NSString stringWithFormat:@"%llu", (unsigned long long)itemId];

	NSString *storefront = cachedSf;
	if (storefront.length == 0 && acct != nil && [acct respondsToSelector:sel_registerName("ams_storefront")]) {
		id asf = ((id (*)(id, SEL))objc_msgSend)(acct, sel_registerName("ams_storefront"));
		if ([asf isKindOfClass:[NSString class]] && rw_dd_header_value_safe([(NSString *)asf UTF8String], 64u)) {
			storefront = (NSString *)asf;
		}
	}
	if (storefront.length == 0) {
		storefront = rw_current_storefront();
	}

	const char *xtokSrc = "none";
	NSString *secToken = rw_dd_resolve_secure_token(acct, cachedBuyXtok, cachedAnyXtok, &xtokSrc);

	NSString *adsid = cachedAdsid;
	if (adsid.length == 0 && acct != nil && [acct respondsToSelector:sel_registerName("ams_altDSID")]) {
		id ad = ((id (*)(id, SEL))objc_msgSend)(acct, sel_registerName("ams_altDSID"));
		if ([ad isKindOfClass:[NSString class]] && rw_dd_header_value_safe([(NSString *)ad UTF8String], 128u)) {
			adsid = (NSString *)ad;
		}
	}

	NSMutableDictionary<NSString *, NSString *> *ddCookieMap = [NSMutableDictionary dictionaryWithCapacity:24];
	size_t ddCkCnt = 0u;
	bool ddHasMzAt = false;
	NSString *ddCookieHdr = rw_dd_build_cookie_header_for_host(
	    acct, @"downloaddispatch.itunes.apple.com", snapGenCookies, snapBuyCookies,
	    ddCookieMap, &ddCkCnt, &ddHasMzAt);

	NSString *buyHost = nil;
	if (u.host.length > 0 && rw_dd_is_buy_host(u.host.UTF8String)) {
		buyHost = [u.host lowercaseString];
	} else if (cachedBuyHost.length > 0 && rw_dd_is_buy_host(cachedBuyHost.UTF8String)) {
		buyHost = cachedBuyHost;
	} else if (ddCookieMap[@"itspod"].length > 0) {
		char pbuf[64] = "";
		if (rw_dd_build_pod_buy_host(ddCookieMap[@"itspod"].UTF8String, pbuf, sizeof(pbuf))) {
			buyHost = [NSString stringWithUTF8String:pbuf];
		}
	}
	if (buyHost == nil) {
		buyHost = @RW_DD_DEFAULT_BUY_HOST;
	}

	NSMutableDictionary<NSString *, NSString *> *buyCookieMap = [NSMutableDictionary dictionaryWithCapacity:24];
	size_t buyCkCnt = 0u;
	bool buyHasMzAt = false;
	NSString *buyCookieHdr = rw_dd_build_cookie_header_for_host(
	    acct, buyHost, (snapBuyCookies.count > 0) ? nil : snapGenCookies, snapBuyCookies,
	    buyCookieMap, &buyCkCnt, &buyHasMzAt);

	bool useRawCk = (winBuyCookieRaw.length > 0 &&
	    rw_dd_header_value_safe(winBuyCookieRaw.UTF8String, 65536u) &&
	    ([winBuyCookieRaw containsString:@"mz_at"] || !buyHasMzAt));
	NSString *effBuyCookie = useRawCk ? winBuyCookieRaw : buyCookieHdr;
	NSString *effDdCookie = useRawCk ? winBuyCookieRaw : ddCookieHdr;

	NSDictionary *amdHdrs = rw_fetch_store_amd_headers();
	NSDictionary *mdHdrs = (acct != nil) ? rw_ams_anisette_headers_for_type(1L, acct) : nil;
	NSDictionary *imdHdrs = rw_fetch_anisette_headers();
	int hasAmd = (amdHdrs != nil && amdHdrs[@"X-Apple-AMD"] != nil && amdHdrs[@"X-Apple-AMD-M"] != nil) ? 1 : 0;
	int hasMd = (mdHdrs != nil && mdHdrs[@"X-Apple-MD"] != nil && mdHdrs[@"X-Apple-MD-M"] != nil) ? 1 : 0;
	int hasImd = (imdHdrs != nil && imdHdrs[@"X-Apple-I-MD"] != nil && imdHdrs[@"X-Apple-I-MD-M"] != nil) ? 1 : 0;

	NSMutableDictionary<NSString *, NSString *> *baseHdrs = [NSMutableDictionary dictionaryWithCapacity:28];
	if (winBuyAllHdrs != nil) {
		for (NSString *k in winBuyAllHdrs) {
			if (!rw_dd_is_cloneable_auth_header(k.UTF8String)) {
				continue;
			}
			NSString *v = winBuyAllHdrs[k];
			if ([v isKindOfClass:[NSString class]] && rw_dd_header_value_safe(v.UTF8String, 4096u)) {
				rw_dd_set_header_ci(baseHdrs, k, v);
			}
		}
	}
	if (winBuyHdrs != nil) {
		for (NSString *k in winBuyHdrs) {
			if (!rw_dd_is_cloneable_auth_header(k.UTF8String)) {
				continue;
			}
			NSString *v = winBuyHdrs[k];
			if ([v isKindOfClass:[NSString class]] && rw_dd_header_value_safe(v.UTF8String, 4096u)) {
				rw_dd_set_header_ci(baseHdrs, k, v);
			}
		}
	}
	rw_dd_set_header_ci(baseHdrs, @"User-Agent", @RW_DD_CONFIGURATOR_UA);
	rw_dd_set_header_ci(baseHdrs, @"Content-Type", @"application/x-apple-plist");
	rw_dd_set_header_ci(baseHdrs, @"Accept", @"*/*");
	rw_dd_set_header_ci_if_missing(baseHdrs, @"Accept-Language", @"en-US");
	rw_dd_set_header_ci(baseHdrs, @"X-Dsid", dsidStr);
	rw_dd_set_header_ci(baseHdrs, @"iCloud-DSID", dsidStr);
	rw_dd_set_header_ci(baseHdrs, @"X-Apple-Store-Front", storefront);
	rw_dd_set_header_ci_if_missing(baseHdrs, @"X-Apple-Tz", @"0");
	rw_dd_set_header_ci(baseHdrs, @"X-Guid", effGuid);
	if (secToken.length > 0) {
		rw_dd_set_header_ci(baseHdrs, @"X-Token", secToken);
	}
	if (adsid.length > 0) {
		rw_dd_set_header_ci(baseHdrs, @"X-Apple-ADSID", adsid);
	}
	for (NSDictionary *ah in @[ imdHdrs ?: @{}, amdHdrs ?: @{}, mdHdrs ?: @{} ]) {
		for (NSString *k in ah) {
			id v = ah[k];
			if ([v isKindOfClass:[NSString class]] && [(NSString *)v length] > 0) {
				rw_dd_set_header_ci(baseHdrs, k, (NSString *)v);
			}
		}
	}
	int hasGs = 0;
	for (NSString *k in baseHdrs) {
		if ([k caseInsensitiveCompare:@"X-Apple-GS-Token"] == NSOrderedSame && baseHdrs[k].length > 0) {
			hasGs = 1;
			break;
		}
	}
	rw_log("unixnu_auth[appstored]: MZBuy HTTP500 rescue ctx item=%llu host=%s guid_len=%zu guid_src=%s xtok=%s(%lu) gs=%d amd=%d md=%d imd=%d ck=%zu mzat=%d raw_ck=%d pp=%s win_hdrs=%lu win_body=%lu ua_len=%lu kb_len=%lu\n",
	    (unsigned long long)itemId, buyHost.UTF8String ? buyHost.UTF8String : "?",
	    sessGuidLen, sessGuidSrc, xtokSrc, (unsigned long)secToken.length, hasGs, hasAmd, hasMd, hasImd,
	    buyCkCnt, buyHasMzAt ? 1 : 0, useRawCk ? 1 : 0,
	    pricingParam.UTF8String ? pricingParam.UTF8String : "?",
	    (unsigned long)winBuyAllHdrs.count, (unsigned long)winBuyBody.count,
	    (unsigned long)winBuyUA.length, (unsigned long)sessKbData.length);

	/* Native iOS header set preserving original appstored UA + all cloneable buy headers + AMD + Cookie */
	NSMutableDictionary<NSString *, NSString *> *iosHdrs = [NSMutableDictionary dictionaryWithCapacity:32];
	if (winBuyAllHdrs != nil) {
		for (NSString *k in winBuyAllHdrs) {
			NSString *v = winBuyAllHdrs[k];
			if ([v isKindOfClass:[NSString class]] && rw_dd_header_value_safe(v.UTF8String, 4096u)) {
				rw_dd_set_header_ci(iosHdrs, k, v);
			}
		}
	}
	if (winBuyHdrs != nil) {
		for (NSString *k in winBuyHdrs) {
			NSString *v = winBuyHdrs[k];
			if ([v isKindOfClass:[NSString class]] && rw_dd_header_value_safe(v.UTF8String, 4096u)) {
				rw_dd_set_header_ci(iosHdrs, k, v);
			}
		}
	}
	if (winBuyUA.length > 0) {
		rw_dd_set_header_ci(iosHdrs, @"User-Agent", winBuyUA);
	}
	rw_dd_set_header_ci_if_missing(iosHdrs, @"Content-Type", @"application/x-apple-plist");
	rw_dd_set_header_ci_if_missing(iosHdrs, @"Accept", @"*/*");
	rw_dd_set_header_ci_if_missing(iosHdrs, @"Accept-Language", @"en-US");
	rw_dd_set_header_ci(iosHdrs, @"X-Dsid", dsidStr);
	rw_dd_set_header_ci(iosHdrs, @"iCloud-DSID", dsidStr);
	rw_dd_set_header_ci(iosHdrs, @"X-Apple-Store-Front", storefront);
	rw_dd_set_header_ci(iosHdrs, @"X-Guid", effGuid);
	if (secToken.length > 0) {
		rw_dd_set_header_ci(iosHdrs, @"X-Token", secToken);
	}
	if (adsid.length > 0) {
		rw_dd_set_header_ci(iosHdrs, @"X-Apple-ADSID", adsid);
	}
	for (NSDictionary *ah in @[ amdHdrs ?: @{}, mdHdrs ?: @{} ]) {
		for (NSString *k in ah) {
			id v = ah[k];
			if ([v isKindOfClass:[NSString class]] && [(NSString *)v length] > 0) {
				rw_dd_set_header_ci(iosHdrs, k, (NSString *)v);
			}
		}
	}
	if (effBuyCookie.length > 0) {
		rw_dd_set_header_ci(iosHdrs, @"Cookie", effBuyCookie);
	}
	NSString *iosBuyURL = (winBuyURL.length > 0) ? winBuyURL
	    : [NSString stringWithFormat:@"https://%@/WebObjects/MZBuy.woa/wa/buyProduct?guid=%@", buyHost, effGuid];

	NSData *bestData = nil;
	NSDictionary *bestPlist = nil;
	const char *bestSrc = NULL;
	NSData *fallbackDpData = nil;
	NSDictionary *fallbackDpPlist = nil;
	const char *fallbackDpSrc = NULL;
	long lastSt = 0L;
	NSData *lastRaw = nil;

	auto evalCandidate = [&](const char *tag, long st, NSData *raw, const char *sigTag) -> bool {
		if (st != 0L) lastSt = st;
		if (raw.length > 0) lastRaw = raw;
		if (st != 200L || raw.length == 0) {
			rw_dd_diag_t d;
			rw_dd_diag_init(&d);
			if (raw.length > 0) {
				(void)rw_dd_parse_asset_plist(raw, tag, NULL, NULL, NULL, NULL, NULL, NULL, &d);
			}
			rw_log("unixnu_auth[appstored]: MZBuy rescue %s miss item=%llu http=%ld sig=%s fail=%.24s msg=\"%.56s\"\n",
			    tag, (unsigned long long)itemId, st, sigTag ? sigTag : "none", d.fail, d.msg);
			return false;
		}
		id pl = [NSPropertyListSerialization propertyListWithData:raw options:NSPropertyListImmutable format:NULL error:nil];
		if (![pl isKindOfClass:[NSDictionary class]]) {
			return false;
		}
		NSDictionary *dict = (NSDictionary *)pl;
		NSString *chkURL = nil;
		NSData *chkSinf = nil;
		rw_dd_diag_t d;
		bool isPlain = rw_dd_parse_asset_plist(raw, tag, &chkURL, NULL, NULL, NULL, &chkSinf, NULL, &d);
		if (isPlain && chkURL.length > 0) {
			bestData = raw;
			bestPlist = dict;
			bestSrc = tag;
			if (chkSinf.length > 0) {
				rw_dd_sinf_cache_store(itemId, bundleHint, chkSinf);
			}
			return true;
		}
		if (dict[@"failureType"] == nil &&
		    [dict[@"songList"] isKindOfClass:[NSArray class]] &&
		    [(NSArray *)dict[@"songList"] count] > 0) {
			if (fallbackDpData == nil) {
				fallbackDpData = raw;
				fallbackDpPlist = dict;
				fallbackDpSrc = tag;
			}
			rw_log("unixnu_auth[appstored]: MZBuy rescue %s got dpInfo=%zu sig=%s (seeking plaintext next)\n",
			    tag, d.dp_len, sigTag ? sigTag : "none");
			return false;
		}
		rw_log("unixnu_auth[appstored]: MZBuy rescue %s miss item=%llu http=%ld sig=%s fail=%.24s msg=\"%.56s\"\n",
		    tag, (unsigned long long)itemId, st, sigTag ? sigTag : "none", d.fail, d.msg);
		return false;
	};

	NSMutableDictionary<NSString *, NSString *> *buyHdrs = [baseHdrs mutableCopy];
	if (effBuyCookie.length > 0) {
		rw_dd_set_header_ci(buyHdrs, @"Cookie", effBuyCookie);
	}
	NSMutableDictionary<NSString *, NSString *> *ddHdrs = [baseHdrs mutableCopy];
	if (effDdCookie.length > 0) {
		rw_dd_set_header_ci(ddHdrs, @"Cookie", effDdCookie);
	}

	/* Stage R0a: Native iOS MZBuy cloned body + forced X-Apple-ActionSignature (SHA1-20 via unixnu-sapd) */
	if (winBuyUA.length > 0) {
		NSMutableDictionary *b0a = rw_dd_build_cloned_body(
		    winBuyBody, itemStr, evidStr, effGuid, sessKbB64, sessSerialB64, nil, @"-r0a");
		const char *sigUsed = "none";
		long st = 0L;
		NSData *r = rw_dd_post_plist_signed(iosBuyURL, iosHdrs, b0a, false,
		    RW_DD_SIGN_SHA1_20, nil, &sigUsed, &st);
		(void)evalCandidate("R0a(MZBuy.IosSigned)", st, r, sigUsed);
	}

	/* Stage R0b: Native iOS MZBuy with X-Apple-TA-Device thinning header restored + SHA1-20 signature */
	if (bestData == nil && winBuyUA.length > 0) {
		NSMutableDictionary<NSString *, NSString *> *h0b = [iosHdrs mutableCopy];
		rw_dd_set_header_ci(h0b, @"X-Apple-TA-Device", @"iPad17,3");
		NSMutableDictionary *b0b = rw_dd_build_cloned_body(
		    winBuyBody, itemStr, evidStr, effGuid, sessKbB64, sessSerialB64, nil, @"-r0b");
		const char *sigUsed = "none";
		long st = 0L;
		NSData *r = rw_dd_post_plist_signed(iosBuyURL, h0b, b0b, false,
		    RW_DD_SIGN_SHA1_20, nil, &sigUsed, &st);
		(void)evalCandidate("R0b(MZBuy.IosThinning)", st, r, sigUsed);
	}

	/* Stage R0d: Native iOS MZBuy with 12-hex store_guid + matching kbsync */
	if (bestData == nil && winBuyUA.length > 0 && cleanStoreGuid.length > 0 &&
	    ![cleanStoreGuid isEqualToString:effGuid] && storeKbB64.length > 0 && storeSerialB64.length > 0) {
		NSMutableDictionary<NSString *, NSString *> *h0d = [iosHdrs mutableCopy];
		rw_dd_set_header_ci(h0d, @"X-Guid", cleanStoreGuid);
		NSMutableDictionary *b0d = rw_dd_build_cloned_body(
		    winBuyBody, itemStr, evidStr, cleanStoreGuid, storeKbB64, storeSerialB64, nil, @"-r0d");
		b0d[@"guid"] = cleanStoreGuid;
		b0d[@"kbsync"] = storeKbB64;
		b0d[@"serialNumber"] = storeSerialB64;
		NSString *u0d = [NSString stringWithFormat:@"https://%@/WebObjects/MZBuy.woa/wa/buyProduct?guid=%@",
		    buyHost, cleanStoreGuid];
		const char *sigUsed = "none";
		long st = 0L;
		NSData *r = rw_dd_post_plist_signed(u0d, h0d, b0d, false,
		    RW_DD_SIGN_SHA1_20, nil, &sigUsed, &st);
		(void)evalCandidate("R0d(MZBuy.IosStoreGuid12)", st, r, sigUsed);
	}

	/* Stage R0e: MZFinance.woa/wa/buyProduct with native iOS UA + cloned body + SHA1-20 signature */
	if (bestData == nil && winBuyUA.length > 0) {
		NSMutableDictionary *b0e = rw_dd_build_cloned_body(
		    winBuyBody, itemStr, evidStr, effGuid, sessKbB64, sessSerialB64, nil, @"-r0e");
		NSString *u0e = [NSString stringWithFormat:@"https://%@%s?guid=%@",
		    buyHost, RW_DD_FINANCE_BUY_PRODUCT_PATH, effGuid];
		const char *sigUsed = "none";
		long st = 0L;
		NSData *r = rw_dd_post_plist_signed(u0e, iosHdrs, b0e, false,
		    RW_DD_SIGN_SHA1_20, nil, &sigUsed, &st);
		(void)evalCandidate("R0e(MZFinance.IosUA)", st, r, sigUsed);
	}

	/* Stage R1a: MZFinance.woa/wa/buyProduct (ConfiguratorBuy, 40-hex session GUID + original pricingParam) */
	if (bestData == nil) {
		NSMutableDictionary *b = [NSMutableDictionary dictionaryWithDictionary:@{
			@"buyWithoutAuthorization": @"true",
			@"creditDisplay": @"",
			@"guid": effGuid,
			@"hasAskedToFulfillPreorder": @"true",
			@"hasDoneAgeCheck": @"true",
			@"kbsync": sessKbB64,
			@"needDiv": @"0",
			@"pricingParameters": pricingParam,
			@"productType": @"C",
			@"salableAdamId": @(itemId),
			@"serialNumber": sessSerialB64,
		}];
		if (evidStr.length > 0) b[@"appExtVrsId"] = evidStr;
		NSString *u1 = [NSString stringWithFormat:@"https://%@%s?guid=%@",
		    buyHost, RW_DD_FINANCE_BUY_PRODUCT_PATH, effGuid];
		const char *sigUsed = "none";
		long st = 0L;
		NSData *r = rw_dd_post_plist_signed(u1, buyHdrs, b, false,
		    RW_DD_SIGN_SHA1_20, nil, &sigUsed, &st);
		(void)evalCandidate("R1a(MZFinance.ConfiguratorBuy)", st, r, sigUsed);
	}

	/* Stage R1b: If pricingParam was STDQ (first-time GET), also try STDRDL on MZFinance.woa/wa/buyProduct */
	if (bestData == nil && ![pricingParam isEqualToString:@"STDRDL"]) {
		NSMutableDictionary *b = [NSMutableDictionary dictionaryWithDictionary:@{
			@"buyWithoutAuthorization": @"true",
			@"creditDisplay": @"",
			@"guid": effGuid,
			@"hasAskedToFulfillPreorder": @"true",
			@"hasDoneAgeCheck": @"true",
			@"kbsync": sessKbB64,
			@"needDiv": @"0",
			@"pricingParameters": @"STDRDL",
			@"productType": @"C",
			@"salableAdamId": @(itemId),
			@"serialNumber": sessSerialB64,
		}];
		if (evidStr.length > 0) b[@"appExtVrsId"] = evidStr;
		NSString *u1b = [NSString stringWithFormat:@"https://%@%s?guid=%@",
		    buyHost, RW_DD_FINANCE_BUY_PRODUCT_PATH, effGuid];
		long st = 0L;
		NSData *r = rw_dd_post_plist_ex(u1b, buyHdrs, b, false, true, &st);
		(void)evalCandidate("R1b(MZFinance.STDRDL)", st, r, "sha1_20");
	}

	/* Stage R2: MZFinance.woa/wa/volumeStoreDownloadProduct (canonical owned-app plaintext IPA) */
	if (bestData == nil) {
		NSMutableDictionary *b = [NSMutableDictionary dictionaryWithDictionary:@{
			@"creditDisplay": @"",
			@"guid": effGuid,
			@"kbsync": sessKbB64,
			@"salableAdamId": @(itemId),
			@"serialNumber": sessSerialB64,
		}];
		if (evidStr.length > 0) b[@"externalVersionId"] = evidStr;
		NSString *u2 = [NSString stringWithFormat:@"https://%@%s?guid=%@",
		    buyHost, RW_DD_VOLUME_STORE_PATH, effGuid];
		long st = 0L;
		NSData *r = rw_dd_post_plist_ex(u2, buyHdrs, b, true, false, &st);
		(void)evalCandidate("R2(MZFinance.VolumeStore)", st, r, "none");
	}

	/* Stage R3: DownloadDispatch /ent/download (XML plist + session GUID + kbsync) */
	if (bestData == nil) {
		NSMutableDictionary *b = [NSMutableDictionary dictionaryWithDictionary:@{
			@"creditDisplay": @"",
			@"guid": effGuid,
			@"salableAdamId": itemStr,
			@"serialNumber": sessSerialB64,
			@"kbsync": sessKbB64,
		}];
		if (evidStr.length > 0) b[@"externalVersionId"] = evidStr;
		NSString *u3 = [NSString stringWithFormat:@"%s?guid=%@", RW_DD_DOWNLOAD_DISPATCH_URL, effGuid];
		long st = 0L;
		NSData *r = rw_dd_post_plist_ex(u3, ddHdrs, b, false, false, &st);
		(void)evalCandidate("R3(DownloadDispatch.ent)", st, r, "none");
	}

	/* Stage R4: DownloadDispatch /r/redownload (with paired kbsync so SINF binds to account key) */
	if (bestData == nil) {
		NSMutableDictionary *b = [NSMutableDictionary dictionaryWithDictionary:@{
			@"creditDisplay": @"",
			@"guid": effGuid,
			@"kbsync": sessKbB64,
			@"salableAdamId": @(itemId),
			@"serialNumber": sessSerialB64,
		}];
		if (evidStr.length > 0) b[@"appExtVrsId"] = evidStr;
		NSString *u4 = [NSString stringWithFormat:@"%s?guid=%@", RW_DD_REDOWNLOAD_URL, effGuid];
		long st = 0L;
		NSData *r = rw_dd_post_plist_ex(u4, ddHdrs, b, true, false, &st);
		(void)evalCandidate("R4(DownloadDispatch.rdl)", st, r, "none");
	}

	/* Stage R5: Fallback 12-hex store_guid on MZFinance.woa/wa/buyProduct */
	if (bestData == nil && cleanStoreGuid.length > 0 && ![cleanStoreGuid isEqualToString:effGuid] &&
	    storeKbB64.length > 0 && storeSerialB64.length > 0) {
		NSMutableDictionary<NSString *, NSString *> *h12 = [buyHdrs mutableCopy];
		rw_dd_set_header_ci(h12, @"X-Guid", cleanStoreGuid);
		NSMutableDictionary *b = [NSMutableDictionary dictionaryWithDictionary:@{
			@"buyWithoutAuthorization": @"true",
			@"creditDisplay": @"",
			@"guid": cleanStoreGuid,
			@"hasAskedToFulfillPreorder": @"true",
			@"hasDoneAgeCheck": @"true",
			@"kbsync": storeKbB64,
			@"needDiv": @"0",
			@"pricingParameters": pricingParam,
			@"productType": @"C",
			@"salableAdamId": @(itemId),
			@"serialNumber": storeSerialB64,
		}];
		if (evidStr.length > 0) b[@"appExtVrsId"] = evidStr;
		NSString *u5 = [NSString stringWithFormat:@"https://%@%s?guid=%@",
		    buyHost, RW_DD_FINANCE_BUY_PRODUCT_PATH, cleanStoreGuid];
		long st = 0L;
		NSData *r = rw_dd_post_plist_ex(u5, h12, b, false, true, &st);
		(void)evalCandidate("R5(MZFinance.StoreGuid12)", st, r, "sha1_20");
	}

	/* Stage R6 (last resort): Native iOS MZBuy without kbsync only if all kbsync-bearing stages failed */
	if (bestData == nil && winBuyUA.length > 0) {
		NSMutableDictionary *b6 = rw_dd_build_cloned_body(
		    winBuyBody, itemStr, evidStr, effGuid, nil, sessSerialB64, nil, @"-r6");
		[b6 removeObjectForKey:@"kbsync"];
		const char *sigUsed = "none";
		long st = 0L;
		NSData *r = rw_dd_post_plist_signed(iosBuyURL, iosHdrs, b6, false,
		    RW_DD_SIGN_SHA1_20, nil, &sigUsed, &st);
		(void)evalCandidate("R6(MZBuy.IosNoKbsync)", st, r, sigUsed);
	}

	if (bestData == nil && fallbackDpData != nil) {
		bestData = fallbackDpData;
		bestPlist = fallbackDpPlist;
		bestSrc = fallbackDpSrc;
	}

	if (bestData != nil && bestPlist != nil) {
		NSArray *songs = [bestPlist[@"songList"] isKindOfClass:[NSArray class]]
		    ? (NSArray *)bestPlist[@"songList"] : @[];
		if (songs.count > 0 && [songs[0] isKindOfClass:[NSDictionary class]]) {
			id sinfs = ((NSDictionary *)songs[0])[@"sinfs"];
			if ([sinfs isKindOfClass:[NSArray class]]) {
				for (id sitem in (NSArray *)sinfs) {
					if ([sitem isKindOfClass:[NSDictionary class]] &&
					    [((NSDictionary *)sitem)[@"sinf"] isKindOfClass:[NSData class]]) {
						rw_dd_sinf_cache_store(itemId, bundleHint, (NSData *)((NSDictionary *)sitem)[@"sinf"]);
						break;
					}
				}
			}
		}
		NSURL *respURL = u != nil ? u : [NSURL URLWithString:[NSString stringWithFormat:@"https://%@%s",
		    buyHost, RW_DD_FINANCE_BUY_PRODUCT_PATH]];
		NSHTTPURLResponse *http200 = [[NSHTTPURLResponse alloc] initWithURL:respURL
		    statusCode:200 HTTPVersion:@"HTTP/1.1"
		    headerFields:@{
			    @"Content-Type": @"application/x-apple-plist",
			    @"Content-Length": [NSString stringWithFormat:@"%lu", (unsigned long)bestData.length],
		    }];
		id origTask = (result != nil && [result respondsToSelector:@selector(task)])
		    ? ((id (*)(id, SEL))objc_msgSend)(result, @selector(task)) : nil;
		Class resCls = objc_getClass("AMSURLResult");
		id rescued = nil;
		SEL init4Sel = sel_registerName("initWithTask:response:data:object:");
		if (resCls != Nil && [resCls instancesRespondToSelector:init4Sel]) {
			rescued = ((id (*)(id, SEL, id, id, id, id))objc_msgSend)(
			    [resCls alloc], init4Sel, origTask, http200, bestData, bestPlist);
		}
		if (rescued == nil && resCls != Nil) {
			rescued = [[resCls alloc] init];
		}
		if (rescued != nil) {
			if ([rescued respondsToSelector:sel_registerName("setData:")]) {
				((void (*)(id, SEL, id))objc_msgSend)(rescued, sel_registerName("setData:"), bestData);
			}
			if ([rescued respondsToSelector:sel_registerName("setResponse:")]) {
				((void (*)(id, SEL, id))objc_msgSend)(rescued, sel_registerName("setResponse:"), http200);
			}
			if ([rescued respondsToSelector:sel_registerName("setObject:")]) {
				((void (*)(id, SEL, id))objc_msgSend)(rescued, sel_registerName("setObject:"), bestPlist);
			}
			if (origTask != nil && [rescued respondsToSelector:sel_registerName("setTask:")]) {
				((void (*)(id, SEL, id))objc_msgSend)(rescued, sel_registerName("setTask:"), origTask);
			}
			rw_log("unixnu_auth[appstored]: MZBuy HTTP 500 rescued via %s (item=%llu songs=%lu bytes=%lu)\n",
			    bestSrc ? bestSrc : "rescue", (unsigned long long)itemId,
			    (unsigned long)songs.count, (unsigned long)bestData.length);
			origDone(rescued, nil);
			return;
		}
	}
	rw_dd_diag_t diag;
	rw_dd_diag_init(&diag);
	if (lastRaw.length > 0) {
		(void)rw_dd_parse_asset_plist(lastRaw, "RescueExhausted", NULL, NULL, NULL, NULL, NULL, NULL, &diag);
	}
	rw_log("unixnu_auth[appstored]: MZBuy HTTP500 rescue exhausted item=%llu http=%ld fail=%.24s msg=\"%.64s\"\n",
	    (unsigned long long)itemId, lastSt, diag.fail, diag.msg);
	origDone(result, error);
}

static NSData *
rw_dd_sinf_cache_load(uint64_t itemId, NSString *bundleId, const char **srcOut)
{
	if (srcOut != NULL) {
		*srcOut = "none";
	}
	if (!g_is_appstored) {
		return nil;
	}
	NSData *found = nil;
	pthread_mutex_lock(&g_dd_sinf_cache_mu);
	if (itemId > 0ULL && g_dd_sinf_by_item != nil) {
		found = g_dd_sinf_by_item[@(itemId)];
		if (found != nil && rw_dd_sinf_size_valid(found.length)) {
			if (srcOut != NULL) *srcOut = "mem_item";
			pthread_mutex_unlock(&g_dd_sinf_cache_mu);
			return found;
		}
		found = nil;
	}
	pthread_mutex_unlock(&g_dd_sinf_cache_mu);

	if (itemId > 0ULL) {
		static const char *const k_dirs[2] = {
			RW_DD_SINF_DIR_PRIMARY,
			RW_DD_SINF_DIR_FALLBACK,
		};
		int64_t now_sec = (int64_t)time(NULL);
		for (size_t i = 0u; i < 2u; i++) {
			char path[256];
			if (!rw_dd_sinf_format_path(k_dirs[i], itemId, path, sizeof(path))) {
				continue;
			}
			int fd = rw_open_retry(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0);
			if (fd < 0) {
				continue;
			}
			struct stat st;
			if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_size > 0 &&
			    rw_dd_sinf_size_valid((size_t)st.st_size) &&
			    rw_dd_sinf_file_fresh((int64_t)st.st_mtime, now_sec, RW_DD_SINF_FILE_MAX_AGE_SEC)) {
				size_t need = (size_t)st.st_size;
				uint8_t *buf = (uint8_t *)malloc(need);
				if (buf != NULL) {
					size_t got = 0u;
					while (got < need) {
						ssize_t nr = read(fd, buf + got, need - got);
						if (nr < 0 && errno == EINTR) continue;
						if (nr <= 0) break;
						got += (size_t)nr;
					}
					if (got == need) {
						found = [NSData dataWithBytes:buf length:got];
					}
					free(buf);
				}
			}
			close(fd);
			if (found != nil && rw_dd_sinf_size_valid(found.length)) {
				if (srcOut != NULL) *srcOut = (i == 0u) ? "disk_tmp" : "disk_cache";
				pthread_mutex_lock(&g_dd_sinf_cache_mu);
				if (g_dd_sinf_by_item == nil) {
					g_dd_sinf_by_item = [[NSMutableDictionary alloc] initWithCapacity:8];
					g_dd_sinf_item_lru = [[NSMutableArray alloc] initWithCapacity:8];
				}
				NSNumber *k = @(itemId);
				g_dd_sinf_by_item[k] = found;
				[g_dd_sinf_item_lru removeObject:k];
				[g_dd_sinf_item_lru addObject:k];
				while (g_dd_sinf_item_lru.count > RW_DD_SINF_CACHE_MAX_ENTRIES) {
					NSNumber *evict = g_dd_sinf_item_lru.firstObject;
					[g_dd_sinf_item_lru removeObjectAtIndex:0];
					if (evict != nil) {
						[g_dd_sinf_by_item removeObjectForKey:evict];
					}
				}
				pthread_mutex_unlock(&g_dd_sinf_cache_mu);
				return found;
			}
		}
	}

	if (bundleId != nil && bundleId.length > 0 && bundleId.length <= 256) {
		pthread_mutex_lock(&g_dd_sinf_cache_mu);
		if (g_dd_sinf_by_bundle != nil) {
			found = g_dd_sinf_by_bundle[bundleId];
			if (found != nil && rw_dd_sinf_size_valid(found.length)) {
				if (srcOut != NULL) *srcOut = "mem_bid";
				pthread_mutex_unlock(&g_dd_sinf_cache_mu);
				return found;
			}
		}
		pthread_mutex_unlock(&g_dd_sinf_cache_mu);
	}
	return nil;
}

static void (*orig_app_install_dl_main)(id, SEL, id);
static __thread int t_in_app_dl_hook = 0;
static void (*orig_app_install_inst_main)(id, SEL);
static __thread int t_in_app_inst_hook = 0;

static void
hook_app_install_dl_main(id self, SEL _cmd, id handler)
{
	if (!g_is_appstored || t_in_app_dl_hook > 0 || self == nil) {
		if (orig_app_install_dl_main != NULL) {
			orig_app_install_dl_main(self, _cmd, handler);
		}
		return;
	}
	t_in_app_dl_hook++;
	@autoreleasepool {
		id pkg = rw_get_ivar_obj(self, "_package");
		id install = rw_get_ivar_obj(self, "_install");
		id pkgPropsObj = rw_get_ivar_obj(pkg, "_propertyValues");
		id instPropsObj = rw_get_ivar_obj(install, "_propertyValues");

		if ([pkgPropsObj isKindOfClass:[NSDictionary class]] &&
		    [instPropsObj isKindOfClass:[NSDictionary class]]) {
			NSDictionary *pkgProps = (NSDictionary *)pkgPropsObj;
			NSDictionary *instProps = (NSDictionary *)instPropsObj;
			id dpObj = pkgProps[@"dp_info"];
			size_t dpLen = [dpObj isKindOfClass:[NSData class]] ? (size_t)[(NSData *)dpObj length] : 0u;
			uint64_t itemId = rw_obj_to_u64(instProps[@"item_id"]);
			if (itemId == 0ULL) {
				itemId = rw_obj_to_u64(instProps[@"adam_id"]);
			}
			NSString *baseStr = rw_anisette_configured_url();
			bool loopback = (baseStr != nil && rw_anisette_is_loopback_url(baseStr.UTF8String));

			if (rw_dd_should_rewrite_package(g_is_appstored, loopback, dpLen, itemId)) {
				uint64_t evid = rw_obj_to_u64(instProps[@"evid"]);
				if (evid == 0ULL) evid = rw_obj_to_u64(pkgProps[@"evid"]);
				if (evid == 0ULL) evid = rw_obj_to_u64(instProps[@"store_software_version_id"]);
				if (evid == 0ULL) evid = rw_obj_to_u64(instProps[@"external_version_id"]);
				if (evid == 0ULL && install != nil && [install respondsToSelector:sel_registerName("evid")]) {
					evid = rw_obj_to_u64(((id (*)(id, SEL))objc_msgSend)(install, sel_registerName("evid")));
				}
				uint64_t dsid = rw_obj_to_u64(instProps[@"account_id"]);
				if (dsid == 0ULL) {
					dsid = rw_obj_to_u64(instProps[@"dsid"]);
				}
				NSString *sf = [instProps[@"storefront"] isKindOfClass:[NSString class]]
				    ? (NSString *)instProps[@"storefront"] : nil;
				NSString *assetURL = nil;
				uint64_t fileSize = 0ULL;
				uint64_t uncompressedSize = 0ULL;
				NSArray<NSString *> *chunkHashes = nil;
				uint32_t chunkSize = 0u;
				NSData *sinfData = nil;
				const char *sourceTag = NULL;
				if (rw_dd_fetch_plaintext_asset(itemId, evid, dsid, sf,
				        &assetURL, &fileSize, &uncompressedSize, &chunkHashes, &chunkSize, &sinfData, &sourceTag)) {
					NSURL *newURL = [NSURL URLWithString:assetURL];
					if (newURL != nil) {
						NSMutableDictionary *mut = [pkgPropsObj isKindOfClass:[NSMutableDictionary class]]
						    ? (NSMutableDictionary *)pkgPropsObj
						    : [pkgProps mutableCopy];
						uint64_t oldDisk = rw_obj_to_u64(mut[@"disk_usage"]);
						uint64_t newDisk = (fileSize > 0ULL || uncompressedSize > 0ULL)
						    ? rw_dd_compute_disk_usage_ex(oldDisk, fileSize, uncompressedSize)
						    : oldDisk;

						mut[@"package_url"] = newURL;
						[mut removeObjectForKey:@"dp_info"];
						[mut removeObjectForKey:@"clear_hash_array"];
						[mut removeObjectForKey:@"data_promise_id"];
						[mut removeObjectForKey:@"variant_id"];
						[mut removeObjectForKey:@"bytes_offset"];
						[mut removeObjectForKey:@"bytes_remaining"];
						[mut removeObjectForKey:@"delta_algorithm"];
						mut[@"compression"] = @0;
						mut[@"streaming_zip"] = @0;
						if (fileSize > 0ULL) {
							mut[@"bytes_total"] = @(fileSize);
						} else {
							[mut removeObjectForKey:@"bytes_total"];
						}
						if (newDisk > 0ULL) {
							mut[@"disk_usage"] = @(newDisk);
						}
						if (chunkHashes.count > 0 && chunkSize > 0u) {
							mut[@"hash_array"] = chunkHashes;
							mut[@"hash_size"] = @(chunkSize);
							mut[@"hash_type"] = @1;
						} else {
							[mut removeObjectForKey:@"hash_array"];
							[mut removeObjectForKey:@"hash_size"];
							[mut removeObjectForKey:@"hash_type"];
						}
						if (sinfData.length > 0) {
							mut[@"sinf"] = sinfData;
							NSString *bundleId = [instProps[@"bundle_id"] isKindOfClass:[NSString class]]
							    ? (NSString *)instProps[@"bundle_id"] : nil;
							rw_dd_sinf_cache_store(itemId, bundleId, sinfData);
						}
						if (mut != pkgPropsObj) {
							Class pkgCls = object_getClass(pkg);
							Ivar pvIv = (pkgCls != Nil)
							    ? class_getInstanceVariable(pkgCls, "_propertyValues") : NULL;
							if (pvIv != NULL) {
								object_setIvar(pkg, pvIv, mut);
							}
						}
						rw_log("unixnu_auth[appstored]: plaintext IPA rewrite OK (src=%s item=%llu bytes=%llu disk=%llu chunks=%lu sinf=%lu) old_disk=%llu uncomp=%llu\n",
						    sourceTag != NULL ? sourceTag : "unknown",
						    (unsigned long long)itemId,
						    (unsigned long long)fileSize,
						    (unsigned long long)newDisk,
						    (unsigned long)chunkHashes.count,
						    (unsigned long)sinfData.length,
						    (unsigned long long)oldDisk,
						    (unsigned long long)uncompressedSize);
					}
				}
			}
		}
	}
	t_in_app_dl_hook--;
	void (*dl_main_orig)(id, SEL, id) = __atomic_load_n(&orig_app_install_dl_main, __ATOMIC_ACQUIRE);
	if (dl_main_orig != NULL) {
		dl_main_orig(self, _cmd, handler);
	}
}

static void
hook_app_install_inst_main(id self, SEL _cmd)
{
	if (!g_is_appstored || t_in_app_inst_hook > 0 || self == nil) {
		void (*inst_main_orig)(id, SEL) = __atomic_load_n(&orig_app_install_inst_main, __ATOMIC_ACQUIRE);
		if (inst_main_orig != NULL) {
			inst_main_orig(self, _cmd);
		}
		return;
	}
	t_in_app_inst_hook++;
	@autoreleasepool {
		id pkg = rw_get_ivar_obj(self, "_package");
		id install = rw_get_ivar_obj(self, "_install");
		id pkgPropsObj = rw_get_ivar_obj(pkg, "_propertyValues");
		id instPropsObj = rw_get_ivar_obj(install, "_propertyValues");
		if ([pkgPropsObj isKindOfClass:[NSDictionary class]] &&
		    [instPropsObj isKindOfClass:[NSDictionary class]]) {
			NSDictionary *pkgProps = (NSDictionary *)pkgPropsObj;
			NSDictionary *instProps = (NSDictionary *)instPropsObj;
			uint64_t itemId = rw_obj_to_u64(instProps[@"item_id"]);
			if (itemId == 0ULL) {
				itemId = rw_obj_to_u64(instProps[@"adam_id"]);
			}
			NSString *bundleId = [instProps[@"bundle_id"] isKindOfClass:[NSString class]]
			    ? (NSString *)instProps[@"bundle_id"] : nil;
			const char *cacheSrc = "none";
			NSData *cachedSinf = rw_dd_sinf_cache_load(itemId, bundleId, &cacheSrc);
			if (cachedSinf != nil && rw_dd_sinf_size_valid(cachedSinf.length)) {
				id oldSinfObj = pkgProps[@"sinf"];
				size_t oldSinfLen = [oldSinfObj isKindOfClass:[NSData class]]
				    ? (size_t)[(NSData *)oldSinfObj length] : 0u;
				bool sameBytes = ([oldSinfObj isKindOfClass:[NSData class]] &&
				    [(NSData *)oldSinfObj isEqualToData:cachedSinf]);
				NSMutableDictionary *mut = [pkgPropsObj isKindOfClass:[NSMutableDictionary class]]
				    ? (NSMutableDictionary *)pkgPropsObj
				    : [pkgProps mutableCopy];
				if (mut != nil) {
					mut[@"sinf"] = cachedSinf;
					[mut removeObjectForKey:@"dp_info"];
					if (mut != pkgPropsObj) {
						Class pkgCls = object_getClass(pkg);
						Ivar pvIv = (pkgCls != Nil)
						    ? class_getInstanceVariable(pkgCls, "_propertyValues") : NULL;
						if (pvIv != NULL) {
							object_setIvar(pkg, pvIv, mut);
						}
					}
					rw_log("unixnu_auth[appstored]: AppInstallInstallTask injected rewritten SINF (item=%llu sinf=%lu old=%lu same=%d src=%s)\n",
					    (unsigned long long)itemId,
					    (unsigned long)cachedSinf.length,
					    (unsigned long)oldSinfLen,
					    sameBytes ? 1 : 0,
					    cacheSrc != NULL ? cacheSrc : "none");
				}
			}
		}
	}
	t_in_app_inst_hook--;
	void (*inst_main_orig)(id, SEL) = __atomic_load_n(&orig_app_install_inst_main, __ATOMIC_ACQUIRE);
	if (inst_main_orig != NULL) {
		inst_main_orig(self, _cmd);
	}
}

static void
install_appstored_download_hooks(void)
{
	static bool done_app_dl = false;
	static bool done_app_inst = false;
	if (!g_is_appstored) {
		return;
	}
	if (!done_app_dl && objc_getClass("AppInstallDownloadTask") != Nil) {
		if (rw_hook_method("AppInstallDownloadTask", "mainWithCompletionHandler:", false,
		        (IMP)hook_app_install_dl_main, (IMP *)&orig_app_install_dl_main)) {
			done_app_dl = true;
			rw_record_boot_hooks(RW_GRP_IPA, 1);
			rw_log("unixnu_auth[appstored]: AppInstallDownloadTask plaintext IPA fallback armed\n");
		}
	}
	if (!done_app_inst && objc_getClass("AppInstallInstallTask") != Nil) {
		if (rw_hook_method("AppInstallInstallTask", "main", false,
		        (IMP)hook_app_install_inst_main, (IMP *)&orig_app_install_inst_main)) {
			done_app_inst = true;
			rw_record_boot_hooks(RW_GRP_IPA, 1);
			rw_log("unixnu_auth[appstored]: AppInstallInstallTask SINF propagation armed\n");
		}
	}
}

/* ============================================================================
 * PART 5: passd FinanceKit SIGTRAP & CloudStore 4097 guard (strictly g_is_passd)
 * ============================================================================ */

static id
hook_passd_fk_make_tx_proc(id self, SEL _cmd)
{
	(void)self;
	(void)_cmd;
	return nil;
}

/* ARC-safe init ABI: consumes +1 self from alloc and returns nil (+1 retained). */
__attribute__((ns_returns_retained))
static id
hook_passd_fk_tx_proc_init(__attribute__((ns_consumed)) id self, SEL _cmd)
{
	(void)self;
	(void)_cmd;
	return nil;
}

static void
hook_passd_void_noop(id self, SEL _cmd)
{
	(void)self;
	(void)_cmd;
}

static void
hook_passd_void_noop1(id self, SEL _cmd, id a1)
{
	(void)self;
	(void)_cmd;
	(void)a1;
}

static void
hook_passd_void_noop2(id self, SEL _cmd, id a1, id a2)
{
	(void)self;
	(void)_cmd;
	(void)a1;
	(void)a2;
}

static id
hook_passd_nil2(id self, SEL _cmd, id a1, id a2)
{
	(void)self;
	(void)_cmd;
	(void)a1;
	(void)a2;
	return nil;
}

/* 23G90 FinanceDaemon 0x22c3ff314: processMessagesWithCompletionHandler: takes 0-arg void (^)(void). */
static void
hook_passd_fd_process_msgs(id self, SEL _cmd, id handler)
{
	(void)self;
	(void)_cmd;
	if (handler != nil) {
		void (^cb)(void) = (void (^)(void))handler;
		cb();
	}
}

static BOOL
hook_passd_bool_yes_err(id self, SEL _cmd, NSError *__autoreleasing *error)
{
	(void)self;
	(void)_cmd;
	if (error != NULL) {
		*error = nil;
	}
	return YES;
}

static BOOL
hook_passd_bool_yes_arg_err(id self, SEL _cmd, id arg, NSError *__autoreleasing *error)
{
	(void)self;
	(void)_cmd;
	(void)arg;
	if (error != NULL) {
		*error = nil;
	}
	return YES;
}

static BOOL
hook_passd_bool_no(id self, SEL _cmd)
{
	(void)self;
	(void)_cmd;
	return NO;
}

/*
 * Universal CoreData safety net inside passd (eliminates ALL FinanceKit/CoreDataProvider.swift:29
 * shared & :34 background try! SIGTRAP(5) crashes against disabled com.apple.financed without
 * linking CoreData.framework):
 * Redirects any NSXPCStore targeting com.apple.financed.* to Apple CoreData's in-memory SQLite
 * store (type="SQLite", URL="file:///dev/null") with XPC/remote-change/CloudKit options cleared.
 */
static void (*orig_passd_psc_add_desc)(id, SEL, id, id);
static void
hook_passd_psc_add_desc(id self, SEL _cmd, id desc, id completionHandler)
{
	if (g_is_passd && desc != nil) {
		SEL typeSel = sel_registerName("type");
		SEL optsSel = sel_registerName("options");
		id typeObj = [desc respondsToSelector:typeSel]
		    ? ((id (*)(id, SEL))objc_msgSend)(desc, typeSel) : nil;
		id optsObj = [desc respondsToSelector:optsSel]
		    ? ((id (*)(id, SEL))objc_msgSend)(desc, optsSel) : nil;
		NSString *typeStr = [typeObj isKindOfClass:[NSString class]] ? (NSString *)typeObj : nil;
		NSString *svcStr = nil;
		if ([optsObj isKindOfClass:[NSDictionary class]]) {
			id v = [(NSDictionary *)optsObj objectForKey:@"NSXPCStoreServiceName"];
			if ([v isKindOfClass:[NSString class]]) {
				svcStr = (NSString *)v;
			}
		}
		if (rw_passd_should_redirect_xpc_store(g_is_passd,
		        typeStr != nil ? typeStr.UTF8String : NULL,
		        svcStr != nil ? svcStr.UTF8String : NULL)) {
			id copyDesc = [desc copy];
			if (copyDesc != nil) {
				SEL setTypeSel = sel_registerName("setType:");
				SEL setURLSel = sel_registerName("setURL:");
				SEL setOptSel = sel_registerName("setOption:forKey:");
				SEL setCKSel = sel_registerName("setCloudKitContainerOptions:");
				if ([copyDesc respondsToSelector:setTypeSel]) {
					((void (*)(id, SEL, id))objc_msgSend)(copyDesc, setTypeSel, @"SQLite");
				}
				if ([copyDesc respondsToSelector:setURLSel]) {
					((void (*)(id, SEL, id))objc_msgSend)(copyDesc, setURLSel,
					    [NSURL fileURLWithPath:@"/dev/null"]);
				}
				if ([copyDesc respondsToSelector:setOptSel]) {
					((void (*)(id, SEL, id, id))objc_msgSend)(
					    copyDesc, setOptSel, nil, @"NSXPCStoreServiceName");
					((void (*)(id, SEL, id, id))objc_msgSend)(
					    copyDesc, setOptSel, nil, @"NSXPCStoreDaemonize");
					((void (*)(id, SEL, id, id))objc_msgSend)(
					    copyDesc, setOptSel, nil,
					    @"NSPersistentStoreRemoteChangeNotificationOptionKey");
				}
				if ([copyDesc respondsToSelector:setCKSel]) {
					((void (*)(id, SEL, id))objc_msgSend)(copyDesc, setCKSel, nil);
				}
				static int redirect_logged = 0;
				if (__atomic_fetch_add(&redirect_logged, 1, __ATOMIC_RELAXED) < 4) {
					rw_log("unixnu_auth[passd]: redirected CoreData NSXPCStore(%s) -> SQLite(/dev/null)\n",
					    svcStr.UTF8String);
				}
				void (*psc_desc_orig)(id, SEL, id, id) =
				    __atomic_load_n(&orig_passd_psc_add_desc, __ATOMIC_ACQUIRE);
				if (psc_desc_orig != NULL) {
					psc_desc_orig(self, _cmd, copyDesc, completionHandler);
				}
				return;
			}
		}
	}
	void (*psc_desc_orig)(id, SEL, id, id) =
	    __atomic_load_n(&orig_passd_psc_add_desc, __ATOMIC_ACQUIRE);
	if (psc_desc_orig != NULL) {
		psc_desc_orig(self, _cmd, desc, completionHandler);
	}
}

static id (*orig_passd_psc_add_type)(id, SEL, id, id, id, id, NSError *__autoreleasing *);
static id
hook_passd_psc_add_type(id self, SEL _cmd, id storeType, id configuration, id storeURL,
    id options, NSError *__autoreleasing *error)
{
	if (g_is_passd) {
		NSString *typeStr = [storeType isKindOfClass:[NSString class]] ? (NSString *)storeType : nil;
		NSString *svcStr = nil;
		if ([options isKindOfClass:[NSDictionary class]]) {
			id v = [(NSDictionary *)options objectForKey:@"NSXPCStoreServiceName"];
			if ([v isKindOfClass:[NSString class]]) {
				svcStr = (NSString *)v;
			}
		}
		if (rw_passd_should_redirect_xpc_store(g_is_passd,
		        typeStr != nil ? typeStr.UTF8String : NULL,
		        svcStr != nil ? svcStr.UTF8String : NULL)) {
			NSMutableDictionary *cleanOpts = [options isKindOfClass:[NSDictionary class]]
			    ? [(NSDictionary *)options mutableCopy]
			    : [NSMutableDictionary dictionary];
			[cleanOpts removeObjectForKey:@"NSXPCStoreServiceName"];
			[cleanOpts removeObjectForKey:@"NSXPCStoreDaemonize"];
			[cleanOpts removeObjectForKey:@"NSPersistentStoreRemoteChangeNotificationOptionKey"];
			static int type_redirect_logged = 0;
			if (__atomic_fetch_add(&type_redirect_logged, 1, __ATOMIC_RELAXED) < 4) {
				rw_log("unixnu_auth[passd]: redirected CoreData sync NSXPCStore(%s) -> SQLite(/dev/null)\n",
				    svcStr.UTF8String);
			}
			id (*psc_type_orig)(id, SEL, id, id, id, id, NSError *__autoreleasing *) =
			    __atomic_load_n(&orig_passd_psc_add_type, __ATOMIC_ACQUIRE);
			if (psc_type_orig != NULL) {
				return psc_type_orig(self, _cmd, @"SQLite", configuration,
				    [NSURL fileURLWithPath:@"/dev/null"], cleanOpts, error);
			}
			return nil;
		}
	}
	id (*psc_type_orig)(id, SEL, id, id, id, id, NSError *__autoreleasing *) =
	    __atomic_load_n(&orig_passd_psc_add_type, __ATOMIC_ACQUIRE);
	if (psc_type_orig != NULL) {
		return psc_type_orig(self, _cmd, storeType, configuration, storeURL, options, error);
	}
	return nil;
}

static void
install_passd_hooks(void)
{
	if (!g_is_passd) {
		return;
	}
	static bool done_cd = false;
	static bool done_fk = false;
	static bool done_mt = false;
	static bool done_pt = false;
	static bool done_fd = false;
	static bool done_fs = false;
	static bool done_cs = false;

	/* 0. Universal CoreData safety net: redirect any NSXPCStore(com.apple.financed.*) to in-memory
	 *    SQLite(/dev/null) so CoreDataProvider.swift:29 (shared) & :34 (background) NEVER try!-trap. */
	if (!done_cd && objc_getClass("NSPersistentStoreCoordinator") != Nil) {
		done_cd = true;
		int cnt = 0;
		cnt += rw_hook_method("NSPersistentStoreCoordinator",
		    "addPersistentStoreWithDescription:completionHandler:",
		    false, (IMP)hook_passd_psc_add_desc, (IMP *)&orig_passd_psc_add_desc) ? 1 : 0;
		cnt += rw_hook_method("NSPersistentStoreCoordinator",
		    "addPersistentStoreWithType:configuration:URL:options:error:",
		    false, (IMP)hook_passd_psc_add_type, (IMP *)&orig_passd_psc_add_type) ? 1 : 0;
		rw_record_boot_hooks(RW_GRP_PASSD, cnt);
		if (g_store_verbose) {
			rw_log("unixnu_auth[passd]: CoreData financed NSXPCStore guard armed (%d)\n", cnt);
		}
	}
	/* 1. Primary boot SIGTRAP(5) fix: PDServer -> +[FKPaymentTransactionProcessor makeTransactionProcessor]
	 *    -> FinanceKit/CoreDataProvider.swift:34 try! against disabled com.apple.financed. */
	if (!done_fk && objc_getClass("FKPaymentTransactionProcessor") != Nil) {
		done_fk = true;
		int cnt = 0;
		cnt += rw_hook_method("FKPaymentTransactionProcessor", "makeTransactionProcessor",
		    true, (IMP)hook_passd_fk_make_tx_proc, NULL) ? 1 : 0;
		cnt += rw_hook_method("FKPaymentTransactionProcessor", "init",
		    false, (IMP)hook_passd_fk_tx_proc_init, NULL) ? 1 : 0;
		rw_record_boot_hooks(RW_GRP_PASSD, cnt);
		if (g_store_verbose) {
			rw_log("unixnu_auth[passd]: FKPaymentTransactionProcessor guard armed (%d)\n", cnt);
		}
	}
	/* 2. Secondary CoreDataProvider.background traps: all 5 direct callers in passd live in
	 *    PDMerchantTokenMetadataCache (setup/refresh/delete/update/upcoming-payment notifications). */
	if (!done_mt && objc_getClass("PDMerchantTokenMetadataCache") != Nil) {
		done_mt = true;
		int cnt = 0;
		cnt += rw_hook_method("PDMerchantTokenMetadataCache", "startRefreshingMetadata",
		    false, (IMP)hook_passd_void_noop, NULL) ? 1 : 0;
		cnt += rw_hook_method("PDMerchantTokenMetadataCache", "enqueueResetRequestIfNecessary",
		    false, (IMP)hook_passd_void_noop, NULL) ? 1 : 0;
		cnt += rw_hook_method("PDMerchantTokenMetadataCache",
		    "performScheduledActivityWithIdentifier:activityCriteria:",
		    false, (IMP)hook_passd_void_noop2, NULL) ? 1 : 0;
		cnt += rw_hook_method("PDMerchantTokenMetadataCache",
		    "updateMetadataInFinanceWithMerchantTokens:error:",
		    false, (IMP)hook_passd_bool_yes_arg_err, NULL) ? 1 : 0;
		cnt += rw_hook_method("PDMerchantTokenMetadataCache",
		    "deleteMetadataInFinanceForMerchantTokenWithIdentifier:error:",
		    false, (IMP)hook_passd_bool_yes_arg_err, NULL) ? 1 : 0;
		cnt += rw_hook_method("PDMerchantTokenMetadataCache",
		    "deleteAllMetadataInFinanceWithError:",
		    false, (IMP)hook_passd_bool_yes_err, NULL) ? 1 : 0;
		cnt += rw_hook_method("PDMerchantTokenMetadataCache",
		    "deleteUsageMetadataInFinanceWithError:",
		    false, (IMP)hook_passd_bool_yes_err, NULL) ? 1 : 0;
		cnt += rw_hook_method("PDMerchantTokenMetadataCache",
		    "scheduleUpcomingPaymentNotificationsAtDate:error:",
		    false, (IMP)hook_passd_bool_yes_arg_err, NULL) ? 1 : 0;
		rw_record_boot_hooks(RW_GRP_PASSD, cnt);
		if (g_store_verbose) {
			rw_log("unixnu_auth[passd]: PDMerchantTokenMetadataCache guard armed (%d)\n", cnt);
		}
	}
	/* 2b. Suppress PDPredictedTransactionNotificationCoordinator background FinanceStore queries. */
	if (!done_pt && objc_getClass("PDPredictedTransactionNotificationCoordinator") != Nil) {
		done_pt = true;
		int cnt = 0;
		cnt += rw_hook_method("PDPredictedTransactionNotificationCoordinator", "scheduleActivity",
		    false, (IMP)hook_passd_void_noop, NULL) ? 1 : 0;
		cnt += rw_hook_method("PDPredictedTransactionNotificationCoordinator",
		    "performScheduledActivityWithIdentifier:activityCriteria:",
		    false, (IMP)hook_passd_void_noop2, NULL) ? 1 : 0;
		rw_record_boot_hooks(RW_GRP_PASSD, cnt);
		if (g_store_verbose) {
			rw_log("unixnu_auth[passd]: PDPredictedTransactionNotificationCoordinator guard armed (%d)\n", cnt);
		}
	}
	/* 2c. Suppress FinanceDaemon WalletMessagingProvider & AccountNotificationHandler entry points. */
	if (!done_fd &&
	    (objc_getClass("FDWalletMessagingProvider") != Nil ||
	     objc_getClass("FDAccountNotificationHandler") != Nil)) {
		done_fd = true;
		int cnt = 0;
		cnt += rw_hook_method("FDWalletMessagingProvider", "processMessagesWithCompletionHandler:",
		    false, (IMP)hook_passd_fd_process_msgs, NULL) ? 1 : 0;
		cnt += rw_hook_method("FDWalletMessagingProvider", "connectApplicationMessageSink:",
		    false, (IMP)hook_passd_void_noop1, NULL) ? 1 : 0;
		cnt += rw_hook_method("FDWalletMessagingProvider",
		    "applicationMessageSink:createContentForMessageWithRegistration:",
		    false, (IMP)hook_passd_nil2, NULL) ? 1 : 0;
		cnt += rw_hook_method("FDWalletMessagingProvider",
		    "applicationMessageSink:removedMessageWithRegistration:",
		    false, (IMP)hook_passd_void_noop2, NULL) ? 1 : 0;
		cnt += rw_hook_method("FDWalletMessagingProvider",
		    "applicationMessageSink:tappedMessageWithRegistration:",
		    false, (IMP)hook_passd_void_noop2, NULL) ? 1 : 0;
		cnt += rw_hook_method("FDAccountNotificationHandler", "primaryAppleAccountWasAdded",
		    false, (IMP)hook_passd_void_noop, NULL) ? 1 : 0;
		cnt += rw_hook_method("FDAccountNotificationHandler", "primaryAppleAccountWasDeleted",
		    false, (IMP)hook_passd_void_noop, NULL) ? 1 : 0;
		rw_record_boot_hooks(RW_GRP_PASSD, cnt);
		if (g_store_verbose) {
			rw_log("unixnu_auth[passd]: FinanceDaemon guard armed (%d)\n", cnt);
		}
	}
	/* 3. Suppress PDFinanceSyncManager 8x XPC retry & retryTimer spin against disabled financed. */
	if (!done_fs && objc_getClass("PDFinanceSyncManager") != Nil) {
		done_fs = true;
		int cnt = 0;
		cnt += rw_hook_method("PDFinanceSyncManager", "setNeedsSync",
		    false, (IMP)hook_passd_void_noop, NULL) ? 1 : 0;
		cnt += rw_hook_method("PDFinanceSyncManager", "syncIfNeeded",
		    false, (IMP)hook_passd_void_noop, NULL) ? 1 : 0;
		cnt += rw_hook_method("PDFinanceSyncManager", "sync",
		    false, (IMP)hook_passd_void_noop, NULL) ? 1 : 0;
		rw_record_boot_hooks(RW_GRP_PASSD, cnt);
		if (g_store_verbose) {
			rw_log("unixnu_auth[passd]: PDFinanceSyncManager guard armed (%d)\n", cnt);
		}
	}
	/* 4. Suppress CKError 4097 CloudKit init storms across all 4 PDCloudStoreContainer classes
	 *    (including PDPassSyncCloudStoreContainer / SyncSecure override at 0x1000a6ee4). */
	if (!done_cs && objc_getClass("PDCloudStoreContainer") != Nil) {
		done_cs = true;
		int cnt = 0;
		cnt += rw_hook_method("PDCloudStoreContainer", "_queue_canInitializeContainer",
		    false, (IMP)hook_passd_bool_no, NULL) ? 1 : 0;
		cnt += rw_hook_method("PDPassCloudStoreContainer", "_queue_canInitializeContainer",
		    false, (IMP)hook_passd_bool_no, NULL) ? 1 : 0;
		cnt += rw_hook_method("PDPassSyncCloudStoreContainer", "_queue_canInitializeContainer",
		    false, (IMP)hook_passd_bool_no, NULL) ? 1 : 0;
		cnt += rw_hook_method("PDApplePayCloudStoreContainer", "_queue_canInitializeContainer",
		    false, (IMP)hook_passd_bool_no, NULL) ? 1 : 0;
		rw_record_boot_hooks(RW_GRP_PASSD, cnt);
		if (g_store_verbose) {
			rw_log("unixnu_auth[passd]: PDCloudStoreContainer guard armed (%d)\n", cnt);
		}
	}
	if (done_cd && done_fk && done_mt && done_pt && done_fd && done_fs && done_cs) {
		__atomic_store_n(&g_passd_all_done, 1, __ATOMIC_RELEASE);
	}
}

/* ============================================================================
 * PART 4D: cdpd non-SEP interactive CDP/Octagon guard (strictly g_is_cdpd only)
 *
 * Verified against 23G90 live CoreCDP/CoreCDPInternal CDPDaemonProtocol:
 *   - Short-circuits interactive UI prompts during iCloud sign-in/repair so
 *     Settings never deadlocks on "enter other device passcode / approve iPhone".
 *   - Preserves ALL non-interactive queries (uiProvider == nil), sign-out,
 *     local cleanup, and clearFollowUpWithContext:completion: 100% untouched.
 *   - Default ON; write "0" to /private/var/db/unixnu-auth/cdpd_guard.txt for
 *     instant 100% native passthrough without reboot.
 * ============================================================================ */

static pthread_mutex_t g_cdpd_guard_mu = PTHREAD_MUTEX_INITIALIZER;
static int64_t g_cdpd_guard_cached_at_ms = 0LL;
static bool g_cdpd_guard_cached_val = true;
static uint32_t g_cdpd_log_cnt = 0;

static bool
rw_cdpd_guard_is_enabled(void)
{
	int64_t now_ms = rw_monotonic_ms();
	pthread_mutex_lock(&g_cdpd_guard_mu);
	if (rw_cache_is_fresh(g_cdpd_guard_cached_at_ms, now_ms, RW_CDPD_GUARD_CACHE_TTL_MS)) {
		bool val = g_cdpd_guard_cached_val;
		pthread_mutex_unlock(&g_cdpd_guard_mu);
		return val;
	}
	pthread_mutex_unlock(&g_cdpd_guard_mu);

	bool enabled = true;
	int fd = rw_open_retry(RW_CDPD_GUARD_PATH, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0);
	if (fd >= 0) {
		struct stat st;
		if (fstat(fd, &st) == 0 &&
		    rw_cdpd_guard_validate_stat((uint32_t)st.st_mode, (int64_t)st.st_size)) {
			char raw[RW_CDPD_GUARD_MAX_BYTES + 1];
			ssize_t n;
			do {
				n = read(fd, raw, (size_t)RW_CDPD_GUARD_MAX_BYTES);
			} while (n < 0 && errno == EINTR);
			if (n > 0) {
				raw[n] = '\0';
				enabled = rw_cdpd_guard_parse_flag(raw, (size_t)n);
			}
		}
		close(fd);
	}

	pthread_mutex_lock(&g_cdpd_guard_mu);
	g_cdpd_guard_cached_at_ms = now_ms;
	g_cdpd_guard_cached_val = enabled;
	pthread_mutex_unlock(&g_cdpd_guard_mu);
	return enabled;
}

/* CDPDClientHandler: v40@0:8@"CDPContext"16@"<CDPStateUIProviderInternal>"24@?<v@?BB@"NSError">32 */
static void (*orig_cdpd_handle_state)(id, SEL, id, id, void (^)(BOOL, BOOL, NSError *));
static void
hook_cdpd_handle_state(id self, SEL _cmd, id ctx, id uiProvider,
    void (^completion)(BOOL, BOOL, NSError *))
{
	if (rw_cdpd_should_short_circuit(g_is_cdpd, rw_cdpd_guard_is_enabled(),
	        RW_CDPD_OP_HANDLE_STATE, uiProvider != nil)) {
		if (__atomic_fetch_add(&g_cdpd_log_cnt, 1, __ATOMIC_RELAXED) < 8) {
			rw_log("unixnu_auth[cdpd]: handleCloudDataProtectionState interactive -> short-circuit (complete=1, cdp=0)\n");
		}
		if (completion != nil) {
			void (^cb)(BOOL, BOOL, NSError *) = [completion copy];
			dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
				cb(YES, NO, nil);
			});
		}
		return;
	}
	void (*orig_fn)(id, SEL, id, id, void (^)(BOOL, BOOL, NSError *)) =
	    __atomic_load_n(&orig_cdpd_handle_state, __ATOMIC_ACQUIRE);
	if (orig_fn != NULL) {
		orig_fn(self, _cmd, ctx, uiProvider, completion);
	}
}

/* CDPDClientHandler: v40@0:8@"CDPContext"16@"<CDPStateUIProviderInternal>"24@?<v@?B@"NSError">32 */
static void (*orig_cdpd_repair_cdp)(id, SEL, id, id, void (^)(BOOL, NSError *));
static void
hook_cdpd_repair_cdp(id self, SEL _cmd, id ctx, id uiProvider,
    void (^completion)(BOOL, NSError *))
{
	if (rw_cdpd_should_short_circuit(g_is_cdpd, rw_cdpd_guard_is_enabled(),
	        RW_CDPD_OP_REPAIR_CDP, uiProvider != nil)) {
		if (__atomic_fetch_add(&g_cdpd_log_cnt, 1, __ATOMIC_RELAXED) < 8) {
			rw_log("unixnu_auth[cdpd]: repairCloudDataProtectionState interactive -> short-circuit (ok=1)\n");
		}
		if (completion != nil) {
			void (^cb)(BOOL, NSError *) = [completion copy];
			dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
				cb(YES, nil);
			});
		}
		return;
	}
	void (*orig_fn)(id, SEL, id, id, void (^)(BOOL, NSError *)) =
	    __atomic_load_n(&orig_cdpd_repair_cdp, __ATOMIC_ACQUIRE);
	if (orig_fn != NULL) {
		orig_fn(self, _cmd, ctx, uiProvider, completion);
	}
}

/* CDPDClientHandler: v40@0:8@"CDPContext"16@"<CDPStateUIProviderInternal>"24@?<v@?B@"NSError">32 */
static void (*orig_cdpd_repair_pdp)(id, SEL, id, id, void (^)(BOOL, NSError *));
static void
hook_cdpd_repair_pdp(id self, SEL _cmd, id ctx, id uiProvider,
    void (^completion)(BOOL, NSError *))
{
	if (rw_cdpd_should_short_circuit(g_is_cdpd, rw_cdpd_guard_is_enabled(),
	        RW_CDPD_OP_REPAIR_PDP, uiProvider != nil)) {
		if (__atomic_fetch_add(&g_cdpd_log_cnt, 1, __ATOMIC_RELAXED) < 8) {
			rw_log("unixnu_auth[cdpd]: repairPDPState interactive -> short-circuit (ok=1)\n");
		}
		if (completion != nil) {
			void (^cb)(BOOL, NSError *) = [completion copy];
			dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
				cb(YES, nil);
			});
		}
		return;
	}
	void (*orig_fn)(id, SEL, id, id, void (^)(BOOL, NSError *)) =
	    __atomic_load_n(&orig_cdpd_repair_pdp, __ATOMIC_ACQUIRE);
	if (orig_fn != NULL) {
		orig_fn(self, _cmd, ctx, uiProvider, completion);
	}
}

/* CDPDClientHandler: v36@0:8@"CDPContext"16B24@?<v@?B@"NSError">28 */
static void (*orig_cdpd_should_repair)(id, SEL, id, BOOL, void (^)(BOOL, NSError *));
static void
hook_cdpd_should_repair(id self, SEL _cmd, id ctx, BOOL forceFetch,
    void (^completion)(BOOL, NSError *))
{
	if (rw_cdpd_should_short_circuit(g_is_cdpd, rw_cdpd_guard_is_enabled(),
	        RW_CDPD_OP_SHOULD_REPAIR, false)) {
		if (completion != nil) {
			void (^cb)(BOOL, NSError *) = [completion copy];
			dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
				cb(NO, nil);
			});
		}
		return;
	}
	void (*orig_fn)(id, SEL, id, BOOL, void (^)(BOOL, NSError *)) =
	    __atomic_load_n(&orig_cdpd_should_repair, __ATOMIC_ACQUIRE);
	if (orig_fn != NULL) {
		orig_fn(self, _cmd, ctx, forceFetch, completion);
	}
}

/* CDPDClientHandler: v36@0:8@"CDPContext"16B24@?<v@?B@"NSError">28 */
static void (*orig_cdpd_should_auth_repair)(id, SEL, id, BOOL, void (^)(BOOL, NSError *));
static void
hook_cdpd_should_auth_repair(id self, SEL _cmd, id ctx, BOOL forceFetch,
    void (^completion)(BOOL, NSError *))
{
	if (rw_cdpd_should_short_circuit(g_is_cdpd, rw_cdpd_guard_is_enabled(),
	        RW_CDPD_OP_SHOULD_AUTH_REPAIR, false)) {
		if (completion != nil) {
			void (^cb)(BOOL, NSError *) = [completion copy];
			dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
				cb(NO, nil);
			});
		}
		return;
	}
	void (*orig_fn)(id, SEL, id, BOOL, void (^)(BOOL, NSError *)) =
	    __atomic_load_n(&orig_cdpd_should_auth_repair, __ATOMIC_ACQUIRE);
	if (orig_fn != NULL) {
		orig_fn(self, _cmd, ctx, forceFetch, completion);
	}
}

/* CDPDClientHandler: Vv36@0:8@"CDPContext"16B24@?<v@?B@"NSError">28 */
static void (*orig_cdpd_should_silent_escrow)(id, SEL, id, BOOL, void (^)(BOOL, NSError *));
static void
hook_cdpd_should_silent_escrow(id self, SEL _cmd, id ctx, BOOL usingCache,
    void (^completion)(BOOL, NSError *))
{
	if (rw_cdpd_should_short_circuit(g_is_cdpd, rw_cdpd_guard_is_enabled(),
	        RW_CDPD_OP_SHOULD_SILENT_ESCROW, false)) {
		if (completion != nil) {
			void (^cb)(BOOL, NSError *) = [completion copy];
			dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
				cb(NO, nil);
			});
		}
		return;
	}
	void (*orig_fn)(id, SEL, id, BOOL, void (^)(BOOL, NSError *)) =
	    __atomic_load_n(&orig_cdpd_should_silent_escrow, __ATOMIC_ACQUIRE);
	if (orig_fn != NULL) {
		orig_fn(self, _cmd, ctx, usingCache, completion);
	}
}

/* CDPDClientHandler: v32@0:8@"CDPFollowUpContext"16@?<v@?B@"NSError">24 */
static void (*orig_cdpd_post_followup)(id, SEL, id, void (^)(BOOL, NSError *));
static void
hook_cdpd_post_followup(id self, SEL _cmd, id fctx, void (^completion)(BOOL, NSError *))
{
	if (rw_cdpd_should_short_circuit(g_is_cdpd, rw_cdpd_guard_is_enabled(),
	        RW_CDPD_OP_POST_FOLLOWUP, false)) {
		if (__atomic_fetch_add(&g_cdpd_log_cnt, 1, __ATOMIC_RELAXED) < 8) {
			rw_log("unixnu_auth[cdpd]: postFollowUpWithContext suppressed (clearFollowUp untouched)\n");
		}
		if (completion != nil) {
			void (^cb)(BOOL, NSError *) = [completion copy];
			dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
				cb(YES, nil);
			});
		}
		return;
	}
	void (*orig_fn)(id, SEL, id, void (^)(BOOL, NSError *)) =
	    __atomic_load_n(&orig_cdpd_post_followup, __ATOMIC_ACQUIRE);
	if (orig_fn != NULL) {
		orig_fn(self, _cmd, fctx, completion);
	}
}

/* CDPDStateMachine: B16@0:8 */
static BOOL (*orig_cdpd_allow_enroll)(id, SEL);
static BOOL
hook_cdpd_allow_enroll(id self, SEL _cmd)
{
	if (rw_cdpd_should_short_circuit(g_is_cdpd, rw_cdpd_guard_is_enabled(),
	        RW_CDPD_OP_ALLOW_ENROLLMENT, false)) {
		return NO;
	}
	BOOL (*orig_fn)(id, SEL) = __atomic_load_n(&orig_cdpd_allow_enroll, __ATOMIC_ACQUIRE);
	return orig_fn != NULL ? orig_fn(self, _cmd) : NO;
}

static void
install_cdpd_hooks(void)
{
	if (!g_is_cdpd) {
		return;
	}
	int cnt = 0;
	if (objc_getClass("CDPDClientHandler") != Nil) {
		cnt += rw_hook_method("CDPDClientHandler",
		    "handleCloudDataProtectionStateWithContext:uiProvider:completion:",
		    false, (IMP)hook_cdpd_handle_state, (IMP *)&orig_cdpd_handle_state) ? 1 : 0;
		cnt += rw_hook_method("CDPDClientHandler",
		    "repairCloudDataProtectionStateWithContext:uiProvider:completion:",
		    false, (IMP)hook_cdpd_repair_cdp, (IMP *)&orig_cdpd_repair_cdp) ? 1 : 0;
		cnt += rw_hook_method("CDPDClientHandler",
		    "repairPDPStateWithContext:uiProvider:completion:",
		    false, (IMP)hook_cdpd_repair_pdp, (IMP *)&orig_cdpd_repair_pdp) ? 1 : 0;
		cnt += rw_hook_method("CDPDClientHandler",
		    "shouldPerformRepairForContext:forceFetch:completion:",
		    false, (IMP)hook_cdpd_should_repair, (IMP *)&orig_cdpd_should_repair) ? 1 : 0;
		cnt += rw_hook_method("CDPDClientHandler",
		    "shouldPerformAuthenticatedRepairForContext:forceFetch:completion:",
		    false, (IMP)hook_cdpd_should_auth_repair, (IMP *)&orig_cdpd_should_auth_repair) ? 1 : 0;
		cnt += rw_hook_method("CDPDClientHandler",
		    "shouldPerformSilentEscrowRecordRepairWithContext:usingCache:completion:",
		    false, (IMP)hook_cdpd_should_silent_escrow, (IMP *)&orig_cdpd_should_silent_escrow) ? 1 : 0;
		cnt += rw_hook_method("CDPDClientHandler",
		    "postFollowUpWithContext:completion:",
		    false, (IMP)hook_cdpd_post_followup, (IMP *)&orig_cdpd_post_followup) ? 1 : 0;
	}
	if (objc_getClass("CDPDStateMachine") != Nil) {
		cnt += rw_hook_method("CDPDStateMachine",
		    "shouldAllowCDPEnrollment",
		    false, (IMP)hook_cdpd_allow_enroll, (IMP *)&orig_cdpd_allow_enroll) ? 1 : 0;
	}
	rw_record_boot_hooks(RW_GRP_AA, cnt);
}

/* ============================================================================
 * Stage 2D: cloudd-only Dual-Persona Normalization & C2 HTTP/3 Opt-Out
 *   - Strictly scoped to g_is_cloudd (zero impact on other daemons/apps).
 *   - Fix 1: Normalize libredwood26 legacy synthetic persona UUID
 *     ("11111111-1111-4111-8111-000000000501") -> real kernel Personal Persona
 *     (dynamically queried, fallback "FEEDEEEE-DDDD-CCCC-BBBB-0000000001F5")
 *     at CKPersona / UMUserPersonaAttributes / CKDAccountStore entry points.
 *   - Fix 2: Disable HTTP/3 + QUIC on C2RequestOptions sessions/requests/tasks
 *     targeting *.icloud-content.com (set_allowsHTTP3:NO writes _allowsHTTP3Internal=2
 *     which NSURLSessionConfiguration encodeWithCoder: serializes over XPC to
 *     nsurlsessiond, bypassing the IPv6 PPPoE 1492 B UDP PMTU black hole).
 * ============================================================================ */

static pthread_mutex_t g_cloudd_compat_mu = PTHREAD_MUTEX_INITIALIZER;
static char g_cloudd_real_persona_buf[64] = "";
static NSUInteger g_cloudd_real_persona_type = 0u;
static bool g_cloudd_real_persona_resolved = false;
static volatile int g_cloudd_persona_log_cnt = 0;
static volatile int g_cloudd_http3_log_cnt = 0;
static volatile int g_cloudd_in_add_image_reg = 0;
static volatile int g_cloudd_all_hooks_done = 0;
static __thread int t_in_cloudd_persona_resolve = 0;

static NSString *
rw_cloudd_resolve_real_personal_persona(NSUInteger *type_out)
{
	char cached[64];
	NSUInteger cached_type = 0u;
	bool ready = false;

	pthread_mutex_lock(&g_cloudd_compat_mu);
	if (g_cloudd_real_persona_resolved && g_cloudd_real_persona_buf[0] != '\0') {
		strlcpy(cached, g_cloudd_real_persona_buf, sizeof(cached));
		cached_type = g_cloudd_real_persona_type;
		ready = true;
	}
	pthread_mutex_unlock(&g_cloudd_compat_mu);

	if (ready) {
		if (type_out != NULL) {
			*type_out = cached_type;
		}
		return [NSString stringWithUTF8String:cached];
	}

	if (t_in_cloudd_persona_resolve > 0) {
		if (type_out != NULL) {
			*type_out = 1u;
		}
		return @RW_REAL_PERSONAL_PERSONA_FALLBACK;
	}

	t_in_cloudd_persona_resolve++;
	NSString *found = nil;
	NSUInteger found_type = 0u;

	/* 1. Prefer CKPersona launchPersona / currentPersona (zero extra XPC in cloudd). */
	Class ckpCls = objc_getClass("CKPersona");
	if (ckpCls != Nil) {
		SEL sels[2] = { sel_registerName("launchPersona"), sel_registerName("currentPersona") };
		SEL idSel = sel_registerName("identifier");
		SEL typeSel = sel_registerName("type");
		SEL dsSel = sel_registerName("isDataSeparated");
		for (size_t i = 0u; i < 2u && found == nil; i++) {
			if (![ckpCls respondsToSelector:sels[i]]) {
				continue;
			}
			id p = ((id (*)(id, SEL))objc_msgSend)(ckpCls, sels[i]);
			if (p == nil || ![p respondsToSelector:idSel]) {
				continue;
			}
			if ([p respondsToSelector:dsSel]) {
				NSInteger ds = ((NSInteger (*)(id, SEL))objc_msgSend)(p, dsSel);
				if (ds == 1) {
					continue;
				}
			}
			id pid = ((id (*)(id, SEL))objc_msgSend)(p, idSel);
			if (pid != nil && [pid isKindOfClass:[NSString class]]) {
				const char *u = ((NSString *)pid).UTF8String;
				if (u != NULL && u[0] != '\0' && !rw_cloudd_is_legacy_synth_persona(u)) {
					found = (NSString *)pid;
					if ([p respondsToSelector:typeSel]) {
						found_type = ((NSUInteger (*)(id, SEL))objc_msgSend)(p, typeSel);
					}
				}
			}
		}
	}

	/* 2. Secondary lookup via UMUserPersonaAttributes personal persona (type 0). */
	if (found == nil) {
		Class umAttrCls = objc_getClass("UMUserPersonaAttributes");
		SEL attrSel = sel_registerName("personaAttributesForPersonaType:");
		SEL uniqSel = sel_registerName("userPersonaUniqueString");
		if (umAttrCls != Nil && [umAttrCls respondsToSelector:attrSel]) {
			id attrs = ((id (*)(id, SEL, NSUInteger))objc_msgSend)(umAttrCls, attrSel, 0u);
			if (attrs != nil && [attrs respondsToSelector:uniqSel]) {
				id pid = ((id (*)(id, SEL))objc_msgSend)(attrs, uniqSel);
				if (pid != nil && [pid isKindOfClass:[NSString class]]) {
					const char *u = ((NSString *)pid).UTF8String;
					if (u != NULL && u[0] != '\0' && !rw_cloudd_is_legacy_synth_persona(u)) {
						found = (NSString *)pid;
					}
				}
			}
		}
	}
	t_in_cloudd_persona_resolve--;

	const char *final_utf8 = RW_REAL_PERSONAL_PERSONA_FALLBACK;
	if (found != nil && found.UTF8String != NULL && found.UTF8String[0] != '\0' &&
	    !rw_cloudd_is_legacy_synth_persona(found.UTF8String)) {
		final_utf8 = found.UTF8String;
	}
	if (found_type == 0u) {
		found_type = 1u;
	}

	pthread_mutex_lock(&g_cloudd_compat_mu);
	if (!g_cloudd_real_persona_resolved) {
		strlcpy(g_cloudd_real_persona_buf, final_utf8, sizeof(g_cloudd_real_persona_buf));
		g_cloudd_real_persona_type = found_type;
		g_cloudd_real_persona_resolved = true;
	}
	strlcpy(cached, g_cloudd_real_persona_buf, sizeof(cached));
	cached_type = g_cloudd_real_persona_type;
	pthread_mutex_unlock(&g_cloudd_compat_mu);

	if (type_out != NULL) {
		*type_out = cached_type;
	}
	return [NSString stringWithUTF8String:cached];
}

static NSString *
rw_cloudd_maybe_normalize_persona_ns(id maybe_str, NSUInteger *type_out, const char *site)
{
	if (!g_is_cloudd || maybe_str == nil || ![maybe_str isKindOfClass:[NSString class]]) {
		return maybe_str;
	}
	NSString *s = (NSString *)maybe_str;
	const char *u = s.UTF8String;
	if (!rw_cloudd_is_legacy_synth_persona(u)) {
		return s;
	}
	NSUInteger real_type = 0u;
	NSString *real_ns = rw_cloudd_resolve_real_personal_persona(&real_type);
	char norm_buf[64];
	if (!rw_cloudd_normalize_persona_str(u, real_ns != nil ? real_ns.UTF8String : NULL,
	        norm_buf, sizeof(norm_buf))) {
		return s;
	}
	if (type_out != NULL) {
		*type_out = real_type;
	}
	int nlog = __atomic_fetch_add(&g_cloudd_persona_log_cnt, 1, __ATOMIC_RELAXED);
	if (nlog < 8 || g_store_verbose) {
		rw_log("unixnu_auth[cloudd]: normalized legacy persona -> real personal via %s (n=%d)\n",
		    site != NULL ? site : "unknown", nlog + 1);
	}
	return [NSString stringWithUTF8String:norm_buf];
}

/* Hook 1: +[CKPersona personaWithIdentifier:error:] (23G90 CloudKit 0x188b5440c) */
static id (*orig_ckp_with_id_err)(id, SEL, NSString *, NSError *__autoreleasing *);
static id
hook_ckp_with_id_err(id self, SEL _cmd, NSString *identifier, NSError *__autoreleasing *error)
{
	NSString *eff_id = rw_cloudd_maybe_normalize_persona_ns(identifier, NULL, "CKPersona.withIdErr");
	id (*orig_fn)(id, SEL, NSString *, NSError *__autoreleasing *) =
	    __atomic_load_n(&orig_ckp_with_id_err, __ATOMIC_ACQUIRE);
	return orig_fn != NULL ? orig_fn(self, _cmd, eff_id, error) : nil;
}

/* Hook 2: -[CKPersona initWithIdentifier:type:] (23G90 CloudKit 0x188ad56d8, ARC init ABI) */
typedef id (*rw_ckp_init_id_type_fn_t)(__attribute__((ns_consumed)) id, SEL, NSString *,
    NSUInteger) __attribute__((ns_returns_retained));
static rw_ckp_init_id_type_fn_t orig_ckp_init_id_type;
__attribute__((ns_returns_retained))
static id
hook_ckp_init_id_type(__attribute__((ns_consumed)) id self, SEL _cmd, NSString *identifier, NSUInteger type)
{
	NSUInteger eff_type = type;
	NSUInteger resolved_type = 0u;
	NSString *eff_id = rw_cloudd_maybe_normalize_persona_ns(identifier, &resolved_type, "CKPersona.initIdType");
	if (eff_id != identifier && eff_type == 0u && resolved_type != 0u) {
		eff_type = resolved_type;
	}
	rw_ckp_init_id_type_fn_t orig_fn = __atomic_load_n(&orig_ckp_init_id_type, __ATOMIC_ACQUIRE);
	return orig_fn != NULL ? orig_fn(self, _cmd, eff_id, eff_type) : nil;
}

/* Hook 3: +[UMUserPersonaAttributes personaAttributesForPersonaUniqueString:] */
static id (*orig_um_attr_for_str)(id, SEL, NSString *);
static id
hook_um_attr_for_str(id self, SEL _cmd, NSString *uniqueStr)
{
	NSString *eff = rw_cloudd_maybe_normalize_persona_ns(uniqueStr, NULL, "UMAttr.str");
	id (*orig_fn)(id, SEL, NSString *) = __atomic_load_n(&orig_um_attr_for_str, __ATOMIC_ACQUIRE);
	return orig_fn != NULL ? orig_fn(self, _cmd, eff) : nil;
}

/* Hook 4: +[UMUserPersonaAttributes personaAttributesForPersonaUniqueString:withError:] */
static id (*orig_um_attr_for_str_err)(id, SEL, NSString *, NSError *__autoreleasing *);
static id
hook_um_attr_for_str_err(id self, SEL _cmd, NSString *uniqueStr, NSError *__autoreleasing *error)
{
	NSString *eff = rw_cloudd_maybe_normalize_persona_ns(uniqueStr, NULL, "UMAttr.strErr");
	id (*orig_fn)(id, SEL, NSString *, NSError *__autoreleasing *) =
	    __atomic_load_n(&orig_um_attr_for_str_err, __ATOMIC_ACQUIRE);
	return orig_fn != NULL ? orig_fn(self, _cmd, eff, error) : nil;
}

/* Hook 5: -[CKDAccountStore primaryAccountWithPersonaIdentifier:] */
static id (*orig_ckd_acct_primary_for_persona)(id, SEL, NSString *);
static id
hook_ckd_acct_primary_for_persona(id self, SEL _cmd, NSString *personaID)
{
	NSString *eff = rw_cloudd_maybe_normalize_persona_ns(personaID, NULL, "CKDAccountStore.primary");
	id (*orig_fn)(id, SEL, NSString *) =
	    __atomic_load_n(&orig_ckd_acct_primary_for_persona, __ATOMIC_ACQUIRE);
	return orig_fn != NULL ? orig_fn(self, _cmd, eff) : nil;
}

/* Fix 2 helpers: check C2RequestOptions / URL / NSURLRequest / NSURLSessionTask for icloud-content.com */
static bool
rw_cloudd_url_should_disable_http3(id maybe_url)
{
	if (maybe_url == nil || ![maybe_url isKindOfClass:[NSURL class]]) {
		return false;
	}
	NSString *host = ((NSURL *)maybe_url).host;
	return host != nil && rw_cloudd_host_should_disable_http3(host.UTF8String);
}

static bool
rw_cloudd_c2_opts_should_disable_http3(id c2_opts, NSString *cfg_name)
{
	if (cfg_name != nil && [cfg_name isKindOfClass:[NSString class]] &&
	    rw_cloudd_c2_cfg_name_should_disable_http3(cfg_name.UTF8String)) {
		return true;
	}
	if (c2_opts == nil) {
		return false;
	}
	SEL origHostSel = sel_registerName("originalHost");
	if ([c2_opts respondsToSelector:origHostSel]) {
		id h = ((id (*)(id, SEL))objc_msgSend)(c2_opts, origHostSel);
		if (h != nil && [h isKindOfClass:[NSString class]] &&
		    rw_cloudd_host_should_disable_http3(((NSString *)h).UTF8String)) {
			return true;
		}
	}
	SEL invUrlSel = sel_registerName("invokedURL");
	if ([c2_opts respondsToSelector:invUrlSel]) {
		id u = ((id (*)(id, SEL))objc_msgSend)(c2_opts, invUrlSel);
		if (rw_cloudd_url_should_disable_http3(u)) {
			return true;
		}
	}
	return false;
}

static void
rw_cloudd_log_http3_optout(const char *site)
{
	int nlog = __atomic_fetch_add(&g_cloudd_http3_log_cnt, 1, __ATOMIC_RELAXED);
	if (nlog < 8 || g_store_verbose) {
		rw_log("unixnu_auth[cloudd]: disabled HTTP/3+QUIC for icloud-content.com via %s (n=%d)\n",
		    site != NULL ? site : "unknown", nlog + 1);
	}
}

static void
rw_cloudd_apply_task_http3_optout(id task)
{
	if (task == nil) {
		return;
	}
	SEL setH3 = sel_registerName("set_assumesHTTP3Capable:");
	if ([task respondsToSelector:setH3]) {
		((void (*)(id, SEL, BOOL))objc_msgSend)(task, setH3, NO);
	}
	SEL setQuic = sel_registerName("set_allowsQUIC:");
	if ([task respondsToSelector:setQuic]) {
		((void (*)(id, SEL, BOOL))objc_msgSend)(task, setQuic, NO);
	}
}

/* Hook 6: -[C2RequestOptions sessionConfigurationWithName:] (23G90 C2 0x2490d572c) */
static id (*orig_c2_session_cfg_name)(id, SEL, NSString *);
static id
hook_c2_session_cfg_name(id self, SEL _cmd, NSString *name)
{
	id (*orig_fn)(id, SEL, NSString *) = __atomic_load_n(&orig_c2_session_cfg_name, __ATOMIC_ACQUIRE);
	id cfg = orig_fn != NULL ? orig_fn(self, _cmd, name) : nil;
	if (g_is_cloudd && cfg != nil && rw_cloudd_c2_opts_should_disable_http3(self, name)) {
		/*
		 * 23G90 CFNetwork -[NSURLSessionConfiguration set_allowsHTTP3:NO] (0x198bed6d8)
		 * stores _allowsHTTP3Internal=2 (explicit disable), which encodeWithCoder:
		 * (0x198a20f7c) serializes across XPC to nsurlsessiond.
		 */
		SEL setAllowsH3 = sel_registerName("set_allowsHTTP3:");
		if ([cfg respondsToSelector:setAllowsH3]) {
			((void (*)(id, SEL, BOOL))objc_msgSend)(cfg, setAllowsH3, NO);
			rw_cloudd_log_http3_optout("C2.sessionConfig");
		}
	}
	return cfg;
}

/* Hook 7: -[C2RequestOptions copyAndDecorateRequest:] (23G90 C2 0x2490d42e8) */
static uint64_t g_ck_out_tok_last = UINT64_MAX;
static id (*orig_c2_copy_decorate_req)(id, SEL, id);
static id
hook_c2_copy_decorate_req(id self, SEL _cmd, id req)
{
	id (*orig_fn)(id, SEL, id) = __atomic_load_n(&orig_c2_copy_decorate_req, __ATOMIC_ACQUIRE);
	id decorated = orig_fn != NULL ? orig_fn(self, _cmd, req) : nil;
	if (g_is_cloudd && decorated != nil) {
		if ([decorated isKindOfClass:[NSURLRequest class]]) {
			NSURLRequest *ureq = (NSURLRequest *)decorated;
			NSString *uStr = ureq.URL.absoluteString;
			int alignedCk = 0;
			int hadCkDid = ([ureq valueForHTTPHeaderField:@"X-CloudKit-DeviceID"] != nil) ? 1 : 0;
			if (uStr != nil && rw_url_is_icloud_host(uStr.UTF8String) &&
			    rw_anisette_configured_url() != nil &&
			    [decorated isKindOfClass:[NSMutableURLRequest class]]) {
				NSString *gsaCi = nil;
				NSString *gsaDevId = nil;
				if (rw_get_cached_gsa_identity(&gsaCi, &gsaDevId, NULL) &&
				    gsaCi.length > 0 && gsaDevId.length > 0) {
					NSMutableURLRequest *mreq = (NSMutableURLRequest *)decorated;
					[mreq setValue:gsaCi forHTTPHeaderField:@"X-MMe-Client-Info"];
					if (hadCkDid) {
						[mreq setValue:gsaDevId forHTTPHeaderField:@"X-CloudKit-DeviceID"];
					}
					if ([mreq valueForHTTPHeaderField:@"X-Mme-Device-Id"] != nil) {
						[mreq setValue:gsaDevId forHTTPHeaderField:@"X-Mme-Device-Id"];
					}
					if ([mreq valueForHTTPHeaderField:@"X-Apple-Device-Id"] != nil) {
						[mreq setValue:gsaDevId forHTTPHeaderField:@"X-Apple-Device-Id"];
					}
					alignedCk = 1;
				}
			}
			NSString *ckTok = [ureq valueForHTTPHeaderField:@"X-CloudKit-AuthToken"];
			if ([ckTok isKindOfClass:[NSString class]] && ckTok.UTF8String != NULL && ckTok.length > 0) {
				const char *ts = ckTok.UTF8String;
				size_t tn = strlen(ts);
				uint32_t th6 = rw_diag_fnv24(ts, tn);
				int hasMd = ([ureq valueForHTTPHeaderField:@"X-Apple-I-MD"] != nil) ? 1 : 0;
				uint64_t sig = (((uint64_t)tn) << 27) | (((uint64_t)alignedCk) << 26) |
				    (((uint64_t)hadCkDid) << 25) | (((uint64_t)hasMd) << 24) | (uint64_t)th6;
				if (__atomic_exchange_n(&g_ck_out_tok_last, sig, __ATOMIC_RELAXED) != sig &&
				    __atomic_fetch_add(&g_gsa_diag_lines, 1, __ATOMIC_RELAXED) < RW_AKD_GSA_DIAG_MAX_LINES) {
					char hbuf[64] = "none";
					NSString *h = ureq.URL.host;
					if ([h isKindOfClass:[NSString class]] && h.UTF8String != NULL) {
						rw_aa_sanitize_diag_text(h.UTF8String, strlen(h.UTF8String), hbuf, sizeof(hbuf));
					}
					char line[256];
					int ln = snprintf(line, sizeof(line),
					    "[cloudd] CKOutToken len=%zu h6=%06x md=%d aligned=%d ckd_did=%d host=%s\n",
					    tn, th6, hasMd, alignedCk, hadCkDid, hbuf);
					if (ln > 0) {
						size_t wlen = (size_t)ln >= sizeof(line) ? (sizeof(line) - 1u) : (size_t)ln;
						rw_gsa_diag_write_line(line, wlen);
					}
				}
			}
		}
		bool match = rw_cloudd_c2_opts_should_disable_http3(self, nil);
		if (!match && [decorated isKindOfClass:[NSURLRequest class]]) {
			match = rw_cloudd_url_should_disable_http3(((NSURLRequest *)decorated).URL);
		}
		if (match) {
			SEL setAssumesH3 = sel_registerName("setAssumesHTTP3Capable:");
			if ([decorated respondsToSelector:setAssumesH3]) {
				((void (*)(id, SEL, BOOL))objc_msgSend)(decorated, setAssumesH3, NO);
				rw_cloudd_log_http3_optout("C2.decorateReq");
			}
		}
	}
	return decorated;
}

/* Hook 8: -[C2RequestOptions decorateTask:] (23G90 C2 0x2490d7454) */
static id (*orig_c2_decorate_task)(id, SEL, id);
static id
hook_c2_decorate_task(id self, SEL _cmd, id task)
{
	id (*orig_fn)(id, SEL, id) = __atomic_load_n(&orig_c2_decorate_task, __ATOMIC_ACQUIRE);
	id ret = orig_fn != NULL ? orig_fn(self, _cmd, task) : nil;
	if (g_is_cloudd && (task != nil || ret != nil)) {
		bool match = rw_cloudd_c2_opts_should_disable_http3(self, nil);
		id probe = task != nil ? task : ret;
		if (!match && probe != nil && [probe isKindOfClass:[NSURLSessionTask class]]) {
			NSURLSessionTask *st = (NSURLSessionTask *)probe;
			match = rw_cloudd_url_should_disable_http3(st.originalRequest.URL) ||
			        rw_cloudd_url_should_disable_http3(st.currentRequest.URL);
		}
		if (match) {
			rw_cloudd_apply_task_http3_optout(task);
			if (ret != nil && ret != task) {
				rw_cloudd_apply_task_http3_optout(ret);
			}
			rw_cloudd_log_http3_optout("C2.decorateTask");
		}
	}
	return ret;
}

static bool
rw_cloudd_hooks_complete(void)
{
	return __atomic_load_n(&orig_ckp_with_id_err, __ATOMIC_ACQUIRE) != NULL &&
	       __atomic_load_n(&orig_ckp_init_id_type, __ATOMIC_ACQUIRE) != NULL &&
	       __atomic_load_n(&orig_um_attr_for_str, __ATOMIC_ACQUIRE) != NULL &&
	       __atomic_load_n(&orig_um_attr_for_str_err, __ATOMIC_ACQUIRE) != NULL &&
	       __atomic_load_n(&orig_ckd_acct_primary_for_persona, __ATOMIC_ACQUIRE) != NULL &&
	       __atomic_load_n(&orig_c2_session_cfg_name, __ATOMIC_ACQUIRE) != NULL &&
	       __atomic_load_n(&orig_c2_copy_decorate_req, __ATOMIC_ACQUIRE) != NULL &&
	       __atomic_load_n(&orig_c2_decorate_task, __ATOMIC_ACQUIRE) != NULL;
}

static void
install_cloudd_compat_hooks(void)
{
	if (!g_is_cloudd) {
		return;
	}
	pthread_mutex_lock(&g_cloudd_compat_mu);
	int cnt = 0;
	if (objc_getClass("CKPersona") != Nil) {
		cnt += rw_hook_method("CKPersona", "personaWithIdentifier:error:", true,
		    (IMP)hook_ckp_with_id_err, (IMP *)&orig_ckp_with_id_err) ? 1 : 0;
		cnt += rw_hook_method("CKPersona", "initWithIdentifier:type:", false,
		    (IMP)hook_ckp_init_id_type, (IMP *)&orig_ckp_init_id_type) ? 1 : 0;
	}
	if (objc_getClass("UMUserPersonaAttributes") != Nil) {
		cnt += rw_hook_method("UMUserPersonaAttributes",
		    "personaAttributesForPersonaUniqueString:", true,
		    (IMP)hook_um_attr_for_str, (IMP *)&orig_um_attr_for_str) ? 1 : 0;
		cnt += rw_hook_method("UMUserPersonaAttributes",
		    "personaAttributesForPersonaUniqueString:withError:", true,
		    (IMP)hook_um_attr_for_str_err, (IMP *)&orig_um_attr_for_str_err) ? 1 : 0;
	}
	if (objc_getClass("CKDAccountStore") != Nil) {
		cnt += rw_hook_method("CKDAccountStore",
		    "primaryAccountWithPersonaIdentifier:", false,
		    (IMP)hook_ckd_acct_primary_for_persona,
		    (IMP *)&orig_ckd_acct_primary_for_persona) ? 1 : 0;
	}
	if (objc_getClass("C2RequestOptions") != Nil) {
		cnt += rw_hook_method("C2RequestOptions",
		    "sessionConfigurationWithName:", false,
		    (IMP)hook_c2_session_cfg_name, (IMP *)&orig_c2_session_cfg_name) ? 1 : 0;
		cnt += rw_hook_method("C2RequestOptions",
		    "copyAndDecorateRequest:", false,
		    (IMP)hook_c2_copy_decorate_req, (IMP *)&orig_c2_copy_decorate_req) ? 1 : 0;
		cnt += rw_hook_method("C2RequestOptions",
		    "decorateTask:", false,
		    (IMP)hook_c2_decorate_task, (IMP *)&orig_c2_decorate_task) ? 1 : 0;
	}
	if (rw_cloudd_hooks_complete()) {
		__atomic_store_n(&g_cloudd_all_hooks_done, 1, __ATOMIC_RELEASE);
	}
	pthread_mutex_unlock(&g_cloudd_compat_mu);
	rw_record_boot_hooks(RW_GRP_AA, cnt);
}

static void
rw_cloudd_image_added(const struct mach_header *hdr, intptr_t slide)
{
	(void)slide;
	if (!g_is_cloudd ||
	    __atomic_load_n(&g_cloudd_in_add_image_reg, __ATOMIC_ACQUIRE) != 0 ||
	    __atomic_load_n(&g_cloudd_all_hooks_done, __ATOMIC_ACQUIRE) != 0) {
		return;
	}
	if (hdr == NULL || hdr->magic != MH_MAGIC_64) {
		return;
	}
	const struct mach_header_64 *hdr64 = (const struct mach_header_64 *)hdr;
	if (!rw_store_macho_header_valid(hdr64->magic, hdr64->ncmds, hdr64->sizeofcmds)) {
		return;
	}
	const uint8_t *cmds_base = (const uint8_t *)(hdr64 + 1);
	uint32_t cmds_size = hdr64->sizeofcmds;
	uint32_t off = 0u;
	const char *name = NULL;
	for (uint32_t i = 0; i < hdr64->ncmds && off <= cmds_size; i++) {
		if (cmds_size - off < sizeof(struct load_command)) {
			break;
		}
		const struct load_command *cmd = (const struct load_command *)(cmds_base + off);
		if (cmd->cmdsize < sizeof(struct load_command) || cmd->cmdsize > cmds_size - off) {
			break;
		}
		if (cmd->cmd == LC_ID_DYLIB && cmd->cmdsize >= sizeof(struct dylib_command)) {
			uint32_t noff = ((const struct dylib_command *)cmd)->dylib.name.offset;
			if (rw_store_dylib_name_offset_valid(noff, cmd->cmdsize)) {
				const char *cand = (const char *)cmd + noff;
				size_t avail = (size_t)(cmd->cmdsize - noff);
				if (memchr(cand, '\0', avail) != NULL) {
					name = cand;
				}
			}
			break;
		}
		off += cmd->cmdsize;
	}
	if (name == NULL) {
		return;
	}
	const char *base = strrchr(name, '/');
	base = base != NULL ? base + 1 : name;
	if (rw_cloudd_image_wants_rehook(base)) {
		/* Defer ObjC swizzling outside dyld4's loader lock. */
		dispatch_async(rw_rehook_queue(), ^{
			if (__atomic_load_n(&g_cloudd_all_hooks_done, __ATOMIC_ACQUIRE) == 0) {
				install_cloudd_compat_hooks();
			}
		});
	}
}

static void
rw_cloudd_register_add_image_if_needed(void)
{
	if (!g_is_cloudd || __atomic_load_n(&g_cloudd_all_hooks_done, __ATOMIC_ACQUIRE) != 0) {
		return;
	}
	(void)rw_rehook_queue();
	__atomic_store_n(&g_cloudd_in_add_image_reg, 1, __ATOMIC_RELEASE);
	_dyld_register_func_for_add_image(rw_cloudd_image_added);
	__atomic_store_n(&g_cloudd_in_add_image_reg, 0, __ATOMIC_RELEASE);
	if (__atomic_load_n(&g_cloudd_all_hooks_done, __ATOMIC_ACQUIRE) == 0) {
		install_cloudd_compat_hooks();
	}
}

/* ============================================================================
 * PART 4F: apsd standalone P12 client identity & BAA opt-out (strictly g_is_apsd)
 *   - Loads /private/var/db/unixnu-auth/apns_identity.p12 (fallback
 *     /private/var/mobile/Library/ApplePushService/apns_identity.p12) in-memory
 *     via SecPKCS12Import and serves it from APSKeychainClientIdentityProvider.
 *   - Disables BAA/MultiIdentityProvider probes in APSIdentityUtilities and
 *     short-circuits hasUnderlyingIdentityChanged when the P12 identity is active.
 *   - Zero impact when P12 file is absent (100% native passthrough).
 * ============================================================================ */

static pthread_mutex_t g_apsd_id_mu = PTHREAD_MUTEX_INITIALIZER;
static SecIdentityRef g_apsd_identity = NULL;
static int64_t g_apsd_last_attempt_ms = 0LL;
static bool g_apsd_logged_miss = false;

static BOOL (*orig_aps_util_baa_enabled)(id, SEL);
static BOOL (*orig_aps_util_use_multi)(id, SEL);
static BOOL (*orig_aps_util_dev_id_supported)(id, SEL);
static BOOL (*orig_aps_util_albert_supported)(id, SEL);
static void (*orig_aps_kc_copy_identity)(id, SEL, SecIdentityRef *);
static BOOL (*orig_aps_kc_has_underlying_changed)(id, SEL);

static void
rw_apsd_secure_zero(void *buf, size_t len)
{
	volatile unsigned char *p = (volatile unsigned char *)buf;
	for (size_t i = 0u; i < len; i++) {
		p[i] = 0u;
	}
}

static bool
rw_apsd_read_file_checked(
    const char *path,
    bool is_p12,
    uint8_t *buf,
    size_t cap,
    size_t *out_len,
    int *out_errno)
{
	if (out_len != NULL) {
		*out_len = 0u;
	}
	if (out_errno != NULL) {
		*out_errno = 0;
	}
	if (path == NULL || buf == NULL || cap == 0u) {
		return false;
	}
	int fd = rw_open_retry(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC, 0);
	if (fd < 0) {
		if (out_errno != NULL) {
			*out_errno = errno;
		}
		return false;
	}
	struct stat st;
	if (fstat(fd, &st) != 0) {
		if (out_errno != NULL) {
			*out_errno = errno;
		}
		close(fd);
		return false;
	}
	bool stat_ok = is_p12
	    ? rw_apsd_p12_validate_stat((uint32_t)st.st_mode, (int64_t)st.st_size)
	    : rw_apsd_pass_validate_stat((uint32_t)st.st_mode, (int64_t)st.st_size);
	if (!stat_ok || (size_t)st.st_size > cap) {
		if (out_errno != NULL) {
			*out_errno = EACCES;
		}
		close(fd);
		return false;
	}
	size_t target = (size_t)st.st_size;
	size_t off = 0u;
	while (off < target) {
		ssize_t r = read(fd, buf + off, target - off);
		if (r < 0 && errno == EINTR) {
			continue;
		}
		if (r <= 0) {
			if (out_errno != NULL) {
				*out_errno = (r < 0) ? errno : EIO;
			}
			close(fd);
			return false;
		}
		off += (size_t)r;
	}
	close(fd);
	if (out_len != NULL) {
		*out_len = off;
	}
	return true;
}

static void
rw_apsd_load_p12_locked(void)
{
	static const char *const k_p12_paths[2] = {
		RW_APSD_IDENTITY_P12_PRIMARY,
		RW_APSD_IDENTITY_P12_FALLBACK,
	};
	static const char *const k_pass_paths[2] = {
		RW_APSD_IDENTITY_PASS_PRIMARY,
		RW_APSD_IDENTITY_PASS_FALLBACK,
	};
	uint8_t *p12_buf = (uint8_t *)malloc((size_t)RW_APSD_P12_MAX_BYTES);
	if (p12_buf == NULL) {
		return;
	}
	size_t p12_len = 0u;
	int chosen_idx = -1;
	int last_err = ENOENT;
	for (int i = 0; i < 2; i++) {
		int err = 0;
		if (rw_apsd_read_file_checked(k_p12_paths[i], true, p12_buf,
		    (size_t)RW_APSD_P12_MAX_BYTES, &p12_len, &err)) {
			chosen_idx = i;
			break;
		}
		if (err != 0) {
			last_err = err;
		}
	}
	if (chosen_idx < 0) {
		rw_apsd_secure_zero(p12_buf, (size_t)RW_APSD_P12_MAX_BYTES);
		free(p12_buf);
		if (!g_apsd_logged_miss && last_err != ENOENT) {
			g_apsd_logged_miss = true;
			rw_log("unixnu_auth[apsd]: standalone P12 unreadable (errno=%d)\n", last_err);
		}
		return;
	}

	char pass_raw[(size_t)RW_APSD_PASS_MAX_BYTES];
	char pass_clean[(size_t)RW_APSD_PASS_MAX_BYTES + 1u];
	pass_clean[0] = '\0';
	size_t pass_raw_len = 0u;
	int pass_err = 0;
	if (rw_apsd_read_file_checked(k_pass_paths[chosen_idx], false,
	    (uint8_t *)pass_raw, sizeof(pass_raw), &pass_raw_len, &pass_err)) {
		if (!rw_apsd_parse_passphrase(pass_raw, pass_raw_len, pass_clean, sizeof(pass_clean))) {
			pass_clean[0] = '\0';
		}
	}

	@autoreleasepool {
		NSData *p12Data = [NSData dataWithBytes:p12_buf length:p12_len];
		NSString *p12Pass = [NSString stringWithUTF8String:pass_clean];
		NSDictionary *opts = @{
			(__bridge id)kSecImportExportPassphrase : (p12Pass != nil ? p12Pass : @""),
		};
		CFArrayRef items = NULL;
		OSStatus st = SecPKCS12Import((__bridge CFDataRef)p12Data,
		    (__bridge CFDictionaryRef)opts, &items);
		if (st == errSecSuccess && items != NULL) {
			CFIndex cnt = CFArrayGetCount(items);
			for (CFIndex idx = 0; idx < cnt; idx++) {
				CFTypeRef elem = CFArrayGetValueAtIndex(items, idx);
				if (elem == NULL || CFGetTypeID(elem) != CFDictionaryGetTypeID()) {
					continue;
				}
				CFTypeRef val = CFDictionaryGetValue((CFDictionaryRef)elem, kSecImportItemIdentity);
				if (val == NULL || CFGetTypeID(val) != SecIdentityGetTypeID()) {
					continue;
				}
				SecIdentityRef ident = (SecIdentityRef)val;
				SecCertificateRef cert = NULL;
				SecKeyRef pkey = NULL;
				OSStatus c_st = SecIdentityCopyCertificate(ident, &cert);
				OSStatus k_st = SecIdentityCopyPrivateKey(ident, &pkey);
				size_t cert_len = 0u;
				if (c_st == errSecSuccess && cert != NULL) {
					CFDataRef cdata = SecCertificateCopyData(cert);
					if (cdata != NULL) {
						cert_len = (size_t)CFDataGetLength(cdata);
						CFRelease(cdata);
					}
				}
				if (c_st == errSecSuccess && cert != NULL && k_st == errSecSuccess && pkey != NULL) {
					g_apsd_identity = (SecIdentityRef)CFRetain(ident);
					rw_log("unixnu_auth[apsd]: loaded standalone P12 identity (path=%s p12_bytes=%zu cert_bytes=%zu)\n",
					    k_p12_paths[chosen_idx], p12_len, cert_len);
				} else {
					rw_log("unixnu_auth[apsd]: P12 identity validation failed (cert_st=%d key_st=%d)\n",
					    (int)c_st, (int)k_st);
				}
				if (cert != NULL) {
					CFRelease(cert);
				}
				if (pkey != NULL) {
					CFRelease(pkey);
				}
				if (g_apsd_identity != NULL) {
					break;
				}
			}
			CFRelease(items);
		} else {
			rw_log("unixnu_auth[apsd]: SecPKCS12Import failed (path=%s status=%d p12_bytes=%zu)\n",
			    k_p12_paths[chosen_idx], (int)st, p12_len);
		}
	}

	rw_apsd_secure_zero(pass_raw, sizeof(pass_raw));
	rw_apsd_secure_zero(pass_clean, sizeof(pass_clean));
	rw_apsd_secure_zero(p12_buf, (size_t)RW_APSD_P12_MAX_BYTES);
	free(p12_buf);
}

static SecIdentityRef
rw_apsd_copy_cached_identity(void)
{
	if (!g_is_apsd) {
		return NULL;
	}
	pthread_mutex_lock(&g_apsd_id_mu);
	if (g_apsd_identity != NULL) {
		SecIdentityRef out = (SecIdentityRef)CFRetain(g_apsd_identity);
		pthread_mutex_unlock(&g_apsd_id_mu);
		return out;
	}
	int64_t now_ms = rw_monotonic_ms();
	if (g_apsd_last_attempt_ms == 0LL ||
	    !rw_cache_is_fresh(g_apsd_last_attempt_ms, now_ms, RW_APSD_RETRY_TTL_MS)) {
		g_apsd_last_attempt_ms = now_ms;
		rw_apsd_load_p12_locked();
	}
	SecIdentityRef out = (g_apsd_identity != NULL) ? (SecIdentityRef)CFRetain(g_apsd_identity) : NULL;
	pthread_mutex_unlock(&g_apsd_id_mu);
	return out;
}

static bool
rw_apsd_has_identity(void)
{
	SecIdentityRef ident = rw_apsd_copy_cached_identity();
	if (ident != NULL) {
		CFRelease(ident);
		return true;
	}
	return false;
}

static BOOL
hook_aps_util_baa_enabled(id self, SEL _cmd)
{
	if (rw_apsd_should_override_identity(g_is_apsd, rw_apsd_has_identity())) {
		return NO;
	}
	BOOL (*fn)(id, SEL) = __atomic_load_n(&orig_aps_util_baa_enabled, __ATOMIC_ACQUIRE);
	return fn != NULL ? fn(self, _cmd) : NO;
}

static BOOL
hook_aps_util_use_multi(id self, SEL _cmd)
{
	if (rw_apsd_should_override_identity(g_is_apsd, rw_apsd_has_identity())) {
		return NO;
	}
	BOOL (*fn)(id, SEL) = __atomic_load_n(&orig_aps_util_use_multi, __ATOMIC_ACQUIRE);
	return fn != NULL ? fn(self, _cmd) : NO;
}

static BOOL
hook_aps_util_dev_id_supported(id self, SEL _cmd)
{
	if (rw_apsd_should_override_identity(g_is_apsd, rw_apsd_has_identity())) {
		return NO;
	}
	BOOL (*fn)(id, SEL) = __atomic_load_n(&orig_aps_util_dev_id_supported, __ATOMIC_ACQUIRE);
	return fn != NULL ? fn(self, _cmd) : NO;
}

static BOOL
hook_aps_util_albert_supported(id self, SEL _cmd)
{
	if (rw_apsd_should_override_identity(g_is_apsd, rw_apsd_has_identity())) {
		return YES;
	}
	BOOL (*fn)(id, SEL) = __atomic_load_n(&orig_aps_util_albert_supported, __ATOMIC_ACQUIRE);
	return fn != NULL ? fn(self, _cmd) : NO;
}

static void
hook_aps_kc_copy_identity(id self, SEL _cmd, SecIdentityRef *outIdentity)
{
	if (g_is_apsd) {
		SecIdentityRef ident = rw_apsd_copy_cached_identity();
		if (ident != NULL) {
			if (outIdentity != NULL) {
				*outIdentity = ident;
			} else {
				CFRelease(ident);
			}
			return;
		}
	}
	void (*fn)(id, SEL, SecIdentityRef *) =
	    __atomic_load_n(&orig_aps_kc_copy_identity, __ATOMIC_ACQUIRE);
	if (fn != NULL) {
		fn(self, _cmd, outIdentity);
	}
}

static BOOL
hook_aps_kc_has_underlying_changed(id self, SEL _cmd)
{
	if (rw_apsd_should_override_identity(g_is_apsd, rw_apsd_has_identity())) {
		return NO;
	}
	BOOL (*fn)(id, SEL) =
	    __atomic_load_n(&orig_aps_kc_has_underlying_changed, __ATOMIC_ACQUIRE);
	return fn != NULL ? fn(self, _cmd) : NO;
}

static void
install_apsd_hooks(void)
{
	if (!g_is_apsd) {
		return;
	}
	int cnt = 0;
	if (objc_getClass("APSIdentityUtilities") != Nil) {
		cnt += rw_hook_method("APSIdentityUtilities", "baaPushIdentityEnabled", false,
		    (IMP)hook_aps_util_baa_enabled, (IMP *)&orig_aps_util_baa_enabled) ? 1 : 0;
		cnt += rw_hook_method("APSIdentityUtilities", "useMultiIdentityProvider", false,
		    (IMP)hook_aps_util_use_multi, (IMP *)&orig_aps_util_use_multi) ? 1 : 0;
		cnt += rw_hook_method("APSIdentityUtilities", "deviceIdentitySupported", false,
		    (IMP)hook_aps_util_dev_id_supported, (IMP *)&orig_aps_util_dev_id_supported) ? 1 : 0;
		cnt += rw_hook_method("APSIdentityUtilities", "albertIdentitySupported", false,
		    (IMP)hook_aps_util_albert_supported, (IMP *)&orig_aps_util_albert_supported) ? 1 : 0;
	}
	if (objc_getClass("APSKeychainClientIdentityProvider") != Nil) {
		cnt += rw_hook_method("APSKeychainClientIdentityProvider", "_copyClientIdentityFromKeychain:", false,
		    (IMP)hook_aps_kc_copy_identity, (IMP *)&orig_aps_kc_copy_identity) ? 1 : 0;
		cnt += rw_hook_method("APSKeychainClientIdentityProvider", "hasUnderlyingIdentityChanged", false,
		    (IMP)hook_aps_kc_has_underlying_changed, (IMP *)&orig_aps_kc_has_underlying_changed) ? 1 : 0;
	}
	rw_record_boot_hooks(RW_GRP_AA, cnt);
}


/* ============================================================================
 * PART 6: installd Synchronous FairPlay Decryption (strictly installd only,
 *         non-HFSX: MIExecutableBundle + MIInstallableBundle, HTTP :6969 +
 *         Seatbelt-proof /private/var/containers/Bundle/Application/.fpdec_req_*)
 * ============================================================================ */

static BOOL (*orig_mi_validate_sinf)(id, SEL, id *);
static BOOL (*orig_mi_finalize_install)(id, SEL, id *);
static int g_mi_validate_sinf_hooked = 0;
static int g_mi_finalize_hooked = 0;
static uint32_t g_mi_fpdec_req_seq = 0u;

static bool
unixnu_mi_responds(id obj, SEL sel)
{
	return obj != nil && [obj respondsToSelector:sel];
}

static bool
unixnu_mi_has_app_suffix(const char *s, size_t len)
{
	if (s == NULL || len < 5u) return false;
	const char *suf = s + len - 4u;
	return suf[0] == '.' &&
	       (suf[1] == 'a' || suf[1] == 'A') &&
	       (suf[2] == 'p' || suf[2] == 'P') &&
	       (suf[3] == 'p' || suf[3] == 'P');
}

static const char *
unixnu_mi_url_fsrep(id url)
{
	if (url == nil) return NULL;
	SEL sel_fs = sel_registerName("fileSystemRepresentation");
	if (unixnu_mi_responds(url, sel_fs)) {
		return ((const char *(*)(id, SEL))objc_msgSend)(url, sel_fs);
	}
	SEL sel_path = sel_registerName("path");
	SEL sel_utf8 = sel_registerName("UTF8String");
	if (unixnu_mi_responds(url, sel_path)) {
		id p = ((id (*)(id, SEL))objc_msgSend)(url, sel_path);
		if (p != nil && unixnu_mi_responds(p, sel_utf8)) {
			return ((const char *(*)(id, SEL))objc_msgSend)(p, sel_utf8);
		}
	}
	return NULL;
}

static bool
unixnu_mi_find_app_in_container_dir(const char *container_path, char *out, size_t cap)
{
	if (container_path == NULL || container_path[0] != '/') return false;
	int dfd = open(container_path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
	if (dfd < 0) return false;
	DIR *d = fdopendir(dfd);
	if (d == NULL) {
		close(dfd);
		return false;
	}
	struct dirent *de;
	bool found = false;
	while ((de = readdir(d)) != NULL) {
		size_t nl = strlen(de->d_name);
		if (de->d_name[0] == '.' || !unixnu_mi_has_app_suffix(de->d_name, nl)) continue;
		char cand[1024];
		int n = snprintf(cand, sizeof(cand), "%s/%s", container_path, de->d_name);
		if (n > 0 && (size_t)n < sizeof(cand) &&
		    rw_fpdec_normalize_bundle_path(UNIXNU_FP_APPS_ROOT_PRIV, cand, out, cap)) {
			found = true;
			break;
		}
	}
	closedir(d);
	return found;
}

static bool
unixnu_mi_resolve_live_bundle_path(id installable, char *out, size_t cap)
{
	SEL sel_bc = sel_registerName("bundleContainer");
	SEL sel_bun = sel_registerName("bundle");
	SEL sel_burl = sel_registerName("bundleURL");
	SEL sel_curl = sel_registerName("containerURL");
	SEL sel_je = sel_registerName("journalEntry");

	id bc = unixnu_mi_responds(installable, sel_bc)
	    ? ((id (*)(id, SEL))objc_msgSend)(installable, sel_bc) : nil;
	if (bc != nil && unixnu_mi_responds(bc, sel_bun)) {
		id b = ((id (*)(id, SEL))objc_msgSend)(bc, sel_bun);
		if (b != nil && unixnu_mi_responds(b, sel_burl)) {
			const char *p = unixnu_mi_url_fsrep(((id (*)(id, SEL))objc_msgSend)(b, sel_burl));
			if (p != NULL && rw_fpdec_normalize_bundle_path(UNIXNU_FP_APPS_ROOT_PRIV, p, out, cap)) {
				return true;
			}
		}
	}
	if (unixnu_mi_responds(installable, sel_bun)) {
		id b = ((id (*)(id, SEL))objc_msgSend)(installable, sel_bun);
		if (b != nil && unixnu_mi_responds(b, sel_burl)) {
			const char *p = unixnu_mi_url_fsrep(((id (*)(id, SEL))objc_msgSend)(b, sel_burl));
			if (p != NULL && rw_fpdec_normalize_bundle_path(UNIXNU_FP_APPS_ROOT_PRIV, p, out, cap)) {
				return true;
			}
		}
	}
	if (bc != nil && unixnu_mi_responds(bc, sel_curl)) {
		const char *cp = unixnu_mi_url_fsrep(((id (*)(id, SEL))objc_msgSend)(bc, sel_curl));
		if (unixnu_mi_find_app_in_container_dir(cp, out, cap)) {
			return true;
		}
	}
	if (unixnu_mi_responds(installable, sel_je)) {
		id je = ((id (*)(id, SEL))objc_msgSend)(installable, sel_je);
		if (je != nil && unixnu_mi_responds(je, sel_bc)) {
			id jbc = ((id (*)(id, SEL))objc_msgSend)(je, sel_bc);
			if (jbc != nil && unixnu_mi_responds(jbc, sel_curl)) {
				const char *cp = unixnu_mi_url_fsrep(((id (*)(id, SEL))objc_msgSend)(jbc, sel_curl));
				if (unixnu_mi_find_app_in_container_dir(cp, out, cap)) {
					return true;
				}
			}
		}
	}
	return false;
}

static bool
unixnu_mi_try_http_decrypt(const char *bundle_path)
{
	int fd = socket(AF_INET, SOCK_STREAM, 0);
	if (fd < 0) return false;
	rw_configure_loopback_socket(fd, 1500, 45000);

	struct sockaddr_in sa;
	memset(&sa, 0, sizeof(sa));
	sa.sin_len = sizeof(sa);
	sa.sin_family = AF_INET;
	sa.sin_port = htons(6969);
	sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

	int rc;
	do {
		rc = connect(fd, (struct sockaddr *)&sa, sizeof(sa));
	} while (rc < 0 && errno == EINTR);
	if (rc != 0) {
		close(fd);
		return false;
	}
	rw_set_sock_timeout_ms(fd, SO_SNDTIMEO, 5000);
	rw_set_sock_timeout_ms(fd, SO_RCVTIMEO, 45000);

	size_t blen = strlen(bundle_path);
	char req[1408];
	int rlen = snprintf(req, sizeof(req),
	    "POST /v1/fairplay/decrypt HTTP/1.1\r\n"
	    "Host: 127.0.0.1:6969\r\n"
	    "Content-Type: text/plain\r\n"
	    "Content-Length: %zu\r\n"
	    "Connection: close\r\n\r\n%s",
	    blen, bundle_path);
	if (rlen <= 0 || (size_t)rlen >= sizeof(req)) {
		close(fd);
		return false;
	}
	size_t off = 0u;
	while (off < (size_t)rlen) {
		ssize_t nw = send(fd, req + off, (size_t)rlen - off, 0);
		if (nw < 0 && errno == EINTR) continue;
		if (nw <= 0) {
			close(fd);
			return false;
		}
		off += (size_t)nw;
	}
	char resp[512];
	size_t got = 0u;
	for (;;) {
		ssize_t nr = recv(fd, resp + got, sizeof(resp) - 1u - got, 0);
		if (nr < 0 && errno == EINTR) continue;
		if (nr <= 0) break;
		got += (size_t)nr;
		if (got >= sizeof(resp) - 1u) {
			char drain[256];
			while (recv(fd, drain, sizeof(drain), 0) > 0) {}
			break;
		}
	}
	close(fd);
	resp[got] = '\0';
	return got >= 12u && strncmp(resp, "HTTP/1.", 7u) == 0 && strstr(resp, " 200 ") != NULL;
}

static void
unixnu_mi_sync_decrypt_bundle(const char *bundle_path)
{
	if (bundle_path == NULL || bundle_path[0] == '\0') return;
	if (unixnu_mi_try_http_decrypt(bundle_path)) {
		return;
	}
	/* Seatbelt-proof fallback: atomic .fpdec_req_* file wakes unixnu-anisetted kqueue (0 ms debounce). */
	uint32_t seq = __atomic_fetch_add(&g_mi_fpdec_req_seq, 1u, __ATOMIC_RELAXED) + 1u;
	char tmp_path[192], req_path[192];
	int tn = snprintf(tmp_path, sizeof(tmp_path), "%s/.fpdec_tmp_%d_%u",
	    UNIXNU_FP_APPS_ROOT_PRIV, (int)getpid(), (unsigned)(seq & 0x7fffffffu));
	int rn = snprintf(req_path, sizeof(req_path), "%s/.fpdec_req_%d_%u",
	    UNIXNU_FP_APPS_ROOT_PRIV, (int)getpid(), (unsigned)(seq & 0x7fffffffu));
	if (tn <= 0 || (size_t)tn >= sizeof(tmp_path) || rn <= 0 || (size_t)rn >= sizeof(req_path)) {
		return;
	}
	int fd = open(tmp_path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
	if (fd < 0) return;
	size_t blen = strlen(bundle_path);
	bool wr_ok = true;
	size_t off = 0u;
	while (off < blen) {
		ssize_t nw = write(fd, bundle_path + off, blen - off);
		if (nw < 0 && errno == EINTR) continue;
		if (nw <= 0) { wr_ok = false; break; }
		off += (size_t)nw;
	}
	if (wr_ok) {
		const char nl = '\n';
		if (write(fd, &nl, 1u) != 1) wr_ok = false;
	}
	(void)fchmod(fd, 0644);
	if (close(fd) != 0) wr_ok = false;
	if (!wr_ok || rename(tmp_path, req_path) != 0) {
		(void)unlink(tmp_path);
		return;
	}
	for (unsigned step = 0u; step < 900u; step++) {
		if (access(req_path, F_OK) != 0) {
			return;
		}
		(void)usleep(50000u);
	}
	(void)unlink(req_path);
}

static BOOL
hook_mi_validate_sinf(id self, SEL _cmd, id *err)
{
	BOOL (*orig)(id, SEL, id *) = __atomic_load_n(&orig_mi_validate_sinf, __ATOMIC_ACQUIRE);
	if (orig == NULL) return YES;
	id local_err = nil;
	BOOL ok = orig(self, _cmd, &local_err);
	if (ok != NO) {
		if (err != NULL) *err = local_err;
		return ok;
	}
	if ([local_err isKindOfClass:[NSError class]]) {
		NSError *e = (NSError *)local_err;
		if ([e.domain isEqualToString:@"MIInstallerErrorDomain"] && (e.code == 120 || e.code == 174)) {
			if (err != NULL) *err = nil;
			return YES;
		}
	}
	if (err != NULL) *err = local_err;
	return NO;
}

static BOOL
hook_mi_finalize_install(id self, SEL _cmd, id *err)
{
	BOOL (*orig)(id, SEL, id *) = __atomic_load_n(&orig_mi_finalize_install, __ATOMIC_ACQUIRE);
	if (orig == NULL) return NO;
	BOOL ok = orig(self, _cmd, err);
	if (ok == NO || self == nil) return ok;

	SEL sel_ph = sel_registerName("isPlaceholderInstall");
	if (unixnu_mi_responds(self, sel_ph) && ((BOOL (*)(id, SEL))objc_msgSend)(self, sel_ph) != NO) {
		return YES;
	}
	if (access(UNIXNU_FP_ARMED_MARKER_PATH, F_OK) != 0) {
		return YES;
	}
	char bundle_path[1024];
	if (!unixnu_mi_resolve_live_bundle_path(self, bundle_path, sizeof(bundle_path))) {
		return YES;
	}
	char sc_dir[1056];
	int sn = snprintf(sc_dir, sizeof(sc_dir), "%s/SC_Info", bundle_path);
	struct stat scst;
	if (sn <= 0 || (size_t)sn >= sizeof(sc_dir) || stat(sc_dir, &scst) != 0 || !S_ISDIR(scst.st_mode)) {
		return YES;
	}
	unixnu_mi_sync_decrypt_bundle(bundle_path);
	return YES;
}

static void
install_installd_fp_hooks(void)
{
	if (!g_is_installd) return;
	if (__atomic_load_n(&g_mi_validate_sinf_hooked, __ATOMIC_ACQUIRE) == 0 &&
	    objc_getClass("MIExecutableBundle") != Nil) {
		if (rw_hook_method("MIExecutableBundle", "validateSinfWithError:", false,
		    (IMP)hook_mi_validate_sinf, (IMP *)&orig_mi_validate_sinf)) {
			__atomic_store_n(&g_mi_validate_sinf_hooked, 1, __ATOMIC_RELEASE);
		}
	}
	if (__atomic_load_n(&g_mi_finalize_hooked, __ATOMIC_ACQUIRE) == 0 &&
	    objc_getClass("MIInstallableBundle") != Nil) {
		if (rw_hook_method("MIInstallableBundle", "finalizeInstallationWithError:", false,
		    (IMP)hook_mi_finalize_install, (IMP *)&orig_mi_finalize_install)) {
			__atomic_store_n(&g_mi_finalize_hooked, 1, __ATOMIC_RELEASE);
		}
	}
}

/* ============================================================================
 * PART 7: nehelper Opt-In VPN No-Passcode LocalAuthentication Guard
 * ============================================================================ */

static BOOL (*orig_ne_should_prompt)(id, SEL);
static int g_ne_hook_installed = 0;
static pthread_mutex_t g_ne_hook_lock = PTHREAD_MUTEX_INITIALIZER;
static __thread int t_in_ne_hook = 0;

static int
unixnu_ne_parse_flag_state(const char *buf, size_t len)
{
	if (buf == NULL || len == 0u) return 0;
	size_t i = 0u, n = 0u;
	char tok[16];
	while (i < len && (buf[i] == ' ' || buf[i] == '\t' || buf[i] == '\r' || buf[i] == '\n')) i++;
	while (i < len && buf[i] != ' ' && buf[i] != '\t' && buf[i] != '\r' && buf[i] != '\n' && buf[i] != '\0') {
		if (n + 1u >= sizeof(tok)) return 0;
		tok[n++] = buf[i++];
	}
	tok[n] = '\0';
	while (i < len && (buf[i] == ' ' || buf[i] == '\t' || buf[i] == '\r' || buf[i] == '\n')) i++;
	if (i != len) return 0;
	if (strcmp(tok, "1") == 0 || strcmp(tok, "on") == 0 || strcmp(tok, "ON") == 0 ||
	    strcmp(tok, "true") == 0 || strcmp(tok, "TRUE") == 0 ||
	    strcmp(tok, "yes") == 0 || strcmp(tok, "YES") == 0) {
		return 1;
	}
	if (strcmp(tok, "0") == 0 || strcmp(tok, "off") == 0 || strcmp(tok, "OFF") == 0 ||
	    strcmp(tok, "false") == 0 || strcmp(tok, "FALSE") == 0 ||
	    strcmp(tok, "no") == 0 || strcmp(tok, "NO") == 0) {
		return -1;
	}
	return 0;
}

static int
unixnu_ne_read_flag_file(const char *path)
{
	int fd = rw_open_retry(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0);
	if (fd < 0) return 0;
	struct stat st;
	if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_uid != 0 ||
	    (st.st_mode & 0022) != 0 || st.st_size <= 0 || st.st_size > 256) {
		close(fd);
		return 0;
	}
	char buf[258];
	ssize_t n;
	do {
		n = read(fd, buf, 256);
	} while (n < 0 && errno == EINTR);
	close(fd);
	if (n <= 0) return 0;
	buf[n] = '\0';
	return unixnu_ne_parse_flag_state(buf, (size_t)n);
}

static BOOL
hook_ne_should_prompt_local_auth(id self, SEL _cmd)
{
	BOOL (*orig)(id, SEL) = __atomic_load_n(&orig_ne_should_prompt, __ATOMIC_ACQUIRE);
	if (t_in_ne_hook > 0) {
		return orig != NULL ? orig(self, _cmd) : YES;
	}
	t_in_ne_hook++;
	BOOL base = orig != NULL ? orig(self, _cmd) : YES;
	if (!base) {
		t_in_ne_hook--;
		return NO;
	}
	int f_pri = unixnu_ne_read_flag_file(UNIXNU_NE_FLAG_PRIMARY);
	int f_fb  = unixnu_ne_read_flag_file(UNIXNU_NE_FLAG_FALLBACK);
	if (f_pri < 0 || (f_pri == 0 && f_fb < 0)) {
		t_in_ne_hook--;
		return YES;
	}
	typedef int (*mkb_fn_t)(CFDictionaryRef);
	static mkb_fn_t s_mkb = NULL;
	static dispatch_once_t s_mkb_once;
	dispatch_once(&s_mkb_once, ^{
		void *h = dlopen("/System/Library/PrivateFrameworks/MobileKeyBag.framework/MobileKeyBag",
		    RTLD_LAZY | RTLD_LOCAL);
		if (h != NULL) s_mkb = (mkb_fn_t)dlsym(h, "MKBGetDeviceLockState");
	});
	int lock_state = s_mkb != NULL ? s_mkb(NULL) : -1;
	if (lock_state != 3) {
		t_in_ne_hook--;
		return YES;
	}
	BOOL skip = NO;
	long la_err_code = 0;
	@autoreleasepool {
		Class la_cls = objc_getClass("LAContext");
		if (la_cls == Nil) {
			(void)dlopen("/System/Library/Frameworks/LocalAuthentication.framework/LocalAuthentication",
			    RTLD_LAZY | RTLD_GLOBAL);
			la_cls = objc_getClass("LAContext");
		}
		if (la_cls != Nil) {
			id ctx = [[la_cls alloc] init];
			if (ctx != nil) {
				NSError *laErr = nil;
				BOOL can = ((BOOL (*)(id, SEL, long, NSError *__autoreleasing *))objc_msgSend)(
				    ctx, sel_registerName("canEvaluatePolicy:error:"), 2L, &laErr);
				if (!can && [laErr isKindOfClass:[NSError class]] &&
				    [laErr.domain isEqualToString:@"com.apple.LocalAuthentication"] &&
				    (laErr.code == -10 || laErr.code == -1000 || laErr.code == -5)) {
					skip = YES;
					la_err_code = (long)laErr.code;
				}
				if ([ctx respondsToSelector:sel_registerName("invalidate")]) {
					((void (*)(id, SEL))objc_msgSend)(ctx, sel_registerName("invalidate"));
				}
			}
		}
	}
	if (skip) {
		rw_log("unixnu_auth[nehelper]: skipping no-passcode VPN LocalAuth prompt (lock=%d laErr=%ld)\n",
		    lock_state, la_err_code);
	}
	t_in_ne_hook--;
	return skip ? NO : YES;
}

static void
install_nehelper_hooks(void)
{
	if (!g_is_nehelper) return;
	pthread_mutex_lock(&g_ne_hook_lock);
	if (__atomic_load_n(&g_ne_hook_installed, __ATOMIC_RELAXED) == 0 &&
	    objc_getClass("NEUserNotification") != Nil) {
		if (rw_hook_method("NEUserNotification", "shouldPromptForLocalAuthentication", true,
		    (IMP)hook_ne_should_prompt_local_auth, (IMP *)&orig_ne_should_prompt)) {
			__atomic_store_n(&g_ne_hook_installed, 1, __ATOMIC_RELEASE);
		}
	}
	pthread_mutex_unlock(&g_ne_hook_lock);
}

static volatile int g_ne_in_add_image_reg = 0;
static volatile int g_ne_rehook_armed = 0;

static void
unixnu_ne_image_added(const struct mach_header *mh, intptr_t slide)
{
	(void)mh;
	(void)slide;
	if (__atomic_load_n(&g_ne_in_add_image_reg, __ATOMIC_ACQUIRE) != 0 ||
	    __atomic_load_n(&g_ne_hook_installed, __ATOMIC_ACQUIRE) != 0) {
		return;
	}
	if (__atomic_exchange_n(&g_ne_rehook_armed, 1, __ATOMIC_ACQ_REL) == 0) {
		dispatch_async(rw_rehook_queue(), ^{
			__atomic_store_n(&g_ne_rehook_armed, 0, __ATOMIC_RELEASE);
			if (__atomic_load_n(&g_ne_hook_installed, __ATOMIC_ACQUIRE) == 0) {
				install_nehelper_hooks();
			}
		});
	}
}

/* ============================================================================
 * dyld image callback & constructor
 * ============================================================================ */

static pthread_mutex_t g_store_hook_lock = PTHREAD_MUTEX_INITIALIZER;
static volatile uint32_t g_late_image_epoch = 0;
static volatile int g_late_retry_armed = 0;
static __thread int t_in_bundle_rehook = 0;

/*
 * Non-SEP LocalAuthentication & AMSBiometrics fallback for App Store purchase
 * confirmation sheets (ServicesPaymentAngel / appstored / AppStore / storekitd).
 *
 * On boards without Apple SEP hardware, LAContext ACMCreate fails with
 * com.apple.LocalAuthentication Code=-10 ("ACMCreate failed: -5"), causing
 * ServicesPaymentAngel's confirmation sheet to stall indefinitely on the blue
 * checkmark state. We NEVER forge biometric success; instead we report
 * biometry unavailable (LABiometryTypeNone / LAErrorBiometryNotAvailable = -6 /
 * AMSBiometricsTypeNone) so Apple's built-in password / non-biometric purchase
 * confirmation flow runs cleanly and completes back to appstored.
 */
static const NSInteger kRwLAPolicyBiometrics = 1;
static const NSInteger kRwLAPolicyBiometricsOrWatch = 4;
static const NSInteger kRwLAPolicyCompanion = 5;
static const NSInteger kRwLAPolicyBiometricsOrCompanion = 6;
static const NSInteger kRwLAErrorBiometryNotAvailable = -6;
static const NSInteger kRwLAErrorAcmFailure = -10;

static inline bool
rw_la_policy_is_biometric_only(NSInteger policy)
{
	return policy == kRwLAPolicyBiometrics ||
	       policy == kRwLAPolicyBiometricsOrWatch ||
	       policy == kRwLAPolicyCompanion ||
	       policy == kRwLAPolicyBiometricsOrCompanion;
}

static NSError *
rw_la_biometry_unavailable_error(void)
{
	return [NSError errorWithDomain:@"com.apple.LocalAuthentication"
	                           code:kRwLAErrorBiometryNotAvailable
	                       userInfo:@{
		NSLocalizedDescriptionKey: @"Biometry is not available on this device."
	}];
}

static bool
rw_la_error_is_acm_failure(NSError *err)
{
	if (err == nil) {
		return false;
	}
	return [err.domain isEqualToString:@"com.apple.LocalAuthentication"] &&
	       err.code == kRwLAErrorAcmFailure;
}

static NSInteger (*orig_la_biometry_type)(id, SEL);
static NSInteger
hook_la_biometry_type(id self, SEL _cmd)
{
	(void)self;
	(void)_cmd;
	return 0; /* LABiometryTypeNone */
}

static BOOL (*orig_la_can_eval)(id, SEL, NSInteger, NSError *__autoreleasing *);
static uint32_t g_la_fallback_log_cnt = 0;
static BOOL
hook_la_can_eval(id self, SEL _cmd, NSInteger policy, NSError *__autoreleasing *error)
{
	if (rw_la_policy_is_biometric_only(policy)) {
		if (error != NULL) {
			*error = rw_la_biometry_unavailable_error();
		}
		if (__atomic_fetch_add(&g_la_fallback_log_cnt, 1, __ATOMIC_RELAXED) < 12) {
			rw_log("unixnu_auth[%s]: LAContext canEvaluatePolicy(%ld) -> NO (biometry unavailable on non-SEP)\n",
			    g_proc, (long)policy);
		}
		return NO;
	}
	BOOL (*orig_fn)(id, SEL, NSInteger, NSError *__autoreleasing *) =
	    __atomic_load_n(&orig_la_can_eval, __ATOMIC_ACQUIRE);
	if (orig_fn == NULL) {
		if (error != NULL) {
			*error = rw_la_biometry_unavailable_error();
		}
		return NO;
	}
	NSError *__autoreleasing localErr = nil;
	BOOL ok = orig_fn(self, _cmd, policy, &localErr);
	if (!ok && rw_la_error_is_acm_failure(localErr)) {
		if (__atomic_fetch_add(&g_la_fallback_log_cnt, 1, __ATOMIC_RELAXED) < 12) {
			rw_log("unixnu_auth[%s]: LAContext canEvaluatePolicy(%ld) ACM -10 -> LAErrorBiometryNotAvailable (-6)\n",
			    g_proc, (long)policy);
		}
		localErr = rw_la_biometry_unavailable_error();
	}
	if (error != NULL) {
		*error = localErr;
	}
	return ok;
}

static void (*orig_la_eval_reason)(id, SEL, NSInteger, id, void (^)(BOOL, NSError *));
static void
hook_la_eval_reason(id self, SEL _cmd, NSInteger policy, id localizedReason, void (^reply)(BOOL, NSError *))
{
	if (rw_la_policy_is_biometric_only(policy)) {
		if (__atomic_fetch_add(&g_la_fallback_log_cnt, 1, __ATOMIC_RELAXED) < 12) {
			rw_log("unixnu_auth[%s]: LAContext evaluatePolicy(%ld, reason) -> biometry unavailable (-6)\n",
			    g_proc, (long)policy);
		}
		if (reply != nil) {
			void (^cb)(BOOL, NSError *) = [reply copy];
			dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
				cb(NO, rw_la_biometry_unavailable_error());
			});
		}
		return;
	}
	void (*orig_fn)(id, SEL, NSInteger, id, void (^)(BOOL, NSError *)) =
	    __atomic_load_n(&orig_la_eval_reason, __ATOMIC_ACQUIRE);
	if (orig_fn == NULL) {
		if (reply != nil) {
			void (^cb)(BOOL, NSError *) = [reply copy];
			dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
				cb(NO, rw_la_biometry_unavailable_error());
			});
		}
		return;
	}
	void (^cb)(BOOL, NSError *) = reply != nil ? [reply copy] : nil;
	orig_fn(self, _cmd, policy, localizedReason, ^(BOOL success, NSError *err) {
		if (!success && rw_la_error_is_acm_failure(err)) {
			err = rw_la_biometry_unavailable_error();
		}
		if (cb != nil) {
			cb(success, err);
		}
	});
}

static void (*orig_la_eval_options)(id, SEL, NSInteger, id, void (^)(NSDictionary *, NSError *));
static void
hook_la_eval_options(id self, SEL _cmd, NSInteger policy, id options, void (^reply)(NSDictionary *, NSError *))
{
	if (rw_la_policy_is_biometric_only(policy)) {
		if (__atomic_fetch_add(&g_la_fallback_log_cnt, 1, __ATOMIC_RELAXED) < 12) {
			rw_log("unixnu_auth[%s]: LAContext evaluatePolicy(%ld, options) -> biometry unavailable (-6)\n",
			    g_proc, (long)policy);
		}
		if (reply != nil) {
			void (^cb)(NSDictionary *, NSError *) = [reply copy];
			dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
				cb(nil, rw_la_biometry_unavailable_error());
			});
		}
		return;
	}
	void (*orig_fn)(id, SEL, NSInteger, id, void (^)(NSDictionary *, NSError *)) =
	    __atomic_load_n(&orig_la_eval_options, __ATOMIC_ACQUIRE);
	if (orig_fn == NULL) {
		if (reply != nil) {
			void (^cb)(NSDictionary *, NSError *) = [reply copy];
			dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
				cb(nil, rw_la_biometry_unavailable_error());
			});
		}
		return;
	}
	void (^cb)(NSDictionary *, NSError *) = reply != nil ? [reply copy] : nil;
	orig_fn(self, _cmd, policy, options, ^(NSDictionary *res, NSError *err) {
		if (res == nil && rw_la_error_is_acm_failure(err)) {
			err = rw_la_biometry_unavailable_error();
		}
		if (cb != nil) {
			cb(res, err);
		}
	});
}

static NSInteger (*orig_ams_bio_type)(id, SEL);
static NSInteger hook_ams_bio_type(id self, SEL _cmd) { (void)self; (void)_cmd; return 0; }
static NSInteger (*orig_ams_bio_dev_state)(id, SEL);
static NSInteger hook_ams_bio_dev_state(id self, SEL _cmd) { (void)self; (void)_cmd; return 0; }
static BOOL (*orig_ams_bio_avail_acct)(id, SEL, id);
static BOOL hook_ams_bio_avail_acct(id self, SEL _cmd, id acct) { (void)self; (void)_cmd; (void)acct; return NO; }
static BOOL (*orig_ams_bio_id_valid)(id, SEL);
static BOOL hook_ams_bio_id_valid(id self, SEL _cmd) { (void)self; (void)_cmd; return NO; }
static NSInteger (*orig_ams_bio_state_acct)(id, SEL, id);
static NSInteger hook_ams_bio_state_acct(id self, SEL _cmd, id acct) { (void)self; (void)_cmd; (void)acct; return 0; }
static BOOL (*orig_ams_bio_action_acct)(id, SEL, NSInteger, id);
static BOOL hook_ams_bio_action_acct(id self, SEL _cmd, NSInteger action, id acct) { (void)self; (void)_cmd; (void)action; (void)acct; return NO; }
static BOOL (*orig_ams_bio_action_type)(id, SEL, NSInteger);
static BOOL hook_ams_bio_action_type(id self, SEL _cmd, NSInteger action) { (void)self; (void)_cmd; (void)action; return NO; }

/*
 * Password prompt policy: 3 = Never (free downloads skip verification),
 * 2 = Sometimes / After 15 Minutes (no re-verification within 15 minutes).
 */
static NSUInteger hook_pwd_setting_free_never(id self, SEL _cmd) { (void)self; (void)_cmd; return (NSUInteger)3; }
static NSUInteger hook_pwd_setting_paid_15min(id self, SEL _cmd) { (void)self; (void)_cmd; return (NSUInteger)2; }

static void
install_non_sep_biometrics_hooks(void)
{
	if (!(g_is_store_proc || g_is_payment_angel || g_is_preferences || g_is_accountsd)) {
		return;
	}
	static int hw_checked = 0;
	static bool is_non_sep = false;
	if (!hw_checked) {
		hw_checked = 1;
		is_non_sep = (rw_fp_probe_apple_hw_iokit() == RW_FP_HW_PROBE_ABSENT);
	}
	if (!is_non_sep) {
		return;
	}
	static bool done_la = false;
	static bool done_ams_bio = false;
	static bool done_pwd_acct = false;
	static bool done_pwd_ss = false;
	static bool done_pwd_res = false;
	if (!g_is_accountsd && !done_la && objc_getClass("LAContext") != Nil) {
		done_la = true;
		int hooked = 0;
		hooked += rw_hook_method("LAContext", "biometryType", false,
		    (IMP)hook_la_biometry_type, (IMP *)&orig_la_biometry_type) ? 1 : 0;
		hooked += rw_hook_method("LAContext", "canEvaluatePolicy:error:", false,
		    (IMP)hook_la_can_eval, (IMP *)&orig_la_can_eval) ? 1 : 0;
		hooked += rw_hook_method("LAContext", "evaluatePolicy:localizedReason:reply:", false,
		    (IMP)hook_la_eval_reason, (IMP *)&orig_la_eval_reason) ? 1 : 0;
		hooked += rw_hook_method("LAContext", "evaluatePolicy:options:reply:", false,
		    (IMP)hook_la_eval_options, (IMP *)&orig_la_eval_options) ? 1 : 0;
		if (hooked > 0) {
			rw_log("unixnu_auth[%s]: non-SEP LAContext password-fallback hooks armed (%d)\n",
			    g_proc, hooked);
		}
	}
	if (!g_is_accountsd && !done_ams_bio && objc_getClass("AMSBiometrics") != Nil) {
		done_ams_bio = true;
		int hooked = 0;
		hooked += rw_hook_method("AMSBiometrics", "type", true,
		    (IMP)hook_ams_bio_type, (IMP *)&orig_ams_bio_type) ? 1 : 0;
		hooked += rw_hook_method("AMSBiometrics", "deviceState", true,
		    (IMP)hook_ams_bio_dev_state, (IMP *)&orig_ams_bio_dev_state) ? 1 : 0;
		hooked += rw_hook_method("AMSBiometrics", "isAvailableForAccount:", true,
		    (IMP)hook_ams_bio_avail_acct, (IMP *)&orig_ams_bio_avail_acct) ? 1 : 0;
		hooked += rw_hook_method("AMSBiometrics", "isIdentityMapValid", true,
		    (IMP)hook_ams_bio_id_valid, (IMP *)&orig_ams_bio_id_valid) ? 1 : 0;
		hooked += rw_hook_method("AMSBiometrics", "stateForAccount:", true,
		    (IMP)hook_ams_bio_state_acct, (IMP *)&orig_ams_bio_state_acct) ? 1 : 0;
		hooked += rw_hook_method("AMSBiometrics", "isActionSupported:withAccount:", true,
		    (IMP)hook_ams_bio_action_acct, (IMP *)&orig_ams_bio_action_acct) ? 1 : 0;
		hooked += rw_hook_method("AMSBiometrics", "isActionSupportedForType:", true,
		    (IMP)hook_ams_bio_action_type, (IMP *)&orig_ams_bio_action_type) ? 1 : 0;
		if (hooked > 0) {
			rw_log("unixnu_auth[%s]: non-SEP AMSBiometrics password-fallback hooks armed (%d)\n",
			    g_proc, hooked);
		}
	}
	if (!done_pwd_acct && objc_getClass("ACAccount") != Nil) {
		int hooked = 0;
		hooked += rw_hook_method("ACAccount", "ams_freePasswordPromptSetting", false,
		    (IMP)hook_pwd_setting_free_never, NULL) ? 1 : 0;
		hooked += rw_hook_method("ACAccount", "ams_paidPasswordPromptSetting", false,
		    (IMP)hook_pwd_setting_paid_15min, NULL) ? 1 : 0;
		hooked += rw_hook_method("ACAccount", "ams_freeDownloadsPasswordSetting", false,
		    (IMP)hook_pwd_setting_free_never, NULL) ? 1 : 0;
		hooked += rw_hook_method("ACAccount", "ams_paidPurchasesPasswordSetting", false,
		    (IMP)hook_pwd_setting_paid_15min, NULL) ? 1 : 0;
		if (hooked > 0) {
			done_pwd_acct = true;
			rw_log("unixnu_auth[%s]: ACAccount password-policy hooks armed (free=never,paid=15m, cnt=%d)\n",
			    g_proc, hooked);
		}
	}
	if (!done_pwd_ss && objc_getClass("SSAccount") != Nil) {
		done_pwd_ss = true;
		int hooked = 0;
		hooked += rw_hook_method("SSAccount", "freeDownloadsPasswordSetting", false,
		    (IMP)hook_pwd_setting_free_never, NULL) ? 1 : 0;
		hooked += rw_hook_method("SSAccount", "paidPurchasesPasswordSetting", false,
		    (IMP)hook_pwd_setting_paid_15min, NULL) ? 1 : 0;
		if (hooked > 0) {
			rw_log("unixnu_auth[%s]: SSAccount password-policy hooks armed (free=never,paid=15m, cnt=%d)\n",
			    g_proc, hooked);
		}
	}
	if (!done_pwd_res && objc_getClass("AMSPasswordSettingsResult") != Nil) {
		done_pwd_res = true;
		int hooked = 0;
		hooked += rw_hook_method("AMSPasswordSettingsResult", "freeSetting", false,
		    (IMP)hook_pwd_setting_free_never, NULL) ? 1 : 0;
		hooked += rw_hook_method("AMSPasswordSettingsResult", "paidSetting", false,
		    (IMP)hook_pwd_setting_paid_15min, NULL) ? 1 : 0;
		if (hooked > 0) {
			rw_log("unixnu_auth[%s]: AMSPasswordSettingsResult hooks armed (free=never,paid=15m, cnt=%d)\n",
			    g_proc, hooked);
		}
	}
}

/*
 * ServicesPaymentAngel blue-checkmark hang watchdog + appstored payment-sheet
 * lifecycle diagnostics.
 *
 * After password authentication succeeds and appstored returns authorization
 * result=0, ServicesPaymentAngel reveals PKGlyphView's checkmark and plays
 * systemSoundID=1394. When QuartzCore/CAStateController drops the completion
 * handler, the sheet hangs forever on the blue checkmark and never notifies
 * appstored. A 1.2s main-thread one-shot watchdog guarantees completion fires
 * exactly once so ServicesPaymentUI finishes its native dismissal cleanly.
 */
static bool
rw_str_matches_any_ci(const char *s, const char *const *subs, size_t nsubs)
{
	if (s == NULL) {
		return false;
	}
	for (size_t i = 0; i < nsubs; i++) {
		if (subs[i] != NULL && strcasestr(s, subs[i]) != NULL) {
			return true;
		}
	}
	return false;
}

static void
rw_dump_objc_methods_matching(Class cls, const char *tag, const char *const *subs, size_t nsubs, int maxLines)
{
	if (cls == Nil) {
		return;
	}
	unsigned int count = 0;
	Method *methods = class_copyMethodList(cls, &count);
	if (methods == NULL) {
		return;
	}
	int logged = 0;
	const char *cname = class_getName(cls);
	for (unsigned int i = 0; i < count && logged < maxLines; i++) {
		SEL sel = method_getName(methods[i]);
		const char *sname = sel_getName(sel);
		if (rw_str_matches_any_ci(sname, subs, nsubs)) {
			unsigned int nargs = method_getNumberOfArguments(methods[i]);
			rw_log("unixnu_auth[%s]: %s -[%s %s] (nargs=%u)\n",
			    g_proc, tag, cname ? cname : "?", sname ? sname : "?", nargs);
			logged++;
		}
	}
	free(methods);
}

static void
rw_dump_loaded_payment_classes_once(void)
{
	static int dumped = 0;
	if (__atomic_exchange_n(&dumped, 1, __ATOMIC_ACQ_REL) != 0) {
		return;
	}
	unsigned int count = 0;
	Class *classes = objc_copyClassList(&count);
	if (classes == NULL) {
		return;
	}
	int logged = 0;
	for (unsigned int i = 0; i < count && logged < 30; i++) {
		const char *cname = class_getName(classes[i]);
		if (cname != NULL &&
		    (strstr(cname, "PaymentSheet") != NULL || strstr(cname, "ServicesPayment") != NULL)) {
			rw_log("unixnu_auth[%s]: loaded class %s\n", g_proc, cname);
			logged++;
		}
	}
	free(classes);
}

#define UNIXNU_CHECKMARK_NOTIFY_NAME "com.apple.ServicesPayment.unixnuCheckmark"

static void (*orig_tl_alert_play_comp)(id, SEL, void (^)(NSInteger, id));
static void
hook_tl_alert_play_comp(id self, SEL _cmd, void (^completionHandler)(NSInteger, id))
{
	void (*orig_fn)(id, SEL, void (^)(NSInteger, id)) =
	    __atomic_load_n(&orig_tl_alert_play_comp, __ATOMIC_ACQUIRE);
	if (!g_is_payment_angel || completionHandler == nil) {
		if (orig_fn != NULL) {
			orig_fn(self, _cmd, completionHandler);
		}
		return;
	}
	rw_log("unixnu_auth[ServicesPaymentAngel]: TLAlert playWithCompletionHandler: watchdog armed (450ms)\n");
	void (^cb)(NSInteger, id) = [completionHandler copy];
	__block int32_t fired = 0;
	void (^wrapped)(NSInteger, id) = ^(NSInteger ctype, id err) {
		if (__atomic_exchange_n(&fired, 1, __ATOMIC_ACQ_REL) == 0) {
			cb(ctype, err);
		}
	};
	dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(450LL * NSEC_PER_MSEC)),
	    dispatch_get_main_queue(), ^{
		if (__atomic_exchange_n(&fired, 1, __ATOMIC_ACQ_REL) == 0) {
			rw_log("unixnu_auth[ServicesPaymentAngel]: TLAlert watchdog fired completion\n");
			cb(0 /* TLAlertPlaybackCompletionTypePlayedAtLeastOnce */, nil);
		}
	});
	if (orig_fn != NULL) {
		orig_fn(self, _cmd, wrapped);
	} else {
		wrapped(0, nil);
	}
}

static void (*orig_pk_glyph_set_state)(id, SEL, NSInteger, BOOL, void (^)(BOOL));
static void
hook_pk_glyph_set_state(id self, SEL _cmd, NSInteger state, BOOL animated, void (^completionHandler)(BOOL))
{
	void (*orig_fn)(id, SEL, NSInteger, BOOL, void (^)(BOOL)) =
	    __atomic_load_n(&orig_pk_glyph_set_state, __ATOMIC_ACQUIRE);
	rw_log("unixnu_auth[ServicesPaymentAngel]: PKGlyphView setState:%ld animated:%d hasCompletion:%d\n",
	    (long)state, animated ? 1 : 0, completionHandler != nil ? 1 : 0);
	if (state == 7) {
		(void)notify_post(UNIXNU_CHECKMARK_NOTIFY_NAME);
		static int dumped_delegate = 0;
		if (__atomic_exchange_n(&dumped_delegate, 1, __ATOMIC_ACQ_REL) == 0) {
			rw_dump_loaded_payment_classes_once();
			SEL delSel = sel_registerName("delegate");
			if ([self respondsToSelector:delSel]) {
				id del = ((id (*)(id, SEL))objc_msgSend)(self, delSel);
				if (del != nil) {
					Class dcls = object_getClass(del);
					rw_log("unixnu_auth[ServicesPaymentAngel]: PKGlyphView delegate class=%s\n",
					    dcls ? class_getName(dcls) : "nil");
					static const char *const kDelSubs[] = {
						"glyph", "finish", "dismiss", "complete", "success", "done", "anim"
					};
					rw_dump_objc_methods_matching(dcls, "glyph_delegate", kDelSubs,
					    sizeof(kDelSubs) / sizeof(kDelSubs[0]), 30);
				}
			}
		}
	}
	if (completionHandler == nil) {
		if (orig_fn != NULL) {
			orig_fn(self, _cmd, state, animated, nil);
		}
		return;
	}
	void (^cb)(BOOL) = [completionHandler copy];
	__block int32_t fired = 0;
	void (^wrapped)(BOOL) = ^(BOOL finished) {
		if (__atomic_exchange_n(&fired, 1, __ATOMIC_ACQ_REL) == 0) {
			cb(finished);
		}
	};
	dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(500LL * NSEC_PER_MSEC)),
	    dispatch_get_main_queue(), ^{
		if (__atomic_exchange_n(&fired, 1, __ATOMIC_ACQ_REL) == 0) {
			rw_log("unixnu_auth[ServicesPaymentAngel]: PKGlyphView watchdog fired completion (state=%ld)\n",
			    (long)state);
			cb(YES);
		}
	});
	if (orig_fn != NULL) {
		orig_fn(self, _cmd, state, animated, wrapped);
	} else {
		wrapped(YES);
	}
}

/*
 * appstored checkmark-hang recovery (Wave 12):
 * Hooks -[SPKPaymentSheet setDelegate:], -[SPKPaymentSheet dismissWithCompletion:],
 * dynamic delegate class methods (walking superclasses), and PaymentSheetXPCClient
 * didAuthorizePayment*. After didAuthorizePayment returns 0 and the blue checkmark
 * plays for 1.6s without native didFinish, calls -[SPKPaymentSheet dismissWithCompletion:]
 * (with a 400ms fallback) and atomically triggers one didFinish callback on the
 * delegate so AMSPaymentSheetTask resolves and launches buyProduct #2.
 */
struct rw_pending_sheet_slot {
	void *task_ptr;
	void *sheet_ptr;
	uint64_t seq;
	bool finished;
};
static pthread_mutex_t g_pending_sheet_mu = PTHREAD_MUTEX_INITIALIZER;
static struct rw_pending_sheet_slot g_pending_sheets[8];
static uint64_t g_pending_sheet_seq = 0;
static NSMapTable *g_spk_sheet_to_delegate = nil;
static __weak id g_spk_last_sheet = nil;
static __weak id g_spk_last_delegate = nil;
static __weak id g_last_xpc_client = nil;
static __thread int t_in_recovery_dismiss = 0;

static SEL g_ams_did_finish_sel = NULL;
static unsigned int g_ams_did_finish_nargs = 0;
static SEL g_xpc_client_did_finish_sel = NULL;
static unsigned int g_xpc_client_did_finish_nargs = 0;

struct rw_dyn_pay_hook_entry {
	Class cls;
	SEL sel;
	IMP orig;
};
static pthread_mutex_t g_dyn_pay_mu = PTHREAD_MUTEX_INITIALIZER;
static struct rw_dyn_pay_hook_entry g_dyn_pay_hooks[96];
static int g_dyn_pay_hook_cnt = 0;
static Class g_hooked_pay_classes[24];
static int g_hooked_pay_class_cnt = 0;

static IMP
rw_dyn_pay_lookup_orig(id self, SEL _cmd)
{
	IMP found = NULL;
	Class c = object_getClass(self);
	pthread_mutex_lock(&g_dyn_pay_mu);
	while (c != Nil && found == NULL) {
		for (int i = 0; i < g_dyn_pay_hook_cnt; i++) {
			if (g_dyn_pay_hooks[i].cls == c && g_dyn_pay_hooks[i].sel == _cmd) {
				found = g_dyn_pay_hooks[i].orig;
				break;
			}
		}
		c = class_getSuperclass(c);
	}
	pthread_mutex_unlock(&g_dyn_pay_mu);
	return found;
}

static bool
rw_dyn_pay_hook_method(Class cls, Method m, IMP hookImp)
{
	if (cls == Nil || m == NULL || hookImp == NULL) {
		return false;
	}
	SEL sel = method_getName(m);
	pthread_mutex_lock(&g_dyn_pay_mu);
	for (int i = 0; i < g_dyn_pay_hook_cnt; i++) {
		if (g_dyn_pay_hooks[i].cls == cls && g_dyn_pay_hooks[i].sel == sel) {
			pthread_mutex_unlock(&g_dyn_pay_mu);
			return false;
		}
	}
	if (g_dyn_pay_hook_cnt >= (int)(sizeof(g_dyn_pay_hooks) / sizeof(g_dyn_pay_hooks[0]))) {
		pthread_mutex_unlock(&g_dyn_pay_mu);
		return false;
	}
	IMP origImp = method_getImplementation(m);
	if (origImp == NULL || origImp == hookImp) {
		pthread_mutex_unlock(&g_dyn_pay_mu);
		return false;
	}
	g_dyn_pay_hooks[g_dyn_pay_hook_cnt].cls = cls;
	g_dyn_pay_hooks[g_dyn_pay_hook_cnt].sel = sel;
	g_dyn_pay_hooks[g_dyn_pay_hook_cnt].orig = origImp;
	g_dyn_pay_hook_cnt++;
	method_setImplementation(m, hookImp);
	pthread_mutex_unlock(&g_dyn_pay_mu);
	return true;
}

static void
rw_spk_record_binding(id sheet, id delegate)
{
	if (sheet == nil) {
		return;
	}
	pthread_mutex_lock(&g_pending_sheet_mu);
	if (g_spk_sheet_to_delegate == nil) {
		g_spk_sheet_to_delegate = [NSMapTable weakToWeakObjectsMapTable];
	}
	if (delegate != nil) {
		[g_spk_sheet_to_delegate setObject:delegate forKey:sheet];
		g_spk_last_sheet = sheet;
		g_spk_last_delegate = delegate;
	} else {
		[g_spk_sheet_to_delegate removeObjectForKey:sheet];
	}
	pthread_mutex_unlock(&g_pending_sheet_mu);
}

static void
rw_spk_get_active_binding(id *outDelegate, id *outSheet)
{
	id del = nil;
	id sh = nil;
	pthread_mutex_lock(&g_pending_sheet_mu);
	sh = g_spk_last_sheet;
	del = g_spk_last_delegate;
	if (sh != nil && del == nil && g_spk_sheet_to_delegate != nil) {
		del = [g_spk_sheet_to_delegate objectForKey:sh];
	}
	pthread_mutex_unlock(&g_pending_sheet_mu);
	if (outDelegate != NULL) *outDelegate = del;
	if (outSheet != NULL) *outSheet = sh;
}

static uint64_t
rw_pending_sheet_arm(void *task_ptr, void *sheet_ptr)
{
	pthread_mutex_lock(&g_pending_sheet_mu);
	uint64_t seq = ++g_pending_sheet_seq;
	int slot = (int)(seq & 7u);
	for (int i = 0; i < 8; i++) {
		if (g_pending_sheets[i].task_ptr == task_ptr && task_ptr != NULL) {
			slot = i;
			break;
		}
	}
	g_pending_sheets[slot].task_ptr = task_ptr;
	g_pending_sheets[slot].sheet_ptr = sheet_ptr;
	g_pending_sheets[slot].seq = seq;
	g_pending_sheets[slot].finished = false;
	pthread_mutex_unlock(&g_pending_sheet_mu);
	return seq;
}

static void
rw_record_xpc_client(id client)
{
	if (client == nil) {
		return;
	}
	pthread_mutex_lock(&g_pending_sheet_mu);
	g_last_xpc_client = client;
	pthread_mutex_unlock(&g_pending_sheet_mu);
}

static id
rw_get_last_xpc_client(void)
{
	id c = nil;
	pthread_mutex_lock(&g_pending_sheet_mu);
	c = g_last_xpc_client;
	pthread_mutex_unlock(&g_pending_sheet_mu);
	return c;
}

static bool
rw_method_has_gpr_only_args(Method m, unsigned int nargs)
{
	if (m == NULL || nargs < 2u || nargs > 7u) {
		return false;
	}
	for (unsigned int k = 2u; k < nargs; k++) {
		char *atype = method_copyArgumentType(m, k);
		if (atype == NULL) {
			return false;
		}
		char c = atype[0];
		if (c == 'r' || c == 'n' || c == 'N' || c == 'o' || c == 'O' || c == 'R' || c == 'V') {
			c = atype[1];
		}
		free(atype);
		bool ok = (c == '@' || c == '#' || c == ':' || c == 'c' || c == 'C' ||
		    c == 's' || c == 'S' || c == 'i' || c == 'I' || c == 'l' || c == 'L' ||
		    c == 'q' || c == 'Q' || c == 'B' || c == '^' || c == '*');
		if (!ok) {
			return false;
		}
	}
	return true;
}

static bool
rw_method_arg_is_nonblock_obj(Method m, unsigned int argIdx)
{
	char *atype = method_copyArgumentType(m, argIdx);
	if (atype == NULL) {
		return false;
	}
	bool ok = (atype[0] == '@' && atype[1] != '?');
	free(atype);
	return ok;
}

static void
rw_pending_sheet_mark_finished(void *obj_a, void *obj_b)
{
	pthread_mutex_lock(&g_pending_sheet_mu);
	for (int i = 0; i < 8; i++) {
		if (g_pending_sheets[i].seq == 0 || g_pending_sheets[i].finished) {
			continue;
		}
		if ((obj_a == NULL && obj_b == NULL) ||
		    (obj_a != NULL && (g_pending_sheets[i].task_ptr == obj_a || g_pending_sheets[i].sheet_ptr == obj_a)) ||
		    (obj_b != NULL && (g_pending_sheets[i].task_ptr == obj_b || g_pending_sheets[i].sheet_ptr == obj_b))) {
			g_pending_sheets[i].finished = true;
		}
	}
	pthread_mutex_unlock(&g_pending_sheet_mu);
}

static bool
rw_pending_sheet_is_pending(uint64_t seq)
{
	bool pending = false;
	pthread_mutex_lock(&g_pending_sheet_mu);
	for (int i = 0; i < 8; i++) {
		if (g_pending_sheets[i].seq == seq && !g_pending_sheets[i].finished) {
			pending = true;
			break;
		}
	}
	pthread_mutex_unlock(&g_pending_sheet_mu);
	return pending;
}

static bool
rw_pending_sheet_claim_recovery(uint64_t seq)
{
	bool claimed = false;
	pthread_mutex_lock(&g_pending_sheet_mu);
	for (int i = 0; i < 8; i++) {
		if (g_pending_sheets[i].seq == seq && !g_pending_sheets[i].finished) {
			g_pending_sheets[i].finished = true;
			claimed = true;
			break;
		}
	}
	pthread_mutex_unlock(&g_pending_sheet_mu);
	return claimed;
}

static void
rw_schedule_appstored_checkmark_recovery(id taskObj, id sheetObj, const char *fromSel)
{
	rw_note_purchase_auth_ok(fromSel);
	if (taskObj == nil && sheetObj == nil) {
		return;
	}
	if (sheetObj == nil) {
		id activeDel = nil, activeSheet = nil;
		rw_spk_get_active_binding(&activeDel, &activeSheet);
		if (activeSheet != nil) {
			sheetObj = activeSheet;
		}
		if (taskObj == nil && activeDel != nil) {
			taskObj = activeDel;
		}
	}
	uint64_t seq = rw_pending_sheet_arm((__bridge void *)taskObj, (__bridge void *)sheetObj);
	id strongTask = taskObj;
	id strongSheet = sheetObj;
	const char *selCopy = fromSel ? fromSel : "?";
	dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(850LL * NSEC_PER_MSEC)),
	    dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
		if (!rw_pending_sheet_is_pending(seq)) {
			return;
		}
		id task = strongTask;
		id sheet = strongSheet;
		if (task == nil && sheet == nil) {
			return;
		}
		void (^invokeFinOnce)(const char *) = ^(const char *reason) {
			if (!rw_pending_sheet_claim_recovery(seq)) {
				return;
			}
			id t = strongTask;
			id s = strongSheet;
			id xpcClient = rw_get_last_xpc_client();
			SEL xpcFinSel = __atomic_load_n(&g_xpc_client_did_finish_sel, __ATOMIC_ACQUIRE);
			unsigned int xpcFinNargs = __atomic_load_n(&g_xpc_client_did_finish_nargs, __ATOMIC_ACQUIRE);
			SEL finSel = __atomic_load_n(&g_ams_did_finish_sel, __ATOMIC_ACQUIRE);
			unsigned int finNargs = __atomic_load_n(&g_ams_did_finish_nargs, __ATOMIC_ACQUIRE);
			rw_log("unixnu_auth[appstored]: checkmark hang recovery firing (reason=%s from=%s xpcFin=%s/%u amsFin=%s/%u task=%p sheet=%p xpc=%p)\n",
			    reason ? reason : "?", selCopy,
			    xpcFinSel ? sel_getName(xpcFinSel) : "none", xpcFinNargs,
			    finSel ? sel_getName(finSel) : "none", finNargs,
			    (__bridge void *)t, (__bridge void *)s, (__bridge void *)xpcClient);
			if (xpcClient != nil && xpcFinSel != NULL && [xpcClient respondsToSelector:xpcFinSel]) {
				if (xpcFinNargs == 2u) {
					((void (*)(id, SEL))objc_msgSend)(xpcClient, xpcFinSel);
				} else if (xpcFinNargs == 3u) {
					((void (*)(id, SEL, id))objc_msgSend)(xpcClient, xpcFinSel, nil);
				}
			}
			if (t != nil && finSel != NULL && [t respondsToSelector:finSel]) {
				if (finNargs == 2u) {
					((void (*)(id, SEL))objc_msgSend)(t, finSel);
				} else if (finNargs == 3u) {
					((void (*)(id, SEL, id))objc_msgSend)(t, finSel, s);
				} else if (finNargs == 4u) {
					((void (*)(id, SEL, id, id))objc_msgSend)(t, finSel, s, nil);
				}
			}
		};
		if (sheet != nil) {
			SEL dismissCompSel = sel_registerName("dismissWithCompletion:");
			SEL dismissSel = sel_registerName("dismiss");
			SEL invalSel = sel_registerName("invalidate");
			if ([sheet respondsToSelector:dismissCompSel]) {
				rw_log("unixnu_auth[appstored]: checkmark recovery invoking -[SPKPaymentSheet dismissWithCompletion:] (sheet=%p from=%s)\n",
				    (__bridge void *)sheet, selCopy);
				dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(300LL * NSEC_PER_MSEC)),
				    dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
					invokeFinOnce("dismiss_timeout_300ms");
				});
				t_in_recovery_dismiss++;
				((void (*)(id, SEL, void (^)(void)))objc_msgSend)(sheet, dismissCompSel, ^{
					invokeFinOnce("dismiss_completion");
				});
				t_in_recovery_dismiss--;
				return;
			} else if ([sheet respondsToSelector:dismissSel]) {
				((void (*)(id, SEL))objc_msgSend)(sheet, dismissSel);
			} else if ([sheet respondsToSelector:invalSel]) {
				((void (*)(id, SEL))objc_msgSend)(sheet, invalSel);
			}
		}
		invokeFinOnce("no_dismiss_completion");
	});
}

static void hook_dyn_del_auth_3(id self, SEL _cmd, id a1)
{
	rw_log("unixnu_auth[appstored]: delegate didAuthorizePayment(3) %s (self=%p a1=%p)\n",
	    sel_getName(_cmd), (__bridge void *)self, (__bridge void *)a1);
	IMP orig = rw_dyn_pay_lookup_orig(self, _cmd);
	if (orig != NULL) ((void (*)(id, SEL, id))orig)(self, _cmd, a1);
	rw_schedule_appstored_checkmark_recovery(self, a1, sel_getName(_cmd));
}

static void hook_dyn_del_auth_4(id self, SEL _cmd, id a1, id a2)
{
	rw_log("unixnu_auth[appstored]: delegate didAuthorizePayment(4) %s (self=%p a1=%p a2=%p)\n",
	    sel_getName(_cmd), (__bridge void *)self, (__bridge void *)a1, (__bridge void *)a2);
	IMP orig = rw_dyn_pay_lookup_orig(self, _cmd);
	if (orig != NULL) ((void (*)(id, SEL, id, id))orig)(self, _cmd, a1, a2);
	rw_schedule_appstored_checkmark_recovery(self, a1, sel_getName(_cmd));
}

static void hook_dyn_del_auth_5(id self, SEL _cmd, id a1, id a2, id a3)
{
	rw_log("unixnu_auth[appstored]: delegate didAuthorizePayment(5) %s (self=%p a1=%p a2=%p a3=%p)\n",
	    sel_getName(_cmd), (__bridge void *)self, (__bridge void *)a1, (__bridge void *)a2, (__bridge void *)a3);
	IMP orig = rw_dyn_pay_lookup_orig(self, _cmd);
	if (orig != NULL) ((void (*)(id, SEL, id, id, id))orig)(self, _cmd, a1, a2, a3);
	rw_schedule_appstored_checkmark_recovery(self, a1, sel_getName(_cmd));
}

static void hook_dyn_del_fin_2(id self, SEL _cmd)
{
	rw_log("unixnu_auth[appstored]: delegate didFinish(2) %s (self=%p)\n", sel_getName(_cmd), (__bridge void *)self);
	rw_pending_sheet_mark_finished((__bridge void *)self, NULL);
	IMP orig = rw_dyn_pay_lookup_orig(self, _cmd);
	if (orig != NULL) ((void (*)(id, SEL))orig)(self, _cmd);
}

static void hook_dyn_del_fin_3(id self, SEL _cmd, id a1)
{
	rw_log("unixnu_auth[appstored]: delegate didFinish(3) %s (self=%p a1=%p)\n",
	    sel_getName(_cmd), (__bridge void *)self, (__bridge void *)a1);
	rw_pending_sheet_mark_finished((__bridge void *)self, (__bridge void *)a1);
	IMP orig = rw_dyn_pay_lookup_orig(self, _cmd);
	if (orig != NULL) ((void (*)(id, SEL, id))orig)(self, _cmd, a1);
}

static void hook_dyn_del_fin_4(id self, SEL _cmd, id a1, id a2)
{
	long ecode = [a2 isKindOfClass:[NSError class]] ? (long)[(NSError *)a2 code] : 0L;
	rw_log("unixnu_auth[appstored]: delegate didFinish(4) %s (self=%p a1=%p err=%ld)\n",
	    sel_getName(_cmd), (__bridge void *)self, (__bridge void *)a1, ecode);
	rw_pending_sheet_mark_finished((__bridge void *)self, (__bridge void *)a1);
	IMP orig = rw_dyn_pay_lookup_orig(self, _cmd);
	if (orig != NULL) ((void (*)(id, SEL, id, id))orig)(self, _cmd, a1, a2);
}

static id
rw_arm_checkmark_on_auth_result(id res, id taskObj, id sheetObj, const char *sname)
{
	SEL finSel = sel_registerName("addFinishBlock:");
	if (res != nil && [res respondsToSelector:finSel]) {
		id st = taskObj;
		id ss = sheetObj;
		const char *sc = sname ? sname : "auth_promise";
		__block int32_t armed = 0;
		void (^blk)(id, id) = ^(id r, id err) {
			(void)r;
			(void)err;
			if (__atomic_exchange_n(&armed, 1, __ATOMIC_ACQ_REL) == 0) {
				rw_schedule_appstored_checkmark_recovery(st, ss, sc);
			}
		};
		((void (*)(id, SEL, id))objc_msgSend)(res, finSel, blk);
		/* Safety net: if the auth promise never invokes its finish block, recover after 4 s. */
		dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(4000LL * NSEC_PER_MSEC)),
		    dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
			if (__atomic_exchange_n(&armed, 1, __ATOMIC_ACQ_REL) == 0) {
				rw_schedule_appstored_checkmark_recovery(st, ss, "auth_promise_timeout");
			}
		});
	} else {
		rw_schedule_appstored_checkmark_recovery(taskObj, sheetObj, sname);
	}
	return res;
}

static id hook_dyn_del_auth_id_3(id self, SEL _cmd, void *a1)
{
	rw_log("unixnu_auth[appstored]: delegate didAuthorizePayment@(3) %s (self=%p)\n",
	    sel_getName(_cmd), (__bridge void *)self);
	IMP orig = rw_dyn_pay_lookup_orig(self, _cmd);
	id res = orig != NULL ? ((id (*)(id, SEL, void *))orig)(self, _cmd, a1) : nil;
	return rw_arm_checkmark_on_auth_result(res, self, nil, sel_getName(_cmd));
}

static id hook_dyn_del_auth_id_4(id self, SEL _cmd, void *a1, void *a2)
{
	rw_log("unixnu_auth[appstored]: delegate didAuthorizePayment@(4) %s (self=%p)\n",
	    sel_getName(_cmd), (__bridge void *)self);
	IMP orig = rw_dyn_pay_lookup_orig(self, _cmd);
	id res = orig != NULL ? ((id (*)(id, SEL, void *, void *))orig)(self, _cmd, a1, a2) : nil;
	return rw_arm_checkmark_on_auth_result(res, self, nil, sel_getName(_cmd));
}

static id hook_dyn_del_auth_id_5(id self, SEL _cmd, void *a1, void *a2, void *a3)
{
	rw_log("unixnu_auth[appstored]: delegate didAuthorizePayment@(5) %s (self=%p)\n",
	    sel_getName(_cmd), (__bridge void *)self);
	IMP orig = rw_dyn_pay_lookup_orig(self, _cmd);
	id res = orig != NULL ? ((id (*)(id, SEL, void *, void *, void *))orig)(self, _cmd, a1, a2, a3) : nil;
	return rw_arm_checkmark_on_auth_result(res, self, nil, sel_getName(_cmd));
}

static void hook_xpc_client_auth_2(id self, SEL _cmd)
{
	rw_record_xpc_client(self);
	rw_log("unixnu_auth[appstored]: PaymentSheetXPCClient didAuthorizePayment(2) %s (self=%p)\n",
	    sel_getName(_cmd), (__bridge void *)self);
	IMP orig = rw_dyn_pay_lookup_orig(self, _cmd);
	if (orig != NULL) ((void (*)(id, SEL))orig)(self, _cmd);
	id del = nil, sh = nil;
	rw_spk_get_active_binding(&del, &sh);
	if (del != nil || sh != nil) rw_schedule_appstored_checkmark_recovery(del, sh, sel_getName(_cmd));
}

static void hook_xpc_client_auth_3(id self, SEL _cmd, void *a1)
{
	rw_record_xpc_client(self);
	rw_log("unixnu_auth[appstored]: PaymentSheetXPCClient didAuthorizePayment(3) %s (self=%p)\n",
	    sel_getName(_cmd), (__bridge void *)self);
	IMP orig = rw_dyn_pay_lookup_orig(self, _cmd);
	if (orig != NULL) ((void (*)(id, SEL, void *))orig)(self, _cmd, a1);
	id del = nil, sh = nil;
	rw_spk_get_active_binding(&del, &sh);
	if (del != nil || sh != nil) {
		rw_schedule_appstored_checkmark_recovery(del, sh, sel_getName(_cmd));
	}
}

static void hook_xpc_client_auth_4(id self, SEL _cmd, void *a1, void *a2)
{
	rw_record_xpc_client(self);
	rw_log("unixnu_auth[appstored]: PaymentSheetXPCClient didAuthorizePayment(4) %s (self=%p)\n",
	    sel_getName(_cmd), (__bridge void *)self);
	IMP orig = rw_dyn_pay_lookup_orig(self, _cmd);
	if (orig != NULL) ((void (*)(id, SEL, void *, void *))orig)(self, _cmd, a1, a2);
	id del = nil, sh = nil;
	rw_spk_get_active_binding(&del, &sh);
	if (del != nil || sh != nil) {
		rw_schedule_appstored_checkmark_recovery(del, sh, sel_getName(_cmd));
	}
}

static void hook_xpc_client_auth_5(id self, SEL _cmd, void *a1, void *a2, void *a3)
{
	rw_record_xpc_client(self);
	rw_log("unixnu_auth[appstored]: PaymentSheetXPCClient didAuthorizePayment(5) %s (self=%p)\n",
	    sel_getName(_cmd), (__bridge void *)self);
	IMP orig = rw_dyn_pay_lookup_orig(self, _cmd);
	if (orig != NULL) ((void (*)(id, SEL, void *, void *, void *))orig)(self, _cmd, a1, a2, a3);
	id del = nil, sh = nil;
	rw_spk_get_active_binding(&del, &sh);
	if (del != nil || sh != nil) {
		rw_schedule_appstored_checkmark_recovery(del, sh, sel_getName(_cmd));
	}
}

static void hook_xpc_client_auth_6(id self, SEL _cmd, void *a1, void *a2, void *a3, void *a4)
{
	rw_record_xpc_client(self);
	rw_log("unixnu_auth[appstored]: PaymentSheetXPCClient didAuthorizePayment(6) %s (self=%p)\n",
	    sel_getName(_cmd), (__bridge void *)self);
	IMP orig = rw_dyn_pay_lookup_orig(self, _cmd);
	if (orig != NULL) ((void (*)(id, SEL, void *, void *, void *, void *))orig)(self, _cmd, a1, a2, a3, a4);
	id del = nil, sh = nil;
	rw_spk_get_active_binding(&del, &sh);
	if (del != nil || sh != nil) {
		rw_schedule_appstored_checkmark_recovery(del, sh, sel_getName(_cmd));
	}
}

static id hook_xpc_client_auth_id_2(id self, SEL _cmd)
{
	rw_record_xpc_client(self);
	rw_log("unixnu_auth[appstored]: PaymentSheetXPCClient didAuthorizePayment@(2) %s (self=%p)\n",
	    sel_getName(_cmd), (__bridge void *)self);
	IMP orig = rw_dyn_pay_lookup_orig(self, _cmd);
	id res = orig != NULL ? ((id (*)(id, SEL))orig)(self, _cmd) : nil;
	id del = nil, sh = nil;
	rw_spk_get_active_binding(&del, &sh);
	return (del != nil || sh != nil) ? rw_arm_checkmark_on_auth_result(res, del, sh, sel_getName(_cmd)) : res;
}

static id hook_xpc_client_auth_id_3(id self, SEL _cmd, void *a1)
{
	rw_record_xpc_client(self);
	rw_log("unixnu_auth[appstored]: PaymentSheetXPCClient didAuthorizePayment@(3) %s (self=%p)\n",
	    sel_getName(_cmd), (__bridge void *)self);
	IMP orig = rw_dyn_pay_lookup_orig(self, _cmd);
	id res = orig != NULL ? ((id (*)(id, SEL, void *))orig)(self, _cmd, a1) : nil;
	id del = nil, sh = nil;
	rw_spk_get_active_binding(&del, &sh);
	return (del != nil || sh != nil) ? rw_arm_checkmark_on_auth_result(res, del, sh, sel_getName(_cmd)) : res;
}

static id hook_xpc_client_auth_id_4(id self, SEL _cmd, void *a1, void *a2)
{
	rw_record_xpc_client(self);
	rw_log("unixnu_auth[appstored]: PaymentSheetXPCClient didAuthorizePayment@(4) %s (self=%p)\n",
	    sel_getName(_cmd), (__bridge void *)self);
	IMP orig = rw_dyn_pay_lookup_orig(self, _cmd);
	id res = orig != NULL ? ((id (*)(id, SEL, void *, void *))orig)(self, _cmd, a1, a2) : nil;
	id del = nil, sh = nil;
	rw_spk_get_active_binding(&del, &sh);
	return (del != nil || sh != nil) ? rw_arm_checkmark_on_auth_result(res, del, sh, sel_getName(_cmd)) : res;
}

static id hook_xpc_client_auth_id_5(id self, SEL _cmd, void *a1, void *a2, void *a3)
{
	rw_record_xpc_client(self);
	rw_log("unixnu_auth[appstored]: PaymentSheetXPCClient didAuthorizePayment@(5) %s (self=%p)\n",
	    sel_getName(_cmd), (__bridge void *)self);
	IMP orig = rw_dyn_pay_lookup_orig(self, _cmd);
	id res = orig != NULL ? ((id (*)(id, SEL, void *, void *, void *))orig)(self, _cmd, a1, a2, a3) : nil;
	id del = nil, sh = nil;
	rw_spk_get_active_binding(&del, &sh);
	return (del != nil || sh != nil) ? rw_arm_checkmark_on_auth_result(res, del, sh, sel_getName(_cmd)) : res;
}

static id hook_xpc_client_auth_id_6(id self, SEL _cmd, void *a1, void *a2, void *a3, void *a4)
{
	rw_record_xpc_client(self);
	rw_log("unixnu_auth[appstored]: PaymentSheetXPCClient didAuthorizePayment@(6) %s (self=%p)\n",
	    sel_getName(_cmd), (__bridge void *)self);
	IMP orig = rw_dyn_pay_lookup_orig(self, _cmd);
	id res = orig != NULL ? ((id (*)(id, SEL, void *, void *, void *, void *))orig)(self, _cmd, a1, a2, a3, a4) : nil;
	id del = nil, sh = nil;
	rw_spk_get_active_binding(&del, &sh);
	return (del != nil || sh != nil) ? rw_arm_checkmark_on_auth_result(res, del, sh, sel_getName(_cmd)) : res;
}

static void hook_xpc_client_fin_2(id self, SEL _cmd)
{
	rw_record_xpc_client(self);
	rw_log("unixnu_auth[appstored]: PaymentSheetXPCClient didFinish(2) %s (self=%p)\n",
	    sel_getName(_cmd), (__bridge void *)self);
	rw_pending_sheet_mark_finished(NULL, NULL);
	IMP orig = rw_dyn_pay_lookup_orig(self, _cmd);
	if (orig != NULL) ((void (*)(id, SEL))orig)(self, _cmd);
}

static void hook_xpc_client_fin_3(id self, SEL _cmd, void *a1)
{
	rw_record_xpc_client(self);
	rw_log("unixnu_auth[appstored]: PaymentSheetXPCClient didFinish(3) %s (self=%p)\n",
	    sel_getName(_cmd), (__bridge void *)self);
	rw_pending_sheet_mark_finished(NULL, NULL);
	IMP orig = rw_dyn_pay_lookup_orig(self, _cmd);
	if (orig != NULL) ((void (*)(id, SEL, void *))orig)(self, _cmd, a1);
}

static void hook_xpc_client_fin_4(id self, SEL _cmd, void *a1, void *a2)
{
	rw_record_xpc_client(self);
	rw_log("unixnu_auth[appstored]: PaymentSheetXPCClient didFinish(4) %s (self=%p)\n",
	    sel_getName(_cmd), (__bridge void *)self);
	rw_pending_sheet_mark_finished(NULL, NULL);
	IMP orig = rw_dyn_pay_lookup_orig(self, _cmd);
	if (orig != NULL) ((void (*)(id, SEL, void *, void *))orig)(self, _cmd, a1, a2);
}

static void
rw_scan_and_hook_xpc_client_classes(void)
{
	static const char *const kPaySubs[] = {
		"payment", "sheet", "auth", "finish", "dismiss", "cancel", "complete", "delegate", "angel", "error", "result"
	};
	unsigned int ccnt = 0;
	Class *clist = objc_copyClassList(&ccnt);
	if (clist == NULL) {
		return;
	}
	for (unsigned int ci = 0; ci < ccnt; ci++) {
		Class xpcCls = clist[ci];
		const char *cname = class_getName(xpcCls);
		if (cname == NULL || strstr(cname, "PaymentSheetXPCClient") == NULL) {
			continue;
		}
		bool already = false;
		pthread_mutex_lock(&g_dyn_pay_mu);
		for (int i = 0; i < g_hooked_pay_class_cnt; i++) {
			if (g_hooked_pay_classes[i] == xpcCls) {
				already = true;
				break;
			}
		}
		if (!already && g_hooked_pay_class_cnt < (int)(sizeof(g_hooked_pay_classes) / sizeof(g_hooked_pay_classes[0]))) {
			g_hooked_pay_classes[g_hooked_pay_class_cnt++] = xpcCls;
		}
		pthread_mutex_unlock(&g_dyn_pay_mu);
		if (already) {
			continue;
		}
		rw_dump_objc_methods_matching(xpcCls, cname, kPaySubs,
		    sizeof(kPaySubs) / sizeof(kPaySubs[0]), 48);
		unsigned int mcnt = 0;
		Method *mlist = class_copyMethodList(xpcCls, &mcnt);
		for (unsigned int i = 0; i < mcnt && mlist != NULL; i++) {
			SEL sel = method_getName(mlist[i]);
			const char *sname = sel_getName(sel);
			if (sname == NULL) continue;
			unsigned int nargs = method_getNumberOfArguments(mlist[i]);
			if (!rw_method_has_gpr_only_args(mlist[i], nargs)) continue;
			char *rtype = method_copyReturnType(mlist[i]);
			bool is_void = (rtype != NULL && rtype[0] == 'v');
			bool is_id = (rtype != NULL && rtype[0] == '@');
			if (rtype != NULL) free(rtype);
			if (!is_void && !is_id) continue;
			if (strcasestr(sname, "Authorize") != NULL &&
			    strcasestr(sname, "Error") == NULL && strcasestr(sname, "Cancel") == NULL) {
				IMP h = NULL;
				if (is_void) {
					if (nargs == 2u) h = (IMP)hook_xpc_client_auth_2;
					else if (nargs == 3u) h = (IMP)hook_xpc_client_auth_3;
					else if (nargs == 4u) h = (IMP)hook_xpc_client_auth_4;
					else if (nargs == 5u) h = (IMP)hook_xpc_client_auth_5;
					else if (nargs == 6u) h = (IMP)hook_xpc_client_auth_6;
				} else if (is_id) {
					if (nargs == 2u) h = (IMP)hook_xpc_client_auth_id_2;
					else if (nargs == 3u) h = (IMP)hook_xpc_client_auth_id_3;
					else if (nargs == 4u) h = (IMP)hook_xpc_client_auth_id_4;
					else if (nargs == 5u) h = (IMP)hook_xpc_client_auth_id_5;
					else if (nargs == 6u) h = (IMP)hook_xpc_client_auth_id_6;
				}
				if (h != NULL && rw_dyn_pay_hook_method(xpcCls, mlist[i], h)) {
					rw_log("unixnu_auth[appstored]: hooked %s -[%s] (auth%s%u)\n",
					    cname, sname, is_id ? "@" : "", nargs);
				}
			} else if (is_void && (strcasestr(sname, "Finish") != NULL || strcasestr(sname, "Dismiss") != NULL ||
			    strcasestr(sname, "Cancel") != NULL)) {
				IMP h = NULL;
				if (nargs == 2u) h = (IMP)hook_xpc_client_fin_2;
				else if (nargs == 3u) h = (IMP)hook_xpc_client_fin_3;
				else if (nargs == 4u) h = (IMP)hook_xpc_client_fin_4;
				if (h != NULL && rw_dyn_pay_hook_method(xpcCls, mlist[i], h)) {
					bool is_cancel = (strcasestr(sname, "Cancel") != NULL);
					bool safe_direct_call = (nargs == 2u) ||
					    (nargs == 3u && rw_method_arg_is_nonblock_obj(mlist[i], 2u) &&
					     (strcasestr(sname, "Error") != NULL || strcasestr(sname, "Finish") != NULL));
					if (!is_cancel && safe_direct_call) {
						SEL curSel = __atomic_load_n(&g_xpc_client_did_finish_sel, __ATOMIC_ACQUIRE);
						unsigned int curNargs = __atomic_load_n(&g_xpc_client_did_finish_nargs, __ATOMIC_ACQUIRE);
						if (curSel == NULL || (nargs == 2u && curNargs != 2u)) {
							__atomic_store_n(&g_xpc_client_did_finish_nargs, nargs, __ATOMIC_RELEASE);
							__atomic_store_n(&g_xpc_client_did_finish_sel, sel, __ATOMIC_RELEASE);
						}
					}
					rw_log("unixnu_auth[appstored]: hooked %s -[%s] (fin%u)\n",
					    cname, sname, nargs);
				}
			}
		}
		if (mlist != NULL) free(mlist);
	}
	free(clist);
}

static void
rw_inspect_and_hook_payment_delegate_class(Class startCls)
{
	if (startCls == Nil) {
		return;
	}
	static const char *const kDelPaySubs[] = {
		"payment", "sheet", "auth", "finish", "dismiss", "cancel", "error", "result"
	};
	Class nsObjCls = [NSObject class];
	for (Class cls = startCls; cls != Nil && cls != nsObjCls; cls = class_getSuperclass(cls)) {
		bool already = false;
		pthread_mutex_lock(&g_dyn_pay_mu);
		for (int i = 0; i < g_hooked_pay_class_cnt; i++) {
			if (g_hooked_pay_classes[i] == cls) {
				already = true;
				break;
			}
		}
		if (!already && g_hooked_pay_class_cnt < (int)(sizeof(g_hooked_pay_classes) / sizeof(g_hooked_pay_classes[0]))) {
			g_hooked_pay_classes[g_hooked_pay_class_cnt++] = cls;
		}
		pthread_mutex_unlock(&g_dyn_pay_mu);
		if (already) {
			continue;
		}
		const char *cname = class_getName(cls);
		rw_dump_objc_methods_matching(cls, cname ? cname : "delegate", kDelPaySubs,
		    sizeof(kDelPaySubs) / sizeof(kDelPaySubs[0]), 40);
		unsigned int mcnt = 0;
		Method *mlist = class_copyMethodList(cls, &mcnt);
		int hooked = 0;
		for (int pass = 0; pass < 2 && mlist != NULL; pass++) {
			for (unsigned int i = 0; i < mcnt; i++) {
				SEL sel = method_getName(mlist[i]);
				const char *sname = sel_getName(sel);
				if (sname == NULL) continue;
				bool is_ps = (strncmp(sname, "paymentSheet", 12) == 0);
				if ((pass == 0 && !is_ps) || (pass == 1 && is_ps)) continue;
				char *rtype = method_copyReturnType(mlist[i]);
				bool is_void = (rtype != NULL && rtype[0] == 'v');
				bool is_id = (rtype != NULL && rtype[0] == '@');
				if (rtype != NULL) free(rtype);
				if (!is_void && !is_id) continue;
				unsigned int nargs = method_getNumberOfArguments(mlist[i]);
				if (!rw_method_has_gpr_only_args(mlist[i], nargs)) continue;
				if (strcasestr(sname, "AuthorizePayment") != NULL &&
				    strcasestr(sname, "Error") == NULL && strcasestr(sname, "Cancel") == NULL) {
					IMP h = NULL;
					if (is_void) {
						if (nargs == 3u) h = (IMP)hook_dyn_del_auth_3;
						else if (nargs == 4u) h = (IMP)hook_dyn_del_auth_4;
						else if (nargs == 5u) h = (IMP)hook_dyn_del_auth_5;
					} else if (is_id) {
						if (nargs == 3u) h = (IMP)hook_dyn_del_auth_id_3;
						else if (nargs == 4u) h = (IMP)hook_dyn_del_auth_id_4;
						else if (nargs == 5u) h = (IMP)hook_dyn_del_auth_id_5;
					}
					if (h != NULL && rw_dyn_pay_hook_method(cls, mlist[i], h)) {
						hooked++;
						rw_log("unixnu_auth[appstored]: hooked delegate -[%s %s] (auth%s%u)\n",
						    cname ? cname : "?", sname, is_id ? "@" : "", nargs);
					}
				} else if (is_void && (strcasestr(sname, "DidFinish") != NULL || strcasestr(sname, "didFinish") != NULL ||
				    strcasestr(sname, "DidCancel") != NULL || strcasestr(sname, "didCancel") != NULL)) {
					IMP h = NULL;
					if (nargs == 2u) h = (IMP)hook_dyn_del_fin_2;
					else if (nargs == 3u) h = (IMP)hook_dyn_del_fin_3;
					else if (nargs == 4u) h = (IMP)hook_dyn_del_fin_4;
					if (h != NULL && rw_dyn_pay_hook_method(cls, mlist[i], h)) {
						hooked++;
						bool is_err_or_cancel = (strcasestr(sname, "Error") != NULL || strcasestr(sname, "Cancel") != NULL);
						if (!is_err_or_cancel) {
							SEL curFin = __atomic_load_n(&g_ams_did_finish_sel, __ATOMIC_ACQUIRE);
							unsigned int curNargs = __atomic_load_n(&g_ams_did_finish_nargs, __ATOMIC_ACQUIRE);
							bool take = (curFin == NULL) ||
							    (nargs == 3u && curNargs != 3u) ||
							    (strcmp(sname, "paymentSheetDidFinish:") == 0);
							if (take) {
								__atomic_store_n(&g_ams_did_finish_nargs, nargs, __ATOMIC_RELEASE);
								__atomic_store_n(&g_ams_did_finish_sel, sel, __ATOMIC_RELEASE);
							}
						}
						rw_log("unixnu_auth[appstored]: hooked delegate -[%s %s] (fin%u)\n",
						    cname ? cname : "?", sname, nargs);
					}
				}
			}
		}
		if (mlist != NULL) free(mlist);
		if (hooked > 0) {
			SEL finSel = __atomic_load_n(&g_ams_did_finish_sel, __ATOMIC_ACQUIRE);
			rw_log("unixnu_auth[appstored]: delegate %s dynamic hooks armed (%d, finSel=%s)\n",
			    cname ? cname : "?", hooked, finSel ? sel_getName(finSel) : "none");
		}
	}
}

static void (*orig_spk_set_delegate)(id, SEL, id);
static void
hook_spk_set_delegate(id self, SEL _cmd, id delegate)
{
	void (*orig_fn)(id, SEL, id) = __atomic_load_n(&orig_spk_set_delegate, __ATOMIC_ACQUIRE);
	if (orig_fn != NULL) {
		orig_fn(self, _cmd, delegate);
	}
	rw_spk_record_binding(self, delegate);
	Class dcls = delegate != nil ? object_getClass(delegate) : Nil;
	rw_log("unixnu_auth[appstored]: SPKPaymentSheet setDelegate: sheet=%p delegate=%p (%s)\n",
	    (__bridge void *)self, (__bridge void *)delegate, dcls ? class_getName(dcls) : "nil");
	if (dcls != Nil) {
		rw_inspect_and_hook_payment_delegate_class(dcls);
	}
	if (delegate != nil) {
		rw_scan_and_hook_xpc_client_classes();
	}
}

static void (*orig_spk_dismiss_completion)(id, SEL, void (^)(void));
static void
hook_spk_dismiss_completion(id self, SEL _cmd, void (^completion)(void))
{
	bool is_native = (t_in_recovery_dismiss == 0);
	rw_log("unixnu_auth[appstored]: SPKPaymentSheet dismissWithCompletion: (self=%p native=%d hasComp=%d)\n",
	    (__bridge void *)self, is_native ? 1 : 0, completion != nil ? 1 : 0);
	if (is_native) {
		rw_pending_sheet_mark_finished((__bridge void *)self, NULL);
	}
	void (*orig_fn)(id, SEL, void (^)(void)) = __atomic_load_n(&orig_spk_dismiss_completion, __ATOMIC_ACQUIRE);
	if (orig_fn != NULL) {
		orig_fn(self, _cmd, completion);
	}
}

static void (*orig_spk_auth_3)(id, SEL, void *);
static void hook_spk_auth_3(id self, SEL _cmd, void *a1)
{
	rw_log("unixnu_auth[appstored]: SPK didAuthorizePayment(3) %s (self=%p)\n",
	    sel_getName(_cmd), (__bridge void *)self);
	void (*orig_fn)(id, SEL, void *) = __atomic_load_n(&orig_spk_auth_3, __ATOMIC_ACQUIRE);
	if (orig_fn != NULL) orig_fn(self, _cmd, a1);
	id del = nil, sh = nil;
	rw_spk_get_active_binding(&del, &sh);
	rw_schedule_appstored_checkmark_recovery(del, self, sel_getName(_cmd));
}

static void (*orig_spk_auth_4)(id, SEL, void *, void *);
static void hook_spk_auth_4(id self, SEL _cmd, void *a1, void *a2)
{
	rw_log("unixnu_auth[appstored]: SPK didAuthorizePayment(4) %s (self=%p)\n",
	    sel_getName(_cmd), (__bridge void *)self);
	void (*orig_fn)(id, SEL, void *, void *) = __atomic_load_n(&orig_spk_auth_4, __ATOMIC_ACQUIRE);
	if (orig_fn != NULL) orig_fn(self, _cmd, a1, a2);
	id del = nil, sh = nil;
	rw_spk_get_active_binding(&del, &sh);
	rw_schedule_appstored_checkmark_recovery(del, self, sel_getName(_cmd));
}

static void (*orig_spk_auth_5)(id, SEL, void *, void *, void *);
static void hook_spk_auth_5(id self, SEL _cmd, void *a1, void *a2, void *a3)
{
	rw_log("unixnu_auth[appstored]: SPK didAuthorizePayment(5) %s (self=%p)\n",
	    sel_getName(_cmd), (__bridge void *)self);
	void (*orig_fn)(id, SEL, void *, void *, void *) = __atomic_load_n(&orig_spk_auth_5, __ATOMIC_ACQUIRE);
	if (orig_fn != NULL) orig_fn(self, _cmd, a1, a2, a3);
	id del = nil, sh = nil;
	rw_spk_get_active_binding(&del, &sh);
	rw_schedule_appstored_checkmark_recovery(del, self, sel_getName(_cmd));
}

static void (*orig_spk_auth_6)(id, SEL, void *, void *, void *, void *);
static void hook_spk_auth_6(id self, SEL _cmd, void *a1, void *a2, void *a3, void *a4)
{
	rw_log("unixnu_auth[appstored]: SPK didAuthorizePayment(6) %s (self=%p)\n",
	    sel_getName(_cmd), (__bridge void *)self);
	void (*orig_fn)(id, SEL, void *, void *, void *, void *) = __atomic_load_n(&orig_spk_auth_6, __ATOMIC_ACQUIRE);
	if (orig_fn != NULL) orig_fn(self, _cmd, a1, a2, a3, a4);
	id del = nil, sh = nil;
	rw_spk_get_active_binding(&del, &sh);
	rw_schedule_appstored_checkmark_recovery(del, self, sel_getName(_cmd));
}

static void (*orig_spk_did_finish)(id, SEL, id);
static void
hook_spk_did_finish(id self, SEL _cmd, id arg)
{
	rw_log("unixnu_auth[%s]: SPKPaymentSheet %s (self=%p arg=%p)\n",
	    g_proc, sel_getName(_cmd), (__bridge void *)self, (__bridge void *)arg);
	rw_pending_sheet_mark_finished((__bridge void *)self, (__bridge void *)arg);
	void (*orig_fn)(id, SEL, id) = __atomic_load_n(&orig_spk_did_finish, __ATOMIC_ACQUIRE);
	if (orig_fn != NULL) {
		orig_fn(self, _cmd, arg);
	}
}

static void (*orig_psvc_dismiss)(id, SEL, BOOL, void (^)(void));
static void
hook_psvc_dismiss(id self, SEL _cmd, BOOL animated, void (^completion)(void))
{
	rw_log("unixnu_auth[ServicesPaymentAngel]: PaymentSheetViewController dismissViewControllerAnimated:%d\n",
	    animated ? 1 : 0);
	void (*orig_fn)(id, SEL, BOOL, void (^)(void)) = __atomic_load_n(&orig_psvc_dismiss, __ATOMIC_ACQUIRE);
	if (orig_fn != NULL) {
		orig_fn(self, _cmd, animated, completion);
	}
}

/*
 * Preferences StorageData.framework (STStorageDiskMonitor / STStorageSpace)
 * ivar + method hooks (Wave 12): fixes intra-DSC MGCopyAnswer("DiskUsage")
 * returning 7GB rootfs and causing -73.69GB of 7GB used.
 */
static void
rw_dump_objc_class_layout_once(Class cls, const char *label)
{
	if (cls == Nil) {
		return;
	}
	static Class dumped_cls[8];
	static int dumped_cnt = 0;
	for (int i = 0; i < dumped_cnt; i++) {
		if (dumped_cls[i] == cls) {
			return;
		}
	}
	if (dumped_cnt < 8) {
		dumped_cls[dumped_cnt++] = cls;
	}
	const char *cname = label ? label : class_getName(cls);
	unsigned int icnt = 0;
	Ivar *ivars = class_copyIvarList(cls, &icnt);
	for (unsigned int i = 0; i < icnt && i < 40u; i++) {
		const char *iname = ivar_getName(ivars[i]);
		const char *itype = ivar_getTypeEncoding(ivars[i]);
		ptrdiff_t off = ivar_getOffset(ivars[i]);
		rw_log("unixnu_auth[Preferences]: %s ivar[%u] %s type=%s off=%ld\n",
		    cname ? cname : "?", i, iname ? iname : "?", itype ? itype : "?", (long)off);
	}
	if (ivars != NULL) free(ivars);
	unsigned int mcnt = 0;
	Method *mlist = class_copyMethodList(cls, &mcnt);
	for (unsigned int i = 0; i < mcnt && i < 40u; i++) {
		SEL sel = method_getName(mlist[i]);
		const char *enc = method_getTypeEncoding(mlist[i]);
		rw_log("unixnu_auth[Preferences]: %s -[%s] enc=%s\n",
		    cname ? cname : "?", sel ? sel_getName(sel) : "?", enc ? enc : "?");
	}
	if (mlist != NULL) free(mlist);
	Class metaCls = object_getClass((id)cls);
	if (metaCls != Nil) {
		unsigned int cmcnt = 0;
		Method *cmlist = class_copyMethodList(metaCls, &cmcnt);
		for (unsigned int i = 0; i < cmcnt && i < 40u; i++) {
			SEL sel = method_getName(cmlist[i]);
			const char *enc = method_getTypeEncoding(cmlist[i]);
			rw_log("unixnu_auth[Preferences]: %s +[%s] enc=%s\n",
			    cname ? cname : "?", sel ? sel_getName(sel) : "?", enc ? enc : "?");
		}
		if (cmlist != NULL) free(cmlist);
	}
}

static void
rw_fix_storage_space_ivars(id space)
{
	if (space == nil) {
		return;
	}
	unsigned long long fixed = rw_compute_fixed_total_disk_cap();
	if (fixed < 20000000000ULL) {
		return;
	}
	int64_t *totalPtr = NULL;
	int64_t *usedPtr = NULL;
	int64_t *availPtr = NULL;
	int64_t *freePtr = NULL;
	Class nsObjCls = [NSObject class];
	for (Class cls = object_getClass(space); cls != Nil && cls != nsObjCls; cls = class_getSuperclass(cls)) {
		unsigned int icnt = 0;
		Ivar *ivars = class_copyIvarList(cls, &icnt);
		for (unsigned int i = 0; i < icnt && ivars != NULL; i++) {
			const char *iname = ivar_getName(ivars[i]);
			const char *itype = ivar_getTypeEncoding(ivars[i]);
			if (iname == NULL || itype == NULL || (itype[0] != 'q' && itype[0] != 'Q')) {
				continue;
			}
			int64_t *ptr = (int64_t *)((uint8_t *)(__bridge void *)space + ivar_getOffset(ivars[i]));
			if (totalPtr == NULL && (strstr(iname, "total") != NULL || strstr(iname, "Total") != NULL)) {
				totalPtr = ptr;
			} else if (usedPtr == NULL && (strstr(iname, "used") != NULL || strstr(iname, "Used") != NULL)) {
				usedPtr = ptr;
			} else if (availPtr == NULL && (strstr(iname, "avail") != NULL || strstr(iname, "Avail") != NULL)) {
				availPtr = ptr;
			} else if (freePtr == NULL && (strstr(iname, "free") != NULL || strstr(iname, "Free") != NULL)) {
				freePtr = ptr;
			}
		}
		if (ivars != NULL) free(ivars);
	}
	int64_t oldTotal = totalPtr != NULL ? *totalPtr : 0LL;
	int64_t oldUsed = usedPtr != NULL ? *usedPtr : 0LL;
	int64_t oldAvail = availPtr != NULL ? *availPtr : 0LL;
	int64_t oldFree = freePtr != NULL ? *freePtr : 0LL;
	bool badTotal = (totalPtr != NULL && oldTotal > 0LL && oldTotal < 20000000000LL);
	bool badUsed = (usedPtr != NULL && oldUsed < 0LL);
	if (!badTotal && !badUsed) {
		return;
	}
	if (totalPtr != NULL && oldTotal < 20000000000LL) {
		*totalPtr = (int64_t)fixed;
	}
	int64_t newTotal = totalPtr != NULL ? *totalPtr : (int64_t)fixed;
	int64_t availForUsed = (availPtr != NULL && oldAvail > 0LL) ? oldAvail : (freePtr != NULL && oldFree > 0LL ? oldFree : 0LL);
	int64_t newUsed = oldUsed;
	if (usedPtr != NULL && (oldUsed < 0LL || oldUsed > newTotal)) {
		newUsed = newTotal - availForUsed;
		if (newUsed < 0LL) newUsed = 0LL;
		*usedPtr = newUsed;
	}
	if (__atomic_fetch_add(&g_disk_usage_fix_log_cnt, 1, __ATOMIC_RELAXED) < 8) {
		rw_log("unixnu_auth[Preferences]: STStorageSpace ivars total=%lld->%lld avail=%lld free=%lld used=%lld->%lld\n",
		    oldTotal, newTotal, oldAvail, oldFree, oldUsed, newUsed);
	}
}

static void
rw_fix_storage_monitor_ivars(id mon)
{
	if (mon == nil) {
		return;
	}
	unsigned long long fixed = rw_compute_fixed_total_disk_cap();
	if (fixed < 20000000000ULL) {
		return;
	}
	Class spaceCls = objc_getClass("STStorageSpace");
	Class nsObjCls = [NSObject class];
	for (Class cls = object_getClass(mon); cls != Nil && cls != nsObjCls; cls = class_getSuperclass(cls)) {
		unsigned int icnt = 0;
		Ivar *ivars = class_copyIvarList(cls, &icnt);
		for (unsigned int i = 0; i < icnt && ivars != NULL; i++) {
			const char *iname = ivar_getName(ivars[i]);
			const char *itype = ivar_getTypeEncoding(ivars[i]);
			if (iname == NULL || itype == NULL) {
				continue;
			}
			if ((itype[0] == 'q' || itype[0] == 'Q') &&
			    (strcasestr(iname, "deviceSize") != NULL || strcasestr(iname, "total") != NULL ||
			     strcasestr(iname, "diskSize") != NULL || strcasestr(iname, "capacity") != NULL)) {
				int64_t *ptr = (int64_t *)((uint8_t *)(__bridge void *)mon + ivar_getOffset(ivars[i]));
				int64_t oldv = *ptr;
				if (oldv > 0LL && oldv < 20000000000LL) {
					*ptr = (int64_t)fixed;
					if (__atomic_fetch_add(&g_disk_usage_fix_log_cnt, 1, __ATOMIC_RELAXED) < 8) {
						rw_log("unixnu_auth[Preferences]: STStorageDiskMonitor ivar %s %lld -> %llu\n",
						    iname, oldv, fixed);
					}
				}
			} else if (itype[0] == '@' && spaceCls != Nil) {
				id child = object_getIvar(mon, ivars[i]);
				if (child != nil && [child isKindOfClass:spaceCls]) {
					rw_fix_storage_space_ivars(child);
				}
			}
		}
		if (ivars != NULL) free(ivars);
	}
}

static rw_objc_init_fn_t orig_st_mon_init = NULL;
static id __attribute__((ns_returns_retained))
hook_st_mon_init(__attribute__((ns_consumed)) id self, SEL _cmd)
{
	rw_objc_init_fn_t orig_fn = __atomic_load_n(&orig_st_mon_init, __ATOMIC_ACQUIRE);
	id r = orig_fn != NULL ? orig_fn(self, _cmd) : self;
	if (r != nil) {
		rw_fix_storage_monitor_ivars(r);
	}
	return r;
}

struct rw_st_void0_entry {
	SEL sel;
	void (*orig)(id, SEL);
};
static struct rw_st_void0_entry g_st_mon_void0_hooks[12];
static volatile int g_st_mon_void0_cnt = 0;

static void
hook_st_mon_void0(id self, SEL _cmd)
{
	rw_fix_storage_monitor_ivars(self);
	int cnt = __atomic_load_n(&g_st_mon_void0_cnt, __ATOMIC_ACQUIRE);
	void (*orig_fn)(id, SEL) = NULL;
	for (int i = 0; i < cnt; i++) {
		if (g_st_mon_void0_hooks[i].sel == _cmd) {
			orig_fn = g_st_mon_void0_hooks[i].orig;
			break;
		}
	}
	if (orig_fn != NULL) {
		orig_fn(self, _cmd);
	}
	rw_fix_storage_monitor_ivars(self);
}

static id (*orig_st_mon_storage_space)(id, SEL);
static id
hook_st_mon_storage_space(id self, SEL _cmd)
{
	id (*orig_fn)(id, SEL) = __atomic_load_n(&orig_st_mon_storage_space, __ATOMIC_ACQUIRE);
	id res = orig_fn != NULL ? orig_fn(self, _cmd) : nil;
	if (res != nil) {
		rw_fix_storage_space_ivars(res);
	}
	return res;
}

static long long (*orig_st_device_size)(id, SEL);
static long long
hook_st_device_size(id self, SEL _cmd)
{
	rw_fix_storage_monitor_ivars(self);
	long long (*orig_fn)(id, SEL) = __atomic_load_n(&orig_st_device_size, __ATOMIC_ACQUIRE);
	long long sz = orig_fn != NULL ? orig_fn(self, _cmd) : 0LL;
	if (sz > 0LL && sz < 20000000000LL) {
		unsigned long long fixed = rw_compute_fixed_total_disk_cap();
		if (fixed > (unsigned long long)sz) {
			if (__atomic_fetch_add(&g_disk_usage_fix_log_cnt, 1, __ATOMIC_RELAXED) < 8) {
				rw_log("unixnu_auth[Preferences]: STStorageDiskMonitor deviceSize %lld -> %llu\n", sz, fixed);
			}
			return (long long)fixed;
		}
	}
	return sz;
}

static long long (*orig_st_space_total_bytes)(id, SEL);
static long long
hook_st_space_total_bytes(id self, SEL _cmd)
{
	rw_fix_storage_space_ivars(self);
	long long (*orig_fn)(id, SEL) = __atomic_load_n(&orig_st_space_total_bytes, __ATOMIC_ACQUIRE);
	long long sz = orig_fn != NULL ? orig_fn(self, _cmd) : 0LL;
	if (sz > 0LL && sz < 20000000000LL) {
		unsigned long long fixed = rw_compute_fixed_total_disk_cap();
		if (fixed > (unsigned long long)sz) {
			if (__atomic_fetch_add(&g_disk_usage_fix_log_cnt, 1, __ATOMIC_RELAXED) < 8) {
				rw_log("unixnu_auth[Preferences]: STStorageSpace totalBytes %lld -> %llu\n", sz, fixed);
			}
			return (long long)fixed;
		}
	}
	return sz;
}

static long long (*orig_st_space_used_bytes)(id, SEL);
static long long
hook_st_space_used_bytes(id self, SEL _cmd)
{
	rw_fix_storage_space_ivars(self);
	long long (*orig_fn)(id, SEL) = __atomic_load_n(&orig_st_space_used_bytes, __ATOMIC_ACQUIRE);
	long long sz = orig_fn != NULL ? orig_fn(self, _cmd) : 0LL;
	if (sz < 0LL) {
		if (__atomic_fetch_add(&g_disk_usage_fix_log_cnt, 1, __ATOMIC_RELAXED) < 8) {
			rw_log("unixnu_auth[Preferences]: STStorageSpace usedBytes clamped %lld -> 0\n", sz);
		}
		return 0LL;
	}
	return sz;
}

static long long (*orig_st_space_avail_bytes)(id, SEL);
static long long
hook_st_space_avail_bytes(id self, SEL _cmd)
{
	rw_fix_storage_space_ivars(self);
	long long (*orig_fn)(id, SEL) = __atomic_load_n(&orig_st_space_avail_bytes, __ATOMIC_ACQUIRE);
	return orig_fn != NULL ? orig_fn(self, _cmd) : 0LL;
}

static long long (*orig_st_space_free_bytes)(id, SEL);
static long long
hook_st_space_free_bytes(id self, SEL _cmd)
{
	rw_fix_storage_space_ivars(self);
	long long (*orig_fn)(id, SEL) = __atomic_load_n(&orig_st_space_free_bytes, __ATOMIC_ACQUIRE);
	return orig_fn != NULL ? orig_fn(self, _cmd) : 0LL;
}

static unsigned long long
rw_fs_used_bytes(const char *path)
{
	struct statfs st;
	if (path == NULL || statfs(path, &st) != 0 || st.f_bsize == 0 || st.f_blocks < st.f_bfree) {
		return 0ULL;
	}
	return (unsigned long long)(st.f_blocks - st.f_bfree) * (unsigned long long)st.f_bsize;
}

static bool
rw_sa_app_size_read(id appSize, unsigned long long *outFixed, unsigned long long *outData)
{
	if (appSize == nil) {
		return false;
	}
	SEL sFixed = sel_registerName("fixedSize");
	SEL sData = sel_registerName("dataSize");
	if (![appSize respondsToSelector:sFixed] || ![appSize respondsToSelector:sData]) {
		return false;
	}
	unsigned long long f = ((unsigned long long (*)(id, SEL))objc_msgSend)(appSize, sFixed);
	unsigned long long d = ((unsigned long long (*)(id, SEL))objc_msgSend)(appSize, sData);
	if (outFixed != NULL) *outFixed = f;
	if (outData != NULL) *outData = d;
	return true;
}

static bool
rw_sa_app_size_write(id appSize, unsigned long long fixedSz, unsigned long long dataSz)
{
	if (appSize == nil) {
		return false;
	}
	SEL sSetFixed = sel_registerName("setFixedSize:");
	SEL sSetData = sel_registerName("setDataSize:");
	if (![appSize respondsToSelector:sSetFixed] || ![appSize respondsToSelector:sSetData]) {
		return false;
	}
	((void (*)(id, SEL, unsigned long long))objc_msgSend)(appSize, sSetFixed, fixedSz);
	((void (*)(id, SEL, unsigned long long))objc_msgSend)(appSize, sSetData, dataSz);
	return true;
}

static bool
rw_sa_key_contains(id key, const char *needle)
{
	if (key == nil || needle == NULL) {
		return false;
	}
	if ([key isKindOfClass:[NSString class]]) {
		const char *s = [(NSString *)key UTF8String];
		return s != NULL && strstr(s, needle) != NULL;
	}
	if ([key isKindOfClass:[NSSet class]]) {
		for (id elem in (NSSet *)key) {
			if ([elem isKindOfClass:[NSString class]]) {
				const char *s = [(NSString *)elem UTF8String];
				if (s != NULL && strstr(s, needle) != NULL) {
					return true;
				}
			}
		}
	}
	return false;
}

static unsigned long long
rw_dir_disk_bytes(const char *path, int maxDepth, size_t *budget)
{
	if (path == NULL || *path == '\0' || maxDepth < 0 || budget == NULL || *budget == 0) {
		return 0ULL;
	}
	DIR *d = opendir(path);
	if (d == NULL) {
		return 0ULL;
	}
	int dfd = dirfd(d);
	unsigned long long total = 0ULL;
	struct dirent *ent = NULL;
	while (*budget > 0 && (ent = readdir(d)) != NULL) {
		const char *name = ent->d_name;
		if (name[0] == '.' && (name[1] == '\0' || (name[1] == '.' && name[2] == '\0'))) {
			continue;
		}
		(*budget)--;
		struct stat st;
		if (fstatat(dfd, name, &st, AT_SYMLINK_NOFOLLOW) != 0) {
			continue;
		}
		if (S_ISLNK(st.st_mode)) {
			continue;
		}
		if (S_ISREG(st.st_mode)) {
			unsigned long long sz = st.st_blocks > 0
			    ? (unsigned long long)st.st_blocks * 512ULL
			    : (unsigned long long)st.st_size;
			total += sz;
		} else if (S_ISDIR(st.st_mode) && maxDepth > 0) {
			char child[1024];
			int n = snprintf(child, sizeof(child), "%s/%s", path, name);
			if (n > 0 && (size_t)n < sizeof(child)) {
				total += rw_dir_disk_bytes(child, maxDepth - 1, budget);
			}
		}
	}
	closedir(d);
	return total;
}

static bool
rw_is_core_media_bundle(NSString *bid)
{
	static const char *const kCore[] = {
		"com.apple.mobileslideshow",
		"com.apple.MobileSMS",
		"com.apple.mobilemail",
		"com.apple.iBooks",
		"com.apple.Music",
		"com.apple.podcasts",
		"com.apple.tv",
		"com.apple.DocumentsApp",
		"com.apple.VoiceMemos",
		"com.apple.mobilesafari",
	};
	const char *s = [bid UTF8String];
	if (s == NULL) return false;
	for (size_t i = 0; i < sizeof(kCore) / sizeof(kCore[0]); i++) {
		if (strcmp(s, kCore[i]) == 0) return true;
	}
	return false;
}

static unsigned long long
rw_extra_media_bytes_for_bundle(NSString *bid, size_t *budget)
{
	const char *s = [bid UTF8String];
	if (s == NULL) return 0ULL;
	if (strcmp(s, "com.apple.mobileslideshow") == 0) {
		return rw_dir_disk_bytes("/private/var/mobile/Media/DCIM", 10, budget) +
		    rw_dir_disk_bytes("/private/var/mobile/Media/PhotoData", 10, budget);
	}
	if (strcmp(s, "com.apple.MobileSMS") == 0) {
		return rw_dir_disk_bytes("/private/var/mobile/Library/SMS", 10, budget);
	}
	if (strcmp(s, "com.apple.mobilemail") == 0) {
		return rw_dir_disk_bytes("/private/var/mobile/Library/Mail", 10, budget);
	}
	if (strcmp(s, "com.apple.iBooks") == 0) {
		return rw_dir_disk_bytes("/private/var/mobile/Media/Books", 10, budget);
	}
	if (strcmp(s, "com.apple.Music") == 0) {
		return rw_dir_disk_bytes("/private/var/mobile/Media/iTunes_Control/Music", 10, budget) +
		    rw_dir_disk_bytes("/private/var/mobile/Media/Purchases", 10, budget);
	}
	if (strcmp(s, "com.apple.VoiceMemos") == 0) {
		return rw_dir_disk_bytes("/private/var/mobile/Media/Recordings", 10, budget);
	}
	if (strcmp(s, "com.apple.DocumentsApp") == 0) {
		return rw_dir_disk_bytes("/private/var/mobile/Media/Downloads", 10, budget);
	}
	return 0ULL;
}

static pthread_mutex_t g_sa_scan_mu = PTHREAD_MUTEX_INITIALIZER;
static NSDictionary *g_sa_scan_cache = nil;
static int64_t g_sa_scan_ts_sec = 0;

static NSDictionary *
rw_scan_installed_apps_disk_usage(void)
{
	struct timespec ts;
	int64_t nowSec = (clock_gettime(CLOCK_MONOTONIC, &ts) == 0) ? (int64_t)ts.tv_sec : 0;
	pthread_mutex_lock(&g_sa_scan_mu);
	if (g_sa_scan_cache != nil && nowSec > 0 && (nowSec - g_sa_scan_ts_sec) < 15) {
		NSDictionary *cached = g_sa_scan_cache;
		pthread_mutex_unlock(&g_sa_scan_mu);
		return cached;
	}
	pthread_mutex_unlock(&g_sa_scan_mu);

	Class recCls = objc_getClass("LSApplicationRecord");
	SEL sEnum = sel_registerName("enumeratorWithOptions:");
	if (recCls == Nil || ![recCls respondsToSelector:sEnum]) {
		return nil;
	}
	id enumerator = ((id (*)(Class, SEL, unsigned long long))objc_msgSend)(recCls, sEnum, 0ULL);
	if (enumerator == nil) {
		return nil;
	}

	SEL sBid = sel_registerName("bundleIdentifier");
	SEL sUrl = sel_registerName("URL");
	SEL sDataUrl = sel_registerName("dataContainerURL");
	SEL sGrpUrls = sel_registerName("groupContainerURLs");
	SEL sAppTags = sel_registerName("appTags");
	SEL sIsPlace = sel_registerName("isPlaceholder");

	NSMutableDictionary *out = [NSMutableDictionary dictionary];
	NSMutableSet *seenGroups = [NSMutableSet set];
	size_t budget = 250000u;

	for (id rec in (id<NSFastEnumeration>)enumerator) {
		if (budget == 0) break;
		if (![rec respondsToSelector:sBid]) continue;
		NSString *bid = ((id (*)(id, SEL))objc_msgSend)(rec, sBid);
		if (![bid isKindOfClass:[NSString class]] || [bid length] == 0) continue;
		if ([rec respondsToSelector:sIsPlace] && ((bool (*)(id, SEL))objc_msgSend)(rec, sIsPlace)) {
			continue;
		}
		bool coreMedia = rw_is_core_media_bundle(bid);
		if (!coreMedia && [rec respondsToSelector:sAppTags]) {
			id tags = ((id (*)(id, SEL))objc_msgSend)(rec, sAppTags);
			if ([tags isKindOfClass:[NSArray class]] && [(NSArray *)tags containsObject:@"hidden"]) {
				continue;
			}
		}
		unsigned long long fixedBytes = 0ULL;
		bool bundleOnVar = false;
		if ([rec respondsToSelector:sUrl]) {
			NSURL *burl = ((id (*)(id, SEL))objc_msgSend)(rec, sUrl);
			if ([burl isKindOfClass:[NSURL class]]) {
				NSString *bp = [burl path];
				if ([bp isKindOfClass:[NSString class]] && [bp length] > 1) {
					const char *cbp = [bp UTF8String];
					if (cbp != NULL) {
						bundleOnVar = (strncmp(cbp, "/private/var/", 13) == 0 || strncmp(cbp, "/var/", 5) == 0);
						fixedBytes = rw_dir_disk_bytes(cbp, 14, &budget);
					}
				}
			}
		}
		unsigned long long dataBytes = 0ULL;
		if ([rec respondsToSelector:sDataUrl]) {
			NSURL *durl = ((id (*)(id, SEL))objc_msgSend)(rec, sDataUrl);
			if ([durl isKindOfClass:[NSURL class]]) {
				NSString *dp = [durl path];
				if ([dp isKindOfClass:[NSString class]] && [dp length] > 1) {
					const char *cdp = [dp UTF8String];
					if (cdp != NULL) {
						dataBytes += rw_dir_disk_bytes(cdp, 14, &budget);
					}
				}
			}
		}
		if ([rec respondsToSelector:sGrpUrls]) {
			id gdict = ((id (*)(id, SEL))objc_msgSend)(rec, sGrpUrls);
			if ([gdict isKindOfClass:[NSDictionary class]]) {
				for (id gk in (NSDictionary *)gdict) {
					NSURL *gurl = ((NSDictionary *)gdict)[gk];
					if (![gurl isKindOfClass:[NSURL class]]) continue;
					NSString *gp = [gurl path];
					if (![gp isKindOfClass:[NSString class]] || [gp length] <= 1) continue;
					if ([seenGroups containsObject:gp]) continue;
					[seenGroups addObject:gp];
					const char *cgp = [gp UTF8String];
					if (cgp != NULL) {
						dataBytes += rw_dir_disk_bytes(cgp, 12, &budget);
					}
				}
			}
		}
		dataBytes += rw_extra_media_bytes_for_bundle(bid, &budget);
		if (fixedBytes + dataBytes > 0ULL) {
			out[bid] = @[ @(fixedBytes), @(dataBytes), @(bundleOnVar ? 1 : 0) ];
		}
	}

	NSDictionary *snap = [out copy];
	pthread_mutex_lock(&g_sa_scan_mu);
	g_sa_scan_cache = snap;
	g_sa_scan_ts_sec = nowSec;
	pthread_mutex_unlock(&g_sa_scan_mu);
	return snap;
}

static void
rw_fix_sa_results_ivars(id res, bool scanDisk)
{
	if (res == nil) {
		return;
	}
	unsigned long long fixed = rw_compute_fixed_total_disk_cap();
	id systemApp = nil;
	id systemDataApp = nil;
	id appDataObj = nil;
	id zeroSizeAppsObj = nil;
	Ivar appDataIvar = NULL;
	Ivar swuDetailsIvar = NULL;
	unsigned long long diskUsed = 0ULL;
	unsigned long long totalPurgeable = 0ULL;
	int64_t *rawSysDataPtr = NULL;
	Class nsObjCls = [NSObject class];
	for (Class cls = object_getClass(res); cls != Nil && cls != nsObjCls; cls = class_getSuperclass(cls)) {
		unsigned int icnt = 0;
		Ivar *ivars = class_copyIvarList(cls, &icnt);
		for (unsigned int i = 0; i < icnt && ivars != NULL; i++) {
			const char *iname = ivar_getName(ivars[i]);
			const char *itype = ivar_getTypeEncoding(ivars[i]);
			if (iname == NULL || itype == NULL) {
				continue;
			}
			if (itype[0] == 'q' || itype[0] == 'Q') {
				int64_t *ptr = (int64_t *)((uint8_t *)(__bridge void *)res + ivar_getOffset(ivars[i]));
				if (strcmp(iname, "_diskCapacity") == 0) {
					int64_t oldv = *ptr;
					if (fixed >= 20000000000ULL && oldv > 0LL && oldv < 20000000000LL) {
						*ptr = (int64_t)fixed;
						if (__atomic_fetch_add(&g_disk_usage_fix_log_cnt, 1, __ATOMIC_RELAXED) < 16) {
							rw_log("unixnu_auth[%s]: SAAppSizerResults _diskCapacity %lld -> %llu\n",
							    g_proc, oldv, fixed);
						}
					}
				} else if (strcmp(iname, "_diskUsed") == 0) {
					diskUsed = *(uint64_t *)ptr;
				} else if (strcmp(iname, "_totalPurgeableDataSize") == 0) {
					totalPurgeable = *(uint64_t *)ptr;
				} else if (strcmp(iname, "_rawSystemDataSize") == 0) {
					rawSysDataPtr = ptr;
				}
			} else if (itype[0] == '@') {
				if (strcmp(iname, "_systemApp") == 0) {
					systemApp = object_getIvar(res, ivars[i]);
				} else if (strcmp(iname, "_systemDataApp") == 0) {
					systemDataApp = object_getIvar(res, ivars[i]);
				} else if (strcmp(iname, "_appData") == 0) {
					appDataObj = object_getIvar(res, ivars[i]);
					appDataIvar = ivars[i];
				} else if (strcmp(iname, "_softwareUpdateDetails") == 0) {
					swuDetailsIvar = ivars[i];
				} else if (strcmp(iname, "_zeroSizeApps") == 0) {
					zeroSizeAppsObj = object_getIvar(res, ivars[i]);
				}
			}
		}
		if (ivars != NULL) free(ivars);
	}

	unsigned long long rootUsed = rw_fs_used_bytes("/");
	unsigned long long varUsed = rw_fs_used_bytes("/private/var");
	bool mutated = false;

	/* 1. Fix iPadOS 0 KB: spaceattributiond fails on missing /private/preboot volume and drops / used size. */
	unsigned long long sysFixed = 0ULL, sysData = 0ULL;
	unsigned long long effectiveSysBytes = 0ULL;
	if (systemApp != nil && rw_sa_app_size_read(systemApp, &sysFixed, &sysData)) {
		effectiveSysBytes = sysFixed + sysData;
		if (effectiveSysBytes == 0ULL && rootUsed > 0ULL) {
			if (rw_sa_app_size_write(systemApp, rootUsed, 0ULL)) {
				effectiveSysBytes = rootUsed;
				mutated = true;
				if (__atomic_fetch_add(&g_disk_usage_fix_log_cnt, 1, __ATOMIC_RELAXED) < 16) {
					rw_log("unixnu_auth[%s]: SAAppSizerResults _systemApp (iPadOS) 0 -> %llu\n", g_proc, rootUsed);
				}
			}
		}
	}

	/* 2. Remove bogus whole-volume SoftwareUpdate entry (>=80% of /private/var) and inspect existing apps. */
	unsigned long long existingVisibleAppBytes = 0ULL;
	bool appDataUsesStringKeys = false;
	NSMutableDictionary *mutAppData = nil;
	if (appDataObj != nil && [appDataObj isKindOfClass:[NSDictionary class]]) {
		NSDictionary *appDict = (NSDictionary *)appDataObj;
		NSMutableArray *keysToRemove = nil;
		for (id k in appDict) {
			if ([k isKindOfClass:[NSString class]]) {
				appDataUsesStringKeys = true;
			}
			id szObj = appDict[k];
			unsigned long long af = 0ULL, ad = 0ULL;
			if (!rw_sa_app_size_read(szObj, &af, &ad)) {
				continue;
			}
			unsigned long long tot = af + ad;
			if (rw_sa_key_contains(k, "SoftwareUpdate")) {
				if (varUsed > 0ULL && tot >= (varUsed * 80ULL) / 100ULL) {
					(void)rw_sa_app_size_write(szObj, 0ULL, 0ULL);
					if (keysToRemove == nil) keysToRemove = [NSMutableArray array];
					[keysToRemove addObject:k];
					if (swuDetailsIvar != NULL) {
						object_setIvar(res, swuDetailsIvar, @{});
					}
					mutated = true;
					if (__atomic_fetch_add(&g_disk_usage_fix_log_cnt, 1, __ATOMIC_RELAXED) < 16) {
						rw_log("unixnu_auth[%s]: SAAppSizerResults removed bogus SWU volume size %llu\n", g_proc, tot);
					}
				}
				continue;
			}
			if (rw_sa_key_contains(k, "fakeapp.System")) {
				if (!rw_sa_key_contains(k, "SystemData") && tot == 0ULL && effectiveSysBytes > 0ULL) {
					(void)rw_sa_app_size_write(szObj, effectiveSysBytes, 0ULL);
					mutated = true;
				}
				continue;
			}
			if (rw_sa_key_contains(k, "SystemData")) {
				continue;
			}
			existingVisibleAppBytes += tot;
		}
		if (keysToRemove != nil && [keysToRemove count] > 0) {
			mutAppData = [appDict mutableCopy];
			[mutAppData removeObjectsForKeys:keysToRemove];
		}
	}

	/* 3. When running as root in spaceattributiond and APFSIOC_DIR_STATS_OP left apps at 0 KB,
	 *    populate real per-app and media sizes directly from LSApplicationRecord + fstatat walk. */
	unsigned long long varAccountedAppBytes = existingVisibleAppBytes;
	if (scanDisk && existingVisibleAppBytes == 0ULL) {
		NSDictionary *scanned = rw_scan_installed_apps_disk_usage();
		Class saSizeCls = objc_getClass("SAAppSize");
		if (scanned != nil && [scanned count] > 0 && saSizeCls != Nil) {
			if (mutAppData == nil) {
				mutAppData = (appDataObj != nil && [appDataObj isKindOfClass:[NSDictionary class]])
				    ? [(NSDictionary *)appDataObj mutableCopy]
				    : [NSMutableDictionary dictionary];
			}
			SEL sSetVendor = sel_registerName("setVendorName:");
			unsigned int populatedCnt = 0u;
			for (NSString *bid in scanned) {
				NSArray *vals = scanned[bid];
				if (![vals isKindOfClass:[NSArray class]] || [vals count] < 3) continue;
				unsigned long long fSz = [vals[0] unsignedLongLongValue];
				unsigned long long dSz = [vals[1] unsignedLongLongValue];
				bool onVar = [vals[2] boolValue];
				if (fSz + dSz == 0ULL) continue;

				id keyObj = appDataUsesStringKeys ? (id)bid : (id)[NSSet setWithObject:bid];
				id szObj = mutAppData[keyObj];
				if (szObj == nil) {
					szObj = [[saSizeCls alloc] init];
					if (szObj == nil) continue;
					if ([bid hasPrefix:@"com.apple."] && [szObj respondsToSelector:sSetVendor]) {
						((void (*)(id, SEL, id))objc_msgSend)(szObj, sSetVendor, @"Apple");
					}
					mutAppData[keyObj] = szObj;
				}
				if (rw_sa_app_size_write(szObj, fSz, dSz)) {
					populatedCnt++;
					varAccountedAppBytes += (onVar ? fSz : 0ULL) + dSz;
					if (zeroSizeAppsObj != nil && [zeroSizeAppsObj isKindOfClass:[NSMutableArray class]]) {
						[(NSMutableArray *)zeroSizeAppsObj removeObject:bid];
						[(NSMutableArray *)zeroSizeAppsObj removeObject:keyObj];
					}
				}
			}
			if (populatedCnt > 0u) {
				mutated = true;
				if (__atomic_fetch_add(&g_disk_usage_fix_log_cnt, 1, __ATOMIC_RELAXED) < 16) {
					rw_log("unixnu_auth[%s]: SAAppSizerResults populated %u apps (varAppBytes=%llu)\n",
					    g_proc, populatedCnt, varAccountedAppBytes);
				}
			}
		}
	}

	if (mutAppData != nil) {
		SEL sSetAppData = sel_registerName("setAppData:");
		if ([res respondsToSelector:sSetAppData]) {
			((void (*)(id, SEL, id))objc_msgSend)(res, sSetAppData, [mutAppData copy]);
		} else if (appDataIvar != NULL) {
			object_setIvar(res, appDataIvar, [mutAppData copy]);
		}
	}

	/* 4. Reconcile System Data so iPadOS + Apps + System Data == netUsed. */
	unsigned long long netUsed = (diskUsed > totalPurgeable) ? (diskUsed - totalPurgeable) : diskUsed;
	if (systemDataApp != nil && netUsed > 0ULL) {
		unsigned long long sdFixed = 0ULL, sdData = 0ULL;
		if (rw_sa_app_size_read(systemDataApp, &sdFixed, &sdData)) {
			unsigned long long curSd = sdFixed + sdData;
			int64_t rawSd = rawSysDataPtr != NULL ? *rawSysDataPtr : 0LL;
			unsigned long long accounted = effectiveSysBytes + varAccountedAppBytes;
			bool clampedOneGiB = (curSd == 1073741824ULL && netUsed > accounted + 1073741824ULL);
			if (rawSd < 0LL || clampedOneGiB || mutated) {
				unsigned long long targetSd = (netUsed > accounted) ? (netUsed - accounted) : 1073741824ULL;
				if (rw_sa_app_size_write(systemDataApp, targetSd, 0ULL)) {
					if (rawSysDataPtr != NULL) {
						*rawSysDataPtr = (int64_t)targetSd;
					}
					if (__atomic_fetch_add(&g_disk_usage_fix_log_cnt, 1, __ATOMIC_RELAXED) < 16) {
						rw_log("unixnu_auth[%s]: SAAppSizerResults _systemDataApp %llu -> %llu (netUsed=%llu sys=%llu varApps=%llu)\n",
						    g_proc, curSd, targetSd, netUsed, effectiveSysBytes, varAccountedAppBytes);
					}
				}
			}
		}
	}
}

static void (*orig_sa_encode_coder)(id, SEL, id);
static void
hook_sa_encode_coder(id self, SEL _cmd, id coder)
{
	if (g_is_spaceattributiond) {
		rw_fix_sa_results_ivars(self, true);
	}
	void (*orig_fn)(id, SEL, id) = __atomic_load_n(&orig_sa_encode_coder, __ATOMIC_ACQUIRE);
	if (orig_fn != NULL) {
		orig_fn(self, _cmd, coder);
	}
}

static bool rw_method_matches_sig(Class cls, const char *sel_name, char ret_c1, char ret_c2, unsigned int expected_nargs);
static bool rw_method_arg_matches(Class cls, const char *sel_name, unsigned int arg_idx, char c1, char c2);

static volatile int g_sa_hook_installed = 0;
static volatile int g_sa_in_add_image_reg = 0;
static volatile int g_sa_rehook_armed = 0;

static void
install_spaceattributiond_hooks(void)
{
	if (!g_is_spaceattributiond || __atomic_load_n(&g_sa_hook_installed, __ATOMIC_ACQUIRE) != 0) {
		return;
	}
	Class saCls = objc_getClass("SAAppSizerResults");
	if (saCls != Nil) {
		int hooked = 0;
		if (rw_method_matches_sig(saCls, "encodeWithCoder:", 'v', '\0', 3u) &&
		    rw_method_arg_matches(saCls, "encodeWithCoder:", 2u, '@', '\0') &&
		    rw_hook_method("SAAppSizerResults", "encodeWithCoder:", false,
		        (IMP)hook_sa_encode_coder, (IMP *)&orig_sa_encode_coder)) {
			hooked++;
		}
		__atomic_store_n(&g_sa_hook_installed, 1, __ATOMIC_RELEASE);
		rw_log("unixnu_auth[spaceattributiond]: SAAppSizerResults hooks armed (%d)\n", hooked);
	}
}

static void
unixnu_sa_image_added(const struct mach_header *mh, intptr_t slide)
{
	(void)mh;
	(void)slide;
	if (__atomic_load_n(&g_sa_in_add_image_reg, __ATOMIC_ACQUIRE) != 0 ||
	    __atomic_load_n(&g_sa_hook_installed, __ATOMIC_ACQUIRE) != 0) {
		return;
	}
	if (__atomic_exchange_n(&g_sa_rehook_armed, 1, __ATOMIC_ACQ_REL) == 0) {
		dispatch_async(rw_rehook_queue(), ^{
			__atomic_store_n(&g_sa_rehook_armed, 0, __ATOMIC_RELEASE);
			if (__atomic_load_n(&g_sa_hook_installed, __ATOMIC_ACQUIRE) == 0) {
				install_spaceattributiond_hooks();
			}
		});
	}
}

typedef id (*rw_objc_init1_fn_t)(__attribute__((ns_consumed)) id, SEL, id) __attribute__((ns_returns_retained));
static rw_objc_init1_fn_t orig_sa_init_coder = NULL;
static id __attribute__((ns_returns_retained))
hook_sa_init_coder(__attribute__((ns_consumed)) id self, SEL _cmd, id coder)
{
	rw_objc_init1_fn_t orig_fn = __atomic_load_n(&orig_sa_init_coder, __ATOMIC_ACQUIRE);
	id r = orig_fn != NULL ? orig_fn(self, _cmd, coder) : self;
	if (r != nil) {
		rw_fix_sa_results_ivars(r, false);
	}
	return r;
}

static long long (*orig_sa_disk_cap)(id, SEL);
static long long
hook_sa_disk_cap(id self, SEL _cmd)
{
	rw_fix_sa_results_ivars(self, false);
	long long (*orig_fn)(id, SEL) = __atomic_load_n(&orig_sa_disk_cap, __ATOMIC_ACQUIRE);
	long long sz = orig_fn != NULL ? orig_fn(self, _cmd) : 0LL;
	if (sz > 0LL && sz < 20000000000LL) {
		unsigned long long fixed = rw_compute_fixed_total_disk_cap();
		if (fixed > (unsigned long long)sz) {
			if (__atomic_fetch_add(&g_disk_usage_fix_log_cnt, 1, __ATOMIC_RELAXED) < 12) {
				rw_log("unixnu_auth[Preferences]: SAAppSizerResults diskCapacity %lld -> %llu\n", sz, fixed);
			}
			return (long long)fixed;
		}
	}
	return sz;
}

static void (*orig_sa_set_disk_cap)(id, SEL, long long);
static void
hook_sa_set_disk_cap(id self, SEL _cmd, long long sz)
{
	if (sz > 0LL && sz < 20000000000LL) {
		unsigned long long fixed = rw_compute_fixed_total_disk_cap();
		if (fixed > (unsigned long long)sz) {
			if (__atomic_fetch_add(&g_disk_usage_fix_log_cnt, 1, __ATOMIC_RELAXED) < 12) {
				rw_log("unixnu_auth[Preferences]: SAAppSizerResults setDiskCapacity %lld -> %llu\n", sz, fixed);
			}
			sz = (long long)fixed;
		}
	}
	void (*orig_fn)(id, SEL, long long) = __atomic_load_n(&orig_sa_set_disk_cap, __ATOMIC_ACQUIRE);
	if (orig_fn != NULL) {
		orig_fn(self, _cmd, sz);
	}
}

static NSDictionary *(*orig_fm_fs_attrs)(id, SEL, NSString *, NSError *__autoreleasing *);
static NSDictionary *
hook_fm_fs_attrs(id self, SEL _cmd, NSString *path, NSError *__autoreleasing *error)
{
	NSDictionary *(*orig_fn)(id, SEL, NSString *, NSError *__autoreleasing *) =
	    __atomic_load_n(&orig_fm_fs_attrs, __ATOMIC_ACQUIRE);
	NSDictionary *attrs = orig_fn != NULL ? orig_fn(self, _cmd, path, error) : nil;
	if (g_is_preferences && attrs != nil && [path isKindOfClass:[NSString class]] &&
	    ([path isEqualToString:@"/"] || [path isEqualToString:@"/private/preboot"])) {
		id szObj = attrs[NSFileSystemSize];
		if ([szObj isKindOfClass:[NSNumber class]]) {
			unsigned long long sz = [szObj unsignedLongLongValue];
			if (sz > 0ULL && sz < 20000000000ULL) {
				unsigned long long fixed = rw_compute_fixed_total_disk_cap();
				if (fixed > sz) {
					NSMutableDictionary *mut = [attrs mutableCopy];
					mut[NSFileSystemSize] = @(fixed);
					if (__atomic_fetch_add(&g_disk_usage_fix_log_cnt, 1, __ATOMIC_RELAXED) < 8) {
						rw_log("unixnu_auth[Preferences]: NSFileManager fsSize(%s) %llu -> %llu\n",
						    path.UTF8String ? path.UTF8String : "?", sz, fixed);
					}
					return mut;
				}
			}
		}
	}
	return attrs;
}

static volatile int g_pref_storage_done = 0;

static bool
rw_method_matches_sig(Class cls, const char *sel_name, char ret_c1, char ret_c2, unsigned int expected_nargs)
{
	if (cls == Nil || sel_name == NULL) return false;
	Method m = class_getInstanceMethod(cls, sel_registerName(sel_name));
	if (m == NULL) return false;
	if (method_getNumberOfArguments(m) != expected_nargs) return false;
	char *rt = method_copyReturnType(m);
	bool ok = (rt != NULL && (rt[0] == ret_c1 || (ret_c2 != '\0' && rt[0] == ret_c2)));
	if (rt != NULL) free(rt);
	return ok;
}

static bool
rw_method_arg_matches(Class cls, const char *sel_name, unsigned int arg_idx, char c1, char c2)
{
	if (cls == Nil || sel_name == NULL) return false;
	Method m = class_getInstanceMethod(cls, sel_registerName(sel_name));
	if (m == NULL || arg_idx >= method_getNumberOfArguments(m)) return false;
	char *at = method_copyArgumentType(m, arg_idx);
	bool ok = (at != NULL && (at[0] == c1 || (c2 != '\0' && at[0] == c2)));
	if (at != NULL) free(at);
	return ok;
}

static void
install_storage_hooks(void)
{
	if (!g_is_preferences) {
		return;
	}
	static bool done_fm = false;
	static bool done_st_mon = false;
	static bool done_st_space = false;
	static bool done_sa_results = false;
	if (!done_fm && objc_getClass("NSFileManager") != Nil) {
		done_fm = true;
		if (rw_hook_method("NSFileManager", "attributesOfFileSystemForPath:error:", false,
		        (IMP)hook_fm_fs_attrs, (IMP *)&orig_fm_fs_attrs)) {
			rw_log("unixnu_auth[Preferences]: NSFileManager attributesOfFileSystemForPath hook armed\n");
		}
	}
	Class monCls = objc_getClass("STStorageDiskMonitor");
	if (!done_st_mon && monCls != Nil) {
		done_st_mon = true;
		rw_dump_objc_class_layout_once(monCls, "STStorageDiskMonitor");
		int hooked = 0;
		if (rw_method_matches_sig(monCls, "init", '@', '\0', 2u) &&
		    rw_hook_method("STStorageDiskMonitor", "init", false,
		        (IMP)hook_st_mon_init, (IMP *)&orig_st_mon_init)) {
			hooked++;
		}
		if (rw_method_matches_sig(monCls, "storageSpace", '@', '\0', 2u) &&
		    rw_hook_method("STStorageDiskMonitor", "storageSpace", false,
		        (IMP)hook_st_mon_storage_space, (IMP *)&orig_st_mon_storage_space)) {
			hooked++;
		}
		if (rw_method_matches_sig(monCls, "deviceSize", 'q', 'Q', 2u) &&
		    rw_hook_method("STStorageDiskMonitor", "deviceSize", false,
		        (IMP)hook_st_device_size, (IMP *)&orig_st_device_size)) {
			hooked++;
		}
		unsigned int mcnt = 0;
		Method *mlist = class_copyMethodList(monCls, &mcnt);
		for (unsigned int i = 0; i < mcnt && mlist != NULL; i++) {
			SEL sel = method_getName(mlist[i]);
			const char *sname = sel_getName(sel);
			if (sname == NULL) continue;
			if (method_getNumberOfArguments(mlist[i]) != 2u) continue;
			if (strcasestr(sname, "update") == NULL && strcasestr(sname, "sync") == NULL) continue;
			char *rt = method_copyReturnType(mlist[i]);
			bool is_void = (rt != NULL && rt[0] == 'v');
			if (rt != NULL) free(rt);
			if (!is_void) continue;
			int idx = __atomic_load_n(&g_st_mon_void0_cnt, __ATOMIC_ACQUIRE);
			if (idx < (int)(sizeof(g_st_mon_void0_hooks) / sizeof(g_st_mon_void0_hooks[0]))) {
				IMP origImp = method_getImplementation(mlist[i]);
				if (origImp != NULL && origImp != (IMP)hook_st_mon_void0) {
					g_st_mon_void0_hooks[idx].sel = sel;
					g_st_mon_void0_hooks[idx].orig = (void (*)(id, SEL))origImp;
					__atomic_store_n(&g_st_mon_void0_cnt, idx + 1, __ATOMIC_RELEASE);
					method_setImplementation(mlist[i], (IMP)hook_st_mon_void0);
					hooked++;
					rw_log("unixnu_auth[Preferences]: hooked STStorageDiskMonitor -[%s]\n", sname);
				}
			}
		}
		if (mlist != NULL) free(mlist);
		rw_log("unixnu_auth[Preferences]: STStorageDiskMonitor hooks armed (%d)\n", hooked);
		dispatch_async(dispatch_get_main_queue(), ^{
			static const char *const kSharedSels[] = { "sharedMonitor", "shared", "defaultMonitor" };
			id shared = nil;
			for (size_t i = 0; i < sizeof(kSharedSels) / sizeof(kSharedSels[0]); i++) {
				SEL s = sel_registerName(kSharedSels[i]);
				if ([(id)monCls respondsToSelector:s]) {
					shared = ((id (*)(id, SEL))objc_msgSend)((id)monCls, s);
					if (shared != nil) {
						rw_log("unixnu_auth[Preferences]: refreshing +[STStorageDiskMonitor %s] (%p)\n",
						    kSharedSels[i], (__bridge void *)shared);
						break;
					}
				}
			}
			if (shared != nil) {
				rw_fix_storage_monitor_ivars(shared);
				SEL updSel = sel_registerName("updateDiskSpace");
				if ([shared respondsToSelector:updSel]) {
					((void (*)(id, SEL))objc_msgSend)(shared, updSel);
				}
			}
		});
	}
	Class spaceCls = objc_getClass("STStorageSpace");
	if (!done_st_space && spaceCls != Nil) {
		done_st_space = true;
		rw_dump_objc_class_layout_once(spaceCls, "STStorageSpace");
		int hooked = 0;
		if (rw_method_matches_sig(spaceCls, "totalBytes", 'q', 'Q', 2u) &&
		    rw_hook_method("STStorageSpace", "totalBytes", false,
		        (IMP)hook_st_space_total_bytes, (IMP *)&orig_st_space_total_bytes)) {
			hooked++;
		}
		if (rw_method_matches_sig(spaceCls, "usedBytes", 'q', 'Q', 2u) &&
		    rw_hook_method("STStorageSpace", "usedBytes", false,
		        (IMP)hook_st_space_used_bytes, (IMP *)&orig_st_space_used_bytes)) {
			hooked++;
		}
		if (rw_method_matches_sig(spaceCls, "availableBytes", 'q', 'Q', 2u) &&
		    rw_hook_method("STStorageSpace", "availableBytes", false,
		        (IMP)hook_st_space_avail_bytes, (IMP *)&orig_st_space_avail_bytes)) {
			hooked++;
		}
		if (rw_method_matches_sig(spaceCls, "freeBytes", 'q', 'Q', 2u) &&
		    rw_hook_method("STStorageSpace", "freeBytes", false,
		        (IMP)hook_st_space_free_bytes, (IMP *)&orig_st_space_free_bytes)) {
			hooked++;
		}
		rw_log("unixnu_auth[Preferences]: STStorageSpace hooks armed (%d)\n", hooked);
	}
	Class saCls = objc_getClass("SAAppSizerResults");
	if (!done_sa_results && saCls != Nil) {
		done_sa_results = true;
		rw_dump_objc_class_layout_once(saCls, "SAAppSizerResults");
		int hooked = 0;
		if (rw_method_matches_sig(saCls, "initWithCoder:", '@', '\0', 3u) &&
		    rw_method_arg_matches(saCls, "initWithCoder:", 2u, '@', '\0') &&
		    rw_hook_method("SAAppSizerResults", "initWithCoder:", false,
		        (IMP)hook_sa_init_coder, (IMP *)&orig_sa_init_coder)) {
			hooked++;
		}
		if (rw_method_matches_sig(saCls, "diskCapacity", 'q', 'Q', 2u) &&
		    rw_hook_method("SAAppSizerResults", "diskCapacity", false,
		        (IMP)hook_sa_disk_cap, (IMP *)&orig_sa_disk_cap)) {
			hooked++;
		}
		if (rw_method_matches_sig(saCls, "setDiskCapacity:", 'v', '\0', 3u) &&
		    rw_method_arg_matches(saCls, "setDiskCapacity:", 2u, 'q', 'Q') &&
		    rw_hook_method("SAAppSizerResults", "setDiskCapacity:", false,
		        (IMP)hook_sa_set_disk_cap, (IMP *)&orig_sa_set_disk_cap)) {
			hooked++;
		}
		rw_log("unixnu_auth[Preferences]: SAAppSizerResults hooks armed (%d)\n", hooked);
	}
	if (done_st_mon && done_st_space && done_sa_results) {
		__atomic_store_n(&g_pref_storage_done, 1, __ATOMIC_RELEASE);
	}
}

/* Preferences 56x56 px (28pt@2x) Settings sidebar icon repair:
 * On Adreno NativeMetal + iPadOS 27 IconRendering, 56x56 px graphic-variant cache entries
 * (Wi-Fi, Bluetooth, Battery, About, etc.) render completely transparent while 120x120 px
 * (60pt@2x) variants populate cleanly. Detect all-transparent <=44pt icons in Preferences,
 * fetch the populated 60pt@2x variant, and downscale cleanly to exact 28pt@2x dimensions. */
struct rw_cgsize {
	double width;
	double height;
};
struct rw_cgrect {
	double x;
	double y;
	double width;
	double height;
};

typedef void *(*rw_cg_cs_rgb_fn_t)(void);
typedef void (*rw_cg_cs_rel_fn_t)(void *);
typedef void *(*rw_cg_bmp_create_fn_t)(void *, size_t, size_t, size_t, size_t, void *, uint32_t);
typedef void (*rw_cg_set_interp_fn_t)(void *, int);
typedef void (*rw_cg_draw_img_fn_t)(void *, struct rw_cgrect, void *);
typedef void *(*rw_cg_ctx_img_fn_t)(void *);
typedef void (*rw_cg_ctx_rel_fn_t)(void *);
typedef size_t (*rw_cg_img_dim_fn_t)(void *);
typedef void (*rw_cg_img_rel_fn_t)(void *);

static rw_cg_cs_rgb_fn_t g_cg_cs_rgb = NULL;
static rw_cg_cs_rel_fn_t g_cg_cs_rel = NULL;
static rw_cg_bmp_create_fn_t g_cg_bmp_create = NULL;
static rw_cg_set_interp_fn_t g_cg_set_interp = NULL;
static rw_cg_draw_img_fn_t g_cg_draw_img = NULL;
static rw_cg_ctx_img_fn_t g_cg_ctx_img = NULL;
static rw_cg_ctx_rel_fn_t g_cg_ctx_rel = NULL;
static rw_cg_img_dim_fn_t g_cg_img_w = NULL;
static rw_cg_img_dim_fn_t g_cg_img_h = NULL;
static rw_cg_img_rel_fn_t g_cg_img_rel = NULL;
static volatile int g_cg_syms_state = 0; /* 0=uninit, 1=ready, -1=unavailable */

static bool
rw_ensure_cg_syms(void)
{
	int st = __atomic_load_n(&g_cg_syms_state, __ATOMIC_ACQUIRE);
	if (st != 0) {
		return st == 1;
	}
	g_cg_cs_rgb = (rw_cg_cs_rgb_fn_t)dlsym(RTLD_DEFAULT, "CGColorSpaceCreateDeviceRGB");
	g_cg_cs_rel = (rw_cg_cs_rel_fn_t)dlsym(RTLD_DEFAULT, "CGColorSpaceRelease");
	g_cg_bmp_create = (rw_cg_bmp_create_fn_t)dlsym(RTLD_DEFAULT, "CGBitmapContextCreate");
	g_cg_set_interp = (rw_cg_set_interp_fn_t)dlsym(RTLD_DEFAULT, "CGContextSetInterpolationQuality");
	g_cg_draw_img = (rw_cg_draw_img_fn_t)dlsym(RTLD_DEFAULT, "CGContextDrawImage");
	g_cg_ctx_img = (rw_cg_ctx_img_fn_t)dlsym(RTLD_DEFAULT, "CGBitmapContextCreateImage");
	g_cg_ctx_rel = (rw_cg_ctx_rel_fn_t)dlsym(RTLD_DEFAULT, "CGContextRelease");
	g_cg_img_w = (rw_cg_img_dim_fn_t)dlsym(RTLD_DEFAULT, "CGImageGetWidth");
	g_cg_img_h = (rw_cg_img_dim_fn_t)dlsym(RTLD_DEFAULT, "CGImageGetHeight");
	g_cg_img_rel = (rw_cg_img_rel_fn_t)dlsym(RTLD_DEFAULT, "CGImageRelease");
	bool ok = (g_cg_cs_rgb && g_cg_cs_rel && g_cg_bmp_create && g_cg_set_interp &&
	    g_cg_draw_img && g_cg_ctx_img && g_cg_ctx_rel && g_cg_img_w && g_cg_img_h && g_cg_img_rel);
	__atomic_store_n(&g_cg_syms_state, ok ? 1 : -1, __ATOMIC_RELEASE);
	return ok;
}

static bool
rw_cgimage_is_all_transparent(void *cgImg)
{
	if (cgImg == NULL || !rw_ensure_cg_syms()) {
		return false;
	}
	size_t w = g_cg_img_w(cgImg);
	size_t h = g_cg_img_h(cgImg);
	if (w == 0 || h == 0) {
		return true;
	}
	size_t rw = w > 64 ? 64 : w;
	size_t rh = h > 64 ? 64 : h;
	uint8_t *buf = (uint8_t *)calloc(rw * rh, 4u);
	if (buf == NULL) {
		return false;
	}
	void *cs = g_cg_cs_rgb();
	if (cs == NULL) {
		free(buf);
		return false;
	}
	/* kCGImageAlphaPremultipliedLast (1) | kCGBitmapByteOrder32Big (4 << 12) = 0x4001 */
	void *ctx = g_cg_bmp_create(buf, rw, rh, 8u, rw * 4u, cs, 0x4001u);
	g_cg_cs_rel(cs);
	if (ctx == NULL) {
		free(buf);
		return false;
	}
	struct rw_cgrect rect = { 0.0, 0.0, (double)rw, (double)rh };
	g_cg_draw_img(ctx, rect, cgImg);
	g_cg_ctx_rel(ctx);
	bool allZero = true;
	size_t n = rw * rh;
	for (size_t i = 0; i < n; i++) {
		if (buf[i * 4u + 3u] != 0u) {
			allZero = false;
			break;
		}
	}
	free(buf);
	return allZero;
}

static void *
rw_cgimage_downscale(void *cgImg, size_t dstW, size_t dstH)
{
	if (cgImg == NULL || !rw_ensure_cg_syms()) {
		return NULL;
	}
	if (dstW < 16u) dstW = 16u;
	if (dstH < 16u) dstH = 16u;
	if (dstW > 256u) dstW = 256u;
	if (dstH > 256u) dstH = 256u;
	void *cs = g_cg_cs_rgb();
	if (cs == NULL) {
		return NULL;
	}
	void *ctx = g_cg_bmp_create(NULL, dstW, dstH, 8u, dstW * 4u, cs, 0x4001u);
	g_cg_cs_rel(cs);
	if (ctx == NULL) {
		return NULL;
	}
	g_cg_set_interp(ctx, 3); /* kCGInterpolationHigh */
	struct rw_cgrect rect = { 0.0, 0.0, (double)dstW, (double)dstH };
	g_cg_draw_img(ctx, rect, cgImg);
	void *outImg = g_cg_ctx_img(ctx);
	g_cg_ctx_rel(ctx);
	return outImg;
}

typedef id (*rw_objc_init_cg_scale_fn_t)(__attribute__((ns_consumed)) id, SEL, void *, double)
    __attribute__((ns_returns_retained));

static id
rw_wrap_cgimage_as_ifimage(id origImg, void *cgImg, double scale)
{
	if (cgImg == NULL) {
		return nil;
	}
	SEL sInit = sel_registerName("initWithCGImage:scale:");
	if (origImg != nil) {
		Class origCls = object_getClass(origImg);
		if (origCls != Nil && [origCls instancesRespondToSelector:sInit]) {
			id obj = ((rw_objc_alloc_fn_t)objc_msgSend)((id)origCls, sel_registerName("alloc"));
			if (obj != nil) {
				id wrapped = ((rw_objc_init_cg_scale_fn_t)objc_msgSend)(obj, sInit, cgImg, scale);
				if (wrapped != nil) {
					return wrapped;
				}
			}
		}
	}
	static const char *const kImgClasses[] = { "IFConcreteImage", "ISImage", "IFImage" };
	for (size_t i = 0; i < sizeof(kImgClasses) / sizeof(kImgClasses[0]); i++) {
		Class cls = objc_getClass(kImgClasses[i]);
		if (cls != Nil && [cls instancesRespondToSelector:sInit]) {
			id obj = ((rw_objc_alloc_fn_t)objc_msgSend)((id)cls, sel_registerName("alloc"));
			if (obj != nil) {
				id wrapped = ((rw_objc_init_cg_scale_fn_t)objc_msgSend)(obj, sInit, cgImg, scale);
				if (wrapped != nil) {
					return wrapped;
				}
			}
		}
	}
	return nil;
}

static __thread int g_in_pref_icon_hook = 0;
static volatile int g_pref_icon_fix_log_cnt = 0;

static id
rw_maybe_fix_transparent_icon(id iconObj, id origDesc, id origImg, id (*origFn)(id, SEL, id), SEL origSel)
{
	if (!g_is_preferences || iconObj == nil || origDesc == nil || !rw_ensure_cg_syms()) {
		return origImg;
	}
	SEL sSize = sel_registerName("size");
	SEL sSetSize = sel_registerName("setSize:");
	SEL sScale = sel_registerName("scale");
	SEL sCGImage = sel_registerName("CGImage");
	if (![origDesc respondsToSelector:sSize] || ![origDesc respondsToSelector:sSetSize] ||
	    ![origDesc respondsToSelector:@selector(copyWithZone:)]) {
		return origImg;
	}
	struct rw_cgsize sz = ((struct rw_cgsize (*)(id, SEL))objc_msgSend)(origDesc, sSize);
	if (!(sz.width > 0.5 && sz.width <= 44.0 && sz.height > 0.5 && sz.height <= 44.0)) {
		return origImg;
	}
	void *cg = (origImg != nil && [origImg respondsToSelector:sCGImage])
	    ? ((void *(*)(id, SEL))objc_msgSend)(origImg, sCGImage)
	    : NULL;
	if (cg != NULL && !rw_cgimage_is_all_transparent(cg)) {
		return origImg;
	}

	id desc60 = [origDesc copy];
	if (desc60 == nil) {
		return origImg;
	}
	struct rw_cgsize sz60 = { 60.0, 60.0 };
	((void (*)(id, SEL, struct rw_cgsize))objc_msgSend)(desc60, sSetSize, sz60);

	id img60 = nil;
	g_in_pref_icon_hook++;
	SEL sPrep = sel_registerName("prepareImageForDescriptor:");
	if ([iconObj respondsToSelector:sPrep]) {
		img60 = ((id (*)(id, SEL, id))objc_msgSend)(iconObj, sPrep, desc60);
	}
	if (img60 == nil && origFn != NULL) {
		img60 = origFn(iconObj, origSel, desc60);
	}
	g_in_pref_icon_hook--;

	void *cg60 = (img60 != nil && [img60 respondsToSelector:sCGImage])
	    ? ((void *(*)(id, SEL))objc_msgSend)(img60, sCGImage)
	    : NULL;
	if (cg60 == NULL || rw_cgimage_is_all_transparent(cg60)) {
		return origImg;
	}
	double scale = [origDesc respondsToSelector:sScale]
	    ? ((double (*)(id, SEL))objc_msgSend)(origDesc, sScale)
	    : 2.0;
	if (scale < 1.0 || scale > 4.0) {
		scale = 2.0;
	}
	size_t dstW = (size_t)(sz.width * scale + 0.5);
	size_t dstH = (size_t)(sz.height * scale + 0.5);
	void *scaledCG = rw_cgimage_downscale(cg60, dstW, dstH);
	if (scaledCG == NULL) {
		return origImg;
	}
	id wrapped = rw_wrap_cgimage_as_ifimage(origImg, scaledCG, scale);
	g_cg_img_rel(scaledCG);
	if (wrapped != nil) {
		if (__atomic_fetch_add(&g_pref_icon_fix_log_cnt, 1, __ATOMIC_RELAXED) < 16) {
			rw_log("unixnu_auth[Preferences]: repaired transparent %.0fx%.0f@%.0fx icon via 60pt fallback\n",
			    sz.width, sz.height, scale);
		}
		return wrapped;
	}
	return origImg;
}

static id (*orig_isicon_img_for_img_desc)(id, SEL, id);
static id
hook_isicon_img_for_img_desc(id self, SEL _cmd, id desc)
{
	id (*orig_fn)(id, SEL, id) = __atomic_load_n(&orig_isicon_img_for_img_desc, __ATOMIC_ACQUIRE);
	id img = orig_fn != NULL ? orig_fn(self, _cmd, desc) : nil;
	if (g_in_pref_icon_hook > 0) {
		return img;
	}
	return rw_maybe_fix_transparent_icon(self, desc, img, orig_fn, _cmd);
}

static id (*orig_isicon_prep_img_for_desc)(id, SEL, id);
static id
hook_isicon_prep_img_for_desc(id self, SEL _cmd, id desc)
{
	id (*orig_fn)(id, SEL, id) = __atomic_load_n(&orig_isicon_prep_img_for_desc, __ATOMIC_ACQUIRE);
	id img = orig_fn != NULL ? orig_fn(self, _cmd, desc) : nil;
	if (g_in_pref_icon_hook > 0) {
		return img;
	}
	return rw_maybe_fix_transparent_icon(self, desc, img, orig_fn, _cmd);
}

static id (*orig_isicon_img_for_desc)(id, SEL, id);
static id
hook_isicon_img_for_desc(id self, SEL _cmd, id desc)
{
	id (*orig_fn)(id, SEL, id) = __atomic_load_n(&orig_isicon_img_for_desc, __ATOMIC_ACQUIRE);
	id img = orig_fn != NULL ? orig_fn(self, _cmd, desc) : nil;
	if (g_in_pref_icon_hook > 0) {
		return img;
	}
	return rw_maybe_fix_transparent_icon(self, desc, img, orig_fn, _cmd);
}

typedef void (^rw_isicon_comp_t)(id);
static void (*orig_isicon_get_img_comp)(id, SEL, id, rw_isicon_comp_t);
static void
hook_isicon_get_img_comp(id self, SEL _cmd, id desc, rw_isicon_comp_t completion)
{
	void (*orig_fn)(id, SEL, id, rw_isicon_comp_t) = __atomic_load_n(&orig_isicon_get_img_comp, __ATOMIC_ACQUIRE);
	if (orig_fn == NULL) {
		return;
	}
	if (g_in_pref_icon_hook > 0 || !g_is_preferences || desc == nil || completion == nil ||
	    ![desc respondsToSelector:@selector(copyWithZone:)]) {
		orig_fn(self, _cmd, desc, completion);
		return;
	}
	id iconRef = self;
	id descCopy = [desc copy];
	rw_isicon_comp_t userComp = [completion copy];
	rw_isicon_comp_t wrappedComp = ^(id img) {
		id finalImg = img;
		if (g_in_pref_icon_hook == 0) {
			finalImg = rw_maybe_fix_transparent_icon(iconRef, descCopy, img, NULL, NULL);
		}
		if (userComp != nil) {
			userComp(finalImg);
		}
	};
	orig_fn(self, _cmd, desc, wrappedComp);
}

static id (*orig_isconc_img_for_img_desc)(id, SEL, id);
static id
hook_isconc_img_for_img_desc(id self, SEL _cmd, id desc)
{
	id (*orig_fn)(id, SEL, id) = __atomic_load_n(&orig_isconc_img_for_img_desc, __ATOMIC_ACQUIRE);
	id img = orig_fn != NULL ? orig_fn(self, _cmd, desc) : nil;
	if (g_in_pref_icon_hook > 0) {
		return img;
	}
	return rw_maybe_fix_transparent_icon(self, desc, img, orig_fn, _cmd);
}

static id (*orig_isconc_prep_img_for_desc)(id, SEL, id);
static id
hook_isconc_prep_img_for_desc(id self, SEL _cmd, id desc)
{
	id (*orig_fn)(id, SEL, id) = __atomic_load_n(&orig_isconc_prep_img_for_desc, __ATOMIC_ACQUIRE);
	id img = orig_fn != NULL ? orig_fn(self, _cmd, desc) : nil;
	if (g_in_pref_icon_hook > 0) {
		return img;
	}
	return rw_maybe_fix_transparent_icon(self, desc, img, orig_fn, _cmd);
}

static id (*orig_isconc_img_for_desc)(id, SEL, id);
static id
hook_isconc_img_for_desc(id self, SEL _cmd, id desc)
{
	id (*orig_fn)(id, SEL, id) = __atomic_load_n(&orig_isconc_img_for_desc, __ATOMIC_ACQUIRE);
	id img = orig_fn != NULL ? orig_fn(self, _cmd, desc) : nil;
	if (g_in_pref_icon_hook > 0) {
		return img;
	}
	return rw_maybe_fix_transparent_icon(self, desc, img, orig_fn, _cmd);
}

static void (*orig_isconc_get_img_comp)(id, SEL, id, rw_isicon_comp_t);
static void
hook_isconc_get_img_comp(id self, SEL _cmd, id desc, rw_isicon_comp_t completion)
{
	void (*orig_fn)(id, SEL, id, rw_isicon_comp_t) = __atomic_load_n(&orig_isconc_get_img_comp, __ATOMIC_ACQUIRE);
	if (orig_fn == NULL) {
		return;
	}
	if (g_in_pref_icon_hook > 0 || !g_is_preferences || desc == nil || completion == nil ||
	    ![desc respondsToSelector:@selector(copyWithZone:)]) {
		orig_fn(self, _cmd, desc, completion);
		return;
	}
	id iconRef = self;
	id descCopy = [desc copy];
	rw_isicon_comp_t userComp = [completion copy];
	rw_isicon_comp_t wrappedComp = ^(id img) {
		id finalImg = img;
		if (g_in_pref_icon_hook == 0) {
			finalImg = rw_maybe_fix_transparent_icon(iconRef, descCopy, img, NULL, NULL);
		}
		if (userComp != nil) {
			userComp(finalImg);
		}
	};
	orig_fn(self, _cmd, desc, wrappedComp);
}

static bool
rw_subclass_overrides_sel(Class subCls, Class superCls, const char *selName)
{
	if (subCls == Nil || superCls == Nil || selName == NULL) {
		return false;
	}
	SEL s = sel_registerName(selName);
	Method subM = class_getInstanceMethod(subCls, s);
	Method supM = class_getInstanceMethod(superCls, s);
	return subM != NULL && subM != supM;
}

static void
install_preferences_icon_hooks(void)
{
	if (!g_is_preferences) {
		return;
	}
	static bool done_isicon = false;
	Class isCls = objc_getClass("ISIcon");
	if (!done_isicon && isCls != Nil) {
		done_isicon = true;
		int hooked = 0;
		if (rw_method_matches_sig(isCls, "imageForImageDescriptor:", '@', '\0', 3u) &&
		    rw_method_arg_matches(isCls, "imageForImageDescriptor:", 2u, '@', '\0') &&
		    rw_hook_method("ISIcon", "imageForImageDescriptor:", false,
		        (IMP)hook_isicon_img_for_img_desc, (IMP *)&orig_isicon_img_for_img_desc)) {
			hooked++;
		}
		if (rw_method_matches_sig(isCls, "prepareImageForDescriptor:", '@', '\0', 3u) &&
		    rw_method_arg_matches(isCls, "prepareImageForDescriptor:", 2u, '@', '\0') &&
		    rw_hook_method("ISIcon", "prepareImageForDescriptor:", false,
		        (IMP)hook_isicon_prep_img_for_desc, (IMP *)&orig_isicon_prep_img_for_desc)) {
			hooked++;
		}
		if (rw_method_matches_sig(isCls, "imageForDescriptor:", '@', '\0', 3u) &&
		    rw_method_arg_matches(isCls, "imageForDescriptor:", 2u, '@', '\0') &&
		    rw_hook_method("ISIcon", "imageForDescriptor:", false,
		        (IMP)hook_isicon_img_for_desc, (IMP *)&orig_isicon_img_for_desc)) {
			hooked++;
		}
		if (rw_method_matches_sig(isCls, "getImageForImageDescriptor:completion:", 'v', '\0', 4u) &&
		    rw_hook_method("ISIcon", "getImageForImageDescriptor:completion:", false,
		        (IMP)hook_isicon_get_img_comp, (IMP *)&orig_isicon_get_img_comp)) {
			hooked++;
		}
		Class concCls = objc_getClass("ISConcreteIcon");
		if (concCls != Nil) {
			if (rw_subclass_overrides_sel(concCls, isCls, "imageForImageDescriptor:") &&
			    rw_method_matches_sig(concCls, "imageForImageDescriptor:", '@', '\0', 3u) &&
			    rw_method_arg_matches(concCls, "imageForImageDescriptor:", 2u, '@', '\0') &&
			    rw_hook_method("ISConcreteIcon", "imageForImageDescriptor:", false,
			        (IMP)hook_isconc_img_for_img_desc, (IMP *)&orig_isconc_img_for_img_desc)) {
				hooked++;
			}
			if (rw_subclass_overrides_sel(concCls, isCls, "prepareImageForDescriptor:") &&
			    rw_method_matches_sig(concCls, "prepareImageForDescriptor:", '@', '\0', 3u) &&
			    rw_method_arg_matches(concCls, "prepareImageForDescriptor:", 2u, '@', '\0') &&
			    rw_hook_method("ISConcreteIcon", "prepareImageForDescriptor:", false,
			        (IMP)hook_isconc_prep_img_for_desc, (IMP *)&orig_isconc_prep_img_for_desc)) {
				hooked++;
			}
			if (rw_subclass_overrides_sel(concCls, isCls, "imageForDescriptor:") &&
			    rw_method_matches_sig(concCls, "imageForDescriptor:", '@', '\0', 3u) &&
			    rw_method_arg_matches(concCls, "imageForDescriptor:", 2u, '@', '\0') &&
			    rw_hook_method("ISConcreteIcon", "imageForDescriptor:", false,
			        (IMP)hook_isconc_img_for_desc, (IMP *)&orig_isconc_img_for_desc)) {
				hooked++;
			}
			if (rw_subclass_overrides_sel(concCls, isCls, "getImageForImageDescriptor:completion:") &&
			    rw_method_matches_sig(concCls, "getImageForImageDescriptor:completion:", 'v', '\0', 4u) &&
			    rw_hook_method("ISConcreteIcon", "getImageForImageDescriptor:completion:", false,
			        (IMP)hook_isconc_get_img_comp, (IMP *)&orig_isconc_get_img_comp)) {
				hooked++;
			}
		}
		rw_log("unixnu_auth[Preferences]: ISIcon transparent-56px repair hooks armed (%d)\n", hooked);
	}
}

static void
install_payment_sheet_hooks(void)
{
	if (g_is_preferences) {
		install_storage_hooks();
		install_preferences_icon_hooks();
	}
	if (g_is_payment_angel) {
		static bool done_pk_glyph = false;
		static bool done_tl_alert = false;
		static bool done_spk_sheet = false;
		static bool done_psvc = false;
		if (!done_pk_glyph && objc_getClass("PKGlyphView") != Nil) {
			done_pk_glyph = true;
			if (rw_hook_method("PKGlyphView", "setState:animated:completionHandler:", false,
			        (IMP)hook_pk_glyph_set_state, (IMP *)&orig_pk_glyph_set_state)) {
				rw_log("unixnu_auth[ServicesPaymentAngel]: PKGlyphView 500ms completion watchdog armed\n");
			}
		}
		Class tlCls = objc_getClass("TLAlert");
		if (!done_tl_alert && tlCls != Nil) {
			done_tl_alert = true;
			Method tlm = class_getInstanceMethod(tlCls, sel_registerName("playWithCompletionHandler:"));
			if (tlm != NULL && method_getNumberOfArguments(tlm) == 3u &&
			    rw_method_has_gpr_only_args(tlm, 3u)) {
				char *rt = method_copyReturnType(tlm);
				bool is_v = (rt != NULL && rt[0] == 'v');
				if (rt != NULL) free(rt);
				if (is_v && rw_hook_method("TLAlert", "playWithCompletionHandler:", false,
				        (IMP)hook_tl_alert_play_comp, (IMP *)&orig_tl_alert_play_comp)) {
					rw_log("unixnu_auth[ServicesPaymentAngel]: TLAlert 450ms completion watchdog armed\n");
				}
			}
		}
		if (!done_spk_sheet && objc_getClass("SPKPaymentSheet") != Nil) {
			done_spk_sheet = true;
			(void)rw_hook_method("SPKPaymentSheet", "paymentSheetDidFinish:", false,
			    (IMP)hook_spk_did_finish, (IMP *)&orig_spk_did_finish);
		}
		if (!done_psvc && objc_getClass("PaymentSheetViewController") != Nil) {
			done_psvc = true;
			(void)rw_hook_method("PaymentSheetViewController", "dismissViewControllerAnimated:completion:", false,
			    (IMP)hook_psvc_dismiss, (IMP *)&orig_psvc_dismiss);
		}
	}
	if (g_is_appstored) {
		static bool done_ams_pst = false;
		static bool done_spk_appstored = false;
		static bool done_chk_notify = false;
		static const char *const kPaySubs[] = {
			"payment", "sheet", "auth", "finish", "dismiss", "cancel", "complete", "delegate", "angel", "error", "result"
		};
		if (!done_chk_notify) {
			done_chk_notify = true;
			int notifyTok = 0;
			uint32_t nrc = notify_register_dispatch(UNIXNU_CHECKMARK_NOTIFY_NAME, &notifyTok,
			    dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^(int tok) {
				(void)tok;
				id del = nil, sh = nil;
				rw_spk_get_active_binding(&del, &sh);
				if (del != nil || sh != nil) {
					rw_log("unixnu_auth[appstored]: received PKGlyphView checkmark notify -> arming 850ms recovery\n");
					rw_schedule_appstored_checkmark_recovery(del, sh, "PKGlyphView.notify");
				}
			});
			if (nrc == 0) {
				rw_log("unixnu_auth[appstored]: checkmark Darwin notify listener armed\n");
			}
		}
		Class amsCls = objc_getClass("AMSPaymentSheetTask");
		if (!done_ams_pst && amsCls != Nil) {
			done_ams_pst = true;
			rw_inspect_and_hook_payment_delegate_class(amsCls);
		}
		Class spkCls = objc_getClass("SPKPaymentSheet");
		if (!done_spk_appstored && spkCls != Nil) {
			done_spk_appstored = true;
			rw_dump_objc_methods_matching(spkCls, "SPKPaymentSheet", kPaySubs,
			    sizeof(kPaySubs) / sizeof(kPaySubs[0]), 40);
			if (rw_hook_method("SPKPaymentSheet", "setDelegate:", false,
			        (IMP)hook_spk_set_delegate, (IMP *)&orig_spk_set_delegate)) {
				rw_log("unixnu_auth[appstored]: hooked SPKPaymentSheet -[setDelegate:]\n");
			}
			if (rw_hook_method("SPKPaymentSheet", "dismissWithCompletion:", false,
			        (IMP)hook_spk_dismiss_completion, (IMP *)&orig_spk_dismiss_completion)) {
				rw_log("unixnu_auth[appstored]: hooked SPKPaymentSheet -[dismissWithCompletion:]\n");
			}
			unsigned int mcnt = 0;
			Method *mlist = class_copyMethodList(spkCls, &mcnt);
			bool got_sa3 = false, got_sa4 = false, got_sa5 = false, got_sa6 = false, got_sfin = false;
			for (unsigned int i = 0; i < mcnt && mlist != NULL; i++) {
				SEL sel = method_getName(mlist[i]);
				const char *sname = sel_getName(sel);
				if (sname == NULL) continue;
				unsigned int nargs = method_getNumberOfArguments(mlist[i]);
				if (!rw_method_has_gpr_only_args(mlist[i], nargs)) continue;
				char *rtype = method_copyReturnType(mlist[i]);
				bool is_void = (rtype != NULL && rtype[0] == 'v');
				if (rtype != NULL) free(rtype);
				if (!is_void) continue;
				if (strcasestr(sname, "AuthorizePayment") != NULL &&
				    strcasestr(sname, "Error") == NULL && strcasestr(sname, "Cancel") == NULL) {
					if (nargs == 3u && !got_sa3 && rw_hook_method("SPKPaymentSheet", sname, false,
					        (IMP)hook_spk_auth_3, (IMP *)&orig_spk_auth_3)) {
						got_sa3 = true;
						rw_log("unixnu_auth[appstored]: hooked SPKPaymentSheet -[%s] (auth3)\n", sname);
					} else if (nargs == 4u && !got_sa4 && rw_hook_method("SPKPaymentSheet", sname, false,
					        (IMP)hook_spk_auth_4, (IMP *)&orig_spk_auth_4)) {
						got_sa4 = true;
						rw_log("unixnu_auth[appstored]: hooked SPKPaymentSheet -[%s] (auth4)\n", sname);
					} else if (nargs == 5u && !got_sa5 && rw_hook_method("SPKPaymentSheet", sname, false,
					        (IMP)hook_spk_auth_5, (IMP *)&orig_spk_auth_5)) {
						got_sa5 = true;
						rw_log("unixnu_auth[appstored]: hooked SPKPaymentSheet -[%s] (auth5)\n", sname);
					} else if (nargs == 6u && !got_sa6 && rw_hook_method("SPKPaymentSheet", sname, false,
					        (IMP)hook_spk_auth_6, (IMP *)&orig_spk_auth_6)) {
						got_sa6 = true;
						rw_log("unixnu_auth[appstored]: hooked SPKPaymentSheet -[%s] (auth6)\n", sname);
					}
				} else if (!got_sfin && nargs == 3u &&
				    (strcasestr(sname, "DidFinish") != NULL || strcasestr(sname, "didFinish") != NULL)) {
					if (rw_hook_method("SPKPaymentSheet", sname, false,
					        (IMP)hook_spk_did_finish, (IMP *)&orig_spk_did_finish)) {
						got_sfin = true;
						rw_log("unixnu_auth[appstored]: hooked SPKPaymentSheet -[%s] (fin3)\n", sname);
					}
				}
			}
			if (mlist != NULL) free(mlist);
			rw_scan_and_hook_xpc_client_classes();
		}
	}
}

static void
rw_install_all_objc_hooks(void)
{
	pthread_mutex_lock(&g_store_hook_lock);
	if (g_is_passd) {
		install_passd_hooks();
		install_fp_guard_hooks();
		pthread_mutex_unlock(&g_store_hook_lock);
		return;
	}
	if (g_is_fp_guard_only) {
		install_fp_guard_hooks();
		pthread_mutex_unlock(&g_store_hook_lock);
		return;
	}
	if (g_is_preferences) {
		install_anisette_hooks();
		install_storage_hooks();
		install_preferences_icon_hooks();
		install_non_sep_biometrics_hooks();
		pthread_mutex_unlock(&g_store_hook_lock);
		return;
	}
	try_hook_pat();
	install_mescal_hooks();
	install_store_hooks();
	install_anisette_hooks();
	install_appstored_download_hooks();
	install_non_sep_biometrics_hooks();
	install_payment_sheet_hooks();
	if (g_is_appstore &&
	    __atomic_load_n(&g_store_ams_done, __ATOMIC_ACQUIRE) != 0 &&
	    __atomic_load_n(&g_store_ams_ui_dialog_done, __ATOMIC_ACQUIRE) != 0 &&
	    __atomic_load_n(&g_store_rp_done, __ATOMIC_ACQUIRE) != 0 &&
	    __atomic_load_n(&g_store_req_done, __ATOMIC_ACQUIRE) != 0 &&
	    __atomic_load_n(&g_mescal_ams_done, __ATOMIC_ACQUIRE) != 0 &&
	    __atomic_load_n(&g_ams_ani_done, __ATOMIC_ACQUIRE) != 0 &&
	    __atomic_load_n(&g_ams_kb_done, __ATOMIC_ACQUIRE) != 0 &&
	    __atomic_load_n(&g_pat_hooked, __ATOMIC_ACQUIRE) != 0) {
		__atomic_store_n(&g_appstore_all_done, 1, __ATOMIC_RELEASE);
	}
	pthread_mutex_unlock(&g_store_hook_lock);
}

static BOOL (*orig_bundle_load)(id, SEL);
static BOOL
hook_bundle_load(id self, SEL _cmd)
{
	BOOL (*orig_fn)(id, SEL) = __atomic_load_n(&orig_bundle_load, __ATOMIC_ACQUIRE);
	if (orig_fn == NULL) {
		return NO;
	}
	uint32_t before = __atomic_load_n(&g_late_image_epoch, __ATOMIC_ACQUIRE);
	BOOL ok = orig_fn(self, _cmd);
	uint32_t after = __atomic_load_n(&g_late_image_epoch, __ATOMIC_ACQUIRE);
	if (rw_bundle_load_needs_rehook(ok, before, after) && t_in_bundle_rehook == 0) {
		t_in_bundle_rehook++;
		rw_install_all_objc_hooks();
		t_in_bundle_rehook--;
	}
	return ok;
}

static BOOL (*orig_bundle_load_err)(id, SEL, NSError *__autoreleasing *);
static BOOL
hook_bundle_load_err(id self, SEL _cmd, NSError *__autoreleasing *error)
{
	BOOL (*orig_fn)(id, SEL, NSError *__autoreleasing *) =
	    __atomic_load_n(&orig_bundle_load_err, __ATOMIC_ACQUIRE);
	if (orig_fn == NULL) {
		return NO;
	}
	uint32_t before = __atomic_load_n(&g_late_image_epoch, __ATOMIC_ACQUIRE);
	BOOL ok = orig_fn(self, _cmd, error);
	uint32_t after = __atomic_load_n(&g_late_image_epoch, __ATOMIC_ACQUIRE);
	if (rw_bundle_load_needs_rehook(ok, before, after) && t_in_bundle_rehook == 0) {
		t_in_bundle_rehook++;
		rw_install_all_objc_hooks();
		t_in_bundle_rehook--;
	}
	return ok;
}

static Class (*orig_bundle_principal_class)(id, SEL);
static Class
hook_bundle_principal_class(id self, SEL _cmd)
{
	Class (*orig_fn)(id, SEL) = __atomic_load_n(&orig_bundle_principal_class, __ATOMIC_ACQUIRE);
	if (orig_fn == NULL) {
		return Nil;
	}
	uint32_t before = __atomic_load_n(&g_late_image_epoch, __ATOMIC_ACQUIRE);
	Class cls = orig_fn(self, _cmd);
	uint32_t after = __atomic_load_n(&g_late_image_epoch, __ATOMIC_ACQUIRE);
	if (rw_bundle_load_needs_rehook(cls != Nil, before, after) && t_in_bundle_rehook == 0) {
		t_in_bundle_rehook++;
		rw_install_all_objc_hooks();
		t_in_bundle_rehook--;
	}
	return cls;
}

static void
install_bundle_rehook(void)
{
	static bool done_bundle = false;
	if (done_bundle || objc_getClass("NSBundle") == Nil) {
		return;
	}
	int cnt = 0;
	cnt += rw_hook_method("NSBundle", "load", false,
	    (IMP)hook_bundle_load, (IMP *)&orig_bundle_load) ? 1 : 0;
	cnt += rw_hook_method("NSBundle", "loadAndReturnError:", false,
	    (IMP)hook_bundle_load_err, (IMP *)&orig_bundle_load_err) ? 1 : 0;
	cnt += rw_hook_method("NSBundle", "principalClass", false,
	    (IMP)hook_bundle_principal_class, (IMP *)&orig_bundle_principal_class) ? 1 : 0;
	if (cnt > 0) {
		done_bundle = true;
	}
}

static_assert(RW_STORE_MH_MAGIC_64 == MH_MAGIC_64 &&
    RW_STORE_MIN_DYLIB_NAME_OFF == sizeof(struct dylib_command),
    "Mach-O 64/dylib_command constants mismatch");

static bool
rw_store_hooks_complete_for_proc(void)
{
	if (g_is_preferences && __atomic_load_n(&g_pref_storage_done, __ATOMIC_ACQUIRE) == 0) {
		return false;
	}
	return !rw_store_should_register_late_hooks_v23(
	    g_is_passd, g_is_preferences, g_is_akd, g_is_fp_guard_only, g_is_appstore,
	    __atomic_load_n(&g_passd_all_done, __ATOMIC_ACQUIRE) != 0,
	    __atomic_load_n(&g_pref_all_done, __ATOMIC_ACQUIRE) != 0,
	    __atomic_load_n(&g_akd_all_done, __ATOMIC_ACQUIRE) != 0,
	    __atomic_load_n(&g_fp_guard_only_all_done, __ATOMIC_ACQUIRE) != 0,
	    __atomic_load_n(&g_appstore_all_done, __ATOMIC_ACQUIRE) != 0);
}

static volatile int g_in_add_image_register = 0;

static void
rw_image_added(const struct mach_header *hdr, intptr_t slide)
{
	(void)slide;
	if (__atomic_load_n(&g_in_add_image_register, __ATOMIC_ACQUIRE) != 0) {
		return;
	}
	if (hdr == NULL || hdr->magic != MH_MAGIC_64) {
		return;
	}
	const struct mach_header_64 *hdr64 = (const struct mach_header_64 *)hdr;
	if (!rw_store_macho_header_valid(hdr64->magic, hdr64->ncmds, hdr64->sizeofcmds)) {
		return;
	}
	const uint8_t *cmds_base = (const uint8_t *)(hdr64 + 1);
	uint32_t cmds_size = hdr64->sizeofcmds;
	uint32_t off = 0u;
	const char *name = NULL;
	for (uint32_t i = 0; i < hdr64->ncmds && off <= cmds_size; i++) {
		if (cmds_size - off < sizeof(struct load_command)) {
			break;
		}
		const struct load_command *cmd = (const struct load_command *)(cmds_base + off);
		if (cmd->cmdsize < sizeof(struct load_command) || cmd->cmdsize > cmds_size - off) {
			break;
		}
		if (cmd->cmd == LC_ID_DYLIB && cmd->cmdsize >= sizeof(struct dylib_command)) {
			uint32_t noff = ((const struct dylib_command *)cmd)->dylib.name.offset;
			if (rw_store_dylib_name_offset_valid(noff, cmd->cmdsize)) {
				const char *cand = (const char *)cmd + noff;
				size_t avail = (size_t)(cmd->cmdsize - noff);
				if (memchr(cand, '\0', avail) != NULL) {
					name = cand;
				}
			}
			break;
		}
		off += cmd->cmdsize;
	}
	const char *base = NULL;
	if (name != NULL) {
		base = strrchr(name, '/');
		base = base != NULL ? base + 1 : name;
	}
	bool complete = rw_store_hooks_complete_for_proc();
	uint32_t act = rw_store_add_image_decide_v20(
	    false, g_is_passd, g_is_preferences, g_wants_vfx,
	    false,
	    complete, hdr64->filetype, base != NULL, base);
	if (!complete && (act & RW_STORE_IMG_ACT_REHOOK) == 0u && base != NULL &&
	    rw_store_image_wants_rehook_w22(g_is_passd, g_is_preferences, g_is_fp_guard_only, base)) {
		act |= RW_STORE_IMG_ACT_REHOOK;
	}
	if (g_is_preferences && __atomic_load_n(&g_pref_storage_done, __ATOMIC_ACQUIRE) == 0 &&
	    (hdr64->filetype == MH_BUNDLE ||
	     (base != NULL && (strstr(base, "StorageSettings") != NULL || strstr(base, "StorageData") != NULL ||
	                       strstr(base, "SpaceAttribution") != NULL || strstr(base, "Settings") != NULL)))) {
		act |= RW_STORE_IMG_ACT_REHOOK;
	}
	if ((g_is_appstore || g_is_appstored) && __atomic_load_n(&g_store_ams_ui_dialog_done, __ATOMIC_ACQUIRE) == 0 &&
	    base != NULL && strstr(base, "AppleMediaServicesUI") != NULL) {
		act |= RW_STORE_IMG_ACT_REHOOK;
	}
	if ((g_is_appstored || g_is_payment_angel) && base != NULL &&
	    (strstr(base, "ServicesPayment") != NULL || strstr(base, "AppleMediaServices") != NULL ||
	     strstr(base, "PassKit") != NULL || strstr(base, "ToneLibrary") != NULL)) {
		act |= RW_STORE_IMG_ACT_REHOOK;
	}
	if ((act & RW_STORE_IMG_ACT_PROBE_VFX) != 0u) {
		/* RedwoodMetal.bundle is MH_BUNDLE (no LC_ID_DYLIB); only UI/VFX processes probe it */
		try_hook_metal_vfx();
	}
	if ((act & RW_STORE_IMG_ACT_REHOOK) != 0u) {
		__atomic_fetch_add(&g_late_image_epoch, 1u, __ATOMIC_ACQ_REL);
		/*
		 * NEVER run ObjC swizzling or acquire g_store_hook_lock synchronously inside
		 * dyld4's add_image callback (loader lock AB/BA deadlock risk, and libobjc
		 * map_images has not registered newly loaded classes yet).
		 * NSBundle -load* callers re-hook synchronously via g_late_image_epoch right
		 * after dlopen releases dyld4's lock; raw dlopen() callers are covered by a
		 * coalesced async pass on rw_rehook_queue() outside the loader lock.
		 */
		if (!rw_store_hooks_complete_for_proc() &&
		    __atomic_exchange_n(&g_late_retry_armed, 1, __ATOMIC_ACQ_REL) == 0) {
			dispatch_queue_t q = rw_rehook_queue();
			dispatch_async(q, ^{
				if (!rw_store_hooks_complete_for_proc()) {
					rw_install_all_objc_hooks();
				}
			});
			dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 50LL * NSEC_PER_MSEC), q, ^{
				__atomic_store_n(&g_late_retry_armed, 0, __ATOMIC_RELEASE);
				if (!rw_store_hooks_complete_for_proc()) {
					rw_install_all_objc_hooks();
				}
			});
		}
	}
}

static void
rw_register_add_image_cb(void)
{
	/*
	 * Pre-initialize the serial rehook queue BEFORE registering rw_image_added so the
	 * add_image callback never executes dispatch_once under dyld4's loader lock.
	 * _dyld_register_func_for_add_image replays every already-loaded image synchronously
	 * before returning; suppress that 400-600x replay storm since unixnu_apple_auth_store_init()
	 * just completed the full initial hook pass.
	 */
	(void)rw_rehook_queue();
	__atomic_store_n(&g_in_add_image_register, 1, __ATOMIC_RELEASE);
	_dyld_register_func_for_add_image(rw_image_added);
	__atomic_store_n(&g_in_add_image_register, 0, __ATOMIC_RELEASE);
	if (!rw_store_hooks_complete_for_proc()) {
		rw_install_all_objc_hooks();
	}
}

static void
rw_load_storefront(void)
{
	char buf[64] = "";
	int fd = rw_open_retry(RW_STOREFRONT_PERSIST_PATH, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0);
	if (fd >= 0) {
		struct stat st;
		if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode)) {
			ssize_t n;
			do {
				n = read(fd, buf, sizeof(buf) - 1u);
			} while (n < 0 && errno == EINTR);
			if (n > 0) {
				buf[n] = '\0';
				buf[strcspn(buf, "\r\n \t")] = '\0';
			}
		}
		close(fd);
	}
	NSString *parsed = buf[0] != '\0' ? [NSString stringWithUTF8String:buf] : nil;
	if (rw_storefront_is_valid(parsed)) {
		rw_learn_storefront(parsed, false);
	} else {
		rw_learn_storefront(@DEFAULT_STOREFRONT, false);
	}
}

/* =========================================================================
 * Xiaomi Smart Pen BLE GATT + NT36532 Battery + Battery Widget + Settings
 * Bluetooth + Crash-Safe SpringBoard Top-Pill HUD (liuqin-b102).
 * ========================================================================= */
#define RW_PEN_NOTIFY_NAME "org.unixnu.liuqin.pen.state"
#define RW_PEN_BAT_UNKNOWN 0xFF

typedef id (*rw_pen_init0_fn_t)(__attribute__((ns_consumed)) id, SEL) __attribute__((ns_returns_retained));
typedef id (*rw_pen_init1_id_fn_t)(__attribute__((ns_consumed)) id, SEL, id) __attribute__((ns_returns_retained));
typedef id (*rw_pen_init_rect_fn_t)(__attribute__((ns_consumed)) id, SEL, struct rw_cgrect) __attribute__((ns_returns_retained));
typedef id (*rw_pen_init3_fn_t)(__attribute__((ns_consumed)) id, SEL, id, id, id) __attribute__((ns_returns_retained));

static int g_rw_pen_notify_tok = -1;
static int g_rw_pen_bat = RW_PEN_BAT_UNKNOWN;
static bool g_rw_pen_connected = false;
static bool g_rw_pen_ble_connected = false;
static double g_rw_pen_last_hud_sec = -1000.0;
static int g_rw_pen_last_hud_bat = RW_PEN_BAT_UNKNOWN;
static bool g_rw_pen_last_hud_ble = false;
static id g_rw_pen_hud_window = nil;
static id g_rw_pen_bc_device = nil;
static id g_rw_pen_ble_delegate = nil;
static id g_rw_pen_ble_central = nil;
static id g_rw_pen_ble_peripheral = nil;
static dispatch_queue_t g_rw_pen_ble_queue = nil;
static bool g_rw_pen_ble_scanning = false;
static volatile int g_rw_pen_pref_bt_hooked = 0;
static volatile int g_rw_pen_pref_in_add_img = 0;
static volatile int g_rw_pen_pref_rehook_armed = 0;
static volatile int g_rw_pen_sb_bc_hooked = 0;

static bool
rw_pen_name_matches(NSString *name)
{
	if (name == nil || ![name isKindOfClass:[NSString class]] || name.length == 0) {
		return false;
	}
	NSString *low = [name lowercaseString];
	if ([low containsString:@"xiaomi"] &&
	    ([low containsString:@"pen"] || [low containsString:@"stylus"])) {
		return true;
	}
	return [low containsString:@"mi smart pen"] ||
	       [low containsString:@"focus pen"] ||
	       [low containsString:@"smart pen"];
}

static void
rw_pen_ensure_notify_tok(void)
{
	if (g_rw_pen_notify_tok < 0) {
		(void)notify_register_check(RW_PEN_NOTIFY_NAME, &g_rw_pen_notify_tok);
	}
}

static void
rw_pen_read_shared_state(int *out_bat, bool *out_conn, bool *out_ble, uint32_t *out_ts)
{
	rw_pen_ensure_notify_tok();
	uint64_t packed = 0ULL;
	if (g_rw_pen_notify_tok >= 0) {
		(void)notify_get_state(g_rw_pen_notify_tok, &packed);
	}
	int bat = (int)(packed & 0xFFULL);
	if (bat > 100) bat = RW_PEN_BAT_UNKNOWN;
	bool ble = ((packed & (1ULL << 9)) != 0ULL);
	bool docked = ((packed & (1ULL << 10)) != 0ULL);
	bool conn = ((packed & (1ULL << 8)) != 0ULL) || ble || docked;
	uint32_t ts = (uint32_t)((packed >> 16) & 0xFFFFFFFFULL);
	/* Direct live fallback from ADSP magnetic dock/SOC sysctl (sandbox-exempt kern.liuqin_slpi_*). */
	struct {
		uint32_t seq;
		uint32_t docked;
		uint32_t soc;
		uint32_t valid_mask;
		int32_t  tx_iout;
		int32_t  tx_vout;
		int32_t  hall3;
		int32_t  hall4;
	} dock = {};
	size_t dlen = sizeof(dock);
	if (sysctlbyname("kern.liuqin_slpi_pen_dock", &dock, &dlen, NULL, 0) == 0 && dlen == sizeof(dock)) {
		if (dock.soc <= 100u) {
			bat = (int)dock.soc;
		}
		if (dock.docked != 0u) {
			docked = true;
			conn = true;
		}
	}
	uint32_t now_sec = (uint32_t)time(NULL);
	if (!ble && !docked && conn && ts > 0u && now_sec > ts && (now_sec - ts) > 600u) {
		conn = false;
	}
	if (out_bat) *out_bat = bat;
	if (out_conn) *out_conn = conn;
	if (out_ble) *out_ble = ble;
	if (out_ts) *out_ts = ts;
}

static void
rw_pen_write_shared_state(int bat, bool conn, bool ble, bool do_post)
{
	rw_pen_ensure_notify_tok();
	uint64_t existing = 0ULL;
	if (g_rw_pen_notify_tok >= 0) {
		(void)notify_get_state(g_rw_pen_notify_tok, &existing);
	}
	uint64_t docked_bit = existing & (1ULL << 10);
	uint64_t b = (bat >= 0 && bat <= 100) ? (uint64_t)bat : 0xFFULL;
	uint64_t ts = (uint64_t)((uint32_t)time(NULL));
	uint64_t packed = b | (conn ? (1ULL << 8) : 0ULL) | (ble ? (1ULL << 9) : 0ULL) | docked_bit | (ts << 16);
	if (g_rw_pen_notify_tok >= 0) {
		(void)notify_set_state(g_rw_pen_notify_tok, packed);
	}
	if (do_post) {
		(void)notify_post(RW_PEN_NOTIFY_NAME);
	}
}

static void
rw_pen_show_hud_pill(int bat_pct, bool ble_connected)
{
	dispatch_async(dispatch_get_main_queue(), ^{
		const double now_s = (double)time(NULL);
		const bool has_bat = (bat_pct >= 0 && bat_pct <= 100);
		const bool bat_changed = (has_bat && bat_pct != g_rw_pen_last_hud_bat);
		const bool ble_newly_conn = (ble_connected && !g_rw_pen_last_hud_ble);
		if ((now_s - g_rw_pen_last_hud_sec) < 15.0 && !bat_changed && !ble_newly_conn) {
			return;
		}
		g_rw_pen_last_hud_sec = now_s;
		if (has_bat) g_rw_pen_last_hud_bat = bat_pct;
		g_rw_pen_last_hud_ble = ble_connected;

		Class uiAppCls = objc_getClass("UIApplication");
		Class uiWinCls = objc_getClass("UIWindow");
		Class uiViewCls = objc_getClass("UIView");
		Class uiVfxCls = objc_getClass("UIVisualEffectView");
		Class uiBlurCls = objc_getClass("UIBlurEffect");
		Class uiLblCls = objc_getClass("UILabel");
		Class uiColorCls = objc_getClass("UIColor");
		Class uiFontCls = objc_getClass("UIFont");
		Class uiVcCls = objc_getClass("UIViewController");
		if (!uiAppCls || !uiWinCls || !uiViewCls || !uiLblCls || !uiColorCls || !uiFontCls || !uiVcCls) {
			return;
		}
		id app = ((id (*)(id, SEL))objc_msgSend)((id)uiAppCls, sel_registerName("sharedApplication"));
		if (!app) return;

		id activeScene = nil;
		SEL sScenes = sel_registerName("connectedScenes");
		Class winSceneCls = objc_getClass("UIWindowScene");
		if (winSceneCls && [app respondsToSelector:sScenes]) {
			NSSet *scenes = ((id (*)(id, SEL))objc_msgSend)(app, sScenes);
			SEL sActState = sel_registerName("activationState");
			for (id sc in scenes) {
				if (![sc isKindOfClass:winSceneCls]) continue;
				NSInteger st = [sc respondsToSelector:sActState]
				    ? ((NSInteger (*)(id, SEL))objc_msgSend)(sc, sActState)
				    : 0;
				if (st == 0) { activeScene = sc; break; }
				if (!activeScene && st == 1) activeScene = sc;
			}
		}

		if (g_rw_pen_hud_window != nil) {
			((void (*)(id, SEL, BOOL))objc_msgSend)(g_rw_pen_hud_window, sel_registerName("setHidden:"), YES);
			((void (*)(id, SEL, id))objc_msgSend)(g_rw_pen_hud_window, sel_registerName("setRootViewController:"), nil);
			g_rw_pen_hud_window = nil;
		}

		double screenW = 1024.0;
		Class uiScreenCls = objc_getClass("UIScreen");
		if (uiScreenCls) {
			id mainScr = ((id (*)(id, SEL))objc_msgSend)((id)uiScreenCls, sel_registerName("mainScreen"));
			if (mainScr && [mainScr respondsToSelector:sel_registerName("bounds")]) {
				struct rw_cgrect sb = ((struct rw_cgrect (*)(id, SEL))objc_msgSend)(mainScr, sel_registerName("bounds"));
				if (sb.width > 200.0) screenW = sb.width;
			}
		}
		const double pillW = 256.0;
		const double pillH = 48.0;
		const double pillX = (screenW - pillW) * 0.5;
		const double pillY = 24.0;
		struct rw_cgrect winFrame = { pillX, pillY, pillW, pillH };
		struct rw_cgrect hiddenFrame = { 0.0, -28.0, pillW, pillH };
		struct rw_cgrect shownFrame = { 0.0, 0.0, pillW, pillH };

		id win = nil;
		if (activeScene && [uiWinCls instancesRespondToSelector:sel_registerName("initWithWindowScene:")]) {
			id rawWin = ((rw_objc_alloc_fn_t)objc_msgSend)((id)uiWinCls, sel_registerName("alloc"));
			win = ((rw_pen_init1_id_fn_t)objc_msgSend)(rawWin, sel_registerName("initWithWindowScene:"), activeScene);
			if (win) {
				((void (*)(id, SEL, struct rw_cgrect))objc_msgSend)(win, sel_registerName("setFrame:"), winFrame);
			}
		} else {
			id rawWin = ((rw_objc_alloc_fn_t)objc_msgSend)((id)uiWinCls, sel_registerName("alloc"));
			win = ((rw_pen_init_rect_fn_t)objc_msgSend)(rawWin, sel_registerName("initWithFrame:"), winFrame);
		}
		if (!win) return;

		id clearClr = ((id (*)(id, SEL))objc_msgSend)((id)uiColorCls, sel_registerName("clearColor"));
		((void (*)(id, SEL, double))objc_msgSend)(win, sel_registerName("setWindowLevel:"), 2000.0);
		((void (*)(id, SEL, id))objc_msgSend)(win, sel_registerName("setBackgroundColor:"), clearClr);
		((void (*)(id, SEL, BOOL))objc_msgSend)(win, sel_registerName("setUserInteractionEnabled:"), NO);

		id rawVc = ((rw_objc_alloc_fn_t)objc_msgSend)((id)uiVcCls, sel_registerName("alloc"));
		id vc = ((rw_pen_init0_fn_t)objc_msgSend)(rawVc, sel_registerName("init"));
		if (!vc) return;
		id rootView = ((id (*)(id, SEL))objc_msgSend)(vc, sel_registerName("view"));
		if (!rootView) return;
		((void (*)(id, SEL, struct rw_cgrect))objc_msgSend)(rootView, sel_registerName("setFrame:"), shownFrame);
		((void (*)(id, SEL, id))objc_msgSend)(rootView, sel_registerName("setBackgroundColor:"), clearClr);

		id pill = nil;
		if (uiVfxCls && uiBlurCls && [uiBlurCls respondsToSelector:sel_registerName("effectWithStyle:")]) {
			id blur = ((id (*)(id, SEL, NSInteger))objc_msgSend)((id)uiBlurCls, sel_registerName("effectWithStyle:"), 8);
			if (blur) {
				id rawVfx = ((rw_objc_alloc_fn_t)objc_msgSend)((id)uiVfxCls, sel_registerName("alloc"));
				pill = ((rw_pen_init1_id_fn_t)objc_msgSend)(rawVfx, sel_registerName("initWithEffect:"), blur);
				if (pill) {
					((void (*)(id, SEL, struct rw_cgrect))objc_msgSend)(pill, sel_registerName("setFrame:"), hiddenFrame);
				}
			}
		}
		if (!pill) {
			id rawV = ((rw_objc_alloc_fn_t)objc_msgSend)((id)uiViewCls, sel_registerName("alloc"));
			pill = ((rw_pen_init_rect_fn_t)objc_msgSend)(rawV, sel_registerName("initWithFrame:"), hiddenFrame);
			if (pill) {
				id bg = ((id (*)(id, SEL, double, double))objc_msgSend)(
				    (id)uiColorCls, sel_registerName("colorWithWhite:alpha:"), 0.14, 0.92);
				((void (*)(id, SEL, id))objc_msgSend)(pill, sel_registerName("setBackgroundColor:"), bg);
			}
		}
		if (!pill) return;
		id pillLayer = ((id (*)(id, SEL))objc_msgSend)(pill, sel_registerName("layer"));
		if (pillLayer) {
			((void (*)(id, SEL, double))objc_msgSend)(pillLayer, sel_registerName("setCornerRadius:"), 24.0);
			((void (*)(id, SEL, BOOL))objc_msgSend)(pillLayer, sel_registerName("setMasksToBounds:"), YES);
		}
		id contentParent = [pill respondsToSelector:sel_registerName("contentView")]
		    ? ((id (*)(id, SEL))objc_msgSend)(pill, sel_registerName("contentView"))
		    : pill;

		double textLeft = 18.0;
		Class uiImgCls = objc_getClass("UIImage");
		Class uiImgViewCls = objc_getClass("UIImageView");
		if (uiImgCls && uiImgViewCls && [uiImgCls respondsToSelector:sel_registerName("systemImageNamed:")]) {
			id sym = ((id (*)(id, SEL, id))objc_msgSend)((id)uiImgCls, sel_registerName("systemImageNamed:"), @"applepencil");
			if (!sym) {
				sym = ((id (*)(id, SEL, id))objc_msgSend)((id)uiImgCls, sel_registerName("systemImageNamed:"), @"pencil.tip");
			}
			if (sym) {
				id rawIv = ((rw_objc_alloc_fn_t)objc_msgSend)((id)uiImgViewCls, sel_registerName("alloc"));
				struct rw_cgrect ivRect = { 16.0, 13.0, 22.0, 22.0 };
				id iv = ((rw_pen_init_rect_fn_t)objc_msgSend)(rawIv, sel_registerName("initWithFrame:"), ivRect);
				if (iv) {
					((void (*)(id, SEL, id))objc_msgSend)(iv, sel_registerName("setImage:"), sym);
					((void (*)(id, SEL, NSInteger))objc_msgSend)(iv, sel_registerName("setContentMode:"), 1);
					if ([uiColorCls respondsToSelector:sel_registerName("labelColor")]) {
						id tint = ((id (*)(id, SEL))objc_msgSend)((id)uiColorCls, sel_registerName("labelColor"));
						((void (*)(id, SEL, id))objc_msgSend)(iv, sel_registerName("setTintColor:"), tint);
					}
					((void (*)(id, SEL, id))objc_msgSend)(contentParent, sel_registerName("addSubview:"), iv);
					textLeft = 44.0;
				}
			}
		}

		id rawTitle = ((rw_objc_alloc_fn_t)objc_msgSend)((id)uiLblCls, sel_registerName("alloc"));
		struct rw_cgrect titleRect = { textLeft, 0.0, pillW - textLeft - 72.0, pillH };
		id titleLbl = ((rw_pen_init_rect_fn_t)objc_msgSend)(rawTitle, sel_registerName("initWithFrame:"), titleRect);
		if (titleLbl) {
			((void (*)(id, SEL, id))objc_msgSend)(titleLbl, sel_registerName("setText:"), @"Xiaomi Smart Pen");
			id fnt = ((id (*)(id, SEL, double, double))objc_msgSend)(
			    (id)uiFontCls, sel_registerName("systemFontOfSize:weight:"), 13.0, 0.23);
			if (fnt) ((void (*)(id, SEL, id))objc_msgSend)(titleLbl, sel_registerName("setFont:"), fnt);
			if ([uiColorCls respondsToSelector:sel_registerName("labelColor")]) {
				id lc = ((id (*)(id, SEL))objc_msgSend)((id)uiColorCls, sel_registerName("labelColor"));
				((void (*)(id, SEL, id))objc_msgSend)(titleLbl, sel_registerName("setTextColor:"), lc);
			}
			((void (*)(id, SEL, id))objc_msgSend)(contentParent, sel_registerName("addSubview:"), titleLbl);
		}

		id rawBat = ((rw_objc_alloc_fn_t)objc_msgSend)((id)uiLblCls, sel_registerName("alloc"));
		struct rw_cgrect batRect = { pillW - 70.0, 11.0, 56.0, 26.0 };
		id batLbl = ((rw_pen_init_rect_fn_t)objc_msgSend)(rawBat, sel_registerName("initWithFrame:"), batRect);
		if (batLbl) {
			NSString *badgeText = has_bat
			    ? [NSString stringWithFormat:@"%d%%", bat_pct]
			    : @"\u5df2\u8fde\u63a5";
			((void (*)(id, SEL, id))objc_msgSend)(batLbl, sel_registerName("setText:"), badgeText);
			((void (*)(id, SEL, NSInteger))objc_msgSend)(batLbl, sel_registerName("setTextAlignment:"), 1);
			id fnt = ((id (*)(id, SEL, double, double))objc_msgSend)(
			    (id)uiFontCls, sel_registerName("systemFontOfSize:weight:"), 12.0, 0.30);
			if (fnt) ((void (*)(id, SEL, id))objc_msgSend)(batLbl, sel_registerName("setFont:"), fnt);
			SEL clrSel = (!has_bat || bat_pct > 20) ? sel_registerName("systemGreenColor")
			    : (bat_pct > 10 ? sel_registerName("systemOrangeColor") : sel_registerName("systemRedColor"));
			if ([uiColorCls respondsToSelector:clrSel]) {
				id bc = ((id (*)(id, SEL))objc_msgSend)((id)uiColorCls, clrSel);
				((void (*)(id, SEL, id))objc_msgSend)(batLbl, sel_registerName("setTextColor:"), bc);
			}
			((void (*)(id, SEL, id))objc_msgSend)(contentParent, sel_registerName("addSubview:"), batLbl);
		}

		((void (*)(id, SEL, id))objc_msgSend)(rootView, sel_registerName("addSubview:"), pill);
		((void (*)(id, SEL, double))objc_msgSend)(pill, sel_registerName("setAlpha:"), 0.0);
		((void (*)(id, SEL, id))objc_msgSend)(win, sel_registerName("setRootViewController:"), vc);
		((void (*)(id, SEL, BOOL))objc_msgSend)(win, sel_registerName("setHidden:"), NO);
		g_rw_pen_hud_window = win;

		SEL sAnim = sel_registerName("animateWithDuration:animations:completion:");
		if ([uiViewCls respondsToSelector:sAnim]) {
			void (^slideIn)(void) = ^{
				((void (*)(id, SEL, struct rw_cgrect))objc_msgSend)(pill, sel_registerName("setFrame:"), shownFrame);
				((void (*)(id, SEL, double))objc_msgSend)(pill, sel_registerName("setAlpha:"), 1.0);
			};
			((void (*)(id, SEL, double, void (^)(void), void (^)(BOOL)))objc_msgSend)(
			    (id)uiViewCls, sAnim, 0.28, slideIn, nil);
		} else {
			((void (*)(id, SEL, struct rw_cgrect))objc_msgSend)(pill, sel_registerName("setFrame:"), shownFrame);
			((void (*)(id, SEL, double))objc_msgSend)(pill, sel_registerName("setAlpha:"), 1.0);
		}

		id capturedWin = win;
		dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2.6 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
			if (g_rw_pen_hud_window != capturedWin) return;
			if ([uiViewCls respondsToSelector:sAnim]) {
				void (^slideOut)(void) = ^{
					((void (*)(id, SEL, struct rw_cgrect))objc_msgSend)(pill, sel_registerName("setFrame:"), hiddenFrame);
					((void (*)(id, SEL, double))objc_msgSend)(pill, sel_registerName("setAlpha:"), 0.0);
				};
				void (^cleanup)(BOOL) = ^(BOOL finished) {
					(void)finished;
					if (g_rw_pen_hud_window == capturedWin) {
						((void (*)(id, SEL, BOOL))objc_msgSend)(capturedWin, sel_registerName("setHidden:"), YES);
						((void (*)(id, SEL, id))objc_msgSend)(capturedWin, sel_registerName("setRootViewController:"), nil);
						g_rw_pen_hud_window = nil;
					}
				};
				((void (*)(id, SEL, double, void (^)(void), void (^)(BOOL)))objc_msgSend)(
				    (id)uiViewCls, sAnim, 0.25, slideOut, cleanup);
			} else {
				((void (*)(id, SEL, BOOL))objc_msgSend)(capturedWin, sel_registerName("setHidden:"), YES);
				((void (*)(id, SEL, id))objc_msgSend)(capturedWin, sel_registerName("setRootViewController:"), nil);
				g_rw_pen_hud_window = nil;
			}
		});
	});
}

static id
rw_pen_build_or_update_bc_device(int bat_pct, bool connected)
{
	Class bcDevCls = objc_getClass("BCBatteryDevice");
	if (!bcDevCls) return nil;
	if (!g_rw_pen_bc_device) {
		SEL sFactory = sel_registerName("batteryDeviceWithIdentifier:vendor:productIdentifier:parts:matchIdentifier:");
		if ([bcDevCls respondsToSelector:sFactory]) {
			g_rw_pen_bc_device = ((id (*)(id, SEL, id, NSInteger, NSInteger, NSUInteger, id))objc_msgSend)(
			    (id)bcDevCls, sFactory, @"org.unixnu.liuqin.xiaomi-smart-pen", 1, 0x0277, 0u, @"XiaomiSmartPen");
		}
		if (!g_rw_pen_bc_device) {
			id raw = ((rw_objc_alloc_fn_t)objc_msgSend)((id)bcDevCls, sel_registerName("alloc"));
			g_rw_pen_bc_device = ((rw_pen_init0_fn_t)objc_msgSend)(raw, sel_registerName("init"));
		}
	}
	id dev = g_rw_pen_bc_device;
	if (!dev) return nil;
	if ([dev respondsToSelector:sel_registerName("setName:")]) {
		((void (*)(id, SEL, id))objc_msgSend)(dev, sel_registerName("setName:"), @"Xiaomi Smart Pen");
	}
	if ([dev respondsToSelector:sel_registerName("setConnected:")]) {
		((void (*)(id, SEL, BOOL))objc_msgSend)(dev, sel_registerName("setConnected:"), connected ? YES : NO);
	}
	if ([dev respondsToSelector:sel_registerName("setInternal:")]) {
		((void (*)(id, SEL, BOOL))objc_msgSend)(dev, sel_registerName("setInternal:"), NO);
	}
	if ([dev respondsToSelector:sel_registerName("setPowerSource:")]) {
		((void (*)(id, SEL, BOOL))objc_msgSend)(dev, sel_registerName("setPowerSource:"), YES);
	}
	if ([dev respondsToSelector:sel_registerName("setTransportType:")]) {
		((void (*)(id, SEL, NSInteger))objc_msgSend)(dev, sel_registerName("setTransportType:"), 3);
	}
	if ([dev respondsToSelector:sel_registerName("setAccessoryCategory:")]) {
		((void (*)(id, SEL, NSUInteger))objc_msgSend)(dev, sel_registerName("setAccessoryCategory:"), 5u);
	}
	if (bat_pct >= 0 && bat_pct <= 100 && [dev respondsToSelector:sel_registerName("setPercentCharge:")]) {
		((void (*)(id, SEL, NSInteger))objc_msgSend)(dev, sel_registerName("setPercentCharge:"), (NSInteger)bat_pct);
	}
	return dev;
}

static void
rw_pen_install_battery_center_hooks(void)
{
	if (__atomic_load_n(&g_rw_pen_sb_bc_hooked, __ATOMIC_ACQUIRE) != 0) return;
	Class ctrlCls = objc_getClass("BCBatteryDeviceController");
	if (!ctrlCls) {
		(void)dlopen("/System/Library/PrivateFrameworks/BatteryCenter.framework/BatteryCenter", RTLD_LAZY);
		ctrlCls = objc_getClass("BCBatteryDeviceController");
	}
	if (!ctrlCls) return;
	SEL sConn = sel_registerName("connectedDevices");
	Method mConn = class_getInstanceMethod(ctrlCls, sConn);
	if (!mConn) return;
	static id (*origConn)(id, SEL) = NULL;
	origConn = (id (*)(id, SEL))method_getImplementation(mConn);
	method_setImplementation(mConn, imp_implementationWithBlock(^id(id selfObj) {
		NSArray *orig = origConn ? origConn(selfObj, sConn) : nil;
		int bat = RW_PEN_BAT_UNKNOWN;
		bool conn = false;
		bool ble = false;
		rw_pen_read_shared_state(&bat, &conn, &ble, NULL);
		if (!conn && !g_rw_pen_connected) return orig;
		const int effBat = (bat <= 100) ? bat : g_rw_pen_bat;
		if (effBat > 100) return orig;
		for (id d in orig) {
			if ([d respondsToSelector:sel_registerName("name")]) {
				NSString *dn = ((id (*)(id, SEL))objc_msgSend)(d, sel_registerName("name"));
				if (rw_pen_name_matches(dn)) return orig;
			}
		}
		id syn = rw_pen_build_or_update_bc_device(effBat, true);
		if (!syn) return orig;
		NSMutableArray *out = orig ? [orig mutableCopy] : [NSMutableArray array];
		[out addObject:syn];
		return [out copy];
	}));
	__atomic_store_n(&g_rw_pen_sb_bc_hooked, 1, __ATOMIC_RELEASE);
	os_log_error(OS_LOG_DEFAULT, "liuqin-pen: installed BCBatteryDeviceController connectedDevices hook");
}

static void
rw_pen_ble_trigger_scan(double seconds)
{
	if (!g_rw_pen_ble_queue || !g_rw_pen_ble_central) return;
	dispatch_async(g_rw_pen_ble_queue, ^{
		id cm = g_rw_pen_ble_central;
		if (!cm) return;
		SEL sState = sel_registerName("state");
		NSInteger st = [cm respondsToSelector:sState]
		    ? ((NSInteger (*)(id, SEL))objc_msgSend)(cm, sState) : 0;
		if (st != 5) return; /* CBManagerStatePoweredOn == 5 */
		if (g_rw_pen_ble_peripheral != nil) {
			NSInteger pst = [g_rw_pen_ble_peripheral respondsToSelector:sState]
			    ? ((NSInteger (*)(id, SEL))objc_msgSend)(g_rw_pen_ble_peripheral, sState) : 0;
			if (pst == 2) return; /* CBPeripheralStateConnected == 2 */
		}
		Class uuidCls = objc_getClass("CBUUID");
		if (uuidCls && [cm respondsToSelector:sel_registerName("retrieveConnectedPeripheralsWithServices:")]) {
			id uBat = ((id (*)(id, SEL, id))objc_msgSend)((id)uuidCls, sel_registerName("UUIDWithString:"), @"180F");
			id uHid = ((id (*)(id, SEL, id))objc_msgSend)((id)uuidCls, sel_registerName("UUIDWithString:"), @"1812");
			NSMutableArray *svcs = [NSMutableArray array];
			if (uBat) [svcs addObject:uBat];
			if (uHid) [svcs addObject:uHid];
			NSArray *found = ((id (*)(id, SEL, id))objc_msgSend)(
			    cm, sel_registerName("retrieveConnectedPeripheralsWithServices:"), svcs);
			for (id p in found) {
				NSString *pname = [p respondsToSelector:sel_registerName("name")]
				    ? ((id (*)(id, SEL))objc_msgSend)(p, sel_registerName("name")) : nil;
				if (rw_pen_name_matches(pname)) {
					g_rw_pen_ble_peripheral = p;
					os_log_error(OS_LOG_DEFAULT, "liuqin-pen-ble: retrieved connected pen %{public}@", pname);
					((void (*)(id, SEL, id, id))objc_msgSend)(
					    cm, sel_registerName("connectPeripheral:options:"), p, nil);
					return;
				}
			}
		}
		if (g_rw_pen_ble_scanning) return;
		g_rw_pen_ble_scanning = true;
		((void (*)(id, SEL, id, id))objc_msgSend)(
		    cm, sel_registerName("scanForPeripheralsWithServices:options:"), nil, nil);
		dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(seconds * NSEC_PER_SEC)), g_rw_pen_ble_queue, ^{
			if (g_rw_pen_ble_scanning && g_rw_pen_ble_central) {
				g_rw_pen_ble_scanning = false;
				((void (*)(id, SEL))objc_msgSend)(g_rw_pen_ble_central, sel_registerName("stopScan"));
			}
		});
	});
}

static void
rw_pen_ble_did_update_state(id selfObj, SEL _cmd, id central)
{
	(void)selfObj;
	(void)_cmd;
	NSInteger st = [central respondsToSelector:sel_registerName("state")]
	    ? ((NSInteger (*)(id, SEL))objc_msgSend)(central, sel_registerName("state")) : 0;
	os_log_error(OS_LOG_DEFAULT, "liuqin-pen-ble: central state=%ld", (long)st);
	if (st == 5) {
		rw_pen_ble_trigger_scan(10.0);
	}
}

static void
rw_pen_ble_did_discover(id selfObj, SEL _cmd, id central, id peripheral, NSDictionary *adv, NSNumber *rssi)
{
	(void)selfObj;
	(void)_cmd;
	(void)rssi;
	NSString *pname = [peripheral respondsToSelector:sel_registerName("name")]
	    ? ((id (*)(id, SEL))objc_msgSend)(peripheral, sel_registerName("name")) : nil;
	NSString *localName = [adv objectForKey:@"kCBAdvDataLocalName"];
	if (!rw_pen_name_matches(pname) && !rw_pen_name_matches(localName)) return;
	os_log_error(OS_LOG_DEFAULT, "liuqin-pen-ble: discovered pen name=%{public}@ adv=%{public}@",
	             pname ?: @"(nil)", localName ?: @"(nil)");
	g_rw_pen_ble_peripheral = peripheral;
	if (g_rw_pen_ble_scanning) {
		g_rw_pen_ble_scanning = false;
		((void (*)(id, SEL))objc_msgSend)(central, sel_registerName("stopScan"));
	}
	((void (*)(id, SEL, id, id))objc_msgSend)(
	    central, sel_registerName("connectPeripheral:options:"), peripheral, nil);
}

static void
rw_pen_ble_did_connect(id selfObj, SEL _cmd, id central, id peripheral)
{
	(void)_cmd;
	(void)central;
	NSString *pname = [peripheral respondsToSelector:sel_registerName("name")]
	    ? ((id (*)(id, SEL))objc_msgSend)(peripheral, sel_registerName("name")) : @"Xiaomi Smart Pen";
	os_log_error(OS_LOG_DEFAULT, "liuqin-pen-ble: connected %{public}@", pname);
	g_rw_pen_connected = true;
	g_rw_pen_ble_connected = true;
	rw_pen_write_shared_state(g_rw_pen_bat, true, true, true);
	((void (*)(id, SEL, id))objc_msgSend)(peripheral, sel_registerName("setDelegate:"), selfObj);
	((void (*)(id, SEL, id))objc_msgSend)(peripheral, sel_registerName("discoverServices:"), nil);
}

static void
rw_pen_ble_did_disconnect(id selfObj, SEL _cmd, id central, id peripheral, NSError *error)
{
	(void)selfObj;
	(void)_cmd;
	(void)central;
	(void)peripheral;
	os_log_error(OS_LOG_DEFAULT, "liuqin-pen-ble: disconnected err=%{public}@", error ? error.localizedDescription : @"none");
	g_rw_pen_ble_connected = false;
	uint32_t ts = 0u;
	rw_pen_read_shared_state(NULL, NULL, NULL, &ts);
	uint32_t now_s = (uint32_t)time(NULL);
	bool still_active = (ts > 0u && now_s >= ts && (now_s - ts) < 60u);
	g_rw_pen_connected = still_active;
	rw_pen_write_shared_state(g_rw_pen_bat, still_active, false, true);
}

static void
rw_pen_ble_did_discover_services(id selfObj, SEL _cmd, id peripheral, NSError *error)
{
	(void)selfObj;
	(void)_cmd;
	if (error) {
		os_log_error(OS_LOG_DEFAULT, "liuqin-pen-ble: discoverServices err=%{public}@", error.localizedDescription);
		return;
	}
	NSArray *svcs = [peripheral respondsToSelector:sel_registerName("services")]
	    ? ((id (*)(id, SEL))objc_msgSend)(peripheral, sel_registerName("services")) : nil;
	for (id svc in svcs) {
		id u = [svc respondsToSelector:sel_registerName("UUID")]
		    ? ((id (*)(id, SEL))objc_msgSend)(svc, sel_registerName("UUID")) : nil;
		NSString *us = (u && [u respondsToSelector:sel_registerName("UUIDString")])
		    ? ((id (*)(id, SEL))objc_msgSend)(u, sel_registerName("UUIDString")) : @"?";
		os_log_error(OS_LOG_DEFAULT, "liuqin-pen-ble: service=%{public}@", us);
		((void (*)(id, SEL, id, id))objc_msgSend)(
		    peripheral, sel_registerName("discoverCharacteristics:forService:"), nil, svc);
	}
}

static void
rw_pen_ble_did_discover_chars(id selfObj, SEL _cmd, id peripheral, id service, NSError *error)
{
	(void)selfObj;
	(void)_cmd;
	if (error) {
		os_log_error(OS_LOG_DEFAULT, "liuqin-pen-ble: discoverChars err=%{public}@", error.localizedDescription);
		return;
	}
	id su = [service respondsToSelector:sel_registerName("UUID")]
	    ? ((id (*)(id, SEL))objc_msgSend)(service, sel_registerName("UUID")) : nil;
	NSString *sus = (su && [su respondsToSelector:sel_registerName("UUIDString")])
	    ? ((id (*)(id, SEL))objc_msgSend)(su, sel_registerName("UUIDString")) : @"?";
	NSArray *chars = [service respondsToSelector:sel_registerName("characteristics")]
	    ? ((id (*)(id, SEL))objc_msgSend)(service, sel_registerName("characteristics")) : nil;
	for (id ch in chars) {
		id cu = [ch respondsToSelector:sel_registerName("UUID")]
		    ? ((id (*)(id, SEL))objc_msgSend)(ch, sel_registerName("UUID")) : nil;
		NSString *cus = (cu && [cu respondsToSelector:sel_registerName("UUIDString")])
		    ? ((id (*)(id, SEL))objc_msgSend)(cu, sel_registerName("UUIDString")) : @"?";
		NSUInteger props = [ch respondsToSelector:sel_registerName("properties")]
		    ? ((NSUInteger (*)(id, SEL))objc_msgSend)(ch, sel_registerName("properties")) : 0u;
		os_log_error(OS_LOG_DEFAULT, "liuqin-pen-ble: svc=%{public}@ char=%{public}@ props=0x%lx",
		             sus, cus, (unsigned long)props);
		if ([[cus uppercaseString] isEqualToString:@"2A19"]) {
			((void (*)(id, SEL, id))objc_msgSend)(peripheral, sel_registerName("readValueForCharacteristic:"), ch);
			if ((props & 0x10u) != 0u) {
				((void (*)(id, SEL, BOOL, id))objc_msgSend)(
				    peripheral, sel_registerName("setNotifyValue:forCharacteristic:"), YES, ch);
			}
		}
	}
}

static void
rw_pen_ble_did_update_val(id selfObj, SEL _cmd, id peripheral, id ch, NSError *error)
{
	(void)selfObj;
	(void)_cmd;
	(void)peripheral;
	if (error) return;
	id cu = [ch respondsToSelector:sel_registerName("UUID")]
	    ? ((id (*)(id, SEL))objc_msgSend)(ch, sel_registerName("UUID")) : nil;
	NSString *cus = (cu && [cu respondsToSelector:sel_registerName("UUIDString")])
	    ? ((id (*)(id, SEL))objc_msgSend)(cu, sel_registerName("UUIDString")) : @"?";
	NSData *val = [ch respondsToSelector:sel_registerName("value")]
	    ? ((id (*)(id, SEL))objc_msgSend)(ch, sel_registerName("value")) : nil;
	if ([[cus uppercaseString] isEqualToString:@"2A19"] && val && val.length >= 1) {
		const uint8_t *b = (const uint8_t *)val.bytes;
		int pct = (int)b[0];
		if (pct > 100) pct = 100;
		g_rw_pen_bat = pct;
		g_rw_pen_connected = true;
		g_rw_pen_ble_connected = true;
		rw_pen_write_shared_state(pct, true, true, true);
		os_log_error(OS_LOG_DEFAULT, "liuqin-pen-ble: battery 2A19=%d%%", pct);
	}
}

static void
rw_pen_start_ble_central(void)
{
	g_rw_pen_ble_queue = dispatch_queue_create("org.unixnu.liuqin.pen.ble", DISPATCH_QUEUE_SERIAL);
	(void)dlopen("/System/Library/Frameworks/CoreBluetooth.framework/CoreBluetooth", RTLD_LAZY);
	Class cmCls = objc_getClass("CBCentralManager");
	if (!cmCls) {
		os_log_error(OS_LOG_DEFAULT, "liuqin-pen-ble: CBCentralManager unavailable");
		return;
	}
	Class delCls = objc_getClass("LiuqinPenBLEDelegate");
	if (!delCls) {
		delCls = objc_allocateClassPair([NSObject class], "LiuqinPenBLEDelegate", 0);
		if (!delCls) return;
		(void)class_addMethod(delCls, sel_registerName("centralManagerDidUpdateState:"),
		                      (IMP)rw_pen_ble_did_update_state, "v@:@");
		(void)class_addMethod(delCls, sel_registerName("centralManager:didDiscoverPeripheral:advertisementData:RSSI:"),
		                      (IMP)rw_pen_ble_did_discover, "v@:@@@@");
		(void)class_addMethod(delCls, sel_registerName("centralManager:didConnectPeripheral:"),
		                      (IMP)rw_pen_ble_did_connect, "v@:@@");
		(void)class_addMethod(delCls, sel_registerName("centralManager:didDisconnectPeripheral:error:"),
		                      (IMP)rw_pen_ble_did_disconnect, "v@:@@@");
		(void)class_addMethod(delCls, sel_registerName("peripheral:didDiscoverServices:"),
		                      (IMP)rw_pen_ble_did_discover_services, "v@:@@");
		(void)class_addMethod(delCls, sel_registerName("peripheral:didDiscoverCharacteristicsForService:error:"),
		                      (IMP)rw_pen_ble_did_discover_chars, "v@:@@@");
		(void)class_addMethod(delCls, sel_registerName("peripheral:didUpdateValueForCharacteristic:error:"),
		                      (IMP)rw_pen_ble_did_update_val, "v@:@@@");
		objc_registerClassPair(delCls);
	}
	id rawDel = ((rw_objc_alloc_fn_t)objc_msgSend)((id)delCls, sel_registerName("alloc"));
	g_rw_pen_ble_delegate = ((rw_pen_init0_fn_t)objc_msgSend)(rawDel, sel_registerName("init"));
	SEL sInit = sel_registerName("initWithDelegate:queue:options:");
	if (!g_rw_pen_ble_delegate || ![cmCls instancesRespondToSelector:sInit]) return;
	id rawCm = ((rw_objc_alloc_fn_t)objc_msgSend)((id)cmCls, sel_registerName("alloc"));
	NSDictionary *opts = @{ @"kCBInitOptionShowPowerAlert": @NO };
	g_rw_pen_ble_central = ((rw_pen_init3_fn_t)objc_msgSend)(rawCm, sInit, g_rw_pen_ble_delegate, g_rw_pen_ble_queue, opts);
	os_log_error(OS_LOG_DEFAULT, "liuqin-pen-ble: CBCentralManager started=%d", g_rw_pen_ble_central != nil ? 1 : 0);

	static dispatch_source_t s_rescan_timer = nil;
	s_rescan_timer = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, g_rw_pen_ble_queue);
	if (s_rescan_timer) {
		dispatch_source_set_timer(s_rescan_timer,
		    dispatch_time(DISPATCH_TIME_NOW, (int64_t)(60.0 * NSEC_PER_SEC)),
		    (uint64_t)(60.0 * NSEC_PER_SEC),
		    (uint64_t)(5.0 * NSEC_PER_SEC));
		dispatch_source_set_event_handler(s_rescan_timer, ^{
			if (!g_rw_pen_ble_connected) {
				rw_pen_ble_trigger_scan(10.0);
			}
		});
		dispatch_resume(s_rescan_timer);
	}
}

static void
install_springboard_pen_hooks(void)
{
	rw_pen_install_battery_center_hooks();
	static int sb_notify_tok = -1;
	dispatch_queue_t q = dispatch_queue_create("org.unixnu.liuqin.pen.sb", DISPATCH_QUEUE_SERIAL);
	static bool s_last_docked = false;
	(void)notify_register_dispatch(RW_PEN_NOTIFY_NAME, &sb_notify_tok, q, ^(int tok) {
		uint64_t raw_packed = 0ULL;
		(void)notify_get_state(tok, &raw_packed);
		const bool docked = ((raw_packed & (1ULL << 10)) != 0ULL);
		const bool hud_trig = ((raw_packed & (1ULL << 11)) != 0ULL);
		int bat = RW_PEN_BAT_UNKNOWN;
		bool conn = false;
		bool ble = false;
		rw_pen_read_shared_state(&bat, &conn, &ble, NULL);
		if (bat <= 100) g_rw_pen_bat = bat;
		if (conn) g_rw_pen_connected = true;
		if (conn && !g_rw_pen_ble_connected) {
			rw_pen_ble_trigger_scan(10.0);
		}
		/* Show SpringBoard HUD ONLY on magnetic dock attach (never on normal writing). */
		if ((docked && !s_last_docked) || (docked && hud_trig)) {
			rw_pen_show_hud_pill(g_rw_pen_bat, g_rw_pen_ble_connected || ble);
		}
		s_last_docked = docked;
	});
	dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(4.0 * NSEC_PER_SEC)), q, ^{
		rw_pen_install_battery_center_hooks();
		rw_pen_start_ble_central();
	});
	os_log_error(OS_LOG_DEFAULT, "liuqin-pen: SpringBoard Xiaomi Smart Pen bridge armed");
}

static void
rw_pen_install_preferences_bt_hooks(void)
{
	if (__atomic_load_n(&g_rw_pen_pref_bt_hooked, __ATOMIC_ACQUIRE) != 0) return;
	Class btDevCls = objc_getClass("BluetoothDevice");
	if (!btDevCls) return;
	SEL sSup = sel_registerName("supportsBatteryLevel");
	SEL sBat = sel_registerName("batteryLevel");
	SEL sCon = sel_registerName("connected");
	SEL sName = sel_registerName("name");
	Method mSup = class_getInstanceMethod(btDevCls, sSup);
	Method mBat = class_getInstanceMethod(btDevCls, sBat);
	Method mCon = class_getInstanceMethod(btDevCls, sCon);
	if (mSup) {
		static BOOL (*origSup)(id, SEL) = NULL;
		origSup = (BOOL (*)(id, SEL))method_getImplementation(mSup);
		method_setImplementation(mSup, imp_implementationWithBlock(^BOOL(id selfObj) {
			BOOL orig = origSup ? origSup(selfObj, sSup) : NO;
			if (orig) return YES;
			if ([selfObj respondsToSelector:sName]) {
				NSString *dn = ((id (*)(id, SEL))objc_msgSend)(selfObj, sName);
				if (rw_pen_name_matches(dn)) {
					int bat = RW_PEN_BAT_UNKNOWN;
					rw_pen_read_shared_state(&bat, NULL, NULL, NULL);
					if (bat <= 100) return YES;
				}
			}
			return NO;
		}));
	}
	if (mBat) {
		static int (*origBat)(id, SEL) = NULL;
		origBat = (int (*)(id, SEL))method_getImplementation(mBat);
		method_setImplementation(mBat, imp_implementationWithBlock(^int(id selfObj) {
			int orig = origBat ? origBat(selfObj, sBat) : -1;
			if (orig >= 0 && orig <= 100) return orig;
			if ([selfObj respondsToSelector:sName]) {
				NSString *dn = ((id (*)(id, SEL))objc_msgSend)(selfObj, sName);
				if (rw_pen_name_matches(dn)) {
					int bat = RW_PEN_BAT_UNKNOWN;
					rw_pen_read_shared_state(&bat, NULL, NULL, NULL);
					if (bat <= 100) return bat;
				}
			}
			return orig;
		}));
	}
	if (mCon) {
		static BOOL (*origCon)(id, SEL) = NULL;
		origCon = (BOOL (*)(id, SEL))method_getImplementation(mCon);
		method_setImplementation(mCon, imp_implementationWithBlock(^BOOL(id selfObj) {
			BOOL orig = origCon ? origCon(selfObj, sCon) : NO;
			if (orig) return YES;
			if ([selfObj respondsToSelector:sName]) {
				NSString *dn = ((id (*)(id, SEL))objc_msgSend)(selfObj, sName);
				if (rw_pen_name_matches(dn)) {
					bool conn = false;
					rw_pen_read_shared_state(NULL, &conn, NULL, NULL);
					if (conn) return YES;
				}
			}
			return NO;
		}));
	}
	Class psCellCls = objc_getClass("PSTableCell");
	if (psCellCls) {
		SEL sRefresh = sel_registerName("refreshCellContentsWithSpecifier:");
		Method mRefresh = class_getInstanceMethod(psCellCls, sRefresh);
		if (mRefresh) {
			static void (*origRefresh)(id, SEL, id) = NULL;
			origRefresh = (void (*)(id, SEL, id))method_getImplementation(mRefresh);
			method_setImplementation(mRefresh, imp_implementationWithBlock(^void(id selfObj, id spec) {
				if (origRefresh) origRefresh(selfObj, sRefresh, spec);
				if (!g_is_preferences || !selfObj) return;
				SEL sTextLbl = sel_registerName("textLabel");
				SEL sDetailLbl = sel_registerName("detailTextLabel");
				SEL sText = sel_registerName("text");
				SEL sSetText = sel_registerName("setText:");
				if (![selfObj respondsToSelector:sTextLbl] || ![selfObj respondsToSelector:sDetailLbl]) return;
				id tl = ((id (*)(id, SEL))objc_msgSend)(selfObj, sTextLbl);
				id dl = ((id (*)(id, SEL))objc_msgSend)(selfObj, sDetailLbl);
				if (!tl || !dl || ![tl respondsToSelector:sText] || ![dl respondsToSelector:sText] || ![dl respondsToSelector:sSetText]) return;
				NSString *title = ((id (*)(id, SEL))objc_msgSend)(tl, sText);
				if (!rw_pen_name_matches(title)) return;
				int bat = RW_PEN_BAT_UNKNOWN;
				bool conn = false;
				rw_pen_read_shared_state(&bat, &conn, NULL, NULL);
				if (bat < 0 || bat > 100) return;
				NSString *detail = ((id (*)(id, SEL))objc_msgSend)(dl, sText);
				if ([detail isKindOfClass:[NSString class]] && detail.length > 0) {
					if (![detail containsString:@"%"]) {
						NSString *updated = [NSString stringWithFormat:@"%@ \u00b7 %d%%", detail, bat];
						((void (*)(id, SEL, id))objc_msgSend)(dl, sSetText, updated);
					}
				} else if (conn) {
					NSString *updated = [NSString stringWithFormat:@"%d%%", bat];
					((void (*)(id, SEL, id))objc_msgSend)(dl, sSetText, updated);
				}
			}));
		}
	}
	__atomic_store_n(&g_rw_pen_pref_bt_hooked, 1, __ATOMIC_RELEASE);
	os_log_error(OS_LOG_DEFAULT, "liuqin-pen: installed Preferences BluetoothDevice & PSTableCell battery hooks");
}

static void
rw_pen_pref_image_added(const struct mach_header *mh, intptr_t slide)
{
	(void)mh;
	(void)slide;
	if (__atomic_load_n(&g_rw_pen_pref_in_add_img, __ATOMIC_ACQUIRE) != 0 ||
	    __atomic_load_n(&g_rw_pen_pref_bt_hooked, __ATOMIC_ACQUIRE) != 0) {
		return;
	}
	if (__atomic_exchange_n(&g_rw_pen_pref_rehook_armed, 1, __ATOMIC_ACQ_REL) == 0) {
		dispatch_async(rw_rehook_queue(), ^{
			__atomic_store_n(&g_rw_pen_pref_rehook_armed, 0, __ATOMIC_RELEASE);
			if (__atomic_load_n(&g_rw_pen_pref_bt_hooked, __ATOMIC_ACQUIRE) == 0) {
				rw_pen_install_preferences_bt_hooks();
			}
		});
	}
}

__attribute__((constructor))
static void
unixnu_apple_auth_store_init(void)
{
	char hooks_buf[256];
	const char *pn = getprogname();
	if (pn != NULL && *pn != '\0') {
		strlcpy(g_proc, pn, sizeof(g_proc));
	}
	g_store_verbose = rw_store_verbose_enabled(getenv("RW_STORE_VERBOSE"));
	g_fp_force_probe = rw_store_force_fp_probe_enabled(getenv("RW_FAIRPLAYD_FORCE_PROBE"));
	rw_store_boot_summary_init(&g_boot_summary);
	g_storefront = @DEFAULT_STOREFRONT;

	g_is_appstore = (strcmp(g_proc, "AppStore") == 0);
	g_is_appstored = (strcmp(g_proc, "appstored") == 0);
	g_is_payment_angel = (strcmp(g_proc, "ServicesPaymentAngel") == 0);
	if (g_is_appstored) {
		rw_store_log_reset_on_boot();
	}
	g_is_accountsd = (strcmp(g_proc, "accountsd") == 0);
	g_is_appleaccountd = (strcmp(g_proc, "appleaccountd") == 0);
	g_is_preferences = rw_proc_is_preferences_only(g_proc);
	g_is_spaceattributiond = (strcmp(g_proc, "spaceattributiond") == 0);
	g_is_passd = rw_proc_is_passd_only(g_proc);
	g_is_itunescloudd = rw_proc_is_itunescloudd_only(g_proc);
	g_is_fp_guard_only = rw_proc_is_fp_guard_only(g_proc);
	g_is_akd = (strcmp(g_proc, "akd") == 0);
	g_is_mad = (strcmp(g_proc, "mobileactivationd") == 0);
	g_is_installd = (strcmp(g_proc, "installd") == 0 || strcmp(g_proc, "installcoordinationd") == 0);
	g_is_cdpd = (strcmp(g_proc, "cdpd") == 0);
	g_is_cloudd = rw_proc_is_cloudd_only(g_proc);
	g_is_icloud_kc_only = rw_proc_is_icloud_kc_only(g_proc);
	if (access(UNIXNU_AUTH_DISABLE_SENTINEL, F_OK) == 0) {
		g_disabled = true;
		return;
	}
	g_is_apsd = rw_proc_is_apsd_only(g_proc);
	g_is_nehelper = (strcmp(g_proc, "nehelper") == 0);
	g_is_springboard = (strcmp(g_proc, "SpringBoard") == 0);
	g_is_backupd = (strcmp(g_proc, "backupd") == 0);
	g_wants_vfx = false;
	if (g_is_springboard) {
		install_springboard_pen_hooks();
		return;
	}
	if (g_is_backupd) {
		install_store_compat_mg_hooks();
		return;
	}
	if (g_is_spaceattributiond) {
		install_spaceattributiond_hooks();
		if (__atomic_load_n(&g_sa_hook_installed, __ATOMIC_ACQUIRE) == 0) {
			(void)rw_rehook_queue();
			__atomic_store_n(&g_sa_in_add_image_reg, 1, __ATOMIC_RELEASE);
			_dyld_register_func_for_add_image(unixnu_sa_image_added);
			__atomic_store_n(&g_sa_in_add_image_reg, 0, __ATOMIC_RELEASE);
		}
		rw_log("unixnu_auth[spaceattributiond]: loaded (storage_sizer_compat=1)\n");
		return;
	}
	if (g_is_mad) {
		install_mad_hooks();
		return;
	}
	if (g_is_nehelper) {
		install_nehelper_hooks();
		if (__atomic_load_n(&g_ne_hook_installed, __ATOMIC_ACQUIRE) == 0) {
			(void)rw_rehook_queue();
			__atomic_store_n(&g_ne_in_add_image_reg, 1, __ATOMIC_RELEASE);
			_dyld_register_func_for_add_image(unixnu_ne_image_added);
			__atomic_store_n(&g_ne_in_add_image_reg, 0, __ATOMIC_RELEASE);
		}
		return;
	}
	if (g_is_installd) {
		install_store_compat_mg_hooks();
		install_installd_fp_hooks();
		return;
	}
	if (g_is_cdpd) {
		g_needs_kc_compat = true;
		install_akd_kc_hooks();
		install_cdpd_hooks();
		if (rw_store_should_log_boot_banner(false, false, g_store_verbose)) {
			rw_format_boot_hooks(hooks_buf, sizeof(hooks_buf));
			rw_log("unixnu_auth[cdpd]: loaded (cdpd_guard=1 hooks=%s)\n", hooks_buf);
		}
		return;
	}
	if (g_is_icloud_kc_only) {
		g_needs_kc_compat = true;
		install_akd_kc_hooks();
		if (g_is_cloudd) {
			install_cloudd_compat_hooks();
			rw_cloudd_register_add_image_if_needed();
		}
		if (rw_store_should_log_boot_banner(false, false, g_store_verbose)) {
			rw_format_boot_hooks(hooks_buf, sizeof(hooks_buf));
			rw_log("unixnu_auth[%s]: loaded (icloud_kc_only=1 kc=1 cloudd_compat=%d hooks=%s)\n",
			    g_proc, g_is_cloudd ? 1 : 0, hooks_buf);
		}
		return;
	}
	if (g_is_apsd) {
		g_needs_kc_compat = true;
		install_akd_kc_hooks();
		install_apsd_hooks();
		if (rw_store_should_log_boot_banner(false, false, g_store_verbose)) {
			rw_format_boot_hooks(hooks_buf, sizeof(hooks_buf));
			rw_log("unixnu_auth[apsd]: loaded (apsd_standalone=1 kc=1 hooks=%s)\n", hooks_buf);
		}
		return;
	}
	if (g_is_passd) {
		rw_install_all_objc_hooks();
		install_fp_ipc_hooks();
		if (rw_store_should_log_boot_banner(false, false, g_store_verbose)) {
			rw_format_boot_hooks(hooks_buf, sizeof(hooks_buf));
			rw_log("unixnu_auth[passd]: loaded (passd_finance_cloud_guard=1 hooks=%s)\n", hooks_buf);
		}
		if (!rw_store_hooks_complete_for_proc()) {
			install_bundle_rehook();
			rw_register_add_image_cb();
		}
		return;
	}
	if (g_is_fp_guard_only) {
		rw_install_all_objc_hooks();
		install_fp_ipc_hooks();
		if (rw_store_should_log_boot_banner(false, false, g_store_verbose)) {
			rw_format_boot_hooks(hooks_buf, sizeof(hooks_buf));
			rw_log("unixnu_auth[%s]: loaded (fp_guard_only=1 hooks=%s)\n", g_proc, hooks_buf);
		}
		if (!rw_store_hooks_complete_for_proc()) {
			install_bundle_rehook();
			rw_register_add_image_cb();
		}
		return;
	}
	if (g_is_preferences) {
		g_needs_kc_compat = true;
		install_akd_kc_hooks();
		rw_install_all_objc_hooks();
		rw_pen_install_preferences_bt_hooks();
		if (__atomic_load_n(&g_rw_pen_pref_bt_hooked, __ATOMIC_ACQUIRE) == 0) {
			(void)rw_rehook_queue();
			__atomic_store_n(&g_rw_pen_pref_in_add_img, 1, __ATOMIC_RELEASE);
			_dyld_register_func_for_add_image(rw_pen_pref_image_added);
			__atomic_store_n(&g_rw_pen_pref_in_add_img, 0, __ATOMIC_RELEASE);
		}
		if (rw_store_should_log_boot_banner(false, false, g_store_verbose)) {
			rw_format_boot_hooks(hooks_buf, sizeof(hooks_buf));
			rw_log("unixnu_auth[Preferences]: loaded (aa_anisette_only=1 hooks=%s)\n", hooks_buf);
		}
		if (!rw_store_hooks_complete_for_proc()) {
			install_bundle_rehook();
			rw_register_add_image_cb();
		}
		return;
	}
	g_is_store_proc = rw_proc_is_store_proc(g_proc);
	if (rw_store_proc_needs_storefront(g_is_store_proc)) {
		rw_load_storefront();
	}
	g_needs_kc_compat = rw_proc_needs_kc_compat(g_proc);

	rw_install_all_objc_hooks();
	if (g_wants_vfx) {
		try_hook_metal_vfx();
	}
	install_akd_kc_hooks();
	install_fp_ipc_hooks();
	install_store_compat_mg_hooks();
	if (rw_store_should_log_boot_banner(g_is_appstored, g_is_appstore, g_store_verbose)) {
		rw_format_boot_hooks(hooks_buf, sizeof(hooks_buf));
		rw_log("unixnu_auth[%s]: loaded (store=%d appstore=%d akd=%d kc=%d sf=%s hooks=%s)\n",
		    g_proc, g_is_store_proc ? 1 : 0, g_is_appstore ? 1 : 0, g_is_akd ? 1 : 0,
		    g_needs_kc_compat ? 1 : 0, g_storefront != nil ? g_storefront.UTF8String : DEFAULT_STOREFRONT,
		    hooks_buf);
	}
	if (!rw_store_hooks_complete_for_proc() || g_wants_vfx) {
		install_bundle_rehook();
		rw_register_add_image_cb();
	}
}
