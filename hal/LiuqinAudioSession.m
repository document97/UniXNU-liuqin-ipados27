// SPDX-License-Identifier: BSD-2-Clause-Patent
// LiuqinAudioSession.dylib — injected into WebKit GPU / mediaplaybackd / MobileSafari.
// 1) Downgrades LongFormAudio/LongFormVideo routeSharingPolicy (1, 3) to Default (0)
//    so media routes through ShengAudio.driver.
// 2) Clamps AVAudioSession preferredIOBufferDuration to <= 1024/48000 s (21.33 ms) so
//    WebKit's 4096-frame (85.33 ms) request does not exceed XNU's 50 ms RT quantum on
//    the 19.2 MHz board timer (which caused AQMEIO 3.0s timeout & AudioQueue -66681).
#import <Foundation/Foundation.h>
#include <mach-o/dyld.h>
#include <objc/message.h>
#include <objc/runtime.h>
#include <os/log.h>
#include <pthread.h>

static pthread_mutex_t gLiuqinHookMu = PTHREAD_MUTEX_INITIALIZER;
static int gLiuqinHookDone = 0;
static char kLiuqinReqPolicyKey;
static char kLiuqinReqModeKey;
static char kLiuqinSBThirdPartyPadKey;

static const double kLiuqinMaxBufDur = 1024.0 / 48000.0; // 0.0213333... s (1024 frames @ 48 kHz)

typedef BOOL (*SetCatIMP)(id, SEL, NSString *, NSString *, NSUInteger, NSUInteger, NSError * __autoreleasing *);
typedef BOOL (*SetCatModeOptIMP)(id, SEL, NSString *, NSString *, NSUInteger, NSError * __autoreleasing *);
typedef BOOL (*SetCatOptIMP)(id, SEL, NSString *, NSUInteger, NSError * __autoreleasing *);
typedef BOOL (*SetCatSimpleIMP)(id, SEL, NSString *, NSError * __autoreleasing *);
typedef NSUInteger (*GetPolicyIMP)(id, SEL);
typedef NSString * (*GetModeIMP)(id, SEL);
typedef BOOL (*SetActOptIMP)(id, SEL, BOOL, NSUInteger, NSError * __autoreleasing *);
typedef BOOL (*SetActIMP)(id, SEL, BOOL, NSError * __autoreleasing *);
typedef BOOL (*SetBufDurIMP)(id, SEL, double, NSError * __autoreleasing *);
typedef double (*GetBufDurIMP)(id, SEL);

static void liuqinClampBufDurIfNeeded(id session, GetBufDurIMP getIMP, SetBufDurIMP setIMP, SEL selGet, SEL selSet) {
    if (!setIMP) return;
    double cur = getIMP ? getIMP(session, selGet) : 0.0;
    if (cur <= 0.0 || cur > kLiuqinMaxBufDur + 0.0001) {
        NSError * __autoreleasing ignoreErr = nil;
        os_log_error(OS_LOG_DEFAULT, "LiuqinAudioSession: force-clamp preferredIOBufferDuration %.6f -> %.6f", cur, kLiuqinMaxBufDur);
        (void)setIMP(session, selSet, kLiuqinMaxBufDur, &ignoreErr);
    }
}

static void liuqinTryInstallHook(void) {
    pthread_mutex_lock(&gLiuqinHookMu);
    if (gLiuqinHookDone) {
        pthread_mutex_unlock(&gLiuqinHookMu);
        return;
    }
    if ([[[NSProcessInfo processInfo] processName] isEqualToString:@"SpringBoard"]) {
        gLiuqinHookDone = 1;
        pthread_mutex_unlock(&gLiuqinHookMu);
        return;
    }
    Class cls = objc_getClass("AVAudioSession");
    if (!cls) {
        pthread_mutex_unlock(&gLiuqinHookMu);
        return;
    }

    SEL selSet = @selector(setCategory:mode:routeSharingPolicy:options:error:);
    SEL selSetModeOpt = @selector(setCategory:mode:options:error:);
    SEL selSetOpt = @selector(setCategory:withOptions:error:);
    SEL selSetSimple = @selector(setCategory:error:);
    SEL selGet = @selector(routeSharingPolicy);
    SEL selMode = @selector(mode);
    SEL selActOpt = @selector(setActive:withOptions:error:);
    SEL selAct = @selector(setActive:error:);
    SEL selSetBufDur = @selector(setPreferredIOBufferDuration:error:);
    SEL selGetBufDur = @selector(preferredIOBufferDuration);

    Method mSet = class_getInstanceMethod(cls, selSet);
    Method mSetModeOpt = class_getInstanceMethod(cls, selSetModeOpt);
    Method mSetOpt = class_getInstanceMethod(cls, selSetOpt);
    Method mSetSimple = class_getInstanceMethod(cls, selSetSimple);
    Method mGet = class_getInstanceMethod(cls, selGet);
    Method mMode = class_getInstanceMethod(cls, selMode);
    Method mActOpt = class_getInstanceMethod(cls, selActOpt);
    Method mAct = class_getInstanceMethod(cls, selAct);
    Method mSetBufDur = class_getInstanceMethod(cls, selSetBufDur);
    Method mGetBufDur = class_getInstanceMethod(cls, selGetBufDur);

    static SetCatIMP origSet = NULL;
    static SetCatModeOptIMP origSetModeOpt = NULL;
    static SetCatOptIMP origSetOpt = NULL;
    static SetCatSimpleIMP origSetSimple = NULL;
    static GetPolicyIMP origGet = NULL;
    static GetModeIMP origMode = NULL;
    static SetActOptIMP origActOpt = NULL;
    static SetActIMP origAct = NULL;
    static SetBufDurIMP origSetBufDur = NULL;
    static GetBufDurIMP origGetBufDur = NULL;

    if (mGetBufDur) {
        origGetBufDur = (GetBufDurIMP)method_getImplementation(mGetBufDur);
    }
    if (mSetBufDur) {
        origSetBufDur = (SetBufDurIMP)method_getImplementation(mSetBufDur);
        IMP newSetBufDur = imp_implementationWithBlock(^BOOL(id self, double duration, NSError * __autoreleasing *outErr) {
            if (duration > kLiuqinMaxBufDur + 0.0001) {
                os_log_error(OS_LOG_DEFAULT, "LiuqinAudioSession: clamp preferredIOBufferDuration %.6f -> %.6f", duration, kLiuqinMaxBufDur);
                duration = kLiuqinMaxBufDur;
            }
            return origSetBufDur(self, selSetBufDur, duration, outErr);
        });
        method_setImplementation(mSetBufDur, newSetBufDur);
    }

    if (mSet) {
        origSet = (SetCatIMP)method_getImplementation(mSet);
        IMP newSet = imp_implementationWithBlock(^BOOL(id self, NSString *cat, NSString *mode, NSUInteger policy, NSUInteger opts, NSError * __autoreleasing *outErr) {
            objc_setAssociatedObject(self, &kLiuqinReqPolicyKey, @(policy), OBJC_ASSOCIATION_RETAIN);
            if (mode) {
                objc_setAssociatedObject(self, &kLiuqinReqModeKey, mode, OBJC_ASSOCIATION_COPY);
            }
            NSUInteger effPolicy = (policy == 1 || policy == 3) ? 0 : policy;
            NSString *effMode = mode;
            if (effPolicy != policy && mode && [mode isEqualToString:@"AVAudioSessionModeMoviePlayback"]) {
                effMode = @"AVAudioSessionModeDefault";
            }
            BOOL ok = origSet(self, selSet, cat, effMode, effPolicy, opts, outErr);
            if (ok) {
                liuqinClampBufDurIfNeeded(self, origGetBufDur, origSetBufDur, selGetBufDur, selSetBufDur);
            }
            return ok;
        });
        method_setImplementation(mSet, newSet);
    }

    if (mSetModeOpt) {
        origSetModeOpt = (SetCatModeOptIMP)method_getImplementation(mSetModeOpt);
        IMP newSetModeOpt = imp_implementationWithBlock(^BOOL(id self, NSString *cat, NSString *mode, NSUInteger opts, NSError * __autoreleasing *outErr) {
            BOOL ok = origSetModeOpt(self, selSetModeOpt, cat, mode, opts, outErr);
            if (ok) {
                liuqinClampBufDurIfNeeded(self, origGetBufDur, origSetBufDur, selGetBufDur, selSetBufDur);
            }
            return ok;
        });
        method_setImplementation(mSetModeOpt, newSetModeOpt);
    }

    if (mSetOpt) {
        origSetOpt = (SetCatOptIMP)method_getImplementation(mSetOpt);
        IMP newSetOpt = imp_implementationWithBlock(^BOOL(id self, NSString *cat, NSUInteger opts, NSError * __autoreleasing *outErr) {
            BOOL ok = origSetOpt(self, selSetOpt, cat, opts, outErr);
            if (ok) {
                liuqinClampBufDurIfNeeded(self, origGetBufDur, origSetBufDur, selGetBufDur, selSetBufDur);
            }
            return ok;
        });
        method_setImplementation(mSetOpt, newSetOpt);
    }

    if (mSetSimple) {
        origSetSimple = (SetCatSimpleIMP)method_getImplementation(mSetSimple);
        IMP newSetSimple = imp_implementationWithBlock(^BOOL(id self, NSString *cat, NSError * __autoreleasing *outErr) {
            BOOL ok = origSetSimple(self, selSetSimple, cat, outErr);
            if (ok) {
                liuqinClampBufDurIfNeeded(self, origGetBufDur, origSetBufDur, selGetBufDur, selSetBufDur);
            }
            return ok;
        });
        method_setImplementation(mSetSimple, newSetSimple);
    }

    if (mGet) {
        origGet = (GetPolicyIMP)method_getImplementation(mGet);
        IMP newGet = imp_implementationWithBlock(^NSUInteger(id self) {
            NSNumber *saved = objc_getAssociatedObject(self, &kLiuqinReqPolicyKey);
            if (saved) return [saved unsignedIntegerValue];
            return origGet(self, selGet);
        });
        method_setImplementation(mGet, newGet);
    }

    if (mMode) {
        origMode = (GetModeIMP)method_getImplementation(mMode);
        IMP newMode = imp_implementationWithBlock(^NSString *(id self) {
            NSString *saved = objc_getAssociatedObject(self, &kLiuqinReqModeKey);
            if (saved) return saved;
            return origMode(self, selMode);
        });
        method_setImplementation(mMode, newMode);
    }

    if (mActOpt) {
        origActOpt = (SetActOptIMP)method_getImplementation(mActOpt);
        IMP newActOpt = imp_implementationWithBlock(^BOOL(id self, BOOL active, NSUInteger opts, NSError * __autoreleasing *outErr) {
            if (active) {
                liuqinClampBufDurIfNeeded(self, origGetBufDur, origSetBufDur, selGetBufDur, selSetBufDur);
            }
            return origActOpt(self, selActOpt, active, opts, outErr);
        });
        method_setImplementation(mActOpt, newActOpt);
    }

    if (mAct) {
        origAct = (SetActIMP)method_getImplementation(mAct);
        IMP newAct = imp_implementationWithBlock(^BOOL(id self, BOOL active, NSError * __autoreleasing *outErr) {
            if (active) {
                liuqinClampBufDurIfNeeded(self, origGetBufDur, origSetBufDur, selGetBufDur, selSetBufDur);
            }
            return origAct(self, selAct, active, outErr);
        });
        method_setImplementation(mAct, newAct);
    }

    gLiuqinHookDone = 1;
    os_log_error(OS_LOG_DEFAULT, "LiuqinAudioSession: hooks installed (policy + bufDur<=%.6f)", kLiuqinMaxBufDur);
    pthread_mutex_unlock(&gLiuqinHookMu);
}

static int gLiuqinClassicHookDone = 0;

static void liuqinTryInstallClassicModeFix(void) {
    pthread_mutex_lock(&gLiuqinHookMu);
    if (gLiuqinClassicHookDone) {
        pthread_mutex_unlock(&gLiuqinHookMu);
        return;
    }
    Class appCls = objc_getClass("UIApplication");
    if (!appCls) {
        pthread_mutex_unlock(&gLiuqinHookMu);
        return;
    }
    // Only apply to third-party iPad-capable apps (UIDeviceFamily contains 2) under
    // /var/containers/Bundle/Application/ so iPhone-only compatibility apps stay intact.
    NSBundle *mainBundle = [NSBundle mainBundle];
    NSString *execPath = [mainBundle executablePath];
    BOOL isThirdParty = execPath &&
        ([execPath hasPrefix:@"/private/var/containers/Bundle/Application/"] ||
         [execPath hasPrefix:@"/var/containers/Bundle/Application/"]);
    id families = [mainBundle objectForInfoDictionaryKey:@"UIDeviceFamily"];
    BOOL supportsPad = NO;
    if ([families isKindOfClass:[NSArray class]]) {
        for (id entry in (NSArray *)families) {
            if ([entry respondsToSelector:@selector(intValue)] && [entry intValue] == 2) {
                supportsPad = YES;
                break;
            }
        }
    }
    if (!isThirdParty || !supportsPad) {
        gLiuqinClassicHookDone = 1;
        pthread_mutex_unlock(&gLiuqinHookMu);
        return;
    }
    Method mIsClassic = class_getInstanceMethod(appCls, @selector(_isClassic));
    if (mIsClassic) {
        IMP noClassic = imp_implementationWithBlock(^BOOL(id self) {
            (void)self;
            return NO;
        });
        method_setImplementation(mIsClassic, noClassic);
    }
    Method mClassicMode = class_getInstanceMethod(appCls, @selector(_classicMode));
    if (mClassicMode) {
        IMP modeNone = imp_implementationWithBlock(^NSInteger(id self) {
            (void)self;
            return 0;
        });
        method_setImplementation(mClassicMode, modeNone);
    }
    Method mClassicForDisp = class_getInstanceMethod(appCls, sel_registerName("_classicModeForDisplayConfiguration:"));
    if (mClassicForDisp) {
        IMP modeNoneDisp = imp_implementationWithBlock(^NSInteger(id self, id cfg) {
            (void)self;
            (void)cfg;
            return 0;
        });
        method_setImplementation(mClassicForDisp, modeNoneDisp);
    }
    gLiuqinClassicHookDone = 1;
    os_log_error(OS_LOG_DEFAULT, "LiuqinAudioSession: disabled UIApplication classic mode for iPad app %@", [mainBundle bundleIdentifier]);
    pthread_mutex_unlock(&gLiuqinHookMu);
}

static int gLiuqinSBHookDone = 0;

static BOOL liuqinSBAppIsThirdPartyPad(id sbApp) {
    if (!sbApp) return NO;
    NSNumber *cached = objc_getAssociatedObject(sbApp, &kLiuqinSBThirdPartyPadKey);
    if (cached != nil) return [cached boolValue];
    BOOL result = NO;
    SEL selInfo = sel_registerName("info");
    if ([sbApp respondsToSelector:selInfo]) {
        id info = ((id (*)(id, SEL))objc_msgSend)(sbApp, selInfo);
        NSURL *bundleURL = nil;
        SEL selURL = sel_registerName("bundleURL");
        if (info && [info respondsToSelector:selURL]) {
            bundleURL = ((id (*)(id, SEL))objc_msgSend)(info, selURL);
        }
        NSString *path = [bundleURL path];
        if (path &&
            ([path hasPrefix:@"/private/var/containers/Bundle/Application/"] ||
             [path hasPrefix:@"/var/containers/Bundle/Application/"])) {
            NSBundle *b = [NSBundle bundleWithURL:bundleURL];
            id families = [b objectForInfoDictionaryKey:@"UIDeviceFamily"];
            if ([families isKindOfClass:[NSArray class]]) {
                for (id entry in (NSArray *)families) {
                    if ([entry respondsToSelector:@selector(intValue)] && [entry intValue] == 2) {
                        result = YES;
                        break;
                    }
                }
            }
        }
    }
    objc_setAssociatedObject(sbApp, &kLiuqinSBThirdPartyPadKey, @(result), OBJC_ASSOCIATION_RETAIN);
    return result;
}

static void liuqinTryInstallSpringBoardFullscreenFix(void) {
    pthread_mutex_lock(&gLiuqinHookMu);
    if (gLiuqinSBHookDone) {
        pthread_mutex_unlock(&gLiuqinHookMu);
        return;
    }
    NSString *procName = [[NSProcessInfo processInfo] processName];
    if (![procName isEqualToString:@"SpringBoard"]) {
        gLiuqinSBHookDone = 1;
        pthread_mutex_unlock(&gLiuqinHookMu);
        return;
    }
    Class sbAppCls = objc_getClass("SBApplication");
    if (!sbAppCls) {
        pthread_mutex_unlock(&gLiuqinHookMu);
        return;
    }
    int hooked = 0;
    SEL selIsClassic = sel_registerName("isClassic");
    Method mIsClassic = class_getInstanceMethod(sbAppCls, selIsClassic);
    if (mIsClassic) {
        typedef BOOL (*BoolIMP)(id, SEL);
        BoolIMP orig = (BoolIMP)method_getImplementation(mIsClassic);
        method_setImplementation(mIsClassic, imp_implementationWithBlock(^BOOL(id self) {
            if (liuqinSBAppIsThirdPartyPad(self)) return NO;
            return orig(self, selIsClassic);
        }));
        hooked++;
    }
    SEL selClassicMode = sel_registerName("_classicMode");
    Method mClassicMode = class_getInstanceMethod(sbAppCls, selClassicMode);
    if (mClassicMode) {
        typedef NSInteger (*IntIMP)(id, SEL);
        IntIMP orig = (IntIMP)method_getImplementation(mClassicMode);
        method_setImplementation(mClassicMode, imp_implementationWithBlock(^NSInteger(id self) {
            if (liuqinSBAppIsThirdPartyPad(self)) return 0;
            return orig(self, selClassicMode);
        }));
        hooked++;
    }
    SEL selDefClassicMode = sel_registerName("_defaultClassicMode");
    Method mDefClassicMode = class_getInstanceMethod(sbAppCls, selDefClassicMode);
    if (mDefClassicMode) {
        typedef NSInteger (*IntIMP)(id, SEL);
        IntIMP orig = (IntIMP)method_getImplementation(mDefClassicMode);
        method_setImplementation(mDefClassicMode, imp_implementationWithBlock(^NSInteger(id self) {
            if (liuqinSBAppIsThirdPartyPad(self)) return 0;
            return orig(self, selDefClassicMode);
        }));
        hooked++;
    }
    SEL selClassicFull = sel_registerName("classicAppFullScreen");
    Method mClassicFull = class_getInstanceMethod(sbAppCls, selClassicFull);
    if (mClassicFull) {
        typedef BOOL (*BoolIMP)(id, SEL);
        BoolIMP orig = (BoolIMP)method_getImplementation(mClassicFull);
        method_setImplementation(mClassicFull, imp_implementationWithBlock(^BOOL(id self) {
            if (liuqinSBAppIsThirdPartyPad(self)) return YES;
            return orig(self, selClassicFull);
        }));
        hooked++;
    }
    SEL selClassicScaled = sel_registerName("classicAppScaled");
    Method mClassicScaled = class_getInstanceMethod(sbAppCls, selClassicScaled);
    if (mClassicScaled) {
        typedef BOOL (*BoolIMP)(id, SEL);
        BoolIMP orig = (BoolIMP)method_getImplementation(mClassicScaled);
        method_setImplementation(mClassicScaled, imp_implementationWithBlock(^BOOL(id self) {
            if (liuqinSBAppIsThirdPartyPad(self)) return NO;
            return orig(self, selClassicScaled);
        }));
        hooked++;
    }
    gLiuqinSBHookDone = 1;
    os_log_error(OS_LOG_DEFAULT, "LiuqinAudioSession: SpringBoard SBApplication fullscreen hooks installed (%d methods)", hooked);
    pthread_mutex_unlock(&gLiuqinHookMu);
}

static void liuqinOnImageAdded(const struct mach_header *mh, intptr_t slide) {
    (void)mh;
    (void)slide;
    if (!gLiuqinHookDone) liuqinTryInstallHook();
    if (!gLiuqinClassicHookDone) liuqinTryInstallClassicModeFix();
    if (!gLiuqinSBHookDone) liuqinTryInstallSpringBoardFullscreenFix();
}

__attribute__((constructor))
static void liuqinAudioSessionInit(void) {
    liuqinTryInstallHook();
    liuqinTryInstallClassicModeFix();
    liuqinTryInstallSpringBoardFullscreenFix();
    if (!gLiuqinHookDone || !gLiuqinClassicHookDone || !gLiuqinSBHookDone) {
        _dyld_register_func_for_add_image(liuqinOnImageAdded);
    }
}
