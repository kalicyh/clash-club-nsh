#import "Network.h"
#import "Proxy.h"
#import <AppKit/AppKit.h>
#import <Carbon/Carbon.h>
#import <ServiceManagement/ServiceManagement.h>
#include <stdatomic.h>
#include <unistd.h>
#include <fcntl.h>
#include <spawn.h>
#include <sys/wait.h>
#include <errno.h>

extern char **environ;

// 0 = observing (waiting for NSApplicationDidFinishLaunchingNotification),
// 1 = manual launch (or observer was never installed, e.g. in tests),
// 2 = launched as a macOS login item.
static atomic_int loginLaunchState = 1;

void ClubObserveLogin(void) {
    atomic_store(&loginLaunchState, 0);
    [NSNotificationCenter.defaultCenter addObserverForName:NSApplicationDidFinishLaunchingNotification
        object:nil queue:nil usingBlock:^(__unused NSNotification *note) {
            NSAppleEventDescriptor *event = NSAppleEventManager.sharedAppleEventManager.currentAppleEvent;
            bool atLogin = event.eventID == kAEOpenApplication &&
                [event paramDescriptorForKeyword:keyAEPropData].enumCodeValue == keyAELaunchedAsLogInItem;
            atomic_store(&loginLaunchState, atLogin ? 2 : 1);
        }];
}

int ClubLoginLaunchState(void) {
    return atomic_load(&loginLaunchState);
}

bool ClubLoginItemEnabled(void) {
    @autoreleasepool {
        if (@available(macOS 13.0, *)) {
            SMAppServiceStatus status = SMAppService.mainAppService.status;
            return status == SMAppServiceStatusEnabled ||
                   status == SMAppServiceStatusRequiresApproval;
        }
        return false;
    }
}

bool ClubSetLoginItem(bool enabled, char **errorOut) {
    @autoreleasepool {
        if (errorOut) *errorOut = NULL;
        if (@available(macOS 13.0, *)) {
            SMAppService *service = SMAppService.mainAppService;
            NSError *error = nil;
            BOOL ok = enabled ? [service registerAndReturnError:&error]
                              : [service unregisterAndReturnError:&error];
            SMAppServiceStatus status = service.status;
            if (enabled) {
                if (ok || status == SMAppServiceStatusEnabled ||
                    status == SMAppServiceStatusRequiresApproval) {
                    return true;
                }
            } else {
                if (ok || status == SMAppServiceStatusNotRegistered ||
                    status == SMAppServiceStatusNotFound) {
                    return true;
                }
            }
            if (errorOut) {
                NSString *msg = error.localizedDescription ?: @"无法更新登录项";
                const char *utf8 = msg.UTF8String;
                if (utf8) *errorOut = strdup(utf8);
            }
            return false;
        }
        if (errorOut) *errorOut = strdup("当前 macOS 版本不支持 SMAppService 登录项");
        return false;
    }
}

// 0 ready, 1 needs approval, 2 missing/unsigned, 3 registration failed,
// 4 service metadata is not available to SMAppService.
static BOOL ClubLegacyServiceAvailable(void) {
    if (!ClubRequirement(@CLUB_NETWORK)) return NO;
    if (access("/Library/PrivilegedHelperTools/" CLUB_NETWORK, X_OK) ||
        access("/Library/LaunchDaemons/" CLUB_NETWORK ".plist", F_OK)) return NO;
    posix_spawn_file_actions_t actions;
    posix_spawnattr_t attr;
    if (posix_spawn_file_actions_init(&actions)) return NO;
    if (posix_spawnattr_init(&attr)) {
        posix_spawn_file_actions_destroy(&actions);
        return NO;
    }
    posix_spawn_file_actions_addopen(&actions, STDOUT_FILENO, "/dev/null", O_WRONLY, 0);
    posix_spawn_file_actions_addopen(&actions, STDERR_FILENO, "/dev/null", O_WRONLY, 0);
    posix_spawnattr_setflags(&attr, POSIX_SPAWN_CLOEXEC_DEFAULT);
    pid_t pid = 0;
    char *const args[] = {"/bin/launchctl", "print", "system/" CLUB_NETWORK, NULL};
    int rc = posix_spawn(&pid, args[0], &actions, &attr, args, environ);
    posix_spawn_file_actions_destroy(&actions);
    posix_spawnattr_destroy(&attr);
    if (rc) return NO;
    int status = 0;
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
    return WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

int ClubNetworkStatus(bool install, bool interactive) {
    @autoreleasepool {
        // A CLI, unsigned development executable or integration fixture must
        // never borrow the installed GUI's registration or request approval.
        if (![NSBundle.mainBundle.bundleIdentifier isEqual:@"org.clash.club"]) return 2;
        // Signed packages built for local testing use the same single network
        // daemon, installed by the PKG. It avoids the notarization requirement
        // imposed on app-contained LaunchDaemons by SMAppService.
        if (ClubLegacyServiceAvailable()) return 0;
        if (@available(macOS 13.0, *)) {
            SMAppService *service = [SMAppService daemonServiceWithPlistName:CLUB_PLIST];
            SMAppServiceStatus status = service.status;
            if (install && status == SMAppServiceStatusNotRegistered) {
                if (!ClubRequirement(@CLUB_NETWORK)) return 2;
                NSError *error = nil;
                [service registerAndReturnError:&error];
                status = service.status;
                if (error && status == SMAppServiceStatusNotRegistered) return 3;
            }
            if (status == SMAppServiceStatusEnabled) return 0;
            if (status == SMAppServiceStatusRequiresApproval) {
                if (interactive) dispatch_async(dispatch_get_main_queue(), ^{
                    [SMAppService openSystemSettingsLoginItems];
                });
                return 1;
            }
            if (status == SMAppServiceStatusNotFound) return 4;
            return 2;
        }
        return 2;
    }
}

char *ClubProxyRead(void) {
    @autoreleasepool {
        NSData *data = [NSJSONSerialization dataWithJSONObject:ClubProxyCurrent() options:0 error:NULL];
        return data ? strndup(data.bytes, data.length) : NULL;
    }
}
