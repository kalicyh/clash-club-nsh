#import <AppKit/AppKit.h>
#import <CoreGraphics/CoreGraphics.h>
#include <stdbool.h>
#include <stdint.h>

typedef void (*ClubTrayCallback)(int32_t event_kind, const char *arg_utf8);

enum {
    CLUB_TRAY_OPEN = 1,
    CLUB_TRAY_OPEN_PROXIES = 2,
    CLUB_TRAY_TOGGLE_CORE = 3,
    CLUB_TRAY_TOGGLE_PROXY = 4,
    CLUB_TRAY_TOGGLE_TUN = 5,
    CLUB_TRAY_SET_MODE = 6,
    CLUB_TRAY_QUIT = 7,
    CLUB_TRAY_SYSTEM_TERMINATE = 8,
};

static ClubTrayCallback gCallback = NULL;
static NSStatusItem *gStatusItem = nil;
static NSMenu *gMenu = nil;
static BOOL gPendingSystemTerminate = NO;
static BOOL gShutdownComplete = NO;

static NSImage *ClubCreateTrayTemplateImage(void) {
    NSImage *image = [NSImage imageWithSize:NSMakeSize(18.0, 18.0)
                                    flipped:YES
                             drawingHandler:^BOOL(NSRect dstRect) {
        CGContextRef ctx = NSGraphicsContext.currentContext.CGContext;
        if (!ctx) return NO;

        CGFloat scaleX = dstRect.size.width / 64.0;
        CGFloat scaleY = dstRect.size.height / 64.0;
        CGContextSaveGState(ctx);
        CGContextTranslateCTM(ctx, dstRect.origin.x, dstRect.origin.y);
        CGContextScaleCTM(ctx, scaleX, scaleY);

        CGMutablePathRef path = CGPathCreateMutable();
        // Exact vector path from native/assets/tray.svg (viewBox 0 0 64 64, evenodd).
        CGPathMoveToPoint(path, NULL, 4, 28);
        CGPathAddCurveToPoint(path, NULL, 2, 20, 2, 11, 7, 9);
        CGPathAddCurveToPoint(path, NULL, 11, 7, 17, 11, 21, 14);
        CGPathAddQuadCurveToPoint(path, NULL, 27, 12, 34, 12);
        CGPathAddCurveToPoint(path, NULL, 38, 6, 43, 2, 46, 2);
        CGPathAddCurveToPoint(path, NULL, 51, 2, 53, 12, 53, 19);
        CGPathAddCurveToPoint(path, NULL, 64, 29, 64, 43, 52, 52);
        CGPathAddQuadCurveToPoint(path, NULL, 54, 57, 53, 61);
        CGPathAddLineToPoint(path, NULL, 32, 61);
        CGPathAddCurveToPoint(path, NULL, 28, 51, 22, 47, 13, 44);
        CGPathAddCurveToPoint(path, NULL, 5, 41, 1, 37, 2, 32);
        CGPathCloseSubpath(path);

        CGPathMoveToPoint(path, NULL, 30, 23);
        CGPathAddCurveToPoint(path, NULL, 34, 21, 38, 29, 34, 31);
        CGPathAddCurveToPoint(path, NULL, 29, 33, 26, 25, 30, 23);
        CGPathCloseSubpath(path);

        CGPathMoveToPoint(path, NULL, 44, 20);
        CGPathAddCurveToPoint(path, NULL, 48, 18, 52, 26, 48, 28);
        CGPathAddCurveToPoint(path, NULL, 44, 30, 40, 22, 44, 20);
        CGPathCloseSubpath(path);

        CGContextSetFillColorWithColor(ctx, NSColor.blackColor.CGColor);
        CGContextAddPath(ctx, path);
        CGContextEOFillPath(ctx);
        CGPathRelease(path);
        CGContextRestoreGState(ctx);
        return YES;
    }];
    image.template = YES;
    return image;
}

@interface ClubTrayTarget : NSObject <NSApplicationDelegate>
@end

@implementation ClubTrayTarget

- (void)statusButtonClicked:(id)sender {
    (void)sender;
    NSEvent *event = NSApp.currentEvent;
    BOOL secondary = event &&
        (event.type == NSEventTypeRightMouseUp ||
         event.type == NSEventTypeRightMouseDown ||
         (event.modifierFlags & NSEventModifierFlagControl) != 0);
    if (secondary) {
        if (gStatusItem && gMenu) {
            NSStatusBarButton *button = gStatusItem.button;
            if (button) {
                [gMenu popUpMenuPositioningItem:nil
                                     atLocation:NSMakePoint(0.0, button.bounds.size.height + 4.0)
                                         inView:button];
            }
        }
    } else if (gCallback) {
        gCallback(CLUB_TRAY_OPEN, NULL);
    }
}

- (void)menuItemSelected:(NSMenuItem *)item {
    if (!gCallback) return;
    switch (item.tag) {
        case 1:
            gCallback(CLUB_TRAY_OPEN, NULL);
            break;
        case 2:
            gCallback(CLUB_TRAY_TOGGLE_CORE, NULL);
            break;
        case 3:
            gCallback(CLUB_TRAY_TOGGLE_PROXY, NULL);
            break;
        case 4:
            gCallback(CLUB_TRAY_TOGGLE_TUN, NULL);
            break;
        case 5:
            gCallback(CLUB_TRAY_OPEN_PROXIES, NULL);
            break;
        case 6:
            gCallback(CLUB_TRAY_QUIT, NULL);
            break;
        case 10:
            gCallback(CLUB_TRAY_SET_MODE, "rule");
            break;
        case 11:
            gCallback(CLUB_TRAY_SET_MODE, "global");
            break;
        case 12:
            gCallback(CLUB_TRAY_SET_MODE, "direct");
            break;
        default:
            break;
    }
}

- (BOOL)applicationShouldHandleReopen:(NSApplication *)sender hasVisibleWindows:(BOOL)flag {
    (void)sender;
    (void)flag;
    if (gCallback) {
        gCallback(CLUB_TRAY_OPEN, NULL);
    }
    return NO;
}

- (NSApplicationTerminateReply)applicationShouldTerminate:(NSApplication *)sender {
    (void)sender;
    if (gShutdownComplete) {
        return NSTerminateNow;
    }
    if (!gPendingSystemTerminate) {
        gPendingSystemTerminate = YES;
        if (gCallback) {
            gCallback(CLUB_TRAY_SYSTEM_TERMINATE, NULL);
        }
    }
    return NSTerminateLater;
}

@end

static ClubTrayTarget *gTarget = nil;

static NSMenuItem *ClubMakeItem(NSString *title, NSInteger tag, BOOL enabled, BOOL checked) {
    NSMenuItem *item = [[NSMenuItem alloc] initWithTitle:title
                                                  action:@selector(menuItemSelected:)
                                           keyEquivalent:@""];
    item.target = gTarget;
    item.tag = tag;
    item.enabled = enabled;
    item.state = checked ? NSControlStateValueOn : NSControlStateValueOff;
    return item;
}

static void ClubRebuildMenuOnMain(
    bool running,
    bool proxy,
    bool tun,
    bool core_pending,
    bool switches_locked,
    NSString *mode
) {
    if (!gMenu || !gTarget) return;
    [gMenu removeAllItems];
    gMenu.autoenablesItems = NO;

    [gMenu addItem:ClubMakeItem(@"打开 Clash Club", 1, YES, NO)];
    [gMenu addItem:NSMenuItem.separatorItem];
    [gMenu addItem:ClubMakeItem(running ? @"停止内核" : @"启动内核", 2, !core_pending, NO)];
    [gMenu addItem:ClubMakeItem(@"系统代理", 3, !switches_locked, proxy)];
    [gMenu addItem:ClubMakeItem(@"虚拟网卡", 4, !switches_locked, tun)];

    if (running) {
        NSMenuItem *modeItem = [[NSMenuItem alloc] initWithTitle:@"代理模式"
                                                          action:nil
                                                   keyEquivalent:@""];
        NSMenu *sub = [[NSMenu alloc] initWithTitle:@"代理模式"];
        sub.autoenablesItems = NO;
        [sub addItem:ClubMakeItem(@"规则", 10, YES, [mode isEqualToString:@"rule"])];
        [sub addItem:ClubMakeItem(@"全局", 11, YES, [mode isEqualToString:@"global"])];
        [sub addItem:ClubMakeItem(@"直连", 12, YES, [mode isEqualToString:@"direct"])];
        modeItem.submenu = sub;
        [gMenu addItem:modeItem];
        [gMenu addItem:ClubMakeItem(@"切换节点…", 5, YES, NO)];
    }

    [gMenu addItem:NSMenuItem.separatorItem];
    [gMenu addItem:ClubMakeItem(@"退出 Clash Club", 6, YES, NO)];
}

void ClubTrayInit(ClubTrayCallback cb) {
    @autoreleasepool {
        gCallback = cb;
        NSApplication *app = [NSApplication sharedApplication];
        [app setActivationPolicy:NSApplicationActivationPolicyAccessory];
        gTarget = [[ClubTrayTarget alloc] init];
        app.delegate = gTarget;

        gStatusItem = [NSStatusBar.systemStatusBar statusItemWithLength:NSVariableStatusItemLength];
        gMenu = [[NSMenu alloc] initWithTitle:@"Clash Club"];
        gMenu.autoenablesItems = NO;

        NSStatusBarButton *button = gStatusItem.button;
        if (button) {
            button.image = ClubCreateTrayTemplateImage();
            button.imagePosition = NSImageOnly;
            button.toolTip = @"Clash Club";
            button.accessibilityLabel = @"Clash Club";
            button.target = gTarget;
            button.action = @selector(statusButtonClicked:);
            [button sendActionOn:(NSEventMaskLeftMouseUp | NSEventMaskRightMouseUp)];
            button.font = [NSFont monospacedDigitSystemFontOfSize:12.0 weight:NSFontWeightRegular];
            button.menu = gMenu;
        }
        ClubRebuildMenuOnMain(false, false, false, false, false, @"");
    }
}

void ClubTrayRun(void) {
    @autoreleasepool {
        [NSApp run];
    }
}

void ClubTrayUpdateMenu(
    bool running,
    bool proxy,
    bool tun,
    bool core_pending,
    bool switches_locked,
    const char *mode_utf8
) {
    NSString *mode = mode_utf8 ? [NSString stringWithUTF8String:mode_utf8] : @"";
    dispatch_async(dispatch_get_main_queue(), ^{
        @autoreleasepool {
            ClubRebuildMenuOnMain(running, proxy, tun, core_pending, switches_locked, mode);
        }
    });
}

void ClubTraySetSpeed(const char *speed_utf8) {
    NSString *title = (speed_utf8 && speed_utf8[0] != '\0')
        ? [NSString stringWithUTF8String:speed_utf8]
        : @"";
    dispatch_async(dispatch_get_main_queue(), ^{
        @autoreleasepool {
            NSStatusBarButton *button = gStatusItem.button;
            if (!button) return;
            if (title.length == 0) {
                if (button.title.length > 0) {
                    button.title = @"";
                    button.imagePosition = NSImageOnly;
                }
            } else {
                button.title = title;
                if (button.imagePosition != NSImageLeft) {
                    button.imagePosition = NSImageLeft;
                }
            }
        }
    });
}

void ClubTrayStop(void) {
    dispatch_async(dispatch_get_main_queue(), ^{
        @autoreleasepool {
            gShutdownComplete = YES;
            if (gStatusItem) {
                [NSStatusBar.systemStatusBar removeStatusItem:gStatusItem];
                gStatusItem = nil;
            }
            if (gPendingSystemTerminate) {
                [NSApp replyToApplicationShouldTerminate:YES];
            } else {
                [NSApp stop:nil];
                NSEvent *wake = [NSEvent otherEventWithType:NSEventTypeApplicationDefined
                                                   location:NSZeroPoint
                                              modifierFlags:0
                                                  timestamp:0
                                               windowNumber:0
                                                    context:nil
                                                    subtype:0
                                                      data1:0
                                                      data2:0];
                [NSApp postEvent:wake atStart:YES];
            }
        }
    });
}
