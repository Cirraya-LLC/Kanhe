// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

#import <AppKit/AppKit.h>

// Finder has its own PATH. Use the console installed by the same package,
// leaving the choice of ledger, port, browser and first-run page to it.
int main(void) {
    @autoreleasepool {
        NSTask* task = [[NSTask alloc] init];
        task.executableURL = [NSURL fileURLWithPath:@"/usr/local/bin/kanhe-console"];
        task.arguments = @[ @"open" ];
        NSError* error = nil;
        if ([task launchAndReturnError:&error]) {
            [task waitUntilExit];
            if (task.terminationStatus == 0) {
                return 0;
            }
        }
        [NSApplication sharedApplication];
        NSAlert* alert = [[NSAlert alloc] init];
        alert.messageText = @"Kanhe";
        alert.informativeText = error ? error.localizedDescription
                                      : @"The console could not start. Run kanhe-console open "
                                        @"in Terminal to see the details.";
        [alert runModal];
        return 1;
    }
}
