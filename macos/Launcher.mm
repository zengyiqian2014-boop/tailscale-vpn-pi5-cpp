#import <AppKit/AppKit.h>

int main() {
    @autoreleasepool {
        NSString *path = [[NSBundle mainBundle] pathForResource:@"Start" ofType:@"command"];
        if (path == nil) return 1;
        return [[NSWorkspace sharedWorkspace] openURL:[NSURL fileURLWithPath:path]] ? 0 : 1;
    }
}
