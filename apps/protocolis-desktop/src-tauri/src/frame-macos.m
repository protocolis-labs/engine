#import <AppKit/AppKit.h>

// Keep AppKit's real buttons, including their accessibility actions and green-button menu.
// A transparent tracker receives enter/exit events while clicks pass through to the buttons or page.
@interface ProtocolisFrameHover : NSView
@end

@implementation ProtocolisFrameHover {
    NSTrackingArea *_edge;
    NSTrackingArea *_strip;
}

- (NSView *)hitTest:(NSPoint)point { return nil; }

- (void)setButtonsHidden:(BOOL)hidden {
    for (NSNumber *kind in @[@(NSWindowCloseButton), @(NSWindowMiniaturizeButton), @(NSWindowZoomButton)]) {
        [self.window standardWindowButton:kind.unsignedIntegerValue].hidden = hidden;
    }
}

- (void)updateTrackingAreas {
    [super updateTrackingAreas];
    if (_edge) [self removeTrackingArea:_edge];
    if (_strip) [self removeTrackingArea:_strip];
    NSTrackingAreaOptions options = NSTrackingActiveAlways | NSTrackingMouseEnteredAndExited;
    NSRect edge = NSMakeRect(0, NSMaxY(self.bounds) - 5, NSWidth(self.bounds), 5);
    _edge = [[NSTrackingArea alloc] initWithRect:edge options:options owner:self userInfo:nil];
    _strip = [[NSTrackingArea alloc] initWithRect:self.bounds options:options owner:self userInfo:nil];
    [self addTrackingArea:_edge];
    [self addTrackingArea:_strip];
}

- (void)mouseEntered:(NSEvent *)event {
    if (event.trackingArea == _edge) [self setButtonsHidden:NO];
}

- (void)mouseExited:(NSEvent *)event {
    if (event.trackingArea == _strip) [self setButtonsHidden:YES];
}
@end

void protocolis_install_hover_buttons(void *rawWindow) {
    NSWindow *window = (__bridge NSWindow *)rawWindow;
    NSView *frame = window.contentView.superview;
    NSRect strip = NSMakeRect(0, NSMaxY(frame.bounds) - 32, NSWidth(frame.bounds), 32);
    ProtocolisFrameHover *tracker = [[ProtocolisFrameHover alloc] initWithFrame:strip];
    tracker.autoresizingMask = NSViewWidthSizable | NSViewMinYMargin;
    [frame addSubview:tracker];
    [tracker setButtonsHidden:YES];
}
