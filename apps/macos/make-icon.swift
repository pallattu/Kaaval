#!/usr/bin/env swift
import AppKit

// Renders a crisp dark slate rounded-square app icon with the NetKaaval green outline shield.
let sizes = [16, 32, 64, 128, 256, 512, 1024]
let outDir = CommandLine.arguments.count > 1 ? CommandLine.arguments[1] : "AppIcon.iconset"
let fm = FileManager.default
try? fm.removeItem(atPath: outDir)
try fm.createDirectory(atPath: outDir, withIntermediateDirectories: true)

func renderIcon(px: Int) -> Data {
    let rep = NSBitmapImageRep(
        bitmapDataPlanes: nil,
        pixelsWide: px,
        pixelsHigh: px,
        bitsPerSample: 8,
        samplesPerPixel: 4,
        hasAlpha: true,
        isPlanar: false,
        colorSpaceName: .deviceRGB,
        bytesPerRow: 0,
        bitsPerPixel: 0
    )!
    NSGraphicsContext.saveGraphicsState()
    NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: rep)

    let s = CGFloat(px)
    let rect = NSRect(x: 0, y: 0, width: s, height: s)
    let corner = s * 0.22
    let bg = NSBezierPath(roundedRect: rect.insetBy(dx: s * 0.04, dy: s * 0.04), xRadius: corner, yRadius: corner)
    let grad = NSGradient(
        starting: NSColor(srgbRed: 0.09, green: 0.14, blue: 0.24, alpha: 1.0),
        ending: NSColor(srgbRed: 0.05, green: 0.08, blue: 0.14, alpha: 1.0)
    )!
    grad.draw(in: bg, angle: -90)

    let border = NSBezierPath(roundedRect: rect.insetBy(dx: s * 0.04, dy: s * 0.04), xRadius: corner, yRadius: corner)
    border.lineWidth = max(1, s * 0.015)
    NSColor(srgbRed: 0.29, green: 0.87, blue: 0.50, alpha: 0.28).setStroke()
    border.stroke()

    // Vector shield centered inside the rounded square.
    func shieldPath(inset: CGFloat) -> NSBezierPath {
        let mid = s / 2
        let top = s * 0.78 - inset
        let bottom = s * 0.21 + inset
        let side = s * 0.24 + inset
        let right = s * 0.76 - inset
        let shoulderY = s * 0.67 - inset * 0.45
        let midY = s * 0.46 + inset * 0.1

        let p = NSBezierPath()
        p.move(to: NSPoint(x: mid, y: top))
        p.curve(
            to: NSPoint(x: right, y: shoulderY),
            controlPoint1: NSPoint(x: mid + (right - mid) * 0.44, y: top - s * 0.03),
            controlPoint2: NSPoint(x: right - s * 0.06, y: shoulderY + s * 0.03)
        )
        p.line(to: NSPoint(x: right, y: midY))
        p.curve(
            to: NSPoint(x: mid, y: bottom),
            controlPoint1: NSPoint(x: right, y: s * 0.34),
            controlPoint2: NSPoint(x: mid + s * 0.12, y: bottom + s * 0.05)
        )
        p.curve(
            to: NSPoint(x: side, y: midY),
            controlPoint1: NSPoint(x: mid - s * 0.12, y: bottom + s * 0.05),
            controlPoint2: NSPoint(x: side, y: s * 0.34)
        )
        p.line(to: NSPoint(x: side, y: shoulderY))
        p.curve(
            to: NSPoint(x: mid, y: top),
            controlPoint1: NSPoint(x: side + s * 0.06, y: shoulderY + s * 0.03),
            controlPoint2: NSPoint(x: mid - (mid - side) * 0.44, y: top - s * 0.03)
        )
        p.close()
        return p
    }

    let shieldFill = shieldPath(inset: 0)
    NSColor(srgbRed: 0.29, green: 0.87, blue: 0.50, alpha: 0.16).setFill()
    shieldFill.fill()
    shieldFill.lineWidth = max(1.5, s * 0.055)
    shieldFill.lineJoinStyle = .round
    NSColor(srgbRed: 0.29, green: 0.87, blue: 0.50, alpha: 1.0).setStroke()
    shieldFill.stroke()

    // Bold geometric "K" centered inside the shield (omitted only at tiny 16px where strokes blur).
    if px >= 32 {
        let k = NSBezierPath()
        let stemX = s * 0.415
        let topY = s * 0.625
        let botY = s * 0.365
        let midY = s * 0.495
        let rightX = s * 0.605
        let joinX = s * 0.445

        k.move(to: NSPoint(x: stemX, y: topY))
        k.line(to: NSPoint(x: stemX, y: botY))
        k.move(to: NSPoint(x: rightX, y: topY))
        k.line(to: NSPoint(x: joinX, y: midY))
        k.line(to: NSPoint(x: rightX, y: botY))

        k.lineWidth = max(2.2, s * 0.068)
        k.lineCapStyle = .round
        k.lineJoinStyle = .round
        NSColor(srgbRed: 0.90, green: 1.0, blue: 0.94, alpha: 1.0).setStroke()
        k.stroke()
    }

    NSGraphicsContext.restoreGraphicsState()
    return rep.representation(using: .png, properties: [:])!
}

for px in sizes {
    let data = renderIcon(px: px)
    if px <= 512 {
        try data.write(to: URL(fileURLWithPath: "\(outDir)/icon_\(px)x\(px).png"))
    }
    if px >= 32 {
        let base = px / 2
        try data.write(to: URL(fileURLWithPath: "\(outDir)/icon_\(base)x\(base)@2x.png"))
    }
}
