#!/usr/bin/env swift
import AppKit
import CoreGraphics
import Foundation

private let colorSpace = CGColorSpaceCreateDeviceRGB()
private let lensCenter = CGPoint(x: 472, y: 552)
private let lensRadius: CGFloat = 212

private func drawBackground(ctx: CGContext, squircle: CGPath) {
    let bgColors = [
        CGColor(red: 0.09, green: 0.14, blue: 0.24, alpha: 1.0),
        CGColor(red: 0.05, green: 0.08, blue: 0.15, alpha: 1.0),
        CGColor(red: 0.03, green: 0.05, blue: 0.10, alpha: 1.0)
    ] as CFArray
    let bgGrad = CGGradient(colorsSpace: colorSpace, colors: bgColors, locations: [0.0, 0.55, 1.0])!
    ctx.drawLinearGradient(bgGrad, start: CGPoint(x: 512, y: 924), end: CGPoint(x: 512, y: 100), options: [])

    let glowColors = [
        CGColor(red: 0.14, green: 0.72, blue: 0.96, alpha: 0.28),
        CGColor(red: 0.10, green: 0.85, blue: 0.58, alpha: 0.10),
        CGColor(red: 0.04, green: 0.07, blue: 0.14, alpha: 0.0)
    ] as CFArray
    let glowGrad = CGGradient(colorsSpace: colorSpace, colors: glowColors, locations: [0.0, 0.48, 1.0])!
    ctx.drawRadialGradient(
        glowGrad,
        startCenter: lensCenter,
        startRadius: 20,
        endCenter: lensCenter,
        endRadius: 430,
        options: []
    )

    for radius in [275.0, 360.0] {
        ctx.setStrokeColor(CGColor(red: 0.55, green: 0.78, blue: 0.98, alpha: 0.10))
        ctx.setLineWidth(2.5)
        ctx.strokeEllipse(in: CGRect(
            x: lensCenter.x - radius,
            y: lensCenter.y - radius,
            width: radius * 2,
            height: radius * 2
        ))
    }
    ctx.addPath(squircle)
    ctx.setStrokeColor(CGColor(red: 1.0, green: 1.0, blue: 1.0, alpha: 0.14))
    ctx.setLineWidth(4.0)
    ctx.strokePath()
}

private func drawHandle(ctx: CGContext) {
    ctx.saveGState()
    ctx.translateBy(x: lensCenter.x, y: lensCenter.y)
    ctx.rotate(by: -.pi / 4.0)

    let handleRect = CGRect(x: 234, y: -40, width: 170, height: 80)
    let handlePath = CGPath(roundedRect: handleRect, cornerWidth: 36, cornerHeight: 36, transform: nil)
    ctx.saveGState()
    ctx.setShadow(
        offset: CGSize(width: 0, height: -10),
        blur: 18,
        color: CGColor(red: 0, green: 0, blue: 0, alpha: 0.45)
    )
    ctx.addPath(handlePath)
    ctx.clip()
    let handleColors = [
        CGColor(red: 0.80, green: 0.86, blue: 0.93, alpha: 1.0),
        CGColor(red: 0.52, green: 0.60, blue: 0.70, alpha: 1.0),
        CGColor(red: 0.30, green: 0.37, blue: 0.47, alpha: 1.0)
    ] as CFArray
    let handleGrad = CGGradient(colorsSpace: colorSpace, colors: handleColors, locations: [0.0, 0.5, 1.0])!
    ctx.drawLinearGradient(
        handleGrad,
        start: CGPoint(x: handleRect.minX, y: handleRect.maxY),
        end: CGPoint(x: handleRect.minX, y: handleRect.minY),
        options: []
    )
    ctx.restoreGState()

    let collarRect = CGRect(x: 202, y: -32, width: 42, height: 64)
    ctx.addPath(CGPath(roundedRect: collarRect, cornerWidth: 10, cornerHeight: 10, transform: nil))
    ctx.setFillColor(CGColor(red: 0.35, green: 0.44, blue: 0.56, alpha: 1.0))
    ctx.fillPath()
    ctx.restoreGState()
}

private func drawWave(
    ctx: CGContext,
    yShift: CGFloat,
    amplitude: CGFloat,
    phase: CGFloat,
    color: CGColor,
    glowColor: CGColor
) {
    let wave = CGMutablePath()
    let startX = lensCenter.x - 185
    let endX = lensCenter.x + 185
    var first = true
    var curX = startX
    while curX <= endX {
        let norm = (curX - startX) / (endX - startX)
        let waveY = lensCenter.y + yShift + sin(norm * .pi * 2.4 + phase) * amplitude * sin(norm * .pi)
        if first {
            wave.move(to: CGPoint(x: curX, y: waveY))
            first = false
        } else {
            wave.addLine(to: CGPoint(x: curX, y: waveY))
        }
        curX += 3
    }
    ctx.saveGState()
    ctx.setShadow(offset: .zero, blur: 18, color: glowColor)
    ctx.addPath(wave)
    ctx.setStrokeColor(color)
    ctx.setLineWidth(12)
    ctx.setLineCap(.round)
    ctx.setLineJoin(.round)
    ctx.strokePath()
    ctx.restoreGState()
}

private func drawLensInterior(ctx: CGContext, lensRect: CGRect) {
    ctx.saveGState()
    ctx.addEllipse(in: lensRect)
    ctx.clip()

    let glassColors = [
        CGColor(red: 0.08, green: 0.20, blue: 0.36, alpha: 0.95),
        CGColor(red: 0.04, green: 0.11, blue: 0.22, alpha: 0.98),
        CGColor(red: 0.03, green: 0.07, blue: 0.14, alpha: 1.0)
    ] as CFArray
    let glassGrad = CGGradient(colorsSpace: colorSpace, colors: glassColors, locations: [0.0, 0.6, 1.0])!
    ctx.drawRadialGradient(
        glassGrad,
        startCenter: CGPoint(x: lensCenter.x - 55, y: lensCenter.y + 65),
        startRadius: 12,
        endCenter: lensCenter,
        endRadius: lensRadius,
        options: []
    )

    for innerR in [74.0, 142.0] {
        ctx.setStrokeColor(CGColor(red: 0.45, green: 0.80, blue: 1.0, alpha: 0.20))
        ctx.setLineWidth(2.2)
        ctx.strokeEllipse(in: CGRect(
            x: lensCenter.x - innerR,
            y: lensCenter.y - innerR,
            width: innerR * 2,
            height: innerR * 2
        ))
    }

    ctx.setStrokeColor(CGColor(red: 0.45, green: 0.80, blue: 1.0, alpha: 0.16))
    ctx.setLineWidth(2.0)
    ctx.move(to: CGPoint(x: lensCenter.x - 190, y: lensCenter.y))
    ctx.addLine(to: CGPoint(x: lensCenter.x + 190, y: lensCenter.y))
    ctx.move(to: CGPoint(x: lensCenter.x, y: lensCenter.y - 190))
    ctx.addLine(to: CGPoint(x: lensCenter.x, y: lensCenter.y + 190))
    ctx.strokePath()

    drawWave(
        ctx: ctx,
        yShift: 30,
        amplitude: 68,
        phase: 0.35,
        color: CGColor(red: 0.22, green: 0.92, blue: 0.62, alpha: 0.98),
        glowColor: CGColor(red: 0.16, green: 0.90, blue: 0.56, alpha: 0.85)
    )
    drawWave(
        ctx: ctx,
        yShift: -34,
        amplitude: 64,
        phase: 2.35,
        color: CGColor(red: 0.25, green: 0.72, blue: 1.0, alpha: 0.98),
        glowColor: CGColor(red: 0.20, green: 0.68, blue: 1.0, alpha: 0.85)
    )

    let nodes: [(CGPoint, CGColor)] = [
        (CGPoint(x: lensCenter.x - 62, y: lensCenter.y + 78), CGColor(red: 0.70, green: 1.0, blue: 0.86, alpha: 1)),
        (CGPoint(x: lensCenter.x + 88, y: lensCenter.y - 72), CGColor(red: 0.72, green: 0.92, blue: 1.0, alpha: 1)),
        (CGPoint(x: lensCenter.x + 12, y: lensCenter.y + 8), CGColor(red: 1.0, green: 1.0, blue: 1.0, alpha: 0.95))
    ]
    for (point, col) in nodes {
        ctx.saveGState()
        ctx.setShadow(offset: .zero, blur: 16, color: col)
        ctx.setFillColor(col)
        ctx.fillEllipse(in: CGRect(x: point.x - 11, y: point.y - 11, width: 22, height: 22))
        ctx.restoreGState()
    }

    let sheenRect = CGRect(x: lensCenter.x - 185, y: lensCenter.y + 20, width: 320, height: 205)
    let sheenColors = [
        CGColor(red: 1.0, green: 1.0, blue: 1.0, alpha: 0.22),
        CGColor(red: 1.0, green: 1.0, blue: 1.0, alpha: 0.0)
    ] as CFArray
    let sheenGrad = CGGradient(colorsSpace: colorSpace, colors: sheenColors, locations: [0.0, 1.0])!
    ctx.saveGState()
    ctx.addEllipse(in: sheenRect)
    ctx.clip()
    ctx.drawLinearGradient(
        sheenGrad,
        start: CGPoint(x: lensCenter.x - 90, y: lensCenter.y + 220),
        end: CGPoint(x: lensCenter.x + 40, y: lensCenter.y + 20),
        options: []
    )
    ctx.restoreGState()
    ctx.restoreGState()
}

private func drawBezel(ctx: CGContext, lensRect: CGRect) {
    ctx.saveGState()
    ctx.setShadow(
        offset: CGSize(width: 0, height: -10),
        blur: 24,
        color: CGColor(red: 0, green: 0, blue: 0, alpha: 0.50)
    )
    let ringPath = CGMutablePath()
    ringPath.addPath(CGPath(ellipseIn: lensRect.insetBy(dx: -16, dy: -16), transform: nil))
    ringPath.addPath(CGPath(ellipseIn: lensRect.insetBy(dx: 10, dy: 10), transform: nil))
    ctx.addPath(ringPath)
    ctx.clip(using: .evenOdd)

    let bezelColors = [
        CGColor(red: 0.96, green: 0.98, blue: 1.0, alpha: 1.0),
        CGColor(red: 0.74, green: 0.81, blue: 0.90, alpha: 1.0),
        CGColor(red: 0.44, green: 0.52, blue: 0.64, alpha: 1.0),
        CGColor(red: 0.78, green: 0.85, blue: 0.93, alpha: 1.0)
    ] as CFArray
    let bezelGrad = CGGradient(colorsSpace: colorSpace, colors: bezelColors, locations: [0.0, 0.35, 0.72, 1.0])!
    ctx.drawLinearGradient(
        bezelGrad,
        start: CGPoint(x: lensCenter.x - 190, y: lensCenter.y + 210),
        end: CGPoint(x: lensCenter.x + 190, y: lensCenter.y - 210),
        options: []
    )
    ctx.restoreGState()
}

private func drawIcon(size: Int) -> NSBitmapImageRep {
    let rep = NSBitmapImageRep(
        bitmapDataPlanes: nil,
        pixelsWide: size,
        pixelsHigh: size,
        bitsPerSample: 8,
        samplesPerPixel: 4,
        hasAlpha: true,
        isPlanar: false,
        colorSpaceName: .deviceRGB,
        bytesPerRow: 0,
        bitsPerPixel: 0
    )!
    rep.size = NSSize(width: size, height: size)

    NSGraphicsContext.saveGraphicsState()
    let gfx = NSGraphicsContext(bitmapImageRep: rep)!
    NSGraphicsContext.current = gfx
    let ctx = gfx.cgContext
    let scale = CGFloat(size) / 1024.0
    ctx.scaleBy(x: scale, y: scale)
    ctx.setAllowsAntialiasing(true)
    ctx.setShouldAntialias(true)

    let bodyRect = CGRect(x: 100, y: 100, width: 824, height: 824)
    let squircle = CGPath(roundedRect: bodyRect, cornerWidth: 185, cornerHeight: 185, transform: nil)
    let lensRect = CGRect(
        x: lensCenter.x - lensRadius,
        y: lensCenter.y - lensRadius,
        width: lensRadius * 2,
        height: lensRadius * 2
    )

    ctx.saveGState()
    ctx.setShadow(
        offset: CGSize(width: 0, height: -18),
        blur: 34,
        color: CGColor(red: 0, green: 0, blue: 0, alpha: 0.42)
    )
    ctx.addPath(squircle)
    ctx.setFillColor(CGColor(red: 0.05, green: 0.08, blue: 0.14, alpha: 1))
    ctx.fillPath()
    ctx.restoreGState()

    ctx.saveGState()
    ctx.addPath(squircle)
    ctx.clip()
    drawBackground(ctx: ctx, squircle: squircle)
    drawHandle(ctx: ctx)
    drawLensInterior(ctx: ctx, lensRect: lensRect)
    drawBezel(ctx: ctx, lensRect: lensRect)
    ctx.restoreGState()

    NSGraphicsContext.restoreGraphicsState()
    return rep
}

private func writePNG(_ rep: NSBitmapImageRep, to path: String) throws {
    guard let data = rep.representation(using: .png, properties: [:]) else {
        throw NSError(domain: "SpyglassIcon", code: 1)
    }
    try data.write(to: URL(fileURLWithPath: path))
}

let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().path
let assetsDir = "\(root)/assets"
let resourcesDir = "\(root)/Resources"
let iconsetDir = "/tmp/Spyglass.iconset"

let fileManager = FileManager.default
try fileManager.createDirectory(atPath: assetsDir, withIntermediateDirectories: true)
try fileManager.createDirectory(atPath: resourcesDir, withIntermediateDirectories: true)
try? fileManager.removeItem(atPath: iconsetDir)
try fileManager.createDirectory(atPath: iconsetDir, withIntermediateDirectories: true)

let fullIcon = drawIcon(size: 1024)
try writePNG(fullIcon, to: "\(assetsDir)/icon.png")

let iconEntries: [(String, Int)] = [
    ("icon_16x16.png", 16), ("icon_16x16@2x.png", 32),
    ("icon_32x32.png", 32), ("icon_32x32@2x.png", 64),
    ("icon_128x128.png", 128), ("icon_128x128@2x.png", 256),
    ("icon_256x256.png", 256), ("icon_256x256@2x.png", 512),
    ("icon_512x512.png", 512), ("icon_512x512@2x.png", 1024)
]

for (filename, pixelSize) in iconEntries {
    try writePNG(drawIcon(size: pixelSize), to: "\(iconsetDir)/\(filename)")
}

let proc = Process()
proc.executableURL = URL(fileURLWithPath: "/usr/bin/iconutil")
proc.arguments = ["-c", "icns", iconsetDir, "-o", "\(resourcesDir)/AppIcon.icns"]
try proc.run()
proc.waitUntilExit()
guard proc.terminationStatus == 0 else {
    fputs("iconutil failed\n", stderr)
    exit(1)
}
try? fileManager.removeItem(atPath: iconsetDir)
print("Generated \(assetsDir)/icon.png and \(resourcesDir)/AppIcon.icns")
