import SwiftUI
import MasPasswordCore
#if canImport(UIKit)
import UIKit
#elseif canImport(AppKit)
import AppKit
#endif

/// Sésamo ODS visual identity (orange accent + high-contrast black ink on orange).
enum SesamoTheme {
    static let accent = Color(red: 0xF1 / 255.0, green: 0x6E / 255.0, blue: 0x00 / 255.0)
    static let accentBright = Color(red: 0xFF / 255.0, green: 0x79 / 255.0, blue: 0x00 / 255.0)
    static let onAccent = Color.black
    static let danger = Color(red: 0xCD / 255.0, green: 0x3C / 255.0, blue: 0x14 / 255.0)
    static let ok = Color(red: 0x22 / 255.0, green: 0x87 / 255.0, blue: 0x22 / 255.0)

    static func strengthColor(_ score: Int) -> Color {
        switch score {
        case 0: return danger
        case 1: return Color.orange
        case 2: return Color.yellow
        case 3: return Color(red: 0.45, green: 0.72, blue: 0.15)
        default: return ok
        }
    }

    static func iconName(for type: String) -> String {
        switch type {
        case "card": return "creditcard.fill"
        case "note": return "note.text"
        case "identity": return "person.text.rectangle.fill"
        case "api_token": return "key.horizontal.fill"
        default: return FieldKind.itemType(type)?.icon ?? "key.fill"
        }
    }
}

/// The Sésamo split-door emblem (exact geometry from web/icons/favicon.svg).
struct SesamoLogoMark: Shape {
    func path(in rect: CGRect) -> Path {
        let sx = rect.width / 96.0
        let sy = rect.height / 96.0
        func pt(_ x: CGFloat, _ y: CGFloat) -> CGPoint {
            CGPoint(x: rect.minX + x * sx, y: rect.minY + y * sy)
        }
        var p = Path()
        p.move(to: pt(8, 2)); p.addLine(to: pt(42, 14)); p.addLine(to: pt(42, 82)); p.addLine(to: pt(8, 94)); p.closeSubpath()
        p.move(to: pt(88, 2)); p.addLine(to: pt(54, 14)); p.addLine(to: pt(54, 82)); p.addLine(to: pt(88, 94)); p.closeSubpath()
        return p
    }
}

struct SesamoBadgeIcon: View {
    var size: CGFloat = 52
    var body: some View {
        ZStack {
            RoundedRectangle(cornerRadius: size * 0.22, style: .continuous)
                .fill(SesamoTheme.accent)
            SesamoLogoMark()
                .fill(SesamoTheme.onAccent)
                .padding(size * 0.22)
        }
        .frame(width: size, height: size)
    }
}

/// Deterministic colored avatar for a linked account with an optional lock/open dot.
struct AccountAvatarView: View {
    let account: LinkedAccount
    var size: CGFloat = 28
    var isUnlocked: Bool? = nil

    private static let palette: [(bg: Color, fg: Color)] = [
        (Color(red: 0xF1/255, green: 0x6E/255, blue: 0x00/255), .black),
        (Color(red: 0x0D/255, green: 0x93/255, blue: 0x73/255), .white),
        (Color(red: 0x25/255, green: 0x63/255, blue: 0xEB/255), .white),
        (Color(red: 0x7C/255, green: 0x3A/255, blue: 0xED/255), .white),
        (Color(red: 0xDB/255, green: 0x27/255, blue: 0x77/255), .white),
        (Color(red: 0x08/255, green: 0x91/255, blue: 0xB2/255), .white),
    ]

    var body: some View {
        let colors = Self.palette[account.colorIndex % Self.palette.count]
        ZStack(alignment: .bottomTrailing) {
            Circle()
                .fill(colors.bg)
                .overlay(
                    Text(account.initials)
                        .font(.system(size: size * 0.4, weight: .bold))
                        .foregroundStyle(colors.fg)
                )
                .frame(width: size, height: size)
            if let isUnlocked {
                Circle()
                    .fill(isUnlocked ? SesamoTheme.ok : Color.secondary)
                    .overlay(Circle().stroke(Color.white, lineWidth: max(1, size * 0.06)))
                    .frame(width: max(7, size * 0.3), height: max(7, size * 0.3))
                    .offset(x: 1, y: 1)
            }
        }
    }
}

struct ItemAvatarView: View {
    let data: ItemData
    var size: CGFloat = 34

    var body: some View {
        ZStack {
            RoundedRectangle(cornerRadius: size * 0.24, style: .continuous)
                .fill(SesamoTheme.accent.opacity(0.14))
            if !data.icon.trimmingCharacters(in: .whitespaces).isEmpty {
                Text(data.icon).font(.system(size: size * 0.52))
            } else if data.isLogin || FieldKind.itemType(data.type) != nil, let host = Favicon.host(of: data.url) {
                FaviconView(host: host, size: size) { placeholder }
            } else {
                placeholder
            }
        }
        .frame(width: size, height: size)
    }

    @ViewBuilder
    private var placeholder: some View {
        if data.isLogin, let first = data.title.trimmingCharacters(in: .whitespaces).first {
            Text(String(first).uppercased())
                .font(.system(size: size * 0.44, weight: .bold))
                .foregroundStyle(SesamoTheme.accent)
        } else {
            Image(systemName: SesamoTheme.iconName(for: data.type))
                .font(.system(size: size * 0.42, weight: .semibold))
                .foregroundStyle(SesamoTheme.accent)
        }
    }
}

/// Visual credit-card preview (masks number except last 4 digits by default).
struct CardPreviewView: View {
    let data: ItemData
    var revealNumber: Bool = false

    var body: some View {
        VStack(alignment: .leading, spacing: 18) {
            HStack {
                Text(data.cardBrand.isEmpty ? L10n.s("TARJETA", "CARD") : data.cardBrand.uppercased())
                    .font(.caption.weight(.bold))
                    .tracking(1.2)
                    .opacity(0.8)
                Spacer()
                SesamoLogoMark()
                    .fill(SesamoTheme.accentBright)
                    .frame(width: 18, height: 18)
            }
            Text(revealNumber && !data.cardNumber.isEmpty
                 ? data.cardNumber
                 : "••••  ••••  ••••  \(data.cardLast4.isEmpty ? "••••" : data.cardLast4)")
                .font(.title3.monospaced().weight(.semibold))
                .tracking(1.5)
            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text(L10n.s("TITULAR", "CARDHOLDER")).font(.caption2).opacity(0.6)
                    Text(data.cardHolder.isEmpty ? "—" : data.cardHolder).font(.subheadline.weight(.medium))
                }
                Spacer()
                VStack(alignment: .trailing, spacing: 2) {
                    Text(L10n.s("CADUCA", "EXPIRES")).font(.caption2).opacity(0.6)
                    Text(data.cardExp.isEmpty ? "—" : data.cardExp).font(.subheadline.monospaced().weight(.medium))
                }
            }
        }
        .foregroundStyle(.white)
        .padding(18)
        .background(
            RoundedRectangle(cornerRadius: 14, style: .continuous)
                .fill(LinearGradient(colors: [Color(white: 0.12), Color(white: 0.24)],
                                     startPoint: .topLeading, endPoint: .bottomTrailing))
        )
    }
}

struct PasswordStrengthBar: View {
    let password: String

    var body: some View {
        let strength = PasswordStrength.evaluate(password)
        VStack(alignment: .leading, spacing: 4) {
            HStack(spacing: 4) {
                ForEach(0..<5, id: \.self) { idx in
                    Capsule()
                        .fill(idx <= strength.score && !password.isEmpty
                              ? SesamoTheme.strengthColor(strength.score)
                              : Color.secondary.opacity(0.2))
                        .frame(height: 4)
                }
            }
            if !password.isEmpty {
                Text("\(L10n.strengthLabel(strength.score)) · \(strength.bits) bits")
                    .font(.caption2)
                    .foregroundStyle(.secondary)
            }
        }
    }
}

/// Live RFC 6238 code with countdown ring (supports raw Base32 and `otpauth://`).
struct TotpRow: View {
    let secret: String
    let onCopy: (String) -> Void

    var body: some View {
        TimelineView(.periodic(from: .now, by: 1)) { timeline in
            let now = Int64(timeline.date.timeIntervalSince1970)
            if let code = try? Totp.generate(secret: secret, unixSeconds: now) {
                HStack(spacing: 14) {
                    Text(formatted(code.code))
                        .font(.title2.monospaced().weight(.bold))
                        .textSelection(.enabled)
                    Spacer()
                    ZStack {
                        Circle().stroke(.quaternary, lineWidth: 3)
                        Circle()
                            .trim(from: 0, to: CGFloat(code.remainingSeconds) / CGFloat(max(code.periodSeconds, 1)))
                            .stroke(code.remainingSeconds <= 5 ? SesamoTheme.danger : SesamoTheme.accent,
                                    style: StrokeStyle(lineWidth: 3, lineCap: .round))
                            .rotationEffect(.degrees(-90))
                        Text("\(code.remainingSeconds)")
                            .font(.caption2.monospacedDigit())
                    }
                    .frame(width: 32, height: 32)
                    Button { onCopy(code.code) } label: {
                        Image(systemName: "doc.on.doc")
                    }
                    .buttonStyle(.borderless)
                }
            } else {
                Label(L10n.s("Secreto TOTP no válido", "Invalid TOTP secret"), systemImage: "exclamationmark.triangle")
                    .foregroundStyle(.orange)
                    .font(.footnote)
            }
        }
    }

    private func formatted(_ code: String) -> String {
        guard code.count == 6 else { return code }
        let mid = code.index(code.startIndex, offsetBy: 3)
        return "\(code[..<mid]) \(code[mid...])"
    }
}

/// Cross-platform clipboard with local-only / concealed flags and auto-expiration.
enum Pasteboard {
    private static var macClearWorkItem: DispatchWorkItem?

    static func copy(_ value: String, sensitive: Bool = true) {
        guard !value.isEmpty else { return }
        let stored = MPConstants.sharedDefaults.double(forKey: MPConstants.clipboardTtlKey)
        let ttl = stored > 0 ? stored : MPConstants.defaultClipboardTtlSeconds
        #if canImport(UIKit)
        var options: [UIPasteboard.OptionsKey: Any] = [:]
        if sensitive {
            options[.localOnly] = true
            options[.expirationDate] = Date().addingTimeInterval(ttl)
        }
        UIPasteboard.general.setItems([[UIPasteboard.typeAutomatic: value]], options: options)
        #elseif canImport(AppKit)
        let pb = NSPasteboard.general
        pb.clearContents()
        let item = NSPasteboardItem()
        item.setString(value, forType: .string)
        if sensitive {
            item.setData(Data(), forType: NSPasteboard.PasteboardType("org.nspasteboard.TransientType"))
            item.setData(Data(), forType: NSPasteboard.PasteboardType("org.nspasteboard.ConcealedType"))
        }
        pb.writeObjects([item])
        if sensitive {
            let expected = pb.changeCount
            macClearWorkItem?.cancel()
            let work = DispatchWorkItem {
                if NSPasteboard.general.changeCount == expected {
                    NSPasteboard.general.clearContents()
                }
            }
            macClearWorkItem = work
            DispatchQueue.main.asyncAfter(deadline: .now() + ttl, execute: work)
        }
        #endif
    }
}
