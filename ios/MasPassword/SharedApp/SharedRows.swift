import SwiftUI
import MasPasswordCore

struct ItemListRowView: View {
    let item: DecryptedItem
    var vaultName: String? = nil

    var body: some View {
        HStack(spacing: 11) {
            ItemAvatarView(data: item.data, size: 34)
            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 5) {
                    if item.data.favorite {
                        Image(systemName: "star.fill")
                            .font(.caption2)
                            .foregroundStyle(SesamoTheme.accent)
                    }
                    Text(item.data.title.isEmpty ? L10n.s("Sin título", "Untitled") : item.data.title)
                        .font(.body.weight(.medium))
                        .lineLimit(1)
                    if item.data.hasTotp {
                        SmallBadge(text: "2FA")
                    }
                    if item.data.hasPasskey {
                        SmallBadge(text: "PK")
                    }
                }
                let sub = [item.data.subtitle, vaultName ?? ""].filter { !$0.isEmpty }.joined(separator: " · ")
                if !sub.isEmpty {
                    Text(sub)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                }
            }
        }
        .padding(.vertical, 2)
    }
}

struct SmallBadge: View {
    let text: String
    var body: some View {
        Text(text)
            .font(.system(size: 9, weight: .bold))
            .padding(.horizontal, 4)
            .padding(.vertical, 1)
            .background(SesamoTheme.accent.opacity(0.14), in: RoundedRectangle(cornerRadius: 3))
            .foregroundStyle(SesamoTheme.accent)
    }
}

struct ColoredPasswordText: View {
    let password: String

    var body: some View {
        password.reduce(Text("")) { acc, ch in
            let part: Text
            if ch.isNumber {
                part = Text(String(ch)).foregroundColor(SesamoTheme.accent).bold()
            } else if !(ch.isLetter || ch.isWhitespace) {
                part = Text(String(ch)).foregroundColor(SesamoTheme.danger).bold()
            } else {
                part = Text(String(ch))
            }
            return acc + part
        }
        .font(.system(.body, design: .monospaced))
        .textSelection(.enabled)
    }
}

struct ToastOverlay: View {
    let message: String?

    var body: some View {
        if let message {
            Text(message)
                .font(.caption.weight(.semibold))
                .foregroundStyle(.white)
                .padding(.horizontal, 14)
                .padding(.vertical, 8)
                .background(Color.black.opacity(0.88), in: Capsule())
                .shadow(radius: 6, y: 2)
                .padding(.bottom, 16)
                .transition(.move(edge: .bottom).combined(with: .opacity))
        }
    }
}

struct EmptyStateView: View {
    let icon: String
    let title: String
    var subtitle: String? = nil

    var body: some View {
        VStack(spacing: 10) {
            Image(systemName: icon)
                .font(.system(size: 36))
                .foregroundStyle(.secondary)
            Text(title)
                .font(.headline)
            if let subtitle {
                Text(subtitle)
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
                    .frame(maxWidth: 280)
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .padding()
    }
}
