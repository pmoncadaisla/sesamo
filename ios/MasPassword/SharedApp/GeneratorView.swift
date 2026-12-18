import SwiftUI
import MasPasswordCore

/// Password & passphrase generator shared between iOS and macOS.
struct GeneratorView: View {
    @EnvironmentObject private var appState: AppState

    enum Mode: String, CaseIterable { case password, passphrase }

    @State private var mode: Mode = .password
    @State private var output: String = ""
    @State private var length: Double = 20
    @State private var lower = true
    @State private var upper = true
    @State private var digits = true
    @State private var symbols = true
    @State private var excludeAmbiguous = false
    @State private var words: Double = 5
    @State private var separator = "-"
    @State private var capitalize = true
    @State private var includeNumber = true
    @State private var history: [String] = []

    var body: some View {
        Form {
            Section {
                Picker("", selection: $mode) {
                    Text(L10n.s("Contraseña", "Password")).tag(Mode.password)
                    Text(L10n.s("Frase clave", "Passphrase")).tag(Mode.passphrase)
                }
                .pickerStyle(.segmented)
                .onChange(of: mode) { _ in regenerate() }

                VStack(alignment: .leading, spacing: 10) {
                    HStack {
                        ColoredPasswordText(password: output)
                            .frame(maxWidth: .infinity, alignment: .leading)
                        Button { regenerate() } label: {
                            Image(systemName: "arrow.clockwise")
                        }
                        .buttonStyle(.bordered)
                    }
                    PasswordStrengthBar(password: output)
                }
                .padding(.vertical, 4)

                Button {
                    appState.copy(output, sensitive: true)
                    if !output.isEmpty, history.first != output {
                        history.insert(output, at: 0)
                        if history.count > 10 { history.removeLast() }
                    }
                } label: {
                    Label(L10n.s("Copiar contraseña", "Copy password"), systemImage: "doc.on.doc")
                        .frame(maxWidth: .infinity)
                        .foregroundStyle(SesamoTheme.onAccent)
                        .fontWeight(.semibold)
                }
                .buttonStyle(.borderedProminent)
                .tint(SesamoTheme.accent)
            }

            if mode == .password {
                Section(L10n.s("Opciones", "Options")) {
                    VStack(alignment: .leading) {
                        HStack {
                            Text(L10n.s("Longitud", "Length"))
                            Spacer()
                            Text("\(Int(length))").font(.body.monospacedDigit().bold())
                        }
                        Slider(value: $length, in: 8...64, step: 1)
                    }
                    Toggle(L10n.s("Mayúsculas (A–Z)", "Uppercase (A–Z)"), isOn: $upper)
                    Toggle(L10n.s("Minúsculas (a–z)", "Lowercase (a–z)"), isOn: $lower)
                    Toggle(L10n.s("Dígitos (0–9)", "Digits (0–9)"), isOn: $digits)
                    Toggle(L10n.s("Símbolos (!@#…)", "Symbols (!@#…)"), isOn: $symbols)
                    Toggle(L10n.s("Evitar ambiguos (0, O, l, 1)", "Exclude ambiguous (0, O, l, 1)"), isOn: $excludeAmbiguous)
                }
            } else {
                Section(L10n.s("Opciones", "Options")) {
                    VStack(alignment: .leading) {
                        HStack {
                            Text(L10n.s("Palabras", "Words"))
                            Spacer()
                            Text("\(Int(words))").font(.body.monospacedDigit().bold())
                        }
                        Slider(value: $words, in: 3...10, step: 1)
                    }
                    Picker(L10n.s("Separador", "Separator"), selection: $separator) {
                        Text("-").tag("-")
                        Text(".").tag(".")
                        Text("_").tag("_")
                        Text(L10n.s("Espacio", "Space")).tag(" ")
                    }
                    Toggle(L10n.s("Mayúscula inicial", "Capitalize"), isOn: $capitalize)
                    Toggle(L10n.s("Incluir número", "Include number"), isOn: $includeNumber)
                }
            }

            if !history.isEmpty {
                Section(L10n.s("Historial reciente (solo en memoria)", "Recent history (RAM only)")) {
                    ForEach(history, id: \.self) { pw in
                        HStack {
                            Text(pw).font(.caption.monospaced()).lineLimit(1)
                            Spacer()
                            Button { appState.copy(pw, sensitive: true) } label: {
                                Image(systemName: "doc.on.doc")
                            }
                            .buttonStyle(.borderless)
                        }
                    }
                }
            }
        }
        .formStyle(.grouped)
        .navigationTitle(L10n.s("Generador", "Generator"))
        .onAppear { if output.isEmpty { regenerate() } }
        .onChange(of: length) { _ in regenerate() }
        .onChange(of: lower) { _ in ensureAtLeastOne(); regenerate() }
        .onChange(of: upper) { _ in ensureAtLeastOne(); regenerate() }
        .onChange(of: digits) { _ in ensureAtLeastOne(); regenerate() }
        .onChange(of: symbols) { _ in ensureAtLeastOne(); regenerate() }
        .onChange(of: excludeAmbiguous) { _ in regenerate() }
        .onChange(of: words) { _ in regenerate() }
        .onChange(of: separator) { _ in regenerate() }
        .onChange(of: capitalize) { _ in regenerate() }
        .onChange(of: includeNumber) { _ in regenerate() }
    }

    private func ensureAtLeastOne() {
        if !lower && !upper && !digits && !symbols { lower = true }
    }

    private func regenerate() {
        output = mode == .password
            ? PasswordGenerator.generate(.init(
                length: Int(length), lowercase: lower, uppercase: upper,
                digits: digits, symbols: symbols, excludeAmbiguous: excludeAmbiguous
            ))
            : PasswordGenerator.generatePassphrase(.init(
                words: Int(words), separator: separator,
                capitalize: capitalize, includeNumber: includeNumber
            ))
    }
}
