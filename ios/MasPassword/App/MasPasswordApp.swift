import SwiftUI

@main
struct MasPasswordApp: App {
    @StateObject private var appState = AppState()
    @Environment(\.scenePhase) private var scenePhase

    var body: some Scene {
        WindowGroup {
            RootView()
                .environmentObject(appState)
                .tint(SesamoTheme.accent)
                .onChange(of: scenePhase) { newPhase in
                    appState.handleScenePhase(newPhase)
                }
        }
    }
}

struct RootView: View {
    @EnvironmentObject private var appState: AppState

    var body: some View {
        ZStack {
            switch appState.phase {
            case .unlinked:
                IOSLinkView()
            case .locked:
                UnlockSharedView()
            case .unlocked:
                IOSMainTabView()
            }

            if appState.biometricallyCovered {
                ZStack {
                    Rectangle().fill(.ultraThinMaterial).ignoresSafeArea()
                    VStack(spacing: 14) {
                        SesamoBadgeIcon(size: 58)
                        Text("sésamo").font(.title3.bold())
                    }
                }
                .transition(.opacity)
            }
        }
        .overlay(alignment: .bottom) {
            ToastOverlay(message: appState.toastMessage)
        }
        .animation(.default, value: appState.phase)
        .animation(.easeInOut(duration: 0.2), value: appState.toastMessage)
    }
}
