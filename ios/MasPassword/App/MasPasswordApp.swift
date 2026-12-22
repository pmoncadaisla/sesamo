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
        let _ = appState.revision
        ZStack {
            switch appState.phase {
            case .unlinked:
                IOSLinkView(isModal: false)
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
        .sheet(isPresented: $appState.showAddAccountSheet) {
            IOSLinkView(isModal: true)
                .environmentObject(appState)
                .tint(SesamoTheme.accent)
        }
        .signOutConfirmation($appState.accountToSignOut)
        .itemTransferConfirmation($appState.pendingTransfer)
        .overlay(alignment: .bottom) {
            ToastOverlay(message: appState.toastMessage)
        }
        .animation(.default, value: appState.phase)
        .animation(.easeInOut(duration: 0.2), value: appState.toastMessage)
    }
}
