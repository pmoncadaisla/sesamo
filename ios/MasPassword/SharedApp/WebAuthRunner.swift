import Foundation
import AuthenticationServices
import MasPasswordCore
#if canImport(UIKit)
import UIKit
#elseif canImport(AppKit)
import AppKit
#endif

/// Runs the server's OIDC SSO flow in `ASWebAuthenticationSession` and returns
/// the short-lived session JWT delivered via `sesamo://auth/callback#sso=...`.
@MainActor
final class WebAuthRunner: NSObject, ObservableObject, ASWebAuthenticationPresentationContextProviding {

    private var activeSession: ASWebAuthenticationSession?

    func signIn(serverUrl: String, providerId: String, preferFreshLogin: Bool = false) async throws -> String? {
        let base = AppState.normalizeServerUrl(serverUrl)
        guard let encodedProvider = providerId.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed),
              let encodedRedirect = MPConstants.callbackUrl.addingPercentEncoding(withAllowedCharacters: .urlQueryAllowed),
              let url = URL(string: "\(base)/auth/sso/\(encodedProvider)/start?ext_redirect=\(encodedRedirect)") else {
            throw ApiClientError.invalidResponse
        }

        return try await withCheckedThrowingContinuation { continuation in
            let session = ASWebAuthenticationSession(url: url, callbackURLScheme: MPConstants.callbackScheme) { [weak self] callbackURL, error in
                Task { @MainActor in
                    self?.activeSession = nil
                    if let error {
                        if (error as NSError).code == ASWebAuthenticationSessionError.canceledLogin.rawValue {
                            continuation.resume(returning: nil)
                        } else {
                            continuation.resume(throwing: error)
                        }
                        return
                    }
                    guard let callbackURL, let token = SsoCallback.extractToken(from: callbackURL) else {
                        continuation.resume(returning: nil)
                        return
                    }
                    continuation.resume(returning: token)
                }
            }
            session.presentationContextProvider = self
            session.prefersEphemeralWebBrowserSession = preferFreshLogin
            self.activeSession = session
            if !session.start() {
                self.activeSession = nil
                continuation.resume(throwing: ApiClientError.invalidResponse)
            }
        }
    }

    func presentationAnchor(for session: ASWebAuthenticationSession) -> ASPresentationAnchor {
        #if canImport(UIKit)
        let scenes = UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }
        return scenes.flatMap(\.windows).first(where: \.isKeyWindow) ?? ASPresentationAnchor()
        #elseif canImport(AppKit)
        return NSApp.keyWindow ?? NSApp.windows.first ?? ASPresentationAnchor()
        #endif
    }
}
