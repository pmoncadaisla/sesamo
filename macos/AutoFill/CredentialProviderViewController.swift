import AuthenticationServices
import AppKit
import SwiftUI
import MasPasswordCore

final class CredentialProviderViewController: ASCredentialProviderViewController {

    private let model = AutoFillModel()

    override func loadView() {
        model.onProvide = { [weak self] username, password in
            self?.extensionContext.completeRequest(
                withSelectedCredential: ASPasswordCredential(user: username, password: password),
                completionHandler: nil)
        }
        model.onCancel = { [weak self] in
            self?.extensionContext.cancelRequest(
                withError: NSError(domain: ASExtensionErrorDomain,
                                   code: ASExtensionError.userCanceled.rawValue))
        }
        let host = NSHostingView(rootView: AutoFillSharedView(model: model))
        host.frame = NSRect(x: 0, y: 0, width: 400, height: 460)
        self.view = host
    }

    override func prepareCredentialList(for serviceIdentifiers: [ASCredentialServiceIdentifier]) {
        model.begin(request: .init(
            serviceIdentifiers: serviceIdentifiers.map { ($0.identifier, $0.coreKind) },
            recordIdentifier: nil))
    }

    override func provideCredentialWithoutUserInteraction(for credentialIdentity: ASPasswordCredentialIdentity) {
        extensionContext.cancelRequest(
            withError: NSError(domain: ASExtensionErrorDomain,
                               code: ASExtensionError.userInteractionRequired.rawValue))
    }

    override func prepareInterfaceToProvideCredential(for credentialIdentity: ASPasswordCredentialIdentity) {
        model.begin(request: .init(
            serviceIdentifiers: [(credentialIdentity.serviceIdentifier.identifier,
                                  credentialIdentity.serviceIdentifier.coreKind)],
            recordIdentifier: credentialIdentity.recordIdentifier))
    }

    override func prepareInterfaceForExtensionConfiguration() {
        model.beginConfigurationInfo()
    }
}

private extension ASCredentialServiceIdentifier {
    var coreKind: Domains.ServiceIdentifierKind {
        type == .URL ? .url : .domain
    }
}
