package com.maspassword.app.ui

import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.view.View
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ProgressBar
import android.widget.TextView
import androidx.appcompat.app.AppCompatActivity
import androidx.browser.customtabs.CustomTabsIntent
import androidx.core.widget.doAfterTextChanged
import com.journeyapps.barcodescanner.ScanContract
import com.journeyapps.barcodescanner.ScanOptions
import com.maspassword.app.App
import com.maspassword.app.Bg
import com.maspassword.app.R
import com.maspassword.app.SecureStore
import com.maspassword.app.net.ApiException
import com.maspassword.app.net.EncryptionNotSetUpException
import com.maspassword.app.net.WrongPasswordException
import com.maspassword.core.ApiModels
import com.maspassword.core.LinkPayload
import com.maspassword.core.QrPayload
import com.maspassword.core.SsoCallback
import java.net.URLEncoder

/**
 * Sign-in / device pairing activity supporting:
 *  1. Direct OIDC SSO via Chrome Custom Tabs -> `sesamo://auth/callback#sso=<jwt>`
 *     (when the server advertises `native_sso: true`).
 *  2. Pairing QR scan via ZXing.
 *  3. Pasting a pairing payload or raw `mpd_...` token.
 */
class LinkActivity : AppCompatActivity() {

    private lateinit var ssoContainer: LinearLayout
    private lateinit var entryBox: View
    private lateinit var ssoUnlockBox: View
    private lateinit var ssoEmailLabel: TextView
    private lateinit var ssoPasswordInput: EditText
    private lateinit var codeInput: EditText
    private lateinit var serverInput: EditText
    private lateinit var passwordInput: EditText
    private lateinit var statusText: TextView
    private lateinit var linkButton: Button
    private lateinit var progress: ProgressBar

    private var payload: LinkPayload? = null
    private var pendingSsoJwt: String? = null
    private var pendingSsoServer: String? = null

    private val scanLauncher = registerForActivityResult(ScanContract()) { result ->
        result.contents?.let { codeInput.setText(it.trim()) }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_link)

        ssoContainer = findViewById(R.id.link_sso_container)
        entryBox = findViewById(R.id.link_entry_box)
        ssoUnlockBox = findViewById(R.id.link_sso_unlock_box)
        ssoEmailLabel = findViewById(R.id.link_sso_email)
        ssoPasswordInput = findViewById(R.id.link_sso_password_input)
        codeInput = findViewById(R.id.link_code_input)
        serverInput = findViewById(R.id.link_server_input)
        passwordInput = findViewById(R.id.link_password_input)
        statusText = findViewById(R.id.link_status)
        linkButton = findViewById(R.id.link_button)
        progress = findViewById(R.id.link_progress)

        serverInput.setText(SecureStore.DEFAULT_SERVER_URL)

        findViewById<Button>(R.id.link_scan_button).setOnClickListener {
            scanLauncher.launch(
                ScanOptions()
                    .setDesiredBarcodeFormats(ScanOptions.QR_CODE)
                    .setPrompt(getString(R.string.link_scan_prompt))
                    .setBeepEnabled(false)
                    .setOrientationLocked(true),
            )
        }
        findViewById<Button>(R.id.link_open_web_button).setOnClickListener {
            val srv = normalizedServer()
            startActivity(Intent(Intent.ACTION_VIEW, Uri.parse("$srv/app")))
        }
        findViewById<Button>(R.id.link_sso_verify_button).setOnClickListener { completeSso() }
        findViewById<Button>(R.id.link_sso_back_button).setOnClickListener {
            pendingSsoJwt = null
            ssoUnlockBox.visibility = View.GONE
            entryBox.visibility = View.VISIBLE
            statusText.text = ""
        }

        codeInput.doAfterTextChanged { onCodeChanged(it?.toString().orEmpty().trim()) }
        linkButton.setOnClickListener { attemptLink() }
        onCodeChanged("")
        loadServerMode()
        handleSsoIntent(intent)
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        handleSsoIntent(intent)
    }

    private fun normalizedServer(): String {
        var s = serverInput.text.toString().trim()
        if (s.isEmpty()) return SecureStore.DEFAULT_SERVER_URL
        if (!s.startsWith("http://", true) && !s.startsWith("https://", true)) s = "https://$s"
        return s.trimEnd('/')
    }

    private fun loadServerMode() {
        val srv = normalizedServer()
        Bg.submit(work = { App.from(this).repo.fetchAuthMode(srv) }) { res ->
            res.onSuccess { mode -> renderSsoButtons(mode) }
        }
    }

    private fun renderSsoButtons(mode: ApiModels.AuthMode) {
        ssoContainer.removeAllViews()
        if (!mode.nativeSso || mode.ssoProviders.isEmpty()) return
        for (provider in mode.ssoProviders) {
            val btn = com.google.android.material.button.MaterialButton(this).apply {
                text = getString(R.string.continue_with, provider.name)
                layoutParams = LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT,
                ).apply { bottomMargin = 12 }
                setOnClickListener { launchSso(provider) }
            }
            ssoContainer.addView(btn)
        }
    }

    private fun launchSso(provider: ApiModels.SsoProvider) {
        val srv = normalizedServer()
        pendingSsoServer = srv
        val redirect = URLEncoder.encode(SecureStore.SSO_CALLBACK_URL, "UTF-8")
        val pid = URLEncoder.encode(provider.id, "UTF-8")
        val uri = Uri.parse("$srv/auth/sso/$pid/start?ext_redirect=$redirect")
        CustomTabsIntent.Builder().build().launchUrl(this, uri)
    }

    private fun handleSsoIntent(intent: Intent?) {
        val data = intent?.data ?: return
        if (data.scheme != "sesamo" || data.host != "auth") return
        val jwt = SsoCallback.extractTokenFromFragment(data.fragment) ?: return
        val srv = pendingSsoServer ?: normalizedServer()
        pendingSsoJwt = jwt
        pendingSsoServer = srv
        setBusy(true)
        Bg.submit(work = { App.from(this).repo.fetchSessionWithJwt(srv, jwt) }) { res ->
            setBusy(false)
            res.fold(
                onSuccess = { info ->
                    if (!info.encryptionSetup) {
                        status(getString(R.string.error_encryption_not_setup), true)
                        return@fold
                    }
                    ssoEmailLabel.text = "${info.email}\n$srv"
                    entryBox.visibility = View.GONE
                    ssoUnlockBox.visibility = View.VISIBLE
                    ssoPasswordInput.requestFocus()
                    statusText.text = ""
                },
                onFailure = { e -> status(e.message ?: getString(R.string.error_generic), true) },
            )
        }
    }

    private fun completeSso() {
        val jwt = pendingSsoJwt ?: return
        val srv = pendingSsoServer ?: normalizedServer()
        val pw = ssoPasswordInput.text.toString()
        if (pw.isEmpty()) {
            status(getString(R.string.link_password_required), true)
            return
        }
        setBusy(true)
        Bg.submit(work = { App.from(this).repo.completeSSOLink(srv, jwt, pw) }) { res ->
            setBusy(false)
            res.fold(
                onSuccess = {
                    ssoPasswordInput.setText("")
                    startActivity(Intent(this, HomeActivity::class.java))
                    finish()
                },
                onFailure = { e -> status(mapError(e), true) },
            )
        }
    }

    private fun onCodeChanged(code: String) {
        payload = runCatching { QrPayload.parse(code) }.getOrNull()
        when {
            payload != null -> {
                serverInput.setText(payload!!.serverUrl)
                serverInput.isEnabled = false
                status(getString(R.string.link_payload_ok, payload!!.email), error = false)
            }
            QrPayload.isDeviceToken(code) -> {
                serverInput.isEnabled = true
                status(getString(R.string.link_token_needs_server), error = false)
            }
            code.isEmpty() -> {
                serverInput.isEnabled = true
                statusText.text = ""
            }
            else -> {
                serverInput.isEnabled = true
                status(getString(R.string.link_code_invalid), error = true)
            }
        }
    }

    private fun attemptLink() {
        val code = codeInput.text.toString().trim()
        val password = passwordInput.text.toString()
        val server = (payload?.serverUrl ?: normalizedServer()).trimEnd('/')
        val token = payload?.token ?: code
        if (!QrPayload.isDeviceToken(token)) {
            status(getString(R.string.link_code_invalid), true); return
        }
        if (!server.startsWith("http://") && !server.startsWith("https://")) {
            status(getString(R.string.link_server_invalid), true); return
        }
        if (password.isEmpty()) {
            status(getString(R.string.link_password_required), true); return
        }
        setBusy(true)
        Bg.submit(work = { App.from(this).repo.linkAndUnlock(server, token, password) }) { res ->
            setBusy(false)
            res.fold(
                onSuccess = {
                    passwordInput.setText("")
                    startActivity(Intent(this, HomeActivity::class.java))
                    finish()
                },
                onFailure = { e -> status(mapError(e), true) },
            )
        }
    }

    private fun mapError(e: Throwable): String = when (e) {
        is WrongPasswordException -> getString(R.string.error_wrong_password)
        is EncryptionNotSetUpException -> getString(R.string.error_encryption_not_setup)
        is ApiException -> if (e.isUnauthorized) getString(R.string.error_token_rejected) else (e.message ?: getString(R.string.error_generic))
        else -> e.message ?: getString(R.string.error_generic)
    }

    private fun status(msg: String, error: Boolean) {
        statusText.text = msg
        statusText.setTextColor(getColor(if (error) R.color.mp_error else R.color.mp_muted))
    }

    private fun setBusy(busy: Boolean) {
        progress.visibility = if (busy) View.VISIBLE else View.GONE
        linkButton.isEnabled = !busy
    }
}
