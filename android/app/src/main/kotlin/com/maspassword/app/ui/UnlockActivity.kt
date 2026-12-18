package com.maspassword.app.ui

import android.content.Intent
import android.os.Bundle
import android.view.View
import android.widget.Button
import android.widget.EditText
import android.widget.ProgressBar
import android.widget.TextView
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import com.maspassword.app.App
import com.maspassword.app.Bg
import com.maspassword.app.BiometricKeyStore
import com.maspassword.app.R
import com.maspassword.app.net.ApiException
import com.maspassword.app.net.WrongPasswordException

class UnlockActivity : AppCompatActivity() {

    private lateinit var passwordInput: EditText
    private lateinit var statusText: TextView
    private lateinit var unlockButton: Button
    private lateinit var bioButton: Button
    private lateinit var progress: ProgressBar
    private var triedAutoBio = false

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_unlock)
        val app = App.from(this)
        if (!app.store.isLinked) {
            startActivity(Intent(this, LinkActivity::class.java))
            finish()
            return
        }

        findViewById<TextView>(R.id.unlock_account).text =
            getString(R.string.unlock_account, app.store.email ?: "?", app.store.serverUrl ?: "?")
        passwordInput = findViewById(R.id.unlock_password_input)
        statusText = findViewById(R.id.unlock_status)
        unlockButton = findViewById(R.id.unlock_button)
        bioButton = findViewById(R.id.unlock_bio_button)
        progress = findViewById(R.id.unlock_progress)

        unlockButton.setOnClickListener { attemptUnlock() }
        bioButton.setOnClickListener { attemptBiometricUnlock() }
        findViewById<Button>(R.id.unlock_unlink_button).setOnClickListener { confirmUnlink() }

        updateBioVisibility()
    }

    override fun onResume() {
        super.onResume()
        val app = App.from(this)
        if (!triedAutoBio && app.store.biometricEnabled && BiometricGate.availableStrong(this)) {
            triedAutoBio = true
            attemptBiometricUnlock()
        }
    }

    private fun updateBioVisibility() {
        val app = App.from(this)
        bioButton.visibility = if (app.store.biometricEnabled && BiometricGate.availableStrong(this)) View.VISIBLE else View.GONE
    }

    private fun attemptBiometricUnlock() {
        val app = App.from(this)
        val blob = app.store.biometricKeyBlob ?: return
        val cipher = BiometricKeyStore.decryptCipher(blob)
        if (cipher == null) {
            app.store.clearBiometric()
            updateBioVisibility()
            statusText.text = getString(R.string.bio_invalidated)
            return
        }
        BiometricGate.authenticateCrypto(
            this,
            getString(R.string.biometric_title),
            app.store.email,
            getString(R.string.use_master_password),
            cipher,
            onSuccess = { authed ->
                val derived = BiometricKeyStore.unwrap(authed, blob)
                if (derived == null) {
                    statusText.text = getString(R.string.error_generic)
                    return@authenticateCrypto
                }
                setBusy(true)
                Bg.submit(work = { app.repo.unlockWithDerivedKey(derived) }) { res ->
                    setBusy(false)
                    res.fold(
                        onSuccess = { openHome() },
                        onFailure = { e -> statusText.text = e.message ?: getString(R.string.error_generic) },
                    )
                }
            },
            onCancelOrFail = { err -> if (err != null) statusText.text = err },
        )
    }

    private fun attemptUnlock() {
        val password = passwordInput.text.toString()
        if (password.isEmpty()) {
            statusText.text = getString(R.string.link_password_required)
            return
        }
        setBusy(true)
        val app = App.from(this)
        Bg.submit(work = { app.repo.unlock(password) }) { result ->
            setBusy(false)
            result.fold(
                onSuccess = {
                    passwordInput.setText("")
                    openHome()
                },
                onFailure = { e ->
                    statusText.text = when {
                        e is WrongPasswordException -> getString(R.string.error_wrong_password)
                        e is ApiException && e.isUnauthorized -> getString(R.string.error_token_revoked)
                        else -> e.message ?: getString(R.string.error_generic)
                    }
                },
            )
        }
    }

    private fun openHome() {
        startActivity(Intent(this, HomeActivity::class.java))
        finish()
    }

    private fun confirmUnlink() {
        AlertDialog.Builder(this)
            .setTitle(R.string.unlink_title)
            .setMessage(R.string.unlink_message)
            .setPositiveButton(R.string.unlink_confirm) { _, _ ->
                Bg.submit(work = { App.from(this).repo.unlink() }) {
                    startActivity(Intent(this, LinkActivity::class.java))
                    finish()
                }
            }
            .setNegativeButton(android.R.string.cancel, null)
            .show()
    }

    private fun setBusy(busy: Boolean) {
        progress.visibility = if (busy) View.VISIBLE else View.GONE
        unlockButton.isEnabled = !busy
        bioButton.isEnabled = !busy
        passwordInput.isEnabled = !busy
    }
}
