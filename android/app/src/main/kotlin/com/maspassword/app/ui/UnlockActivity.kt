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
import com.maspassword.app.LinkedAccount
import com.maspassword.app.R
import com.maspassword.app.net.ApiException
import com.maspassword.app.net.WrongPasswordException

class UnlockActivity : AppCompatActivity() {

    private lateinit var accountText: TextView
    private lateinit var switchButton: Button
    private lateinit var passwordInput: EditText
    private lateinit var statusText: TextView
    private lateinit var unlockButton: Button
    private lateinit var bioButton: Button
    private lateinit var progress: ProgressBar
    private var lastAutoBioId: String? = null

    private fun targetAccount(): LinkedAccount? = App.from(this).store.activeAccount()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_unlock)
        accountText = findViewById(R.id.unlock_account)
        switchButton = findViewById(R.id.unlock_switch_button)
        passwordInput = findViewById(R.id.unlock_password_input)
        statusText = findViewById(R.id.unlock_status)
        unlockButton = findViewById(R.id.unlock_button)
        bioButton = findViewById(R.id.unlock_bio_button)
        progress = findViewById(R.id.unlock_progress)

        unlockButton.setOnClickListener { attemptUnlock() }
        bioButton.setOnClickListener { attemptBiometricUnlock() }
        switchButton.setOnClickListener {
            AccountSwitcher.show(this) { routeOrRefresh() }
        }
        findViewById<Button>(R.id.unlock_unlink_button).setOnClickListener { confirmUnlink() }
    }

    override fun onResume() {
        super.onResume()
        routeOrRefresh()
    }

    private fun routeOrRefresh() {
        val app = App.from(this)
        if (!app.store.isLinked) {
            startActivity(Intent(this, LinkActivity::class.java))
            finish()
            return
        }
        if (app.session.isSelectionUnlocked(app.store)) {
            startActivity(Intent(this, HomeActivity::class.java))
            finish()
            return
        }
        val acct = targetAccount() ?: return
        accountText.text = getString(R.string.unlock_account, acct.email, acct.serverUrl)
        switchButton.text = getString(if (app.store.hasMultipleAccounts) R.string.acct_switch_btn else R.string.acct_add)
        statusText.text = ""
        val hasBio = app.store.isBiometricEnabled(acct.storageKey) && BiometricGate.availableStrong(this)
        bioButton.visibility = if (hasBio) View.VISIBLE else View.GONE
        if (hasBio && lastAutoBioId != acct.id) {
            lastAutoBioId = acct.id
            attemptBiometricUnlock()
        }
    }

    private fun attemptBiometricUnlock() {
        val app = App.from(this)
        val acct = targetAccount() ?: return
        val blob = app.store.biometricKeyBlob(acct.storageKey) ?: return
        val cipher = BiometricKeyStore.decryptCipher(acct.storageKey, blob)
        if (cipher == null) {
            app.store.clearBiometric(acct.storageKey)
            bioButton.visibility = View.GONE
            statusText.text = getString(R.string.bio_invalidated)
            return
        }
        BiometricGate.authenticateCrypto(
            this,
            getString(R.string.biometric_title),
            acct.email,
            getString(R.string.use_master_password),
            cipher,
            onSuccess = { authed ->
                val derived = BiometricKeyStore.unwrap(authed, blob)
                if (derived == null) { statusText.text = getString(R.string.error_generic); return@authenticateCrypto }
                setBusy(true)
                Bg.submit(work = { app.repo.unlockWithDerivedKey(acct, derived) }) { res ->
                    setBusy(false)
                    res.fold(onSuccess = { routeOrRefresh() }, onFailure = { e -> statusText.text = e.message ?: getString(R.string.error_generic) })
                }
            },
            onCancelOrFail = { err -> if (err != null) statusText.text = err },
        )
    }

    private fun attemptUnlock() {
        val acct = targetAccount() ?: return
        val password = passwordInput.text.toString()
        if (password.isEmpty()) { statusText.text = getString(R.string.link_password_required); return }
        setBusy(true)
        Bg.submit(work = { App.from(this).repo.unlock(acct, password) }) { result ->
            setBusy(false)
            result.fold(
                onSuccess = {
                    passwordInput.setText("")
                    routeOrRefresh()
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

    private fun confirmUnlink() {
        val acct = targetAccount() ?: return
        AlertDialog.Builder(this)
            .setTitle(R.string.unlink_title)
            .setMessage("${acct.email}\n\n${getString(R.string.unlink_message)}")
            .setPositiveButton(R.string.unlink_confirm) { _, _ ->
                Bg.submit(work = { App.from(this).repo.unlink(acct) }) { routeOrRefresh() }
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
