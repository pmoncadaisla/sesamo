package com.maspassword.app.autofill

import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.service.autofill.Dataset
import android.service.autofill.FillResponse
import android.view.View
import android.view.autofill.AutofillId
import android.view.autofill.AutofillManager
import android.view.autofill.AutofillValue
import android.widget.Button
import android.widget.EditText
import android.widget.ProgressBar
import android.widget.RemoteViews
import android.widget.TextView
import androidx.appcompat.app.AppCompatActivity
import androidx.core.widget.doAfterTextChanged
import androidx.recyclerview.widget.LinearLayoutManager
import androidx.recyclerview.widget.RecyclerView
import com.maspassword.app.App
import com.maspassword.app.Bg
import com.maspassword.app.BiometricKeyStore
import com.maspassword.app.R
import com.maspassword.app.Session
import com.maspassword.app.net.WrongPasswordException
import com.maspassword.app.ui.AccountSwitcher
import com.maspassword.app.ui.BiometricGate
import com.maspassword.app.ui.ClipboardX
import com.maspassword.app.ui.ItemAdapter
import com.maspassword.core.Totp

class AutofillAuthActivity : AppCompatActivity() {

    companion object {
        const val EXTRA_MODE = "mode"
        const val EXTRA_USERNAME_ID = "username_id"
        const val EXTRA_PASSWORD_ID = "password_id"
        const val EXTRA_CARD_NUMBER_ID = "card_number_id"
        const val EXTRA_CARD_HOLDER_ID = "card_holder_id"
        const val EXTRA_CARD_EXP_ID = "card_exp_id"
        const val EXTRA_CARD_CVV_ID = "card_cvv_id"
        const val EXTRA_WEB_DOMAIN = "web_domain"
        const val EXTRA_ITEM_ID = "item_id"
        const val MODE_CONFIRM = "confirm"
        const val MODE_CONFIRM_CARD = "confirm_card"
        const val MODE_UNLOCK = "unlock"
        const val MODE_PICK = "pick"
    }

    private var usernameId: AutofillId? = null
    private var passwordId: AutofillId? = null
    private var cardNumberId: AutofillId? = null
    private var cardHolderId: AutofillId? = null
    private var cardExpId: AutofillId? = null
    private var cardCvvId: AutofillId? = null
    private var webDomain: String? = null
    private var isCardFlow = false

    private lateinit var titleView: TextView
    private lateinit var passwordBox: View
    private lateinit var passwordInput: EditText
    private lateinit var statusText: TextView
    private lateinit var pickerBox: View
    private lateinit var progress: ProgressBar
    private lateinit var adapter: ItemAdapter

    private fun extraId(key: String): AutofillId? =
        if (Build.VERSION.SDK_INT >= 33) intent.getParcelableExtra(key, AutofillId::class.java)
        else @Suppress("DEPRECATION") intent.getParcelableExtra(key)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_autofill_auth)

        usernameId = extraId(EXTRA_USERNAME_ID)
        passwordId = extraId(EXTRA_PASSWORD_ID)
        cardNumberId = extraId(EXTRA_CARD_NUMBER_ID)
        cardHolderId = extraId(EXTRA_CARD_HOLDER_ID)
        cardExpId = extraId(EXTRA_CARD_EXP_ID)
        cardCvvId = extraId(EXTRA_CARD_CVV_ID)
        webDomain = intent.getStringExtra(EXTRA_WEB_DOMAIN)

        titleView = findViewById(R.id.aa_title)
        passwordBox = findViewById(R.id.aa_password_box)
        passwordInput = findViewById(R.id.aa_password_input)
        statusText = findViewById(R.id.aa_status)
        pickerBox = findViewById(R.id.aa_picker_box)
        progress = findViewById(R.id.aa_progress)

        adapter = ItemAdapter { item -> finishWithItem(item) }.apply {
            showAccountEmail = App.from(this@AutofillAuthActivity).store.hasMultipleAccounts
        }
        findViewById<RecyclerView>(R.id.aa_list).apply {
            layoutManager = LinearLayoutManager(this@AutofillAuthActivity)
            adapter = this@AutofillAuthActivity.adapter
        }
        findViewById<EditText>(R.id.aa_search).doAfterTextChanged {
            adapter.filter(it?.toString().orEmpty())
        }

        val app = App.from(this)
        when (val mode = intent.getStringExtra(EXTRA_MODE)) {
            MODE_CONFIRM, MODE_CONFIRM_CARD -> {
                isCardFlow = (mode == MODE_CONFIRM_CARD)
                val item = app.session.findItem(intent.getStringExtra(EXTRA_ITEM_ID).orEmpty())
                if (item == null || !app.session.anyUnlocked) return cancel()
                confirmThenReturn(item)
            }
            MODE_UNLOCK -> {
                isCardFlow = (usernameId == null && passwordId == null && cardNumberId != null)
                tryBiometricOrPassword()
            }
            MODE_PICK -> {
                if (!app.session.anyUnlocked) return tryBiometricOrPassword()
                loadThenShowPicker()
            }
            else -> cancel()
        }
    }

    private fun confirmThenReturn(item: Session.DecryptedItem) {
        titleView.text = getString(R.string.autofill_confirm_title, item.data.title)
        if (BiometricGate.available(this)) {
            BiometricGate.prompt(this, getString(R.string.autofill_confirm_prompt), item.data.title) { ok ->
                if (ok) finishWithItem(item) else cancel()
            }
        } else {
            passwordBox.visibility = View.GONE
            pickerBox.visibility = View.GONE
            val btn = findViewById<Button>(R.id.aa_fill_button)
            btn.visibility = View.VISIBLE
            btn.text = getString(R.string.autofill_fill_button, item.data.title)
            btn.setOnClickListener { finishWithItem(item) }
        }
    }

    private fun targetAccount() = App.from(this).store.activeAccount()

    private fun tryBiometricOrPassword() {
        val app = App.from(this)
        val acct = targetAccount() ?: return cancel()
        val blob = app.store.biometricKeyBlob(acct.storageKey)
        if (!blob.isNullOrEmpty() && BiometricGate.availableStrong(this)) {
            val cipher = BiometricKeyStore.decryptCipher(acct.storageKey, blob)
            if (cipher != null) {
                titleView.text = "${getString(R.string.autofill_unlock_title)} · ${acct.email}"
                BiometricGate.authenticateCrypto(
                    this,
                    getString(R.string.autofill_unlock_title),
                    acct.email,
                    getString(R.string.use_master_password),
                    cipher,
                    onSuccess = { authedCipher ->
                        val derived = BiometricKeyStore.unwrap(authedCipher, blob)
                        if (derived == null) { showPasswordForm(); return@authenticateCrypto }
                        progress.visibility = View.VISIBLE
                        Bg.submit(work = { app.repo.unlockWithDerivedKey(acct, derived) }) { res ->
                            progress.visibility = View.GONE
                            res.fold(onSuccess = { showPicker() }, onFailure = { showPasswordForm() })
                        }
                    },
                    onCancelOrFail = { showPasswordForm() },
                )
                return
            } else {
                app.store.clearBiometric(acct.storageKey)
            }
        }
        showPasswordForm()
    }

    private fun showPasswordForm() {
        val app = App.from(this)
        val acct = targetAccount() ?: return cancel()
        titleView.text = if (app.store.hasMultipleAccounts) "${getString(R.string.autofill_unlock_title)} · ${acct.email} ▾"
        else getString(R.string.autofill_unlock_title)
        if (app.store.hasMultipleAccounts) {
            titleView.setOnClickListener {
                AccountSwitcher.show(this) {
                    if (app.session.anyUnlocked) showPicker() else tryBiometricOrPassword()
                }
            }
        }
        passwordBox.visibility = View.VISIBLE
        pickerBox.visibility = View.GONE
        findViewById<Button>(R.id.aa_unlock_button).setOnClickListener {
            val password = passwordInput.text.toString()
            if (password.isEmpty()) return@setOnClickListener
            val currentAcct = targetAccount() ?: return@setOnClickListener
            progress.visibility = View.VISIBLE
            Bg.submit(work = { app.repo.unlock(currentAcct, password) }) { result ->
                progress.visibility = View.GONE
                result.fold(
                    onSuccess = {
                        passwordInput.setText("")
                        showPicker()
                    },
                    onFailure = { e ->
                        statusText.text = if (e is WrongPasswordException) getString(R.string.error_wrong_password)
                        else e.message ?: getString(R.string.error_generic)
                    },
                )
            }
        }
    }

    private fun loadThenShowPicker() {
        val app = App.from(this)
        if (app.session.allUnlockedItems().isNotEmpty()) { showPicker(); return }
        progress.visibility = View.VISIBLE
        Bg.submit(work = { app.repo.loadAllUnlocked(forceRefresh = false) }) { result ->
            progress.visibility = View.GONE
            result.fold(onSuccess = { showPicker() }, onFailure = { cancel() })
        }
    }

    private fun showPicker() {
        val app = App.from(this)
        passwordBox.visibility = View.GONE
        pickerBox.visibility = View.VISIBLE
        if (isCardFlow) {
            titleView.text = getString(R.string.type_card)
            adapter.submit(app.repo.cards())
            return
        }
        val baseTitle = if (webDomain != null) getString(R.string.autofill_pick_title_domain, webDomain)
        else getString(R.string.autofill_pick_title)
        titleView.text = if (app.store.hasMultipleAccounts) "$baseTitle ▾" else baseTitle
        if (app.store.hasMultipleAccounts) {
            titleView.setOnClickListener {
                AccountSwitcher.show(this) {
                    if (app.session.isSelectionUnlocked(app.store)) showPicker() else tryBiometricOrPassword()
                }
            }
        }
        val matched = app.repo.matchesForDomain(webDomain)
        val all = app.session.allUnlockedItems().filter { it.data.isLogin }
        adapter.submit(matched + (all - matched.toSet()))
    }

    private fun finishWithItem(item: Session.DecryptedItem) {
        val app = App.from(this)
        if (item.data.isLogin && app.store.autoCopyTotp && item.data.hasTotp) {
            runCatching { Totp.generate(item.data.totpSecret) }.onSuccess {
                ClipboardX.copy(this, getString(R.string.field_totp), it.code, sensitive = true)
            }
        }
        val dataset = buildDataset(item) ?: return cancel()
        val mode = intent.getStringExtra(EXTRA_MODE)
        val result = Intent().apply {
            if (mode == MODE_UNLOCK) {
                putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT, FillResponse.Builder().addDataset(dataset).build())
            } else {
                putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT, dataset)
            }
        }
        setResult(RESULT_OK, result)
        finish()
    }

    @Suppress("DEPRECATION")
    private fun buildDataset(item: Session.DecryptedItem): Dataset? {
        val d = item.data
        val pres = RemoteViews(packageName, R.layout.autofill_dataset).apply {
            setTextViewText(R.id.af_title, d.title.ifBlank { getString(R.string.item_untitled) })
            setTextViewText(R.id.af_subtitle, d.subtitle)
        }
        val b = Dataset.Builder()
        var any = false
        if (isCardFlow || d.isCard) {
            cardNumberId?.let { if (d.cardNumber.isNotEmpty()) { b.setValue(it, AutofillValue.forText(d.cardNumber), pres); any = true } }
            cardHolderId?.let { if (d.cardHolder.isNotEmpty()) { b.setValue(it, AutofillValue.forText(d.cardHolder), pres); any = true } }
            cardExpId?.let { if (d.cardExp.isNotEmpty()) { b.setValue(it, AutofillValue.forText(d.cardExp), pres); any = true } }
            cardCvvId?.let { if (d.cardCvv.isNotEmpty()) { b.setValue(it, AutofillValue.forText(d.cardCvv), pres); any = true } }
        } else {
            usernameId?.let { b.setValue(it, AutofillValue.forText(d.username), pres); any = true }
            passwordId?.let { b.setValue(it, AutofillValue.forText(d.password), pres); any = true }
        }
        return if (any) b.build() else null
    }

    private fun cancel() {
        setResult(RESULT_CANCELED)
        finish()
    }
}
