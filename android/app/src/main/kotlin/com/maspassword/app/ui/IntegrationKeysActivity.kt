package com.maspassword.app.ui

import android.os.Bundle
import android.view.Gravity
import android.view.View
import android.widget.AdapterView
import android.widget.ArrayAdapter
import android.widget.Button
import android.widget.CheckBox
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.Spinner
import android.widget.TextView
import android.widget.Toast
import androidx.activity.addCallback
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import androidx.appcompat.widget.Toolbar
import androidx.core.widget.doAfterTextChanged
import com.google.android.material.button.MaterialButton
import com.google.android.material.materialswitch.MaterialSwitch
import com.maspassword.app.App
import com.maspassword.app.Bg
import com.maspassword.app.LinkedAccount
import com.maspassword.app.R
import com.maspassword.app.Session
import com.maspassword.core.ApiModels
import java.text.DateFormat
import java.time.Duration
import java.time.Instant
import java.util.Date

/**
 * Create, list and revoke the integration keys that let the sesamo CLI, the
 * REST gateway and MCP clients open some of the user's vaults.
 */
class IntegrationKeysActivity : AppCompatActivity() {

    private lateinit var accountSpinner: Spinner
    private lateinit var status: TextView
    private lateinit var form: View
    private lateinit var nameInput: EditText
    private lateinit var vaultList: LinearLayout
    private lateinit var rekeyNote: View
    private lateinit var writeSwitch: MaterialSwitch
    private lateinit var expirySpinner: Spinner
    private lateinit var createBtn: Button
    private lateinit var result: View
    private lateinit var keyList: LinearLayout
    private lateinit var progress: View

    private var accounts: List<LinkedAccount> = emptyList()
    private val selected = LinkedHashSet<String>()
    private val expiryDays = listOf(30L, 90L, 365L, 0L)
    private var creating = false

    private val account: LinkedAccount? get() = accounts.getOrNull(accountSpinner.selectedItemPosition)
    private fun vaults(a: LinkedAccount): List<Session.UnlockedVault> =
        App.from(this).session.get(a.id)?.snapshot?.vaults.orEmpty()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_integration_keys)
        findViewById<Toolbar>(R.id.int_toolbar).apply {
            setTitle(R.string.int_title)
            setNavigationIcon(androidx.appcompat.R.drawable.abc_ic_ab_back_material)
            setNavigationOnClickListener { onBackPressedDispatcher.onBackPressed() }
        }
        // Leaving while a key is being created would lose it.
        onBackPressedDispatcher.addCallback(this) { if (!creating) finish() }

        accountSpinner = findViewById(R.id.int_account)
        status = findViewById(R.id.int_status)
        form = findViewById(R.id.int_form)
        nameInput = findViewById(R.id.int_name)
        vaultList = findViewById(R.id.int_vaults)
        rekeyNote = findViewById(R.id.int_rekey)
        writeSwitch = findViewById(R.id.int_write)
        expirySpinner = findViewById(R.id.int_expiry)
        createBtn = findViewById(R.id.int_create)
        result = findViewById(R.id.int_result)
        keyList = findViewById(R.id.int_list)
        progress = findViewById(R.id.int_progress)

        nameInput.doAfterTextChanged { updateForm() }
        createBtn.setOnClickListener { create() }
        expirySpinner.adapter = adapter(
            listOf(R.string.int_days30, R.string.int_days90, R.string.int_days365, R.string.int_no_expiry).map(::getString),
        )
        expirySpinner.setSelection(1)

        val app = App.from(this)
        accounts = app.store.loadAccounts().filter { app.session.isUnlocked(it.id) }
        accountSpinner.adapter = adapter(accounts.map { "${it.email} · ${it.serverUrl.substringAfter("://")}" })
        accountSpinner.visibility = if (accounts.size > 1) View.VISIBLE else View.GONE
        accountSpinner.setSelection(accounts.indexOfFirst { it.id == app.store.activeAccount()?.id }.coerceAtLeast(0))
        if (accounts.size <= 1) {
            load() // a hidden spinner never reports its selection
            return
        }
        accountSpinner.onItemSelectedListener = object : AdapterView.OnItemSelectedListener {
            override fun onItemSelected(p: AdapterView<*>?, v: View?, pos: Int, id: Long) {
                selected.clear()
                result.visibility = View.GONE
                load()
            }
            override fun onNothingSelected(p: AdapterView<*>?) {}
        }
    }

    override fun onStart() {
        super.onStart()
        val app = App.from(this)
        if (app.session.checkAutoLock(app.store.autoLockMinutes) || !app.session.anyUnlocked) finish()
    }

    override fun onStop() {
        super.onStop()
        val session = App.from(this).session
        if (session.anyUnlocked) session.backgroundedAtMillis = System.currentTimeMillis()
    }

    private fun adapter(labels: List<String>) =
        ArrayAdapter(this, android.R.layout.simple_spinner_dropdown_item, labels)

    private fun load() {
        val acct = account ?: return
        val repo = App.from(this).repo
        progress.visibility = View.VISIBLE
        Bg.submit(work = { repo.integrationKeys(acct) }) { res ->
            if (isDestroyed || account?.id != acct.id) return@submit
            progress.visibility = View.INVISIBLE
            val keys = res.getOrNull()
            showStatus(
                when {
                    res.isFailure -> res.exceptionOrNull()?.message ?: getString(R.string.error_generic)
                    keys == null -> getString(R.string.int_unsupported)
                    else -> null
                },
            )
            form.visibility = if (keys != null && result.visibility != View.VISIBLE) View.VISIBLE else View.GONE
            renderVaults(acct)
            renderKeys(acct, keys)
        }
    }

    private fun showStatus(message: String?) {
        status.text = message
        status.visibility = if (message == null) View.GONE else View.VISIBLE
    }

    private fun renderVaults(acct: LinkedAccount) {
        vaultList.removeAllViews()
        for (v in vaults(acct)) {
            vaultList.addView(CheckBox(this).apply {
                text = if (v.isShared) getString(R.string.int_shared, v.name) else v.name
                isChecked = v.id in selected
                setOnCheckedChangeListener { _, on ->
                    if (on) selected.add(v.id) else selected.remove(v.id)
                    updateForm()
                }
            })
        }
        updateForm()
    }

    private fun updateForm() {
        createBtn.isEnabled = !creating && selected.isNotEmpty() && nameInput.text.isNotBlank()
        val converts = account?.let { a -> vaults(a).any { it.id in selected && !it.usesOwnKey } } == true
        rekeyNote.visibility = if (converts) View.VISIBLE else View.GONE
    }

    private fun setCreating(on: Boolean) {
        creating = on
        progress.visibility = if (on) View.VISIBLE else View.INVISIBLE
        accountSpinner.isEnabled = !on
        updateForm()
    }

    private fun create() {
        val acct = account ?: return
        val repo = App.from(this).repo
        val name = nameInput.text.toString().trim()
        val write = writeSwitch.isChecked
        val days = expiryDays[expirySpinner.selectedItemPosition]
        val expiresAt = if (days == 0L) null else Instant.now().plus(Duration.ofDays(days))
        val vaultIds = selected.toSet()
        setCreating(true)
        Bg.submit(work = { repo.createIntegrationKey(acct, name, write, expiresAt, vaultIds) }) { res ->
            if (isDestroyed) return@submit
            setCreating(false)
            res.onSuccess { token ->
                nameInput.setText("")
                selected.clear()
                showToken(acct, token)
                load()
            }.onFailure {
                renderVaults(acct)
                showStatus(it.message ?: getString(R.string.error_generic))
            }
        }
    }

    private fun showToken(acct: LinkedAccount, token: String) {
        form.visibility = View.GONE
        result.visibility = View.VISIBLE
        findViewById<TextView>(R.id.int_token).apply {
            text = token
            isSaveEnabled = false // never into the saved instance state
        }
        findViewById<TextView>(R.id.int_use).text = "sesamo login --url ${acct.serverUrl}"
        findViewById<Button>(R.id.int_copy).setOnClickListener {
            ClipboardX.copy(this, getString(R.string.int_title), token, sensitive = true)
            Toast.makeText(this, R.string.copied_sensitive, Toast.LENGTH_SHORT).show()
        }
    }

    private fun renderKeys(acct: LinkedAccount, keys: List<ApiModels.IntegrationKeyInfo>?) {
        findViewById<View>(R.id.int_list_title).visibility = if (keys == null) View.GONE else View.VISIBLE
        keyList.removeAllViews()
        if (keys == null) return
        if (keys.isEmpty()) keyList.addView(TextView(this).apply { setText(R.string.int_none) })
        val names = vaults(acct).associate { it.id to it.name }
        for (k in keys) {
            val row = LinearLayout(this).apply {
                gravity = Gravity.CENTER_VERTICAL
                setPadding(0, 24, 0, 0)
                alpha = if (k.isActive()) 1f else 0.55f
            }
            val vaultNames = k.vaultIds.joinToString { names[it] ?: getString(R.string.int_no_access) }
            row.addView(
                TextView(this).apply { text = listOf(k.name, vaultNames, details(k)).filter { it.isNotEmpty() }.joinToString("\n") },
                LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f),
            )
            if (k.revokedAt == null) {
                row.addView(MaterialButton(this, null, com.google.android.material.R.attr.borderlessButtonStyle).apply {
                    setText(R.string.int_revoke)
                    setOnClickListener { confirmRevoke(acct, k) }
                })
            }
            keyList.addView(row)
        }
    }

    private fun details(k: ApiModels.IntegrationKeyInfo): String {
        fun day(i: Instant) = DateFormat.getDateInstance(DateFormat.MEDIUM).format(Date.from(i))
        return listOfNotNull(
            if (k.revokedAt != null) getString(R.string.int_revoked) else if (k.isExpired()) getString(R.string.int_expired) else null,
            getString(if (k.canWrite) R.string.int_access_write else R.string.int_access_read),
            k.lastUsedAt?.let { getString(R.string.int_last_used, day(it)) } ?: getString(R.string.int_never),
            if (!k.isActive()) null else k.expiresAt?.let { getString(R.string.int_expires_on, day(it)) } ?: getString(R.string.int_no_expiry),
        ).joinToString(" · ")
    }

    private fun confirmRevoke(acct: LinkedAccount, k: ApiModels.IntegrationKeyInfo) {
        val repo = App.from(this).repo
        AlertDialog.Builder(this)
            .setMessage(getString(R.string.int_revoke_confirm, k.name))
            .setNegativeButton(android.R.string.cancel, null)
            .setPositiveButton(R.string.int_revoke) { _, _ ->
                Bg.submit(work = { repo.revokeIntegrationKey(acct, k.id) }) { res ->
                    if (isDestroyed) return@submit
                    res.onSuccess { load() }.onFailure { showStatus(it.message ?: getString(R.string.error_generic)) }
                }
            }
            .show()
    }
}
