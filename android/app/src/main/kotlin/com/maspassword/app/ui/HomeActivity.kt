package com.maspassword.app.ui

import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.provider.Settings
import android.view.Menu
import android.view.MenuItem
import android.view.View
import android.widget.Button
import android.widget.CheckBox
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.SeekBar
import android.widget.TextView
import android.widget.Toast
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import androidx.appcompat.widget.Toolbar
import androidx.core.widget.doAfterTextChanged
import androidx.recyclerview.widget.LinearLayoutManager
import androidx.recyclerview.widget.RecyclerView
import androidx.swiperefreshlayout.widget.SwipeRefreshLayout
import com.google.android.material.bottomnavigation.BottomNavigationView
import com.google.android.material.chip.Chip
import com.google.android.material.chip.ChipGroup
import com.google.android.material.floatingactionbutton.FloatingActionButton
import com.google.android.material.materialswitch.MaterialSwitch
import com.maspassword.app.App
import com.maspassword.app.Bg
import com.maspassword.app.BiometricKeyStore
import com.maspassword.app.R
import com.maspassword.app.Session
import com.maspassword.app.net.ApiException
import com.maspassword.core.ItemData
import com.maspassword.core.PasswordGenerator
import com.maspassword.core.PasswordStrength
import com.maspassword.core.SecurityAuditReport

/**
 * 5-tab native Material 3 vault shell:
 *  - Items (global search + category chips + vault filter + swipe-to-refresh)
 *  - Vaults (personal & shared vaults + create personal vault)
 *  - Generator (random password & passphrase + strength + copy)
 *  - Security (local Watchtower audit: weak, reused, no 2FA)
 *  - Settings (account, Keystore biometric unlock, auto-lock, auto-copy TOTP, Autofill, unlink)
 */
class HomeActivity : AppCompatActivity() {

    private lateinit var toolbar: Toolbar
    private lateinit var tabItems: View
    private lateinit var tabVaults: View
    private lateinit var tabGenerator: View
    private lateinit var tabSecurity: View
    private lateinit var tabSettings: View
    private lateinit var fab: FloatingActionButton

    private lateinit var swipeRefresh: SwipeRefreshLayout
    private lateinit var emptyText: TextView
    private lateinit var searchInput: EditText
    private lateinit var chipGroup: ChipGroup
    private lateinit var adapter: ItemAdapter
    private lateinit var vaultsContainer: LinearLayout
    private lateinit var auditSummary: TextView
    private lateinit var auditList: LinearLayout

    // Generator views
    private lateinit var genOutput: TextView
    private lateinit var genStrength: TextView
    private lateinit var genLenLabel: TextView
    private lateinit var genLenSeek: SeekBar
    private lateinit var genUpper: CheckBox
    private lateinit var genLower: CheckBox
    private lateinit var genDigits: CheckBox
    private lateinit var genSymbols: CheckBox
    private lateinit var genPhraseMode: CheckBox
    private lateinit var genPwOpts: View

    // Settings views
    private lateinit var setAccountsContainer: LinearLayout
    private lateinit var setBioSwitch: MaterialSwitch
    private lateinit var setAutoTotp: MaterialSwitch
    private lateinit var setAutoLockBtn: Button
    private var suppressBioToggle = false

    private var selectedCategory: String = "all"
    private var selectedVaultId: String? = null
    private var currentTabId: Int = R.id.nav_items

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_home)
        toolbar = findViewById(R.id.home_toolbar)
        setSupportActionBar(toolbar)
        toolbar.setOnClickListener {
            AccountSwitcher.show(this) { handleAccountChanged() }
        }

        tabItems = findViewById(R.id.tab_items)
        tabVaults = findViewById(R.id.tab_vaults)
        tabGenerator = findViewById(R.id.tab_generator)
        tabSecurity = findViewById(R.id.tab_security)
        tabSettings = findViewById(R.id.tab_settings)
        fab = findViewById(R.id.home_fab)

        setupItemsTab()
        setupVaultsTab()
        setupGeneratorTab()
        setupSecurityTab()
        setupSettingsTab()

        fab.setOnClickListener {
            if (currentTabId == R.id.nav_vaults) promptNewVault()
            else startActivity(Intent(this, ItemEditActivity::class.java).apply {
                selectedVaultId?.let { putExtra(ItemEditActivity.EXTRA_VAULT_ID, it) }
            })
        }

        val bottomNav = findViewById<BottomNavigationView>(R.id.home_bottom_nav)
        bottomNav.setOnItemSelectedListener { item ->
            switchTab(item.itemId)
            true
        }
        switchTab(R.id.nav_items)
    }

    private fun handleAccountChanged() {
        val app = App.from(this)
        selectedVaultId = null
        if (!app.store.isLinked || !app.session.isSelectionUnlocked(app.store)) {
            startActivity(Intent(this, RouterActivity::class.java))
            finish()
            return
        }
        updateToolbarSubtitle()
        refreshUI()
        loadItems(force = false)
    }

    private fun updateToolbarSubtitle() {
        val app = App.from(this)
        toolbar.subtitle = when {
            app.session.isShowingAll(app.store) -> getString(R.string.acct_all_fmt, app.session.unlockedCount) + " ▾"
            else -> app.store.activeAccount()?.let { "${it.email} ▾" }
        }
    }

    override fun onStart() {
        super.onStart()
        val app = App.from(this)
        if (app.session.checkAutoLock(app.store.autoLockMinutes) || !app.session.isSelectionUnlocked(app.store)) {
            startActivity(Intent(this, RouterActivity::class.java))
            finish()
            return
        }
        updateToolbarSubtitle()
        refreshUI()
        loadItems(force = false)
    }

    override fun onStop() {
        super.onStop()
        val app = App.from(this)
        if (app.session.anyUnlocked) app.session.backgroundedAtMillis = System.currentTimeMillis()
    }

    private fun switchTab(id: Int) {
        currentTabId = id
        tabItems.visibility = if (id == R.id.nav_items) View.VISIBLE else View.GONE
        tabVaults.visibility = if (id == R.id.nav_vaults) View.VISIBLE else View.GONE
        tabGenerator.visibility = if (id == R.id.nav_generator) View.VISIBLE else View.GONE
        tabSecurity.visibility = if (id == R.id.nav_security) View.VISIBLE else View.GONE
        tabSettings.visibility = if (id == R.id.nav_settings) View.VISIBLE else View.GONE
        fab.visibility = if (id == R.id.nav_items || id == R.id.nav_vaults) View.VISIBLE else View.GONE
        toolbar.title = when (id) {
            R.id.nav_vaults -> getString(R.string.nav_vaults)
            R.id.nav_generator -> getString(R.string.nav_generator)
            R.id.nav_security -> getString(R.string.nav_security)
            R.id.nav_settings -> getString(R.string.nav_settings)
            else -> selectedVaultId?.let { App.from(this).session.findVault(it)?.name } ?: getString(R.string.app_name)
        }
        if (id == R.id.nav_generator && genOutput.text.isNullOrEmpty()) regeneratePassword()
        if (id == R.id.nav_security) renderAudit()
        if (id == R.id.nav_settings) renderSettings()
    }

    private fun setupItemsTab() {
        swipeRefresh = findViewById(R.id.home_swipe)
        emptyText = findViewById(R.id.home_empty)
        searchInput = findViewById(R.id.home_search)
        chipGroup = findViewById(R.id.home_chips)

        adapter = ItemAdapter { openDetail(it.itemId) }
        findViewById<RecyclerView>(R.id.home_list).apply {
            layoutManager = LinearLayoutManager(this@HomeActivity)
            adapter = this@HomeActivity.adapter
        }
        swipeRefresh.setOnRefreshListener { loadItems(force = true) }
        searchInput.doAfterTextChanged { applyItemFilter() }

        val cats = listOf(
            "all" to getString(R.string.cat_all),
            "fav" to "★",
            ItemData.TYPE_LOGIN to getString(R.string.cat_login),
            ItemData.TYPE_CARD to getString(R.string.cat_card),
            ItemData.TYPE_NOTE to getString(R.string.cat_note),
            ItemData.TYPE_IDENTITY to getString(R.string.cat_identity),
        )
        for ((key, label) in cats) {
            val chip = Chip(this).apply {
                text = label
                isCheckable = true
                isChecked = key == "all"
                tag = key
            }
            chipGroup.addView(chip)
        }
        chipGroup.setOnCheckedStateChangeListener { group, checkedIds ->
            val checked = checkedIds.firstOrNull()?.let { group.findViewById<Chip>(it)?.tag as? String }
            selectedCategory = checked ?: "all"
            if (selectedCategory == "all") selectedVaultId = null
            if (currentTabId == R.id.nav_items) {
                toolbar.title = selectedVaultId?.let { App.from(this).session.findVault(it)?.name }
                    ?: getString(R.string.app_name)
            }
            applyItemFilter()
        }
    }

    private fun setupVaultsTab() {
        vaultsContainer = findViewById(R.id.vaults_container)
    }

    private fun setupGeneratorTab() {
        genOutput = findViewById(R.id.gen_output)
        genStrength = findViewById(R.id.gen_strength)
        genLenLabel = findViewById(R.id.gen_len_label)
        genLenSeek = findViewById(R.id.gen_len_seek)
        genUpper = findViewById(R.id.gen_upper)
        genLower = findViewById(R.id.gen_lower)
        genDigits = findViewById(R.id.gen_digits)
        genSymbols = findViewById(R.id.gen_symbols)
        genPhraseMode = findViewById(R.id.gen_phrase_mode)
        genPwOpts = findViewById(R.id.gen_pw_opts)

        genLenSeek.max = 56 // 8..64
        genLenSeek.progress = 12 // 20
        genLenSeek.setOnSeekBarChangeListener(object : SeekBar.OnSeekBarChangeListener {
            override fun onProgressChanged(sb: SeekBar?, p: Int, fromUser: Boolean) = regeneratePassword()
            override fun onStartTrackingTouch(sb: SeekBar?) {}
            override fun onStopTrackingTouch(sb: SeekBar?) {}
        })
        val onToggle = { _: View ->
            if (!genUpper.isChecked && !genLower.isChecked && !genDigits.isChecked && !genSymbols.isChecked) {
                genLower.isChecked = true
            }
            regeneratePassword()
        }
        listOf(genUpper, genLower, genDigits, genSymbols).forEach { it.setOnClickListener(onToggle) }
        genPhraseMode.setOnClickListener {
            genPwOpts.visibility = if (genPhraseMode.isChecked) View.GONE else View.VISIBLE
            regeneratePassword()
        }
        findViewById<Button>(R.id.gen_regen_btn).setOnClickListener { regeneratePassword() }
        findViewById<Button>(R.id.gen_copy_btn).setOnClickListener {
            ClipboardX.copy(this, getString(R.string.field_password), genOutput.text.toString(), sensitive = true)
            Toast.makeText(this, R.string.copied_sensitive, Toast.LENGTH_SHORT).show()
        }
    }

    private fun regeneratePassword() {
        val pw = if (genPhraseMode.isChecked) {
            val words = ((genLenSeek.progress / 7) + 3).coerceIn(3, 10)
            genLenLabel.text = getString(R.string.gen_words_fmt, words)
            PasswordGenerator.generatePassphrase(words = words)
        } else {
            val len = genLenSeek.progress + 8
            genLenLabel.text = getString(R.string.gen_len_fmt, len)
            PasswordGenerator.generate(
                length = len,
                lowercase = genLower.isChecked,
                uppercase = genUpper.isChecked,
                digits = genDigits.isChecked,
                symbols = genSymbols.isChecked,
            )
        }
        genOutput.text = pw
        val st = PasswordStrength.evaluate(pw)
        genStrength.text = "${strengthLabel(st.score)} · ${st.bits} bits"
    }

    private fun setupSecurityTab() {
        auditSummary = findViewById(R.id.audit_summary)
        auditList = findViewById(R.id.audit_list)
    }

    private fun setupSettingsTab() {
        setAccountsContainer = findViewById(R.id.set_accounts_container)
        setBioSwitch = findViewById(R.id.set_biometric)
        setAutoTotp = findViewById(R.id.set_autototp)
        setAutoLockBtn = findViewById(R.id.set_autolock_btn)

        findViewById<Button>(R.id.set_integrations_btn).setOnClickListener {
            startActivity(Intent(this, IntegrationKeysActivity::class.java))
        }
        findViewById<Button>(R.id.set_add_account_btn).setOnClickListener {
            startActivity(Intent(this, LinkActivity::class.java))
        }

        setBioSwitch.setOnCheckedChangeListener { _, isChecked ->
            if (suppressBioToggle) return@setOnCheckedChangeListener
            val app = App.from(this)
            val acct = app.store.activeAccount() ?: run { setBioCheckedSilent(false); return@setOnCheckedChangeListener }
            if (!isChecked) {
                app.store.clearBiometric(acct.storageKey)
                return@setOnCheckedChangeListener
            }
            val derived = app.session.get(acct.id)?.derivedKey
            if (derived == null || !BiometricGate.availableStrong(this)) {
                setBioCheckedSilent(false)
                return@setOnCheckedChangeListener
            }
            val cipher = runCatching { BiometricKeyStore.encryptCipher(acct.storageKey) }.getOrNull()
            if (cipher == null) {
                setBioCheckedSilent(false)
                Toast.makeText(this, R.string.error_generic, Toast.LENGTH_SHORT).show()
                return@setOnCheckedChangeListener
            }
            BiometricGate.authenticateCrypto(
                this,
                getString(R.string.menu_biometric),
                acct.email,
                getString(android.R.string.cancel),
                cipher,
                onSuccess = { authed ->
                    val wrapped = runCatching { BiometricKeyStore.wrap(authed, derived) }.getOrNull()
                    if (wrapped != null) app.store.setBiometricKeyBlob(acct.storageKey, wrapped)
                    else setBioCheckedSilent(false)
                },
                onCancelOrFail = { setBioCheckedSilent(false) },
            )
        }

        setAutoTotp.setOnCheckedChangeListener { _, isChecked ->
            App.from(this).store.autoCopyTotp = isChecked
        }

        setAutoLockBtn.setOnClickListener {
            val options = intArrayOf(1, 5, 15, 30, 60, 0)
            val labels = options.map { autoLockLabel(it) }.toTypedArray()
            AlertDialog.Builder(this)
                .setTitle(R.string.set_autolock)
                .setItems(labels) { _, which ->
                    App.from(this).store.autoLockMinutes = options[which]
                    renderSettings()
                }
                .show()
        }

        findViewById<Button>(R.id.set_autofill_btn).setOnClickListener {
            runCatching {
                val intent = Intent(Settings.ACTION_REQUEST_SET_AUTOFILL_SERVICE, Uri.parse("package:$packageName"))
                startActivity(intent)
            }.onFailure {
                startActivity(Intent(Settings.ACTION_SETTINGS))
            }
        }
        findViewById<Button>(R.id.set_sync_btn).setOnClickListener {
            loadItems(force = true)
            Toast.makeText(this, R.string.menu_refresh, Toast.LENGTH_SHORT).show()
        }
        findViewById<Button>(R.id.set_unlink_btn).setOnClickListener { confirmUnlink() }
    }

    private fun setBioCheckedSilent(checked: Boolean) {
        suppressBioToggle = true
        setBioSwitch.isChecked = checked
        suppressBioToggle = false
    }

    private fun renderSettings() {
        val app = App.from(this)
        setAccountsContainer.removeAllViews()
        val accounts = app.store.loadAccounts()
        for (acct in accounts) {
            val isOpen = app.session.isUnlocked(acct.id)
            val isSel = app.store.selectedAccountId == acct.id
            val row = layoutInflater.inflate(R.layout.row_item, setAccountsContainer, false)
            row.findViewById<TextView>(R.id.row_initial).text = acct.email.take(1).uppercase()
            row.findViewById<TextView>(R.id.row_title).text = (if (isSel) "✓ " else "") + acct.email
            row.findViewById<TextView>(R.id.row_subtitle).text =
                "${acct.hostLabel} · ${getString(if (isOpen) R.string.acct_open else R.string.acct_locked)}"
            row.findViewById<View>(R.id.row_favorite).visibility = View.GONE
            row.setOnClickListener {
                app.store.selectedAccountId = acct.id
                handleAccountChanged()
            }
            row.setOnLongClickListener {
                confirmUnlinkAccount(acct)
                true
            }
            setAccountsContainer.addView(row)
        }
        val active = app.store.activeAccount()
        val strong = BiometricGate.availableStrong(this) && active != null && app.session.isUnlocked(active.id)
        setBioSwitch.visibility = if (strong) View.VISIBLE else View.GONE
        if (active != null) {
            setBioSwitch.text = if (accounts.size > 1) "${getString(R.string.menu_biometric)} (${active.email})" else getString(R.string.menu_biometric)
            setBioCheckedSilent(app.store.isBiometricEnabled(active.storageKey))
        }
        setAutoTotp.isChecked = app.store.autoCopyTotp
        setAutoLockBtn.text = "${getString(R.string.set_autolock)}: ${autoLockLabel(app.store.autoLockMinutes)}"
    }

    private fun loadItems(force: Boolean) {
        val app = App.from(this)
        swipeRefresh.isRefreshing = true
        Bg.submit(work = { app.repo.loadAllUnlocked(force) }) { result ->
            swipeRefresh.isRefreshing = false
            result.fold(
                onSuccess = {
                    if (!app.store.isLinked || !app.session.isSelectionUnlocked(app.store)) {
                        startActivity(Intent(this, RouterActivity::class.java))
                        finish()
                    } else {
                        refreshUI()
                    }
                },
                onFailure = { e ->
                    if (app.session.visibleItems(app.store).isEmpty()) {
                        emptyText.visibility = View.VISIBLE
                        emptyText.text = e.message ?: getString(R.string.error_generic)
                    }
                },
            )
        }
    }

    private fun refreshUI() {
        applyItemFilter()
        renderVaults()
        if (currentTabId == R.id.nav_security) renderAudit()
        if (currentTabId == R.id.nav_settings) renderSettings()
    }

    private fun applyItemFilter() {
        val app = App.from(this)
        val all = app.session.visibleItems(app.store)
        adapter.showAccountEmail = app.session.isShowingAll(app.store)
        val filtered = all.filter { it ->
            if (selectedVaultId != null && it.vaultId != selectedVaultId) return@filter false
            when (selectedCategory) {
                "fav" -> it.data.favorite
                ItemData.TYPE_LOGIN, ItemData.TYPE_CARD, ItemData.TYPE_NOTE, ItemData.TYPE_IDENTITY ->
                    it.data.type == selectedCategory
                else -> true
            }
        }
        adapter.submit(filtered)
        adapter.filter(searchInput.text?.toString().orEmpty())
        emptyText.visibility = if (adapter.itemCount == 0) View.VISIBLE else View.GONE
        emptyText.text = getString(R.string.home_empty)
    }

    private fun renderVaults() {
        vaultsContainer.removeAllViews()
        val app = App.from(this)
        val showAll = app.session.isShowingAll(app.store)
        val allItems = app.session.visibleItems(app.store)
        for (v in app.session.visibleVaults(app.store)) {
            val count = allItems.count { it.vaultId == v.id }
            val row = layoutInflater.inflate(R.layout.row_item, vaultsContainer, false)
            row.findViewById<TextView>(R.id.row_initial).text = if (v.isShared) "👥" else "🔒"
            row.findViewById<TextView>(R.id.row_title).text = v.name
            row.findViewById<TextView>(R.id.row_subtitle).text =
                "$count ${getString(R.string.items_label)}" +
                    (if (v.isShared) " · ${getString(R.string.shared_label)}" else "") +
                    (if (showAll) " · ${v.accountEmail}" else "")
            row.findViewById<View>(R.id.row_favorite).visibility = View.GONE
            row.setOnClickListener {
                selectedVaultId = v.id
                selectedCategory = "all"
                findViewById<BottomNavigationView>(R.id.home_bottom_nav).selectedItemId = R.id.nav_items
                toolbar.title = v.name
                applyItemFilter()
            }
            vaultsContainer.addView(row)
        }
    }

    private fun renderAudit() {
        val app = App.from(this)
        val items = app.session.visibleItems(app.store)
        val report = SecurityAuditReport.analyze(items.map { it.itemId to it.data })
        auditSummary.text = getString(R.string.audit_summary_fmt, report.weakIds.size, report.reusedIds.size, report.noTotpIds.size)
        auditList.removeAllViews()
        val byId = items.associateBy { it.itemId }
        fun addGroup(titleRes: Int, ids: List<String>) {
            if (ids.isEmpty()) return
            val header = TextView(this).apply {
                text = getString(titleRes).uppercase()
                textSize = 12f
                setTextColor(getColor(R.color.mp_muted))
                setPadding(48, 32, 48, 8)
            }
            auditList.addView(header)
            for (id in ids) {
                val it = byId[id] ?: continue
                val row = layoutInflater.inflate(R.layout.row_item, auditList, false)
                row.findViewById<TextView>(R.id.row_initial).text = it.data.title.take(1).uppercase()
                row.findViewById<TextView>(R.id.row_title).text = it.data.title
                row.findViewById<TextView>(R.id.row_subtitle).text = it.data.username
                row.findViewById<View>(R.id.row_favorite).visibility = View.GONE
                row.setOnClickListener { _ -> openDetail(it.itemId) }
                auditList.addView(row)
            }
        }
        addGroup(R.string.audit_weak, report.weakIds)
        addGroup(R.string.audit_reused, report.reusedIds)
        addGroup(R.string.audit_no_totp, report.noTotpIds)
    }

    private fun promptNewVault() {
        val app = App.from(this)
        val acct = app.store.activeAccount() ?: return
        val input = EditText(this).apply { hint = getString(R.string.vault_name_hint) }
        AlertDialog.Builder(this)
            .setTitle(R.string.new_vault)
            .setView(input)
            .setPositiveButton(R.string.create) { _, _ ->
                val name = input.text.toString().trim()
                if (name.isNotEmpty()) {
                    Bg.submit(work = { app.repo.createVault(name, acct) }) { res ->
                        res.onSuccess { refreshUI() }
                            .onFailure { Toast.makeText(this, it.message ?: getString(R.string.error_generic), Toast.LENGTH_SHORT).show() }
                    }
                }
            }
            .setNegativeButton(android.R.string.cancel, null)
            .show()
    }

    private fun openDetail(itemId: String) {
        startActivity(Intent(this, ItemDetailActivity::class.java).putExtra(ItemDetailActivity.EXTRA_ITEM_ID, itemId))
    }

    private fun confirmUnlink() {
        val acct = App.from(this).store.activeAccount() ?: return
        confirmUnlinkAccount(acct)
    }

    private fun confirmUnlinkAccount(acct: com.maspassword.app.LinkedAccount) {
        AlertDialog.Builder(this)
            .setTitle(R.string.unlink_title)
            .setMessage("${acct.email}\n\n${getString(R.string.unlink_message)}")
            .setPositiveButton(R.string.unlink_confirm) { _, _ ->
                Bg.submit(work = { App.from(this).repo.unlink(acct) }) { handleAccountChanged() }
            }
            .setNegativeButton(android.R.string.cancel, null)
            .show()
    }

    override fun onCreateOptionsMenu(menu: Menu): Boolean {
        menuInflater.inflate(R.menu.menu_home, menu)
        return true
    }

    override fun onOptionsItemSelected(item: MenuItem): Boolean {
        return when (item.itemId) {
            R.id.action_accounts -> { AccountSwitcher.show(this) { handleAccountChanged() }; true }
            R.id.action_refresh -> { loadItems(force = true); true }
            R.id.action_lock -> {
                App.from(this).session.lockAll()
                startActivity(Intent(this, UnlockActivity::class.java))
                finish()
                true
            }
            else -> super.onOptionsItemSelected(item)
        }
    }

    private fun strengthLabel(score: Int): String = when (score) {
        0 -> getString(R.string.str_0)
        1 -> getString(R.string.str_1)
        2 -> getString(R.string.str_2)
        3 -> getString(R.string.str_3)
        else -> getString(R.string.str_4)
    }

    private fun autoLockLabel(minutes: Int): String = when (minutes) {
        0 -> getString(R.string.never)
        60 -> "1 h"
        else -> "$minutes min"
    }
}
