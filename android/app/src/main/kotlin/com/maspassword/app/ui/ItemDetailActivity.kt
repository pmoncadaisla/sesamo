package com.maspassword.app.ui

import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.text.method.PasswordTransformationMethod
import android.view.Menu
import android.view.MenuItem
import android.view.View
import android.widget.ImageButton
import android.widget.LinearLayout
import android.widget.ProgressBar
import android.widget.TextView
import android.widget.Toast
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import androidx.appcompat.widget.Toolbar
import com.maspassword.app.App
import com.maspassword.app.Bg
import com.maspassword.app.R
import com.maspassword.app.Session
import com.maspassword.core.ItemData
import com.maspassword.core.PasswordStrength
import com.maspassword.core.Totp

/**
 * Full item detail for all 4 types (login, card, note, identity), live TOTP,
 * password reveal & strength, passkey metadata, custom fields, tags, edit & delete.
 */
class ItemDetailActivity : AppCompatActivity() {

    companion object {
        const val EXTRA_ITEM_ID = "item_id"
    }

    private val totpHandler = Handler(Looper.getMainLooper())
    private var totpTick: Runnable? = null
    private var itemId: String = ""
    private var item: Session.DecryptedItem? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        itemId = intent.getStringExtra(EXTRA_ITEM_ID).orEmpty()
        setContentView(R.layout.activity_item_detail)
        val toolbar = findViewById<Toolbar>(R.id.detail_toolbar)
        setSupportActionBar(toolbar)
        supportActionBar?.setDisplayHomeAsUpEnabled(true)
        toolbar.setNavigationOnClickListener { finish() }
    }

    override fun onStart() {
        super.onStart()
        val app = App.from(this)
        val found = app.session.findItem(itemId)
        if (!app.session.anyUnlocked || found == null) {
            finish()
            return
        }
        item = found
        render(found)
        if (found.data.totpSecret.isNotBlank()) startTotpTicker(found.data.totpSecret)
    }

    override fun onStop() {
        super.onStop()
        totpTick?.let { totpHandler.removeCallbacks(it) }
        totpTick = null
    }

    private fun render(item: Session.DecryptedItem) {
        val d = item.data
        findViewById<TextView>(R.id.detail_title).text = d.title.ifBlank { getString(R.string.item_untitled) }
        val vaultLabel = if (App.from(this).store.hasMultipleAccounts) "${item.vaultName} · ${item.accountEmail}" else item.vaultName
        findViewById<TextView>(R.id.detail_vault).text = getString(R.string.detail_vault, vaultLabel, typeLabel(d.type))

        val container = findViewById<LinearLayout>(R.id.detail_dynamic_fields)
        container.removeAllViews()

        fun addField(label: String, value: String, sensitive: Boolean = false, auditField: String? = null, openUrl: Boolean = false) {
            if (value.isBlank()) return
            val row = layoutInflater.inflate(R.layout.row_custom_field, container, false)
            row.findViewById<TextView>(R.id.cf_label).text = label
            val v = row.findViewById<TextView>(R.id.cf_value)
            v.text = value
            if (sensitive) {
                v.transformationMethod = PasswordTransformationMethod.getInstance()
                v.setOnClickListener {
                    val reveal = v.transformationMethod != null
                    v.transformationMethod = if (reveal) null else PasswordTransformationMethod.getInstance()
                    if (reveal && auditField != null) {
                        Bg.submit(work = { App.from(this).repo.reportAudit(item.accountId, "item.secret_viewed", item.vaultId, item.itemId, auditField) }) {}
                    }
                }
            } else if (openUrl) {
                v.setTextColor(getColor(R.color.mp_primary))
                v.setOnClickListener {
                    val target = if (value.startsWith("http://") || value.startsWith("https://")) value else "https://$value"
                    runCatching { startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(target))) }
                }
            }
            row.findViewById<ImageButton>(R.id.cf_copy).setOnClickListener {
                ClipboardX.copy(this, label, value, sensitive)
                toast(if (sensitive) R.string.copied_sensitive else R.string.copied)
                if (sensitive && auditField != null) {
                    Bg.submit(work = { App.from(this).repo.reportAudit(item.accountId, "item.secret_copied", item.vaultId, item.itemId, auditField) }) {}
                }
            }
            container.addView(row)
        }

        if (d.isCard) {
            addField(getString(R.string.card_brand), d.cardBrand)
            addField(getString(R.string.card_holder), d.cardHolder)
            addField(getString(R.string.card_number), d.cardNumber, sensitive = true, auditField = "card_number")
            addField(getString(R.string.card_exp), d.cardExp)
            addField(getString(R.string.card_cvv), d.cardCvv, sensitive = true, auditField = "card_cvv")
            addField(getString(R.string.card_pin), d.cardPin, sensitive = true, auditField = "card_pin")
        } else if (d.isIdentity) {
            addField(getString(R.string.id_fullname), d.idFullname)
            addField(getString(R.string.id_email), d.idEmail)
            addField(getString(R.string.id_phone), d.idPhone)
            addField(getString(R.string.id_company), d.idCompany)
            addField(getString(R.string.id_address), d.idAddress)
        } else {
            addField(getString(R.string.field_username), d.username)
            if (d.password.isNotBlank()) {
                val st = PasswordStrength.evaluate(d.password)
                val label = "${getString(R.string.field_password)} · ${st.bits} bits"
                addField(label, d.password, sensitive = true, auditField = "password")
            }
            addField(getString(R.string.field_url), d.url, openUrl = true)
        }

        d.passkey?.let { pk ->
            val desc = listOf(pk.rpId, pk.userName).filter { it.isNotBlank() }.joinToString(" · ")
            addField("Passkey", desc)
        }
        for (cf in d.customFields) {
            addField(cf.label.ifBlank { getString(R.string.field_custom) }, cf.value, sensitive = cf.hidden, auditField = "custom")
        }
        if (d.notes.isNotBlank()) addField(getString(R.string.field_notes), d.notes)
        if (d.tags.isNotEmpty()) addField(getString(R.string.field_tags), d.tags.joinToString("  ") { "#$it" })
        if (d.attachments.isNotEmpty()) {
            addField(getString(R.string.field_attachments), d.attachments.joinToString("\n") { "${it.name} (${it.size} B)" })
        }

        val totpRow = findViewById<View>(R.id.detail_totp_row)
        if (d.totpSecret.isBlank()) {
            totpRow.visibility = View.GONE
        } else {
            totpRow.visibility = View.VISIBLE
            findViewById<TextView>(R.id.detail_totp_code).setOnClickListener {
                runCatching { Totp.generate(d.totpSecret) }.onSuccess {
                    ClipboardX.copy(this, getString(R.string.field_totp), it.code, sensitive = true)
                    toast(R.string.copied_sensitive)
                }
            }
        }
    }

    private fun startTotpTicker(secret: String) {
        val codeView = findViewById<TextView>(R.id.detail_totp_code)
        val remainView = findViewById<TextView>(R.id.detail_totp_remaining)
        val bar = findViewById<ProgressBar>(R.id.detail_totp_progress)
        bar.max = Totp.DEFAULT_PERIOD_SECONDS
        val tick = object : Runnable {
            override fun run() {
                runCatching { Totp.generate(secret) }.fold(
                    onSuccess = { c ->
                        codeView.text = if (c.code.length == 6) "${c.code.take(3)} ${c.code.drop(3)}" else c.code
                        remainView.text = getString(R.string.totp_remaining, c.remainingSeconds)
                        bar.progress = c.remainingSeconds
                    },
                    onFailure = {
                        codeView.text = getString(R.string.totp_invalid)
                        remainView.text = ""
                    },
                )
                totpHandler.postDelayed(this, 1000)
            }
        }
        totpTick = tick
        tick.run()
    }

    override fun onCreateOptionsMenu(menu: Menu): Boolean {
        menu.add(0, 1, 0, R.string.edit).setShowAsAction(MenuItem.SHOW_AS_ACTION_IF_ROOM)
        menu.add(0, 2, 1, R.string.delete).setShowAsAction(MenuItem.SHOW_AS_ACTION_NEVER)
        return true
    }

    override fun onOptionsItemSelected(menuItem: MenuItem): Boolean {
        val cur = item ?: return false
        return when (menuItem.itemId) {
            1 -> {
                startActivity(Intent(this, ItemEditActivity::class.java).putExtra(ItemEditActivity.EXTRA_ITEM_ID, cur.itemId))
                true
            }
            2 -> {
                AlertDialog.Builder(this)
                    .setTitle(getString(R.string.delete_confirm_title, cur.data.title))
                    .setPositiveButton(R.string.delete) { _, _ ->
                        Bg.submit(work = { App.from(this).repo.deleteItem(cur) }) { res ->
                            res.onSuccess { finish() }
                                .onFailure { Toast.makeText(this, it.message ?: getString(R.string.error_generic), Toast.LENGTH_SHORT).show() }
                        }
                    }
                    .setNegativeButton(android.R.string.cancel, null)
                    .show()
                true
            }
            else -> super.onOptionsItemSelected(menuItem)
        }
    }

    private fun typeLabel(type: String): String = when (type) {
        "card" -> getString(R.string.type_card)
        "note" -> getString(R.string.type_note)
        "identity" -> getString(R.string.type_identity)
        ItemData.TYPE_API_KEY -> getString(R.string.type_api_key)
        in ItemData.KIND_TYPES -> getString(R.string.type_other)
        else -> getString(R.string.type_login)
    }

    private fun toast(resId: Int) = Toast.makeText(this, resId, Toast.LENGTH_SHORT).show()
}
