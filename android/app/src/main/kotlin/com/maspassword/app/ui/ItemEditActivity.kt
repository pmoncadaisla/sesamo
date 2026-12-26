package com.maspassword.app.ui

import android.os.Bundle
import android.view.View
import android.widget.ArrayAdapter
import android.widget.Button
import android.widget.CheckBox
import android.widget.EditText
import android.widget.Spinner
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import androidx.appcompat.widget.Toolbar
import com.maspassword.app.App
import com.maspassword.app.Bg
import com.maspassword.app.R
import com.maspassword.app.Session
import com.maspassword.core.ItemData
import com.maspassword.core.PasswordGenerator

class ItemEditActivity : AppCompatActivity() {

    companion object {
        const val EXTRA_ITEM_ID = "item_id"
        const val EXTRA_VAULT_ID = "vault_id"
    }

    private var existing: Session.DecryptedItem? = null
    private var vaults: List<Session.UnlockedVault> = emptyList()

    private lateinit var typeSpinner: Spinner
    private lateinit var vaultSpinner: Spinner
    private lateinit var titleInput: EditText
    private lateinit var favCheck: CheckBox
    private lateinit var loginGroup: View
    private lateinit var cardGroup: View
    private lateinit var idGroup: View

    private lateinit var userInput: EditText
    private lateinit var pwInput: EditText
    private lateinit var urlInput: EditText
    private lateinit var totpInput: EditText
    private lateinit var cardHolderInput: EditText
    private lateinit var cardNumberInput: EditText
    private lateinit var cardBrandInput: EditText
    private lateinit var cardExpInput: EditText
    private lateinit var cardCvvInput: EditText
    private lateinit var cardPinInput: EditText
    private lateinit var idNameInput: EditText
    private lateinit var idEmailInput: EditText
    private lateinit var idPhoneInput: EditText
    private lateinit var idCompanyInput: EditText
    private lateinit var idAddressInput: EditText
    private lateinit var notesInput: EditText
    private lateinit var tagsInput: EditText
    private lateinit var saveBtn: Button

    private val typeKeys = mutableListOf(ItemData.TYPE_LOGIN, ItemData.TYPE_CARD, ItemData.TYPE_NOTE, ItemData.TYPE_IDENTITY)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val app = App.from(this)
        if (!app.session.anyUnlocked) { finish(); return }

        setContentView(R.layout.activity_item_edit)
        val toolbar = findViewById<Toolbar>(R.id.edit_toolbar)
        setSupportActionBar(toolbar)
        supportActionBar?.setDisplayHomeAsUpEnabled(true)
        toolbar.setNavigationOnClickListener { finish() }

        typeSpinner = findViewById(R.id.edit_type)
        vaultSpinner = findViewById(R.id.edit_vault)
        titleInput = findViewById(R.id.edit_title)
        favCheck = findViewById(R.id.edit_favorite)
        loginGroup = findViewById(R.id.edit_group_login)
        cardGroup = findViewById(R.id.edit_group_card)
        idGroup = findViewById(R.id.edit_group_identity)
        userInput = findViewById(R.id.edit_username)
        pwInput = findViewById(R.id.edit_password)
        urlInput = findViewById(R.id.edit_url)
        totpInput = findViewById(R.id.edit_totp)
        cardHolderInput = findViewById(R.id.edit_card_holder)
        cardNumberInput = findViewById(R.id.edit_card_number)
        cardBrandInput = findViewById(R.id.edit_card_brand)
        cardExpInput = findViewById(R.id.edit_card_exp)
        cardCvvInput = findViewById(R.id.edit_card_cvv)
        cardPinInput = findViewById(R.id.edit_card_pin)
        idNameInput = findViewById(R.id.edit_id_fullname)
        idEmailInput = findViewById(R.id.edit_id_email)
        idPhoneInput = findViewById(R.id.edit_id_phone)
        idCompanyInput = findViewById(R.id.edit_id_company)
        idAddressInput = findViewById(R.id.edit_id_address)
        notesInput = findViewById(R.id.edit_notes)
        tagsInput = findViewById(R.id.edit_tags)
        saveBtn = findViewById(R.id.edit_save_btn)

        existing = intent.getStringExtra(EXTRA_ITEM_ID)?.let { app.session.findItem(it) }
        val typeLabels = mutableListOf(
            getString(R.string.type_login),
            getString(R.string.type_card),
            getString(R.string.type_note),
            getString(R.string.type_identity),
        )
        // The data of the other types is in custom fields, which this form does
        // not edit: they cannot be created here, but editing one keeps its type.
        existing?.data?.type?.takeIf { it in ItemData.KIND_TYPES }?.let {
            typeKeys.add(it)
            typeLabels.add(getString(if (it == ItemData.TYPE_API_KEY) R.string.type_api_key else R.string.type_other))
        }
        typeSpinner.adapter = ArrayAdapter(this, android.R.layout.simple_spinner_dropdown_item, typeLabels)
        typeSpinner.onItemSelectedListener = object : android.widget.AdapterView.OnItemSelectedListener {
            override fun onItemSelected(parent: android.widget.AdapterView<*>?, view: View?, pos: Int, id: Long) =
                updateGroups(typeKeys[pos])
            override fun onNothingSelected(parent: android.widget.AdapterView<*>?) {}
        }

        vaults = app.session.visibleVaults(app.store)
        val multiAcct = app.store.hasMultipleAccounts
        vaultSpinner.adapter = ArrayAdapter(
            this,
            android.R.layout.simple_spinner_dropdown_item,
            vaults.map { v -> if (multiAcct) "${v.name} · ${v.accountEmail}" else v.name },
        )

        val cur = existing
        if (cur != null) {
            supportActionBar?.title = getString(R.string.edit)
            typeSpinner.isEnabled = false
            vaultSpinner.isEnabled = false
            val d = cur.data
            typeSpinner.setSelection(typeKeys.indexOf(d.type).coerceAtLeast(0))
            vaultSpinner.setSelection(vaults.indexOfFirst { it.id == cur.vaultId }.coerceAtLeast(0))
            titleInput.setText(d.title)
            favCheck.isChecked = d.favorite
            userInput.setText(d.username)
            pwInput.setText(d.password)
            urlInput.setText(d.url)
            totpInput.setText(d.totpSecret)
            cardHolderInput.setText(d.cardHolder)
            cardNumberInput.setText(d.cardNumber)
            cardBrandInput.setText(d.cardBrand)
            cardExpInput.setText(d.cardExp)
            cardCvvInput.setText(d.cardCvv)
            cardPinInput.setText(d.cardPin)
            idNameInput.setText(d.idFullname)
            idEmailInput.setText(d.idEmail)
            idPhoneInput.setText(d.idPhone)
            idCompanyInput.setText(d.idCompany)
            idAddressInput.setText(d.idAddress)
            notesInput.setText(d.notes)
            tagsInput.setText(d.tags.joinToString(", "))
            updateGroups(d.type)
        } else {
            supportActionBar?.title = getString(R.string.new_item)
            val defVault = intent.getStringExtra(EXTRA_VAULT_ID)
            val idx = vaults.indexOfFirst { it.id == defVault }.takeIf { it >= 0 }
                ?: vaults.indexOfFirst { !it.isShared }.coerceAtLeast(0)
            if (vaults.isNotEmpty()) vaultSpinner.setSelection(idx)
            updateGroups(ItemData.TYPE_LOGIN)
        }

        findViewById<Button>(R.id.edit_gen_btn).setOnClickListener {
            pwInput.setText(PasswordGenerator.generate(length = 20))
        }
        saveBtn.setOnClickListener { save() }
    }

    private fun updateGroups(type: String) {
        loginGroup.visibility = if (type == ItemData.TYPE_LOGIN) View.VISIBLE else View.GONE
        cardGroup.visibility = if (type == ItemData.TYPE_CARD) View.VISIBLE else View.GONE
        idGroup.visibility = if (type == ItemData.TYPE_IDENTITY) View.VISIBLE else View.GONE
    }

    private fun save() {
        val title = titleInput.text.toString().trim()
        if (title.isEmpty()) {
            titleInput.error = getString(R.string.error_title_required)
            return
        }
        val type = typeKeys[typeSpinner.selectedItemPosition]
        val tags = tagsInput.text.toString().split(',').map { it.trim() }.filter { it.isNotEmpty() }
        val base = existing?.data ?: ItemData()
        val data = base.copy(
            type = type,
            title = title,
            favorite = favCheck.isChecked,
            username = userInput.text.toString().trim(),
            password = pwInput.text.toString(),
            url = urlInput.text.toString().trim(),
            totpSecret = totpInput.text.toString().trim(),
            cardHolder = cardHolderInput.text.toString().trim(),
            cardNumber = cardNumberInput.text.toString().trim(),
            cardBrand = cardBrandInput.text.toString().trim(),
            cardExp = cardExpInput.text.toString().trim(),
            cardCvv = cardCvvInput.text.toString().trim(),
            cardPin = cardPinInput.text.toString().trim(),
            idFullname = idNameInput.text.toString().trim(),
            idEmail = idEmailInput.text.toString().trim(),
            idPhone = idPhoneInput.text.toString().trim(),
            idCompany = idCompanyInput.text.toString().trim(),
            idAddress = idAddressInput.text.toString().trim(),
            notes = notesInput.text.toString(),
            tags = tags,
        )
        val app = App.from(this)
        saveBtn.isEnabled = false
        val cur = existing
        Bg.submit(work = {
            if (cur != null) app.repo.updateItem(cur, data)
            else app.repo.createItem(vaults[vaultSpinner.selectedItemPosition].id, data)
        }) { res ->
            saveBtn.isEnabled = true
            res.fold(
                onSuccess = { finish() },
                onFailure = { Toast.makeText(this, it.message ?: getString(R.string.error_generic), Toast.LENGTH_SHORT).show() },
            )
        }
    }
}
