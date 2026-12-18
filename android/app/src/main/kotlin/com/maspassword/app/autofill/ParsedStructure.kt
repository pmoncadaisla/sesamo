package com.maspassword.app.autofill

import android.app.assist.AssistStructure
import android.text.InputType
import android.view.View
import android.view.autofill.AutofillId

/**
 * Deterministic single-pass parse of an autofill [AssistStructure]: detects
 * username, password, OTP and credit-card fields plus the browser-reported
 * `webDomain` (never text scraped from the page).
 */
class ParsedStructure private constructor(
    val usernameId: AutofillId?,
    val passwordId: AutofillId?,
    val usernameValue: String,
    val passwordValue: String,
    val cardNumberId: AutofillId?,
    val cardHolderId: AutofillId?,
    val cardExpId: AutofillId?,
    val cardCvvId: AutofillId?,
    val webDomain: String?,
    val packageName: String?,
) {
    val hasLoginFields: Boolean get() = usernameId != null || passwordId != null
    val hasCardFields: Boolean get() = cardNumberId != null
    val hasFields: Boolean get() = hasLoginFields || hasCardFields

    val loginIds: Array<AutofillId>
        get() = listOfNotNull(usernameId, passwordId).toTypedArray()

    val cardIds: Array<AutofillId>
        get() = listOfNotNull(cardNumberId, cardHolderId, cardExpId, cardCvvId).toTypedArray()

    val autofillIds: Array<AutofillId>
        get() = if (hasLoginFields) loginIds else cardIds

    companion object {
        private val PASSWORD_NAME_RE = Regex("pass|pwd|contrase", RegexOption.IGNORE_CASE)
        private val USERNAME_NAME_RE = Regex("user|email|login|correo|usuario|mail|account", RegexOption.IGNORE_CASE)
        private val CARD_NUM_RE = Regex("card.?num|cc.?num|credit.?card|tarjeta", RegexOption.IGNORE_CASE)
        private val CARD_HOLDER_RE = Regex("card.?holder|name.?on.?card|titular", RegexOption.IGNORE_CASE)
        private val CARD_EXP_RE = Regex("expir|caduc|cc.?exp", RegexOption.IGNORE_CASE)
        private val CARD_CVV_RE = Regex("cvv|cvc|csc|security.?code", RegexOption.IGNORE_CASE)

        private class Candidate(
            val id: AutofillId,
            val text: String,
            val isPasswordType: Boolean,
            val hints: List<String>,
            val names: String,
        )

        fun parse(structure: AssistStructure): ParsedStructure {
            val fields = ArrayList<Candidate>()
            var webDomain: String? = null
            val pkg = structure.activityComponent?.packageName

            fun visit(node: AssistStructure.ViewNode) {
                if (webDomain == null) {
                    node.webDomain?.takeIf { it.isNotBlank() }?.let { webDomain = it }
                }
                val id = node.autofillId
                if (id != null && node.autofillType == View.AUTOFILL_TYPE_TEXT &&
                    (node.visibility == View.VISIBLE || node.autofillValue?.textValue?.isNotEmpty() == true)
                ) {
                    val hints = node.autofillHints?.map { it.lowercase() } ?: emptyList()
                    val htmlName = node.htmlInfo?.attributes?.firstOrNull { it.first.equals("name", true) }?.second.orEmpty()
                    val htmlType = node.htmlInfo?.attributes?.firstOrNull { it.first.equals("type", true) }?.second.orEmpty()
                    val htmlAc = node.htmlInfo?.attributes?.firstOrNull { it.first.equals("autocomplete", true) }?.second.orEmpty()
                    val allHints = (hints + htmlAc.lowercase().split(' ').filter { it.isNotBlank() })
                    val names = "${node.idEntry.orEmpty()} ${node.hint.orEmpty()} $htmlName"
                    fields.add(
                        Candidate(
                            id = id,
                            text = node.autofillValue?.textValue?.toString().orEmpty(),
                            isPasswordType = isPasswordInputType(node.inputType) || htmlType.equals("password", true),
                            hints = allHints,
                            names = names,
                        ),
                    )
                }
                for (i in 0 until node.childCount) visit(node.getChildAt(i))
            }
            for (i in 0 until structure.windowNodeCount) {
                visit(structure.getWindowNodeAt(i).rootViewNode)
            }

            val cardNum = fields.firstOrNull { "creditcardnumber" in it.hints || "cc-number" in it.hints || CARD_NUM_RE.containsMatchIn(it.names) }
            val cardHolder = fields.firstOrNull { "cc-name" in it.hints || CARD_HOLDER_RE.containsMatchIn(it.names) }
            val cardExp = fields.firstOrNull { "creditcardexpirationdate" in it.hints || "cc-exp" in it.hints || CARD_EXP_RE.containsMatchIn(it.names) }
            val cardCvv = fields.firstOrNull { "creditcardsecuritycode" in it.hints || "cc-csc" in it.hints || CARD_CVV_RE.containsMatchIn(it.names) }

            val password = fields.firstOrNull {
                View.AUTOFILL_HINT_PASSWORD in it.hints || "current-password" in it.hints || "new-password" in it.hints
            } ?: fields.firstOrNull { it.isPasswordType }
                ?: fields.firstOrNull { PASSWORD_NAME_RE.containsMatchIn(it.names) && it.id != cardCvv?.id }

            val username = fields.firstOrNull {
                View.AUTOFILL_HINT_USERNAME in it.hints || View.AUTOFILL_HINT_EMAIL_ADDRESS in it.hints || "email" in it.hints
            } ?: password?.let { pw ->
                fields.takeWhile { it !== pw }.lastOrNull {
                    !it.isPasswordType && !PASSWORD_NAME_RE.containsMatchIn(it.names) && it.id != cardNum?.id
                }
            } ?: fields.firstOrNull {
                USERNAME_NAME_RE.containsMatchIn(it.names) && !it.isPasswordType && it.id != cardNum?.id
            }

            return ParsedStructure(
                usernameId = username?.id.takeIf { it != password?.id },
                passwordId = password?.id,
                usernameValue = username?.text.orEmpty(),
                passwordValue = password?.text.orEmpty(),
                cardNumberId = cardNum?.id,
                cardHolderId = cardHolder?.id,
                cardExpId = cardExp?.id,
                cardCvvId = cardCvv?.id,
                webDomain = webDomain,
                packageName = pkg,
            )
        }

        private fun isPasswordInputType(inputType: Int): Boolean {
            val clazz = inputType and InputType.TYPE_MASK_CLASS
            val variation = inputType and InputType.TYPE_MASK_VARIATION
            return when (clazz) {
                InputType.TYPE_CLASS_TEXT ->
                    variation == InputType.TYPE_TEXT_VARIATION_PASSWORD ||
                        variation == InputType.TYPE_TEXT_VARIATION_WEB_PASSWORD
                InputType.TYPE_CLASS_NUMBER ->
                    variation == InputType.TYPE_NUMBER_VARIATION_PASSWORD
                else -> false
            }
        }
    }
}
