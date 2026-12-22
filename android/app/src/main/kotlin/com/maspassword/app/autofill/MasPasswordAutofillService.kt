package com.maspassword.app.autofill

import android.annotation.SuppressLint
import android.app.PendingIntent
import android.content.Intent
import android.content.IntentSender
import android.graphics.drawable.Icon
import android.os.Build
import android.os.CancellationSignal
import android.service.autofill.AutofillService
import android.service.autofill.Dataset
import android.service.autofill.FillCallback
import android.service.autofill.FillRequest
import android.service.autofill.FillResponse
import android.service.autofill.InlinePresentation
import android.service.autofill.SaveCallback
import android.service.autofill.SaveInfo
import android.service.autofill.SaveRequest
import android.view.View
import android.widget.RemoteViews
import androidx.annotation.RequiresApi
import androidx.autofill.inline.v1.InlineSuggestionUi
import com.maspassword.app.App
import com.maspassword.app.Bg
import com.maspassword.app.R
import java.util.concurrent.atomic.AtomicInteger

/**
 * System autofill provider with:
 *  - Inline keyboard chips (Android 11+ / API 30+, Gboard & friends) + dropdown fallback.
 *  - Biometric unlock inside [AutofillAuthActivity] when Keystore biometric unlock is enabled.
 *  - Fail-closed eTLD+1 matching for logins, plus manual search picker and credit cards.
 *  - SaveInfo + [onSaveRequest] to save new/updated logins directly to the vault.
 */
class MasPasswordAutofillService : AutofillService() {

    private val requestCounter = AtomicInteger(1000)

    override fun onFillRequest(
        request: FillRequest,
        cancellationSignal: CancellationSignal,
        callback: FillCallback,
    ) {
        val app = application as App
        val structure = request.fillContexts.lastOrNull()?.structure ?: return callback.onSuccess(null)
        if (structure.activityComponent?.packageName == packageName) return callback.onSuccess(null)
        if (!app.store.isLinked) return callback.onSuccess(null)

        val parsed = ParsedStructure.parse(structure)
        if (!parsed.hasFields) return callback.onSuccess(null)

        val inlineSpecs = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            request.inlineSuggestionsRequest?.inlinePresentationSpecs ?: emptyList()
        } else emptyList()
        var inlineIdx = 0
        fun nextInline(title: String, subtitle: String?): InlinePresentation? {
            if (Build.VERSION.SDK_INT < Build.VERSION_CODES.R || inlineIdx >= inlineSpecs.size) return null
            val spec = inlineSpecs[inlineIdx++]
            return buildInlinePresentation(spec, title, subtitle)
        }

        val builder = FillResponse.Builder()
        attachSaveInfoIfApplicable(builder, parsed)

        if (!app.session.anyUnlocked) {
            val title = getString(R.string.autofill_unlock_title)
            val sub = app.store.activeAccount()?.email.orEmpty()
            val pres = presentation(title, sub)
            val sender = authIntent(AutofillAuthActivity.MODE_UNLOCK, parsed, itemId = null)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                val inline = nextInline(title, null)
                builder.setAuthentication(parsed.autofillIds, sender, pres, inline)
            } else {
                @Suppress("DEPRECATION")
                builder.setAuthentication(parsed.autofillIds, sender, pres)
            }
            return callback.onSuccess(builder.build())
        }

        if (parsed.hasLoginFields) {
            val matches = app.repo.matchesForDomain(parsed.webDomain)
            val multi = app.store.hasMultipleAccounts
            for (match in matches.take(MAX_DATASETS)) {
                val title = match.data.title.ifBlank { getString(R.string.item_untitled) }
                val sub = if (multi) listOf(match.data.username, match.accountEmail).filter { it.isNotBlank() }.joinToString(" · ") else match.data.username
                builder.addDataset(
                    makeDataset(
                        ids = parsed.loginIds,
                        title = title,
                        subtitle = sub,
                        inline = nextInline(title, sub.ifBlank { null }),
                        auth = authIntent(AutofillAuthActivity.MODE_CONFIRM, parsed, match.itemId),
                    ),
                )
            }
            // Always offer a manual search chip/row for apps or mismatched domains.
            val searchTitle = getString(R.string.autofill_search_title)
            val searchSub = if (matches.isEmpty()) getString(R.string.autofill_search_subtitle) else getString(R.string.app_name)
            builder.addDataset(
                makeDataset(
                    ids = parsed.loginIds,
                    title = searchTitle,
                    subtitle = searchSub,
                    inline = nextInline(searchTitle, null),
                    auth = authIntent(AutofillAuthActivity.MODE_PICK, parsed, itemId = null),
                ),
            )
            return callback.onSuccess(builder.build())
        }

        if (parsed.hasCardFields) {
            val cards = app.repo.cards()
            if (cards.isEmpty()) return callback.onSuccess(null)
            for (card in cards.take(MAX_DATASETS)) {
                val title = card.data.title.ifBlank { getString(R.string.type_card) }
                val sub = card.data.subtitle
                builder.addDataset(
                    makeDataset(
                        ids = parsed.cardIds,
                        title = title,
                        subtitle = sub,
                        inline = nextInline(title, card.data.cardLast4.takeIf { it.isNotEmpty() }?.let { "••$it" }),
                        auth = authIntent(AutofillAuthActivity.MODE_CONFIRM_CARD, parsed, card.itemId),
                    ),
                )
            }
            return callback.onSuccess(builder.build())
        }

        callback.onSuccess(null)
    }

    override fun onSaveRequest(request: SaveRequest, callback: SaveCallback) {
        val app = application as App
        val structure = request.fillContexts.lastOrNull()?.structure
        if (structure == null || !app.session.anyUnlocked) {
            callback.onFailure(getString(R.string.autofill_save_locked))
            return
        }
        val parsed = ParsedStructure.parse(structure)
        if (parsed.passwordValue.isBlank()) {
            callback.onFailure(getString(R.string.autofill_save_empty))
            return
        }
        Bg.submit(work = {
            app.repo.saveAutofillCredential(
                webDomain = parsed.webDomain,
                packageName = parsed.packageName,
                username = parsed.usernameValue.trim(),
                password = parsed.passwordValue,
            )
        }) { result ->
            result.fold(
                onSuccess = { callback.onSuccess() },
                onFailure = { callback.onFailure(it.message ?: getString(R.string.error_generic)) },
            )
        }
    }

    private fun attachSaveInfoIfApplicable(builder: FillResponse.Builder, parsed: ParsedStructure) {
        val pwId = parsed.passwordId ?: return
        val saveBuilder = SaveInfo.Builder(
            SaveInfo.SAVE_DATA_TYPE_USERNAME or SaveInfo.SAVE_DATA_TYPE_PASSWORD,
            arrayOf(pwId),
        )
        parsed.usernameId?.let { saveBuilder.setOptionalIds(arrayOf(it)) }
        builder.setSaveInfo(saveBuilder.build())
    }

    @Suppress("DEPRECATION")
    private fun makeDataset(
        ids: Array<android.view.autofill.AutofillId>,
        title: String,
        subtitle: String,
        inline: InlinePresentation?,
        auth: IntentSender,
    ): Dataset {
        val pres = presentation(title, subtitle)
        val b = Dataset.Builder()
        for (id in ids) {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R && inline != null) {
                b.setValue(id, null, pres, inline)
            } else {
                b.setValue(id, null, pres)
            }
        }
        b.setAuthentication(auth)
        return b.build()
    }

    @RequiresApi(Build.VERSION_CODES.R)
    @SuppressLint("RestrictedApi")
    private fun buildInlinePresentation(
        spec: android.widget.inline.InlinePresentationSpec,
        title: String,
        subtitle: String?,
    ): InlinePresentation? {
        return runCatching {
            val attribution = PendingIntent.getActivity(
                this,
                requestCounter.incrementAndGet(),
                Intent(this, com.maspassword.app.ui.RouterActivity::class.java),
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
            )
            val contentBuilder = InlineSuggestionUi.newContentBuilder(attribution)
                .setTitle(title)
                .setStartIcon(Icon.createWithResource(this, R.mipmap.ic_launcher))
            if (!subtitle.isNullOrBlank()) contentBuilder.setSubtitle(subtitle)
            InlinePresentation(contentBuilder.build().slice, spec, false)
        }.getOrNull()
    }

    private fun authIntent(mode: String, parsed: ParsedStructure, itemId: String?): IntentSender {
        val intent = Intent(this, AutofillAuthActivity::class.java).apply {
            putExtra(AutofillAuthActivity.EXTRA_MODE, mode)
            putExtra(AutofillAuthActivity.EXTRA_USERNAME_ID, parsed.usernameId)
            putExtra(AutofillAuthActivity.EXTRA_PASSWORD_ID, parsed.passwordId)
            putExtra(AutofillAuthActivity.EXTRA_CARD_NUMBER_ID, parsed.cardNumberId)
            putExtra(AutofillAuthActivity.EXTRA_CARD_HOLDER_ID, parsed.cardHolderId)
            putExtra(AutofillAuthActivity.EXTRA_CARD_EXP_ID, parsed.cardExpId)
            putExtra(AutofillAuthActivity.EXTRA_CARD_CVV_ID, parsed.cardCvvId)
            putExtra(AutofillAuthActivity.EXTRA_WEB_DOMAIN, parsed.webDomain)
            putExtra(AutofillAuthActivity.EXTRA_ITEM_ID, itemId)
        }
        val flags = PendingIntent.FLAG_CANCEL_CURRENT or
            (if (Build.VERSION.SDK_INT >= 31) PendingIntent.FLAG_MUTABLE else 0)
        return PendingIntent.getActivity(this, requestCounter.incrementAndGet(), intent, flags).intentSender
    }

    private fun presentation(title: String, subtitle: String): RemoteViews =
        RemoteViews(packageName, R.layout.autofill_dataset).apply {
            setTextViewText(R.id.af_title, title)
            if (subtitle.isBlank()) {
                setViewVisibility(R.id.af_subtitle, View.GONE)
            } else {
                setViewVisibility(R.id.af_subtitle, View.VISIBLE)
                setTextViewText(R.id.af_subtitle, subtitle)
            }
        }

    private companion object {
        const val MAX_DATASETS = 5
    }
}
