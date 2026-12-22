package com.maspassword.app.ui

import android.app.Activity
import android.content.Intent
import androidx.appcompat.app.AlertDialog
import com.maspassword.app.App
import com.maspassword.app.R
import com.maspassword.app.SecureStore

/** Reusable multi-account picker dialog (used by HomeActivity and UnlockActivity). */
object AccountSwitcher {

    fun show(activity: Activity, onSwitched: () -> Unit) {
        val app = App.from(activity)
        val accounts = app.store.loadAccounts()
        val multiSrv = app.store.hasMultipleServers
        val unlockedCount = app.session.unlockedCount

        val labels = ArrayList<String>()
        val actions = ArrayList<() -> Unit>()

        if (accounts.size > 1 && app.session.anyUnlocked) {
            val sel = if (app.store.selectedAccountId == SecureStore.ALL_ACCOUNTS_ID) "✓ " else ""
            labels.add("$sel${activity.getString(R.string.acct_all_fmt, unlockedCount)}")
            actions.add {
                app.store.selectedAccountId = SecureStore.ALL_ACCOUNTS_ID
                onSwitched()
            }
        }

        for (acct in accounts) {
            val isSel = app.store.selectedAccountId == acct.id
            val isOpen = app.session.isUnlocked(acct.id)
            val prefix = (if (isSel) "✓ " else "") + (if (isOpen) "● " else "🔒 ")
            val suffix = if (multiSrv) " · ${acct.hostLabel}" else ""
            labels.add("$prefix${acct.email}$suffix")
            actions.add {
                app.store.selectedAccountId = acct.id
                onSwitched()
            }
        }

        labels.add(activity.getString(R.string.acct_add))
        actions.add {
            activity.startActivity(Intent(activity, LinkActivity::class.java))
        }

        if (app.session.anyUnlocked) {
            labels.add(activity.getString(R.string.acct_lock_all))
            actions.add {
                app.session.lockAll()
                onSwitched()
            }
        }

        AlertDialog.Builder(activity)
            .setTitle(R.string.acct_switch_title)
            .setItems(labels.toTypedArray()) { _, which -> actions[which]() }
            .setNegativeButton(android.R.string.cancel, null)
            .show()
    }
}
