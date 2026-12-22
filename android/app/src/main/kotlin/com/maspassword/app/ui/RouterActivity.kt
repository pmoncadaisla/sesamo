package com.maspassword.app.ui

import android.content.Intent
import android.os.Bundle
import androidx.appcompat.app.AppCompatActivity
import com.maspassword.app.App

class RouterActivity : AppCompatActivity() {

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val app = App.from(this)
        app.session.checkAutoLock(app.store.autoLockMinutes)
        val target = when {
            !app.store.isLinked -> LinkActivity::class.java
            !app.session.isSelectionUnlocked(app.store) -> UnlockActivity::class.java
            else -> HomeActivity::class.java
        }
        startActivity(Intent(this, target))
        finish()
    }
}
