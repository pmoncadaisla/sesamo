package com.maspassword.app

import android.app.Application
import android.content.Context
import com.maspassword.app.net.VaultRepository

class App : Application() {

    val store: SecureStore by lazy { SecureStore(this) }
    val cache: EncryptedVaultCache by lazy { EncryptedVaultCache(this) }
    val session: Session = Session()
    val repo: VaultRepository by lazy { VaultRepository(store, cache, session) }

    companion object {
        fun from(context: Context): App = context.applicationContext as App
    }
}
