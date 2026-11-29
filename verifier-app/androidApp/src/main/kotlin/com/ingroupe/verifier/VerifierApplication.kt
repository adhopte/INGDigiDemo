package com.ingroupe.verifier

import android.app.Application
import org.multipaz.context.initializeApplication

class VerifierApplication : Application() {
    override fun onCreate() {
        super.onCreate()
        initializeApplication(this)
    }
}
