package fr.gnab.kpa

import android.app.Application
import uniffi.kpa_android.KpaCore

class KpaApplication : Application() {
    /** The core, created when the process starts and kept until it ends. */
    lateinit var core: KpaCore
        private set

    override fun onCreate() {
        super.onCreate()
        core = KpaCore()
    }
}
