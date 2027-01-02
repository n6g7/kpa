package fr.gnab.kpa

import android.app.Application
import uniffi.kpa_android.KpaCore

class KpaApplication : Application() {
    /** How the core reads the documents the user picked. */
    lateinit var documents: Documents
        private set

    /** The core, created when the process starts and kept until it ends. */
    lateinit var core: KpaCore
        private set

    /** The app's screen, which the activity shows. */
    lateinit var model: AppModel
        private set

    override fun onCreate() {
        super.onCreate()
        documents = Documents(this)
        // The no-backup directory: backups leave it out (data_extraction_rules.xml).
        // The no-backup directory also holds quick unlock's sealed passwords,
        // which outlast the process and not the boot.
        val quickUnlock = QuickUnlock(this)
        core = KpaCore(noBackupFilesDir.path, documents, quickUnlock, quickUnlock.bootCount())
        model = AppModel(core.app(), documents)
    }
}
