package fr.gnab.kpa

import android.app.Application
import uniffi.kpa_android.Fill
import uniffi.kpa_android.KpaCore

class KpaApplication : Application() {
    /** How the core reads the documents the user picked. */
    lateinit var documents: Documents
        private set

    /** The core, created when the process starts and kept until it ends. */
    lateinit var core: KpaCore
        private set

    /** The fill service's front end. */
    lateinit var fill: Fill
        private set

    /** The app's screen, which the activity shows. */
    lateinit var model: AppModel
        private set

    override fun onCreate() {
        super.onCreate()
        documents = Documents(this)
        // The no-backup directory: backups leave it out (data_extraction_rules.xml).
        core = KpaCore(noBackupFilesDir.path, documents)
        fill = core.fill()
        model = AppModel(core.app(), documents)
    }
}
