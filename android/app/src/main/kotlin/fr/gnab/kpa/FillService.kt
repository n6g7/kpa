package fr.gnab.kpa

import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.CancellationSignal
import android.service.autofill.AutofillService
import android.service.autofill.Dataset
import android.service.autofill.FillCallback
import android.service.autofill.FillRequest
import android.service.autofill.FillResponse
import android.service.autofill.SaveCallback
import android.service.autofill.SaveRequest
import android.view.autofill.AutofillId
import android.widget.RemoteViews
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicInteger
import uniffi.kpa_android.Offer

/**
 * The fill service (docs/android.md § 6.2): the form in, a response out. The
 * decisions are Rust's (`Fill`); this flattens the form and builds what the
 * system shows. A suggestion holds no secret. It carries an authentication
 * intent, and the values are made, for the entry the user picked, by the request
 * screen.
 */
class FillService : AutofillService() {
    // The core may wait on a provider or on the disk: never the service's main thread.
    private val work = Executors.newSingleThreadExecutor()

    override fun onFillRequest(request: FillRequest, signal: CancellationSignal, callback: FillCallback) {
        val context = request.fillContexts.last()
        work.execute {
            if (signal.isCanceled) return@execute
            val flat = flatten(context.structure, context.focusedId, packageManager)
            val offer = flat?.let { application.kpa.fill.respond(it.form, it.certificates) }
            if (flat == null || offer == null) {
                callback.onSuccess(null)
                return@execute
            }
            callback.onSuccess(response(this, flat.ids, offer))
        }
    }

    // kpa never asks to save a login (docs/android.md § 9).
    override fun onSaveRequest(request: SaveRequest, callback: SaveCallback) {
        callback.onFailure("kpa doesn't save logins")
    }

    override fun onDestroy() {
        work.shutdown()
        super.onDestroy()
    }

    private val Context.kpa get() = applicationContext as KpaApplication

    companion object {
        private val counter = AtomicInteger()

        /** The matches, then `Unlock <database>` for each locked database, then `Search kpa`. */
        fun response(context: Context, ids: List<AutofillId>, offer: Offer): FillResponse {
            val fields = listOfNotNull(offer.fields.username, offer.fields.password, offer.fields.oneTimeCode)
                .map { ids[it.toInt()] }
            val response = FillResponse.Builder()
            for (match in offer.matches) {
                response.addDataset(dataset(context, fields, match.title, match.username) {
                    intent(context, RequestActivity.ACTION_FILL, offer.request.toLong(), ids)
                        .putExtra(RequestActivity.DATABASE, match.database)
                        .putExtra(RequestActivity.ENTRY, match.entry)
                })
            }
            for (database in offer.locked) {
                response.addDataset(dataset(context, fields, "Unlock $database", "") {
                    intent(context, RequestActivity.ACTION_UNLOCK, offer.request.toLong(), ids)
                        .putExtra(RequestActivity.DATABASE, database)
                })
            }
            response.addDataset(dataset(context, fields, "Search kpa", "") {
                intent(context, RequestActivity.ACTION_SEARCH, offer.request.toLong(), ids)
            })
            return response.build()
        }

        @Suppress("DEPRECATION")
        private fun dataset(
            context: Context,
            fields: List<AutofillId>,
            title: String,
            subtitle: String,
            intent: () -> Intent,
        ): Dataset {
            val views = RemoteViews(context.packageName, R.layout.suggestion).apply {
                setTextViewText(R.id.title, title)
                setTextViewText(R.id.subtitle, subtitle)
            }
            val builder = Dataset.Builder()
            // The suggestion is answered by the request screen: a value is the screen's to give.
            fields.forEach { builder.setValue(it, null, views) }
            return builder.setAuthentication(pending(context, intent()).intentSender).build()
        }

        // Mutable, so that the system can add what it says of the request. Each intent names a
        // request and a pick of its own: the data makes them differ for the system.
        private fun pending(context: Context, intent: Intent): PendingIntent {
            val code = counter.incrementAndGet()
            intent.data = Uri.parse("kpa-request://$code")
            return PendingIntent.getActivity(
                context,
                code,
                intent,
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_CANCEL_CURRENT,
            )
        }

        private fun intent(context: Context, action: String, request: Long, ids: List<AutofillId>): Intent =
            Intent(context, RequestActivity::class.java)
                .setAction(action)
                .putExtra(RequestActivity.REQUEST, request)
                .putParcelableArrayListExtra(RequestActivity.IDS, ArrayList(ids))
    }
}

