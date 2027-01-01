package dev.pallattu.kaaval

import android.app.PendingIntent
import android.appwidget.AppWidgetManager
import android.appwidget.AppWidgetProvider
import android.content.BroadcastReceiver
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.widget.RemoteViews
import java.util.concurrent.Executors

/**
 * Handles the widget's own buttons (`NK-1157`).
 *
 * Android requires the widget provider to be exported, so the pause and resume actions live in
 * this non-exported receiver. Other apps cannot send to it; the widget's `PendingIntent` can.
 */
class KaavalWidgetActionReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        val pauseMinutes: Int? = when (intent.action) {
            KaavalPauseWidget.ACTION_PAUSE_15 -> 15
            KaavalPauseWidget.ACTION_RESUME -> 0
            KaavalPauseWidget.ACTION_REFRESH -> null
            else -> return
        }
        val mgr = AppWidgetManager.getInstance(context)
        val ids = mgr.getAppWidgetIds(ComponentName(context, KaavalPauseWidget::class.java))
        if (ids.isEmpty()) return
        KaavalPauseWidget.updateAllAsync(context, pauseMinutes, mgr, ids, goAsync())
    }
}

/**
 * Zero-dependency Android home-screen quick-pause widget (`NK-1033`).
 *
 * Uses pinned TLS requests via `KaavalApiClient` and stores credentials only in
 * `KeystoreStore`. Pausing affects family restrictions only; security blocking stays active.
 */
class KaavalPauseWidget : AppWidgetProvider() {
    override fun onUpdate(
        context: Context,
        appWidgetManager: AppWidgetManager,
        appWidgetIds: IntArray
    ) {
        updateAllAsync(context, null, appWidgetManager, appWidgetIds, goAsync())
    }

    companion object {
        const val ACTION_PAUSE_15 = "dev.pallattu.kaaval.widget.PAUSE_15"
        const val ACTION_RESUME = "dev.pallattu.kaaval.widget.RESUME"
        const val ACTION_REFRESH = "dev.pallattu.kaaval.widget.REFRESH"
        private val executor = Executors.newSingleThreadExecutor()

        internal fun updateAllAsync(
            context: Context,
            pauseMinutes: Int?,
            mgr: AppWidgetManager,
            ids: IntArray,
            pending: BroadcastReceiver.PendingResult
        ) {
            executor.execute {
                try {
                    val store = KeystoreStore(context)
                    val host = store.loadHosts().firstOrNull()
                    if (host == null) {
                        applyViews(context, mgr, ids, "Kaaval", "Open Kaaval to pair")
                        return@execute
                    }
                    val token = store.loadToken(host.id)
                    if (token == null) {
                        applyViews(context, mgr, ids, host.label, "Open Kaaval to pair")
                        return@execute
                    }
                    val client = KaavalApiClient(host.host, host.fingerprint)
                    val statusText = try {
                        if (pauseMinutes != null) {
                            client.setPause(token, pauseMinutes)
                        }
                        val summary = client.fetchSummary(token)
                        if (summary.paused) {
                            "Family restrictions paused (security active)"
                        } else {
                            "Protecting (${summary.securityBlocks} threat blocks)"
                        }
                    } catch (e: ApiException.Unauthorized) {
                        "Phone revoked on desktop"
                    } catch (_: Exception) {
                        "Not reachable on this network"
                    }
                    applyViews(context, mgr, ids, host.label, statusText)
                } finally {
                    pending.finish()
                }
            }
        }

        private fun actionIntent(context: Context, action: String, requestCode: Int): PendingIntent {
            val intent = Intent(context, KaavalWidgetActionReceiver::class.java).apply {
                this.action = action
            }
            return PendingIntent.getBroadcast(
                context,
                requestCode,
                intent,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
            )
        }

        private fun applyViews(
            context: Context,
            mgr: AppWidgetManager,
            ids: IntArray,
            title: String,
            status: String
        ) {
            val views = RemoteViews(context.packageName, R.layout.kaaval_widget).apply {
                setTextViewText(R.id.widget_title, title)
                setTextViewText(R.id.widget_status, status)
                setOnClickPendingIntent(
                    R.id.widget_btn_pause15,
                    actionIntent(context, ACTION_PAUSE_15, 1)
                )
                setOnClickPendingIntent(
                    R.id.widget_btn_resume,
                    actionIntent(context, ACTION_RESUME, 2)
                )
                setOnClickPendingIntent(
                    R.id.widget_btn_refresh,
                    actionIntent(context, ACTION_REFRESH, 3)
                )
            }
            for (id in ids) {
                mgr.updateAppWidget(id, views)
            }
        }
    }
}
