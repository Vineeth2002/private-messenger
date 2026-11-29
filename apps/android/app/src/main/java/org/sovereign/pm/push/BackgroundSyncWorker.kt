package org.sovereign.pm.push

import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Context
import android.os.Build
import androidx.core.app.NotificationCompat
import androidx.work.CoroutineWorker
import androidx.work.WorkerParameters
import org.sovereign.pm.crypto.UniFfiCryptoBridge
import org.sovereign.pm.messaging.AlphaPeerPinStore
import org.sovereign.pm.messaging.AlphaPinnedInboundPeerTrustVerifier
import org.sovereign.pm.messaging.LocalMessagingDatabase
import org.sovereign.pm.messaging.createAlphaMessagingRuntime
import org.sovereign.pm.security.AndroidKeystorePlatformKek
import org.sovereign.pm.security.IdentityStore

class BackgroundSyncWorker(
    appContext: Context,
    params: WorkerParameters,
) : CoroutineWorker(appContext, params) {

    override suspend fun doWork(): Result {
        val gatewayOrigin = applicationContext
            .getSharedPreferences("pm-ui-settings-v1", Context.MODE_PRIVATE)
            .getString("gateway_origin", "https://pm-gateway-dev.onrender.com")
            .orEmpty()
            .ifBlank { "https://pm-gateway-dev.onrender.com" }

        val bridge = UniFfiCryptoBridge()
        val identityStore = IdentityStore(
            applicationContext,
            bridge,
            AndroidKeystorePlatformKek(applicationContext),
        )
        val identity = runCatching { identityStore.loadOrCreate().identity }.getOrNull()
            ?: return Result.success()

        val db = LocalMessagingDatabase(applicationContext)
        return try {
            val pins = AlphaPeerPinStore(applicationContext, bridge)
            val runtime = createAlphaMessagingRuntime(
                context = applicationContext,
                identityStore = identityStore,
                crypto = bridge,
                identity = identity,
                gatewayOrigin = gatewayOrigin,
                database = db,
                pins = pins,
            )
            try {
                runtime.engine.reconcileDeliveryUnknownOutbox(runtime.client)
                val batch = runtime.engine.processIncomingMessages(
                    runtime.client,
                    AlphaPinnedInboundPeerTrustVerifier(pins),
                    50,
                )
                if (batch.inserted > 0) {
                    showPrivacyPreservingNotification(batch.inserted)
                }
            } finally {
                runtime.client.close()
            }
            Result.success()
        } catch (e: Exception) {
            if (runAttemptCount < MAX_RETRY_ATTEMPTS) Result.retry() else Result.failure()
        } finally {
            db.close()
        }
    }

    private fun showPrivacyPreservingNotification(count: Int) {
        val manager = applicationContext.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(
                CHANNEL_ID,
                "Encrypted Messages",
                NotificationManager.IMPORTANCE_DEFAULT,
            )
            manager.createNotificationChannel(channel)
        }
        val body = if (count > 1) "You have new encrypted messages" else "You have a new encrypted message"
        val notification = NotificationCompat.Builder(applicationContext, CHANNEL_ID)
            .setSmallIcon(android.R.drawable.ic_dialog_email)
            .setContentTitle("Sovereign Private Messenger")
            .setContentText(body)
            .setAutoCancel(true)
            .build()
        manager.notify(NOTIFICATION_ID, notification)
    }

    companion object {
        const val KEY_NOTIFICATION_ID = "notification_id"
        private const val CHANNEL_ID = "sovereign_pm_messages"
        private const val NOTIFICATION_ID = 1001
        private const val MAX_RETRY_ATTEMPTS = 5
    }
}
