package expo.modules.uninstallguard

import android.app.admin.DeviceAdminReceiver
import android.content.Context
import android.content.Intent
import java.io.File

/**
 * While this receiver is an *active* device admin, Android refuses to uninstall the app.
 * Android gives no hook to demand a password before deactivation, so instead we make an
 * UNAUTHORISED deactivation worthless to an attacker: the encrypted key material and the
 * database are destroyed (crypto-shred) the moment the admin is removed.
 *
 * A deactivation that the user authorised with the uninstall password sets AUTH_FLAG first
 * (see UninstallGuardModule.authorizeRelease) and is therefore left alone.
 */
class GuardAdminReceiver : DeviceAdminReceiver() {

  override fun onDisableRequested(context: Context, intent: Intent): CharSequence =
    "Deactivating protection without the uninstall password will permanently erase all " +
      "messages and keys on this device."

  override fun onDisabled(context: Context, intent: Intent) {
    val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
    val authorised = prefs.getLong(AUTH_FLAG, 0L) > System.currentTimeMillis()
    prefs.edit().remove(AUTH_FLAG).apply()
    if (!authorised) shred(context)
  }

  private fun shred(context: Context) {
    // expo-secure-store keeps the Keystore-wrapped vault in this SharedPreferences file.
    // Without it the SQLCipher key is unrecoverable even if the DB file survives.
    context.deleteSharedPreferences("SecureStore")
    val dbDir = File(context.filesDir, "SQLite")
    dbDir.listFiles()?.forEach { f ->
      runCatching {
        // best-effort overwrite before unlink
        if (f.isFile) f.outputStream().use { it.write(ByteArray(minOf(f.length(), 1_048_576L).toInt())) }
      }
      f.delete()
    }
  }

  companion object {
    const val PREFS = "uninstall_guard"
    const val AUTH_FLAG = "release_authorised_until"
  }
}
