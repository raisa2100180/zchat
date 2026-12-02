package expo.modules.uninstallguard

import android.app.Activity
import android.app.admin.DevicePolicyManager
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import expo.modules.kotlin.exception.Exceptions
import expo.modules.kotlin.modules.Module
import expo.modules.kotlin.modules.ModuleDefinition

class UninstallGuardModule : Module() {
  private val context: Context
    get() = appContext.reactContext ?: throw Exceptions.ReactContextLost()

  private val dpm: DevicePolicyManager
    get() = context.getSystemService(Context.DEVICE_POLICY_SERVICE) as DevicePolicyManager

  private val admin: ComponentName
    get() = ComponentName(context, GuardAdminReceiver::class.java)

  override fun definition() = ModuleDefinition {
    Name("UninstallGuard")

    Function("status") {
      mapOf(
        "adminActive" to dpm.isAdminActive(admin),
        "deviceOwner" to dpm.isDeviceOwnerApp(context.packageName),
        "uninstallBlocked" to (
          dpm.isDeviceOwnerApp(context.packageName) &&
            dpm.isUninstallBlocked(admin, context.packageName)
          ),
      )
    }

    // Opens the system "activate device admin" screen.
    Function("requestAdmin") {
      val activity: Activity = appContext.currentActivity ?: throw Exceptions.MissingActivity()
      val intent = Intent(DevicePolicyManager.ACTION_ADD_DEVICE_ADMIN).apply {
        putExtra(DevicePolicyManager.EXTRA_DEVICE_ADMIN, admin)
        putExtra(
          DevicePolicyManager.EXTRA_ADD_EXPLANATION,
          "Prevents anyone without the uninstall password from removing this app and its messages."
        )
      }
      activity.startActivity(intent)
    }

    // Hard block. Only works when the app was provisioned as device owner
    // (adb shell dpm set-device-owner app.hellogf.secure/expo.modules.uninstallguard.GuardAdminReceiver).
    Function("setUninstallBlocked") { blocked: Boolean ->
      if (!dpm.isDeviceOwnerApp(context.packageName)) return@Function false
      dpm.setUninstallBlocked(admin, context.packageName, blocked)
      true
    }

    // JS calls this ONLY after the uninstall password has been verified.
    // Opens a 2-minute window in which deactivation is treated as authorised (no shred),
    // then drops the block / admin so the user can uninstall.
    Function("authorizeRelease") {
      context.getSharedPreferences(GuardAdminReceiver.PREFS, Context.MODE_PRIVATE)
        .edit()
        .putLong(GuardAdminReceiver.AUTH_FLAG, System.currentTimeMillis() + 120_000L)
        .apply()
      if (dpm.isDeviceOwnerApp(context.packageName)) {
        dpm.setUninstallBlocked(admin, context.packageName, false)
      }
      if (dpm.isAdminActive(admin) && !dpm.isDeviceOwnerApp(context.packageName)) {
        dpm.removeActiveAdmin(admin)
      }
      true
    }
  }
}
