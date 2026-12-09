package app.lockwell.android

import android.app.Activity
import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.ContentResolver
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.PersistableBundle
import android.provider.Settings
import android.util.Base64
import android.view.autofill.AutofillManager
import androidx.fragment.app.FragmentActivity
import app.tauri.annotation.Command
import app.tauri.annotation.InvokeArg
import app.tauri.annotation.TauriPlugin
import app.tauri.plugin.Invoke
import app.tauri.plugin.JSObject
import app.tauri.plugin.Plugin
import java.util.Arrays

@InvokeArg
class SealArgs {
  lateinit var key: String
}

@InvokeArg
class OpenArgs {
  lateinit var sealed: String
  lateinit var iv: String
}

@InvokeArg
class CopyArgs {
  lateinit var text: String
  var sensitive: Boolean = true
}

/** What the Rust side asks of Android (mobile/src/device.rs). */
private const val CHROME = "com.android.chrome"

@TauriPlugin
class LockwellPlugin(private val activity: Activity) : Plugin(activity) {
  private val handler = Handler(Looper.getMainLooper())
  private var copies = 0

  private fun fragment(): FragmentActivity = activity as FragmentActivity

  @Command
  fun biometricStatus(invoke: Invoke) {
    val (available, reason) = Fingerprint.status(fragment())
    invoke.resolve(JSObject().apply {
      put("available", available)
      if (reason != null) put("reason", reason)
    })
  }

  @Command
  fun biometricSeal(invoke: Invoke) {
    val args = invoke.parseArgs(SealArgs::class.java)
    val secret = Base64.decode(args.key, Base64.NO_WRAP)
    Fingerprint.seal(fragment(), secret) { r ->
      Arrays.fill(secret, 0)
      r.onSuccess { (sealed, iv) ->
        invoke.resolve(JSObject().apply {
          put("sealed", Base64.encodeToString(sealed, Base64.NO_WRAP))
          put("iv", Base64.encodeToString(iv, Base64.NO_WRAP))
        })
      }.onFailure { invoke.reject(it.message ?: "Fingerprint unlock wasn't turned on.") }
    }
  }

  @Command
  fun biometricOpen(invoke: Invoke) {
    val args = invoke.parseArgs(OpenArgs::class.java)
    val sealed = Base64.decode(args.sealed, Base64.NO_WRAP)
    val iv = Base64.decode(args.iv, Base64.NO_WRAP)
    Fingerprint.open(fragment(), sealed, iv, "Use master password") { r ->
      r.onSuccess { key ->
        val b64 = Base64.encodeToString(key, Base64.NO_WRAP)
        Arrays.fill(key, 0)
        invoke.resolve(JSObject().apply { put("key", b64) })
      }.onFailure { invoke.reject(it.message ?: "Cancelled.") }
    }
  }

  @Command
  fun biometricForget(invoke: Invoke) {
    Fingerprint.forget()
    invoke.resolve()
  }

  /** Copy, hidden from clipboard previews when sensitive, and cleared after 30 seconds. */
  @Command
  fun copy(invoke: Invoke) {
    val args = invoke.parseArgs(CopyArgs::class.java)
    activity.runOnUiThread {
      val cm = activity.getSystemService(ClipboardManager::class.java)
      val clip = ClipData.newPlainText("Lockwell", args.text)
      if (args.sensitive) {
        clip.description.extras = PersistableBundle().apply {
          val key = if (Build.VERSION.SDK_INT >= 33) ClipDescription.EXTRA_IS_SENSITIVE else "android.content.extra.IS_SENSITIVE"
          putBoolean(key, true)
        }
      }
      cm.setPrimaryClip(clip)
      val mine = ++copies
      handler.postDelayed({
        if (mine == copies) {
          try {
            cm.clearPrimaryClip()
          } catch (_: Exception) {
          }
        }
      }, 30_000)
      invoke.resolve()
    }
  }

  @Command
  fun autofillStatus(invoke: Invoke) {
    val afm = activity.getSystemService(AutofillManager::class.java)
    invoke.resolve(JSObject().apply {
      put("supported", afm != null && afm.isAutofillSupported)
      put("enabled", afm != null && afm.hasEnabledAutofillServices())
      // Chrome's "Autofill using another service": 1 on, 0 off, absent when
      // Chrome isn't installed or too old to say.
      chromeThirdPartyMode()?.let { put("chrome", it) }
    })
  }

  /** Whether Chrome passes web forms to Android autofill (Chrome 135 and later). */
  private fun chromeThirdPartyMode(): Boolean? {
    val uri = Uri.Builder()
      .scheme(ContentResolver.SCHEME_CONTENT)
      .authority("$CHROME.AutofillThirdPartyModeContentProvider")
      .path("autofill_third_party_mode")
      .build()
    return try {
      activity.contentResolver.query(uri, arrayOf("autofill_third_party_state"), null, null, null)?.use { c ->
        if (c.moveToFirst()) c.getInt(0) == 1 else null
      }
    } catch (_: Exception) {
      null
    }
  }

  /** Chrome's settings page with "Autofill using another service". */
  @Command
  fun openChromeAutofillSettings(invoke: Invoke) {
    val intent = Intent(Intent.ACTION_APPLICATION_PREFERENCES)
      .addCategory(Intent.CATEGORY_DEFAULT)
      .addCategory(Intent.CATEGORY_APP_BROWSER)
      .addCategory(Intent.CATEGORY_PREFERENCE)
      .setPackage(CHROME)
    try {
      activity.startActivity(intent)
      invoke.resolve()
    } catch (_: Exception) {
      invoke.reject("Open Chrome, tap ⋮ → Settings → Autofill services, and choose “Autofill using another service”.")
    }
  }

  @Command
  fun openAutofillSettings(invoke: Invoke) {
    try {
      val intent = Intent(Settings.ACTION_REQUEST_SET_AUTOFILL_SERVICE).setData(Uri.parse("package:${activity.packageName}"))
      activity.startActivity(intent)
    } catch (_: Exception) {
      activity.startActivity(Intent(Settings.ACTION_SETTINGS))
    }
    invoke.resolve()
  }
}
