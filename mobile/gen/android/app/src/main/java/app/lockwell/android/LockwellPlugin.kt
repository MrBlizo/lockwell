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
class UpdateArgs {
  lateinit var url: String
  lateinit var sha256: String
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
      // Passkeys through Credential Manager (Android 14+).
      put("passkeys_supported", Build.VERSION.SDK_INT >= 34)
      if (Build.VERSION.SDK_INT >= 34) {
        val cm = activity.getSystemService(android.credentials.CredentialManager::class.java)
        val me = android.content.ComponentName(activity, LockwellCredentialService::class.java)
        put("passkeys", try { cm?.isEnabledCredentialProviderService(me) == true } catch (_: Exception) { false })
      }
    })
  }

  /** Android's "Passwords, passkeys & accounts" settings, where Lockwell is turned on. */
  @Command
  fun openPasskeySettings(invoke: Invoke) {
    try {
      activity.startActivity(Intent("android.settings.CREDENTIAL_PROVIDER").setData(Uri.parse("package:${activity.packageName}")))
      invoke.resolve()
    } catch (_: Exception) {
      try {
        activity.startActivity(Intent(Settings.ACTION_SETTINGS))
      } catch (_: Exception) {}
      invoke.reject("Open Settings → Passwords, passkeys & accounts, and turn on Lockwell.")
    }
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

  /**
   * Download an update from Lockwell's GitHub releases, check its SHA-256, and
   * open Android's installer. Android asks the person and only installs an APK
   * signed with the same key as this app.
   */
  @Command
  fun installUpdate(invoke: Invoke) {
    val args = invoke.parseArgs(UpdateArgs::class.java)
    if (!args.url.startsWith("https://github.com/MrBlizo/lockwell/releases/download/")) {
      return invoke.reject("That isn't a Lockwell update.")
    }
    if (Build.VERSION.SDK_INT >= 26 && !activity.packageManager.canRequestPackageInstalls()) {
      activity.startActivity(Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES, Uri.parse("package:${activity.packageName}")))
      return invoke.reject("Allow Lockwell to install updates (the switch that just opened), then tap Update again.")
    }
    Thread {
      try {
        val dir = java.io.File(activity.cacheDir, "updates").apply { mkdirs() }
        dir.listFiles()?.forEach { it.delete() }
        val apk = java.io.File(dir, "Lockwell-update.apk")
        val digest = java.security.MessageDigest.getInstance("SHA-256")
        var url = java.net.URL(args.url)
        var conn: java.net.HttpURLConnection
        var hops = 0
        // Follow GitHub's redirect to its file host, https only.
        while (true) {
          conn = url.openConnection() as java.net.HttpURLConnection
          conn.instanceFollowRedirects = false
          conn.connectTimeout = 20000
          conn.readTimeout = 60000
          val code = conn.responseCode
          if (code in 300..399 && hops < 5) {
            val next = java.net.URL(url, conn.getHeaderField("Location"))
            conn.disconnect()
            if (next.protocol != "https") throw Exception("The download left https.")
            url = next
            hops++
            continue
          }
          if (code != 200) throw Exception("GitHub answered $code.")
          break
        }
        conn.inputStream.use { input ->
          apk.outputStream().use { out ->
            val buf = ByteArray(64 * 1024)
            var total = 0L
            while (true) {
              val n = input.read(buf)
              if (n < 0) break
              total += n
              if (total > 200L * 1024 * 1024) throw Exception("The download is too large.")
              digest.update(buf, 0, n)
              out.write(buf, 0, n)
            }
          }
        }
        conn.disconnect()
        val hex = digest.digest().joinToString("") { "%02x".format(it) }
        if (!hex.equals(args.sha256, ignoreCase = true)) {
          apk.delete()
          throw Exception("The download doesn't match the checksum published with the release, so it wasn't installed.")
        }
        val uri = androidx.core.content.FileProvider.getUriForFile(activity, "${activity.packageName}.fileprovider", apk)
        val install = Intent(Intent.ACTION_VIEW)
          .setDataAndType(uri, "application/vnd.android.package-archive")
          .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_ACTIVITY_NEW_TASK)
        handler.post {
          try {
            activity.startActivity(install)
            invoke.resolve()
          } catch (e: Exception) {
            invoke.reject("Android couldn't open the installer: ${e.message}")
          }
        }
      } catch (e: Exception) {
        handler.post { invoke.reject("The update didn't download: ${e.message}") }
      }
    }.start()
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
