package app.lockwell.android

import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.os.CancellationSignal
import android.os.OutcomeReceiver
import androidx.annotation.RequiresApi
import androidx.credentials.exceptions.ClearCredentialException
import androidx.credentials.exceptions.CreateCredentialException
import androidx.credentials.exceptions.CreateCredentialUnknownException
import androidx.credentials.exceptions.GetCredentialException
import androidx.credentials.exceptions.GetCredentialUnknownException
import androidx.credentials.provider.AuthenticationAction
import androidx.credentials.provider.BeginCreateCredentialRequest
import androidx.credentials.provider.BeginCreateCredentialResponse
import androidx.credentials.provider.BeginCreatePasswordCredentialRequest
import androidx.credentials.provider.BeginCreatePublicKeyCredentialRequest
import androidx.credentials.provider.BeginGetCredentialRequest
import androidx.credentials.provider.BeginGetCredentialResponse
import androidx.credentials.provider.BeginGetPasswordOption
import androidx.credentials.provider.BeginGetPublicKeyCredentialOption
import androidx.credentials.provider.CallingAppInfo
import androidx.credentials.provider.CreateEntry
import androidx.credentials.provider.CredentialProviderService
import androidx.credentials.provider.PasswordCredentialEntry
import androidx.credentials.provider.ProviderClearCredentialStateRequest
import androidx.credentials.provider.PublicKeyCredentialEntry
import org.json.JSONObject
import java.security.MessageDigest
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicInteger

/**
 * Lockwell in Android's Credential Manager (Android 14 and later): passkeys and
 * passwords for apps and browsers that ask through it. This lists what fits;
 * [CredentialActivity] answers once the person picks one (and unlocks).
 */
@RequiresApi(34)
class LockwellCredentialService : CredentialProviderService() {
  companion object {
    private val requests = AtomicInteger(1)
    private val worker = Executors.newSingleThreadExecutor()

    /** SHA-256 of the calling app's signing certificate. */
    fun certHash(info: CallingAppInfo): ByteArray {
      val signers = info.signingInfo.apkContentsSigners
      if (signers.isEmpty()) return ByteArray(0)
      return MessageDigest.getInstance("SHA-256").digest(signers[0].toByteArray())
    }

    /** The page origin, when the caller is a browser on Google's list (else ""). */
    fun origin(info: CallingAppInfo): String {
      if (!info.isOriginPopulated()) return ""
      val list = try {
        JSONObject(Native.browserAllowlist()).optString("json", "")
      } catch (_: Throwable) {
        ""
      }
      if (list.isEmpty()) return ""
      return try {
        info.getOrigin(list) ?: ""
      } catch (_: Exception) {
        ""
      }
    }

    fun pending(context: Context, intent: Intent): PendingIntent =
      PendingIntent.getActivity(context, requests.getAndIncrement(), intent, PendingIntent.FLAG_MUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
  }

  private fun unlocked(): Boolean = try {
    Native.init(filesDir.absolutePath)
    JSONObject(Native.state()).optBoolean("unlocked")
  } catch (_: Throwable) {
    false
  }

  override fun onBeginGetCredentialRequest(
    request: BeginGetCredentialRequest,
    cancellationSignal: CancellationSignal,
    callback: OutcomeReceiver<BeginGetCredentialResponse, GetCredentialException>,
  ) {
    worker.execute {
      try {
        Native.init(filesDir.absolutePath)
        if (!JSONObject(Native.state()).optBoolean("has_vault")) {
          callback.onResult(BeginGetCredentialResponse())
          return@execute
        }
        if (!unlocked()) {
          // Locked: one entry that unlocks, then lists what fits.
          val intent = Intent(this, CredentialActivity::class.java).putExtra(CredentialActivity.MODE, CredentialActivity.UNLOCK)
          callback.onResult(BeginGetCredentialResponse(authenticationActions = listOf(AuthenticationAction("Lockwell", pending(this, intent)))))
          return@execute
        }
        callback.onResult(entries(this, request))
      } catch (e: Exception) {
        callback.onError(GetCredentialUnknownException(e.message))
      }
    }
  }

  override fun onBeginCreateCredentialRequest(
    request: BeginCreateCredentialRequest,
    cancellationSignal: CancellationSignal,
    callback: OutcomeReceiver<BeginCreateCredentialResponse, CreateCredentialException>,
  ) {
    when (request) {
      is BeginCreatePublicKeyCredentialRequest, is BeginCreatePasswordCredentialRequest -> {
        val intent = Intent(this, CredentialActivity::class.java).putExtra(CredentialActivity.MODE, CredentialActivity.CREATE)
        val entry = CreateEntry.Builder("Lockwell", pending(this, intent))
          .setDescription(if (request is BeginCreatePublicKeyCredentialRequest) "Save the passkey in your Lockwell vault" else "Save the password in your Lockwell vault")
          .build()
        callback.onResult(BeginCreateCredentialResponse(createEntries = listOf(entry)))
      }
      else -> callback.onError(CreateCredentialUnknownException("Lockwell can't save this kind of sign-in."))
    }
  }

  override fun onClearCredentialStateRequest(
    request: ProviderClearCredentialStateRequest,
    cancellationSignal: CancellationSignal,
    callback: OutcomeReceiver<Void?, ClearCredentialException>,
  ) {
    // Lockwell keeps no sign-in state for apps.
    callback.onResult(null)
  }
}

/** What fits a request (the vault is open): passkeys for the website, logins for the app. */
@RequiresApi(34)
fun entries(context: Context, request: BeginGetCredentialRequest): BeginGetCredentialResponse {
  val info = request.callingAppInfo
  val pkg = info?.packageName ?: ""
  val cert = if (info != null) LockwellCredentialService.certHash(info) else ByteArray(0)
  val origin = if (info != null) LockwellCredentialService.origin(info) else ""
  val out = mutableListOf<androidx.credentials.provider.CredentialEntry>()
  for (option in request.beginGetCredentialOptions) {
    when (option) {
      is BeginGetPublicKeyCredentialOption -> {
        val r = JSONObject(Native.passkeyList(origin, pkg, cert, option.requestJson))
        val items = r.optJSONArray("items") ?: continue
        for (i in 0 until items.length()) {
          val it = items.getJSONObject(i)
          val intent = Intent(context, CredentialActivity::class.java)
            .putExtra(CredentialActivity.MODE, CredentialActivity.GET)
            .putExtra(CredentialActivity.CREDENTIAL, it.getString("credential_id"))
          val user = it.optString("user_name").ifEmpty { it.optString("title") }
          out.add(
            PublicKeyCredentialEntry.Builder(context, user, LockwellCredentialService.pending(context, intent), option)
              .setDisplayName(it.optString("title"))
              .build(),
          )
        }
      }
      is BeginGetPasswordOption -> {
        // Apps only: browsers fill websites through autofill.
        if (pkg.isEmpty() || origin.isNotEmpty()) continue
        val offer = JSONObject(Native.offer(pkg, "", installedFromStore(context, pkg)))
        val matches = offer.optJSONArray("matches") ?: continue
        for (i in 0 until minOf(matches.length(), 5)) {
          val m = matches.getJSONObject(i)
          val user = if (m.isNull("username")) "" else m.optString("username")
          if (user.isEmpty()) continue
          val intent = Intent(context, CredentialActivity::class.java)
            .putExtra(CredentialActivity.MODE, CredentialActivity.GET)
            .putExtra(CredentialActivity.ITEM, m.getString("id"))
          out.add(
            PasswordCredentialEntry.Builder(context, user, LockwellCredentialService.pending(context, intent), option)
              .setDisplayName(m.optString("title"))
              .build(),
          )
        }
      }
    }
  }
  return BeginGetCredentialResponse(credentialEntries = out)
}
