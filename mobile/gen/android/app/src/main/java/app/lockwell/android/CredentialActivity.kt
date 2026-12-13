package app.lockwell.android

import android.content.Intent
import android.os.Bundle
import android.widget.Toast
import androidx.annotation.RequiresApi
import androidx.credentials.CreatePasswordRequest
import androidx.credentials.CreatePasswordResponse
import androidx.credentials.CreatePublicKeyCredentialRequest
import androidx.credentials.CreatePublicKeyCredentialResponse
import androidx.credentials.GetCredentialResponse
import androidx.credentials.GetPasswordOption
import androidx.credentials.GetPublicKeyCredentialOption
import androidx.credentials.PasswordCredential
import androidx.credentials.PublicKeyCredential
import androidx.credentials.exceptions.CreateCredentialCancellationException
import androidx.credentials.exceptions.CreateCredentialUnknownException
import androidx.credentials.exceptions.GetCredentialCancellationException
import androidx.credentials.exceptions.GetCredentialUnknownException
import androidx.credentials.provider.PendingIntentHandler
import org.json.JSONObject

/**
 * Answers Android's Credential Manager once the person picks Lockwell: opens
 * the vault (fingerprint or master password), then signs in with a passkey,
 * hands over a password, saves a new passkey or password, or (after
 * unlocking) lists what fits.
 */
@RequiresApi(34)
class CredentialActivity : VaultActivity() {
  companion object {
    const val MODE = "mode"
    const val GET = "get"
    const val CREATE = "create"
    const val UNLOCK = "unlock"
    const val CREDENTIAL = "credential"
    const val ITEM = "item"
  }

  override fun onCreate(savedInstanceState: Bundle?) {
    super.onCreate(savedInstanceState)
    if (!isFinishing) open()
  }

  override fun cancel() {
    val result = Intent()
    when (intent.getStringExtra(MODE)) {
      CREATE -> PendingIntentHandler.setCreateCredentialException(result, CreateCredentialCancellationException("Cancelled."))
      GET -> PendingIntentHandler.setGetCredentialException(result, GetCredentialCancellationException("Cancelled."))
    }
    setResult(RESULT_CANCELED, result)
    finish()
  }

  private fun fail(message: String) {
    Toast.makeText(this, message, Toast.LENGTH_LONG).show()
    val result = Intent()
    when (intent.getStringExtra(MODE)) {
      CREATE -> PendingIntentHandler.setCreateCredentialException(result, CreateCredentialUnknownException(message))
      GET -> PendingIntentHandler.setGetCredentialException(result, GetCredentialUnknownException(message))
    }
    setResult(RESULT_OK, result)
    finish()
  }

  private fun done(result: Intent) {
    setResult(RESULT_OK, result)
    finish()
  }

  override fun proceed() {
    when (intent.getStringExtra(MODE)) {
      UNLOCK -> listAfterUnlock()
      GET -> get()
      CREATE -> create()
      else -> cancel()
    }
  }

  /** Unlocked from the "Lockwell" entry: now list what fits. */
  private fun listAfterUnlock() {
    val request = PendingIntentHandler.retrieveBeginGetCredentialRequest(intent) ?: return cancel()
    background({
      val result = Intent()
      PendingIntentHandler.setBeginGetCredentialResponse(result, entries(this, request))
      JSONObject().put("ok", true).also { pendingResult = result }
    }) { res -> if (res.has("error")) fail(res.getString("error")) else done(pendingResult ?: Intent()) }
  }

  private var pendingResult: Intent? = null

  private fun get() {
    val request = PendingIntentHandler.retrieveProviderGetCredentialRequest(intent) ?: return cancel()
    val info = request.callingAppInfo
    val credential = intent.getStringExtra(CREDENTIAL)
    val item = intent.getStringExtra(ITEM)
    if (credential != null) {
      val option = request.credentialOptions.filterIsInstance<GetPublicKeyCredentialOption>().firstOrNull() ?: return fail("This request isn't for a passkey.")
      background({
        val origin = LockwellCredentialService.origin(info)
        JSONObject(Native.passkeyGet(origin, info.packageName, LockwellCredentialService.certHash(info), option.requestJson, credential, option.clientDataHash ?: ByteArray(0)))
      }) { res ->
        when {
          res.optBoolean("reprompt") -> confirm(res.getString("item_id")) { get() }
          res.has("error") -> fail(res.getString("error"))
          else -> {
            val result = Intent()
            PendingIntentHandler.setGetCredentialResponse(result, GetCredentialResponse(PublicKeyCredential(res.getString("response"))))
            done(result)
          }
        }
      }
      return
    }
    if (item != null) {
      if (request.credentialOptions.none { it is GetPasswordOption }) return fail("This request isn't for a password.")
      val creds = JSONObject(Native.credentials(item))
      if (creds.optBoolean("reprompt")) return confirm(item) { get() }
      if (creds.has("error")) return fail(creds.getString("error"))
      val user = text(creds, "username")
      val pw = text(creds, "password")
      if (user.isEmpty() || pw.isEmpty()) return fail("That login has no username or password.")
      val result = Intent()
      PendingIntentHandler.setGetCredentialResponse(result, GetCredentialResponse(PasswordCredential(user, pw)))
      done(result)
      return
    }
    cancel()
  }

  private fun create() {
    val request = PendingIntentHandler.retrieveProviderCreateCredentialRequest(intent) ?: return cancel()
    val info = request.callingAppInfo
    when (val r = request.callingRequest) {
      is CreatePublicKeyCredentialRequest -> background({
        val origin = LockwellCredentialService.origin(info)
        JSONObject(Native.passkeyCreate(origin, info.packageName, LockwellCredentialService.certHash(info), r.requestJson))
      }) { res ->
        if (res.has("error")) return@background fail(res.getString("error"))
        Toast.makeText(this, "Passkey saved in Lockwell", Toast.LENGTH_SHORT).show()
        val result = Intent()
        PendingIntentHandler.setCreateCredentialResponse(result, CreatePublicKeyCredentialResponse(res.getString("response")))
        done(result)
      }
      is CreatePasswordRequest -> background({
        JSONObject(Native.saveLogin(info.packageName, "", r.id, r.password))
      }) { res ->
        if (res.has("error")) return@background fail(res.getString("error"))
        Toast.makeText(this, "Saved in Lockwell", Toast.LENGTH_SHORT).show()
        val result = Intent()
        PendingIntentHandler.setCreateCredentialResponse(result, CreatePasswordResponse())
        done(result)
      }
      else -> fail("Lockwell can't save this kind of sign-in.")
    }
  }
}
