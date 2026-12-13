package app.lockwell.android

import android.app.PendingIntent
import android.content.Intent
import android.os.CancellationSignal
import android.service.autofill.AutofillService
import android.service.autofill.Dataset
import android.service.autofill.FillCallback
import android.service.autofill.FillRequest
import android.service.autofill.FillResponse
import android.service.autofill.SaveCallback
import android.service.autofill.SaveInfo
import android.service.autofill.SaveRequest
import android.view.autofill.AutofillId
import android.widget.RemoteViews
import org.json.JSONObject
import java.util.concurrent.atomic.AtomicInteger

/**
 * Lockwell as the phone's autofill service. It only looks at which fields are
 * on screen; the vault is opened in [AutofillActivity] after the person taps
 * "Fill with Lockwell" (and unlocks, if needed).
 */
class LockwellAutofillService : AutofillService() {
  companion object {
    private val requests = AtomicInteger(1)

    fun presentation(packageName: String, text: String): RemoteViews =
      RemoteViews(packageName, R.layout.autofill_item).apply { setTextViewText(R.id.autofill_text, text) }
  }

  /** Lockwell's own screens (the master password) are never filled or saved. */
  private fun isLockwell(structure: android.app.assist.AssistStructure): Boolean =
    structure.activityComponent?.className in setOf(MainActivity::class.java.name, AutofillActivity::class.java.name)

  private fun unlocked(): Boolean = try {
    Native.init(filesDir.absolutePath)
    JSONObject(Native.state()).optBoolean("unlocked")
  } catch (_: Throwable) {
    false
  }

  /** Ready-to-fill entries for the logins that match (at most 5). An "ask again"
   *  login opens [AutofillActivity] for the fingerprint first. */
  private fun directDatasets(form: Form, fromStore: Boolean, sender: (String) -> android.content.IntentSender): List<Dataset> {
    val offer = JSONObject(Native.offer(form.packageName, form.webDomain, fromStore))
    if (offer.has("error") || !offer.isNull("warning") && offer.optString("warning").isNotEmpty()) return emptyList()
    val matches = offer.optJSONArray("matches") ?: return emptyList()
    val out = mutableListOf<Dataset>()
    for (i in 0 until minOf(matches.length(), 5)) {
      val m = matches.getJSONObject(i)
      val creds = JSONObject(Native.credentials(m.getString("id")))
      if (creds.optBoolean("reprompt")) {
        val user = if (m.isNull("username")) "" else m.optString("username")
        val shown = presentation(packageName, (if (user.isEmpty()) m.getString("title") else "${m.getString("title")} · $user") + " 🔒")
        val d = Dataset.Builder(shown)
        form.ids.forEach { d.setValue(it, null, shown) }
        d.setAuthentication(sender(m.getString("id")))
        out.add(d.build())
        continue
      }
      if (creds.has("error")) continue
      val user = if (creds.isNull("username")) "" else creds.optString("username")
      val pw = if (creds.isNull("password")) "" else creds.optString("password")
      val label = if (user.isEmpty()) m.getString("title") else "${m.getString("title")} · $user"
      val shown = presentation(packageName, label)
      val d = Dataset.Builder(shown)
      var any = false
      if (user.isNotEmpty()) form.usernames.forEach { d.setValue(it, android.view.autofill.AutofillValue.forText(user)); any = true }
      if (pw.isNotEmpty()) form.passwords.forEach { d.setValue(it, android.view.autofill.AutofillValue.forText(pw)); any = true }
      if (any) out.add(d.build())
    }
    return out
  }

  override fun onFillRequest(request: FillRequest, cancellationSignal: CancellationSignal, callback: FillCallback) {
    val structure = request.fillContexts.lastOrNull()?.structure ?: return callback.onSuccess(null)
    val form = FormParser.parse(structure)
    if (form.isEmpty || isLockwell(structure)) return callback.onSuccess(null)

    val fromStore = form.webDomain.isEmpty() && installedFromStore(this, form.packageName)
    // Opens Lockwell's fill screen; with an item, fills that login (after the fingerprint).
    fun opener(item: String?): android.content.IntentSender {
      val intent = Intent(this, AutofillActivity::class.java)
        .putExtra(AutofillActivity.MODE, AutofillActivity.FILL)
        .putExtra(AutofillActivity.PACKAGE, form.packageName)
        .putExtra(AutofillActivity.DOMAIN, form.webDomain)
        .putExtra(AutofillActivity.FROM_STORE, fromStore)
        .putParcelableArrayListExtra(AutofillActivity.USERNAMES, ArrayList<AutofillId>(form.usernames))
        .putParcelableArrayListExtra(AutofillActivity.PASSWORDS, ArrayList<AutofillId>(form.passwords))
      if (item != null) intent.putExtra(AutofillActivity.ITEM, item)
      return PendingIntent.getActivity(
        this, requests.getAndIncrement(), intent,
        PendingIntent.FLAG_CANCEL_CURRENT or PendingIntent.FLAG_MUTABLE,
      ).intentSender
    }
    val sender = opener(null)

    val response = FillResponse.Builder()
    // Unlocked: the matching logins themselves, filled with one tap.
    val direct = if (unlocked()) directDatasets(form, fromStore) { opener(it) } else emptyList()
    direct.forEach { response.addDataset(it) }
    // And an entry that opens Lockwell (unlock, pick, fill): after it, Android
    // fills the returned values straight away.
    val shown = presentation(packageName, if (direct.isEmpty()) "Fill with Lockwell" else "Other login with Lockwell…")
    val locked = Dataset.Builder(shown)
    form.ids.forEach { locked.setValue(it, null, shown) }
    locked.setAuthentication(sender)
    response.addDataset(locked.build())
    if (form.passwords.isNotEmpty()) {
      var type = SaveInfo.SAVE_DATA_TYPE_PASSWORD
      if (form.usernames.isNotEmpty()) type = type or SaveInfo.SAVE_DATA_TYPE_USERNAME
      val save = SaveInfo.Builder(type, form.passwords.toTypedArray())
      if (form.usernames.isNotEmpty()) save.setOptionalIds(form.usernames.toTypedArray())
      response.setSaveInfo(save.build())
    }
    callback.onSuccess(response.build())
  }

  override fun onSaveRequest(request: SaveRequest, callback: SaveCallback) {
    val structure = request.fillContexts.lastOrNull()?.structure ?: return callback.onFailure(null)
    val form = FormParser.parse(structure)
    val password = form.typedPassword()
    if (password.isEmpty() || isLockwell(structure)) return callback.onSuccess()
    // Kept in this process only (not in the intent, which the system holds on to).
    val token = AutofillActivity.holdForSaving(form.packageName, form.webDomain, form.typedUsername(), password)
    val intent = Intent(this, AutofillActivity::class.java)
      .putExtra(AutofillActivity.MODE, AutofillActivity.SAVE)
      .putExtra(AutofillActivity.TOKEN, token)
      .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
    val sender = PendingIntent.getActivity(
      this, requests.getAndIncrement(), intent,
      PendingIntent.FLAG_CANCEL_CURRENT or PendingIntent.FLAG_IMMUTABLE,
    ).intentSender
    callback.onSuccess(sender)
  }
}
