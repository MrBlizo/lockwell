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

  override fun onFillRequest(request: FillRequest, cancellationSignal: CancellationSignal, callback: FillCallback) {
    val structure = request.fillContexts.lastOrNull()?.structure ?: return callback.onSuccess(null)
    val form = FormParser.parse(structure)
    if (form.isEmpty || isLockwell(structure)) return callback.onSuccess(null)

    val intent = Intent(this, AutofillActivity::class.java)
      .putExtra(AutofillActivity.MODE, AutofillActivity.FILL)
      .putExtra(AutofillActivity.PACKAGE, form.packageName)
      .putExtra(AutofillActivity.DOMAIN, form.webDomain)
      .putParcelableArrayListExtra(AutofillActivity.USERNAMES, ArrayList<AutofillId>(form.usernames))
      .putParcelableArrayListExtra(AutofillActivity.PASSWORDS, ArrayList<AutofillId>(form.passwords))
    val sender = PendingIntent.getActivity(
      this, requests.getAndIncrement(), intent,
      PendingIntent.FLAG_CANCEL_CURRENT or PendingIntent.FLAG_MUTABLE,
    ).intentSender

    // One locked entry: after unlocking and picking, AutofillActivity returns
    // the real values and Android fills them straight away.
    val shown = presentation(packageName, "Fill with Lockwell")
    val locked = Dataset.Builder(shown)
    form.ids.forEach { locked.setValue(it, null, shown) }
    locked.setAuthentication(sender)
    val response = FillResponse.Builder().addDataset(locked.build())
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
