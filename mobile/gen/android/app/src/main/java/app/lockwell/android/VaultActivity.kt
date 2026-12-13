package app.lockwell.android

import android.os.Bundle
import android.text.InputType
import android.util.Base64
import android.view.View
import android.view.WindowManager
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.TextView
import android.widget.Toast
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import org.json.JSONObject
import java.util.Arrays
import java.util.concurrent.Executors

/**
 * A screen that opens the vault (fingerprint or master password) before it
 * does its work in [proceed]: filling for autofill, or answering Android's
 * Credential Manager. It also asks again for "ask again" items.
 */
abstract class VaultActivity : AppCompatActivity() {
  protected val worker = Executors.newSingleThreadExecutor()

  /** A string value; "" for a missing or null one (optString gives "null" for JSON null). */
  protected fun text(o: JSONObject, key: String): String = if (o.isNull(key)) "" else o.optString(key, "")
  protected var dialog: AlertDialog? = null
  /** The fingerprint unlock setup (sealed key), when there is one. */
  protected var fingerprintSetup: JSONObject? = null

  /** The vault is open: do this screen's work. */
  protected abstract fun proceed()

  override fun onCreate(savedInstanceState: Bundle?) {
    super.onCreate(savedInstanceState)
    window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
    window.decorView.importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS
  }

  /** Check there is a vault, then unlock it if needed and [proceed]. */
  protected fun open() {
    Native.init(filesDir.absolutePath)
    val state = JSONObject(Native.state())
    if (state.has("error") || !state.optBoolean("has_vault")) {
      Toast.makeText(this, "Open Lockwell to set up your vault first.", Toast.LENGTH_LONG).show()
      return cancel()
    }
    fingerprintSetup = state.optJSONObject("fingerprint")
    if (state.optBoolean("unlocked")) proceed() else unlock(fingerprintSetup)
  }

  override fun onDestroy() {
    dialog?.dismiss()
    worker.shutdown()
    super.onDestroy()
  }

  protected open fun cancel() {
    setResult(RESULT_CANCELED)
    finish()
  }

  protected fun background(work: () -> JSONObject, then: (JSONObject) -> Unit) {
    worker.execute {
      val r = try {
        work()
      } catch (e: Exception) {
        JSONObject().put("error", e.message ?: "Something went wrong.")
      }
      runOnUiThread { if (!isFinishing) then(r) }
    }
  }

  // ---------------------------------------------------------------- unlock

  protected fun unlock(fingerprint: JSONObject?) {
    if (fingerprint == null) return askPassword(null)
    val sealed = Base64.decode(fingerprint.getString("sealed"), Base64.NO_WRAP)
    val iv = Base64.decode(fingerprint.getString("iv"), Base64.NO_WRAP)
    Fingerprint.open(this, sealed, iv, "Use master password") { r ->
      r.onSuccess { key ->
        background({ JSONObject(Native.unlockKey(key)).also { Arrays.fill(key, 0) } }) { res ->
          if (res.has("error")) askPassword(res.getString("error")) else proceed()
        }
      }.onFailure { e ->
        if (e is Fingerprint.Failed && e.cancelled && e.message == "Cancelled.") askPassword(null)
        else askPassword(e.message)
      }
    }
  }

  protected fun askPassword(problem: String?) {
    val input = EditText(this).apply {
      inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
      hint = "Master password"
      importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO
    }
    val box = LinearLayout(this).apply {
      orientation = LinearLayout.VERTICAL
      val pad = (20 * resources.displayMetrics.density).toInt()
      setPadding(pad, pad / 2, pad, 0)
      if (problem != null) addView(TextView(this@VaultActivity).apply { text = problem })
      addView(input)
    }
    dialog = MaterialAlertDialogBuilder(this)
      .setTitle("Unlock Lockwell")
      .setView(box)
      .setNegativeButton("Cancel") { _, _ -> cancel() }
      .setPositiveButton("Unlock", null)
      .setOnCancelListener { cancel() }
      .create()
    dialog!!.setOnShowListener {
      val ok = dialog!!.getButton(AlertDialog.BUTTON_POSITIVE)
      ok.setOnClickListener {
        val pw = input.text.toString()
        if (pw.isEmpty()) return@setOnClickListener
        ok.isEnabled = false
        ok.text = "Unlocking…"
        background({ JSONObject(Native.unlockPassword(pw)) }) { res ->
          if (res.has("error")) {
            ok.isEnabled = true
            ok.text = "Unlock"
            input.error = res.getString("error")
          } else {
            dialog?.setOnDismissListener(null)
            dialog?.setOnCancelListener(null)
            dialog?.dismiss()
            proceed()
          }
        }
      }
    }
    dialog!!.show()
  }

  // ---------------------------------------------------------------- ask again

  /** "Ask again" login: the fingerprint (or master password) before it is filled. */
  protected fun confirm(id: String, then: () -> Unit) {
    val fp = fingerprintSetup ?: return confirmWithPassword(id, null, then)
    val sealed = Base64.decode(fp.getString("sealed"), Base64.NO_WRAP)
    val iv = Base64.decode(fp.getString("iv"), Base64.NO_WRAP)
    Fingerprint.open(this, sealed, iv, "Use master password") { r ->
      r.onSuccess { key ->
        background({ JSONObject(Native.confirmKey(id, key)).also { Arrays.fill(key, 0) } }) { res ->
          if (res.has("error")) confirmWithPassword(id, res.getString("error"), then) else then()
        }
      }.onFailure { e ->
        if (e is Fingerprint.Failed && e.cancelled && e.message == "Cancelled.") confirmWithPassword(id, null, then)
        else confirmWithPassword(id, e.message, then)
      }
    }
  }

  protected fun confirmWithPassword(id: String, problem: String?, then: () -> Unit) {
    val input = EditText(this).apply {
      inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
      hint = "Master password"
      importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO
    }
    val box = LinearLayout(this).apply {
      orientation = LinearLayout.VERTICAL
      val pad = (20 * resources.displayMetrics.density).toInt()
      setPadding(pad, pad / 2, pad, 0)
      addView(TextView(this@VaultActivity).apply { text = problem ?: "This login asks again before it is filled." })
      addView(input)
    }
    dialog = MaterialAlertDialogBuilder(this)
      .setTitle("Confirm it's you")
      .setView(box)
      .setNegativeButton("Cancel") { _, _ -> cancel() }
      .setPositiveButton("Confirm", null)
      .setOnCancelListener { cancel() }
      .create()
    dialog!!.setOnShowListener {
      val ok = dialog!!.getButton(AlertDialog.BUTTON_POSITIVE)
      ok.setOnClickListener {
        val pw = input.text.toString()
        if (pw.isEmpty()) return@setOnClickListener
        ok.isEnabled = false
        background({ JSONObject(Native.confirmPassword(id, pw)) }) { res ->
          if (res.has("error")) {
            ok.isEnabled = true
            input.error = res.getString("error")
          } else {
            dialog?.setOnDismissListener(null)
            dialog?.setOnCancelListener(null)
            dialog?.dismiss()
            then()
          }
        }
      }
    }
    dialog!!.show()
  }

}
