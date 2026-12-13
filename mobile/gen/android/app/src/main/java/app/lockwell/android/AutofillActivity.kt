package app.lockwell.android

import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.os.PersistableBundle
import android.text.Editable
import android.text.TextWatcher
import android.view.View
import android.view.autofill.AutofillId
import android.view.autofill.AutofillManager
import android.view.autofill.AutofillValue
import android.widget.ArrayAdapter
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ListView
import android.widget.TextView
import android.widget.Toast
import android.service.autofill.Dataset
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import org.json.JSONObject
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap

/**
 * Opens the vault for autofill: fingerprint (or master password), then lets
 * the person pick a login to fill, or saves the login they just typed.
 */
class AutofillActivity : VaultActivity() {
  companion object {
    const val MODE = "mode"
    const val FILL = "fill"
    const val SAVE = "save"
    const val PACKAGE = "package"
    const val DOMAIN = "domain"
    const val USERNAMES = "usernames"
    const val PASSWORDS = "passwords"
    const val TOKEN = "token"
    const val FROM_STORE = "from_store"
    /** Fill this login (an "ask again" one picked in the suggestions). */
    const val ITEM = "item"

    private class ToSave(val packageName: String, val domain: String, val username: String, val password: String)

    private val held = ConcurrentHashMap<String, ToSave>()

    fun holdForSaving(packageName: String, domain: String, username: String, password: String): String {
      val token = UUID.randomUUID().toString()
      held[token] = ToSave(packageName, domain, username, password)
      return token
    }
  }

  override fun onCreate(savedInstanceState: Bundle?) {
    super.onCreate(savedInstanceState)
    if (!isFinishing) open()
  }

  override fun proceed() {
    val item = intent.getStringExtra(ITEM)
    when {
      intent.getStringExtra(MODE) == SAVE -> save()
      item != null -> fill(Choice(item, "", true, true), intent.getStringExtra(PACKAGE) ?: "", intent.getStringExtra(DOMAIN) ?: "")
      else -> pick()
    }
  }

  // ---------------------------------------------------------------- fill

  private class Choice(val id: String, val label: String, val matched: Boolean, val exact: Boolean) {
    override fun toString() = label
  }

  private fun pick() {
    val pkg = intent.getStringExtra(PACKAGE) ?: ""
    val domain = intent.getStringExtra(DOMAIN) ?: ""
    val offer = JSONObject(Native.offer(pkg, domain, intent.getBooleanExtra(FROM_STORE, false)))
    if (offer.has("error")) {
      Toast.makeText(this, offer.getString("error"), Toast.LENGTH_LONG).show()
      return cancel()
    }
    val warning = text(offer, "warning")
    if (warning.isNotEmpty()) {
      dialog = MaterialAlertDialogBuilder(this)
        .setTitle("This may be a fake site")
        .setMessage(warning)
        .setPositiveButton("OK") { _, _ -> cancel() }
        .setOnCancelListener { cancel() }
        .show()
      return
    }
    val choices = mutableListOf<Choice>()
    fun add(arr: org.json.JSONArray?, matched: Boolean) {
      if (arr == null) return
      for (i in 0 until arr.length()) {
        val c = arr.getJSONObject(i)
        val user = text(c, "username")
        choices.add(Choice(c.getString("id"), if (user.isEmpty()) c.getString("title") else "${c.getString("title")}\n$user", matched, c.optBoolean("exact")))
      }
    }
    add(offer.optJSONArray("matches"), true)
    add(offer.optJSONArray("others"), false)
    if (choices.isEmpty()) {
      Toast.makeText(this, "There are no logins in Lockwell yet.", Toast.LENGTH_LONG).show()
      return cancel()
    }
    val matchedCount = choices.count { it.matched }
    // One login that certainly belongs here: fill it without asking.
    val certain = choices.filter { it.exact }
    if (certain.size == 1) return fill(certain[0], pkg, domain)
    // Some matches: show only those, with a way to the rest.
    val others = Choice("", "Other logins…", false, false)
    val first = if (matchedCount > 0) choices.filter { it.matched } + others else choices
    val adapter = ArrayAdapter(this, android.R.layout.simple_list_item_1, first.toMutableList())
    val list = ListView(this).apply { this.adapter = adapter }
    val search = EditText(this).apply {
      hint = "Search logins"
      importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO
      addTextChangedListener(object : TextWatcher {
        override fun beforeTextChanged(s: CharSequence?, a: Int, b: Int, c: Int) {}
        override fun onTextChanged(s: CharSequence?, a: Int, b: Int, c: Int) {}
        override fun afterTextChanged(s: Editable?) {
          val q = s.toString().trim().lowercase()
          adapter.clear()
          adapter.addAll(if (q.isEmpty()) choices else choices.filter { it.label.lowercase().contains(q) })
        }
      })
    }
    val box = LinearLayout(this).apply {
      orientation = LinearLayout.VERTICAL
      val pad = (16 * resources.displayMetrics.density).toInt()
      setPadding(pad, 0, pad, 0)
      if (matchedCount == 0) {
        addView(TextView(this@AutofillActivity).apply {
          text = if (domain.isNotEmpty()) "No login saved for $domain. Pick one:" else "No login saved for this app yet. Pick one, and Lockwell will remember it for this app."
          setPadding(0, 0, 0, pad / 2)
        })
      }
      if (matchedCount == 0 && choices.size > 6) addView(search)
      addView(list)
    }
    dialog = MaterialAlertDialogBuilder(this)
      .setTitle(if (domain.isNotEmpty()) "Fill on $domain" else "Fill with Lockwell")
      .setView(box)
      .setNegativeButton("Cancel") { _, _ -> cancel() }
      .setOnCancelListener { cancel() }
      .show()
    list.setOnItemClickListener { _, _, position, _ ->
      val c = adapter.getItem(position) ?: return@setOnItemClickListener
      if (c.id.isEmpty()) {
        // "Other logins…": the whole list, with search.
        adapter.clear()
        adapter.addAll(choices)
        if (search.parent == null) (list.parent as LinearLayout).addView(search, 0)
        return@setOnItemClickListener
      }
      dialog?.setOnCancelListener(null)
      dialog?.dismiss()
      fill(c, pkg, domain)
    }
  }

  @Suppress("DEPRECATION")
  private fun ids(key: String): ArrayList<AutofillId> =
    (if (Build.VERSION.SDK_INT >= 33) intent.getParcelableArrayListExtra(key, AutofillId::class.java) else intent.getParcelableArrayListExtra(key))
      ?: arrayListOf()

  private fun fill(choice: Choice, pkg: String, domain: String) {
    val creds = JSONObject(Native.credentials(choice.id))
    if (creds.optBoolean("reprompt")) return confirm(choice.id) { fill(choice, pkg, domain) }
    if (creds.has("error")) {
      Toast.makeText(this, creds.getString("error"), Toast.LENGTH_LONG).show()
      return cancel()
    }
    // Picked for this app (not certain before): suggest it here next time.
    if (!choice.exact && domain.isEmpty()) Native.remember(choice.id, pkg)
    val shown = LockwellAutofillService.presentation(packageName, choice.label.substringBefore('\n').ifEmpty { "Lockwell" })
    val dataset = Dataset.Builder(shown)
    var any = false
    val user = text(creds, "username")
    val pw = text(creds, "password")
    if (user.isNotEmpty()) ids(USERNAMES).forEach { dataset.setValue(it, AutofillValue.forText(user)); any = true }
    if (pw.isNotEmpty()) ids(PASSWORDS).forEach { dataset.setValue(it, AutofillValue.forText(pw)); any = true }
    if (!any) {
      Toast.makeText(this, "That login has nothing to fill here.", Toast.LENGTH_LONG).show()
      return cancel()
    }
    val otp = text(creds, "otp")
    if (otp.isNotEmpty()) {
      copySensitive(otp)
      Toast.makeText(this, "One-time code copied", Toast.LENGTH_SHORT).show()
    }
    setResult(RESULT_OK, Intent().putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT, dataset.build()))
    finish()
  }

  private fun copySensitive(text: String) {
    val cm = getSystemService(ClipboardManager::class.java)
    val clip = ClipData.newPlainText("Lockwell", text)
    clip.description.extras = PersistableBundle().apply {
      putBoolean(if (Build.VERSION.SDK_INT >= 33) ClipDescription.EXTRA_IS_SENSITIVE else "android.content.extra.IS_SENSITIVE", true)
    }
    cm.setPrimaryClip(clip)
  }

  // ---------------------------------------------------------------- save

  private fun save() {
    val item = held.remove(intent.getStringExtra(TOKEN) ?: "") ?: return cancel()
    val where = if (item.domain.isNotEmpty()) item.domain else "this app"
    background({ JSONObject(Native.saveLogin(item.packageName, item.domain, item.username, item.password)) }) { res ->
      val msg = when {
        res.has("error") -> res.getString("error")
        res.optBoolean("new") -> "Saved a new login for $where in Lockwell."
        else -> "Updated your login for $where in Lockwell."
      }
      Toast.makeText(this, msg, Toast.LENGTH_LONG).show()
      setResult(RESULT_OK)
      finish()
    }
  }
}
