package app.lockwell.android

import android.app.assist.AssistStructure
import android.text.InputType
import android.view.View
import android.view.autofill.AutofillId
import java.util.Locale

/** The login fields Android showed Lockwell, and where they are. */
class Form(
  val packageName: String,
  val webDomain: String,
  val usernames: List<AutofillId>,
  val passwords: List<AutofillId>,
  /** Typed values (for saving), by field. */
  val values: Map<AutofillId, String>,
) {
  val ids: List<AutofillId> get() = usernames + passwords
  val isEmpty: Boolean get() = usernames.isEmpty() && passwords.isEmpty()

  fun typedUsername(): String = usernames.firstNotNullOfOrNull { values[it]?.takeIf(String::isNotBlank) } ?: ""
  fun typedPassword(): String = passwords.firstNotNullOfOrNull { values[it]?.takeIf(String::isNotEmpty) } ?: ""
}

object FormParser {
  private val passwordWords = listOf("password", "passwd", "pwd", "passcode", "mot de passe", "contraseña", "kennwort", "senha", "パスワード")
  private val userWords = listOf("user", "login", "email", "e-mail", "account", "username", "identifier", "phone", "courriel")
  private val skipWords = listOf("search", "captcha", "otp", "one-time", "verification", "code", "promo", "coupon")

  private class Field(val id: AutofillId, val kind: Int, val value: String?)

  private const val OTHER = 0
  private const val USER = 1
  private const val PASSWORD = 2

  fun parse(structure: AssistStructure): Form {
    val fields = mutableListOf<Field>()
    var domain = ""
    for (i in 0 until structure.windowNodeCount) {
      walk(structure.getWindowNodeAt(i).rootViewNode, fields) { d -> if (domain.isEmpty()) domain = d }
    }
    var users = fields.filter { it.kind == USER }.map { it.id }
    val passwords = fields.filter { it.kind == PASSWORD }.map { it.id }
    // No labelled username: the text field just before the first password field.
    if (users.isEmpty() && passwords.isNotEmpty()) {
      val first = fields.indexOfFirst { it.kind == PASSWORD }
      fields.subList(0, first).lastOrNull { it.kind == OTHER }?.let { users = listOf(it.id) }
    }
    val values = fields.mapNotNull { f -> f.value?.let { f.id to it } }.toMap()
    return Form(structure.activityComponent?.packageName ?: "", domain, users, passwords, values)
  }

  private fun walk(node: AssistStructure.ViewNode, out: MutableList<Field>, onDomain: (String) -> Unit) {
    node.webDomain?.takeIf { it.isNotBlank() }?.let(onDomain)
    val id = node.autofillId
    if (id != null && node.autofillType == View.AUTOFILL_TYPE_TEXT &&
      node.importantForAutofill != View.IMPORTANT_FOR_AUTOFILL_NO &&
      node.importantForAutofill != View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS
    ) {
      val kind = classify(node)
      if (kind != null) {
        val v = node.autofillValue
        out.add(Field(id, kind, if (v != null && v.isText) v.textValue.toString() else null))
      }
    }
    if (node.importantForAutofill == View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS) return
    for (i in 0 until node.childCount) walk(node.getChildAt(i), out, onDomain)
  }

  /** USER, PASSWORD, OTHER (a plain text field), or null (not a field to fill). */
  private fun classify(node: AssistStructure.ViewNode): Int? {
    val hints = node.autofillHints?.map { it.lowercase(Locale.ROOT) } ?: emptyList()
    if (hints.any { it.contains("password") && !it.contains("new") }) return PASSWORD
    if (hints.any { it.contains("newpassword") || it.contains("new-password") }) return PASSWORD
    if (hints.any { it.contains("username") || it.contains("email") || it == "phone" }) return USER
    if (hints.any { it.contains("otp") || it.contains("sms") || it.contains("creditcard") }) return null

    val html = node.htmlInfo
    if (html != null) {
      if (html.tag?.lowercase(Locale.ROOT) != "input") return null
      val attrs = html.attributes?.associate { it.first.lowercase(Locale.ROOT) to (it.second ?: "").lowercase(Locale.ROOT) } ?: emptyMap()
      when (attrs["type"]) {
        "password" -> return PASSWORD
        "email", "tel" -> return USER
        "hidden", "submit", "button", "checkbox", "radio", "search", "number" -> return null
      }
      val ac = attrs["autocomplete"] ?: ""
      if (ac.contains("current-password") || ac.contains("new-password")) return PASSWORD
      if (ac.contains("username") || ac.contains("email")) return USER
      if (ac.contains("one-time-code")) return null
      val words = listOf(attrs["name"], attrs["id"], attrs["placeholder"], attrs["aria-label"]).joinToString(" ") { it ?: "" }
      return byWords(words) ?: OTHER
    }

    val type = node.inputType
    if (type and InputType.TYPE_MASK_CLASS == InputType.TYPE_CLASS_TEXT) {
      when (type and InputType.TYPE_MASK_VARIATION) {
        InputType.TYPE_TEXT_VARIATION_PASSWORD, InputType.TYPE_TEXT_VARIATION_WEB_PASSWORD,
        InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD -> return PASSWORD
        InputType.TYPE_TEXT_VARIATION_EMAIL_ADDRESS, InputType.TYPE_TEXT_VARIATION_WEB_EMAIL_ADDRESS -> return USER
      }
    } else if (type and InputType.TYPE_MASK_CLASS == InputType.TYPE_CLASS_NUMBER) {
      if (type and InputType.TYPE_MASK_VARIATION == InputType.TYPE_NUMBER_VARIATION_PASSWORD) return PASSWORD
      return null
    } else if (type != InputType.TYPE_NULL || node.className?.contains("EditText") != true) {
      return null
    }
    val words = listOf(node.idEntry, node.hint, node.text?.toString(), node.contentDescription?.toString()).joinToString(" ") { it ?: "" }
    return byWords(words) ?: OTHER
  }

  private fun byWords(raw: String): Int? {
    val s = raw.lowercase(Locale.ROOT)
    if (skipWords.any { s.contains(it) }) return null
    if (passwordWords.any { s.contains(it) }) return PASSWORD
    if (userWords.any { s.contains(it) }) return USER
    return null
  }
}
