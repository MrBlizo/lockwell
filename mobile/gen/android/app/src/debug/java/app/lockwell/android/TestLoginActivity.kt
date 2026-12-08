package app.lockwell.android

import android.app.Activity
import android.os.Bundle
import android.text.InputType
import android.widget.EditText
import android.widget.LinearLayout

/** Debug builds only: a plain login form for mobile/tests/emulator.sh. */
class TestLoginActivity : Activity() {
  override fun onCreate(savedInstanceState: Bundle?) {
    super.onCreate(savedInstanceState)
    val pad = (32 * resources.displayMetrics.density).toInt()
    setContentView(LinearLayout(this).apply {
      orientation = LinearLayout.VERTICAL
      setPadding(pad, pad * 3, pad, pad)
      addView(EditText(this@TestLoginActivity).apply {
        contentDescription = "username field"
        inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_EMAIL_ADDRESS
      })
      addView(EditText(this@TestLoginActivity).apply {
        contentDescription = "password field"
        inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
      })
    })
  }
}
