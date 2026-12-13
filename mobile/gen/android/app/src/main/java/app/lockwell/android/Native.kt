package app.lockwell.android

/** Lockwell's Rust core (src/jni.rs). Each call answers with JSON text. */
object Native {
  init {
    System.loadLibrary("lockwell_mobile_lib")
  }

  @JvmStatic external fun init(filesDir: String)
  @JvmStatic external fun state(): String
  @JvmStatic external fun unlockPassword(password: String): String
  @JvmStatic external fun unlockKey(key: ByteArray): String
  /** [fromPlayStore]: the app may be matched to website logins by its name. */
  @JvmStatic external fun offer(packageName: String, webDomain: String, fromPlayStore: Boolean): String
  /** The login's username and password; {"reprompt": true} when it asks again and isn't confirmed. */
  @JvmStatic external fun credentials(id: String): String
  /** Confirm an "ask again" item with the master password, or the fingerprint's key. */
  @JvmStatic external fun confirmPassword(id: String, password: String): String
  @JvmStatic external fun confirmKey(id: String, key: ByteArray): String
  @JvmStatic external fun remember(id: String, packageName: String): String
  @JvmStatic external fun saveLogin(packageName: String, webDomain: String, username: String, password: String): String

  // Credential Manager (Android 14+). [origin]: a browser's page origin, or "" for an app
  // (then the website's asset links must name [packageName] and [cert], its SHA-256).
  /** {"json": Google's list of browsers that may speak for websites} (may go online). */
  @JvmStatic external fun browserAllowlist(): String
  @JvmStatic external fun passkeyList(origin: String, packageName: String, cert: ByteArray, requestJson: String): String
  /** {"response": AuthenticationResponseJSON}, or {"reprompt": true, "item_id"} for "ask again". */
  @JvmStatic external fun passkeyGet(origin: String, packageName: String, cert: ByteArray, requestJson: String, credentialId: String, clientDataHash: ByteArray): String
  /** Makes and saves a passkey: {"response": RegistrationResponseJSON}. */
  @JvmStatic external fun passkeyCreate(origin: String, packageName: String, cert: ByteArray, requestJson: String): String
}

/** Whether [pkg] was installed from an app store that checks who publishes under a name. */
fun installedFromStore(context: android.content.Context, pkg: String): Boolean {
  if (pkg.isEmpty()) return false
  val stores = setOf("com.android.vending", "com.sec.android.app.samsungapps")
  return try {
    val installer = if (android.os.Build.VERSION.SDK_INT >= 30) {
      context.packageManager.getInstallSourceInfo(pkg).installingPackageName
    } else {
      @Suppress("DEPRECATION") context.packageManager.getInstallerPackageName(pkg)
    }
    installer in stores
  } catch (_: Exception) {
    false
  }
}
