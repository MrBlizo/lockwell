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
