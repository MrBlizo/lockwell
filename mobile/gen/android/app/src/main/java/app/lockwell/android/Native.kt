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
  @JvmStatic external fun offer(packageName: String, webDomain: String): String
  @JvmStatic external fun credentials(id: String): String
  @JvmStatic external fun remember(id: String, packageName: String): String
  @JvmStatic external fun saveLogin(packageName: String, webDomain: String, username: String, password: String): String
}
