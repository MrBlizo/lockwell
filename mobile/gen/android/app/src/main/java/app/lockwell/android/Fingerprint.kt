package app.lockwell.android

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricManager.Authenticators.BIOMETRIC_STRONG
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Fingerprint unlock. A random key (made by the Rust core) is encrypted with an
 * AES key that lives in the Android Keystore and can only be used right after a
 * strong biometric check. New fingerprints added to the phone invalidate it.
 */
object Fingerprint {
  private const val ALIAS = "lockwell-fingerprint"
  const val CHANGED = "The fingerprints on this phone changed. Unlock with the master password, then turn fingerprint unlock on again."

  class Failed(message: String, val cancelled: Boolean = false) : Exception(message)

  fun status(activity: FragmentActivity): Pair<Boolean, String?> {
    return when (BiometricManager.from(activity).canAuthenticate(BIOMETRIC_STRONG)) {
      BiometricManager.BIOMETRIC_SUCCESS -> Pair(true, null)
      BiometricManager.BIOMETRIC_ERROR_NONE_ENROLLED -> Pair(false, "Add a fingerprint in the phone's settings first.")
      BiometricManager.BIOMETRIC_ERROR_NO_HARDWARE, BiometricManager.BIOMETRIC_ERROR_HW_UNAVAILABLE ->
        Pair(false, "This phone has no fingerprint sensor Lockwell can use.")
      else -> Pair(false, "Fingerprint unlock isn't available on this phone.")
    }
  }

  private fun keyStore(): KeyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

  private fun newKey(): SecretKey {
    val spec = KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
      .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
      .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
      .setKeySize(256)
      .setUserAuthenticationRequired(true)
      .setInvalidatedByBiometricEnrollment(true)
      .apply {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
          setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
        }
      }
      .build()
    val gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
    gen.init(spec)
    return gen.generateKey()
  }

  fun forget() {
    try {
      keyStore().deleteEntry(ALIAS)
    } catch (_: Exception) {
    }
  }

  private fun encryptCipher(): Cipher {
    forget() // a fresh key each time it is turned on
    return Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.ENCRYPT_MODE, newKey()) }
  }

  private fun decryptCipher(iv: ByteArray): Cipher {
    val key = keyStore().getKey(ALIAS, null) as? SecretKey ?: throw Failed(CHANGED)
    return try {
      Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, iv)) }
    } catch (e: KeyPermanentlyInvalidatedException) {
      forget()
      throw Failed(CHANGED)
    }
  }

  private fun ask(
    activity: FragmentActivity,
    cipher: Cipher,
    title: String,
    negative: String,
    done: (Result<Cipher>) -> Unit,
  ) {
    activity.runOnUiThread {
      val prompt = BiometricPrompt(activity, ContextCompat.getMainExecutor(activity), object : BiometricPrompt.AuthenticationCallback() {
        override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
          val c = result.cryptoObject?.cipher
          done(if (c != null) Result.success(c) else Result.failure(Failed("The fingerprint check didn't finish.")))
        }

        override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
          val cancelled = errorCode == BiometricPrompt.ERROR_NEGATIVE_BUTTON ||
            errorCode == BiometricPrompt.ERROR_USER_CANCELED || errorCode == BiometricPrompt.ERROR_CANCELED
          done(Result.failure(Failed(if (cancelled) "Cancelled." else errString.toString(), cancelled)))
        }
      })
      val info = BiometricPrompt.PromptInfo.Builder()
        .setTitle(title)
        .setNegativeButtonText(negative)
        .setAllowedAuthenticators(BIOMETRIC_STRONG)
        .build()
      prompt.authenticate(info, BiometricPrompt.CryptoObject(cipher))
    }
  }

  /** Encrypt [secret] (asks for the fingerprint). Gives back (ciphertext, iv). */
  fun seal(activity: FragmentActivity, secret: ByteArray, done: (Result<Pair<ByteArray, ByteArray>>) -> Unit) {
    val cipher = try {
      encryptCipher()
    } catch (e: Exception) {
      done(Result.failure(Failed("Couldn't set up fingerprint unlock: ${e.message}")))
      return
    }
    ask(activity, cipher, "Turn on fingerprint unlock", "Cancel") { r ->
      done(r.mapCatching { c -> Pair(c.doFinal(secret), c.iv) })
    }
  }

  /** Decrypt what [seal] made (asks for the fingerprint). */
  fun open(activity: FragmentActivity, sealed: ByteArray, iv: ByteArray, negative: String, done: (Result<ByteArray>) -> Unit) {
    val cipher = try {
      decryptCipher(iv)
    } catch (e: Exception) {
      done(Result.failure(if (e is Failed) e else Failed(CHANGED)))
      return
    }
    ask(activity, cipher, "Unlock Lockwell", negative) { r ->
      done(r.mapCatching { c -> c.doFinal(sealed) })
    }
  }
}
