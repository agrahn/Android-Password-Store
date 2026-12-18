/*
 * Copyright © 2014-2026 The Android Password Store Authors. All Rights Reserved.
 * SPDX-License-Identifier: GPL-3.0-only
 */

package app.passwordstore.util.git.operation

import android.view.KeyEvent
import android.view.LayoutInflater
import android.view.View
import android.view.WindowManager
import androidx.annotation.StringRes
import androidx.core.content.edit
import androidx.core.widget.doOnTextChanged
import androidx.fragment.app.FragmentActivity
import app.passwordstore.R
import app.passwordstore.crypto.PGPIdentifier.KeyId
import app.passwordstore.databinding.GitCredentialLayoutBinding
import app.passwordstore.ui.git.base.BaseGitActivity
import app.passwordstore.util.auth.BiometricAuthenticator
import app.passwordstore.util.auth.BiometricAuthenticator.Result as BiometricResult
import app.passwordstore.util.coroutines.DispatcherProvider
import app.passwordstore.util.crypto.AESEncryption
import app.passwordstore.util.crypto.AESEncryption.KeyType
import app.passwordstore.util.extensions.wipe
import app.passwordstore.util.git.sshj.SshKey
import app.passwordstore.util.settings.AuthMode
import app.passwordstore.util.settings.PreferenceKeys
import com.github.michaelbull.result.get
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import java.security.KeyPair
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.coroutines.Continuation
import kotlin.coroutines.resume
import kotlin.coroutines.suspendCoroutine
import kotlinx.coroutines.runBlocking
import net.schmizz.sshj.common.DisconnectReason
import net.schmizz.sshj.common.SSHException
import net.schmizz.sshj.userauth.UserAuthException
import net.schmizz.sshj.userauth.password.PasswordFinder
import net.schmizz.sshj.userauth.password.Resource

class CredentialFinder(
  private val callingActivity: FragmentActivity,
  private val authMode: AuthMode,
  private val dispatcherProvider: DispatcherProvider,
) : PasswordFinder {

  private val repository = (callingActivity as BaseGitActivity).repository
  private val gitSecrets = (callingActivity as BaseGitActivity).gitSecrets

  private var isRetry = false
  private var retries = 0

  private var rememberPassphraseVisible = View.VISIBLE
  private var rememberPassphrase = false
  private var cachedPassphrase: CharArray? = null

  val credentialPref: String? =
    when (authMode) {
      AuthMode.SshKey -> PreferenceKeys.SSH_KEY_LOCAL_PASSPHRASE
      AuthMode.Password -> PreferenceKeys.HTTPS_PASSWORD
      else -> null
    }

  override fun reqPassword(resource: Resource<*>?): CharArray {
    val passphrase =
      runBlocking(dispatcherProvider.main()) {
        suspendCoroutine { cont -> askForPassword(cont, isRetry) }
      }
    isRetry = true
    return passphrase ?: throw SSHException(DisconnectReason.AUTH_CANCELLED_BY_USER)
  }

  override fun shouldRetry(resource: Resource<*>?) =
    if (++retries > 2) {
      credentialPref?.let { gitSecrets.edit { remove(it) } }
      throw UserAuthException("Too many authentication attempts")
      false
    } else true

  fun unlockAuthKeyPair(): KeyPair? {
    if (SshKey.pgpLongKeyId == 0L) return null

    // try without passphrase first
    var kp = repository.unlockAuthKeyPair(null, KeyId(SshKey.pgpLongKeyId)).get()
    if (kp != null) {
      gitSecrets.edit { remove(PreferenceKeys.SSH_KEY_LOCAL_PASSPHRASE) }
      return kp
    }

    cachedPassphrase =
      runBlocking(dispatcherProvider.main()) {
        suspendCoroutine { cont ->
          decryptPassphraseWithAuthentication(
            cont,
            gitSecrets.getString(PreferenceKeys.SSH_KEY_LOCAL_PASSPHRASE, null)?.toCharArray(),
          )
        }
      }

    while (retries++ < 3 && kp == null) {
      val passphrase =
        runBlocking(dispatcherProvider.main()) {
          suspendCoroutine { cont -> askForPassword(cont, isRetry) }
        }
      passphrase ?: break // user cancels
      kp = repository.unlockAuthKeyPair(passphrase, KeyId(SshKey.pgpLongKeyId)).get()
      if (
        rememberPassphrase &&
          kp != null &&
          passphrase.isNotEmpty() &&
          !passphrase.contentEquals(cachedPassphrase)
      ) {
        runBlocking(dispatcherProvider.main()) {
          suspendCoroutine { cont -> updateCachedPassphraseWithAuthentication(cont, passphrase) }
        }
      }
      isRetry = true
      cachedPassphrase?.let {
        retries--
        isRetry = false
        it.wipe()
      }
      cachedPassphrase = null
      passphrase.wipe()
    }

    // user cancelled, or too many failed attempts
    if (kp == null) gitSecrets.edit { remove(PreferenceKeys.SSH_KEY_LOCAL_PASSPHRASE) }

    return kp
  }

  private fun askForPassword(cont: Continuation<CharArray?>, isRetry: Boolean) {
    @StringRes val messageRes: Int
    @StringRes val hintRes: Int
    @StringRes val rememberRes: Int
    @StringRes val errorRes: Int

    val resumed = AtomicBoolean(false)
    fun resumeOnce(value: CharArray?) {
      // prevents multiple resume which would throw
      if (resumed.compareAndSet(false, true)) cont.resume(value)
    }

    when (authMode) {
      AuthMode.SshKey -> {
        messageRes = R.string.passphrase_dialog_text
        hintRes = R.string.ssh_keygen_passphrase
        rememberRes = R.string.git_operation_remember_passphrase
        errorRes = R.string.git_operation_wrong_passphrase
      }
      AuthMode.Password -> {
        messageRes = R.string.password_dialog_text
        hintRes = R.string.git_operation_hint_password
        rememberRes = R.string.git_operation_remember_password
        errorRes = R.string.git_operation_wrong_password
      }
      else ->
        throw IllegalStateException("Only SshKey and Password connection mode ask for passwords")
    }

    if (SshKey.pgpLongKeyId == 0L) {
      // retrieve here in case of non-PGP authentication
      cachedPassphrase =
        if (isRetry) {
          gitSecrets.edit { remove(credentialPref) }
          null
        } else {
          if (AESEncryption.isHardwareBacked(KeyType.PERSISTENT)) {
            AESEncryption.decrypt(
              gitSecrets.getString(credentialPref, null)?.toCharArray(),
              keyType = KeyType.PERSISTENT,
            )
          } else {
            rememberPassphraseVisible = View.GONE
            rememberPassphrase = false
            gitSecrets.edit { remove(credentialPref) }
            null
          }
        }
    }

    if (cachedPassphrase == null) {
      val binding = GitCredentialLayoutBinding.inflate(LayoutInflater.from(callingActivity))

      binding.gitAuthPassphraseLayout.setHint(hintRes)
      binding.gitAuthCredential.setHint(hintRes)
      binding.gitAuthRememberCredential.setVisibility(rememberPassphraseVisible)
      binding.gitAuthRememberCredential.isChecked = rememberPassphrase
      binding.gitAuthRememberCredential.setText(rememberRes)

      if (isRetry) {
        binding.gitAuthPassphraseLayout.error = callingActivity.resources.getString(errorRes)
      }

      fun positiveButtonAction() {
        val passphrase =
          binding.gitAuthCredential.text?.let { CharArray(it.length) { i -> it[i] } }
            ?: charArrayOf()
        rememberPassphrase = binding.gitAuthRememberCredential.isChecked
        /* non-PGP authentication (server passwd, imported ssh key):
         * we need to update cached passphrase on every attempt as we cannot verify correctness here */
        if (rememberPassphrase && passphrase.isNotEmpty() && SshKey.pgpLongKeyId == 0L) {
          AESEncryption.encrypt(passphrase, keyType = KeyType.PERSISTENT)?.let { encrypted ->
            gitSecrets.edit { putString(credentialPref, String(encrypted)) }
          }
        }
        resumeOnce(passphrase)
      }

      // Reset error when user starts entering a password
      binding.gitAuthCredential.doOnTextChanged { _, _, _, _ ->
        binding.gitAuthPassphraseLayout.error = null
      }

      val message =
        callingActivity.resources.getString(messageRes) +
          if (SshKey.pgpLongKeyId != 0L)
            "\n${callingActivity.resources.getString(R.string.pgp_id_label, repository.getEmailFromKeyId(KeyId(SshKey.pgpLongKeyId)))}"
          else ""

      val dialog =
        MaterialAlertDialogBuilder(callingActivity).run {
          setTitle(R.string.passphrase_dialog_title)
          setMessage(message)
          setView(binding.root)
          setPositiveButton(R.string.dialog_ok) { _, _ -> positiveButtonAction() }
          setCancelable(false)
          setNegativeButton(R.string.dialog_cancel) { _, _ -> resumeOnce(null) }
          setOnDismissListener { binding.gitAuthCredential.text?.clear() }
          create()
        }

      // Confirm dialog when pressing Enter on the keyboard
      binding.gitAuthCredential.setOnKeyListener { _, keyCode, keyEvent ->
        if (keyCode == KeyEvent.KEYCODE_ENTER && keyEvent.getAction() == KeyEvent.ACTION_DOWN) {
          positiveButtonAction()
          dialog.dismiss()
          return@setOnKeyListener true // consume key event (= not display Enter)
        }
        false // not consume = show entered key
      }

      dialog.run {
        window?.setSoftInputMode(WindowManager.LayoutParams.SOFT_INPUT_STATE_ALWAYS_VISIBLE)
        show()
      }
    } else {
      resumeOnce(cachedPassphrase)
    }
  }

  private fun decryptPassphraseWithAuthentication(
    cont: Continuation<CharArray?>,
    passEncrypted: CharArray?,
  ) {
    val resumed = AtomicBoolean(false)
    fun resumeOnce(value: CharArray?) {
      if (resumed.compareAndSet(false, true)) cont.resume(value)
    }

    if (
      BiometricAuthenticator.canAuthenticate(callingActivity, allowPin = true) &&
        AESEncryption.isHardwareBacked(KeyType.PERSISTENT_WITH_PIN)
    )
      if (passEncrypted != null)
        BiometricAuthenticator.authenticate(
          callingActivity,
          dialogDescriptionRes = R.string.biometric_prompt_description_unlock_authentication_key,
          allowPin = true,
        ) { result ->
          if (result is BiometricResult.Success) {
            val pass = AESEncryption.decrypt(passEncrypted, keyType = KeyType.PERSISTENT_WITH_PIN)
            resumeOnce(pass)
          } else if (result !is BiometricResult.Retry) {
            resumeOnce(null)
          }
        }
      else resumeOnce(null)
    else {
      rememberPassphraseVisible = View.GONE
      rememberPassphrase = false
      gitSecrets.edit { remove(PreferenceKeys.SSH_KEY_LOCAL_PASSPHRASE) }
      resumeOnce(null)
    }
  }

  private fun updateCachedPassphraseWithAuthentication(
    cont: Continuation<Unit?>,
    passphrase: CharArray,
  ) {
    val resumed = AtomicBoolean(false)
    fun resumeOnce() {
      if (resumed.compareAndSet(false, true)) cont.resume(null)
    }

    if (
      BiometricAuthenticator.canAuthenticate(callingActivity, allowPin = true) &&
        AESEncryption.isHardwareBacked(KeyType.PERSISTENT_WITH_PIN)
    )
      BiometricAuthenticator.authenticate(
        callingActivity,
        dialogDescriptionRes = R.string.biometric_prompt_description_persistently_cache_password,
        allowPin = true,
      ) { result ->
        if (result is BiometricResult.Success) {
          gitSecrets.edit {
            putString(
              PreferenceKeys.SSH_KEY_LOCAL_PASSPHRASE,
              AESEncryption.encrypt(passphrase, keyType = KeyType.PERSISTENT_WITH_PIN)
                ?.concatToString(),
            )
          }
        }
        if (result !is BiometricResult.Retry) resumeOnce()
      }
    else resumeOnce()
  }
}
