/*
 * Copyright © 2014-2026 The Android Password Store Authors. All Rights Reserved.
 * SPDX-License-Identifier: GPL-3.0-only
 */

package app.passwordstore.ui.crypto

import android.content.ClipData
import android.content.ClipDescription
import android.content.SharedPreferences
import android.os.Build
import android.os.Bundle
import android.os.PersistableBundle
import android.view.WindowManager
import androidx.activity.result.contract.ActivityResultContracts.StartActivityForResult
import androidx.annotation.CallSuper
import androidx.annotation.StringRes
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.edit
import androidx.fragment.app.setFragmentResultListener
import androidx.lifecycle.lifecycleScope
import app.passwordstore.R
import app.passwordstore.crypto.PGPIdentifier
import app.passwordstore.crypto.errors.CryptoHandlerException
import app.passwordstore.crypto.errors.IncorrectPassphraseException
import app.passwordstore.data.crypto.CardPinBlockedException
import app.passwordstore.data.crypto.CardPinException
import app.passwordstore.data.crypto.CryptoRepository
import app.passwordstore.data.crypto.WrongCardException
import app.passwordstore.data.passfile.PasswordEntry
import app.passwordstore.data.repo.PasswordRepository
import app.passwordstore.injection.prefs.PGPPassphrases
import app.passwordstore.injection.prefs.SettingsPreferences
import app.passwordstore.injection.prefs.UnlockPins
import app.passwordstore.ui.dialogs.PasswordDialog
import app.passwordstore.ui.pgp.PGPKeyListActivity
import app.passwordstore.util.auth.BiometricAuthenticator
import app.passwordstore.util.auth.BiometricAuthenticator.Result as BiometricResult
import app.passwordstore.util.coroutines.DispatcherProvider
import app.passwordstore.util.crypto.AESEncryption
import app.passwordstore.util.crypto.AESEncryption.KeyType
import app.passwordstore.util.crypto.CardPromptCancelledException
import app.passwordstore.util.crypto.NoCardReaderException
import app.passwordstore.util.crypto.supportsOpenPgpCards
import app.passwordstore.util.crypto.withOpenPgpCard
import app.passwordstore.util.extensions.b64Decode
import app.passwordstore.util.extensions.clipboard
import app.passwordstore.util.extensions.commitChange
import app.passwordstore.util.extensions.getString
import app.passwordstore.util.extensions.isInsideRepository
import app.passwordstore.util.extensions.snackbar
import app.passwordstore.util.extensions.substringBefore
import app.passwordstore.util.extensions.unsafeLazy
import app.passwordstore.util.extensions.wipe
import app.passwordstore.util.passkey.PasskeyCredential
import app.passwordstore.util.settings.Constants
import app.passwordstore.util.settings.PreferenceKeys
import com.github.michaelbull.result.Err
import com.github.michaelbull.result.Ok
import com.github.michaelbull.result.Result
import com.github.michaelbull.result.get
import com.github.michaelbull.result.onErr
import com.github.michaelbull.result.runCatching
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import dagger.hilt.android.AndroidEntryPoint
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.CharBuffer
import java.time.Instant
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.TimeUnit
import javax.inject.Inject
import kotlin.math.max
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import logcat.asLog
import logcat.logcat

@Suppress("Registered")
@AndroidEntryPoint
open class BasePGPActivity : AppCompatActivity() {

  /** Full path to the password file being worked on */
  val fullPath: String by unsafeLazy {
    intent.getStringExtra(EXTRA_FILE_PATH)
      ?: PasswordRepository.getRepositoryDirectory().absolutePath
  }

  /** Full path to the repository */
  val repoPath: String by unsafeLazy {
    intent.getStringExtra(EXTRA_REPO_PATH)
      ?: PasswordRepository.getRepositoryDirectory().absolutePath
  }

  protected val relativeParentPath by unsafeLazy {
    PasswordRepository.getParentPath(fullPath, repoPath)
  }

  /**
   * Name of the password file
   *
   * Converts personal/auth.foo.org/john_doe@example.org.gpg to john_doe.example.org
   */
  val name: String by unsafeLazy { File(fullPath).nameWithoutExtension }

  /* Counter for the user's decryption (with passphrase) attempts */
  private var retries = 0

  /* What to tell the user when asking for the PIN of an OpenPGP card once more */
  private var cardPinError: String? = null

  private var secondsOnPause = 0L // seconds since Epoch upon pause
  private var timeout = 0L

  /**
   * Callback to invoke if [keyImportAction] or [keySelectAction] succeeds. This allows for
   * recursion until matching encryption/decryption keys are available for
   * unlocking/creating/editing the current password item.
   */
  private var onKeyListCallback: (() -> Unit)? = null

  private val keyImportAction =
    registerForActivityResult(StartActivityForResult()) {
      if (it.resultCode == RESULT_OK) {
        onKeyListCallback?.invoke()
      } else {
        finish()
      }
    }

  private val keySelectAction =
    registerForActivityResult(StartActivityForResult()) { result ->
      if (result.resultCode == RESULT_OK) {
        val data = result.data ?: return@registerForActivityResult
        val selectedKeyId =
          data.getStringExtra(PGPKeyListActivity.EXTRA_SELECTED_KEY)
            ?: return@registerForActivityResult

        val repoRoot = PasswordRepository.getRepositoryDirectory()
        val subPath =
          data.getStringExtra("SUB_PATH")?.trimStart('/') ?: return@registerForActivityResult

        lifecycleScope.launch {
          withContext(dispatcherProvider.io()) {
            val gpgIdDir =
              repoRoot
                .resolve(subPath)
                .let {
                  if (it.isFile() || !it.exists()) it.getParentFile() else it.getAbsoluteFile()
                }
                .also {
                  if (!it.exists()) it.mkdirs() // should not be necessary
                }

            val gpgIdentifierFile = gpgIdDir.resolve(".gpg-id")
            gpgIdentifierFile.writeText(selectedKeyId + "\n")
            PasswordRepository.getRelativePath(gpgIdDir.absolutePath, repoRoot.absolutePath).let {
              commitChange(getString(R.string.git_commit_gpg_id, if (it.isEmpty()) "/" else it))
            }
          }
          onKeyListCallback?.invoke()
        }
      } else {
        finish()
      }
    }

  /** [SharedPreferences] instance used by subclasses to persist settings */
  @SettingsPreferences @Inject lateinit var settings: SharedPreferences

  /**
   * [SharedPreferences] instance used by subclasses for persistent caching of encrypted passphrases
   */
  @PGPPassphrases @Inject lateinit var persistentPassphrases: SharedPreferences

  @UnlockPins @Inject lateinit var unlockPins: SharedPreferences

  @Inject lateinit var repository: CryptoRepository
  @Inject lateinit var dispatcherProvider: DispatcherProvider

  /**
   * [onCreate] sets the window up with the right flags to prevent auth leaks through screenshots or
   * recent apps screen.
   */
  @CallSuper
  override fun onCreate(savedInstanceState: Bundle?) {
    super.onCreate(savedInstanceState)
    window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
  }

  override fun onResume() {
    val secondsNow = Instant.now().getEpochSecond()
    if (timeout > 0 && (secondsNow - secondsOnPause) > timeout) finish()
    super.onResume()
  }

  override fun onPause() {
    timeout =
      settings.getString(PreferenceKeys.GENERAL_SHOW_TIME)?.toLongOrNull()
        ?: Constants.DEFAULT_DECRYPTION_TIMEOUT.toLong()

    if (timeout > 0) secondsOnPause = Instant.now().getEpochSecond()
    super.onPause()
  }

  private fun openKeyManagerDialog(
    title: String,
    message: String,
    onUseCardClick: (() -> Unit)? = null,
    onPositiveButtonClick: () -> Unit,
  ) =
    MaterialAlertDialogBuilder(this@BasePGPActivity)
      .setIcon(R.drawable.ic_warning_red_24dp)
      .setTitle(title)
      .setMessage(message)
      .setCancelable(false)
      .setPositiveButton(R.string.no_keys_imported_dialog_open_key_manager) { _, _ ->
        onPositiveButtonClick()
      }
      .setNegativeButton(R.string.dialog_cancel) { _, _ -> finish() }
      .apply {
        onUseCardClick?.let { onClick ->
          setNeutralButton(R.string.no_decryption_keys_dialog_use_card) { _, _ -> onClick() }
        }
      }
      .show()

  /* Function to execute [onKeysExist] only if there are PGP keys imported in the app's key manager.
   */
  protected fun requireKeysExist(onKeysExist: () -> Unit) {
    onKeyListCallback = onKeysExist
    lifecycleScope.launch {
      val hasKeys = repository.hasKeys()
      if (!hasKeys) {
        openKeyManagerDialog(
          getString(R.string.no_keys_imported_dialog_title),
          getString(R.string.no_keys_imported_dialog_message),
        ) {
          keyImportAction.launch(PGPKeyListActivity.newIntent(this@BasePGPActivity))
        }
      } else {
        onKeysExist()
      }
    }
  }

  protected fun requireEncryptionKeysExist(
    subDir: String,
    onKeysExist: (List<PGPIdentifier>) -> Unit,
  ) {
    val ids = getPGPIdentifiers(subDir)
    if (ids.isNullOrEmpty()) {
      /* Store not initialised properly; open Key Manager in selection mode and
       * let user choose one or multiple keys */
      val (title, message) =
        if (ids == null) {
          // .gpg-id is missing
          getString(R.string.missing_gpg_id_dialog_title) to
            getString(R.string.missing_gpg_id_dialog_message)
        } else {
          // .gpg-id contains no or malformed PGP IDs
          getString(R.string.invalid_gpg_id_dialog_title) to
            getString(R.string.invalid_gpg_id_dialog_message)
        }
      openKeyManagerDialog(title, message) {
        val intent = PGPKeyListActivity.newIntent(this@BasePGPActivity, keySelection = true)
        intent.putExtra("SUB_PATH", subDir)
        keySelectAction.launch(intent)
      }
    } else {
      val idsWithKey = ids.filter { repository.hasKey(it) }

      if (idsWithKey.isEmpty()) { // No keys at all
        /**
         * The app does not provide keys with the requested key IDs; open Key Manager in key
         * creation/import mode and let the user _import_ the needed PGP keys
         */
        val title = getString(R.string.no_pgp_keys_dialog_title)
        val missingKeysForIds = ids.joinToString(", ")
        val message = getString(R.string.no_pgp_keys_dialog_message, missingKeysForIds)
        openKeyManagerDialog(title, message) {
          keyImportAction.launch(PGPKeyListActivity.newIntent(this@BasePGPActivity))
        }
      } else {
        onKeysExist(ids)
      }
    }
  }

  protected fun requireDecryptionKeysExist(
    subDir: String,
    onKeysExist: (List<PGPIdentifier>) -> Unit,
  ) {
    val ids = getPGPIdentifiers(subDir)
    if (ids.isNullOrEmpty()) {
      /* Store not initialised properly; open Key Manager in selection mode and
       * let user choose one or multiple keys */
      val (title, message) =
        if (ids == null) {
          // .gpg-id is missing
          getString(R.string.missing_gpg_id_dialog_title) to
            getString(R.string.missing_gpg_id_dialog_message)
        } else {
          // .gpg-id contains no or malformed PGP IDs
          getString(R.string.invalid_gpg_id_dialog_title) to
            getString(R.string.invalid_gpg_id_dialog_message)
        }
      openKeyManagerDialog(title, message) {
        val intent = PGPKeyListActivity.newIntent(this@BasePGPActivity, keySelection = true)
        intent.putExtra("SUB_PATH", subDir)
        keySelectAction.launch(intent)
      }
    } else {
      val idsWithKey = ids.filter { repository.hasKey(it) }
      val idsWithDecryptionKey = idsWithKey.filter { repository.hasDecKey(it) }

      if (idsWithDecryptionKey.isEmpty() && !repository.needsCard(ids)) {
        /**
         * The app does not provide secret decryption keys with the requested key IDs; open Key
         * Manager in key creation/import mode and let the user _import_ the needed PGP keys
         */
        val title = getString(R.string.no_decryption_keys_dialog_title)
        val missingDecKeysForIds =
          if (idsWithKey.isNotEmpty()) {
            // Some keys keys are available, but they are all public
            ids
              .map { id ->
                if (id in idsWithKey) "\n${id}: ${getString(R.string.pgp_public_only)}"
                else "\n${id}: ${getString(R.string.pgp_unknown)}"
              }
              .joinToString()
          } else {
            // No keys at all
            ids.joinToString(", ")
          }
        val message = getString(R.string.no_decryption_keys_dialog_message, missingDecKeysForIds)
        // With public keys only, the secret ones may well be on a card
        val onUseCard = {
          settings.edit { putBoolean(PreferenceKeys.USE_OPENPGP_CARD, true) }
          onKeysExist(ids)
        }
        openKeyManagerDialog(
          title,
          message,
          onUseCard.takeIf { idsWithKey.isNotEmpty() && supportsOpenPgpCards() },
        ) {
          keyImportAction.launch(PGPKeyListActivity.newIntent(this@BasePGPActivity))
        }
      } else {
        onKeysExist(ids)
      }
    }
  }

  /**
   * Copies a provided [password] string to the clipboard. This wraps [copyTextToClipboard] to
   * optionally hide the default [Snackbar] and starts off a timer to clear the clipboard.
   */
  protected fun copyPasswordToClipboard(
    password: CharArray?,
    isSensitive: Boolean = true,
    showSnackbar: Boolean = true,
  ): ScheduledExecutorService? {
    copyTextToClipboard(password, isSensitive = isSensitive, showSnackbar)

    val clearAfter = settings.getString(PreferenceKeys.GENERAL_SHOW_TIME)?.toIntOrNull() ?: 45
    val deepClear = settings.getBoolean(PreferenceKeys.CLEAR_CLIPBOARD_HISTORY, false)
    val clipboard = clipboard

    if (isSensitive && clearAfter != 0 && clipboard != null) {
      val timer = Executors.newSingleThreadScheduledExecutor()
      timer.schedule(
        {
          logcat { "Clearing the clipboard" }
          var randomNum = (100000000000000000..999999999999999999).random().toString().toCharArray()
          copyTextToClipboard(randomNum, isSensitive = false, showSnackbar = false)
          if (deepClear) {
            repeat(CLIPBOARD_CLEAR_COUNT) {
              randomNum = (100000000000000000..999999999999999999).random().toString().toCharArray()
              copyTextToClipboard(randomNum, isSensitive = false, showSnackbar = false)
            }
          }
        },
        clearAfter.toLong(),
        TimeUnit.SECONDS,
      )
      return timer
    }

    return null
  }

  /**
   * Copies provided [text] to the clipboard. Shows a [Snackbar] which can be disabled by passing
   * [showSnackbar] as false.
   */
  protected fun copyTextToClipboard(
    text: CharArray?,
    isSensitive: Boolean = true,
    showSnackbar: Boolean = true,
    @StringRes snackbarTextRes: Int = R.string.clipboard_copied_text,
  ) {
    val clipboard = clipboard ?: return
    val charBuf = text?.let { CharBuffer.wrap(it) }
    val clip = ClipData.newPlainText((100000..999999).random().toString(), charBuf)
    clip.description.extras =
      PersistableBundle().apply {
        if (Build.VERSION.SDK_INT > Build.VERSION_CODES.S_V2)
          putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, isSensitive)
        else putBoolean("android.content.extra.IS_SENSITIVE", isSensitive)
      }
    clipboard.setPrimaryClip(clip)
    charBuf?.array()?.wipe()
    text?.wipe()
    if (showSnackbar && Build.VERSION.SDK_INT < Build.VERSION_CODES.S_V2) {
      snackbar(message = getString(snackbarTextRes))
    }
  }

  /**
   * This method looks for a .gpg-id file starting in the current sub-directory of the password
   * store, searching upwards through parent directories up to the root directory of the store, and
   * then tries to parse a list of [PGPIdentifier]s from the first file found.
   *
   * It returns `null` if the store has not yet been initialised, that is, when no .gpg-id file was
   * found; it returns an empty List if no valid identifiers were able to be parsed from the file.
   */
  protected fun getPGPIdentifiers(subDir: String): List<PGPIdentifier>? {
    var shortIdCount = 0
    var invalidIdCount = 0
    val repoRoot = PasswordRepository.getRepositoryDirectory()
    val gpgIdentifierFile =
      File(repoRoot, subDir).findTillRoot(".gpg-id", repoRoot)
        ?: run {
          snackbar(message = getString(R.string.missing_gpg_id))
          return null
        }

    val gpgIdentifiers =
      gpgIdentifierFile
        .readLines()
        .map { // strip trailing comments and GPG subkey ID marker
          it.substringBefore(Regex("\\s*#|!"))
        }
        .filter { it.isNotBlank() && it != "gpg-id" }
        .map { line ->
          if (line.removePrefix("0x").matches("[a-fA-F0-9]{8}".toRegex())) {
            // Short key IDs are not accepted
            shortIdCount++
            null
          } else {
            val id = PGPIdentifier.fromString(line)
            if (id == null) invalidIdCount++
            else if (!repository.hasKey(id)) persistentPassphrases.edit { remove(id.toString()) }
            id
          }
        }
        .filterIsInstance<PGPIdentifier>()

    if (gpgIdentifiers.isEmpty()) {
      if (shortIdCount == 0 && invalidIdCount == 0) {
        snackbar(message = getString(R.string.empty_gpg_id))
      } else if (shortIdCount > 0 && invalidIdCount == 0) {
        snackbar(message = getString(R.string.short_gpg_id))
      } else {
        snackbar(message = getString(R.string.invalid_gpg_id))
      }
    }

    return gpgIdentifiers
  }

  private fun getEmailsFromIdentifiers(identifiers: List<PGPIdentifier>): String? {
    val emails = identifiers.map { repository.getEmailFromKeyId(it) }.filterNotNull().distinct()
    if (emails.isEmpty()) return null
    val label = if (emails.size > 1) R.string.pgp_id_label_plural else R.string.pgp_id_label
    return getString(label, emails.joinToString(", "))
  }

  @Suppress("ReturnCount")
  private fun File.findTillRoot(fileName: String, rootPath: File): File? {
    val gpgFile = File(this, fileName)
    require(gpgFile.isInsideRepository()) { "Trying to access target outside the repository" }
    if (gpgFile.exists()) return gpgFile

    if (this.absolutePath == rootPath.absolutePath) {
      return null
    }
    val parent = parentFile
    parent?.let {
      require(it.isInsideRepository()) { "Trying to access target outside the repository" }
    }
    return if (parent != null && parent.exists()) {
      parent.findTillRoot(fileName, rootPath)
    } else {
      null
    }
  }

  /** Opens the dialog for passphrase input and then forwards it to the decryption method. */
  private suspend fun askPassphrase(isError: Boolean, identifiers: List<PGPIdentifier>) {
    if (++retries > MAX_RETRIES) finish()

    val dialog =
      PasswordDialog.newInstance(
        getEmailsFromIdentifiers(identifiers),
        cacheOptionVisible = true,
        titleRes =
          if (repository.needsCard(identifiers)) R.string.openpgp_card_pin_title
          else R.string.ssh_keygen_passphrase,
      )
    if (isError) dialog.setError(cardPinError)
    dialog.show(supportFragmentManager, "PASSWORD_DIALOG")
    dialog.setFragmentResultListener(PasswordDialog.PASSWORD_RESULT_KEY) { key, bundle ->
      if (key == PasswordDialog.PASSWORD_RESULT_KEY) {
        val passphrase =
          requireNotNull(bundle.getCharArray(PasswordDialog.PASSWORD_PHRASE_KEY)) {
            "returned passphrase is null"
          }
        var cacheEnabled = bundle.getBoolean(PasswordDialog.PASSWORD_CACHE_KEY)
        lifecycleScope.launch(dispatcherProvider.main()) {
          decryptWithPassphrase(mapOf("" to passphrase), identifiers) { id -> // onSuccess
            var fastUnlockingSetupCompletion: CompletableDeferred<Unit>? = null
            runCatching {
              // update temporary passphrase cache
              val isHardwareBacked = AESEncryption.isHardwareBacked()
              val encryptedPassphrase =
                if (isHardwareBacked && cacheEnabled) AESEncryption.encrypt(passphrase) else null
              encryptedPassphrase?.let { cachedPassphrases.put(id, it) }
              settings.edit {
                putBoolean(PreferenceKeys.CACHE_PASSPHRASE, encryptedPassphrase != null)
              }

              // update persistent passphrase cache
              var cipher = // cipher for encrypting the passphrase with biometrics
                if (
                  AESEncryption.isHardwareBacked(KeyType.PERSISTENT_WITH_AUTHENTICATION) &&
                    BiometricAuthenticator.canAuthenticate(this@BasePGPActivity)
                ) {
                  AESEncryption.getCipher(KeyType.PERSISTENT_WITH_AUTHENTICATION)
                    ?: run {
                      if (
                        settings.getString(PreferenceKeys.PREF_FAST_UNLOCK_OPTION, "disabled") ==
                          "fingerprint"
                      )
                        persistentPassphrases.edit { clear() }
                      // recover from invalidated AES key
                      AESEncryption.deleteKey(KeyType.PERSISTENT_WITH_AUTHENTICATION)
                      AESEncryption.getCipher(KeyType.PERSISTENT_WITH_AUTHENTICATION)
                    }
                } else null

              if (
                settings.getString(PreferenceKeys.PREF_FAST_UNLOCK_OPTION, "disabled") ==
                  "fingerprint" && cipher != null
              ) {
                fastUnlockingSetupCompletion = CompletableDeferred<Unit>()
                BiometricAuthenticator.authenticate(
                  this@BasePGPActivity,
                  dialogDescriptionRes =
                    R.string.biometric_prompt_description_persistently_cache_password,
                  cipher = cipher,
                ) { result ->
                  if (result is BiometricResult.Success) {
                    persistentPassphrases.edit {
                      putString(
                        id,
                        AESEncryption.encrypt(
                            passphrase,
                            keyType = KeyType.PERSISTENT_WITH_AUTHENTICATION,
                            cipher = result.cryptoObject?.cipher,
                          )
                          ?.concatToString(),
                      )
                      putLong(
                        PreferenceKeys.BIOMETRICS_AND_PIN_LAST_USE,
                        Instant.now().toEpochMilli(),
                      )
                    }
                  }
                  passphrase.wipe()
                  if (result !is BiometricResult.Retry) fastUnlockingSetupCompletion?.complete(Unit)
                }
              } else if (
                settings.getString(PreferenceKeys.PREF_FAST_UNLOCK_OPTION, "disabled") == "PIN" &&
                  AESEncryption.isHardwareBacked(KeyType.PERSISTENT)
              ) {
                /* Ask user for setting a PIN if not yet existing, encrypt and store it on the
                 * device, then update passphrase in cache */
                if (unlockPins.getString(id, null) == null) {
                  fastUnlockingSetupCompletion = CompletableDeferred<Unit>()
                  val pinDialog =
                    PinDialog.newInstance(
                      title = getString(R.string.pin_new_entry_title),
                      description = getString(R.string.pin_new_entry_description),
                    )
                  pinDialog.show(supportFragmentManager, "PIN_DIALOG")
                  pinDialog.setFragmentResultListener(PinDialog.PIN_RESULT_KEY) { key, bundle ->
                    if (key == PinDialog.PIN_RESULT_KEY) {
                      val pin = bundle.getCharArray(PinDialog.PIN_KEY)
                      if (pin != null && pin.size >= 4) {
                        unlockPins.edit {
                          putString(
                            id, // reset and prepend PIN attempt counter
                            AESEncryption.encrypt(
                                charArrayOf('0', ':') + pin,
                                keyType = KeyType.PERSISTENT,
                              )
                              ?.concatToString(),
                          )
                        }
                        persistentPassphrases.edit {
                          putString(
                            id,
                            AESEncryption.encrypt(passphrase, keyType = KeyType.PERSISTENT)
                              ?.concatToString(),
                          )
                          putLong(
                            PreferenceKeys.BIOMETRICS_AND_PIN_LAST_USE,
                            Instant.now().toEpochMilli(),
                          )
                        }
                        pin.wipe()
                      }
                    }
                    passphrase.wipe()
                    fastUnlockingSetupCompletion.complete(Unit)
                  }
                } else {
                  persistentPassphrases.edit {
                    putString(
                      id,
                      AESEncryption.encrypt(passphrase, keyType = KeyType.PERSISTENT)
                        ?.concatToString(),
                    )
                  }
                  passphrase.wipe()
                }
              } else {
                passphrase.wipe()
              }
            }
              .onErr { e ->
                logcat { e.asLog() }
                passphrase.wipe()
                fastUnlockingSetupCompletion?.complete(Unit)
              }
            fastUnlockingSetupCompletion?.await()
          }
        }
      }
    }
  }

  /* Find persistent PGP passphrases with matching key ID, unlock the first one
   * with biometrics or after PIN verification */
  protected fun getPersistentAndDecrypt(identifiers: List<PGPIdentifier>, action: String? = null) {
    // Detect AES key invalidation due to enrollment of a new fingerprint and emit warning
    if (
      BiometricAuthenticator.canAuthenticate(this@BasePGPActivity) &&
        AESEncryption.getCipher(KeyType.PERSISTENT_WITH_AUTHENTICATION) == null
    ) {
      MaterialAlertDialogBuilder(this@BasePGPActivity)
        .setTitle(R.string.aes_key_invalidated_dialog_title)
        .setMessage(R.string.aes_key_invalidated_dialog_message)
        .setIcon(R.drawable.ic_warning_red_24dp)
        .setPositiveButton(R.string.dialog_ok) { _, _ -> decrypt(identifiers) }
        .setCancelable(false)
        .show()
      return
    }

    // clear persistently cached passphrases if validity period for biometrics/PIN has expired
    val now = Instant.now().toEpochMilli()
    val biometrics_and_pin_last_use =
      persistentPassphrases.getLong(PreferenceKeys.BIOMETRICS_AND_PIN_LAST_USE, 0L)
    val biometrics_and_pin_timeout =
      settings.getString(PreferenceKeys.BIOMETRICS_AND_PIN_TIMEOUT)?.toLongOrNull()
        ?: Constants.DEFAULT_BIOMETRICS_AND_PIN_TIMEOUT.toLong()
    if (
      biometrics_and_pin_timeout > 0L &&
        now - biometrics_and_pin_last_use >= TimeUnit.DAYS.toMillis(biometrics_and_pin_timeout)
    ) {
      persistentPassphrases.edit { clear() }
      unlockPins.edit { clear() }
    }

    val persistentIds =
      identifiers.map { it.toString() }.filter { persistentPassphrases.contains(it) }
    val encryptedPins =
      unlockPins
        .getAll()
        .filterKeys { persistentIds.contains(it) }
        .mapValues { (it.value as String).toCharArray() }
    if (
      !persistentIds.none() &&
        identifiers.map { it.toString() }.filter { cachedPassphrases.containsKey(it) }.none() &&
        AESEncryption.isHardwareBacked(KeyType.PERSISTENT_WITH_AUTHENTICATION) &&
        settings.getString(PreferenceKeys.PREF_FAST_UNLOCK_OPTION, "disabled") == "fingerprint" &&
        BiometricAuthenticator.canAuthenticate(this@BasePGPActivity)
    ) {
      val id = persistentIds[0]
      val passEncrypted = persistentPassphrases.getString(id, null)?.toCharArray()
      val cipher = AESEncryption.getCipher(KeyType.PERSISTENT_WITH_AUTHENTICATION, passEncrypted)
      BiometricAuthenticator.authenticate(
        this@BasePGPActivity,
        dialogDescriptionRes = R.string.biometric_prompt_description_unlock_entry,
        cipher = cipher,
      ) { result ->
        if (result is BiometricResult.Success) {
          val passDecrypted = // decrypt persistently cached passphrase with biometrics
            AESEncryption.decrypt(
              passEncrypted,
              keyType = KeyType.PERSISTENT_WITH_AUTHENTICATION,
              cipher = result.cryptoObject?.cipher,
            )
          // re-encrypt passphrase without biometrics for use until screen-off
          val pass = AESEncryption.encrypt(passDecrypted)
          passDecrypted?.wipe()
          if (pass != null) cachedPassphrases.put(id, pass)
          persistentPassphrases.edit {
            putLong(PreferenceKeys.BIOMETRICS_AND_PIN_LAST_USE, Instant.now().toEpochMilli())
          }
        }
        if (result !is BiometricResult.Retry) decrypt(identifiers)
      }
    } else if (
      !encryptedPins.none() &&
        identifiers.map { it.toString() }.filter { cachedPassphrases.containsKey(it) }.none() &&
        AESEncryption.isHardwareBacked(KeyType.PERSISTENT) &&
        settings.getString(PreferenceKeys.PREF_FAST_UNLOCK_OPTION, "disabled") == "PIN"
    ) {
      verifyPin(encryptedPins, identifiers, action)
    } else {
      decrypt(identifiers)
    }
  }

  /* Asks for and verifies the user PIN for unlocking a store entry. */
  private fun verifyPin(
    encryptedPins: Map<String, CharArray>,
    identifiers: List<PGPIdentifier>,
    action: String?,
    isError: Boolean = false,
  ) {
    val pinDialog =
      PinDialog.newInstance(
        title = getString(R.string.pin_entry_title),
        description =
          when (action) {
            "autofill" -> getString(R.string.pin_entry_autofill_description)
            "passkey" -> getString(R.string.pin_entry_passkey_description)
            else -> getString(R.string.pin_entry_description)
          },
      )
    if (isError) pinDialog.setError()
    pinDialog.show(supportFragmentManager, "PIN_DIALOG")
    pinDialog.setFragmentResultListener(PinDialog.PIN_RESULT_KEY) { key, bundle ->
      if (key == PinDialog.PIN_RESULT_KEY) {
        if (bundle.getBoolean(PinDialog.PIN_CANCEL))
          decrypt(identifiers) // decrypt with passphrase verification
        else {
          val pin =
            requireNotNull(bundle.getCharArray(PinDialog.PIN_KEY)) { "returned PIN is null" }
          var pinRetries = 0

          var pinOk = false
          // verify user-entered PIN against cached PINs
          for ((id, encryptedPin) in encryptedPins) {
            var cachedPin =
              AESEncryption.decrypt(encryptedPin, keyType = KeyType.PERSISTENT)?.let { cached ->
                cached.copyOfRange(cached.indexOf(':') + 1, cached.size).also {
                  pinRetries =
                    max(
                      pinRetries,
                      cached.copyOfRange(0, cached.indexOf(':')).concatToString().toIntOrNull()
                        ?: MAX_RETRIES,
                    )
                  cached?.wipe()
                }
              }
            pinOk = cachedPin?.let { it.contentEquals(pin) } ?: false
            cachedPin?.wipe()
            if (pinOk) {
              // PIN verifies successfully against one of the cached ones
              updatePinAttemptCounter(encryptedPins, 0) // reset attempt counter
              // re-encrypt and cache passphrase temporarily for use until screen-off
              persistentPassphrases
                .getString(id, null)
                ?.toCharArray()
                ?.let { passEncrypted ->
                  AESEncryption.decrypt(passEncrypted, keyType = KeyType.PERSISTENT)
                }
                ?.let { pass ->
                  AESEncryption.encrypt(pass)?.let {
                    cachedPassphrases.put(id, it)
                  }
                  pass.wipe()
                }
              break
            }
          }

          pin.wipe()

          if (pinOk) decrypt(identifiers)
          else {
            if (++pinRetries < MAX_RETRIES) { // try again
              val encryptedPinsUpdated = updatePinAttemptCounter(encryptedPins, pinRetries)
              verifyPin(encryptedPinsUpdated, identifiers, action, isError = true)
            } else {
              // reset PIN and cached passphrase(s) to prevent bruteforcing
              encryptedPins.keys.forEach { id ->
                cachedPassphrases.remove(id)
                persistentPassphrases.edit { remove(id) }
                unlockPins.edit { remove(id) }
              }
              decrypt(identifiers)
            }
          }
        }
      }
    }
  }

  // updates attempt counter and prepends it to the cached PINs
  private fun updatePinAttemptCounter(
    encryptedPins: Map<String, CharArray>,
    attempts: Int,
  ): Map<String, CharArray> {
    var updatedEncryptedPins = mutableMapOf<String, CharArray>()
    unlockPins.edit {
      encryptedPins.forEach { id, encryptedPin ->
        AESEncryption.decrypt(encryptedPin, keyType = KeyType.PERSISTENT)
          ?.let { cached ->
            cached.copyOfRange(cached.indexOf(':') + 1, cached.size).also { cached.wipe() }
          }
          ?.let { pin ->
            AESEncryption.encrypt(
                (attempts.toString() + ":").toCharArray() + pin,
                keyType = KeyType.PERSISTENT,
              )
              ?.let { updated ->
                putString(id, updated.concatToString())
                updatedEncryptedPins.put(id, updated)
              }
            pin?.wipe()
          }
          ?: run {
            remove(id)
          }
      }
    }
    if (attempts == 0)
      persistentPassphrases.edit {
        putLong(PreferenceKeys.BIOMETRICS_AND_PIN_LAST_USE, Instant.now().toEpochMilli())
      }
    return updatedEncryptedPins
  }

  protected fun decrypt(identifiers: List<PGPIdentifier>, isError: Boolean = false) {
    val passphrases = cachedPassphrases.filterKeys {
      identifiers.map { it.toString() }.contains(it)
    }
    lifecycleScope.launch(dispatcherProvider.main()) {
      val needsCard = repository.needsCard(identifiers)
      if (!needsCard && !repository.isPasswordProtected(identifiers) && !isError) {
        // try passphraseless decryption first
        decryptWithPassphrase(mapOf("" to null), identifiers)
      } else if (!isError && !passphrases.isEmpty()) {
        // try cached passphrases
        val decryptedCachedPassphrases = passphrases.mapValues {
          AESEncryption.decrypt(it.value) ?: charArrayOf()
        }
        decryptWithPassphrase(decryptedCachedPassphrases, identifiers)
        decryptedCachedPassphrases.values.forEach { it.wipe() }
      } else {
        askPassphrase(isError, identifiers)
      }
    }
  }

  /**
   * Decrypts [encryptedMessage] into [message] with the secret keys known to the app or, failing
   * that, with an OpenPGP card. In the latter case, [passphrases] are PINs.
   *
   * A PIN the card did not accept is reported like a wrong passphrase, which has subclasses drop it
   * from the caches and ask again. If the card cannot be used, the user is told why, the activity
   * is finished, and this function does not return.
   */
  protected suspend fun decryptEntry(
    passphrases: Map<String, CharArray?>,
    identifiers: List<PGPIdentifier>,
    encryptedMessage: ByteArrayInputStream,
    message: ByteArrayOutputStream,
  ): List<Pair<String, Result<ByteArrayOutputStream, CryptoHandlerException>>> {
    cardPinError = null
    if (!repository.needsCard(identifiers))
      return repository.decrypt(passphrases, identifiers, encryptedMessage, message)
    return try {
      val id =
        withOpenPgpCard(dispatcherProvider) { card ->
          repository.decryptWithCard(card, passphrases, identifiers, encryptedMessage, message)
        }
      listOf(id to Ok(message))
    } catch (e: CardPinException) {
      cardPinError =
        when (e.problem) {
          CardPinException.Problem.MISSING -> getString(R.string.openpgp_card_pin_missing)
          CardPinException.Problem.LENGTH -> getString(R.string.openpgp_card_pin_length)
          CardPinException.Problem.WRONG ->
            e.triesLeft?.let {
              resources.getQuantityString(R.plurals.openpgp_card_pin_wrong_tries_left, it, it)
            } ?: getString(R.string.openpgp_card_pin_wrong)
        }
      listOf(e.id to Err(IncorrectPassphraseException(e.message, e)))
    } catch (e: CancellationException) {
      throw e
    } catch (e: Exception) {
      passphrases.values.forEach { it?.wipe() }
      abortCardDecryption(e)
    }
  }

  private suspend fun abortCardDecryption(error: Exception): Nothing {
    logcat { error.asLog() }
    if (!settings.getBoolean(PreferenceKeys.CACHE_PASSPHRASE, false)) {
      cachedPassphrases.values.forEach { it.wipe() }
      cachedPassphrases.clear()
    }
    withContext(dispatcherProvider.main()) {
      if (error is CardPromptCancelledException) finish()
      else
        MaterialAlertDialogBuilder(this@BasePGPActivity)
          .setMessage(
            when (error) {
              is WrongCardException -> R.string.openpgp_card_wrong_card
              is CardPinBlockedException -> R.string.openpgp_card_pin_blocked
              is NoCardReaderException -> R.string.openpgp_card_no_reader
              else -> R.string.openpgp_card_failed
            }
          )
          .setPositiveButton(R.string.dialog_ok, null)
          .setOnDismissListener { finish() }
          .show()
    }
    throw CancellationException("Decryption with the card was aborted", error)
  }

  /** Subclass-specific implementations */
  open suspend fun decryptWithPassphrase(
    passphrases: Map<String, CharArray?>,
    identifiers: List<PGPIdentifier>,
    onSuccess: suspend (String) -> Unit = {},
  ) {}

  /* parses passkey from data in PasswordEntry's `password' field, returns either
   * a passkey or null if it's not passkey data but a password */
  protected fun retrievePasskey(
    entry: PasswordEntry,
    stripped: Boolean = false, // whether to wipe private key material
  ): PasskeyCredential? =
    entry.password
      ?.let {
        val cbor = it.b64Decode()
        cbor?.let { cb ->
          PasskeyCredential.fromCbor(cb).get().also { cb.wipe() }
        }
      }
      ?.also { if (stripped) it.clearPrivateKey() }

  companion object {

    const val MAX_RETRIES = 3
    const val EXTRA_FILE_PATH = "FILE_PATH"
    const val EXTRA_REPO_PATH = "REPO_PATH"

    /**
     * Temporary cache for PGP key passphrases, unconditionally nulled and cleared when the screen
     * is switched off. Passphrases stored here are AES encrypted with a key that is renewed when
     * the app is restarted.
     */
    val cachedPassphrases = mutableMapOf<String, CharArray>() // pgp id, passphrase

    /**
     * Newest Samsung phones now feature a history of >30 items. To err on the side of caution, push
     * 50 fake ones.
     */
    private const val CLIPBOARD_CLEAR_COUNT = 50
    var clearTimer: ScheduledExecutorService? = null
  }
}
