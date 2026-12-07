/*
 * Copyright © 2014-2026 The Android Password Store Authors. All Rights Reserved.
 * SPDX-License-Identifier: GPL-3.0-only
 */

package app.passwordstore.crypto

import androidx.annotation.VisibleForTesting
import app.passwordstore.crypto.KeyUtils.isKeyUsable
import app.passwordstore.crypto.KeyUtils.tryGetKeyId
import app.passwordstore.crypto.KeyUtils.tryParseCertificateOrKey
import app.passwordstore.crypto.PGPIdentifier.KeyId
import app.passwordstore.crypto.errors.InvalidKeyException
import app.passwordstore.crypto.errors.KeyAlreadyExistsException
import app.passwordstore.crypto.errors.KeyDeletionFailedException
import app.passwordstore.crypto.errors.KeyDirectoryUnavailableException
import app.passwordstore.crypto.errors.KeyNotFoundException
import app.passwordstore.crypto.errors.NoKeysAvailableException
import app.passwordstore.crypto.errors.UnusableKeyException
import com.github.michaelbull.result.Result
import com.github.michaelbull.result.getOrThrow
import com.github.michaelbull.result.runCatching
import java.io.File
import javax.inject.Inject
import org.bouncycastle.openpgp.api.OpenPGPCertificate
import org.bouncycastle.openpgp.api.OpenPGPKey
import org.pgpainless.PGPainless
import org.pgpainless.algorithm.OpenPGPKeyVersion
import org.pgpainless.key.protection.SecretKeyRingProtector
import org.pgpainless.util.Passphrase

public class PGPKeyManager @Inject constructor(filesDir: String) :
  KeyManager<PGPKey, PGPIdentifier, KeyId> {

  private val pgpApi = PGPainless.getInstance()

  private val keyDir = File(filesDir, KEY_DIR_NAME)

  /** @see KeyManager.addKey */
  override fun addKey(key: PGPKey, replace: Boolean): Result<PGPKey, Throwable> = runCatching {
    if (!keyDirExists()) throw KeyDirectoryUnavailableException
    val incomingCertOrKey = tryParseCertificateOrKey(key) ?: throw InvalidKeyException
    if (!isKeyUsable(incomingCertOrKey)) throw UnusableKeyException
    val incomingKey = incomingCertOrKey.getEncoded().let { PGPKey(it) }
    val keyFile = File(keyDir, "${tryGetKeyId(incomingCertOrKey)}.$KEY_EXTENSION")
    val existingKey = if (keyFile.exists()) PGPKey(keyFile.readBytes()) else null
    val existingCertOrKey = existingKey?.let { tryParseCertificateOrKey(existingKey) }
    if (existingCertOrKey != null) {
      when {
        !existingCertOrKey.isSecretKey() && incomingCertOrKey.isSecretKey() -> {
          keyFile.writeBytes(incomingKey.contents)
          return@runCatching incomingKey
        }
        !existingCertOrKey.isSecretKey() && !incomingCertOrKey.isSecretKey() -> {
          val updatedCertificate = OpenPGPCertificate.join(existingCertOrKey, incomingCertOrKey)
          val keyBytes = updatedCertificate.toAsciiArmoredString().toByteArray()
          keyFile.writeBytes(keyBytes)
          return@runCatching PGPKey(keyBytes)
        }
      }
      // Check for replace flag first and if it is false, throw an error
      if (!replace)
        throw KeyAlreadyExistsException(
          tryGetKeyId(incomingCertOrKey)?.toString() ?: "Failed to retrieve key ID"
        )
      if (!keyFile.delete()) throw KeyDeletionFailedException
    }

    keyFile.writeBytes(incomingKey.contents)

    incomingKey
  }

  /** @see KeyManager.removeKey */
  override fun removeKey(identifier: PGPIdentifier): Result<Unit, Throwable> = runCatching {
    if (!keyDirExists()) throw KeyDirectoryUnavailableException
    val key = getKeyById(identifier).getOrThrow()
    val keyFile = File(keyDir, "${tryGetKeyId(key)}.$KEY_EXTENSION")
    if (keyFile.exists()) {
      if (!keyFile.delete()) throw KeyDeletionFailedException
    }
  }

  /** @see KeyManager.generateKey */
  override fun generateKey(userId: String, passphrase: CharArray?): Result<PGPKey, Throwable> =
    runCatching {
      val pgpPassphrase = Passphrase(passphrase)
      // Make a copy because underlying CharArray gets invalidated/nulled upon
      // PGPainless.generateKey()
      val pgpPassphraseCopy = Passphrase(passphrase?.copyOf())

      val secretKeys = pgpApi.generateKey(OpenPGPKeyVersion.v4).modernKeyRing(userId, pgpPassphrase)
      val protector = SecretKeyRingProtector.unlockAnyKeyWith(pgpPassphraseCopy)
      var key =
        pgpApi
          .modify(secretKeys)
          .setExpirationDate(null, protector) // never expire
          .done()

      pgpPassphraseCopy.clear()

      addKey(PGPKey(key.getEncoded()), false).getOrThrow()
    }

  override fun changeKeyPassphrase(
    identifier: PGPIdentifier,
    subkeyIdentifier: KeyId?,
    oldPassphrase: CharArray?,
    newPassphrase: CharArray?,
  ): Result<PGPKey, Throwable> = runCatching {
    val key = getKeyById(identifier).getOrThrow()
    val openPgpKey = tryParseCertificateOrKey(key) ?: throw InvalidKeyException
    if (openPgpKey !is OpenPGPKey) throw InvalidKeyException

    val secretKeyRingEditor = pgpApi.modify(openPgpKey as OpenPGPKey)

    openPgpKey
      .getSecretKeys()
      .values
      .filter { sk ->
        (subkeyIdentifier?.let { it.id == sk.getKeyIdentifier().getKeyId() } ?: true) &&
          sk.isPassphraseCorrect(oldPassphrase)
      }
      .map { it.getKeyIdentifier() }
      .forEach { subId ->
        secretKeyRingEditor
          .changeSubKeyPassphraseFromOldPassphrase(subId, Passphrase(oldPassphrase))
          .withSecureDefaultSettings()
          .toNewPassphrase(Passphrase(newPassphrase))
      }

    val openPgpKeyModified = secretKeyRingEditor.done()

    addKey(PGPKey(openPgpKeyModified.getEncoded()), true).getOrThrow()
  }

  /** @see KeyManager.getKeyById */
  override fun getKeyById(id: PGPIdentifier, withArmor: Boolean): Result<PGPKey, Throwable> =
    runCatching {
      if (!keyDirExists()) throw KeyDirectoryUnavailableException
      val keyFiles = keyDir.listFiles()
      if (keyFiles.isNullOrEmpty()) throw NoKeysAvailableException
      val keys = keyFiles.map { file -> PGPKey(file.readBytes()) }

      for (key in keys) {
        val certificateOrKey = tryParseCertificateOrKey(key) ?: continue
        if (
          id is KeyId && certificateOrKey.getAllKeyIdentifiers().any { id.id == it.getKeyId() } ||
            id is PGPIdentifier.UserId &&
              certificateOrKey.getAllUserIds().any {
                // see `info gnupg` -> Specify a User ID
                id.email == it.getUserId() || // match full user ID
                  id.email == PGPIdentifier.splitUserId(it.getUserId()) || // match full e-mail
                  id.email.firstOrNull() == '@' && // partial match on e-mail
                    id.email.length > 1 &&
                    PGPIdentifier.splitUserId(it.getUserId())
                      ?.contains(id.email.substring(1), ignoreCase = true) ?: false ||
                  it
                    .getUserId() // substring match on full user ID
                    .contains(id.email, ignoreCase = true)
              }
        ) {
          if (withArmor)
            return@runCatching PGPKey(certificateOrKey.toAsciiArmoredString().toByteArray())
          else return@runCatching key
        }
      }

      throw KeyNotFoundException("$id")
    }

  /** @see KeyManager.getAllKeys */
  override fun getAllKeys(): Result<List<PGPKey>, Throwable> = runCatching {
    if (!keyDirExists()) throw KeyDirectoryUnavailableException
    val keyFiles = keyDir.listFiles()
    if (keyFiles.isNullOrEmpty()) return@runCatching emptyList()
    keyFiles.map { keyFile -> PGPKey(keyFile.readBytes()) }.toList()
  }

  /** Checks if [keyDir] exists and attempts to create it if not. */
  private fun keyDirExists(): Boolean {
    return keyDir.exists() || keyDir.mkdirs()
  }

  public companion object {

    @VisibleForTesting(otherwise = VisibleForTesting.PRIVATE)
    internal const val KEY_DIR_NAME: String = "keys"
    @VisibleForTesting(otherwise = VisibleForTesting.PRIVATE)
    internal const val KEY_EXTENSION: String = "key"
  }
}
