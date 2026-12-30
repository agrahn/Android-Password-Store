/*
 * Copyright © 2014-2026 The Android Password Store Authors. All Rights Reserved.
 * SPDX-License-Identifier: GPL-3.0-only
 */

package app.passwordstore.data.crypto

import app.passwordstore.crypto.KeyUtils
import app.passwordstore.crypto.PGPKey
import app.passwordstore.data.crypto.CardPinException.Problem
import app.passwordstore.util.crypto.OpenPgpCard
import app.passwordstore.util.crypto.OpenPgpSmartcardDecryptor
import app.passwordstore.util.crypto.PinTooLongForCardException
import app.passwordstore.util.crypto.SmartcardPinFormatException
import app.passwordstore.util.crypto.SmartcardPinVerificationException
import app.passwordstore.util.extensions.wipe
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import javax.inject.Inject

/**
 * The PIN has to be entered (again) before the card can be used.
 *
 * [id] is the key the PIN belongs to, and [triesLeft] what the card says is left, after a wrong
 * PIN, before it blocks itself.
 */
class CardPinException(val id: String, val problem: Problem, val triesLeft: Int? = null) :
  Exception("Card PIN needed: $problem, tries left: $triesLeft") {

  enum class Problem {
    /** No PIN is known for the card that was presented; nothing was sent to it. */
    MISSING,
    /** The PIN is shorter or longer than the card accepts, which costs no try. */
    LENGTH,
    /** The card turned the PIN down. */
    WRONG,
  }
}

/** Too many wrong PINs: the card refuses any PIN until it is unblocked with other software. */
class CardPinBlockedException : Exception("The card's PIN is blocked")

/** The card holds none of the keys that are configured for the entry. */
class WrongCardException : Exception("The card holds none of the requested decryption keys")

/** Decrypts a message with whichever of the given keys the presented OpenPGP card holds. */
class OpenPgpCardDecryption @Inject constructor(private val decryptor: OpenPgpSmartcardDecryptor) {

  /**
   * Decrypts [encryptedMessage] into [message] and returns the ID, from [keys], of the key used.
   *
   * [pins] is either a PIN the user has just typed, filed under an empty ID, or PINs remembered per
   * key ID. The card is asked which key it holds before any PIN goes to it, so a remembered PIN is
   * only ever sent to the card it was remembered for and never costs another card one of its tries.
   */
  fun decrypt(
    card: OpenPgpCard,
    keys: Map<String, PGPKey>,
    pins: Map<String, CharArray?>,
    encryptedMessage: ByteArrayInputStream,
    message: ByteArrayOutputStream,
  ): String {
    val fingerprint = card.readKeySlots().decryption ?: throw WrongCardException()
    val (id, key) =
      keys.entries.firstOrNull { (_, key) -> key.contains(fingerprint) }
        ?: throw WrongCardException()
    val pin = pins[""] ?: pins[id] ?: throw CardPinException(id, Problem.MISSING)

    encryptedMessage.reset()
    message.reset()
    var completed = false
    try {
      decryptor.decrypt(key, pin, encryptedMessage, message, card, listOf(fingerprint))
      completed = true
      return id
    } catch (_: SmartcardPinFormatException) {
      throw CardPinException(id, Problem.LENGTH)
    } catch (_: PinTooLongForCardException) {
      throw CardPinException(id, Problem.LENGTH)
    } catch (e: SmartcardPinVerificationException) {
      val triesLeft = e.retriesRemaining ?: card.readUserPinRetries()
      throw if (triesLeft == 0) CardPinBlockedException()
      else CardPinException(id, Problem.WRONG, triesLeft)
    } finally {
      // plaintext is written before its integrity is established, so none may survive a failure
      if (!completed) message.wipe()
    }
  }

  private fun PGPKey.contains(fingerprint: ByteArray): Boolean =
    KeyUtils.tryParseCertificateOrKey(this)?.keys?.any {
      it.pgpPublicKey.fingerprint.contentEquals(fingerprint)
    } ?: false
}
