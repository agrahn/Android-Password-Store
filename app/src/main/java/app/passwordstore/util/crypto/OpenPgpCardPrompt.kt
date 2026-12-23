/*
 * Copyright © 2014-2026 The Android Password Store Authors. All Rights Reserved.
 * SPDX-License-Identifier: GPL-3.0-only
 */

package app.passwordstore.util.crypto

import android.content.Context
import android.content.pm.PackageManager
import androidx.appcompat.app.AppCompatActivity
import app.passwordstore.R
import app.passwordstore.util.coroutines.DispatcherProvider
import com.github.michaelbull.result.runCatching
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import java.io.IOException
import java.util.concurrent.atomic.AtomicReference
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.async
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.supervisorScope
import kotlinx.coroutines.withContext
import logcat.asLog
import logcat.logcat

/** The user dismissed the request to present the card. */
class CardPromptCancelledException : Exception("The card prompt was cancelled")

/** The phone has no way to reach a card at the moment, e.g. because NFC is switched off. */
class NoCardReaderException : Exception("Neither NFC nor USB is available for reading a card")

/** Whether this phone could reach a card at all, regardless of NFC being switched on. */
fun Context.supportsOpenPgpCards(): Boolean =
  packageManager.hasSystemFeature(PackageManager.FEATURE_NFC) ||
    packageManager.hasSystemFeature(PackageManager.FEATURE_USB_HOST)

/**
 * Asks the user to present an OpenPGP card, over NFC or USB, and runs [use] on it.
 *
 * [use] is run again if the connection to the card is lost on the way, so it must be repeatable.
 * Whatever else goes wrong in it is passed on to the caller. [use] may block.
 */
suspend fun <T> AppCompatActivity.withOpenPgpCard(
  dispatcherProvider: DispatcherProvider,
  use: (OpenPgpCard) -> T,
): T =
  withContext(dispatcherProvider.main()) {
    val reader = openCardReaders(this@withOpenPgpCard) ?: throw NoCardReaderException()
    val currentCard = AtomicReference<OpenPgpCard?>(null)
    val dialog =
      MaterialAlertDialogBuilder(this@withOpenPgpCard)
        .setTitle(R.string.openpgp_card_prompt_title)
        .setMessage(presentMessage(reader.connections))
        .setNegativeButton(R.string.dialog_cancel) { dialog, _ -> dialog.cancel() }
        .create()
    dialog.setCanceledOnTouchOutside(false)
    fun show(message: Int) = runOnUiThread { dialog.setMessage(getString(message)) }
    // A command in flight does not notice a cancellation; closing the card is what ends it.
    fun releaseCard() = currentCard.get()?.let { card -> Thread { card.close() }.start() }

    try {
      supervisorScope {
        val work =
          async(dispatcherProvider.io()) {
            var usbFailures = 0
            while (true) {
              val card = reader.awaitCard { show(R.string.openpgp_card_prompt_working) }
              currentCard.set(card)
              card.onTouchRequired = { show(R.string.openpgp_card_prompt_touch) }
              try {
                return@async use(card)
              } catch (e: Exception) {
                if (!isConnectionLoss(e)) throw e
                // A plugged-in card that keeps failing is not going to be fixed by waiting for it.
                if (card.connection == CardConnection.USB && ++usbFailures >= MAX_USB_FAILURES)
                  throw e
                logcat { "Lost the card, waiting for it again: ${e.asLog()}" }
                show(R.string.openpgp_card_prompt_retry)
              } finally {
                currentCard.set(null)
                card.close()
              }
              delay(RETRY_DELAY_MS)
            }
            @Suppress("UNREACHABLE_CODE") error("unreachable")
          }
        dialog.setOnCancelListener {
          work.cancel()
          releaseCard()
        }
        dialog.show()
        try {
          work.await()
        } catch (e: CancellationException) {
          // cancelled from the dialog, or else because the activity is going away
          if (isActive) throw CardPromptCancelledException()
          releaseCard()
          throw e
        }
      }
    } finally {
      dialog.setOnCancelListener(null)
      runCatching { dialog.dismiss() } // the window may be gone along with the activity
      reader.close()
    }
  }

private fun presentMessage(connections: Set<CardConnection>): Int =
  when {
    connections.size > 1 -> R.string.openpgp_card_prompt_present_any
    connections.single() == CardConnection.USB -> R.string.openpgp_card_prompt_present_usb
    else -> R.string.openpgp_card_prompt_present_nfc
  }

/**
 * Whether [error] stems from the exchange with the card breaking down, as opposed to the card
 * having answered with a refusal, which it would repeat.
 */
internal fun isConnectionLoss(error: Throwable): Boolean =
  generateSequence(error) { it.cause }
    .any {
      it is IOException &&
        it !is OpenPgpCardStatusException &&
        it !is PinTooLongForCardException &&
        it !is UnsupportedCardReaderException
    }

private const val MAX_USB_FAILURES = 3
private const val RETRY_DELAY_MS = 500L
