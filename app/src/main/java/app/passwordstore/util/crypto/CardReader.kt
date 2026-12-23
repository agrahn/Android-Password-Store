/*
 * Copyright © 2014-2026 The Android Password Store Authors. All Rights Reserved.
 * SPDX-License-Identifier: GPL-3.0-only
 */

package app.passwordstore.util.crypto

import android.app.Activity
import com.github.michaelbull.result.runCatching
import java.io.IOException
import java.util.concurrent.atomic.AtomicBoolean
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.selects.select
import kotlinx.coroutines.supervisorScope
import logcat.asLog
import logcat.logcat

/**
 * Somewhere a card can turn up, kept open for the whole of one operation.
 *
 * A single card operation can take several presentations of the card — a wrong PIN, a card lifted
 * too early — and the reader outlives all of them: it is opened once when the operation starts,
 * asked for a card as many times as the operation needs, and closed once at the end. Over NFC that
 * span is exactly the span of reader mode, which is what keeps the platform from dispatching the
 * card's NDEF URL between two taps.
 */
interface CardReader : AutoCloseable {

  /** Which ways of reaching a card this reader is currently watching. Never empty. */
  val connections: Set<CardConnection>

  /**
   * Suspends until a card turns up here and its OpenPGP applet has been selected, transparently
   * skipping past anything that turns out not to be one. [onCardDetected] is invoked as soon as a
   * card has connected — before the applet selection it is waiting on — so the user can be told to
   * keep it there while the exchange runs, and is told which wire it arrived on.
   */
  suspend fun awaitCard(onCardDetected: (CardConnection) -> Unit): OpenPgpCard
}

/**
 * Every way a card could arrive, watched at once, so the user picks by picking up their card rather
 * than by answering a question about it first.
 *
 * Whichever [readers] produces a card first wins and the others are told to stop. A reader that had
 * one in hand by then — a card tapped at the very moment another was plugged in — has nobody to
 * give it to, and closes it rather than leaving it open.
 *
 * A reader that gives up does not take the others with it. Each way to a card can fail for reasons
 * entirely its own — a plugged-in reader this app cannot speak to, a card that refuses the applet —
 * and none of them says anything about the card the user is about to hold against the phone. So a
 * failure drops that reader out of the watch and the rest carry on; only when every one of them has
 * given up is there nothing left to wait for, and then the last failure is the one reported.
 */
class CompositeCardReader(private val readers: List<CardReader>) : CardReader {

  override val connections = readers.flatMap { it.connections }.toSet()

  override suspend fun awaitCard(onCardDetected: (CardConnection) -> Unit): OpenPgpCard =
    firstToArrive {
      it.awaitCard(onCardDetected)
    }

  private suspend fun <T : AutoCloseable> firstToArrive(await: suspend (CardReader) -> T): T =
    // Supervised, so that one attempt failing is not a reason to cancel its siblings — which is
    // exactly what a plain coroutineScope would do.
    supervisorScope {
      val handedOver = AtomicBoolean(false)
      val watching =
        readers
          .map { reader ->
            async {
              val found = await(reader)
              if (handedOver.compareAndSet(false, true)) {
                found
              } else {
                runCatching { found.close() }
                awaitCancellation()
              }
            }
          }
          .toMutableList()
      try {
        var lastFailure: Throwable? = null
        while (watching.isNotEmpty()) {
          val finished = select { watching.forEach { attempt -> attempt.onJoin { attempt } } }
          watching.remove(finished)
          try {
            return@supervisorScope finished.await()
          } catch (e: CancellationException) {
            throw e
          } catch (e: Throwable) {
            logcat { "One way to a card gave up; still watching ${watching.size}: ${e.asLog()}" }
            lastFailure = e
          }
        }
        throw lastFailure ?: IOException("There is no way to reach a card from this phone")
      } finally {
        watching.forEach { it.cancel() }
      }
    }

  override fun close() {
    readers.forEach { runCatching { it.close() } }
  }
}

/**
 * Opens every way a card could reach this phone, for the length of one operation. Returns `null`
 * when there is no way at all: NFC switched off or absent on a phone that cannot host USB either.
 *
 * Both are watched at once rather than one being chosen, because which one the user will reach for
 * is not something this app can know — and asking them to say so in a setting, before they have
 * picked up either, is asking the wrong question. Must be called from the main thread, since
 * enabling NFC reader mode is tied to the activity.
 */
fun openCardReaders(activity: Activity): CardReader? {
  val readers = listOfNotNull(NfcCardReader.create(activity), UsbCardReader.create(activity))
  return when (readers.size) {
    0 -> null
    1 -> readers.single()
    else -> CompositeCardReader(readers)
  }
}
