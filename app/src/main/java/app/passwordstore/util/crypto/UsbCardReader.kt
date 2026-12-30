/*
 * Copyright © 2014-2026 The Android Password Store Authors. All Rights Reserved.
 * SPDX-License-Identifier: GPL-3.0-only
 */

package app.passwordstore.util.crypto

import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.hardware.usb.UsbConstants
import android.hardware.usb.UsbDevice
import android.hardware.usb.UsbDeviceConnection
import android.hardware.usb.UsbManager
import androidx.core.content.ContextCompat
import androidx.core.content.IntentCompat
import com.github.michaelbull.result.onErr
import com.github.michaelbull.result.runCatching
import java.util.concurrent.atomic.AtomicBoolean
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.withTimeoutOrNull
import logcat.asLog
import logcat.logcat

/**
 * Watches for a card plugged into the phone.
 *
 * Unlike NFC there is no reader mode to hold open, and nothing to stop the platform doing: a
 * plugged-in token is simply there or not. What there is instead is a permission — Android asks the
 * user, once per token per connection, whether this app may talk to it — and a token that turns up
 * after the prompt is already on screen, which is the ordinary way of it: the user reads "plug in
 * your key" and then plugs in their key. So this listens for the token arriving as well as looking
 * for one already there, and asks for permission the first time it sees one.
 */
class UsbCardReader
private constructor(private val context: Context, private val usbManager: UsbManager) : CardReader {

  override val connections = setOf(CardConnection.USB)

  /** Anything that might have changed the answer to "is there a card here?": look again. */
  private val changes = Channel<Unit>(Channel.CONFLATED)
  private val closed = AtomicBoolean(false)

  /**
   * Tokens already asked about, and still plugged in.
   *
   * A user who says no is not asked again for the same token while it stays where it is — Android
   * would otherwise put the same dialog up as many times a second as the loop goes round, and "no"
   * was already an answer. Unplugging it clears that, so somebody who declined by accident, or who
   * has changed their mind, has the ordinary way of asking again: take the key out and put it back.
   *
   * A yes lasts as long as the token stays in the socket, which is Android's doing rather than
   * ours: the only way to be granted a token for longer is to be registered as the app that
   * *handles* it, and then plugging it in opens this app and stops offering the user any other.
   * That is a bargain to be struck by somebody who wants it, not one to be struck on their behalf.
   */
  private val asked = mutableSetOf<String>()

  private val receiver =
    object : BroadcastReceiver() {
      override fun onReceive(context: Context, intent: Intent) {
        if (intent.action == UsbManager.ACTION_USB_DEVICE_DETACHED) {
          IntentCompat.getParcelableExtra(intent, UsbManager.EXTRA_DEVICE, UsbDevice::class.java)
            ?.let { device -> synchronized(asked) { asked.remove(device.deviceName) } }
        }
        changes.trySend(Unit)
      }
    }

  init {
    ContextCompat.registerReceiver(
      context,
      receiver,
      IntentFilter().apply {
        addAction(ACTION_USB_PERMISSION)
        addAction(UsbManager.ACTION_USB_DEVICE_ATTACHED)
        addAction(UsbManager.ACTION_USB_DEVICE_DETACHED)
      },
      // Only the system (for the attach and detach) and this app's own permission reply, which is
      // all that has any business waking this up.
      ContextCompat.RECEIVER_NOT_EXPORTED,
    )
  }

  /**
   * Suspends until a card reader this app is allowed to talk to has a card in it and its OpenPGP
   * applet has been selected.
   *
   * Anything that goes wrong on the way — a token that turns out not to speak OpenPGP, a connection
   * that could not be opened, a permission the user declined — puts this back to waiting, exactly
   * as a card lifted too early does over NFC: the next attach is another go. What does come out is
   * the card refusing the applet outright, and a reader this app cannot hold up its end of the
   * conversation with, since neither improves by trying again.
   */
  override suspend fun awaitCard(onCardDetected: (CardConnection) -> Unit): OpenPgpCard =
    awaitDevice(
      find = ::cardReaderDevice,
      onDetected = onCardDetected,
      // The card refusing the applet, and a reader this app cannot speak to, both stay refused.
      isFinal = { it is UnsupportedCardReaderException || it is OpenPgpCardStatusException },
    ) { device, deviceConnection ->
      val card = OpenPgpCard(CcidTransport.open(device, deviceConnection))
      try {
        card.selectOpenPgpApplet()
        card
      } catch (e: Throwable) {
        runCatching { card.close() }
        throw e
      }
    }

  /**
   * The wait itself: look for a device [find] accepts, ask for permission to it the first time it
   * is seen, open it, and hand it to [open]. A failure [isFinal] says will not improve by trying
   * again ends the wait; anything else puts it back to waiting for the next attach.
   */
  private suspend fun <T> awaitDevice(
    find: () -> UsbDevice?,
    onDetected: (CardConnection) -> Unit,
    isFinal: (Throwable) -> Boolean,
    open: (UsbDevice, UsbDeviceConnection) -> T,
  ): T {
    while (true) {
      val device = find()
      if (device != null && !usbManager.hasPermission(device)) {
        requestPermission(device)
      } else if (device != null) {
        val deviceConnection = usbManager.openDevice(device)
        if (deviceConnection != null) {
          onDetected(CardConnection.USB)
          try {
            // Whatever open() gives back owns the connection, and closes it on its own failures.
            return open(device, deviceConnection)
          } catch (e: Throwable) {
            runCatching { deviceConnection.close() }
            if (isFinal(e)) throw e
            logcat { "Could not bring up ${device.deviceName}: ${e.asLog()}" }
          }
        }
      }
      // The broadcast is how this normally wakes up; the timeout is what makes it not matter if
      // one never arrives. The permission reply is a PendingIntent the system fills in and sends
      // back, and a phone that mislays it would otherwise leave this waiting for ever on a token
      // that is plugged in, permitted and ready — with no way for the user to make anything happen
      // but cancel.
      withTimeoutOrNull(RECHECK_INTERVAL_MS) { changes.receive() }
    }
  }

  /** The first attached device offering a smartcard reader interface, if any is attached. */
  private fun cardReaderDevice(): UsbDevice? =
    usbManager.deviceList.values.firstOrNull { device ->
      (0 until device.interfaceCount).any { index ->
        device.getInterface(index).interfaceClass == UsbConstants.USB_CLASS_CSCID
      }
    }

  private fun requestPermission(device: UsbDevice) {
    // The receiver clears this from its own thread when the token is unplugged.
    if (!synchronized(asked) { asked.add(device.deviceName) }) return
    // Immutable, though the system fills a device and a yes-or-no into the intent it sends back:
    // nothing here reads them. The reply is only a nudge to look again, and looking again asks the
    // USB manager itself, which is the authority on both.
    val intent =
      PendingIntent.getBroadcast(
        context,
        0,
        Intent(ACTION_USB_PERMISSION).setPackage(context.packageName),
        PendingIntent.FLAG_IMMUTABLE,
      )
    runCatching { usbManager.requestPermission(device, intent) }
      .onErr { e -> logcat { "Could not ask about ${device.deviceName}: ${e.asLog()}" } }
  }

  override fun close() {
    if (closed.compareAndSet(false, true)) {
      changes.close()
      runCatching { context.unregisterReceiver(receiver) }
    }
  }

  companion object {
    private const val ACTION_USB_PERMISSION = "app.passwordstore.action.USB_PERMISSION"

    /** How long to go without hearing anything before looking for a token anyway. */
    private const val RECHECK_INTERVAL_MS = 1_000L

    /**
     * Opens a reader, or returns null when this phone cannot host a USB device at all — which is
     * about the phone rather than about what is plugged into it, since the whole point is to be
     * listening when the user plugs something in.
     */
    fun create(context: Context): UsbCardReader? {
      if (!context.packageManager.hasSystemFeature(PackageManager.FEATURE_USB_HOST)) return null
      val usbManager =
        ContextCompat.getSystemService(context, UsbManager::class.java) ?: return null
      return UsbCardReader(context.applicationContext, usbManager)
    }
  }
}
