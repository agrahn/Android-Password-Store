/*
 * Copyright © 2014-2026 The Android Password Store Authors. All Rights Reserved.
 * SPDX-License-Identifier: GPL-3.0-only
 */
package app.passwordstore.data.crypto

import app.passwordstore.crypto.PGPEncryptOptions
import app.passwordstore.crypto.PGPKey
import app.passwordstore.crypto.PGPainlessCryptoHandler
import app.passwordstore.util.crypto.CardConnection
import app.passwordstore.util.crypto.CardTransport
import app.passwordstore.util.crypto.OpenPgpCard
import app.passwordstore.util.crypto.OpenPgpSmartcardDecryptor
import app.passwordstore.util.crypto.isConnectionLoss
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.security.interfaces.RSAPrivateKey
import javax.crypto.Cipher
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.openpgp.PGPPublicKeyRing
import org.bouncycastle.openpgp.PGPSecretKeyRing
import org.bouncycastle.openpgp.operator.jcajce.JcaPGPKeyConverter
import org.bouncycastle.openpgp.operator.jcajce.JcePBESecretKeyDecryptorBuilder
import org.pgpainless.PGPainless
import org.pgpainless.key.generation.type.rsa.RsaLength

/** The whole way from an encrypted entry to its text, with a simulated card holding the key. */
class OpenPgpCardDecryptionTest {

  private val decryption = OpenPgpCardDecryption(OpenPgpSmartcardDecryptor())

  /** An RSA card with the usual three PIN tries. It behaves like a card, down to unpadding. */
  private class FakeCard(private val owner: Owner, private val pin: String = PIN) : CardTransport {
    var triesLeft = 3
    var pinsReceived = 0
    var failNextDecipher = false
    private var verified = false
    private var chained = byteArrayOf()

    override val connection = CardConnection.USB
    override val maxTransceiveLength = 261
    override val isConnected = true

    override fun close() = Unit

    override fun transceive(command: ByteArray, timeoutMs: Int): ByteArray {
      val data =
        if (command.size > 5) command.copyOfRange(5, 5 + (command[4].toInt() and 0xff))
        else byteArrayOf()
      return when (command[1].toInt() and 0xff) {
        0xA4 -> OK
        0xCA -> if (command[3] == 0x6E.toByte()) applicationData() + OK else status(0x6A, 0x88)
        0x20 -> verify(data)
        0x2A -> decipher(command[0].toInt() and 0x10 != 0, data)
        else -> status(0x6D, 0x00)
      }
    }

    private fun applicationData(): ByteArray {
      val fingerprints = ByteArray(20) + owner.encryptionFingerprint + ByteArray(20)
      val c5 = byteArrayOf(0xC5.toByte(), 60) + fingerprints
      val discretionary = byteArrayOf(0x73, c5.size.toByte()) + c5
      return byteArrayOf(0x6E, discretionary.size.toByte()) + discretionary
    }

    private fun verify(data: ByteArray): ByteArray {
      if (triesLeft == 0) return status(0x69, 0x83)
      if (data.isEmpty()) return status(0x63, 0xC0 or triesLeft)
      pinsReceived++
      if (data.size < 6) return status(0x6A, 0x80)
      if (String(data) == pin) {
        triesLeft = 3
        verified = true
        return OK
      }
      // what older YubiKeys answer: no count, it has to be asked for
      return if (--triesLeft == 0) status(0x69, 0x83) else status(0x69, 0x82)
    }

    private fun decipher(more: Boolean, data: ByteArray): ByteArray {
      if (!verified) return status(0x69, 0x82)
      chained += data
      if (more) return OK
      val input = chained.also { chained = byteArrayOf() }
      if (failNextDecipher) {
        failNextDecipher = false
        throw IOException("The card reader stopped answering")
      }
      assertEquals(0, input[0].toInt(), "padding indicator")
      val cipher = Cipher.getInstance("RSA/ECB/PKCS1Padding", BouncyCastleProvider())
      cipher.init(Cipher.DECRYPT_MODE, owner.privateKey)
      return cipher.doFinal(input, 1, input.size - 1) + OK
    }
  }

  private fun decrypt(
    transport: FakeCard,
    pins: Map<String, CharArray?>,
    entry: ByteArray = ENTRY,
    keys: Map<String, PGPKey> = mapOf("bob" to BOB.publicKey, "alice" to ALICE.publicKey),
    output: ByteArrayOutputStream = ByteArrayOutputStream(),
  ): Pair<String, String> {
    val id =
      decryption.decrypt(OpenPgpCard(transport), keys, pins, ByteArrayInputStream(entry), output)
    return id to output.toString("UTF-8")
  }

  @Test
  fun `decrypts with the key the card holds, whichever comes first`() {
    val pins = { mapOf("" to PIN.toCharArray()) }
    assertEquals("alice" to TEXT, decrypt(FakeCard(ALICE), pins()))
    assertEquals("bob" to TEXT, decrypt(FakeCard(BOB), pins()))
  }

  @Test
  fun `a wrong PIN is sent once and reports the tries left`() {
    val card = FakeCard(ALICE)
    val output = ByteArrayOutputStream()
    val error =
      assertFailsWith<CardPinException> {
        decrypt(card, mapOf("" to "000000".toCharArray()), output = output)
      }
    assertEquals("alice", error.id)
    assertEquals(CardPinException.Problem.WRONG, error.problem)
    assertEquals(2, error.triesLeft)
    assertEquals(1, card.pinsReceived)
    assertEquals(0, output.size())
  }

  @Test
  fun `the last wrong PIN reports a blocked card`() {
    val card = FakeCard(ALICE).apply { triesLeft = 1 }
    assertFailsWith<CardPinBlockedException> {
      decrypt(card, mapOf("" to "000000".toCharArray()))
    }
  }

  @Test
  fun `a PIN of the wrong length costs no try`() {
    val card = FakeCard(ALICE)
    val error =
      assertFailsWith<CardPinException> { decrypt(card, mapOf("" to "123".toCharArray())) }
    assertEquals(CardPinException.Problem.LENGTH, error.problem)
    assertEquals(3, card.triesLeft)
  }

  @Test
  fun `a PIN remembered for one card is never sent to another`() {
    val card = FakeCard(ALICE)
    val error =
      assertFailsWith<CardPinException> { decrypt(card, mapOf("bob" to PIN.toCharArray())) }
    assertEquals("alice", error.id)
    assertEquals(CardPinException.Problem.MISSING, error.problem)
    assertEquals(0, card.pinsReceived)
  }

  @Test
  fun `a card with none of the keys is turned down before it gets a PIN`() {
    val card = FakeCard(ALICE)
    assertFailsWith<WrongCardException> {
      decrypt(card, mapOf("" to PIN.toCharArray()), keys = mapOf("bob" to BOB.publicKey))
    }
    assertEquals(0, card.pinsReceived)
  }

  @Test
  fun `a tampered entry is refused and leaves no plaintext behind`() {
    val output = ByteArrayOutputStream()
    val tampered = ENTRY.copyOf().also { it[it.size - 30] = (it[it.size - 30] + 1).toByte() }
    assertFailsWith<Exception> {
      decrypt(FakeCard(ALICE), mapOf("" to PIN.toCharArray()), entry = tampered, output = output)
    }
    assertEquals(0, output.size())
  }

  @Test
  fun `a lost connection is told apart from a refusal, and decrypting again works`() {
    val card = FakeCard(ALICE).apply { failNextDecipher = true }
    val pins = mapOf<String, CharArray?>("" to PIN.toCharArray())
    val error = assertFailsWith<Exception> { decrypt(card, pins) }
    assertTrue(isConnectionLoss(error))
    assertEquals("alice" to TEXT, decrypt(card, pins))

    val refusal = assertFailsWith<Exception> { decrypt(card, mapOf("" to "000000".toCharArray())) }
    assertFalse(isConnectionLoss(refusal))
  }

  private class Owner(name: String) {
    private val ring: PGPSecretKeyRing =
      PGPainless.getInstance().generateKey().rsaKeyRing(name, RsaLength._4096).pgpSecretKeyRing
    val publicKey = PGPKey(PGPPublicKeyRing(ring.publicKeys.asSequence().toList()).encoded)
    private val encryptionKey = ring.secretKeys.asSequence().last { it.publicKey.isEncryptionKey }
    val encryptionFingerprint: ByteArray = encryptionKey.publicKey.fingerprint
    val privateKey =
      JcaPGPKeyConverter()
        .setProvider(BouncyCastleProvider())
        .getPrivateKey(
          encryptionKey.extractPrivateKey(
            JcePBESecretKeyDecryptorBuilder()
              .setProvider(BouncyCastleProvider())
              .build(charArrayOf())
          )
        ) as RSAPrivateKey
  }

  private companion object {
    const val PIN = "123456"
    const val TEXT = "hunter2\nusername: test\n"
    val OK = byteArrayOf(0x90.toByte(), 0x00)

    fun status(sw1: Int, sw2: Int) = byteArrayOf(sw1.toByte(), sw2.toByte())

    val ALICE by lazy { Owner("alice@example.org") }
    val BOB by lazy { Owner("bob@example.org") }
    val ENTRY: ByteArray by lazy {
      ByteArrayOutputStream()
        .also {
          val result =
            PGPainlessCryptoHandler()
              .encrypt(
                listOf(ALICE.publicKey, BOB.publicKey),
                null,
                TEXT.byteInputStream(),
                it,
                PGPEncryptOptions.Builder().withAsciiArmor(false).build(),
              )
          check(result.isOk)
        }
        .toByteArray()
    }
  }
}
