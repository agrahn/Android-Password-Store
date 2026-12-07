/*
 * Copyright © 2014-2026 The Android Password Store Authors. All Rights Reserved.
 * SPDX-License-Identifier: GPL-3.0-only
 */
package app.passwordstore.util.git.sshj

import android.util.Base64
import androidx.appcompat.app.AppCompatActivity
import androidx.fragment.app.FragmentActivity
import app.passwordstore.R
import app.passwordstore.databinding.DialogSelectableMessageBinding
import app.passwordstore.ui.git.base.BaseGitActivity
import app.passwordstore.util.coroutines.DispatcherProvider
import app.passwordstore.util.extensions.getString
import app.passwordstore.util.extensions.unsafeLazy
import app.passwordstore.util.git.operation.CredentialFinder
import app.passwordstore.util.settings.AuthMode
import com.github.michaelbull.result.getOrElse
import com.github.michaelbull.result.runCatching
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import java.io.File
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.security.PublicKey
import java.util.Collections
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.coroutines.resume
import kotlin.coroutines.suspendCoroutine
import kotlinx.coroutines.runBlocking
import logcat.LogPriority.WARN
import logcat.logcat
import net.schmizz.sshj.SSHClient
import net.schmizz.sshj.common.Buffer.PlainBuffer
import net.schmizz.sshj.common.KeyType
import net.schmizz.sshj.common.SSHRuntimeException
import net.schmizz.sshj.common.SecurityUtils
import net.schmizz.sshj.connection.channel.direct.Session
import net.schmizz.sshj.transport.verification.FingerprintVerifier
import net.schmizz.sshj.transport.verification.HostKeyVerifier
import net.schmizz.sshj.userauth.method.AuthPassword
import net.schmizz.sshj.userauth.method.AuthPublickey
import org.eclipse.jgit.transport.CredentialsProvider
import org.eclipse.jgit.transport.RemoteSession
import org.eclipse.jgit.transport.SshSessionFactory
import org.eclipse.jgit.transport.URIish
import org.eclipse.jgit.util.FS

sealed class SshAuthMethod(val activity: AppCompatActivity) {
  class Password(activity: AppCompatActivity) : SshAuthMethod(activity)

  class SshKey(activity: AppCompatActivity) : SshAuthMethod(activity)
}

class SshjSessionFactory(
  private val authMethod: SshAuthMethod,
  private val hostKeyFile: File,
  private val dispatcherProvider: DispatcherProvider,
  private val callingActivity: FragmentActivity,
) : SshSessionFactory() {

  private var currentSession: SshjSession? = null

  override fun getSession(
    uri: URIish,
    credentialsProvider: CredentialsProvider?,
    fs: FS?,
    tms: Int,
  ): RemoteSession {
    return currentSession
      ?: SshjSession(uri, uri.user, authMethod, hostKeyFile, dispatcherProvider, callingActivity)
        .connect()
        .also {
          logcat { "New SSH connection created" }
          currentSession = it
        }
  }

  override fun getType(): String {
    return "SshjSessionFactory"
  }

  fun close() {
    currentSession?.close()
  }
}

private fun makeTofuHostKeyVerifier(
  hostKeyFile: File,
  dispatcherProvider: DispatcherProvider,
  callingActivity: FragmentActivity,
): HostKeyVerifier {
  if (!hostKeyFile.exists()) {
    return object : HostKeyVerifier {
      override fun verify(hostname: String?, port: Int, key: PublicKey?): Boolean {
        val digest = runCatching {
          SecurityUtils.getMessageDigest("SHA-256")
        }
          .getOrElse { e -> throw SSHRuntimeException(e) }
        digest.update(PlainBuffer().putPublicKey(key).compactData)
        val digestData = digest.digest()
        val keyType = KeyType.fromKey(key)
        val hostKeyEntry = "SHA256:${Base64.encodeToString(digestData, Base64.NO_WRAP)}"
        val hostKeyEntryNoPadding =
          "SHA256:${Base64.encodeToString(digestData, Base64.NO_WRAP or Base64.NO_PADDING)}"
        val hostKeyTrusted =
          runBlocking(dispatcherProvider.main()) {
            suspendCoroutine { cont ->
              val resumed = AtomicBoolean(false)
              fun resumeOnce(value: Boolean) {
                // prevents multiple resume which would throw
                if (resumed.compareAndSet(false, true)) cont.resume(value)
              }

              val title =
                callingActivity.resources.getString(
                  R.string.git_server_hostkey_dialog_title,
                  keyType,
                )
              val message =
                callingActivity.resources.getString(
                  R.string.git_server_hostkey_dialog_message,
                  hostKeyEntryNoPadding,
                )
              MaterialAlertDialogBuilder(callingActivity)
                .setCancelable(false)
                .setTitle(title)
                .setMessage(message)
                .setPositiveButton(R.string.git_server_hostkey_dialog_connect) { _, _ ->
                  hostKeyFile.writeText(hostKeyEntry)
                  logcat(SshjSessionFactory::class.java.simpleName) {
                    "Trusting host key after approval by user: $hostKeyEntryNoPadding"
                  }
                  resumeOnce(true)
                }
                .setNegativeButton(R.string.git_server_hostkey_dialog_abort) { _, _ ->
                  resumeOnce(false)
                }
                .show()
            }
          }
        return hostKeyTrusted
      }

      override fun findExistingAlgorithms(hostname: String?, port: Int): MutableList<String> {
        return Collections.emptyList()
      }
    }
  } else {
    val hostKeyEntry = hostKeyFile.readText()
    logcat(SshjSessionFactory::class.java.simpleName) { "Pinned host key: $hostKeyEntry" }
    val delegate = FingerprintVerifier.getInstance(hostKeyEntry)
    return object : HostKeyVerifier {
      override fun verify(hostname: String?, port: Int, key: PublicKey?): Boolean {
        return delegate.verify(hostname, port, key)
      }

      override fun findExistingAlgorithms(hostname: String?, port: Int): MutableList<String> {
        return delegate.findExistingAlgorithms(hostname, port)
      }
    }
  }
}

private class SshjSession(
  uri: URIish,
  private val username: String,
  private val authMethod: SshAuthMethod,
  private val hostKeyFile: File,
  private val dispatcherProvider: DispatcherProvider,
  private val callingActivity: FragmentActivity,
) : RemoteSession {

  init {
    setUpBouncyCastleForSshj()
  }

  private lateinit var ssh: SSHClient
  private var currentCommand: Session? = null

  private val uri = fixUri(uri)

  fun connect(): SshjSession {
    ssh = SSHClient(SshjConfig())
    ssh.addHostKeyVerifier(
      makeTofuHostKeyVerifier(hostKeyFile, dispatcherProvider, callingActivity)
    )
    ssh.connect(uri.host, uri.port.takeUnless { it == -1 } ?: 22)
    if (!ssh.isConnected) throw IOException()
    when (authMethod) {
      is SshAuthMethod.Password -> {
        val passwordAuth =
          AuthPassword(CredentialFinder(authMethod.activity, AuthMode.Password, dispatcherProvider))
        ssh.auth(username, passwordAuth)
      }
      is SshAuthMethod.SshKey -> {
        val pubkeyAuth =
          AuthPublickey(
            SshKey.provide(
              ssh,
              CredentialFinder(authMethod.activity, AuthMode.SshKey, dispatcherProvider),
            )
          )
        ssh.auth(username, pubkeyAuth)
      }
    }

    val gitSettings = (callingActivity as BaseGitActivity).gitSettings
    return if (!ssh.getUserAuth().getBanner().isBlank() && gitSettings.showSshServerResponse) {
      runBlocking(dispatcherProvider.main()) {
        suspendCoroutine { cont ->
          val binding by unsafeLazy {
            DialogSelectableMessageBinding.inflate(callingActivity.layoutInflater)
          }
          binding.message.setText(ssh.getUserAuth().getBanner())
          binding.doNotShowAgain.isChecked = !gitSettings.showSshServerResponse

          MaterialAlertDialogBuilder(callingActivity)
            .setView(binding.root)
            .setCancelable(false)
            .setTitle(R.string.git_server_response_dialog_title)
            .setOnDismissListener {
              gitSettings.showSshServerResponse = !binding.doNotShowAgain.isChecked
            }
            .setPositiveButton(R.string.dialog_ok) { _, _ ->
              cont.resume(this@SshjSession)
            }
            .show()
        }
      }
    } else this
  }

  override fun exec(commandName: String?, timeout: Int): Process {
    if (currentCommand != null) {
      logcat(WARN) { "Killing old command" }
      disconnect()
    }
    val session = ssh.startSession()
    currentCommand = session
    return SshjProcess(session.exec(commandName), timeout.toLong())
  }

  /**
   * Kills the current command if one is running and returns the session into a state where `exec`
   * can be called.
   *
   * Note that this does *not* disconnect the session. Unfortunately, the function has to be called
   * `disconnect` to override the corresponding abstract function in `RemoteSession`.
   */
  override fun disconnect() {
    currentCommand?.close()
    currentCommand = null
  }

  fun close() {
    disconnect()
    ssh.close()
  }
}

private class SshjProcess(private val command: Session.Command, private val timeout: Long) :
  Process() {

  override fun waitFor(): Int {
    command.join(timeout, TimeUnit.SECONDS)
    command.close()
    return exitValue()
  }

  override fun destroy() = command.close()

  override fun getOutputStream(): OutputStream = command.outputStream

  override fun getErrorStream(): InputStream = command.errorStream

  override fun exitValue(): Int = command.exitStatus

  override fun getInputStream(): InputStream = command.inputStream
}

fun fixUri(uri: URIish): URIish =
  if (uri.host.contains('@')) {
    // URIish's String constructor cannot handle '@' in the user part of the URI and the URL
    // constructor can't be used since Java's URL does not recognize the ssh scheme. We thus
    // need to patch everything up ourselves.
    logcat("sshj.fixUri") { "Before fixup: user=${uri.user}, host=${uri.host}" }
    val userPlusHost = "${uri.user}@${uri.host}"
    val realUser = userPlusHost.substringBeforeLast('@')
    val realHost = userPlusHost.substringAfterLast('@')
    uri.setUser(realUser).setHost(realHost).also {
      logcat("sshj.fixUri") { "After fixup: user=${it.user}, host=${it.host}" }
    }
  } else {
    uri
  }
