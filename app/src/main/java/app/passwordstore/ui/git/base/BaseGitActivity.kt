/*
 * Copyright © 2014-2026 The Android Password Store Authors. All Rights Reserved.
 * SPDX-License-Identifier: GPL-3.0-only
 */
package app.passwordstore.ui.git.base

import android.Manifest
import android.content.SharedPreferences
import android.content.pm.PackageManager
import android.os.Build
import androidx.activity.result.contract.ActivityResultContracts.RequestPermission
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.edit
import app.passwordstore.R
import app.passwordstore.data.crypto.CryptoRepository
import app.passwordstore.injection.prefs.GitSecrets
import app.passwordstore.util.coroutines.DispatcherProvider
import app.passwordstore.util.extensions.snackbar
import app.passwordstore.util.git.ErrorMessages
import app.passwordstore.util.git.operation.BreakOutOfDetached
import app.passwordstore.util.git.operation.CloneOperation
import app.passwordstore.util.git.operation.GcOperation
import app.passwordstore.util.git.operation.PullOperation
import app.passwordstore.util.git.operation.PushOperation
import app.passwordstore.util.git.operation.ResetToRemoteOperation
import app.passwordstore.util.git.operation.SyncOperation
import app.passwordstore.util.git.sshj.fixUri
import app.passwordstore.util.settings.GitSettings
import app.passwordstore.util.settings.PreferenceKeys
import com.github.michaelbull.result.Err
import com.github.michaelbull.result.Result
import com.github.michaelbull.result.andThen
import com.github.michaelbull.result.mapError
import com.github.michaelbull.result.onErr
import com.github.michaelbull.result.onOk
import com.github.michaelbull.result.runCatching
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import com.google.android.material.snackbar.Snackbar
import dagger.hilt.android.AndroidEntryPoint
import java.net.InetSocketAddress
import java.net.SocketTimeoutException
import javax.inject.Inject
import javax.net.SocketFactory
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.withContext
import logcat.asLog
import logcat.logcat
import net.schmizz.sshj.common.DisconnectReason
import net.schmizz.sshj.common.SSHException
import net.schmizz.sshj.transport.TransportException
import net.schmizz.sshj.userauth.UserAuthException
import org.eclipse.jgit.transport.URIish

/**
 * Abstract [AppCompatActivity] that holds some information that is commonly shared across
 * git-related tasks and makes sense to be held here.
 */
@AndroidEntryPoint
abstract class BaseGitActivity : AppCompatActivity() {

  private var localNetworkAccessSetupCompletion: CompletableDeferred<Unit>? = null

  private val requestLocalNetworkLauncher =
    registerForActivityResult(RequestPermission()) { _ ->
      localNetworkAccessSetupCompletion?.complete(Unit)
    }

  /** Enum of possible Git operations than can be run through [launchGitOperation]. */
  enum class GitOp {
    BREAK_OUT_OF_DETACHED,
    CLONE,
    PULL,
    PUSH,
    RESET,
    SYNC,
    GC,
  }

  @Inject lateinit var repository: CryptoRepository
  @Inject lateinit var gitSettings: GitSettings
  @Inject lateinit var dispatcherProvider: DispatcherProvider
  @GitSecrets @Inject lateinit var gitSecrets: SharedPreferences

  /**
   * Poor workaround to pass in a specified remote branch for [ResetToRemoteOperation]. Callers of
   * [launchGitOperation] should set this before calling the method with [GitOp.RESET].
   */
  protected var remoteBranch = ""

  /**
   * Attempt to launch the requested Git operation.
   *
   * @param operation The type of git operation to launch
   */
  suspend fun launchGitOperation(operation: GitOp): Result<Unit, Throwable> {

    if (gitSettings.url == null)
      return Err(IllegalStateException(resources.getString(R.string.git_url_not_set_error)))

    val fixedUri = fixUri(URIish(gitSettings.url))
    val host = fixedUri.host

    // check whether local network access runtime permission needs to be granted (Android 17+)
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.CINNAMON_BUN) {

      var networkPermission = Manifest.permission.ACCESS_LOCAL_NETWORK

      if (checkSelfPermission(networkPermission) != PackageManager.PERMISSION_GRANTED) {

        localNetworkAccessSetupCompletion = CompletableDeferred<Unit>()

        var snackbar: Snackbar? = null

        runCatching {
          val port =
            fixedUri.port.takeUnless { it == -1 }
              ?: run {
                when (fixedUri.scheme) {
                  "http" -> 80
                  "https" -> 443
                  else -> 22
                }
              }
          val socketFactory = SocketFactory.getDefault()
          val socket = socketFactory.createSocket()
          if (!socket.isConnected()) {
            snackbar =
              snackbar(
                message = resources.getString(R.string.git_operation_running),
                length = Snackbar.LENGTH_INDEFINITE,
              )
            withContext(dispatcherProvider.io()) {
              socket.connect(InetSocketAddress(host, port), 5000)
            }
          }
        }
          .onOk {
            snackbar?.dismiss()
            localNetworkAccessSetupCompletion?.complete(Unit)
          }
          .onErr { e ->
            snackbar?.dismiss()
            if (e is SocketTimeoutException) {
              withContext(dispatcherProvider.main()) {
                MaterialAlertDialogBuilder(this@BaseGitActivity)
                  .setCancelable(false)
                  .setTitle(R.string.git_local_network_unreachable_dialog_title)
                  .setMessage(
                    resources.getString(
                      R.string.git_local_network_unreachable_dialog_message,
                      host,
                    )
                  )
                  .setPositiveButton(R.string.git_local_network_permission_grant) { _, _ ->
                    requestLocalNetworkLauncher.launch(networkPermission)
                  }
                  .setNegativeButton(R.string.git_local_network_permission_skip) { _, _ ->
                    localNetworkAccessSetupCompletion?.complete(Unit)
                  }
                  .show()
              }
            } else return Err(e) // something else must have gone wrong
          }
      }
    }

    localNetworkAccessSetupCompletion?.await()

    return launchGitOperationWithPermission(operation)
  }

  private suspend fun launchGitOperationWithPermission(operation: GitOp): Result<Unit, Throwable> {
    if (operation == GitOp.SYNC && !gitSettings.useMultiplexing) {
      // If the server does not support multiple SSH channels per connection, we cannot run
      // a sync operation without reconnecting and thus break sync into its two parts.
      return launchGitOperationWithPermission(GitOp.PULL).andThen {
        launchGitOperationWithPermission(GitOp.PUSH)
      }
    }

    val op =
      when (operation) {
        GitOp.CLONE -> CloneOperation(this, gitSettings.url ?: throw NullPointerException())
        GitOp.PULL -> PullOperation(this, gitSettings.rebaseOnPull)
        GitOp.PUSH -> PushOperation(this)
        GitOp.SYNC -> SyncOperation(this, gitSettings.rebaseOnPull)
        GitOp.BREAK_OUT_OF_DETACHED -> BreakOutOfDetached(this)
        GitOp.RESET -> ResetToRemoteOperation(this, remoteBranch)
        GitOp.GC -> GcOperation(this)
      }

    return (if (op.requiresAuth) {
        op.executeAfterAuthentication(gitSettings.authMode)
      } else {
        op.execute()
      })
      .mapError(::transformGitError)
  }

  fun finishOnSuccessHandler(@Suppress("UNUSED_PARAMETER") nothing: Unit) {
    finish()
  }

  suspend fun promptOnErrorHandler(err: Throwable, onPromptDone: () -> Unit = {}) {
    val error = rootCauseException(err)
    if (!isExplicitlyUserInitiatedError(error)) {
      gitSecrets.edit { remove(PreferenceKeys.HTTPS_PASSWORD) }
      logcat { error.asLog() }
      val hostKeyFile = this@BaseGitActivity.filesDir.resolve(".host_key")
      if (
        hostKeyFile.exists() ||
          !(error is SSHException &&
            error.getDisconnectReason() == DisconnectReason.HOST_KEY_NOT_VERIFIABLE)
      )
        withContext(dispatcherProvider.main()) {
          MaterialAlertDialogBuilder(this@BaseGitActivity).run {
            setTitle(resources.getString(R.string.jgit_error_dialog_title))
            setMessage(ErrorMessages[error])
            setPositiveButton(resources.getString(R.string.dialog_ok)) { _, _ -> }
            setOnDismissListener { onPromptDone() }
            show()
          }
        }
    } else {
      onPromptDone()
    }
  }

  /**
   * Takes the result of [launchGitOperation] and applies any necessary transformations on the
   * [throwable] returned from it
   */
  private fun transformGitError(throwable: Throwable): Throwable {
    val err = rootCauseException(throwable)
    return when {
      err.message?.contains("cannot open additional channels") == true -> {
        gitSettings.useMultiplexing = false
        SSHException(
          DisconnectReason.TOO_MANY_CONNECTIONS,
          resources.getString(R.string.git_multiplexing_unsupported_error),
        )
      }
      err.message?.contains("int org.eclipse.jgit.lib.AnyObjectId.w1") == true -> {
        IllegalStateException(resources.getString(R.string.git_incomplete_clone_error))
      }
      err is TransportException &&
        err.disconnectReason == DisconnectReason.HOST_KEY_NOT_VERIFIABLE -> {
        SSHException(
          DisconnectReason.HOST_KEY_NOT_VERIFIABLE,
          resources.getString(R.string.git_hostkey_changed),
        )
      }
      else -> {
        err
      }
    }
  }

  /**
   * Check if a given [Throwable] is the result of an error caused by the user cancelling the
   * operation.
   */
  private fun isExplicitlyUserInitiatedError(throwable: Throwable): Boolean {
    var cause: Throwable? = throwable
    while (cause != null) {
      if (
        cause is SSHException && cause.disconnectReason == DisconnectReason.AUTH_CANCELLED_BY_USER
      )
        return true
      cause = cause.cause
    }
    return false
  }

  /**
   * Get the real root cause of a [Throwable] by traversing until known wrapping exceptions are no
   * longer found.
   */
  private fun rootCauseException(throwable: Throwable): Throwable {
    var rootCause = throwable
    // JGit's InvalidRemoteException and TransportException hide the more helpful SSHJ
    // exceptions.
    // Also, SSHJ's UserAuthException about exhausting available authentication methods hides
    // more useful exceptions.
    while (
      (rootCause is org.eclipse.jgit.errors.TransportException ||
        rootCause is org.eclipse.jgit.api.errors.TransportException ||
        rootCause is org.eclipse.jgit.api.errors.InvalidRemoteException ||
        (rootCause is UserAuthException &&
          rootCause.message == "Exhausted available authentication methods"))
    ) {
      rootCause = rootCause.cause ?: break
    }
    return rootCause
  }
}
