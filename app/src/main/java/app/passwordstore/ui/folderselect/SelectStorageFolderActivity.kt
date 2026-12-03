/*
 * Copyright © 2014-2026 The Android Password Store Authors. All Rights Reserved.
 * SPDX-License-Identifier: GPL-3.0-only
 */

package app.passwordstore.ui.folderselect

import android.annotation.SuppressLint
import android.content.Context
import android.content.Intent
import android.content.res.Configuration
import android.net.Uri
import android.os.Bundle
import android.widget.CheckBox
import androidx.activity.OnBackPressedCallback
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.result.contract.ActivityResultContracts.CreateDocument
import androidx.activity.result.contract.ActivityResultContracts.StartActivityForResult
import androidx.activity.viewModels
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.FloatingActionButton
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.fragment.app.setFragmentResultListener
import androidx.lifecycle.lifecycleScope
import app.passwordstore.R
import app.passwordstore.crypto.KeyUtils
import app.passwordstore.crypto.PGPIdentifier
import app.passwordstore.crypto.PGPIdentifier.KeyId
import app.passwordstore.crypto.PGPKeyManager
import app.passwordstore.data.crypto.CryptoRepository
import app.passwordstore.ui.APSAppBar
import app.passwordstore.ui.compose.theme.APSTheme
import app.passwordstore.ui.dialogs.AddPgpKeyBottomSheet
import app.passwordstore.ui.dialogs.PasswordDialog
import app.passwordstore.util.coroutines.DispatcherProvider
import app.passwordstore.util.extensions.snackbar
import app.passwordstore.util.extensions.wipe
import app.passwordstore.util.git.sshj.SshKey
import app.passwordstore.util.viewmodel.PGPKeyListViewModel
import com.github.michaelbull.result.getOrThrow
import com.github.michaelbull.result.onErr
import com.github.michaelbull.result.onOk
import com.github.michaelbull.result.runCatching
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import dagger.hilt.android.AndroidEntryPoint
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.security.SecureRandom
import javax.inject.Inject
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import logcat.LogPriority.ERROR
import logcat.asLog
import logcat.logcat

@AndroidEntryPoint
class SelectStorageFolderActivity : AppCompatActivity() {

  @Inject lateinit var dispatcherProvider: DispatcherProvider

  private val viewModel: PGPKeyListViewModel by viewModels()

  private val keyAction =
    registerForActivityResult(StartActivityForResult()) {
      if (it.resultCode == RESULT_OK) {
        if (isAddingKeys) keysAdded = true
        it.data?.let { data ->
          /* If we replace a key that is currently registered for SSH auth, drop the SSH
           * registration; the cached key is a snapshot of the previous PGP auth subkey
           * and may no longer match the replacement (different subkey, or no auth
           * capability at all). Forcing a re-setup avoids silent SSH auth breakage. */
          val importedIds = data.getLongArrayExtra("PGP_KEY_IDS") ?: longArrayOf()
          if (SshKey.pgpLongKeyId in importedIds) SshKey.delete()
        }
        viewModel.updateKeySet()
      }
    }

  var keysAdded = false
  var isAddingKeys = false

  override fun onConfigurationChanged(newConfig: Configuration) {
    super.onConfigurationChanged(newConfig)
    @SuppressLint("ChromeOsOnConfigurationChanged") finish()
  }

  override fun onCreate(savedInstanceState: Bundle?) {
    super.onCreate(savedInstanceState)

    val selectedKeyIds = mutableSetOf<String>()

    // initial selection of a PGP key for authentication
    if (SshKey.pgpLongKeyId != 0L)
      selectedKeyIds.add(KeyId(SshKey.pgpLongKeyId).toString())

    supportFragmentManager.setFragmentResultListener(PGP_KEY_ADD_REQUEST_KEY, this) { _, bundle ->
      when (bundle.getString(ACTION_KEY)) {
        ACTION_IMPORT_FILE -> {
          keyAction.launch(Intent(this, PGPKeyImportActivity::class.java))
          isAddingKeys = true
        }
        ACTION_NEW_PGP_KEY -> {
          keyAction.launch(Intent(this, PGPKeyCreationActivity::class.java))
          isAddingKeys = true
        }
      }
    }

    fun onNavigateBack(
      selectedDir: String,
    ) {
      val result = Intent()
      if (isSelectingKeys) {
        if (selectedKeyIds.isNotEmpty()) {
          result.putExtra(
            EXTRA_SELECTED_KEY,
            selectedKeyIds.joinToString(separator = "\n"),
          )
          val gpgIdDest = intent.getStringExtra("SUB_PATH")
          gpgIdDest?.let { result.putExtra("SUB_PATH", it) }
          setResult(RESULT_OK, result)
          finish()
        } else {
          val okButtonText =
            if (singleSelection) resources.getString(R.string.gpg_key_single_select)
            else resources.getString(R.string.gpg_key_select)
          MaterialAlertDialogBuilder(this)
            .setTitle(R.string.no_keys_selected_dialog_title)
            .setPositiveButton(okButtonText, null)
            .setNegativeButton(
              R.string.pgp_key_insecure_passphrase_warning_confirm // continue anyway
            ) { _, _ ->
              if (singleSelection && SshKey.pgpLongKeyId != 0L) SshKey.delete()
              setResult(RESULT_CANCELED)
              finish()
            }
            .setCancelable(false)
            .show()
        }
      } else if (isAddingKeys && keysAdded) {
        setResult(RESULT_OK, result)
        finish()
      } else {
        setResult(RESULT_CANCELED, result)
        finish()
      }
    }

    onBackPressedDispatcher.addCallback(
      this,
      object :
        OnBackPressedCallback(enabled = isSelectingKeys) { // only enable if in key selection mode
        override fun handleOnBackPressed() {
          onNavigateBack(selectedDir)
        }
      },
    )

    setContent {
      APSTheme {
        Scaffold(
          topBar = {
            APSAppBar(
              title = stringResource(R.string.activity_label_pgp_key_single_select)
              navigationIcon = painterResource(R.drawable.ic_arrow_back_24dp),
              onNavigationIconClick = {
                onNavigateBack(selectedDir)
              },
              backgroundColor = MaterialTheme.colorScheme.surface,
            )
          },
          floatingActionButton = {
            FloatingActionButton(
              onClick = {
                AddPgpKeyBottomSheet().show(supportFragmentManager, "ADD_PGP_KEY_BOTTOM_SHEET")
              }
            ) {
              Icon(
                painter = painterResource(R.drawable.ic_new_folder_48dp),
                stringResource(R.string.title_create_folder),
              )
            }
          },
        ) { paddingValues ->
          FolderList(
            storageDirs = viewModel.keys, // Pair<KeyId,UserId>
            modifier = Modifier.padding(paddingValues),
            onDirSelected =
              if (isSelectingKeys) {
                { identifier, isSelected ->
                  val keyId = run { // ensure numeric key ID
                    val key = pgpKeyManager.getKeyById(identifier).getOrThrow()
                    KeyUtils.tryGetKeyId(key) ?: throw NullPointerException()
                  }
                  if (singleSelection) selectedKeyIds.clear()
                  if (isSelected) selectedKeyIds.add(keyId.toString())
                  else selectedKeyIds.remove(keyId.toString())
                }
              } else null,
          )
        }
      }
    }
  }

  companion object {
    const val EXTRA_SELECTED_KEY = "SELECTED_KEY"

    const val PGP_KEY_ADD_REQUEST_KEY = "add_pgp_key"
    const val ACTION_KEY = "action"
    const val ACTION_IMPORT_FILE = "from_file"
    const val ACTION_NEW_PGP_KEY = "generate_new"

    fun newIntent(
      context: Context,
    ): Intent {
      val intent = Intent(context, PGPKeyListActivity::class.java)
      return intent
    }
  }
}
