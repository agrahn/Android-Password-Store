/*
 * Copyright © 2014-2026 The Android Password Store Authors. All Rights Reserved.
 * SPDX-License-Identifier: GPL-3.0-only
 */

package app.passwordstore.ui.dialogs

import com.github.michaelbull.result.onErr
import com.github.michaelbull.result.runCatching
import android.os.Environment
import android.app.Dialog
import android.content.DialogInterface
import android.os.Bundle
import android.view.KeyEvent
import android.view.View
import android.view.WindowManager
import androidx.core.widget.doOnTextChanged
import androidx.fragment.app.DialogFragment
import androidx.fragment.app.setFragmentResult
import app.passwordstore.R
import app.passwordstore.databinding.DialogPasswordEntryBinding
import app.passwordstore.databinding.FolderDialogFragmentBinding
import app.passwordstore.util.crypto.AESEncryption
import app.passwordstore.util.extensions.finish
import app.passwordstore.util.extensions.sharedPrefs
import app.passwordstore.util.extensions.unsafeLazy
import app.passwordstore.util.settings.PreferenceKeys
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import java.io.File
import androidx.appcompat.app.AlertDialog
import app.passwordstore.injection.prefs.SettingsPreferences
import android.content.SharedPreferences
import androidx.core.content.edit

/** [DialogFragment] to request name for a new, external storage folder from the user */
class StorageFolderDialog : DialogFragment() {

  @Inject @SettingsPreferences lateinit var settings: SharedPreferences
  @Inject lateinit var dispatcherProvider: DispatcherProvider
  private val binding by unsafeLazy { FolderDialogFragmentBinding.inflate(layoutInflater) }
  private lateinit var newFolder: File

  override fun onCreate(savedInstanceState: Bundle?) {
    super.onCreate(savedInstanceState)
    isCancelable = false // disable tapping BACK / fragment cancel
  }

  override fun onCreateDialog(savedInstanceState: Bundle?): Dialog {
    val builder = MaterialAlertDialogBuilder(requireContext())
    builder.setView(binding.root)
    builder.setTitle(R.string.title_create_folder)
    builder.setPositiveButton(R.string.dialog_ok, null)
    builder.setNegativeButton(R.string.dialog_cancel) { _, _ -> dismiss() }
    binding.newFolderSetGpgKey.setText(R.string.new_folder_git_backed)

    val dialog = builder.create()
    dialog.setCanceledOnTouchOutside(false)
    dialog.window?.setSoftInputMode(WindowManager.LayoutParams.SOFT_INPUT_STATE_ALWAYS_VISIBLE)

    dialog.setOnShowListener {
      dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener { lifecycleScope.launch { createDirectory() } }
      binding.folderNameText.apply {
	    doOnTextChanged { _, _, _, _ -> binding.folderNameContainer.error = null }
        setOnKeyListener { _, keyCode, keyEvent ->
          if (
            keyCode == KeyEvent.KEYCODE_ENTER &&
              keyEvent.getAction() == KeyEvent.ACTION_DOWN
          ) {
            lifecycleScope.launch { createDirectory() }
            return@setOnKeyListener true // return true to consume Enter
          }
          false
        }
	  }	
    }

    return dialog
  }

  private suspend fun createDirectory() {
    val relPath = binding.folderNameText.text?.toString()?.trim('/')
    if (relPath.isNullOrEmpty()) return

    val toBeGitBacked = binding.newFolderSetGpgKey.isChecked

    newFolder =
      withContext(dispatcherProvider.io()) {
        Environment.getExternalStorageDirectory().resolve("PasswordStore").resolve(relPath)
      }

    val errorRes =
      withContext(dispatcherProvider.io()) {
        when {
          !newFolder.isInsideSharedFolder() -> R.string.message_error_destination_outside_repo
          newFolder.isDirectory() -> R.string.folder_creation_err_folder_exists
          newFolder.exists() -> R.string.folder_creation_err_file_exists
          else -> 0
        }
      }

    if (errorRes > 0) {
      binding.folderNameContainer.error = getString(errorRes)
      return
    }

    withContext(dispatcherProvider.io()) {
	  runCatching {
        check(newFolder.mkdirs()) { "Failed to create directory!" }

	    settings.edit {
	      putString(PreferenceKeys.PREF_SHARED_REPO_FOLDER, relPath)
	      putBoolean(PreferenceKeys.PREF_SHARED_REPO, true)
	    }

	    if(toBeGitBacked) {
          PasswordRepository.createRepository(newFolder)
          PasswordRepository.initialize()
	    }
	  }	
      .onErr { e ->
        logcat(ERROR) { e.asLog() }
        if (!newFolder.delete()) {
          logcat { "Failed to delete local repository: $localDir" }
        }
      }
	}

    dismiss()
  }

  /**
   * Checks if this [File] is in the shared external app directory
   */
  private fun File.isInsideSharedFolder(): Boolean {
    return canonicalPath.contains(Environment.getExternalStorageDirectory().resolve("PasswordStore").canonicalPath)
  }
}
