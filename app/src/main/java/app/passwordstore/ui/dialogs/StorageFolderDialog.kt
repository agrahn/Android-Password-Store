/*
 * Copyright © 2014-2026 The Android Password Store Authors. All Rights Reserved.
 * SPDX-License-Identifier: GPL-3.0-only
 */

package app.passwordstore.ui.dialogs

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
import android.os.Environment
import androidx.appcompat.app.AlertDialog

/** [DialogFragment] to request name for a new, external storage folder from the user */
class StorageFolderDialog : DialogFragment() {

  private val binding by unsafeLazy { FolderDialogFragmentBinding.inflate(layoutInflater) }
  private var isError: Boolean = false
  private var toBeGitBacked: Boolean = false

  override fun onCreateDialog(savedInstanceState: Bundle?): Dialog {
    val builder = MaterialAlertDialogBuilder(requireContext())
    builder.setView(binding.root)
    builder.setTitle(R.string.title_create_folder)

    binding.newFolderSetGpgKey.setText(R.string.new_folder_git_backed)

    binding.setGpgKey.apply {
      setOnCheckedChangeListener { _, isChecked -> toBeGitBacked = isChecked }
    }

    builder.setPositiveButton(android.R.string.ok) { _, _ -> setStorageDirNameAndDismiss() }
    val dialog = builder.create()
    dialog.window?.setSoftInputMode(WindowManager.LayoutParams.SOFT_INPUT_STATE_ALWAYS_VISIBLE)
    dialog.getButton(AlertDialog.BUTTON_POSITIVE).isEnabled = false
    dialog.setPositiveButton(R.string.dialog_ok, null)
    dialog.setOnShowListener {
      binding.folderNameText.apply {
        doOnTextChanged { name, _, _, _ ->
          if(name != null && name.length > 0) {
            if(Environment.getExternalStorageDirectory().resolve("PasswordStore").resolve(name).exists()) {
              binding.folderNameContainer.error = getString(R.string.folder_creation_err_name_in_use)
              dialog.getButton(AlertDialog.BUTTON_POSITIVE).isEnabled = false
            } else {
              binding.folderNameContainer.error = null
              dialog.getButton(AlertDialog.BUTTON_POSITIVE).isEnabled = true
            }  
          } else{
            binding.folderNameContainer.error = null
            dialog.getButton(AlertDialog.BUTTON_POSITIVE).isEnabled = false
          }
        }
      }
    }

    return dialog
  }

  private fun setStorageDirNameAndDismiss() {
    val dirName = binding.folderNameText.text
    setFragmentResult(
      STORAGE_DIR_RESULT_KEY,
      Bundle().also {
        it.apply {
          putCharArray(STORAGE_DIR_NAME_KEY, password)
          putBoolean(STORAGE_DIR_GIT_KEY, cacheEnabledChecked)
        }
      },
    )
    dismissAllowingStateLoss()
  }

  companion object {
    const val STORAGE_DIR_RESULT_KEY = "storage_dir_result"
    const val STORAGE_DIR_NAME_KEY = "storage_dir_name"
    const val STORAGE_DIR_GIT_KEY =  "storage_dir_git"
  }
}
