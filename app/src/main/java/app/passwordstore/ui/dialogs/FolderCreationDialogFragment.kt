/*
 * Copyright © 2014-2026 The Android Password Store Authors. All Rights Reserved.
 * SPDX-License-Identifier: GPL-3.0-only
 */
package app.passwordstore.ui.dialogs

import android.app.Dialog
import android.os.Bundle
import android.view.KeyEvent
import android.view.WindowManager
import androidx.activity.result.contract.ActivityResultContracts.StartActivityForResult
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import androidx.core.view.isVisible
import androidx.core.widget.doOnTextChanged
import androidx.fragment.app.DialogFragment
import androidx.lifecycle.lifecycleScope
import app.passwordstore.R
import app.passwordstore.data.repo.PasswordRepository
import app.passwordstore.databinding.FolderDialogFragmentBinding
import app.passwordstore.ui.folderselect.SelectFolderActivity
import app.passwordstore.ui.passwords.PasswordStore
import app.passwordstore.ui.pgp.PGPKeyListActivity
import app.passwordstore.util.coroutines.DispatcherProvider
import app.passwordstore.util.extensions.commitChange
import app.passwordstore.util.extensions.isInsideRepository
import app.passwordstore.util.extensions.unsafeLazy
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import dagger.hilt.android.AndroidEntryPoint
import java.io.File
import javax.inject.Inject
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

@AndroidEntryPoint
class FolderCreationDialogFragment : DialogFragment() {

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
    builder.setPositiveButton(getString(R.string.button_create), null)
    builder.setNegativeButton(getString(R.string.dialog_cancel)) { _, _ -> dismiss() }
    binding.setGpgKey.isVisible = requireArguments().getBoolean(SET_GPG_KEY_EXTRA)

    val dialog = builder.create()
    dialog.setCanceledOnTouchOutside(false)
    dialog.window?.setSoftInputMode(WindowManager.LayoutParams.SOFT_INPUT_STATE_ALWAYS_VISIBLE)

    dialog.setOnShowListener {
      var nameLength = 0
      dialog.getButton(AlertDialog.BUTTON_POSITIVE).apply {
        isEnabled = false
        setOnClickListener {
          lifecycleScope.launch {
            createDirectory(
              requireNotNull(requireArguments().getString(CURRENT_DIR_EXTRA)) {
                "CURRENT_DIR_EXTRA is required"
              }
            )
          }
        }
      }
      binding.folderNameText.apply {
        doOnTextChanged { s, _, _, _ ->
          s?.let {
            dialog.getButton(AlertDialog.BUTTON_POSITIVE).isEnabled = it.length > 0
            nameLength = it.length
          }
          binding.folderNameContainer.error = null
        }
        setOnKeyListener { _, keyCode, keyEvent ->
          if (
            keyCode == KeyEvent.KEYCODE_ENTER &&
              keyEvent.getAction() == KeyEvent.ACTION_DOWN &&
              nameLength > 0
          ) {
            lifecycleScope.launch {
              createDirectory(
                requireNotNull(requireArguments().getString(CURRENT_DIR_EXTRA)) {
                  "CURRENT_DIR_EXTRA is required"
                }
              )
            }
            return@setOnKeyListener true // return true to consume Enter
          }
          false
        }
      }
    }
    return dialog
  }

  private val gpgKeySelectAction =
    registerForActivityResult(StartActivityForResult()) { result ->
      if (result.resultCode == AppCompatActivity.RESULT_OK) {
        val data = result.data ?: return@registerForActivityResult
        val selectedKeyId =
          data.getStringExtra(PGPKeyListActivity.EXTRA_SELECTED_KEY)
            ?: return@registerForActivityResult

        lifecycleScope.launch {
          withContext(dispatcherProvider.io()) {
            val gpgIdentifierFile = newFolder.resolve(".gpg-id")
            gpgIdentifierFile.writeText(selectedKeyId + "\n")
            val parent =
              requireNotNull(gpgIdentifierFile.parent) { "The parent path must not be null" }
            val repoPath = PasswordRepository.getRepositoryDirectory().absolutePath
            PasswordRepository.getRelativePath(parent, repoPath).let {
              requireActivity()
                .commitChange(getString(R.string.git_commit_gpg_id, if (it.isEmpty()) "/" else it))
            }
          }
          requireActivity().let {
            if (it is PasswordStore) (it as PasswordStore).refreshPasswordList(newFolder)
            else (it as SelectFolderActivity).refreshPasswordList(newFolder)
          }
          dismiss()
        }
      } else {
        dismiss()
      }
    }

  private suspend fun createDirectory(currentDir: String) {
    val newName = binding.folderNameText.text?.toString()
    if (newName.isNullOrEmpty() || newName.trim('/').isEmpty()) return

    newFolder =
      withContext(dispatcherProvider.io()) {
        File(newName).let { dest ->
          if (dest.isAbsolute()) {
            PasswordRepository.getRepositoryDirectory().resolve(newName.trimStart('/'))
          } else {
            File(currentDir).resolve(dest)
          }
        }
      }

    val errorRes =
      withContext(dispatcherProvider.io()) {
        when {
          !newFolder.isInsideRepository() -> R.string.message_error_destination_outside_repo
          newFolder.isDirectory() -> R.string.folder_creation_err_folder_exists
          newFolder.exists() -> R.string.folder_creation_err_file_exists
          else -> 0
        }
      }

    if (errorRes > 0) {
      binding.folderNameContainer.error = getString(errorRes)
      return
    }

    withContext(dispatcherProvider.io()) { newFolder.mkdirs() }
    if (binding.setGpgKey.isChecked) {
      gpgKeySelectAction.launch(PGPKeyListActivity.newIntent(requireContext(), keySelection = true))
      return
    }

    requireActivity().let {
      if (it is PasswordStore) (it as PasswordStore).refreshPasswordList(newFolder)
      else (it as SelectFolderActivity).refreshPasswordList(newFolder)
    }
    dismiss()
  }

  companion object {

    private const val CURRENT_DIR_EXTRA = "CURRENT_DIRECTORY"
    private const val SET_GPG_KEY_EXTRA = "SET_GPG_KEY"

    fun newInstance(
      startingDirectory: String,
      setGpgKey: Boolean = false,
    ): FolderCreationDialogFragment {
      val extras =
        Bundle().also {
          it.apply {
            putString(CURRENT_DIR_EXTRA, startingDirectory)
            putBoolean(SET_GPG_KEY_EXTRA, setGpgKey)
          }
        }
      val fragment = FolderCreationDialogFragment()
      fragment.arguments = extras
      return fragment
    }
  }
}
