/*
 * Copyright © 2014-2026 The Android Password Store Authors. All Rights Reserved.
 * SPDX-License-Identifier: GPL-3.0-only
 */
package app.passwordstore.ui.passwords

import android.content.ComponentName
import android.content.Intent
import android.content.SharedPreferences
import android.os.Bundle
import android.view.KeyEvent
import android.view.Menu
import android.view.MenuItem
import android.view.MenuItem.OnActionExpandListener
import android.view.View
import android.view.WindowManager
import androidx.activity.OnBackPressedCallback
import androidx.activity.result.contract.ActivityResultContracts.StartActivityForResult
import androidx.activity.viewModels
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.widget.SearchView
import androidx.appcompat.widget.SearchView.OnQueryTextListener
import androidx.core.content.edit
import androidx.core.widget.doOnTextChanged
import androidx.fragment.app.FragmentManager
import androidx.fragment.app.commit
import androidx.lifecycle.flowWithLifecycle
import androidx.lifecycle.lifecycleScope
import app.passwordstore.R
import app.passwordstore.data.password.PasswordItem
import app.passwordstore.data.repo.PasswordRepository
import app.passwordstore.databinding.ActivityPwdstoreBinding
import app.passwordstore.databinding.FolderDialogFragmentBinding
import app.passwordstore.injection.prefs.CredentialUsernames
import app.passwordstore.injection.prefs.PasswordHistory
import app.passwordstore.ui.crypto.BasePGPActivity
import app.passwordstore.ui.crypto.DecryptActivity
import app.passwordstore.ui.crypto.PasswordCreationActivity
import app.passwordstore.ui.dialogs.FolderCreationDialogFragment
import app.passwordstore.ui.folderselect.SelectFolderActivity
import app.passwordstore.ui.git.base.BaseGitActivity
import app.passwordstore.ui.onboarding.activity.OnboardingActivity
import app.passwordstore.ui.settings.SettingsActivity
import app.passwordstore.util.autofill.AutofillMatcher
import app.passwordstore.util.extensions.base64
import app.passwordstore.util.extensions.commitChange
import app.passwordstore.util.extensions.contains
import app.passwordstore.util.extensions.enableEdgeToEdgeView
import app.passwordstore.util.extensions.getString
import app.passwordstore.util.extensions.isInsideRepository
import app.passwordstore.util.extensions.launchActivity
import app.passwordstore.util.extensions.listFilesRecursively
import app.passwordstore.util.extensions.sharedPrefs
import app.passwordstore.util.extensions.substringBefore
import app.passwordstore.util.extensions.viewBinding
import app.passwordstore.util.settings.AuthMode
import app.passwordstore.util.settings.PreferenceKeys
import app.passwordstore.util.shortcuts.ShortcutHandler
import app.passwordstore.util.viewmodel.FilterMode
import app.passwordstore.util.viewmodel.SearchableRepositoryViewModel
import com.github.michaelbull.result.fold
import com.github.michaelbull.result.getOrElse
import com.github.michaelbull.result.onErr
import com.github.michaelbull.result.runCatching
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import dagger.hilt.android.AndroidEntryPoint
import java.io.File
import java.io.IOException
import java.lang.Character.UnicodeBlock
import java.nio.file.FileVisitResult
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.SimpleFileVisitor
import java.nio.file.attribute.BasicFileAttributes
import javax.inject.Inject
import kotlin.io.normalize
import kotlin.io.path.createDirectories
import kotlin.io.path.createParentDirectories
import kotlin.io.path.deleteExisting
import kotlin.io.path.exists
import kotlin.io.path.isDirectory
import kotlin.io.path.isSameFileAs
import kotlin.io.path.listDirectoryEntries
import kotlin.io.path.moveTo
import kotlin.io.path.name
import kotlin.io.path.relativeTo
import kotlin.io.resolveSibling
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import logcat.LogPriority.ERROR
import logcat.LogPriority.INFO
import logcat.asLog
import logcat.logcat

const val PASSWORD_FRAGMENT_TAG = "PasswordsList"

@AndroidEntryPoint
class PasswordStore : BaseGitActivity() {

  private val repoPath: String
    get() = PasswordRepository.getRepositoryDirectory().absolutePath

  @Inject @PasswordHistory lateinit var passwordHistory: SharedPreferences
  @Inject @CredentialUsernames lateinit var credentialUsernames: SharedPreferences
  @Inject lateinit var shortcutHandler: ShortcutHandler
  private lateinit var searchItem: MenuItem
  private val settings by lazy { sharedPrefs }

  private val binding by viewBinding(ActivityPwdstoreBinding::inflate)
  private val model: SearchableRepositoryViewModel by viewModels()

  private val listRefreshAction =
    registerForActivityResult(StartActivityForResult()) { result ->
      if (result.resultCode == RESULT_OK) {
        refreshPasswordList()
      }
    }

  private val passwordMoveAction =
    registerForActivityResult(StartActivityForResult()) { result ->
      val intentData = result.data ?: return@registerForActivityResult

      val filesToMove =
        requireNotNull(intentData.getStringArrayExtra("Files")) {
          "'Files' intent extra must be set"
        }
      val target = // target directory , i. e. the future parent directory of [filesToMove]
        File(
          requireNotNull(intentData.getStringExtra(SelectFolderActivity.SELECTED_FOLDER_PATH)) {
            "'SELECTED_FOLDER_PATH' intent extra must be set"
          }
        )
      if (!target.isDirectory) {
        logcat(ERROR) { "Tried moving passwords to a non-existing folder." }
        return@registerForActivityResult
      }

      logcat { "Moving passwords to ${intentData.getStringExtra("SELECTED_FOLDER_PATH")}" }
      logcat { filesToMove.joinToString(", ") }

      var abortAction = false
      val movedFiles = mutableListOf<File>()
      val movedRelativePathsMap = mutableMapOf<String, String>()

      lifecycleScope.launch(dispatcherProvider.io()) {
        val filesToMoveIterator = filesToMove.iterator()
        while (filesToMoveIterator.hasNext()) {
          val source = File(filesToMoveIterator.next())
          if (!source.exists()) {
            logcat(ERROR) { "Tried moving something that appears non-existent." }
            continue
          }
          val destinationFile = target.absoluteFile.resolve(source.name)

          val sourceLongName =
            PasswordRepository.getRelativePath(
              if (!source.isDirectory()) source.absolutePath.substringBefore(Regex("\\.gpg$"))
              else source.absolutePath,
              repoPath,
            )

          val destinationLongName =
            PasswordRepository.getRelativePath(
              if (!source.isDirectory())
                destinationFile.absolutePath.substringBefore(Regex("\\.gpg$"))
              else destinationFile.absolutePath,
              repoPath,
            )

          val skippedOfVisited = runCatching {
            moveFile(source, destinationFile)
          }
            .getOrElse { e ->
              logcat { e.asLog() }
              var abortActionDialogCompletion = CompletableDeferred<Unit>()
              withContext(dispatcherProvider.main()) {
                MaterialAlertDialogBuilder(this@PasswordStore).run {
                  setCancelable(false)
                  setTitle(R.string.password_move_error_title)
                  setIcon(R.drawable.ic_crossmark_red_24dp)
                  setMessage(
                    getString(
                      R.string.password_move_error_from_to_message,
                      sourceLongName,
                      destinationLongName,
                    ) + "\n\n${e.message}"
                  )
                  if (filesToMoveIterator.hasNext()) {
                    setPositiveButton(R.string.dialog_continue, null)
                    setNegativeButton(R.string.dialog_cancel) { _, _ -> abortAction = true }
                  } else {
                    setPositiveButton(R.string.dialog_ok, null)
                  }
                  setOnDismissListener { abortActionDialogCompletion?.complete(Unit) }
                  show()
                }
              }

              abortActionDialogCompletion.await()
              if (abortAction) break else continue
            }

          if (skippedOfVisited.second - skippedOfVisited.first > 0) {
            movedFiles.add(destinationFile)
            movedRelativePathsMap.put(sourceLongName, destinationLongName)
          }

          if (skippedOfVisited.first > 0) {
            var abortActionDialogCompletion = CompletableDeferred<Unit>()
            withContext(dispatcherProvider.main()) {
              MaterialAlertDialogBuilder(this@PasswordStore).run {
                setTitle(R.string.password_move_error_title)
                setMessage(
                  getString(
                    R.string.password_move_error_from_to_message,
                    sourceLongName,
                    destinationLongName,
                  ) +
                    getString(
                      R.string.password_move_skipped_error_begin_message,
                      skippedOfVisited.first,
                      skippedOfVisited.second,
                    ) +
                    " " +
                    resources.getQuantityString(
                      R.plurals.password_move_skipped_error_continued_message,
                      skippedOfVisited.second,
                    ) +
                    " " +
                    resources.getQuantityString(
                      R.plurals.password_move_skipped_error_end_message,
                      skippedOfVisited.first,
                    )
                )
                setCancelable(false)
                if (filesToMoveIterator.hasNext()) {
                  setPositiveButton(R.string.dialog_continue, null)
                  setNegativeButton(R.string.dialog_cancel) { _, _ -> abortAction = true }
                } else {
                  setPositiveButton(R.string.dialog_ok, null)
                }
                setOnDismissListener { abortActionDialogCompletion?.complete(Unit) }
                show()
              }
            }

            abortActionDialogCompletion.await()
            if (abortAction) break else continue
          }
        }

        when (movedRelativePathsMap.size) {
          0 -> {}
          1 -> {
            commitChange(
              getString(
                R.string.git_commit_move_text,
                movedRelativePathsMap.keys.first(),
                movedRelativePathsMap.values.first(),
              )
            )

            updateFabSync()
          }
          else -> {
            val relativePath = PasswordRepository.getRelativePath(target.absolutePath, repoPath)
            commitChange(getString(R.string.git_commit_move_multiple_text, relativePath))

            updateFabSync()
          }
        }

        withContext(dispatcherProvider.main()) {
          getPasswordFragment()?.dismissActionMode() // disselect items when action completes
          if (abortAction || movedFiles.isEmpty()) {
            // stay in current folder if user aborts or nothing was moved
            refreshPasswordList()
          } else {
            // scroll to first successfully moved item in target folder
            movedFiles.firstOrNull()?.let {
              getPasswordFragment()?.scrollToOnNextRefresh(it)
              refreshPasswordList(target)
            }
          }
        }
      }
    }

  override fun onKeyDown(keyCode: Int, event: KeyEvent): Boolean {
    // open search view on search key, or Ctr+F
    if (
      (keyCode == KeyEvent.KEYCODE_SEARCH ||
        keyCode == KeyEvent.KEYCODE_F && event.isCtrlPressed) && !searchItem.isActionViewExpanded
    ) {
      searchItem.expandActionView()
      return true
    }

    // open search view on any printable character and query for it
    val c = event.unicodeChar.toChar()
    val printable = isPrintable(c)
    if (printable && !searchItem.isActionViewExpanded) {
      searchItem.expandActionView()
      (searchItem.actionView as SearchView).setQuery(c.toString(), true)
      return true
    }
    return super.onKeyDown(keyCode, event)
  }

  override fun onCreate(savedInstanceState: Bundle?) {
    super.onCreate(savedInstanceState)

    enableEdgeToEdgeView(binding.root)
    setContentView(binding.root)

    onBackPressedDispatcher.addCallback(
      this,
      object : OnBackPressedCallback(true) {
        override fun handleOnBackPressed() {
          if (getPasswordFragment()?.onBackPressedInActivity() != true) {
            finishAndRemoveTask()
          }
        }
      },
    )

    lifecycleScope.launch {
      model.currentDir.flowWithLifecycle(lifecycle).collect { dir ->
        val basePath = PasswordRepository.getRepositoryDirectory().absoluteFile
        supportActionBar?.apply {
          if (dir != basePath) title = dir.name else setTitle(R.string.app_name)
        }
      }
    }
  }

  override fun onStart() {
    super.onStart()
    refreshPasswordList()
  }

  override fun onResume() {
    super.onResume()
    checkLocalRepository()
    refreshPasswordList()
    if (settings.getBoolean(PreferenceKeys.SEARCH_ON_START, false) && ::searchItem.isInitialized) {
      if (!searchItem.isActionViewExpanded) {
        searchItem.expandActionView()
      }
    }
  }

  override fun onCreateOptionsMenu(menu: Menu): Boolean {
    val menuRes =
      when {
        gitSettings.authMode == AuthMode.None -> R.menu.main_menu_no_auth
        PasswordRepository.isGitRepo() -> R.menu.main_menu_git
        else -> R.menu.main_menu_non_git
      }
    menuInflater.inflate(menuRes, menu)
    return super.onCreateOptionsMenu(menu)
  }

  override fun onPrepareOptionsMenu(menu: Menu): Boolean {
    // Invalidation forces onCreateOptionsMenu to be called again. This is cheap and quick so
    // we can get by without any noticeable difference in performance.
    invalidateOptionsMenu()
    searchItem = menu.findItem(R.id.action_search)
    val searchView = searchItem.actionView as SearchView
    searchView.setOnQueryTextListener(
      object : OnQueryTextListener {
        override fun onQueryTextSubmit(s: String): Boolean {
          searchView.clearFocus()
          return true
        }

        override fun onQueryTextChange(s: String): Boolean {
          val filter = s.trim()
          val filterMode =
            if (settings.getString(PreferenceKeys.SEARCH_FILTER_MODE, "exact") == "fuzzy")
              FilterMode.Fuzzy
            else FilterMode.Exact
          // List the contents of the current directory if the user enters a blank
          // search term.
          if (filter.isEmpty())
            model.navigateTo(newDirectory = model.currentDir.value, pushPreviousLocation = false)
          else model.search(filter, filterMode = filterMode)
          return true
        }
      }
    )

    // When using the support library, the setOnActionExpandListener() method is
    // static and accepts the MenuItem object as an argument
    searchItem.setOnActionExpandListener(
      object : OnActionExpandListener {
        override fun onMenuItemActionCollapse(item: MenuItem): Boolean {
          refreshPasswordList()
          return true
        }

        override fun onMenuItemActionExpand(item: MenuItem): Boolean {
          return true
        }
      }
    )
    if (
      settings.getBoolean(PreferenceKeys.SEARCH_ON_START, false) ||
        intent.action == Intent.ACTION_SEARCH
    ) {
      searchItem.expandActionView()
    }
    return super.onPrepareOptionsMenu(menu)
  }

  override fun onOptionsItemSelected(item: MenuItem): Boolean {
    val id = item.itemId
    val initBefore =
      MaterialAlertDialogBuilder(this)
        .setCancelable(false)
        .setTitle(R.string.error)
        .setIcon(R.drawable.ic_crossmark_red_24dp)
        .setMessage(R.string.creation_dialog_text)
        .setPositiveButton(R.string.dialog_ok, null)
    when (id) {
      R.id.user_pref -> {
        runCatching { launchActivity(SettingsActivity::class.java) }
          .onErr { e -> e.printStackTrace() }
      }
      R.id.git_push -> {
        if (!PasswordRepository.isInitialized) {
          initBefore.show()
        } else {
          runGitOperation(GitOp.PUSH)
        }
      }
      R.id.git_pull -> {
        if (!PasswordRepository.isInitialized) {
          initBefore.show()
        } else {
          runGitOperation(GitOp.PULL)
        }
      }
      R.id.git_sync -> {
        if (!PasswordRepository.isInitialized) {
          initBefore.show()
        } else {
          runGitOperation(GitOp.SYNC)
        }
      }
      R.id.refresh -> refreshPasswordList()
      android.R.id.home -> {
        onBackPressedDispatcher.onBackPressed()
      }
      else -> return super.onOptionsItemSelected(item)
    }
    return true
  }

  private fun getPasswordFragment(): PasswordFragment? {
    return supportFragmentManager.findFragmentByTag(PASSWORD_FRAGMENT_TAG) as? PasswordFragment
  }

  fun clearSearch() {
    if (searchItem.isActionViewExpanded) searchItem.collapseActionView()
  }

  fun runGitOperation(operation: GitOp) = lifecycleScope.launch {
    launchGitOperation(operation)
      .fold(success = { refreshPasswordList() }, failure = { promptOnErrorHandler(it) })
  }

  private fun checkLocalRepository() {
    PasswordRepository.initialize()
    checkLocalRepository(PasswordRepository.getRepositoryDirectory())
  }

  private fun checkLocalRepository(localDir: File?) {
    if (localDir != null && settings.getBoolean(PreferenceKeys.REPOSITORY_INITIALIZED, false)) {
      // do not push the fragment if we already have it
      if (
        getPasswordFragment() == null || settings.getBoolean(PreferenceKeys.REPO_CHANGED, false)
      ) {
        settings.edit { putBoolean(PreferenceKeys.REPO_CHANGED, false) }
        val args = Bundle()
        args.putString(REQUEST_ARG_PATH, PasswordRepository.getRepositoryDirectory().absolutePath)

        // if the activity was started from the autofill settings, the
        // intent is to match a clicked pwd with app. pass this to fragment
        if (intent.getBooleanExtra("matchWith", false)) {
          args.putBoolean("matchWith", true)
        }
        supportActionBar?.apply {
          show()
          setDisplayHomeAsUpEnabled(false)
        }
        supportFragmentManager.popBackStack(null, FragmentManager.POP_BACK_STACK_INCLUSIVE)
        supportFragmentManager.commit {
          replace(R.id.main_layout, PasswordFragment.newInstance(args), PASSWORD_FRAGMENT_TAG)
        }
      }
    } else {
      launchActivity(OnboardingActivity::class.java)
    }
  }

  fun decryptPassword(item: PasswordItem) {
    val authDecryptIntent = item.createAuthEnabledIntent(this)
    val decryptIntent =
      Intent(authDecryptIntent).setComponent(ComponentName(this, DecryptActivity::class.java))

    startActivity(decryptIntent)

    // Adds shortcut
    shortcutHandler.addDynamicShortcut(item, authDecryptIntent)
  }

  private fun validateState(): Boolean {
    if (!PasswordRepository.isInitialized) {
      MaterialAlertDialogBuilder(this)
        .setCancelable(false)
        .setTitle(R.string.error)
        .setIcon(R.drawable.ic_crossmark_red_24dp)
        .setMessage(R.string.creation_dialog_text)
        .setPositiveButton(R.string.dialog_ok, null)
        .show()
      return false
    }
    return true
  }

  fun createPassword() {
    if (!validateState()) return
    val currentDir = currentDir
    logcat(INFO) { "Adding file to : ${currentDir.absolutePath}" }
    val intent = Intent(this, PasswordCreationActivity::class.java)
    intent.putExtra(BasePGPActivity.EXTRA_FILE_PATH, currentDir.absolutePath)
    intent.putExtra(
      BasePGPActivity.EXTRA_REPO_PATH,
      PasswordRepository.getRepositoryDirectory().absolutePath,
    )
    listRefreshAction.launch(intent)
  }

  fun createFolder() {
    if (!validateState()) return
    FolderCreationDialogFragment.newInstance(currentDir.path, setGpgKey = true)
      .show(supportFragmentManager, null)
  }

  fun deletePasswords(selectedItems: List<PasswordItem>) {
    lifecycleScope.launch {
      var size = 0
      withContext(dispatcherProvider.io()) {
        selectedItems.forEach {
          if (it.file.isFile) size++ else size += it.file.listFilesRecursively().size
        }
      }
      if (size == 0) { // delete empty directory trees without confirmation
        withContext(dispatcherProvider.io()) {
          selectedItems.map { item -> item.file.deleteRecursively() }
        }
        refreshPasswordList()
        return@launch
      }
      MaterialAlertDialogBuilder(this@PasswordStore)
        .setTitle(R.string.delete_dialog_title)
        .setMessage(resources.getQuantityString(R.plurals.delete_dialog_text, size, size))
        .setPositiveButton(R.string.dialog_yes) { _, _ ->
          lifecycleScope.launch(dispatcherProvider.io()) {
            val filesToDelete = arrayListOf<File>()
            selectedItems.forEach { item ->
              if (item.file.isDirectory) filesToDelete.addAll(item.file.listFilesRecursively())
              else filesToDelete.add(item.file)
            }

            // remove to-be-deleted files from history
            passwordHistory.edit {
              filesToDelete.forEach { file -> remove(file.absolutePath.base64()) }
            }

            // remove cached passkey hex ID (filename without extension) <--> webauthn username
            // associations
            credentialUsernames.edit {
              filesToDelete.forEach { file ->
                val fileBasename = file.name.substringBefore(Regex("\\.gpg$"))
                if (fileBasename.matches("[a-fA-F0-9]{64}".toRegex())) remove(fileBasename)
              }
            }

            AutofillMatcher.updateMatches(applicationContext, delete = filesToDelete)

            val fmt =
              selectedItems.joinToString(separator = ", ") { item ->
                item.file.let {
                  val p =
                    if (it.isDirectory) it.absolutePath
                    else it.absolutePath.substringBefore(Regex("\\.gpg$"))
                  PasswordRepository.getRelativePath(p, repoPath)
                }
              }

            selectedItems.map { item -> item.file.deleteRecursively() }
            commitChange(getString(R.string.git_commit_remove_text, fmt))

            withContext(dispatcherProvider.main()) {
              refreshPasswordList()
              updateFabSync()
            }
          }
        }
        .setNegativeButton(R.string.dialog_no, null)
        .show()
    }
  }

  fun movePasswords(values: List<PasswordItem>) {
    val intent = Intent(this, SelectFolderActivity::class.java)
    val fileLocations = values.map { it.file.absolutePath }.toTypedArray()
    intent.putExtra("Files", fileLocations)
    val relPath = PasswordRepository.getRelativePath(currentDir.absolutePath, repoPath)
    if (!relPath.isEmpty()) intent.putExtra(PasswordStore.REQUEST_ARG_PATH, relPath)
    passwordMoveAction.launch(intent)
  }

  /**
   * Prompt the user with a new category name to assign (one of the selected items at a time); if
   * the new category forms a path (i.e. contains "/"), intermediate directories will be created and
   * the new category will be placed inside. If the path starts with "/" it is created relative to
   * the repository root
   *
   * @param categories : list of categories whose name to change
   */
  fun renameCategory(categories: List<PasswordItem>) {
    var abortAction = false
    var continueAction = false

    lifecycleScope.launch {
      val catIterator = categories.iterator()
      while (catIterator.hasNext()) {
        var oldCategory = catIterator.next()

        continueAction = false

        val binding = FolderDialogFragmentBinding.inflate(layoutInflater)

        binding.folderDialogMessage.run {
          setText(getString(R.string.message_rename_folder, oldCategory.name))
          setVisibility(View.VISIBLE)
        }

        val source = oldCategory.file

        if (!source.exists()) {
          logcat(ERROR) { "Tried to rename something that appears non-existent." }
          continue
        }

        if (!source.isDirectory()) {
          logcat(ERROR) { "Only directories (categories) can be renamed." }
          continue
        }

        val sourceLongName = PasswordRepository.getRelativePath(source.absolutePath, repoPath)

        suspend fun rename(dialog: AlertDialog) {
          val newName = binding.folderNameText.text?.toString()
          if (newName.isNullOrEmpty() || newName.trim('/').isEmpty()) return@rename

          val newCategory =
            withContext(dispatcherProvider.io()) {
              File(newName)
                .let { dest ->
                  if (dest.isAbsolute()) {
                    PasswordRepository.getRepositoryDirectory().resolve(newName.trimStart('/'))
                  } else {
                    source.resolveSibling(dest)
                  }
                }
                .normalize()
            } ?: return@rename

          var destinationLongName =
            PasswordRepository.getRelativePath(newCategory.absolutePath, repoPath)

          val errorRes =
            withContext(dispatcherProvider.io()) {
              when {
                !newCategory.isInsideRepository() -> R.string.message_error_destination_outside_repo
                newCategory.isDirectory() -> R.string.folder_creation_err_folder_exists
                newCategory.exists() -> R.string.folder_creation_err_file_exists
                else -> 0
              }
            }

          if (errorRes > 0) {
            binding.folderNameContainer.error = getString(errorRes)
            return@rename
          }

          var continueAction = false

          val skippedOfVisited = runCatching {
            withContext(dispatcherProvider.io()) {
              moveFile(source, newCategory, moveEmptyDirs = true)
            }
          }
            .getOrElse { e ->
              logcat { e.asLog() }
              var abortActionDialogCompletion = CompletableDeferred<Unit>()
              MaterialAlertDialogBuilder(this@PasswordStore).run {
                setCancelable(false)
                setTitle(R.string.password_move_error_title)
                setIcon(R.drawable.ic_crossmark_red_24dp)
                setMessage(
                  getString(
                    R.string.password_move_error_from_to_message,
                    sourceLongName,
                    destinationLongName,
                  ) + "\n\n${e.message}"
                )
                if (catIterator.hasNext()) {
                  setPositiveButton(R.string.dialog_continue) { _, _ -> continueAction = true }
                  setNegativeButton(R.string.dialog_cancel) { _, _ -> abortAction = true }
                } else {
                  setPositiveButton(R.string.dialog_ok) { _, _ -> continueAction = true }
                }
                setOnDismissListener { abortActionDialogCompletion?.complete(Unit) }
                show()
              }

              abortActionDialogCompletion.await()
              dialog.dismiss()
              return@rename
            }

          if (
            !abortAction && !continueAction && skippedOfVisited.second - skippedOfVisited.first > 0
          ) {
            withContext(dispatcherProvider.io()) {
              commitChange(
                getString(
                  R.string.git_commit_move_text,
                  sourceLongName,
                  destinationLongName,
                )
              )
            }
            updateFabSync()
          }

          if (
            withContext(dispatcherProvider.io()) {
              newCategory.parentFile?.toPath()?.isSameFileAs(model.currentDir.value.toPath())
            } ?: false
          )
            getPasswordFragment()?.scrollToOnNextRefresh(newCategory)

          dialog.dismiss()
        }

        var dialogCompletion = CompletableDeferred<Unit>()

        val dialog =
          MaterialAlertDialogBuilder(this@PasswordStore).run {
            setTitle(R.string.title_rename_folder)
            setView(binding.root)
            setCancelable(false)
            setPositiveButton(R.string.dialog_ok, null)
            if (catIterator.hasNext()) {
              setNeutralButton(R.string.dialog_cancel) { _, _ -> abortAction = true }
              setNegativeButton(R.string.dialog_skip, null)
            } else {
              setNegativeButton(R.string.dialog_cancel) { _, _ -> abortAction = true }
            }
            setOnDismissListener { dialogCompletion.complete(Unit) }
            create()
          }

        dialog.setOnShowListener {
          var nameLength = 0
          dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener {
            lifecycleScope.launch { rename(dialog) }
          }
          binding.folderNameText.apply {
            doOnTextChanged { s, _, _, _ ->
              s?.let { nameLength = it.length }
              binding.folderNameContainer.error = null
            }
            setOnKeyListener { _, keyCode, keyEvent ->
              if (
                keyCode == KeyEvent.KEYCODE_ENTER &&
                  keyEvent.getAction() == KeyEvent.ACTION_DOWN &&
                  nameLength > 0
              ) {
                lifecycleScope.launch { rename(dialog) }
                return@setOnKeyListener true // return true to consume Enter
              }
              false
            }
          }
        }

        dialog.window?.setSoftInputMode(WindowManager.LayoutParams.SOFT_INPUT_STATE_ALWAYS_VISIBLE)
        dialog.show()

        dialogCompletion.await()
        refreshPasswordList(model.currentDir.value)
        if (abortAction) break
      }
    }
  }

  private suspend fun updateFabSync() {
    withContext(dispatcherProvider.main()) { getPasswordFragment()?.updateFabSync() }
  }

  /**
   * Refreshes the password list by re-executing the last navigation or search action, preserving
   * the navigation stack and scroll position. If the current directory no longer exists, navigation
   * is reset to the repository root. If the optional [target] argument is provided, it will be
   * entered if it is a directory or scrolled into view if it is a file.
   */
  fun refreshPasswordList(target: File? = null) {
    val relativeTargetPath = target?.let {
      require(it.isInsideRepository()) { "Trying to access target outside the repository" }
      PasswordRepository.getRelativePath(target.absolutePath, repoPath)
    }
    if (relativeTargetPath != null) {
      runCatching { model.reset() }
      model.navigateTo(PasswordRepository.getRepositoryDirectory(), pushPreviousLocation = false)
      relativeTargetPath.trim('/').split('/').forEach { item ->
        val file = File(model.currentDir.value, item)
        if (file.isDirectory) {
          if (file.equals(model.currentDir.value)) model.forceRefresh()
          else model.navigateTo(file, pushPreviousLocation = true)
        } else getPasswordFragment()?.scrollToOnNextRefresh(file)
      }
    } else if (model.currentDir.value.isDirectory) {
      runCatching { model.forceRefresh() }
    } else {
      runCatching { model.reset() }
    }
    supportActionBar?.setDisplayHomeAsUpEnabled(model.canNavigateBack)
    lifecycleScope.launch { updateFabSync() }
  }

  private val currentDir: File
    get() = getPasswordFragment()?.currentDir ?: PasswordRepository.getRepositoryDirectory()

  private fun moveFile(
    source: File,
    destinationFile: File,
    moveEmptyDirs: Boolean = false,
  ): Pair<Int, Int> {
    val sourcePath = source.toPath()
    val destinationPath = destinationFile.toPath()

    val sourceDestinationMap = mutableMapOf<File, File>()
    var skippedFilesCount = 0
    var visitedFilesCount = 0

    Files.walkFileTree(
      sourcePath,
      object : SimpleFileVisitor<Path>() {
        override fun visitFile(file: Path, attrs: BasicFileAttributes): FileVisitResult {
          visitedFilesCount++
          val destFile = destinationPath.resolve(file.relativeTo(sourcePath))
          if (destFile.exists()) skippedFilesCount++
          else {
            destFile.createParentDirectories()
            file.moveTo(destFile)
            sourceDestinationMap.put(file.toFile(), destFile.toFile())
          }

          return FileVisitResult.CONTINUE
        }

        override fun postVisitDirectory(dir: Path, e: IOException?): FileVisitResult {
          e?.let { throw it }

          val destDir = destinationPath.resolve(dir.relativeTo(sourcePath))
          sourceDestinationMap.put(dir.toFile(), destDir.toFile())

          if (dir.listDirectoryEntries().isEmpty()) {
            if (moveEmptyDirs) destDir.createDirectories()
            dir.deleteExisting()
          }

          return FileVisitResult.CONTINUE
        }
      },
    )

    // update timestamp cache with the new file locations
    passwordHistory.edit {
      sourceDestinationMap.forEach { (src, dest) ->
        val srcPathHash = src.absolutePath.base64()
        val timestamp = passwordHistory.getString(srcPathHash)
        remove(srcPathHash)
        putString(dest.absolutePath.base64(), timestamp)
      }
    }

    AutofillMatcher.updateMatches(this, moveFromTo = sourceDestinationMap)

    if (skippedFilesCount > 0) {
      logcat(ERROR) {
        "${skippedFilesCount} files were skipped while moving $source to $destinationFile."
      }
    }

    return skippedFilesCount to visitedFilesCount
  }

  fun matchPasswordWithApp(item: PasswordItem) {
    val path =
      item.file.let { f ->
        val p =
          if (f.isDirectory()) f.absolutePath else f.absolutePath.substringBefore(Regex("\\.gpg$"))
        PasswordRepository.getRelativePath(p, repoPath + "/")
      }
    val data = Intent()
    data.putExtra("path", path)
    setResult(RESULT_OK, data)
    finish()
  }

  companion object {

    const val REQUEST_ARG_PATH = "PATH"

    private fun isPrintable(c: Char): Boolean {
      val block = UnicodeBlock.of(c)
      return (!Character.isISOControl(c) && block != null && block !== UnicodeBlock.SPECIALS)
    }
  }
}
