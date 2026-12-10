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
import com.github.michaelbull.result.onErr
import com.github.michaelbull.result.onOk
import com.github.michaelbull.result.runCatching
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import dagger.hilt.android.AndroidEntryPoint
import java.io.File
import java.io.IOException
import java.lang.Character.UnicodeBlock
import java.nio.file.FileVisitResult
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.Paths
import java.nio.file.SimpleFileVisitor
import java.nio.file.attribute.BasicFileAttributes
import javax.inject.Inject
import kotlin.io.path.PathWalkOption
import kotlin.io.path.createParentDirectories
import kotlin.io.path.deleteExisting
import kotlin.io.path.exists
import kotlin.io.path.isDirectory
import kotlin.io.path.listDirectoryEntries
import kotlin.io.path.moveTo
import kotlin.io.path.name
import kotlin.io.path.relativeTo
import kotlin.io.path.walk
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import logcat.LogPriority.ERROR
import logcat.LogPriority.INFO
import logcat.asLog
import logcat.logcat

const val PASSWORD_FRAGMENT_TAG = "PasswordsList"

@AndroidEntryPoint
class PasswordStore : BaseGitActivity() {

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
      val target =
        File(
          requireNotNull(intentData.getStringExtra(SelectFolderActivity.SELECTED_FOLDER_PATH)) {
            "'SELECTED_FOLDER_PATH' intent extra must be set"
          }
        )
      val repositoryPath = PasswordRepository.getRepositoryDirectory().absolutePath
      if (!target.isDirectory) {
        logcat(ERROR) { "Tried moving passwords to a non-existing folder." }
        return@registerForActivityResult
      }

      logcat { "Moving passwords to ${intentData.getStringExtra("SELECTED_FOLDER_PATH")}" }
      logcat { filesToMove.joinToString(", ") }

      lifecycleScope.launch(dispatcherProvider.io()) {
        for (file in filesToMove) {
          val source = File(file)
          if (!source.exists()) {
            logcat(ERROR) { "Tried moving something that appears non-existent." }
            continue
          }
          val destinationFile = target.absoluteFile.resolve(source.name)
          val basename =
            if (!source.isDirectory()) source.name.substringBefore(Regex("\\.gpg$"))
            else source.name
          val sourceLongName =
            PasswordRepository.getLongName(
              requireNotNull(source.parent) { "$file has no parent" },
              repositoryPath,
              basename,
            )
          val destinationLongName =
            PasswordRepository.getLongName(target.absolutePath, repositoryPath, basename)
          // if (destinationFile.exists()) {
          //  logcat(ERROR) { "Trying to move a file that already exists." }
          //  withContext(dispatcherProvider.main()) {
          //    MaterialAlertDialogBuilder(this@PasswordStore)
          //      .setTitle(R.string.password_exists_title)
          //      .setMessage(
          //        getString(
          //          R.string.password_exists_message,
          //          destinationLongName,
          //          sourceLongName,
          //        )
          //      )
          //      .setPositiveButton(R.string.dialog_ok) { _, _ ->
          //        launch(dispatcherProvider.io()) { moveFile(source, destinationFile) }
          //      }
          //      .setNegativeButton(R.string.dialog_cancel, null)
          //      .show()
          //  }
          // } else {
          //  launch(dispatcherProvider.io()) { moveFile(source, destinationFile) }
          // }
          launch(dispatcherProvider.io()) { moveFile(source, destinationFile) }
        }
        when (filesToMove.size) {
          1 -> {
            val source = File(filesToMove[0])
            val basename =
              if (!source.isDirectory()) source.name.substringBefore(Regex("\\.gpg$"))
              else source.name
            val sourceLongName =
              "/" +
                PasswordRepository.getLongName(
                  requireNotNull(source.parent) { "$basename has no parent" },
                  repositoryPath,
                  basename,
                )
            val destinationLongName =
              "/" + PasswordRepository.getLongName(target.absolutePath, repositoryPath, basename)
            withContext(dispatcherProvider.main()) {
              commitChange(
                getString(
                  R.string.git_commit_move_text,
                  sourceLongName,
                  destinationLongName,
                )
              )
              updateFabSync()
            }
          }
          else -> {
            val repoPath = PasswordRepository.getRepositoryDirectory().absolutePath
            val relativePath =
              PasswordRepository.getRelativePath("${target.absolutePath}/", repoPath)
            withContext(dispatcherProvider.main()) {
              commitChange(getString(R.string.git_commit_move_multiple_text, relativePath))
              updateFabSync()
            }
          }
        }
      }
      getPasswordFragment()?.dismissActionMode()
      getPasswordFragment()?.scrollToOnNextRefresh(target.resolve(File(filesToMove[0]).name))
      refreshPasswordList(target)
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
    var size = 0
    selectedItems.forEach {
      if (it.file.isFile) size++ else size += it.file.listFilesRecursively().size
    }
    if (size == 0) { // delete empty directory trees without confirmation
      selectedItems.map { item -> item.file.deleteRecursively() }
      refreshPasswordList()
      return
    }
    MaterialAlertDialogBuilder(this)
      .setTitle(R.string.delete_dialog_title)
      .setMessage(resources.getQuantityString(R.plurals.delete_dialog_text, size, size))
      .setPositiveButton(R.string.dialog_yes) { _, _ ->
        val filesToDelete = arrayListOf<File>()
        selectedItems.forEach { item ->
          if (item.file.isDirectory) filesToDelete.addAll(item.file.listFilesRecursively())
          else filesToDelete.add(item.file)
        }
        // remove to-be-deleted files from history
        passwordHistory.edit {
          filesToDelete.forEach { file ->
            remove(file.absolutePath.base64())
          }
        }
        // remove cached passkey hex ID (filename without extension) <--> webauthn username
        // associations
        credentialUsernames.edit {
          filesToDelete.forEach { file ->
            if (file.isDirectory()) {
              Files.walkFileTree(
                Paths.get(file.absolutePath),
                object : SimpleFileVisitor<Path>() {
                  override fun visitFile(file: Path, attrs: BasicFileAttributes): FileVisitResult {
                    if (!file.isDirectory()) {
                      file.name.let {
                        if (it.matches(Regex("[a-fA-F0-9]{64}\\.gpg")))
                          remove(it.substringBefore(Regex("\\.gpg$")))
                      }
                    }
                    return FileVisitResult.CONTINUE
                  }

                  override fun visitFileFailed(file: Path, exc: IOException): FileVisitResult {
                    logcat { "Failed to access file: $file" }
                    exc.printStackTrace()
                    return FileVisitResult.CONTINUE
                  }
                },
              )
            } else {
              file.name.let {
                if (it.matches(Regex("[a-fA-F0-9]{64}\\.gpg")))
                  remove(it.substringBefore(Regex("\\.gpg$")))
              }
            }
          }
        }
        selectedItems.map { item -> item.file.deleteRecursively() }
        refreshPasswordList()
        AutofillMatcher.updateMatches(applicationContext, delete = filesToDelete)
        val repoPath = PasswordRepository.getRepositoryDirectory().absolutePath
        val fmt =
          selectedItems.joinToString(separator = ", ") { item ->
            val path =
              item.file.let { f ->
                val p = f.absolutePath
                if (f.isDirectory()) p else p.substringBefore(Regex("\\.gpg$"))
              }
            PasswordRepository.getRelativePath(path, repoPath)
          }
        lifecycleScope.launch {
          commitChange(getString(R.string.git_commit_remove_text, fmt))
          updateFabSync()
        }
      }
      .setNegativeButton(R.string.dialog_no, null)
      .show()
  }

  fun movePasswords(values: List<PasswordItem>) {
    val intent = Intent(this, SelectFolderActivity::class.java)
    val fileLocations = values.map { it.file.absolutePath }.toTypedArray()
    intent.putExtra("Files", fileLocations)
    val repoPath = PasswordRepository.getRepositoryDirectory().absolutePath
    val relPath = PasswordRepository.getRelativePath(currentDir.absolutePath, repoPath)
    if (!relPath.isEmpty()) intent.putExtra(PasswordStore.REQUEST_ARG_PATH, relPath)
    passwordMoveAction.launch(intent)
  }

  /**
   * Prompt the user with a new category name to assign, if the new category forms/leads a path
   * (i.e. contains "/"), intermediate directories will be created and new category will be placed
   * inside.
   *
   * @param oldCategory The category to change its name
   */
  private fun renameCategory(oldCategory: PasswordItem) {
    val binding = FolderDialogFragmentBinding.inflate(layoutInflater)

    binding.folderDialogMessage.run {
      setText(getString(R.string.message_rename_folder, oldCategory.name))
      setVisibility(View.VISIBLE)
    }

    val dialog =
      MaterialAlertDialogBuilder(this)
        .setTitle(R.string.title_rename_folder)
        .setView(binding.root)
        .setPositiveButton(R.string.dialog_ok, null)
        .setNegativeButton(R.string.dialog_cancel, null)
        .create()

    fun rename() {
      val newName = binding.folderNameText.text?.toString()
      if (newName.isNullOrEmpty() || newName.trim('/').isEmpty()) return@rename

      val newCategory =
        File(newName).let { dest ->
          if (dest.isAbsolute()) {
            PasswordRepository.getRepositoryDirectory().resolve(newName.trimStart('/'))
          } else {
            oldCategory.file.parentFile?.resolve(dest) ?: return@rename
          }
        }

      val errorRes =
        when {
          !newCategory.isInsideRepository() -> R.string.message_error_destination_outside_repo
          newCategory.isDirectory() -> R.string.folder_creation_err_folder_exists
          newCategory.exists() -> R.string.folder_creation_err_file_exists
          else -> 0
        }

      if (errorRes > 0) {
        binding.folderNameContainer.error = getString(errorRes)
        return@rename
      }

      lifecycleScope.launch(dispatcherProvider.io()) {
        moveFile(oldCategory.file, newCategory)

        // associate the new category with the last category's timestamp in
        // history
        val timestamp = passwordHistory.getString(oldCategory.file.absolutePath.base64())
        if (timestamp != null) {
          passwordHistory.edit {
            remove(oldCategory.file.absolutePath.base64())
            putString(newCategory.absolutePath.base64(), timestamp)
          }
        }

        commitChange(
          getString(
            R.string.git_commit_move_text,
            "/" + oldCategory.longName,
            PasswordRepository.getRelativePath(
              newCategory.absolutePath,
              PasswordRepository.getRepositoryDirectory().absolutePath,
            ),
          )
        )

        withContext(dispatcherProvider.main()) {
          updateFabSync()
          refreshPasswordList()
          dialog.dismiss()
        }
      }
    }

    dialog.window?.setSoftInputMode(WindowManager.LayoutParams.SOFT_INPUT_STATE_ALWAYS_VISIBLE)
    dialog.setOnShowListener {
      var nameLength = 0
      dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener { rename() }
      binding.folderNameText.apply {
        doOnTextChanged { s, _, _, _ ->
          s?.let { nameLength = it.length }
          binding.folderNameContainer.error = null
        }
        setOnKeyListener { _, keyCode, _ ->
          if (keyCode == KeyEvent.KEYCODE_ENTER && nameLength > 0) {
            rename()
            return@setOnKeyListener true // return true to consume Enter
          }
          false
        }
      }
    }
    dialog.window?.setSoftInputMode(WindowManager.LayoutParams.SOFT_INPUT_STATE_ALWAYS_VISIBLE)
    dialog.show()
  }

  fun renameCategory(categories: List<PasswordItem>) {
    for (oldCategory in categories) {
      renameCategory(oldCategory)
    }
  }

  private fun updateFabSync() {
    runOnUiThread { getPasswordFragment()?.updateFabSync() }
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
      val repoPath = PasswordRepository.getRepositoryDirectory().absolutePath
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
    updateFabSync()
  }

  private val currentDir: File
    get() = getPasswordFragment()?.currentDir ?: PasswordRepository.getRepositoryDirectory()

  private suspend fun moveFile(source: File, destinationFile: File) {
    val sourcePath = Paths.get(source.absolutePath)
    val destinationPath = Paths.get(destinationFile.absolutePath)
    val repoPath = Paths.get(PasswordRepository.getRepositoryDirectory().absolutePath)

    val sourceDestinationMap = mutableMapOf<File, File>()
    var errorCount = 0
    var successCount = 0

    sourcePath.walk(PathWalkOption.INCLUDE_DIRECTORIES).forEach { path ->
      val destPath = destinationPath.resolve(path.relativeTo(sourcePath))

      runCatching {
        if (
          !path.isDirectory() && !destPath.exists() ||
            path.isDirectory() && path.listDirectoryEntries().isEmpty()
        ) {
          destPath.createParentDirectories()
          path.moveTo(destPath)
        }
      }
        .onOk {
          sourceDestinationMap.put(path.toFile(), destPath.toFile())
          successCount++
        }
        .onErr { e ->
          logcat { e.asLog() }
          errorCount++
        }
    }

    sourcePath.walk(PathWalkOption.INCLUDE_DIRECTORIES).forEach { path ->
      if (path.isDirectory() && path.listDirectoryEntries().isEmpty()) path.deleteExisting()
    }
    if (sourcePath.isDirectory() && sourcePath.listDirectoryEntries().isEmpty())
      sourcePath.deleteExisting()

    if (errorCount > 0) {
      logcat(ERROR) { "Something went wrong while moving $source to $destinationFile." }
      withContext(dispatcherProvider.main()) {
        MaterialAlertDialogBuilder(this@PasswordStore)
          .setTitle(R.string.password_move_error_title)
          .setMessage(getString(R.string.password_move_error_message, source, destinationFile))
          .setCancelable(true)
          .setPositiveButton(android.R.string.ok, null)
          .show()
      }
    } else {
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
    }
  }

  //  private suspend fun moveFile(source: File, destinationFile: File) {
  //    val sourceDestinationMap =
  //      if (source.isDirectory) {
  //        destinationFile.mkdirs()
  //        // Recursively list all files (not directories) below `source`, then
  //        // obtain the corresponding target file by resolving the relative path
  //        // starting at the destination folder.
  //        source.listFilesRecursively().associateWith {
  //          destinationFile.resolve(it.relativeTo(source))
  //        }
  //      } else {
  //        mapOf(source to destinationFile)
  //      }
  //    if (!source.renameTo(destinationFile)) {
  //      logcat(ERROR) { "Something went wrong while moving $source to $destinationFile." }
  //      withContext(dispatcherProvider.main()) {
  //        MaterialAlertDialogBuilder(this@PasswordStore)
  //          .setTitle(R.string.password_move_error_title)
  //          .setMessage(getString(R.string.password_move_error_message, source, destinationFile))
  //          .setCancelable(true)
  //          .setPositiveButton(android.R.string.ok, null)
  //          .show()
  //      }
  //    } else {
  //      // update timestamp cache with the new file locations
  //      passwordHistory.edit {
  //        sourceDestinationMap.forEach { (src, dest) ->
  //          val srcPathHash = src.absolutePath.base64()
  //          val timestamp = passwordHistory.getString(srcPathHash)
  //          remove(srcPathHash)
  //          putString(dest.absolutePath.base64(), timestamp)
  //        }
  //      }
  //      AutofillMatcher.updateMatches(this, moveFromTo = sourceDestinationMap)
  //    }
  //  }

  fun matchPasswordWithApp(item: PasswordItem) {
    val repoPath = PasswordRepository.getRepositoryDirectory().absolutePath
    val path =
      PasswordRepository.getRelativePath(item.file.absolutePath, repoPath + "/").replace(".gpg", "")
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
