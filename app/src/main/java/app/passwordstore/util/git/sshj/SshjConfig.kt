/*
 * Copyright © 2014-2026 The Android Password Store Authors. All Rights Reserved.
 * SPDX-License-Identifier: GPL-3.0-only
 */
package app.passwordstore.util.git.sshj

import app.passwordstore.util.log.LogcatLogger
import com.github.michaelbull.result.runCatching
import java.security.Security
import logcat.logcat
import net.schmizz.sshj.DefaultConfig
import net.schmizz.sshj.common.LoggerFactory
import net.schmizz.sshj.common.SecurityUtils
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.slf4j.Logger

fun setUpBouncyCastleForSshj() {
  /**
   * Replace the Android BC provider with the original Java BouncyCastle provider since the former
   * does not include all the required algorithms.
   */
  val bcIndex =
    Security.getProviders().indexOfFirst { it.name == BouncyCastleProvider.PROVIDER_NAME }

  if (bcIndex == -1) {
    // No Android BC found, install Java BC at lowest priority.
    Security.addProvider(BouncyCastleProvider())
  } else {
    // Replace Android BC with Java BC, inserted at the same position.
    Security.removeProvider(BouncyCastleProvider.PROVIDER_NAME)
    // May be needed on Android Pie+ as per https://stackoverflow.com/a/57897224/297261
    runCatching { Class.forName("sun.security.jca.Providers") }
    Security.insertProviderAt(BouncyCastleProvider(), bcIndex + 1) // method wants 1-based idx
  }

  SecurityUtils.setRegisterBouncyCastle(true)
  SecurityUtils.setSecurityProvider(BouncyCastleProvider.PROVIDER_NAME)

  logcat("setUpBouncyCastleForSshj") {
    "JCE providers: ${Security.getProviders().joinToString { "${it.name} (${it.version})" }}"
  }
}

private object LogcatLoggerFactory : LoggerFactory {

  override fun getLogger(name: String): Logger {
    return LogcatLogger(name)
  }

  override fun getLogger(clazz: Class<*>): Logger {
    return LogcatLogger(clazz.name)
  }
}

class SshjConfig : DefaultConfig() {

  init {
    setLoggerFactory(LogcatLoggerFactory)
  }
}
