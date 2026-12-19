@file:JvmName("Errors")

package com.emailauthn

import com.connectrpc.ConnectException
import com.emailauthn.v1.ErrorReason
import com.google.rpc.ErrorInfo

const val ERROR_DOMAIN: String = "emailauthn.com"

fun reasonOf(error: Throwable?): ErrorReason {
    val info = (error as? ConnectException)?.unpackedDetails(ErrorInfo::class)?.firstOrNull { it.domain == ERROR_DOMAIN }
    return ErrorReason.entries.firstOrNull { it.name == "ERROR_REASON_${info?.reason}" }
        ?: ErrorReason.ERROR_REASON_UNSPECIFIED
}
