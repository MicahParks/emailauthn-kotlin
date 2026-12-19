package com.emailauthn

import org.jose4j.json.JsonUtil

object Vectors {
    private val root: Map<String, Any?> = JsonUtil.parseJson(checkNotNull(javaClass.getResource("/vectors.json")).readText())

    @Suppress("UNCHECKED_CAST")
    operator fun <T> get(vararg path: String): T = path.fold(root as Any?) { value, key -> (value as Map<String, Any?>)[key] } as T

    fun json(vararg path: String): String = JsonUtil.toJson(get<Map<String, Any?>>(*path))
}
