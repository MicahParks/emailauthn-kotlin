@file:JvmName("Names")

package com.emailauthn

private val uuidPattern = Regex("[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")

fun userName(project: String, user: String): String = "projects/$project/users/$user"

fun sessionName(project: String, user: String, session: String): String = "projects/$project/users/$user/sessions/$session"

fun parseUserName(name: String): Pair<String, String> {
    val (project, user) = parseName("projects/{project}/users/{user}", name)
    return project to user
}

fun parseSessionName(name: String): Triple<String, String, String> {
    val (project, user, session) = parseName("projects/{project}/users/{user}/sessions/{session}", name)
    return Triple(project, user, session)
}

private fun parseName(pattern: String, name: String): List<String> {
    val want = pattern.split('/')
    val got = name.split('/')
    require(want.size == got.size) { "\"$name\" is not shaped like $pattern" }
    return want.zip(got).mapNotNull { (segment, value) ->
        if (segment.startsWith('{')) {
            require(uuidPattern.matches(value)) { "\"$name\" has a malformed $segment" }
            value
        } else {
            require(segment == value) { "\"$name\" is not shaped like $pattern" }
            null
        }
    }
}
