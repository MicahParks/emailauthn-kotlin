package com.emailauthn

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

class NamesTest {
    private val project: String = Vectors["names", "project"]
    private val user: String = Vectors["names", "user"]
    private val session: String = Vectors["names", "session"]
    private val namedUser: String = Vectors["names", "userName"]
    private val namedSession: String = Vectors["names", "sessionName"]

    @Test
    fun buildsNames() {
        assertEquals(namedUser, userName(project, user))
        assertEquals(namedSession, sessionName(project, user, session))
    }

    @Test
    fun parsesNames() {
        assertEquals(project to user, parseUserName(namedUser))
        assertEquals(Triple(project, user, session), parseSessionName(namedSession))
    }

    @Test
    fun refusesWhatTheServerRefuses() {
        for (name in Vectors.get<List<String>>("names", "invalidUserNames")) {
            assertFailsWith<IllegalArgumentException>(name) { parseUserName(name) }
        }
        for (name in Vectors.get<List<String>>("names", "invalidSessionNames")) {
            assertFailsWith<IllegalArgumentException>(name) { parseSessionName(name) }
        }
    }
}
