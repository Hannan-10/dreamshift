package dev.taskdesk.mobile

import dev.taskdesk.mobile.vault.KeyHolds
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

/**
 * The open vaults' keys (Passwords, KeyHolds): leaving the Passwords page ends its own hold but never a sign-in's
 * 90 s fill hold. Before, the page's ON_STOP (another app in front, even for a moment) dropped every key, so the next
 * page of a sign-in asked for the fingerprint again after about a minute.
 */
class KeyHoldsTest {
    private val fill = 90_000L
    private val page = 5 * 60_000L

    @Test fun pageLeavingKeepsAFillHold() {
        val h = KeyHolds<String>()
        h.put("work", "k", 1_000 + fill, fill = true)
        h.closePage(31_000)
        assertEquals("k", h.get("work", 65_000))
        assertEquals("k", h.get("work", 1_000 + fill))
        assertNull(h.get("work", 1_001 + fill))
        assertEquals(emptySet<String>(), h.slugs)
    }

    @Test fun pageLeavingEndsThePageHold() {
        val h = KeyHolds<String>()
        h.put("personal", "p", 1_000 + page, fill = false)
        assertEquals("p", h.get("personal", 60_000))
        h.closePage(60_000)
        assertNull(h.get("personal", 60_001))
    }

    @Test fun bothHoldsOnOneVault() {
        // The page opened it for 5 minutes, then a fill approved it again: leaving the page cuts back to the fill's end.
        val h = KeyHolds<String>()
        h.put("work", "k", 0 + page, fill = false)
        h.put("work", "k", 10_000 + fill, fill = true)
        h.closePage(20_000)
        assertEquals("k", h.get("work", 10_000 + fill))
        assertNull(h.get("work", 10_001 + fill))
        // A fill's shorter hold never cuts the page's longer one while the page stays.
        val g = KeyHolds<String>()
        g.put("work", "k", page, fill = false)
        g.put("work", "k", 10_000 + fill, fill = true)
        assertEquals("k", g.get("work", page))
    }

    @Test fun anExpiredFillHoldGoesWithThePage() {
        val h = KeyHolds<String>()
        h.put("work", "k", fill, fill = true)
        h.closePage(fill + 1)
        assertEquals(emptySet<String>(), h.slugs)
    }

    @Test fun lockEndsEverything() {
        val h = KeyHolds<String>()
        h.put("work", "k", fill, fill = true)
        h.put("personal", "p", page, fill = false)
        h.clear()
        assertNull(h.get("work", 1))
        assertNull(h.get("personal", 1))
    }
}
