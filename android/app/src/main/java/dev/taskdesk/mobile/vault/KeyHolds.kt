package dev.taskdesk.mobile.vault

/**
 * The keys of open vaults and how long each stays in memory (Passwords). Two holds per vault, kept apart: the
 * Passwords page's (closed when the page goes, [closePage]) and a sign-in's fill hold (FillMemory.HOLD_MS after its
 * fingerprint, so the next page of the same sign-in fills without a new prompt). Leaving the Passwords page must not
 * end a sign-in's hold: the page stops when any other app comes to the front, also for a moment. [clear] (Lock,
 * unpair, another server) ends both. Times are a monotonic clock (SystemClock.elapsedRealtime), never the wall clock,
 * so a clock change cannot stretch or cut a hold. Plain rules, tested in KeyHoldsTest.
 */
class KeyHolds<K> {
    private class Held<K>(val key: K, val page: Long, val fill: Long)

    private val held = mutableMapOf<String, Held<K>>()

    /** The vaults held now (may still list one that ran out; [get] drops it). */
    val slugs: Set<String> get() = held.keys.toSet()

    /** Holds `key` until `until`, as a fill's hold (`fill`) or the page's; a longer hold already there stays. */
    fun put(slug: String, key: K, until: Long, fill: Boolean) {
        val old = held[slug]
        val page = maxOf(old?.page ?: 0L, if (fill) 0L else until)
        val f = maxOf(old?.fill ?: 0L, if (fill) until else 0L)
        held[slug] = Held(key, page, f)
    }

    /** The key while either hold lasts at `now`; an expired one goes. */
    fun get(slug: String, now: Long): K? {
        val h = held[slug] ?: return null
        if (now > maxOf(h.page, h.fill)) { held.remove(slug); return null }
        return h.key
    }

    /** The Passwords page went: its holds end, a sign-in's fill hold keeps its own end. */
    fun closePage(now: Long) {
        for ((slug, h) in held.toList()) {
            if (h.fill >= now) held[slug] = Held(h.key, 0L, h.fill) else held.remove(slug)
        }
    }

    /** Lock: every key goes. */
    fun clear() = held.clear()
}
