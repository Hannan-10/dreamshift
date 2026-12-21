package dev.taskdesk.mobile.autofill

import dev.taskdesk.mobile.vault.PwItem
import dev.taskdesk.mobile.vault.PwMatch
import dev.taskdesk.mobile.vault.PwRef

/**
 * One sign-in across its pages (docs/passwords.md, "On the phone"): the login picked on a site, kept in this process
 * only (never on disk). For [REMEMBER_MS] it is ranked first on the next fill request of the same site (email page →
 * password page → code page); for [HOLD_MS] after its fingerprint the same login on the same site fills without a new
 * prompt (FillActivity, while `Passwords` still holds the vault's key). A site is a page's registrable domain
 * ("accounts.google.com" → "google.com") or an app's package. Plain rules, tested in FillMemoryTest.
 */
object FillMemory {
    /** One fingerprint per sign-in: the same login on the same site fills without a prompt this long after it. */
    const val HOLD_MS = 90_000L
    /** The login picked on a site is ranked first ("last used here") this long. */
    const val REMEMBER_MS = 120_000L
    /** The cache counts as fresh this long: a fill skips its wait for the network. */
    const val FRESH_MS = 60_000L
    /** A one-time code copied by a fill stays in the clipboard this long. */
    const val CLIP_MS = 90_000L

    /** The clock of these times: monotonic, so a change of the phone's clock cannot stretch or cut a window. */
    fun now(): Long = android.os.SystemClock.elapsedRealtime()

    /** The last fill: `unlockedAt` is the time of its fingerprint (a fill without a prompt keeps the earlier one). */
    data class Last(val site: String, val vault: String, val item: String, val filledAt: Long, val unlockedAt: Long)

    @Volatile var last: Last? = null
        private set

    /** The site of a fill: a page's registrable domain (its host when it has none), else the app's package. */
    fun siteOf(domain: String?, pkg: String?): String? {
        domain?.trim()?.lowercase()?.takeIf { it.isNotEmpty() }?.let { d -> return PwMatch.registrableOrNull(d) ?: PwMatch.cleanHost(d) }
        return pkg?.trim()?.lowercase()?.takeIf { it.isNotEmpty() }
    }

    /** True when this fill may skip the fingerprint: the same login on the same site inside [HOLD_MS] of its prompt. */
    fun canSkip(last: Last?, site: String?, vault: String, item: String, now: Long): Boolean =
        last != null && site != null && last.site == site && last.vault == vault && last.item == item && now - last.unlockedAt in 0..HOLD_MS

    /** The login picked on this site inside [REMEMBER_MS], else null. */
    fun recent(last: Last?, site: String?, now: Long): Last? =
        last?.takeIf { site != null && it.site == site && now - it.filledAt in 0..REMEMBER_MS }

    /** After a fill. `unlocked`: it asked for the fingerprint now (else the window keeps its start). */
    fun record(site: String?, vault: String, item: String, now: Long, unlocked: Boolean) {
        site ?: return
        val start = if (unlocked) now else last?.takeIf { it.site == site && it.vault == vault && it.item == item }?.unlockedAt ?: return
        last = Last(site, vault, item, now, start)
    }

    fun clear() { last = null }

    /** `refs` with the login (`vault`/`item`) first when it is there, or `extra` put first when it is not. */
    fun first(refs: List<PwRef>, vault: String?, item: String?, extra: PwRef? = null): List<PwRef> {
        if (vault == null || item == null) return refs
        val hit = refs.firstOrNull { it.vault.slug == vault && it.item.id == item } ?: extra?.takeIf { it.vault.slug == vault && it.item.id == item } ?: return refs
        return listOf(hit) + refs.filter { it !== hit && !(it.vault.slug == vault && it.item.id == item) }
    }

    /** A code page (only one-time code fields): it offers only logins with a code. */
    fun codeOnly(user: Boolean, password: Boolean, otp: Boolean): Boolean = otp && !user && !password

    /** The words after a picker row's site and vault: "2FA" for a login with a code, "Passkey" with a passkey. */
    fun badges(item: PwItem, passkey: Boolean): List<String> = listOfNotNull("2FA".takeIf { "otp" in item.has }, "Passkey".takeIf { passkey })  // i18n-ignore: product words

    /** A picker row's line 3: the site, then the vault (always, also with one vault). */
    fun caption(item: PwItem, vaultName: String): String = listOf(PwMatch.siteLabel(item.urls), vaultName).filter { it.isNotEmpty() }.joinToString(" · ")

    /** A long username cut in the middle ("sam.lee.wor…@gmail.com"), so the start and the domain both stay. */
    fun middle(s: String, max: Int): String {
        if (max < 5 || s.length <= max) return s
        val keep = max - 1
        val tail = keep / 2
        return s.take(keep - tail) + "…" + s.takeLast(tail)
    }
}
