package dev.taskdesk.mobile

import android.text.InputType
import dev.taskdesk.mobile.api.json
import dev.taskdesk.mobile.autofill.Fields
import dev.taskdesk.mobile.secure.Crypto
import dev.taskdesk.mobile.secure.SealPurpose
import dev.taskdesk.mobile.vault.PwCard
import dev.taskdesk.mobile.vault.PwCode
import dev.taskdesk.mobile.vault.PwVault
import dev.taskdesk.mobile.vault.PwItem
import dev.taskdesk.mobile.vault.PwPage
import dev.taskdesk.mobile.vault.PwPageVault
import dev.taskdesk.mobile.vault.Passwords
import dev.taskdesk.mobile.ui.counts
import dev.taskdesk.mobile.vault.PwKeys
import dev.taskdesk.mobile.vault.PwLevel
import dev.taskdesk.mobile.vault.PwMatch
import dev.taskdesk.mobile.vault.PwSave
import dev.taskdesk.mobile.vault.Totp
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.math.BigInteger
import java.security.AlgorithmParameters
import java.security.KeyFactory
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.ECPrivateKeySpec
import java.util.Base64
import javax.crypto.KeyAgreement

/** Dreamshift's own vaults on the phone (vault/Passwords.kt) against a vault the real server/pwstore.ts made. */
class PasswordsTest {
    /** server/pwstore.cases.json (scripts/pwstore-cases.ts): the phone listener's answers and the plain values. */
    private val cases by lazy { json.parseToJsonElement(File("../../server/pwstore.cases.json").readText()).jsonObject }
    private val params: ECParameterSpec = AlgorithmParameters.getInstance("EC").apply { init(ECGenParameterSpec("secp256r1")) }.getParameterSpec(ECParameterSpec::class.java)
    private fun agreeWith(d: String): (ECPublicKey) -> ByteArray = { epk ->
        val key = KeyFactory.getInstance("EC").generatePrivate(ECPrivateKeySpec(BigInteger(d, 16), params))
        KeyAgreement.getInstance("ECDH").apply { init(key); doPhase(epk, true) }.generateSecret()
    }

    @Test
    fun opensWhatTheServerSealed() {
        val raw = json.decodeFromJsonElement(PwPage.serializer(), cases["page"]!!)
        val person = raw.person
        val phoneCode = Crypto.keyCode(cases["publicKey"]!!.jsonPrimitive.content)
        val (list, all) = Passwords.parse(raw, phoneCode)
        val v = list.vaults.single()
        val page = all.getValue(v.slug)
        assertEquals("approval", v.level)
        // The archived item stays off the phone; the counts are the live ones.
        assertEquals(2, page.items.size)
        assertEquals(1, v.archived)
        assertEquals(1, v.logins)
        assertEquals(1, v.cards)
        assertTrue(page.items.first { it.kind == "login" }.has.containsAll(listOf("password", "username")))
        // The vault page's Archive lists exactly the archived one (Restore, Delete for good).
        val archive = Passwords.archivedOf(raw).getValue(v.slug)
        assertEquals(1, archive.size)
        assertTrue(archive.all { it.archived } && archive.none { a -> page.items.any { it.id == a.id } })
        // Another phone's copy is not offered as this phone's.
        assertEquals(null, Passwords.parse(raw, "someone-else").first.vaults.single().keep)
        // The phone's keep copy, opened with the phone's key, is the vault's key.
        val token = String(Crypto.open(v.keep!!, cases["publicKey"]!!.jsonPrimitive.content, SealPurpose.KEEP, person, v.slug, agreeWith(cases["d"]!!.jsonPrimitive.content)))
        val key = PwKeys.parse(token)
        assertEquals(person, key.person)
        assertEquals(v.slug, key.vault)
        val plain = cases["plain"]!!.jsonObject
        for (item in page.items) {
            val want = plain[item.id]!!.jsonObject
            val s = PwKeys.secrets(key, v.publicKey, item)
            want["username"]?.let { assertEquals(it.jsonPrimitive.content, s.username) }
            want["password"]?.let { assertEquals(it.jsonPrimitive.content, s.password) }
            want["otp"]?.let { assertEquals(it.jsonPrimitive.content, s.otp) }
            want["notes"]?.let { assertEquals(it.jsonPrimitive.content, s.notes) }
            want["card"]?.let { assertEquals(json.decodeFromString(PwCard.serializer(), it.jsonPrimitive.content), s.card) }
        }
        // A field opens only as itself: the password box read as the username fails its tag.
        val login = page.items.first { it.kind == "login" }
        assertTrue(runCatching { PwKeys.openField(key, v.publicKey, login.id, "username", login.fields["password"]!!) }.isFailure)
        // ... and only for its own item.
        val card = page.items.first { it.kind == "card" }
        assertTrue(runCatching { PwKeys.openField(key, v.publicKey, card.id, "password", login.fields["password"]!!) }.isFailure)
        // The release purpose never opens the keep copy.
        assertTrue(runCatching { Crypto.open(v.keep!!, cases["publicKey"]!!.jsonPrimitive.content, SealPurpose.RELEASE, person, v.slug, agreeWith(cases["d"]!!.jsonPrimitive.content)) }.isFailure)
    }

    /** A login saved from another app (SaveActivity): sealed here to the vault's key, opened with that key. */
    @Test
    fun savesALoginSealedToTheVault() {
        val raw = json.decodeFromJsonElement(PwPage.serializer(), cases["page"]!!)
        val (list, all) = Passwords.parse(raw, Crypto.keyCode(cases["publicKey"]!!.jsonPrimitive.content))
        val v = list.vaults.single()
        val key = PwKeys.parse(String(Crypto.open(v.keep!!, cases["publicKey"]!!.jsonPrimitive.content, SealPurpose.KEEP, raw.person, v.slug, agreeWith(cases["d"]!!.jsonPrimitive.content))))
        // Where it belongs: a page only from a known browser, an app by its package, else the person types it.
        assertEquals("https://github.com", PwSave.urlFor("com.android.chrome", "www.github.com"))
        assertEquals("androidapp://com.example.app", PwSave.urlFor("com.example.app", "github.com"))
        assertEquals(null, PwSave.urlFor("com.android.chrome", null))
        // A new login: its own id (in every field's AAD), both fields sealed to the vault, nothing in the clear.
        val body = PwSave.body(raw.person, v, "Example app", "androidapp://com.example.app", " casey ", "s3cret-pw")
        val id = body["id"] as String
        assertTrue(Regex("^[a-z0-9]{26}$").matches(id))
        assertEquals(listOf("androidapp://com.example.app"), body["urls"])
        assertEquals("login", body["kind"])
        @Suppress("UNCHECKED_CAST") val fields = body["fields"] as Map<String, Map<String, Any?>>
        assertFalse(body.toString().contains("s3cret-pw"))
        fun sealed(m: Map<String, Any?>) = dev.taskdesk.mobile.secure.Sealed(m["v"] as Int, m["epk"] as String, m["box"] as String, m["kid"] as String)
        assertEquals(Crypto.keyCode(v.publicKey), fields.getValue("password")["kid"])
        assertEquals("s3cret-pw", PwKeys.openField(key, v.publicKey, id, "password", sealed(fields.getValue("password"))))
        assertEquals("casey", PwKeys.openField(key, v.publicKey, id, "username", sealed(fields.getValue("username"))))
        assertTrue(runCatching { PwKeys.openField(key, v.publicKey, "b".repeat(26), "password", sealed(fields.getValue("password"))) }.isFailure)
        // The same app and username again: the login there gets the new password (and the app), no copy.
        val login = all.getValue(v.slug).items.first { it.kind == "login" }.copy(urls = listOf("androidapp://com.example.app"))
        val userOf: (dev.taskdesk.mobile.vault.PwItem) -> String? = { it.fields["username"]?.let { s -> PwKeys.openField(key, v.publicKey, it.id, "username", s) } }
        val name = userOf(login)!!
        assertEquals(login, PwSave.existing(listOf(login), "com.example.app", null, name.uppercase(), userOf))
        assertEquals(null, PwSave.existing(listOf(login), "com.example.app", null, "someone-else", userOf))
        assertEquals(null, PwSave.existing(listOf(login), "com.other.app", null, name, userOf))
        val change = PwSave.body(raw.person, v, "ignored", "https://example.com", name, "n3w-pw", existing = login)
        assertEquals(login.id, change["id"])
        assertEquals(null, change["title"])
        assertEquals(listOf("androidapp://com.example.app", "https://example.com"), change["urls"])
        @Suppress("UNCHECKED_CAST") val changed = change["fields"] as Map<String, Map<String, Any?>>
        assertEquals(setOf("password"), changed.keys)
        assertEquals("n3w-pw", PwKeys.openField(key, v.publicKey, login.id, "password", sealed(changed.getValue("password"))))
        assertTrue(runCatching { PwSave.body(raw.person, v, "x", null, "u", "") }.isFailure)
        // The vault offered first holds a login for this app.
        assertEquals(v, PwSave.suggestedVault(list.vaults, mapOf(v.slug to all.getValue(v.slug).copy(items = listOf(login))), "com.example.app", null))
        // A login over two screens: the password from the last screen with one, the username nearest before it.
        assertEquals("casey" to "pw2", Fields.loginOf(listOf("casey" to null, null to "pw1", null to "pw2")))
        assertEquals(null, Fields.loginOf(listOf("casey" to null)))
        // A browser tab that first filled another sign-in's email page, then a sign-up: the sign-up's own email.
        assertEquals("sam@example.net" to "new-pw", Fields.loginOf(listOf("alex@example.com" to null, "sam@example.net" to null, null to "new-pw")))
        assertEquals("sam@example.net" to "new-pw", Fields.loginOf(listOf("alex@example.com" to null, "sam@example.net" to "new-pw", null to null)))
    }

    @Test
    fun countsPasskeysInAVault() {
        val page = PwPage(person = "p", vaults = listOf(PwPageVault(slug = "v", name = "V", items = listOf(
            PwItem(id = "l1", kind = "login"),
            PwItem(id = "pk1", kind = "passkey", hosts = listOf("example.com")),
            PwItem(id = "pk2", kind = "passkey", hosts = listOf("example.org")),
        ))))
        val (list, _) = Passwords.parse(page, null)
        val v = list.vaults.single()
        assertEquals(1, v.logins)
        assertEquals(2, v.passkeys)
        assertTrue(counts(v).contains("2 passkeys"))
    }

    @Test
    fun keyOfAnOldTokenIsPadded() {
        val k = ByteArray(31) { (it + 1).toByte() }
        val t = "tdv_" + Base64.getUrlEncoder().withoutPadding().encodeToString("""{"p":"td-alice","v":"privat","k":"${Base64.getUrlEncoder().withoutPadding().encodeToString(k)}"}""".toByteArray())
        val key = PwKeys.parse(t)
        assertEquals("privat", key.vault)
        assertTrue(runCatching { PwKeys.parse("tdv_x") }.isFailure)
        assertTrue(runCatching { PwKeys.parse("ops_abc") }.isFailure)
    }

    @Test
    fun levels() {
        assertTrue(PwLevel.rank("free") < PwLevel.rank("approval"))
        assertTrue(PwLevel.rank("approval") < PwLevel.rank("never"))
    }

    @Test
    fun totpMatchesRfc6238() {
        // RFC 6238 appendix B, SHA-1, the 8-digit values cut to 6 by the modulus.
        val secret = base32("12345678901234567890".toByteArray())
        assertEquals("287082", Totp.code(secret, 59_000))
        assertEquals("081804", Totp.code(secret, 1_111_111_109_000))
        assertEquals("94287082", Totp.code("otpauth://totp/x?secret=$secret&digits=8", 59_000))
        assertEquals(1, Totp.secondsLeft(secret, 59_000))
    }

    @Test
    fun totpOtherAlgorithms() {
        // RFC 6238 appendix B: SHA-256 and SHA-512 (their own longer secrets), and a time past 2^32 seconds.
        val s256 = base32("12345678901234567890123456789012".toByteArray())
        val s512 = base32("1234567890123456789012345678901234567890123456789012345678901234".toByteArray())
        assertEquals("46119246", Totp.code("otpauth://totp/x?secret=$s256&digits=8&algorithm=SHA256", 59_000))
        assertEquals("90693936", Totp.code("otpauth://totp/x?secret=$s512&digits=8&algorithm=SHA512", 59_000))
        assertEquals("65353130", Totp.code("otpauth://totp/x?secret=${base32("12345678901234567890".toByteArray())}&digits=8", 20_000_000_000_000))
    }

    @Test
    fun codeLinks() {
        val c = PwCode.parse("otpauth://totp/GitHub:alice%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=GitHub")!!
        assertEquals("GitHub", c.issuer)
        assertEquals("alice@example.com", c.account)
        assertEquals("Acme Corp", PwCode.parse("otpauth://totp/Acme%20Corp:bob?secret=JBSWY3DPEHPK3PXP")!!.issuer)
        assertEquals(null, PwCode.parse("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=4"))
        assertEquals(null, PwCode.parse("otpauth://hotp/x?secret=JBSWY3DPEHPK3PXP"))
        assertEquals(null, PwCode.parse("otpauth://totp/x?secret=JBSW"))
        assertEquals(null, PwCode.parse("https://example.com"))
        val v = PwVault("v", "V")
        fun item(id: String, title: String, host: String) = PwItem(id.repeat(26), title = title, hosts = listOf(host))
        val rows = listOf(
            Triple(v, item("a", "Mail", "mail.example.com"), "alice@example.com"),
            Triple(v, item("b", "GitHub (work)", "github.com"), "bob"),
            Triple(v, item("c", "GitHub", "github.com"), "alice@example.com"),
            Triple(v, item("d", "Bank", "bank.example"), null),
        )
        assertEquals(listOf("c", "b", "a"), c.ranks(rows).map { it.second.id.take(1) })
    }

    @Test
    fun autofillActivitiesAreDeclared() {
        // The system starts these from PendingIntents and links: one missing from the manifest fails only on a phone.
        val m = File("src/main/AndroidManifest.xml").readText()
        for (a in listOf(".autofill.FillActivity", ".autofill.SaveActivity", ".autofill.AddCodeActivity")) assertTrue(a, m.contains("android:name=\"$a\""))
    }

    private fun login(vararg urls: String, hosts: List<String> = emptyList()) = PwItem("a".repeat(26), title = "x", urls = urls.toList(), hosts = hosts)

    @Test
    fun matchesPagesOnlyInBrowsersAndAppsOnlyByTheirPackage() {
        assertEquals("example.co.uk", PwMatch.registrable("login.example.co.uk"))
        assertEquals("example.com", PwMatch.registrable("a.b.example.com"))
        assertEquals(3, PwMatch.hostScore("www.github.com", "github.com"))
        assertEquals(2, PwMatch.hostScore("gist.github.com", "github.com"))
        assertEquals(1, PwMatch.hostScore("login.example.com", "shop.example.com"))
        assertEquals(0, PwMatch.hostScore("github.com.evil.io", "github.com"))
        assertEquals(0, PwMatch.hostScore("evilgithub.com", "github.com"))
        assertEquals(0, PwMatch.hostScore("a.co.uk", "b.co.uk"))
        val gh = login("https://github.com/login", hosts = listOf("github.com"))
        assertEquals(3, PwMatch.score(gh, "com.android.chrome", "github.com"))
        // Any other app may name any domain in its views: not trusted.
        assertEquals(0, PwMatch.score(gh, "com.evil.app", "github.com"))
        assertEquals(null, PwMatch.trustedDomain("com.evil.app", "github.com"))
        // An app fits only a login that names its package.
        val app = login("androidapp://com.github.android", hosts = listOf("com.github.android"))
        assertEquals(3, PwMatch.score(app, "com.github.android", null))
        assertEquals(0, PwMatch.score(app, "com.github.android.evil", null))
        assertEquals(0, PwMatch.score(gh, "com.github.android", null))
        // Cards and notes never fill a login form.
        assertEquals(0, PwMatch.score(gh.copy(kind = "card"), "com.android.chrome", "github.com"))
    }

    @Test
    fun aPageIsTrustedOnlyFromABrowserWithItsOwnSigningKey() {
        // A package name proves nothing: any app can be installed as com.yandex.browser where that browser is not. A
        // page's address counts only when the app carries a signing key of the privileged browsers list (the same list
        // Credential Manager uses for passkeys, res/raw/privileged_browsers.json).
        val list = PwMatch.browserCerts(File("src/main/res/raw/privileged_browsers.json").readText())
        val chrome = "F0:FD:6C:5B:41:0F:25:CB:25:C3:B5:33:46:C8:97:2F:AE:30:F8:EE:74:11:DF:91:04:80:AD:6B:2D:60:DB:83"
        val other = "AA:".repeat(31) + "AA"
        assertTrue(PwMatch.signedBrowser("com.android.chrome", listOf(chrome), list))
        assertTrue(PwMatch.signedBrowser("com.android.chrome", listOf(chrome.lowercase().replace(":", "")), list))
        assertFalse(PwMatch.signedBrowser("com.yandex.browser", listOf(other), list))
        assertFalse(PwMatch.signedBrowser("com.yandex.browser", listOf(chrome), list))
        assertFalse(PwMatch.signedBrowser("com.android.chrome", emptyList(), list))
        assertFalse(PwMatch.signedBrowser("com.evil.app", listOf(chrome), list))
        assertFalse(PwMatch.signedBrowser(null, listOf(chrome), list))
        // A browser name without a key on the list: its page is not trusted, the app is named instead.
        assertFalse(PwMatch.signedBrowser("com.huawei.browser", listOf(other), list))
    }

    @Test
    fun fieldKinds() {
        val text = InputType.TYPE_CLASS_TEXT
        assertEquals(Fields.Kind.PASSWORD, Fields.kindOf(listOf("password"), emptyMap(), text, ""))
        assertEquals(Fields.Kind.USERNAME, Fields.kindOf(listOf("emailAddress"), emptyMap(), text, ""))
        assertEquals(Fields.Kind.PASSWORD, Fields.kindOf(emptyList(), mapOf("type" to "password"), text, ""))
        assertEquals(Fields.Kind.OTP, Fields.kindOf(emptyList(), mapOf("type" to "text", "autocomplete" to "one-time-code"), text, ""))
        assertEquals(Fields.Kind.USERNAME, Fields.kindOf(emptyList(), mapOf("type" to "email"), text, ""))
        assertEquals(Fields.Kind.PASSWORD, Fields.kindOf(emptyList(), emptyMap(), text or InputType.TYPE_TEXT_VARIATION_PASSWORD, ""))
        assertEquals(Fields.Kind.USERNAME, Fields.kindOf(emptyList(), emptyMap(), text, "login_email"))
        assertEquals(Fields.Kind.NONE, Fields.kindOf(emptyList(), emptyMap(), text, "search_box"))
        assertEquals(Fields.Kind.NONE, Fields.kindOf(emptyList(), mapOf("type" to "checkbox"), text, "remember login"))
        assertNotNull(Fields.kindOf(emptyList(), emptyMap(), 0, ""))
        // A lone email field (a contact form) offers nothing; a declared username field (a sign-in's first step) does.
        assertTrue(Fields.declaresUser(emptyList(), mapOf("autocomplete" to "username")))
        assertTrue(Fields.declaresUser(listOf("username"), emptyMap()))
        assertFalse(Fields.declaresUser(emptyList(), mapOf("type" to "email", "autocomplete" to "email")))
        assertFalse(Fields.worthOffering(user = true, password = false, otp = false, strongUser = false))
        assertTrue(Fields.worthOffering(user = true, password = false, otp = false, strongUser = true))
        assertTrue(Fields.worthOffering(user = false, password = true, otp = false, strongUser = false))
        // Code fields by hint: Android's own and the iOS-style "oneTimeCode" many apps set; by words: "6-digit code".
        assertEquals(Fields.Kind.OTP, Fields.kindOf(listOf("oneTimeCode"), emptyMap(), InputType.TYPE_CLASS_NUMBER, ""))
        assertEquals(Fields.Kind.OTP, Fields.kindOf(listOf("smsOTPCode"), emptyMap(), text, ""))
        assertEquals(Fields.Kind.OTP, Fields.kindOf(listOf("2faAppOTPCode"), emptyMap(), text, ""))
        assertEquals(Fields.Kind.OTP, Fields.kindOf(emptyList(), emptyMap(), InputType.TYPE_CLASS_NUMBER, "6-digit code"))
        assertEquals(Fields.Kind.NONE, Fields.kindOf(emptyList(), emptyMap(), InputType.TYPE_CLASS_NUMBER, "Last 4 digits"))
    }

    @Test
    fun splitCodeBoxes() {
        // 4 to 8 one-character fields are one code; fewer or more are not.
        assertEquals(listOf(0, 1, 2, 3, 4, 5), Fields.splitBoxes(List(6) { true }))
        assertEquals(listOf(1, 2, 3, 4), Fields.splitBoxes(listOf(false, true, true, true, true, false)))
        assertEquals(emptyList<Int>(), Fields.splitBoxes(List(3) { true }))
        assertEquals(emptyList<Int>(), Fields.splitBoxes(List(9) { true }))
        // One digit per box when the boxes fit the code, else the whole code in each field.
        assertEquals(listOf("1", "2", "3", "4", "5", "6"), Fields.codeValues(6, "123456"))
        assertEquals(listOf("123456"), Fields.codeValues(1, "123456"))
        assertEquals(listOf("123456", "123456"), Fields.codeValues(2, "123456"))
    }

    /** RFC 4648 base32 (the RFC 6238 test key is the ASCII digits, made here instead of a fixed string). */
    private fun base32(b: ByteArray): String {
        val abc = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
        val out = StringBuilder()
        var buf = 0
        var bits = 0
        for (x in b) {
            buf = (buf shl 8) or (x.toInt() and 0xff)
            bits += 8
            while (bits >= 5) { out.append(abc[(buf shr (bits - 5)) and 31]); bits -= 5 }
        }
        if (bits > 0) out.append(abc[(buf shl (5 - bits)) and 31])
        return out.toString()
    }
}
